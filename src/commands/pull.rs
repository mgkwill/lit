use crate::core::merge::{find_merge_base, MergeStrategy};
use crate::core::trees::{build_tree_from_index, collect_tree_entries_with_gitlinks};
use crate::core::{
    find_repo_root, get_current_branch, read_head_state, read_ref, Commit, HeadState, Object,
    ObjectHash, TreeEntry,
};
use crate::errors::LitError;
use crate::response::PullResponse;
use crate::storage::ObjectStore;
use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;

pub fn execute(remote: String, branch: String) -> Result<PullResponse, LitError> {
    let root = find_repo_root()?;
    let _lock = super::transaction::lock_writes(&root)?;
    super::merge::require_inactive(&root)?;
    if root
        .join(".lit/transaction.json")
        .try_exists()
        .map_err(|e| LitError::io(e.to_string()))?
    {
        return Err("Finish the active transaction before pulling".into());
    }
    let current = get_current_branch(&root)?;
    super::remote::validate_ref(&current)?;
    let (fetch, git) = super::fetch::fetch_from(&root, remote.clone(), Some(branch.clone()))?;

    let local = match read_head_state(&root)? {
        HeadState::Unborn { .. } => None,
        HeadState::Attached { target, .. } | HeadState::Detached { target } => Some(target),
    };
    let incoming = read_ref(&root, &format!("remotes/{remote}/{branch}"))?;
    let store = ObjectStore::new(&root);
    let new = ObjectHash::from_hex(incoming.clone());
    let (fast_forward, has_conflicts, merge_message) = if let Some(local) = &local {
        let old = ObjectHash::from_hex(local.clone());
        if old == new || crate::core::merge::is_ancestor(&store, &new, &old)? {
            (false, false, "Already up to date".into())
        } else if crate::core::merge::is_ancestor(&store, &old, &new)? {
            fast_forward_pull(&root, &store, &old, &new, &current)?;
            (true, false, format!("Fast-forward to {}", new.short()))
        } else if git {
            // Preview before mutating worktree so conflicting Git pulls fail safely
            // without leaving an active merge state behind.
            let preview = super::merge::calculate(&store, &old, &new, MergeStrategy::Recursive)?;
            if preview.has_conflicts {
                return Err(
                    "Git pull has merge conflicts. Fetch and run 'lit merge' explicitly to resolve."
                        .into(),
                );
            }
            if has_gitlinks(&store, &old, &new)? {
                let msg = merge_with_gitlinks(
                    &root,
                    &store,
                    &old,
                    &new,
                    &current,
                    &format!("{remote}/{branch}"),
                    preview.tree.ok_or("Merge failed to produce a tree")?,
                )?;
                (false, false, msg)
            } else {
                let merge = super::merge::execute_target_with_options(
                    &root,
                    format!("{remote}/{branch}"),
                    incoming,
                    None,
                    super::merge::MergeOptions::default(),
                )?;
                (merge.fast_forward, merge.has_conflicts, merge.message)
            }
        } else {
            let merge =
                super::merge::execute_target(&root, format!("{remote}/{branch}"), incoming, None)?;
            (merge.fast_forward, merge.has_conflicts, merge.message)
        }
    } else {
        super::worktree::install(&root, None, &incoming, Some(&current))?;
        crate::network::transport::sync_gitlinks_into_index(&root, &incoming)?;
        (true, false, format!("Fast-forward to {}", new.short()))
    };
    Ok(PullResponse {
        message: format!(
            "From {remote}\n  {} objects fetched\n  {merge_message}",
            fetch.objects_transferred
        ),
        remote,
        branch,
        objects_fetched: fetch.objects_transferred,
        fast_forward,
        has_conflicts,
        merge_message,
    })
}

fn commit_tree_hash(store: &ObjectStore, commit: &ObjectHash) -> Result<ObjectHash, LitError> {
    match store.read(commit)? {
        Object::Commit(c) => Ok(c.tree),
        _ => Err(format!("Expected commit object for {commit}").into()),
    }
}

fn gitlink_entries(
    store: &ObjectStore,
    commit: &ObjectHash,
) -> Result<BTreeMap<String, TreeEntry>, LitError> {
    let tree_hash = commit_tree_hash(store, commit)?;
    let Object::Tree(tree) = store.read(&tree_hash)? else {
        return Err("Commit tree object missing".into());
    };
    let all = collect_tree_entries_with_gitlinks(&tree, store, "")?;
    Ok(all
        .into_iter()
        .filter(|(_, e)| e.mode == "160000" || e.object_type == "gitlink")
        .collect())
}

fn has_gitlinks(store: &ObjectStore, old: &ObjectHash, new: &ObjectHash) -> Result<bool, LitError> {
    Ok(!gitlink_entries(store, old)?.is_empty() || !gitlink_entries(store, new)?.is_empty())
}

fn fast_forward_pull(
    root: &Path,
    store: &ObjectStore,
    old: &ObjectHash,
    new: &ObjectHash,
    current_branch: &str,
) -> Result<(), LitError> {
    if has_gitlinks(store, old, new)? {
        let old_tree = commit_tree_hash(store, old)?;
        let new_tree = commit_tree_hash(store, new)?;
        super::worktree::transition_tree(
            root,
            store,
            &old_tree,
            &new_tree,
            super::worktree::RefPublication::Branch {
                name: current_branch,
                hash: new.as_str(),
            },
        )?;
        Ok(())
    } else {
        super::worktree::install(root, Some(old.as_str()), new.as_str(), Some(current_branch))
    }
}

fn merge_with_gitlinks(
    root: &Path,
    store: &ObjectStore,
    old: &ObjectHash,
    new: &ObjectHash,
    current_branch: &str,
    merge_label: &str,
    merged_regular_tree: ObjectHash,
) -> Result<String, LitError> {
    let base_links = match find_merge_base(store, old, new)? {
        Some(base) => gitlink_entries(store, &base)?,
        None => BTreeMap::new(),
    };
    let ours_links = gitlink_entries(store, old)?;
    let theirs_links = gitlink_entries(store, new)?;

    let all_link_paths: BTreeSet<String> = base_links
        .keys()
        .chain(ours_links.keys())
        .chain(theirs_links.keys())
        .cloned()
        .collect();

    let mut final_links: BTreeMap<String, TreeEntry> = BTreeMap::new();
    for path in all_link_paths {
        let b = base_links.get(&path).map(|e| e.hash.as_str());
        let o = ours_links.get(&path);
        let t = theirs_links.get(&path);
        match (o, t) {
            (Some(oe), Some(te)) if oe.hash == te.hash => {
                final_links.insert(path, oe.clone());
            }
            (Some(oe), Some(te)) => {
                if b == Some(oe.hash.as_str()) {
                    final_links.insert(path, te.clone());
                } else if b == Some(te.hash.as_str()) {
                    final_links.insert(path, oe.clone());
                } else {
                    return Err(format!(
                        "Git pull has submodule conflict at '{path}'. Fetch and resolve explicitly."
                    )
                    .into());
                }
            }
            (Some(oe), None) => {
                if b.is_some() && b != Some(oe.hash.as_str()) {
                    return Err(format!(
                        "Git pull has submodule modify/delete conflict at '{path}'. Fetch and resolve explicitly."
                    )
                    .into());
                }
                if b.is_none() {
                    final_links.insert(path, oe.clone());
                }
            }
            (None, Some(te)) => {
                if b.is_some() && b != Some(te.hash.as_str()) {
                    return Err(format!(
                        "Git pull has submodule delete/modify conflict at '{path}'. Fetch and resolve explicitly."
                    )
                    .into());
                }
                if b.is_none() {
                    final_links.insert(path, te.clone());
                }
            }
            (None, None) => {}
        }
    }

    let Object::Tree(reg_tree) = store.read(&merged_regular_tree)? else {
        return Err("Merged tree object missing".into());
    };
    let regular_entries = collect_tree_entries_with_gitlinks(&reg_tree, store, "")?;
    for (p, e) in &regular_entries {
        if e.mode != "160000" && final_links.contains_key(p) {
            return Err(format!(
                "Git pull has file-vs-submodule conflict at '{p}'. Fetch and resolve explicitly."
            )
            .into());
        }
    }
    let mut combined: Vec<(String, String, String)> = regular_entries
        .into_iter()
        .filter(|(p, e)| e.mode != "160000" && !final_links.contains_key(p))
        .map(|(p, e)| (p, e.hash.to_string(), e.mode))
        .collect();
    for (p, e) in final_links {
        combined.push((p, e.hash.to_string(), "160000".to_string()));
    }
    let final_tree = build_tree_from_index(store, combined)?;

    let author = std::env::var("USER")
        .or_else(|_| std::env::var("USERNAME"))
        .unwrap_or_else(|_| "Unknown".to_string());
    let commit_message = format!("Merge branch '{merge_label}'");
    let commit_obj = Object::Commit(Commit::new(
        final_tree.clone(),
        vec![old.clone(), new.clone()],
        author,
        commit_message.clone(),
    ));
    let commit_hash = store.write(&commit_obj)?;

    super::reflog::validate_head_reflog(root, Some(current_branch))?;
    let old_tree = commit_tree_hash(store, old)?;
    super::worktree::transition_tree(
        root,
        store,
        &old_tree,
        &final_tree,
        super::worktree::RefPublication::Branch {
            name: current_branch,
            hash: commit_hash.as_str(),
        },
    )?;
    super::reflog::record_head_move(
        root,
        Some(current_branch),
        old.as_str(),
        commit_hash.as_str(),
        "merge",
        &commit_message,
    )?;

    Ok(format!(
        "Merge branch '{merge_label}' ({})",
        commit_hash.short()
    ))
}
