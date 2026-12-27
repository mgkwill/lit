use super::merge_worktree::MergeWorktree;
use crate::core::merge::{
    find_merge_base, is_ancestor, is_valid_utf8_text, merge_trees, render_file_conflict_markers,
    FileMergeStatus, MergeResult, MergeStrategy,
};
use crate::core::refs::HeadState;
use crate::core::{
    find_repo_root, read_head, read_head_state, read_ref, Blob, Commit, Object, ObjectHash,
    TreeEntry,
};
use crate::errors::LitError;
use crate::response::MergeResponse;
use crate::storage::ObjectStore;
use std::collections::HashMap;
use std::fs;
use std::io::ErrorKind;
use std::path::Path;
use std::str::FromStr;

#[derive(Debug, Clone, Default)]
pub struct MergeOptions {
    pub markers: bool,
    pub no_ff: bool,
    pub ff_only: bool,
    pub message: Option<String>,
}

pub(super) fn in_progress(root: &Path) -> Result<bool, LitError> {
    match root.join(".lit/merge").symlink_metadata() {
        Ok(meta) if meta.is_dir() => Ok(true),
        Ok(_) => Err(LitError::repository(
            "Expected .lit/merge to be a directory",
        )),
        Err(e) if e.kind() == ErrorKind::NotFound => Ok(false),
        Err(e) => Err(LitError::io(format!("Cannot inspect .lit/merge: {e}"))),
    }
}

pub(super) fn require_inactive(root: &Path) -> Result<(), LitError> {
    if in_progress(root)? {
        return Err("A merge is in progress. Resolve the conflicts, then run 'lit resolve --continue', or use 'lit merge --abort'.".into());
    }
    Ok(())
}

pub(super) fn publish_head(root: &Path, hash: &ObjectHash) -> Result<(), LitError> {
    let _key_guard = crate::crypto::encryption::lock_key_writes(root, false)
        .map_err(|e| LitError::io(format!("Lock encryption key: {e}")))?;
    let metadata = root.join(".lit");
    let path = match read_head_state(root)? {
        HeadState::Attached { branch, .. } | HeadState::Unborn { branch } => {
            super::remote::validate_ref(&branch)?;
            metadata.join("refs/heads").join(branch)
        }
        HeadState::Detached { .. } => metadata.join("HEAD"),
    };
    let bytes = crate::core::refs::encode_ref_file(root, &path, &format!("{hash}\n"))?;
    super::worktree::replace(&path, &bytes)
}

pub fn execute(
    branch: String,
    strategy: Option<String>,
) -> Result<MergeResponse, crate::errors::LitError> {
    execute_with_options(branch, strategy, MergeOptions::default())
}

pub fn execute_with_options(
    branch: String,
    strategy: Option<String>,
    options: MergeOptions,
) -> Result<MergeResponse, crate::errors::LitError> {
    execute_with_options_and_key(branch, strategy, options, None)
}

pub fn execute_with_options_and_key(
    branch: String,
    strategy: Option<String>,
    options: MergeOptions,
    signing_key: Option<&crate::crypto::signatures::PQKeyPair>,
) -> Result<MergeResponse, crate::errors::LitError> {
    if options.no_ff && options.ff_only {
        return Err("Cannot combine --no-ff and --ff-only".into());
    }
    let repo_root = find_repo_root()?;
    let _guard = super::transaction::lock_writes(&repo_root)?;
    require_inactive(&repo_root)?;
    super::rebase::require_inactive(&repo_root)?;
    let target_hash = read_ref(&repo_root, &format!("heads/{branch}"))
        .or_else(|_| read_ref(&repo_root, &format!("remotes/{branch}")))?;
    execute_target_with_options_and_key(
        &repo_root,
        branch,
        target_hash,
        strategy,
        options,
        signing_key,
    )
}

pub fn abort() -> Result<MergeResponse, LitError> {
    let response = super::resolve::abort()?;
    Ok(MergeResponse {
        merged: false,
        fast_forward: false,
        commit_hash: None,
        message: response.message,
        has_conflicts: false,
        file_results: vec![],
        strategy: "abort".into(),
    })
}

pub(super) fn execute_target(
    repo_root: &Path,
    branch: String,
    target_hash: String,
    strategy: Option<String>,
) -> Result<MergeResponse, crate::errors::LitError> {
    execute_target_with_options(
        repo_root,
        branch,
        target_hash,
        strategy,
        MergeOptions::default(),
    )
}

pub(super) fn execute_target_with_options(
    repo_root: &Path,
    branch: String,
    target_hash: String,
    strategy: Option<String>,
    options: MergeOptions,
) -> Result<MergeResponse, crate::errors::LitError> {
    execute_target_with_options_and_key(repo_root, branch, target_hash, strategy, options, None)
}

fn execute_target_with_options_and_key(
    repo_root: &Path,
    branch: String,
    target_hash: String,
    strategy: Option<String>,
    options: MergeOptions,
    signing_key: Option<&crate::crypto::signatures::PQKeyPair>,
) -> Result<MergeResponse, crate::errors::LitError> {
    if repo_root
        .join(".lit/transaction.json")
        .try_exists()
        .map_err(|e| LitError::io(e.to_string()))?
    {
        return Err("Finish the active transaction before merging".into());
    }
    let store = ObjectStore::new(repo_root);
    let strategy = match strategy {
        Some(strategy) => MergeStrategy::from_str(&strategy)?,
        None => MergeStrategy::Recursive,
    };
    let head_state = read_head_state(repo_root)?;
    let active_branch = match &head_state {
        HeadState::Attached { branch, .. } => Some(branch.clone()),
        HeadState::Detached { .. } => None,
        HeadState::Unborn { branch } => {
            return Err(format!("Branch '{branch}' does not have any commits yet").into());
        }
    };
    let head_hash = ObjectHash::from_hex(read_head(repo_root)?);
    let target_hash = ObjectHash::from_hex(target_hash);

    // Check if already up to date
    if head_hash.to_string() == target_hash.to_string() {
        return Ok(MergeResponse {
            merged: true,
            fast_forward: false,
            commit_hash: None,
            message: "Already up to date.".to_string(),
            has_conflicts: false,
            file_results: vec![],
            strategy: format!("{:?}", strategy).to_lowercase(),
        });
    }

    // Check if target is ancestor of HEAD (already merged)
    if is_ancestor(&store, &target_hash, &head_hash)? {
        return Ok(MergeResponse {
            merged: true,
            fast_forward: false,
            commit_hash: None,
            message: "Already up to date.".to_string(),
            has_conflicts: false,
            file_results: vec![],
            strategy: format!("{:?}", strategy).to_lowercase(),
        });
    }

    // Check for fast-forward: if HEAD is an ancestor of target
    let can_ff = is_ancestor(&store, &head_hash, &target_hash)?;
    if can_ff && !options.no_ff {
        super::reflog::validate_head_reflog(repo_root, active_branch.as_deref())?;
        super::worktree::install_merge(repo_root, head_hash.as_str(), target_hash.as_str())?;
        super::reflog::record_head_move(
            repo_root,
            active_branch.as_deref(),
            head_hash.as_str(),
            target_hash.as_str(),
            "merge",
            &format!("merge {branch}: Fast-forward"),
        )?;

        return Ok(MergeResponse {
            merged: true,
            fast_forward: true,
            commit_hash: Some(target_hash.to_string()),
            message: format!("Fast-forward merge to {}", target_hash.short()),
            has_conflicts: false,
            file_results: vec![],
            strategy: format!("{:?}", strategy).to_lowercase(),
        });
    }

    if options.ff_only {
        return Err("Cannot fast-forward: branches have diverged".into());
    }

    let merge_result = calculate(&store, &head_hash, &target_hash, strategy)?;
    let tree_hash = merge_result.tree.ok_or("Merge failed to produce a tree")?;

    let file_results: Vec<crate::response::FileMergeInfo> = merge_result
        .file_results
        .iter()
        .map(|r| crate::response::FileMergeInfo {
            path: r.path.clone(),
            status: format!("{:?}", r.status).to_lowercase(),
            conflict_count: r.conflicts.len(),
        })
        .collect();

    if merge_result.has_conflicts && strategy == MergeStrategy::Recursive {
        if signing_key.is_some() {
            return Err(
                "Signed merge cannot pause with conflicts; resolve conflicts first and sign the resulting commit"
                    .into(),
            );
        }
        // Publish the complete state with a single directory rename.
        let original = entries(&store, &get_commit_tree(&store, &head_hash)?)?;
        let mut planned = entries(&store, &read_tree(&store, &tree_hash)?)?;

        let mut marked_paths = std::collections::BTreeSet::new();
        if options.markers {
            let base_entries = find_merge_base(&store, &head_hash, &target_hash)?
                .map(|h| get_commit_tree(&store, &h))
                .transpose()?
                .map(|t| entries(&store, &t))
                .transpose()?
                .unwrap_or_default();
            let theirs_entries = entries(&store, &get_commit_tree(&store, &target_hash)?)?;
            marked_paths = write_conflict_markers(
                &store,
                &merge_result.file_results,
                &base_entries,
                &original,
                &theirs_entries,
                &branch,
                &mut planned,
            )?;
        }

        let mut worktree =
            MergeWorktree::plan_with_markers(&original, &planned, true, &marked_paths);
        worktree.prepare(repo_root)?;
        worktree.verify(repo_root, &store)?;

        let metadata = repo_root.join(".lit");
        let staging = tempfile::tempdir_in(&metadata).map_err(|e| e.to_string())?;
        let state = staging.path().join("merge");
        fs::create_dir(&state).map_err(|e| e.to_string())?;
        let conflicts = serde_json::to_vec_pretty(&merge_result.file_results)
            .map_err(|e| format!("Failed to serialize conflicts: {e}"))?;
        super::worktree::replace(&state.join("conflicts.json"), &conflicts)?;
        super::worktree::replace(&state.join("MERGE_HEAD"), target_hash.as_str().as_bytes())?;
        super::worktree::replace(&state.join("ORIG_HEAD"), head_hash.as_str().as_bytes())?;
        if let Some(msg) = &options.message {
            super::worktree::replace(&state.join("MERGE_MSG"), msg.as_bytes())?;
        }
        worktree.save(&state)?;
        super::worktree::replace(&state.join("FORMAT"), b"2")?;
        fs::rename(&state, metadata.join("merge"))
            .map_err(|e| format!("Failed to publish merge state: {e}"))?;
        worktree.resume(repo_root, &store)?;

        let conflict_count: usize = merge_result
            .file_results
            .iter()
            .filter(|r| r.status == FileMergeStatus::Conflict)
            .count();

        let message = if options.markers {
            format!(
                "CONFLICT: Merge of '{}' has {} conflicting file(s) with conflict markers written. Resolve them and run 'lit resolve <file> --manual' or 'lit resolve'.",
                branch, conflict_count
            )
        } else {
            format!(
                "CONFLICT: Merge of '{}' has {} conflicting file(s). Use 'lit resolve' to resolve.",
                branch, conflict_count
            )
        };

        return Ok(MergeResponse {
            merged: false,
            fast_forward: false,
            commit_hash: None,
            message,
            has_conflicts: true,
            file_results,
            strategy: format!("{:?}", strategy).to_lowercase(),
        });
    }

    // Create merge commit.
    let author = std::env::var("USER")
        .or_else(|_| std::env::var("USERNAME"))
        .unwrap_or_else(|_| "Unknown".to_string());
    let commit_message = options
        .message
        .unwrap_or_else(|| format!("Merge branch '{}'", branch));

    let mut commit = Commit::new(
        tree_hash,
        vec![head_hash.clone(), target_hash],
        author,
        commit_message.clone(),
    );
    if let Some(keypair) = signing_key {
        commit.sign(keypair);
    }

    let commit_obj = Object::Commit(commit);
    let commit_hash = store.write(&commit_obj)?;

    super::reflog::validate_head_reflog(repo_root, active_branch.as_deref())?;
    super::worktree::install_merge(repo_root, head_hash.as_str(), commit_hash.as_str())?;
    super::reflog::record_head_move(
        repo_root,
        active_branch.as_deref(),
        head_hash.as_str(),
        commit_hash.as_str(),
        "merge",
        &commit_message,
    )?;

    Ok(MergeResponse {
        merged: true,
        fast_forward: false,
        commit_hash: Some(commit_hash.to_string()),
        message: format!("Merge branch '{}' ({})", branch, commit_hash.short()),
        has_conflicts: false,
        file_results,
        strategy: format!("{:?}", strategy).to_lowercase(),
    })
}

/// For each conflicting file that is a regular, non-binary, non-LFS UTF-8 text file
/// on both sides, generate a marked blob with `<<<<<<<` / `=======` / `>>>>>>>` markers.
pub(super) fn write_conflict_markers(
    store: &ObjectStore,
    file_results: &[crate::core::merge::FileMergeResult],
    base_entries: &HashMap<String, TreeEntry>,
    ours_entries: &HashMap<String, TreeEntry>,
    theirs_entries: &HashMap<String, TreeEntry>,
    theirs_label: &str,
    planned: &mut HashMap<String, TreeEntry>,
) -> Result<std::collections::BTreeSet<String>, LitError> {
    let mut marked_paths = std::collections::BTreeSet::new();
    for result in file_results {
        if result.status != FileMergeStatus::Conflict {
            continue;
        }
        let (Some(ours), Some(theirs)) = (
            ours_entries.get(&result.path),
            theirs_entries.get(&result.path),
        ) else {
            // Skip delete/modify conflicts (leave our side untouched).
            continue;
        };
        let base = base_entries.get(&result.path);
        // Never write markers into symlinks, gitlinks, or non-regular modes.
        if !matches!(ours.mode.as_str(), "100644" | "100755")
            || !matches!(theirs.mode.as_str(), "100644" | "100755")
            || base.is_some_and(|b| !matches!(b.mode.as_str(), "100644" | "100755"))
        {
            continue;
        }
        let Some(ours_text) = read_markable_text(store, &ours.hash)? else {
            continue;
        };
        let Some(theirs_text) = read_markable_text(store, &theirs.hash)? else {
            continue;
        };
        let base_text = match base {
            Some(entry) => match read_markable_text(store, &entry.hash)? {
                Some(t) => t,
                None => continue,
            },
            None => String::new(),
        };

        let marked = render_file_conflict_markers(
            &base_text,
            &ours_text,
            &theirs_text,
            "HEAD",
            theirs_label,
        );
        let blob_hash = store.write(&Object::Blob(Blob::new(marked.into_bytes())))?;
        let mut entry = ours.clone();
        entry.hash = blob_hash;
        planned.insert(result.path.clone(), entry);
        marked_paths.insert(result.path.clone());
    }
    Ok(marked_paths)
}

fn read_markable_text(store: &ObjectStore, hash: &ObjectHash) -> Result<Option<String>, LitError> {
    let Object::Blob(blob) = store.read(hash)? else {
        return Ok(None);
    };
    if super::lfs::LfsPointer::is_pointer(&blob.content) || !is_valid_utf8_text(&blob.content) {
        return Ok(None);
    }
    Ok(String::from_utf8(blob.content).ok())
}

pub(super) fn calculate(
    store: &ObjectStore,
    head: &ObjectHash,
    target: &ObjectHash,
    strategy: MergeStrategy,
) -> Result<MergeResult, LitError> {
    let base = find_merge_base(store, head, target)?
        .map(|hash| get_commit_tree(store, &hash))
        .transpose()?;
    Ok(merge_trees(
        store,
        base.as_ref(),
        &get_commit_tree(store, head)?,
        &get_commit_tree(store, target)?,
        strategy,
    )?)
}

pub(super) fn entries(
    store: &ObjectStore,
    tree: &crate::core::Tree,
) -> Result<HashMap<String, TreeEntry>, LitError> {
    Ok(crate::core::diff::collect_tree_entries(tree, store, "")?
        .into_iter()
        .collect())
}

pub(super) fn read_tree(
    store: &ObjectStore,
    hash: &ObjectHash,
) -> Result<crate::core::Tree, LitError> {
    match store.read(hash)? {
        Object::Tree(tree) => Ok(tree),
        _ => Err(format!("Expected tree object for {hash}").into()),
    }
}

pub(super) fn get_commit_tree(
    store: &ObjectStore,
    commit_hash: &ObjectHash,
) -> Result<crate::core::Tree, LitError> {
    let commit = match store.read(commit_hash)? {
        Object::Commit(c) => c,
        _ => return Err(format!("Expected commit object for {}", commit_hash).into()),
    };
    read_tree(store, &commit.tree)
}
