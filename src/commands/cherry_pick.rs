use super::merge::{entries as tree_entries, get_commit_tree, read_tree};
use super::worktree::{transition_tree, RefPublication};
use crate::core::merge::{merge_trees, FileMergeStatus, MergeStrategy};
use crate::core::refs::HeadState;
use crate::core::revparse::resolve_commit;
use crate::core::{find_repo_root, read_head_state, Commit, Object, ObjectHash};
use crate::errors::LitError;
use crate::response::CherryPickResponse;
use crate::storage::ObjectStore;
use std::collections::BTreeSet;

pub fn execute(target: String) -> Result<CherryPickResponse, LitError> {
    let repo_root = find_repo_root()?;
    let _guard = super::transaction::lock_writes(&repo_root)?;
    super::merge::require_inactive(&repo_root)?;
    super::rebase::require_inactive(&repo_root)?;
    let store = ObjectStore::new(&repo_root);

    let commit_hash = resolve_commit(&repo_root, &target)?;
    let commit = match store.read(&commit_hash)? {
        Object::Commit(c) => c,
        _ => return Err(format!("'{}' is not a commit", target).into()),
    };

    let parent_hash = commit
        .parents
        .first()
        .ok_or("Cannot cherry-pick a root commit")?;
    let parent_tree = get_commit_tree(&store, parent_hash)?;

    let head_state = read_head_state(&repo_root)?;
    let (active_branch, head_hash) = match &head_state {
        HeadState::Attached { branch, target } => {
            (Some(branch.as_str()), ObjectHash::from_hex(target.clone()))
        }
        HeadState::Detached { target } => {
            super::transaction::require_inactive(&repo_root, "cherry-picking on a detached HEAD")?;
            (None, ObjectHash::from_hex(target.clone()))
        }
        HeadState::Unborn { branch } => {
            return Err(format!("Branch '{branch}' does not have any commits yet").into());
        }
    };

    super::reflog::validate_head_reflog(&repo_root, active_branch)?;

    let head_commit = match store.read(&head_hash)? {
        Object::Commit(c) => c,
        _ => return Err("HEAD is not a commit".into()),
    };
    let head_tree = read_tree(&store, &head_commit.tree)?;
    let commit_tree = read_tree(&store, &commit.tree)?;

    let merge_result = merge_trees(
        &store,
        Some(&parent_tree),
        &head_tree,
        &commit_tree,
        MergeStrategy::Recursive,
    )?;

    if merge_result.has_conflicts {
        let conflicts: Vec<String> = merge_result
            .file_results
            .iter()
            .filter(|r| r.status == FileMergeStatus::Conflict)
            .map(|r| r.path.clone())
            .collect();
        return Err(format!(
            "Cherry-pick of {} conflicted in: {}",
            commit_hash.short(),
            conflicts.join(", ")
        )
        .into());
    }

    let new_tree_hash = merge_result
        .tree
        .ok_or("Cherry-pick merge failed to produce a tree")?;

    let old_entries = tree_entries(&store, &head_tree)?;
    let new_entries = tree_entries(&store, &read_tree(&store, &new_tree_hash)?)?;
    let changed_files = count_changed_paths(&old_entries, &new_entries);

    let author = std::env::var("USER")
        .or_else(|_| std::env::var("USERNAME"))
        .unwrap_or_else(|_| "Unknown".to_string());

    let new_commit = Commit::new(
        new_tree_hash.clone(),
        vec![head_hash.clone()],
        author,
        commit.message.clone(),
    );
    let new_hash = store.write(&Object::Commit(new_commit))?;

    let publication = match active_branch {
        Some(branch) => RefPublication::Branch {
            name: branch,
            hash: new_hash.as_str(),
        },
        None => RefPublication::Detached {
            hash: new_hash.as_str(),
        },
    };
    transition_tree(
        &repo_root,
        &store,
        &head_commit.tree,
        &new_tree_hash,
        publication,
    )?;

    super::reflog::record_head_move(
        &repo_root,
        active_branch,
        head_hash.as_str(),
        new_hash.as_str(),
        "cherry-pick",
        &commit.message,
    )?;

    Ok(CherryPickResponse {
        source_commit: commit_hash.short(),
        new_commit: new_hash.short(),
        files_changed: changed_files,
        message: format!(
            "Cherry-picked {} as {}",
            commit_hash.short(),
            new_hash.short()
        ),
    })
}

fn count_changed_paths(
    old: &std::collections::HashMap<String, crate::core::TreeEntry>,
    new: &std::collections::HashMap<String, crate::core::TreeEntry>,
) -> usize {
    let all: BTreeSet<&String> = old.keys().chain(new.keys()).collect();
    all.into_iter()
        .filter(|path| match (old.get(*path), new.get(*path)) {
            (Some(a), Some(b)) => a.hash != b.hash || a.mode != b.mode,
            (None, None) => false,
            _ => true,
        })
        .count()
}
