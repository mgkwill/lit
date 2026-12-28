use super::merge::get_commit_tree;
use super::worktree::force_install_tree;
use crate::core::refs::HeadState;
use crate::core::revparse::resolve_commit;
use crate::core::{
    find_repo_root, read_head_state, set_head_detached, write_ref, Object, ObjectHash,
};
use crate::errors::LitError;
use crate::response::ResetResponse;
use crate::storage::{Index, ObjectStore};
use std::collections::BTreeSet;
use std::path::Path;

pub fn execute(target: String, soft: bool, hard: bool) -> Result<ResetResponse, LitError> {
    let repo_root = find_repo_root()?;
    let _guard = super::transaction::lock_writes(&repo_root)?;
    super::merge::require_inactive(&repo_root)?;
    super::rebase::require_inactive(&repo_root)?;
    let store = ObjectStore::new(&repo_root);

    let commit_hash = ObjectHash::from_hex(execute_resolve(&repo_root, &target)?);
    let commit = match store.read(&commit_hash)? {
        Object::Commit(c) => c,
        _ => return Err(format!("'{}' is not a commit", target).into()),
    };

    let head_state = read_head_state(&repo_root)?;
    let (active_branch, old_head) = match &head_state {
        HeadState::Attached { branch, target } => (Some(branch.as_str()), target.clone()),
        HeadState::Detached { target } => {
            super::transaction::require_inactive(&repo_root, "resetting on a detached HEAD")?;
            (None, target.clone())
        }
        HeadState::Unborn { branch } => {
            return Err(format!("Branch '{branch}' does not have any commits yet").into());
        }
    };

    if soft && hard {
        return Err(LitError::with_code(
            crate::errors::ErrorCode::InvalidInput,
            "Cannot combine --soft and --hard",
        ));
    }
    let mode = if soft {
        "soft"
    } else if hard {
        "hard"
    } else {
        "mixed"
    };

    super::reflog::validate_head_reflog(&repo_root, active_branch)?;

    // Collect tracked paths BEFORE resetting index/HEAD so --hard removes newly added files.
    let mut old_tracked = BTreeSet::new();
    if mode == "hard" {
        if repo_root.join(".lit").join("index").exists() {
            let index = Index::load(&repo_root)?;
            old_tracked.extend(index.entries.into_keys());
        }
        let old_tree = get_commit_tree(&store, &ObjectHash::from_hex(old_head.clone()))?;
        let entries =
            crate::core::trees::collect_tree_entries_with_gitlinks(&old_tree, &store, "")?;
        old_tracked.extend(entries.into_iter().map(|(p, _)| p));
    }

    if mode == "hard" {
        // Reconcile working tree & index BEFORE moving HEAD/branch so a directory collision
        // never leaves HEAD advanced with the old index.
        force_install_tree(&repo_root, &store, &old_tracked, &commit.tree)?;
    }

    // For --mixed, validate & build the new index BEFORE moving HEAD so a corrupt target tree
    // never leaves HEAD moved with a stale index.
    let mixed_index = if mode == "mixed" {
        Some(build_index_from_tree(&store, &commit.tree)?)
    } else {
        None
    };

    // Move HEAD (and active branch ref if attached).
    match active_branch {
        Some(branch) => write_ref(&repo_root, &format!("heads/{branch}"), commit_hash.as_str())?,
        None => set_head_detached(&repo_root, commit_hash.as_str())?,
    }

    if let Some(index) = mixed_index {
        index.save(&repo_root)?;
    }

    super::reflog::record_head_move(
        &repo_root,
        active_branch,
        &old_head,
        commit_hash.as_str(),
        "reset",
        &format!("reset --{mode}: moving to {}", commit_hash.short()),
    )?;

    Ok(ResetResponse {
        target: commit_hash.short(),
        mode: mode.to_string(),
        message: format!("HEAD is now at {} {}", commit_hash.short(), commit.message),
    })
}

pub fn execute_resolve(repo_root: &Path, target: &str) -> Result<String, LitError> {
    Ok(resolve_commit(repo_root, target)?.to_string())
}

fn build_index_from_tree(store: &ObjectStore, tree_hash: &ObjectHash) -> Result<Index, LitError> {
    let tree = match store.read(tree_hash)? {
        Object::Tree(t) => t,
        _ => return Err("Not a tree".into()),
    };

    let entries = crate::core::trees::collect_tree_entries_with_gitlinks(&tree, store, "")?;
    let mut index = Index::new();
    for (path, entry) in entries {
        index.add(path, entry.hash.to_string(), entry.mode);
    }
    Ok(index)
}
