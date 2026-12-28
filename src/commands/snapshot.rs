use crate::core::ignore::IgnoreMatcher;
use crate::core::refs::{write_ref_cas_locked, ExpectedRef, HeadState};
use crate::core::trees::build_tree_from_index;
use crate::core::{
    find_repo_root, read_head_state, set_head_detached, Blob, Commit, Object, ObjectHash,
};
use crate::response::SnapshotResponse;
use crate::storage::{Index, ObjectStore};
use std::fs;
use std::path::Path;
use walkdir::WalkDir;

pub fn execute(
    message: String,
    author: Option<String>,
    metadata: Option<serde_json::Value>,
) -> Result<SnapshotResponse, crate::errors::LitError> {
    let repo_root = find_repo_root()?;
    let _guard = super::transaction::lock_writes(&repo_root)?;
    execute_locked(&repo_root, message, author, metadata)
}

pub(super) fn execute_locked(
    repo_root: &Path,
    message: String,
    author: Option<String>,
    metadata: Option<serde_json::Value>,
) -> Result<SnapshotResponse, crate::errors::LitError> {
    super::merge::require_inactive(repo_root)?;
    super::rebase::require_inactive(repo_root)?;
    let store = ObjectStore::new(repo_root);
    let mut index = Index::load(repo_root)?;

    let head_state = read_head_state(repo_root)?;
    if matches!(head_state, HeadState::Detached { .. }) {
        super::transaction::require_inactive(repo_root, "snapshotting on a detached HEAD")?;
    }

    // Stage all non-ignored files/symlinks and remove deleted tracked files (preserving 160000 gitlinks).
    let files_added = reconcile_working_tree(repo_root, &store, &mut index)?;

    if index.entries.is_empty() && matches!(head_state, HeadState::Unborn { .. }) {
        return Err("Nothing to snapshot (no files in working directory)".into());
    }

    // Get author
    let author_name = if let Some(a) = author {
        a
    } else {
        std::env::var("USER")
            .or_else(|_| std::env::var("USERNAME"))
            .unwrap_or_else(|_| "Unknown".to_string())
    };

    // Build canonical recursive tree from index
    let tree_hash = build_tree_from_index(
        &store,
        index
            .sorted_entries()
            .into_iter()
            .map(|e| (e.path.clone(), e.hash.clone(), e.mode.clone())),
    )?;

    let (parents, old_hash, branch_opt) = match &head_state {
        HeadState::Unborn { branch } => (vec![], super::reflog::ZERO_HASH, Some(branch.as_str())),
        HeadState::Attached { branch, target } => (
            vec![ObjectHash::from_hex(target.clone())],
            target.as_str(),
            Some(branch.as_str()),
        ),
        HeadState::Detached { target } => (
            vec![ObjectHash::from_hex(target.clone())],
            target.as_str(),
            None,
        ),
    };
    for parent in &parents {
        match store.read_verified(parent)? {
            Object::Commit(_) => {}
            _ => return Err(format!("HEAD parent '{}' is not a commit object", parent).into()),
        }
    }
    super::reflog::validate_head_reflog(repo_root, branch_opt)?;
    let parent_str = parents.first().map(|p| p.to_string());

    // Create commit object with optional metadata
    let mut commit = Commit::new(
        tree_hash.clone(),
        parents,
        author_name.clone(),
        message.clone(),
    );
    commit.metadata = metadata;

    let timestamp = commit.timestamp;
    let commit_object = Object::Commit(commit);
    let commit_hash = store.write(&commit_object)?;

    match &head_state {
        HeadState::Unborn { branch } => {
            write_ref_cas_locked(
                repo_root,
                &format!("heads/{branch}"),
                ExpectedRef::Absent,
                commit_hash.as_str(),
            )?;
        }
        HeadState::Attached { branch, target } => {
            write_ref_cas_locked(
                repo_root,
                &format!("heads/{branch}"),
                ExpectedRef::Exact(target.clone()),
                commit_hash.as_str(),
            )?;
        }
        HeadState::Detached { .. } => {
            set_head_detached(repo_root, commit_hash.as_str())?;
        }
    }

    super::reflog::record_head_move(
        repo_root,
        branch_opt,
        old_hash,
        commit_hash.as_str(),
        "snapshot",
        &message,
    )?;
    // Persist the updated index only after all validations and commit publication succeed.
    index.save(repo_root)?;

    Ok(SnapshotResponse {
        hash: commit_hash.to_string(),
        short_hash: commit_hash.short().to_string(),
        tree: tree_hash.to_string(),
        parent: parent_str,
        author: author_name,
        message,
        timestamp,
        files_added,
    })
}

/// Reconcile `index` with the working tree for `snapshot`:
/// - Removes tracked entries whose path no longer exists on disk (decided by `symlink_metadata`,
///   so ignored tracked files still present on disk are preserved).
/// - Stages new/modified regular files and symlinks (`120000`) while ignoring `.litignore`/default dirs.
/// - Skips recursing into `160000` gitlink directories.
pub(super) fn reconcile_working_tree(
    repo_root: &Path,
    store: &ObjectStore,
    index: &mut Index,
) -> Result<usize, crate::errors::LitError> {
    let gitlink_paths: std::collections::HashSet<String> = index
        .entries
        .iter()
        .filter(|(_, e)| e.mode == "160000")
        .map(|(p, _)| p.clone())
        .collect();

    // Remove tracked entries that were deleted from disk.
    let to_remove: Vec<String> = index
        .entries
        .iter()
        .filter(|(rel, e)| e.mode != "160000" && {
            let full = repo_root.join(rel);
            matches!(fs::symlink_metadata(&full), Err(err) if err.kind() == std::io::ErrorKind::NotFound)
        })
        .map(|(rel, _)| rel.clone())
        .collect();
    for rel in to_remove {
        index.remove(&rel);
    }

    let ignore = IgnoreMatcher::load(repo_root).with_default_content_dirs();
    let mut count = 0usize;
    for entry in WalkDir::new(repo_root).into_iter().filter_entry(|e| {
        if e.depth() == 0 {
            return true;
        }
        let rel = e
            .path()
            .strip_prefix(repo_root)
            .unwrap_or(e.path())
            .to_string_lossy()
            .replace('\\', "/");
        if e.file_type().is_dir() {
            if gitlink_paths.contains(&rel) {
                return false;
            }
            !ignore.should_prune_dir(&rel)
        } else {
            true
        }
    }) {
        let entry = entry.map_err(|e| format!("Failed to read directory: {}", e))?;
        let path = entry.path();
        if path.starts_with(repo_root.join(".lit")) {
            continue;
        }
        let rel_path = path
            .strip_prefix(repo_root)
            .map_err(|e| format!("Path error: {}", e))?
            .to_string_lossy()
            .replace('\\', "/");
        if gitlink_paths.contains(&rel_path) || ignore.is_ignored(&rel_path, false) {
            continue;
        }
        let ft = entry.file_type();
        if ft.is_symlink() {
            #[cfg(unix)]
            {
                use std::os::unix::ffi::OsStrExt;
                let target = fs::read_link(path)
                    .map_err(|e| format!("Failed to read symlink {}: {}", path.display(), e))?;
                let hash = store.write(&Object::Blob(Blob::new(
                    target.as_os_str().as_bytes().to_vec(),
                )))?;
                index.add(rel_path, hash.to_string(), "120000".to_string());
                count += 1;
            }
        } else if ft.is_file() {
            let content =
                fs::read(path).map_err(|e| format!("Failed to read {}: {}", path.display(), e))?;
            let blob = Blob::new(content);
            let hash = store.write(&Object::Blob(blob))?;
            let metadata = fs::symlink_metadata(path).map_err(|e| e.to_string())?;
            let mode = crate::commands::status::regular_file_mode(&metadata);
            index.add(rel_path, hash.to_string(), mode.to_string());
            count += 1;
        }
    }
    Ok(count)
}
