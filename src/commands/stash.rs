use super::merge::get_commit_tree;
use super::worktree::{force_install_tree, safe_path};
use crate::core::ignore::IgnoreMatcher;
use crate::core::refs::HeadState;
use crate::core::trees::build_tree_from_index;
use crate::core::{find_repo_root, read_head_state, Blob, Object, ObjectHash};
use crate::errors::LitError;
use crate::response::StashResponse;
use crate::storage::{Index, ObjectStore};
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;
use std::fs;
use std::path::Path;
use walkdir::WalkDir;

#[derive(Debug, Clone, Serialize, Deserialize)]
struct StashEntry {
    /// Commit HEAD was pointing to when stash was created
    pub head_commit: String,
    /// Branch name (if on a branch)
    pub branch: Option<String>,
    /// Hash of the tree object representing index state
    pub index_tree: String,
    /// Hash of the tree object representing working tree state
    pub worktree_tree: String,
    /// Message describing the stash
    pub message: String,
    /// Timestamp
    pub timestamp: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct StashList {
    entries: Vec<StashEntry>,
}

impl StashList {
    fn load(repo_root: &Path) -> Result<Self, LitError> {
        let path = repo_root.join(".lit").join("stash");
        if !path.exists() {
            return Ok(StashList {
                entries: Vec::new(),
            });
        }
        let data = fs::read_to_string(&path).map_err(|e| format!("Failed to read stash: {}", e))?;
        serde_json::from_str(&data).map_err(|e| format!("Failed to parse stash: {}", e).into())
    }

    fn save(&self, repo_root: &Path) -> Result<(), LitError> {
        let path = repo_root.join(".lit").join("stash");
        let data = serde_json::to_vec_pretty(self)
            .map_err(|e| format!("Failed to serialize stash: {}", e))?;
        super::worktree::replace(&path, &data)
    }
}

pub fn execute(command: Option<crate::StashCommands>) -> Result<StashResponse, LitError> {
    let repo_root = find_repo_root()?;
    let _guard = if matches!(command, Some(crate::StashCommands::List)) {
        None
    } else {
        Some(super::transaction::lock_writes(&repo_root)?)
    };

    match command {
        None | Some(crate::StashCommands::Push { message: None }) => stash_push(&repo_root, None),
        Some(crate::StashCommands::Push { message }) => stash_push(&repo_root, message),
        Some(crate::StashCommands::Pop) => stash_pop(&repo_root),
        Some(crate::StashCommands::Apply { index }) => stash_apply(&repo_root, index),
        Some(crate::StashCommands::List) => stash_list(&repo_root),
        Some(crate::StashCommands::Drop { index }) => stash_drop(&repo_root, index),
    }
}

fn build_tree_from_working_dir(
    repo_root: &Path,
    store: &ObjectStore,
) -> Result<(ObjectHash, BTreeSet<String>), LitError> {
    let ignore = IgnoreMatcher::load(repo_root).with_default_content_dirs();
    let mut entries = Vec::new();
    let mut paths = BTreeSet::new();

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
            !ignore.should_prune_dir(&rel)
        } else {
            true
        }
    }) {
        let entry = entry.map_err(|e| format!("Failed to walk directory: {}", e))?;
        if entry.depth() == 0 {
            continue;
        }
        let path = entry.path();
        if path.starts_with(repo_root.join(".lit")) {
            continue;
        }
        let rel_path = path
            .strip_prefix(repo_root)
            .map_err(|e| format!("Path error: {}", e))?
            .to_string_lossy()
            .replace('\\', "/");
        if entry.file_type().is_dir() {
            continue;
        }
        if ignore.is_ignored(&rel_path, false) {
            continue;
        }

        let (mode, bytes) = if entry.file_type().is_symlink() {
            #[cfg(unix)]
            {
                use std::os::unix::ffi::OsStrExt;
                (
                    "120000".to_string(),
                    fs::read_link(path)
                        .map_err(|e| format!("Failed to read symlink {}: {e}", path.display()))?
                        .as_os_str()
                        .as_bytes()
                        .to_vec(),
                )
            }
            #[cfg(not(unix))]
            {
                continue;
            }
        } else if entry.file_type().is_file() {
            let meta = fs::metadata(path)
                .map_err(|e| format!("Failed to stat {}: {e}", path.display()))?;
            let mode = super::status::regular_file_mode(&meta).to_string();
            let bytes =
                fs::read(path).map_err(|e| format!("Failed to read {}: {e}", path.display()))?;
            (mode, bytes)
        } else {
            continue;
        };

        let blob_hash = store.write(&Object::Blob(Blob::new(bytes)))?;
        paths.insert(rel_path.clone());
        entries.push((rel_path, blob_hash.to_string(), mode));
    }

    let tree_hash = build_tree_from_index(store, entries)?;
    Ok((tree_hash, paths))
}

fn build_tree_from_index_file(
    repo_root: &Path,
    store: &ObjectStore,
) -> Result<(ObjectHash, BTreeSet<String>), LitError> {
    let index = Index::load(repo_root)?;
    let paths: BTreeSet<String> = index.entries.keys().cloned().collect();
    let tree_hash = build_tree_from_index(
        store,
        index
            .sorted_entries()
            .into_iter()
            .map(|e| (e.path.clone(), e.hash.clone(), e.mode.clone())),
    )?;
    Ok((tree_hash, paths))
}

fn stash_push(repo_root: &Path, message: Option<String>) -> Result<StashResponse, LitError> {
    let store = ObjectStore::new(repo_root);
    let head_state = read_head_state(repo_root)?;
    let (head_commit, branch) = match head_state {
        HeadState::Attached { branch, target } => (target, Some(branch)),
        HeadState::Detached { target } => (target, None),
        HeadState::Unborn { branch } => {
            return Err(format!("Cannot stash on unborn branch '{branch}'").into());
        }
    };

    // Save the current index tree (recursively, preserving modes).
    let (index_tree_hash, index_paths) = build_tree_from_index_file(repo_root, &store)?;

    // Save the current working tree (recursively, preserving modes & symlinks).
    let (worktree_tree_hash, worktree_paths) = build_tree_from_working_dir(repo_root, &store)?;

    let head_obj = ObjectHash::from_hex(head_commit.clone());
    let head_tree_hash = match store.read(&head_obj)? {
        Object::Commit(c) => c.tree,
        _ => return Err("HEAD is not a commit".into()),
    };

    let mut old_tracked = BTreeSet::new();
    old_tracked.extend(index_paths);
    old_tracked.extend(worktree_paths);
    if let Ok(head_tree) = get_commit_tree(&store, &head_obj) {
        if let Ok(entries) = crate::core::diff::collect_tree_entries(&head_tree, &store, "") {
            old_tracked.extend(entries.into_iter().map(|(p, _)| p));
        }
    }

    let msg = message
        .unwrap_or_else(|| format!("WIP on {}", branch.as_deref().unwrap_or("detached HEAD")));

    let entry = StashEntry {
        head_commit: head_commit.clone(),
        branch,
        index_tree: index_tree_hash.to_string(),
        worktree_tree: worktree_tree_hash.to_string(),
        message: msg.clone(),
        timestamp: chrono::Utc::now().timestamp(),
    };

    let mut stash_list = StashList::load(repo_root)?;
    stash_list.entries.push(entry);
    stash_list.save(repo_root)?;

    // Restore working tree and index to HEAD state (removing newly added files).
    force_install_tree(repo_root, &store, &old_tracked, &head_tree_hash)?;

    let index = stash_list.entries.len() - 1;
    Ok(StashResponse::Push {
        index,
        message: format!("Saved working directory and index state: {}", msg),
    })
}

fn stash_pop(repo_root: &Path) -> Result<StashResponse, LitError> {
    let mut stash_list = StashList::load(repo_root)?;

    if stash_list.entries.is_empty() {
        return Err("No stash entries".into());
    }

    let index = stash_list.entries.len() - 1;
    let entry = stash_list.entries[index].clone();

    // Apply FIRST — only drop the stash entry if apply succeeds!
    apply_stash_entry(repo_root, &entry)?;

    stash_list.entries.pop();
    stash_list.save(repo_root)?;

    Ok(StashResponse::Pop {
        index,
        message: format!("Restored stash@{{{}}}: {}", index, entry.message),
    })
}

fn stash_apply(repo_root: &Path, idx: Option<usize>) -> Result<StashResponse, LitError> {
    let stash_list = StashList::load(repo_root)?;

    if stash_list.entries.is_empty() {
        return Err("No stash entries".into());
    }

    let index = idx.unwrap_or(stash_list.entries.len() - 1);

    if index >= stash_list.entries.len() {
        return Err(format!("stash@{{{}}} does not exist", index).into());
    }

    let entry = &stash_list.entries[index];
    apply_stash_entry(repo_root, entry)?;

    Ok(StashResponse::Apply {
        index,
        message: format!("Applied stash@{{{}}}: {}", index, entry.message),
    })
}

fn stash_list(repo_root: &Path) -> Result<StashResponse, LitError> {
    let stash_list = StashList::load(repo_root)?;

    let entries: Vec<crate::response::StashEntryInfo> = stash_list
        .entries
        .iter()
        .enumerate()
        .map(|(i, e)| crate::response::StashEntryInfo {
            index: i,
            message: e.message.clone(),
            branch: e.branch.clone(),
            timestamp: e.timestamp,
        })
        .collect();

    Ok(StashResponse::List { entries })
}

fn stash_drop(repo_root: &Path, idx: Option<usize>) -> Result<StashResponse, LitError> {
    let mut stash_list = StashList::load(repo_root)?;

    if stash_list.entries.is_empty() {
        return Err("No stash entries".into());
    }

    let index = idx.unwrap_or(stash_list.entries.len() - 1);

    if index >= stash_list.entries.len() {
        return Err(format!("stash@{{{}}} does not exist", index).into());
    }

    stash_list.entries.remove(index);
    stash_list.save(repo_root)?;

    Ok(StashResponse::Drop {
        index,
        message: format!("Dropped stash@{{{}}}", index),
    })
}

fn apply_stash_entry(repo_root: &Path, entry: &StashEntry) -> Result<(), LitError> {
    let store = ObjectStore::new(repo_root);
    let worktree_hash = ObjectHash::from_hex(entry.worktree_tree.clone());
    let index_hash = ObjectHash::from_hex(entry.index_tree.clone());

    let Object::Tree(worktree_tree) = store.read(&worktree_hash)? else {
        return Err("Invalid stash: worktree is not a tree".into());
    };
    let Object::Tree(index_tree) = store.read(&index_hash)? else {
        return Err("Invalid stash: index is not a tree".into());
    };

    let wt_entries = crate::core::diff::collect_tree_entries(&worktree_tree, &store, "")?;
    let idx_entries = crate::core::diff::collect_tree_entries(&index_tree, &store, "")?;

    // Collect currently tracked files so vanished files from the pre-stash state are cleaned up.
    let mut old_tracked = BTreeSet::new();
    if let Ok(index) = Index::load(repo_root) {
        old_tracked.extend(index.entries.into_keys());
    }
    if let Ok(head) = crate::core::read_head(repo_root) {
        if let Ok(head_tree) = get_commit_tree(&store, &ObjectHash::from_hex(head)) {
            if let Ok(entries) = crate::core::diff::collect_tree_entries(&head_tree, &store, "") {
                old_tracked.extend(entries.into_iter().map(|(p, _)| p));
            }
        }
    }

    let wt_paths: BTreeSet<&str> = wt_entries.iter().map(|(p, _)| p.as_str()).collect();
    let staging = tempfile::tempdir_in(repo_root.join(".lit")).map_err(|e| e.to_string())?;
    let mut prepared_files = Vec::with_capacity(wt_entries.len());

    for (number, (path, te)) in wt_entries.iter().enumerate() {
        let target = safe_path(repo_root, path)?;
        if target.symlink_metadata().is_ok_and(|m| m.is_dir()) {
            return Err(format!("Cannot replace directory '{path}' with stashed file").into());
        }
        let Object::Blob(blob) = store.read(&te.hash)? else {
            return Err(format!("Expected blob for stashed file '{path}'").into());
        };
        let prepared = staging.path().join(number.to_string());
        super::worktree::materialize(&prepared, &te.mode, &blob.content)?;
        prepared_files.push((target, prepared));
    }

    let mut removed = Vec::new();
    for path in old_tracked {
        if !wt_paths.contains(path.as_str()) {
            let target = safe_path(repo_root, &path)?;
            if target
                .symlink_metadata()
                .is_ok_and(|m| m.is_file() || m.is_symlink())
            {
                fs::remove_file(&target).map_err(|e| e.to_string())?;
                removed.push(target);
            }
        }
    }
    for path in removed {
        super::worktree::remove_empty_parents(repo_root, &path);
    }

    for (target, prepared) in prepared_files {
        if let Some(parent) = target.parent() {
            fs::create_dir_all(parent).map_err(|e| format!("Failed to create directory: {}", e))?;
        }
        fs::rename(prepared, target).map_err(|e| format!("Failed to restore file: {}", e))?;
    }

    let mut index = Index::new();
    for (path, te) in idx_entries {
        index.add(path, te.hash.to_string(), te.mode);
    }
    index.save(repo_root)?;

    Ok(())
}
