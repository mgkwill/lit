use super::merge::get_commit_tree;
use super::worktree::{remove_empty_parents, safe_path};
use crate::core::ignore::IgnoreMatcher;
use crate::core::merge::{is_valid_utf8_text, merge_trees, MergeStrategy};
use crate::core::refs::HeadState;
use crate::core::trees::{build_tree_from_index, collect_tree_entries_with_gitlinks};
use crate::core::{find_repo_root, read_head_state, Blob, Object, ObjectHash, Tree, TreeEntry};
use crate::errors::LitError;
use crate::response::StashResponse;
use crate::storage::index::IndexEntry;
use crate::storage::{Index, ObjectStore};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::io::ErrorKind;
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

pub(crate) const STASH_AAD: &[u8] = b"lit-enc-v2\0stash";

pub(crate) fn decode_stash_bytes(repo_root: &Path, bytes: &[u8]) -> Result<Vec<u8>, LitError> {
    crate::crypto::encryption::require_rotation_complete(repo_root)?;
    let config = crate::crypto::encryption::EncryptionConfig::load(repo_root)?;
    if bytes
        .first()
        .is_some_and(|&b| crate::crypto::encryption::is_encrypted_version_byte(b))
    {
        if !config.enabled {
            return Err("Encrypted stash requires repository encryption".into());
        }
        let manager =
            crate::crypto::encryption::EncryptionManager::for_repository(repo_root, None, false)?;
        manager
            .decrypt_with_aad(bytes, STASH_AAD)
            .map_err(Into::into)
    } else if config.enabled {
        Err("Unencrypted stash in encrypted repository. Run 'lit rotate-key' to encrypt it.".into())
    } else {
        Ok(bytes.to_vec())
    }
}

impl StashList {
    fn load(repo_root: &Path) -> Result<Self, LitError> {
        let path = repo_root.join(".lit").join("stash");
        if !path.exists() {
            return Ok(StashList {
                entries: Vec::new(),
            });
        }
        let _key_guard = crate::crypto::encryption::lock_key_writes(repo_root, false)
            .map_err(|e| format!("Lock encryption key: {e}"))?;
        let raw = fs::read(&path).map_err(|e| format!("Failed to read stash: {}", e))?;
        let data = decode_stash_bytes(repo_root, &raw)?;
        serde_json::from_slice(&data).map_err(|e| format!("Failed to parse stash: {}", e).into())
    }

    fn save(&self, repo_root: &Path) -> Result<(), LitError> {
        let _key_guard = crate::crypto::encryption::lock_key_writes(repo_root, false)
            .map_err(|e| format!("Lock encryption key: {e}"))?;
        crate::crypto::encryption::require_rotation_complete(repo_root)?;
        let path = repo_root.join(".lit").join("stash");
        let plaintext = serde_json::to_vec_pretty(self)
            .map_err(|e| format!("Failed to serialize stash: {}", e))?;
        let config = crate::crypto::encryption::EncryptionConfig::load(repo_root)?;
        let data = if config.enabled {
            let manager = crate::crypto::encryption::EncryptionManager::for_repository(
                repo_root, None, true,
            )?;
            manager.encrypt_with_aad(&plaintext, STASH_AAD)?
        } else {
            plaintext
        };
        super::worktree::replace(&path, &data)?;
        #[cfg(unix)]
        if config.enabled {
            use std::os::unix::fs::PermissionsExt;
            let _ = fs::set_permissions(&path, fs::Permissions::from_mode(0o600));
        }
        Ok(())
    }
}

pub fn execute(command: Option<crate::StashCommands>) -> Result<StashResponse, LitError> {
    let repo_root = find_repo_root()?;
    let _guard = if matches!(command, Some(crate::StashCommands::List)) {
        None
    } else {
        let g = super::transaction::lock_writes(&repo_root)?;
        super::merge::require_inactive(&repo_root)?;
        super::rebase::require_inactive(&repo_root)?;
        super::transaction::require_inactive(&repo_root, "stashing changes")?;
        Some(g)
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

type TrackedMap = BTreeMap<String, (String, String)>;

/// Capture all tracked paths (regardless of `.litignore` / hidden rules!) plus
/// non-ignored untracked files/symlinks into a canonical recursive tree.
fn build_tree_from_working_dir(
    repo_root: &Path,
    store: &ObjectStore,
    tracked_entries: &TrackedMap,
) -> Result<(ObjectHash, TrackedMap), LitError> {
    let mut entries = Vec::new();
    let mut captured = TrackedMap::new();
    let mut handled = BTreeSet::new();

    // 1. Always capture every tracked path even if ignored or hidden.
    for (rel_path, (hash, mode)) in tracked_entries {
        handled.insert(rel_path.clone());
        if mode == "160000" {
            captured.insert(rel_path.clone(), (hash.clone(), mode.clone()));
            entries.push((rel_path.clone(), hash.clone(), mode.clone()));
            continue;
        }
        let full = safe_path(repo_root, rel_path)?;
        match full.symlink_metadata() {
            Ok(meta) if meta.file_type().is_symlink() => {
                #[cfg(unix)]
                {
                    use std::os::unix::ffi::OsStrExt;
                    let bytes = fs::read_link(&full)
                        .map_err(|e| format!("Failed to read symlink {}: {e}", full.display()))?
                        .as_os_str()
                        .as_bytes()
                        .to_vec();
                    let blob_hash = store.write(&Object::Blob(Blob::new(bytes)))?;
                    captured.insert(
                        rel_path.clone(),
                        (blob_hash.to_string(), "120000".to_string()),
                    );
                    entries.push((
                        rel_path.clone(),
                        blob_hash.to_string(),
                        "120000".to_string(),
                    ));
                }
            }
            Ok(meta) if meta.is_file() => {
                let file_mode = super::status::regular_file_mode(&meta).to_string();
                let bytes = fs::read(&full)
                    .map_err(|e| format!("Failed to read {}: {e}", full.display()))?;
                let blob_hash = store.write(&Object::Blob(Blob::new(bytes)))?;
                captured.insert(rel_path.clone(), (blob_hash.to_string(), file_mode.clone()));
                entries.push((rel_path.clone(), blob_hash.to_string(), file_mode));
            }
            Ok(_) => {}
            Err(e) if matches!(e.kind(), ErrorKind::NotFound | ErrorKind::NotADirectory) => {
                // Tracked deletion: omit from worktree_tree so deletion is preserved in stash.
            }
            Err(e) => return Err(format!("Failed to inspect {}: {e}", full.display()).into()),
        }
    }

    // 2. Also capture non-ignored untracked files/symlinks.
    let ignore = IgnoreMatcher::load(repo_root).with_default_content_dirs();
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
        if entry.depth() == 0 || entry.file_type().is_dir() {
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
        if handled.contains(&rel_path) || ignore.is_ignored(&rel_path, false) {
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
        captured.insert(rel_path.clone(), (blob_hash.to_string(), mode.clone()));
        entries.push((rel_path, blob_hash.to_string(), mode));
    }

    let tree_hash = build_tree_from_index(store, entries)?;
    Ok((tree_hash, captured))
}

/// Restore working tree and index to `head_tree_hash`, verifying each displaced live file
/// still matches the bytes/mode captured in `captured_worktree`. Rolls back if a concurrent
/// editor save modified any file during stash capture.
fn restore_head_verified(
    repo_root: &Path,
    store: &ObjectStore,
    old_tracked: &BTreeSet<String>,
    captured_worktree: &TrackedMap,
    head_tree_hash: &ObjectHash,
) -> Result<(), LitError> {
    let Object::Tree(head_tree) = store.read(head_tree_hash)? else {
        return Err("HEAD target is not a tree".into());
    };
    let next: BTreeMap<String, TreeEntry> =
        collect_tree_entries_with_gitlinks(&head_tree, store, "")?
            .into_iter()
            .collect();

    let metadata = repo_root.join(".lit");
    let staging = tempfile::tempdir_in(&metadata).map_err(|e| e.to_string())?;
    let mut new_index = Index::new();
    for (path, entry) in &next {
        new_index.add(path.clone(), entry.hash.to_string(), entry.mode.clone());
    }

    let all_paths: BTreeSet<&String> = old_tracked.iter().chain(next.keys()).collect();
    let mut ops = Vec::new();
    for (number, path) in all_paths.into_iter().enumerate() {
        let cap = captured_worktree.get(path);
        let head_e = next.get(path);
        let is_gitlink = cap.is_some_and(|(_, m)| m == "160000")
            || head_e.is_some_and(|e| e.object_type == "gitlink" || e.mode == "160000");
        if is_gitlink {
            continue;
        }
        if let (Some((ch, cm)), Some(he)) = (cap, head_e) {
            if ch.as_str() == he.hash.as_str() && cm == &he.mode {
                continue;
            }
        }
        let target = safe_path(repo_root, path)?;
        let incoming = if let Some(he) = head_e {
            if target.symlink_metadata().is_ok_and(|m| m.is_dir()) {
                return Err(format!("Cannot replace directory '{path}' with tracked file").into());
            }
            let Object::Blob(blob) = store.read(&he.hash)? else {
                return Err(format!("Expected a blob for {path}").into());
            };
            let prepared = staging.path().join(format!("new-{number}"));
            super::worktree::materialize(&prepared, &he.mode, &blob.content)?;
            Some(prepared)
        } else {
            None
        };
        let backup = cap.map(|(h, m)| {
            (
                staging.path().join(format!("old-{number}")),
                h.clone(),
                m.clone(),
            )
        });
        if backup.is_none() && target.symlink_metadata().is_ok() {
            return Err(
                format!("Path '{path}' appeared concurrently during stash push; aborting").into(),
            );
        }
        ops.push((path.clone(), target, incoming, backup));
    }

    let index_path = metadata.join("index");
    let old_index_bytes = fs::read(&index_path).ok();
    let encoded_index = new_index.encode(repo_root, None)?;

    let mut applied: Vec<(
        &std::path::PathBuf,
        Option<&std::path::PathBuf>,
        Option<&std::path::PathBuf>,
    )> = Vec::new();
    let mut created_dirs = Vec::new();
    let mut removed_parents = Vec::new();
    let result = (|| {
        for (rel_path, target, incoming, backup) in &ops {
            if incoming.is_some() {
                super::worktree::ensure_parent_dirs_nofollow(
                    repo_root,
                    rel_path,
                    &mut created_dirs,
                )?;
            }
            if let Some((bpath, exp_hash, exp_mode)) = backup {
                fs::rename(target, bpath).map_err(|e| e.to_string())?;
                applied.push((target, Some(bpath), None));
                let displaced = super::worktree::working_bytes(bpath, exp_mode).map_err(|_| {
                    format!("Path '{rel_path}' changed concurrently during stash push; aborting")
                })?;
                if Object::Blob(Blob::new(displaced)).hash().as_str() != exp_hash.as_str() {
                    return Err(format!(
                        "Path '{rel_path}' changed concurrently during stash push; aborting"
                    )
                    .into());
                }
                if incoming.is_none() {
                    removed_parents.push(target.clone());
                }
            } else {
                applied.push((target, None, None));
            }
            if let Some(incoming) = incoming {
                fs::hard_link(incoming, target).map_err(|e| e.to_string())?;
                applied.last_mut().expect("recorded stash restore").2 = Some(incoming);
            }
        }
        super::worktree::replace(&index_path, &encoded_index)?;
        Ok::<_, LitError>(())
    })();

    if let Err(err) = result {
        let mut restored = match &old_index_bytes {
            Some(bytes) => super::worktree::replace(&index_path, bytes).is_ok(),
            None => true,
        };
        for (target, backup, installed_from) in applied.into_iter().rev() {
            if let Some(src) = installed_from {
                restored &= super::worktree::remove_if_installed(target, src);
            }
            if let Some(backup) = backup {
                // H5: Never overwrite a target recreated concurrently after displacement.
                if target.symlink_metadata().is_ok() {
                    restored = false;
                } else {
                    restored &= fs::rename(backup, target).is_ok();
                }
            }
        }
        for dir in created_dirs.into_iter().rev() {
            let _ = fs::remove_dir(dir);
        }
        if !restored {
            let recovery = staging.keep();
            return Err(format!(
                "{err}; stash restore backups retained at {}",
                recovery.display()
            )
            .into());
        }
        return Err(err);
    }

    for removed in removed_parents {
        remove_empty_parents(repo_root, &removed);
    }
    Ok(())
}

fn build_tree_from_index_file(
    repo_root: &Path,
    store: &ObjectStore,
) -> Result<(ObjectHash, TrackedMap), LitError> {
    let index = Index::load(repo_root)?;
    let map: TrackedMap = index
        .entries
        .iter()
        .map(|(p, e)| (p.clone(), (e.hash.clone(), e.mode.clone())))
        .collect();
    let tree_hash = build_tree_from_index(
        store,
        index
            .sorted_entries()
            .into_iter()
            .map(|e| (e.path.clone(), e.hash.clone(), e.mode.clone())),
    )?;
    Ok((tree_hash, map))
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

    let head_obj = ObjectHash::from_hex(head_commit.clone());
    let head_tree_hash = match store.read(&head_obj)? {
        Object::Commit(c) => c.tree,
        _ => return Err("HEAD is not a commit".into()),
    };

    let (index_tree_hash, index_map) = build_tree_from_index_file(repo_root, &store)?;

    let mut tracked_entries = index_map.clone();
    if let Ok(head_tree) = get_commit_tree(&store, &head_obj) {
        if let Ok(entries) = collect_tree_entries_with_gitlinks(&head_tree, &store, "") {
            for (p, te) in entries {
                tracked_entries
                    .entry(p)
                    .or_insert_with(|| (te.hash.to_string(), te.mode));
            }
        }
    }

    let (worktree_tree_hash, worktree_map) =
        build_tree_from_working_dir(repo_root, &store, &tracked_entries)?;

    let mut old_tracked: BTreeSet<String> = tracked_entries.into_keys().collect();
    old_tracked.extend(worktree_map.keys().cloned());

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

    // Persist `.lit/stash` BEFORE clearing the working tree so a crash between the two
    // never leaves uncommitted work orphaned with no stash pointer.
    let prev_stash_list = StashList::load(repo_root)?;
    let mut stash_list = prev_stash_list.clone();
    stash_list.entries.push(entry);
    stash_list.save(repo_root)?;

    // Restore working tree and index to HEAD while verifying each displaced file still
    // matches the exact snapshot captured into `worktree_tree` (preventing concurrent-save loss).
    if let Err(err) = restore_head_verified(
        repo_root,
        &store,
        &old_tracked,
        &worktree_map,
        &head_tree_hash,
    ) {
        let _ = prev_stash_list.save(repo_root);
        return Err(err);
    }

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

    // Apply FIRST — only drop the stash entry if apply succeeds cleanly!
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

/// Apply a stash entry using a 3-way delta relative to `entry.head_commit`.
/// Preserves unrelated local edits and unrelated staged additions/modifications.
/// On any conflict, returns an error before modifying any file, index, or stash entry.
fn apply_stash_entry(repo_root: &Path, entry: &StashEntry) -> Result<(), LitError> {
    let store = ObjectStore::new(repo_root);
    let base_tree = get_commit_tree(&store, &ObjectHash::from_hex(entry.head_commit.clone()))?;
    let Object::Tree(worktree_tree) =
        store.read(&ObjectHash::from_hex(entry.worktree_tree.clone()))?
    else {
        return Err("Invalid stash: worktree is not a tree".into());
    };
    let Object::Tree(index_tree) = store.read(&ObjectHash::from_hex(entry.index_tree.clone()))?
    else {
        return Err("Invalid stash: index is not a tree".into());
    };

    let base_map: BTreeMap<String, TreeEntry> =
        collect_tree_entries_with_gitlinks(&base_tree, &store, "")?
            .into_iter()
            .collect();
    let wt_map: BTreeMap<String, TreeEntry> =
        collect_tree_entries_with_gitlinks(&worktree_tree, &store, "")?
            .into_iter()
            .collect();
    let idx_map: BTreeMap<String, TreeEntry> =
        collect_tree_entries_with_gitlinks(&index_tree, &store, "")?
            .into_iter()
            .collect();

    if !base_map.is_empty() && !repo_root.join(".lit").join("index").exists() {
        return Err("Staging index (.lit/index) is missing; refusing to apply stash".into());
    }

    let mut new_index = Index::load(repo_root)?;
    let all_paths: BTreeSet<String> = base_map
        .keys()
        .chain(wt_map.keys())
        .chain(idx_map.keys())
        .cloned()
        .collect();

    enum DiskWrite {
        Write {
            path: String,
            mode: String,
            bytes: Vec<u8>,
            expected_before: Option<(String, Vec<u8>)>,
        },
        Remove {
            path: String,
            expected_before: Option<(String, Vec<u8>)>,
        },
    }

    let mut disk_writes = Vec::new();
    let mut conflicts = Vec::new();

    for path in all_paths {
        let base_e = base_map.get(&path);
        let wt_e = wt_map.get(&path);
        let idx_e = idx_map.get(&path);

        let wt_changed = !same_tree_entry(base_e, wt_e);
        let idx_changed = !same_tree_entry(base_e, idx_e);
        if !wt_changed && !idx_changed {
            // Unchanged by stash: never touch this path or its staged state!
            continue;
        }

        // 1. Plan working-tree delta.
        if wt_changed {
            let is_gitlink = base_e.is_some_and(|e| e.mode == "160000")
                || wt_e.is_some_and(|e| e.mode == "160000");
            if !is_gitlink {
                let target = safe_path(repo_root, &path)?;
                let cur_disk = read_disk_state(&target)?;
                let base_disk = load_entry_state(&store, base_e)?;
                let stash_disk = load_entry_state(&store, wt_e)?;

                if cur_disk == stash_disk {
                    // Already matches stashed version.
                } else if cur_disk == base_disk {
                    match stash_disk {
                        Some((mode, bytes)) => disk_writes.push(DiskWrite::Write {
                            path: path.clone(),
                            mode,
                            bytes,
                            expected_before: cur_disk,
                        }),
                        None => disk_writes.push(DiskWrite::Remove {
                            path: path.clone(),
                            expected_before: cur_disk,
                        }),
                    }
                } else {
                    // Attempt clean 3-way text merge when all three sides are regular UTF-8 text.
                    match try_three_way_stash_file(
                        &store,
                        &path,
                        base_disk.as_ref(),
                        cur_disk.as_ref(),
                        stash_disk.as_ref(),
                    )? {
                        Some((mode, bytes)) => disk_writes.push(DiskWrite::Write {
                            path: path.clone(),
                            mode,
                            bytes,
                            expected_before: cur_disk,
                        }),
                        None => {
                            conflicts.push(format!("{path} (working tree conflict)"));
                            continue;
                        }
                    }
                }
            }
        }

        // 2. Plan index delta (only for paths whose staged state actually changed in the stash).
        if idx_changed {
            let cur_idx = new_index.entries.get(&path).cloned();
            let base_idx = to_index_entry(&path, base_e);
            let stash_idx = to_index_entry(&path, idx_e);

            if cur_idx == stash_idx {
                // Already matches stashed index.
            } else if cur_idx == base_idx {
                match stash_idx {
                    Some(e) => {
                        new_index.entries.insert(path.clone(), e);
                    }
                    None => {
                        new_index.remove(&path);
                    }
                }
            } else {
                conflicts.push(format!("{path} (staged index conflict)"));
            }
        }
    }

    if !conflicts.is_empty() {
        return Err(format!(
            "Cannot apply stash due to conflicts (stash kept): {}",
            conflicts.join(", ")
        )
        .into());
    }

    // Stage all writes before mutating the working tree or index.
    let metadata = repo_root.join(".lit");
    let staging = tempfile::tempdir_in(&metadata).map_err(|e| e.to_string())?;
    let mut staged_ops = Vec::with_capacity(disk_writes.len());
    for (number, op) in disk_writes.into_iter().enumerate() {
        match op {
            DiskWrite::Write {
                path,
                mode,
                bytes,
                expected_before,
            } => {
                let target = safe_path(repo_root, &path)?;
                if target.symlink_metadata().is_ok_and(|m| m.is_dir()) {
                    return Err(
                        format!("Cannot replace directory '{path}' with stashed file").into(),
                    );
                }
                let prepared = staging.path().join(format!("new-{number}"));
                super::worktree::materialize(&prepared, &mode, &bytes)?;
                let backup = expected_before
                    .is_some()
                    .then(|| staging.path().join(format!("old-{number}")));
                staged_ops.push((path, target, Some(prepared), backup, expected_before));
            }
            DiskWrite::Remove {
                path,
                expected_before,
            } => {
                let target = safe_path(repo_root, &path)?;
                let backup = expected_before
                    .is_some()
                    .then(|| staging.path().join(format!("old-{number}")));
                if backup.is_some() {
                    staged_ops.push((path, target, None, backup, expected_before));
                }
            }
        }
    }

    let index_path = metadata.join("index");
    let old_index_bytes = fs::read(&index_path).ok();
    let encoded_index = new_index.encode(repo_root, None)?;

    let mut applied: Vec<(
        &std::path::PathBuf,
        Option<&std::path::PathBuf>,
        Option<&std::path::PathBuf>,
    )> = Vec::new();
    let mut created_dirs = Vec::new();
    let mut removed_parents = Vec::new();
    let result = (|| {
        for (rel_path, target, incoming, backup, cur_expected) in &staged_ops {
            if incoming.is_some() {
                super::worktree::ensure_parent_dirs_nofollow(
                    repo_root,
                    rel_path,
                    &mut created_dirs,
                )?;
            }
            if let Some(bpath) = backup {
                fs::rename(target, bpath).map_err(|e| e.to_string())?;
                applied.push((target, Some(bpath), None));
                let displaced = read_disk_state(bpath)?;
                if displaced != *cur_expected {
                    return Err(format!(
                        "Path '{rel_path}' changed concurrently during stash apply; rolling back (stash kept)"
                    )
                    .into());
                }
                if incoming.is_none() {
                    removed_parents.push(target.clone());
                }
            } else {
                applied.push((target, None, None));
            }
            if let Some(incoming) = incoming {
                fs::hard_link(incoming, target).map_err(|e| e.to_string())?;
                applied.last_mut().expect("recorded stash write").2 = Some(incoming);
            }
        }
        super::worktree::replace(&index_path, &encoded_index)?;
        Ok::<_, LitError>(())
    })();

    if let Err(err) = result {
        let mut restored = match &old_index_bytes {
            Some(bytes) => super::worktree::replace(&index_path, bytes).is_ok(),
            None => true,
        };
        for (target, backup, installed_from) in applied.into_iter().rev() {
            if let Some(src) = installed_from {
                restored &= super::worktree::remove_if_installed(target, src);
            }
            if let Some(backup) = backup {
                // H5: Never overwrite a target recreated concurrently after displacement.
                if target.symlink_metadata().is_ok() {
                    restored = false;
                } else {
                    restored &= fs::rename(backup, target).is_ok();
                }
            }
        }
        for dir in created_dirs.into_iter().rev() {
            let _ = fs::remove_dir(dir);
        }
        if !restored {
            let recovery = staging.keep();
            return Err(format!(
                "{err}; stash worktree backups retained at {}",
                recovery.display()
            )
            .into());
        }
        return Err(err);
    }

    for removed in removed_parents {
        remove_empty_parents(repo_root, &removed);
    }
    Ok(())
}

fn same_tree_entry(a: Option<&TreeEntry>, b: Option<&TreeEntry>) -> bool {
    match (a, b) {
        (Some(a), Some(b)) => a.hash == b.hash && a.mode == b.mode,
        (None, None) => true,
        _ => false,
    }
}

fn to_index_entry(path: &str, entry: Option<&TreeEntry>) -> Option<IndexEntry> {
    entry.map(|e| IndexEntry {
        path: path.to_owned(),
        hash: e.hash.to_string(),
        mode: e.mode.clone(),
    })
}

fn read_disk_state(path: &Path) -> Result<Option<(String, Vec<u8>)>, LitError> {
    match path.symlink_metadata() {
        Ok(meta) if meta.file_type().is_symlink() => {
            #[cfg(unix)]
            {
                use std::os::unix::ffi::OsStrExt;
                let bytes = fs::read_link(path)
                    .map_err(|e| e.to_string())?
                    .as_os_str()
                    .as_bytes()
                    .to_vec();
                Ok(Some(("120000".to_string(), bytes)))
            }
            #[cfg(not(unix))]
            {
                Err("Symlinks are unsupported on this platform".into())
            }
        }
        Ok(meta) if meta.is_file() => {
            let mode = super::status::regular_file_mode(&meta).to_string();
            let bytes = fs::read(path).map_err(|e| e.to_string())?;
            Ok(Some((mode, bytes)))
        }
        Ok(_) => Err(format!("Path '{}' is not a regular file or symlink", path.display()).into()),
        Err(e) if e.kind() == ErrorKind::NotFound => Ok(None),
        Err(e) => Err(e.to_string().into()),
    }
}

fn load_entry_state(
    store: &ObjectStore,
    entry: Option<&TreeEntry>,
) -> Result<Option<(String, Vec<u8>)>, LitError> {
    let Some(entry) = entry else {
        return Ok(None);
    };
    let Object::Blob(blob) = store.read(&entry.hash)? else {
        return Err(format!("Expected blob object for {}", entry.hash).into());
    };
    Ok(Some((entry.mode.clone(), blob.content)))
}

fn try_three_way_stash_file(
    store: &ObjectStore,
    path: &str,
    base: Option<&(String, Vec<u8>)>,
    ours: Option<&(String, Vec<u8>)>,
    theirs: Option<&(String, Vec<u8>)>,
) -> Result<Option<(String, Vec<u8>)>, LitError> {
    let (Some((bm, bb)), Some((om, ob)), Some((tm, tb))) = (base, ours, theirs) else {
        return Ok(None);
    };
    if !matches!(bm.as_str(), "100644" | "100755")
        || !matches!(om.as_str(), "100644" | "100755")
        || !matches!(tm.as_str(), "100644" | "100755")
    {
        return Ok(None);
    }
    if !is_valid_utf8_text(bb) || !is_valid_utf8_text(ob) || !is_valid_utf8_text(tb) {
        return Ok(None);
    }
    let bh = store.write(&Object::Blob(Blob::new(bb.clone())))?;
    let oh = store.write(&Object::Blob(Blob::new(ob.clone())))?;
    let th = store.write(&Object::Blob(Blob::new(tb.clone())))?;
    let mut bt = Tree::new();
    bt.add_entry(bm.clone(), path.to_string(), bh, "blob".into());
    let mut ot = Tree::new();
    ot.add_entry(om.clone(), path.to_string(), oh, "blob".into());
    let mut tt = Tree::new();
    tt.add_entry(tm.clone(), path.to_string(), th, "blob".into());

    let res = merge_trees(store, Some(&bt), &ot, &tt, MergeStrategy::Recursive)?;
    if res.has_conflicts {
        return Ok(None);
    }
    let Some(merged_tree_hash) = res.tree else {
        return Ok(None);
    };
    let Object::Tree(merged_tree) = store.read(&merged_tree_hash)? else {
        return Ok(None);
    };
    let merged_entries = collect_tree_entries_with_gitlinks(&merged_tree, store, "")?;
    let Some((_, merged_entry)) = merged_entries.into_iter().find(|(p, _)| p == path) else {
        return Ok(None);
    };
    let Object::Blob(blob) = store.read(&merged_entry.hash)? else {
        return Ok(None);
    };
    Ok(Some((merged_entry.mode.clone(), blob.content)))
}
