use crate::config::LitConfig;
use crate::core::diff::{diff_blobs, diff_trees, DiffStat, FileDiff, FileStatus};
use crate::core::{find_repo_root, Blob, Object, ObjectHash};
use crate::crypto::encryption::require_rotation_complete;
use crate::response::DiffResponse;
use crate::storage::binary_index::{file_stat, with_configured_pool, StatCache, StatCacheEntry};
use crate::storage::index::IndexEntry;
use crate::storage::{Index, ObjectStore};
use rayon::prelude::*;
use std::collections::HashMap;
use std::fs;
use std::io::ErrorKind;

/// Execute the diff command
///
/// Modes:
///   - No args: working tree vs index (unstaged changes)
///   - --staged: index vs HEAD (staged changes)
///   - Two refs: commit-to-commit or branch-to-branch
pub fn execute(
    staged: bool,
    stat: bool,
    word_diff: bool,
    ref1: Option<String>,
    ref2: Option<String>,
) -> Result<DiffResponse, crate::errors::LitError> {
    let repo_root = find_repo_root()?;
    let store = ObjectStore::new(&repo_root);

    let file_diffs = if let Some(r1) = ref1 {
        let r2 = ref2.unwrap_or_else(|| "HEAD".to_string());
        diff_refs(&repo_root, &store, &r1, &r2)?
    } else if staged {
        diff_staged(&repo_root, &store)?
    } else {
        diff_working(&repo_root, &store)?
    };

    let stats: Vec<DiffStat> = file_diffs
        .iter()
        .map(|d| DiffStat {
            path: d.path.clone(),
            additions: d.additions,
            deletions: d.deletions,
            status: d.status,
        })
        .collect();

    let total_additions: usize = stats.iter().map(|s| s.additions).sum();
    let total_deletions: usize = stats.iter().map(|s| s.deletions).sum();
    let files_changed = file_diffs.len();

    Ok(DiffResponse {
        files: file_diffs,
        stats,
        stat_only: stat,
        word_diff,
        files_changed,
        total_additions,
        total_deletions,
    })
}

fn mode_only_diff(path: &str, hash: &str) -> FileDiff {
    FileDiff {
        path: path.to_string(),
        status: FileStatus::Modified,
        hunks: vec![],
        old_hash: Some(hash.to_string()),
        new_hash: None,
        is_binary: false,
        additions: 0,
        deletions: 0,
    }
}

fn stat_mode_changed(stat: &crate::storage::binary_index::FileStat, indexed: &str) -> bool {
    cfg!(unix) && matches!(indexed, "100644" | "100755") && stat.mode != indexed
}

/// Diff working tree against index (unstaged changes) using stat cache + parallel I/O.
fn diff_working(
    repo_root: &std::path::Path,
    store: &ObjectStore,
) -> Result<Vec<FileDiff>, crate::errors::LitError> {
    // Always enforce key-rotation completeness even when `.lit/index` is absent.
    require_rotation_complete(repo_root)?;
    let config = LitConfig::load(Some(repo_root));
    let index_path = repo_root.join(".lit").join("index");
    let (index, index_digest) = match fs::read(&index_path) {
        Ok(raw) => {
            let digest = StatCache::digest_index_bytes(&raw);
            let idx = Index::decode(repo_root, &raw, None)?;
            (idx, Some(digest))
        }
        Err(e) if e.kind() == ErrorKind::NotFound => (Index::new(), None),
        Err(e) => return Err(format!("Failed to read index: {e}").into()),
    };

    // Capture the racy observation boundary BEFORE scanning any file on disk.
    let scan_started_sec = StatCache::observe_now_sec();

    let loaded_cache = index_digest
        .as_ref()
        .and_then(|digest| StatCache::load(repo_root, digest));
    let cache_was_present = loaded_cache.is_some();
    let cache_ref = loaded_cache.as_ref();

    let entries: Vec<(&String, &IndexEntry)> = index.entries.iter().collect();
    let inspect = |&(path, entry): &(&String, &IndexEntry)| -> Result<
        (Option<FileDiff>, Option<StatCacheEntry>),
        crate::errors::LitError,
    > {
        let file_path = repo_root.join(path);

        if entry.mode == "160000" {
            return Ok((None, None));
        }
        if entry.mode == "120000" {
            let stat = match file_stat(&file_path) {
                Ok(stat) => stat,
                Err(e) if matches!(e.kind(), ErrorKind::NotFound | ErrorKind::NotADirectory) => {
                    let old_content = read_blob_by_hash_str(store, &entry.hash)?;
                    return Ok((
                        Some(diff_blobs(
                            path,
                            Some(&old_content),
                            None,
                            Some(entry.hash.clone()),
                            None,
                        )),
                        None,
                    ));
                }
                Err(e) => return Err(format!("Failed to inspect {path}: {e}").into()),
            };
            let old_content = read_blob_by_hash_str(store, &entry.hash)?;
            if stat.is_symlink {
                let bytes = super::worktree::working_bytes(&file_path, "120000")
                    .map_err(|e| format!("Failed to read symlink {path}: {e}"))?;
                return if bytes != old_content {
                    Ok((
                        Some(diff_blobs(
                            path,
                            Some(&old_content),
                            Some(&bytes),
                            Some(entry.hash.clone()),
                            None,
                        )),
                        None,
                    ))
                } else {
                    Ok((None, None))
                };
            }
            // Tracked symlink replaced with a regular file (or other entry type): report Modified.
            let meta = fs::symlink_metadata(&file_path)
                .map_err(|e| format!("Failed to inspect {path}: {e}"))?;
            if meta.file_type().is_file() {
                let bytes =
                    fs::read(&file_path).map_err(|e| format!("Failed to read {path}: {e}"))?;
                return Ok((
                    Some(diff_blobs(
                        path,
                        Some(&old_content),
                        Some(&bytes),
                        Some(entry.hash.clone()),
                        None,
                    )),
                    None,
                ));
            }
            return Ok((Some(mode_only_diff(path, &entry.hash)), None));
        }

        let stat = match file_stat(&file_path) {
            Ok(stat) => stat,
            Err(e) if matches!(e.kind(), ErrorKind::NotFound | ErrorKind::NotADirectory) => {
                let old_content = read_blob_by_hash_str(store, &entry.hash)?;
                return Ok((
                    Some(diff_blobs(
                        path,
                        Some(&old_content),
                        None,
                        Some(entry.hash.clone()),
                        None,
                    )),
                    None,
                ));
            }
            Err(e) => return Err(format!("Failed to inspect {path}: {e}").into()),
        };

        if !stat.is_symlink {
            if let Some(cached_hash) = cache_ref.and_then(|c| c.lookup_hash(path, &stat)) {
                if cached_hash == entry.hash {
                    if stat_mode_changed(&stat, &entry.mode) {
                        return Ok((Some(mode_only_diff(path, &entry.hash)), None));
                    }
                    return Ok((None, None));
                }
            }
            let meta = fs::symlink_metadata(&file_path)
                .map_err(|e| format!("Failed to inspect {path}: {e}"))?;
            if !meta.file_type().is_file() {
                let old_content = read_blob_by_hash_str(store, &entry.hash)?;
                return Ok((
                    Some(diff_blobs(
                        path,
                        Some(&old_content),
                        None,
                        Some(entry.hash.clone()),
                        None,
                    )),
                    None,
                ));
            }
            let current_content =
                fs::read(&file_path).map_err(|e| format!("Failed to read {path}: {e}"))?;
            let post_stat = file_stat(&file_path).ok();
            let current_hash = Object::Blob(Blob::new(current_content.clone()))
                .hash()
                .as_str()
                .to_owned();
            let cache_entry = post_stat.filter(|post| *post == stat).map(|_| {
                StatCacheEntry::from_stat(
                    path.clone(),
                    current_hash.clone(),
                    &stat,
                    scan_started_sec,
                )
            });
            if current_hash == entry.hash {
                if stat_mode_changed(&stat, &entry.mode) {
                    return Ok((Some(mode_only_diff(path, &entry.hash)), cache_entry));
                }
                return Ok((None, cache_entry));
            }
            let old_content = read_blob_by_hash_str(store, &entry.hash)?;
            return Ok((
                Some(diff_blobs(
                    path,
                    Some(&old_content),
                    Some(&current_content),
                    Some(entry.hash.clone()),
                    None,
                )),
                cache_entry,
            ));
        }

        // Regular tracked file replaced with a symlink.
        let current = super::worktree::working_bytes(&file_path, "120000").ok();
        let old_content = read_blob_by_hash_str(store, &entry.hash)?;
        Ok((
            Some(diff_blobs(
                path,
                Some(&old_content),
                current.as_deref(),
                Some(entry.hash.clone()),
                None,
            )),
            None,
        ))
    };

    let results = with_configured_pool(&config.performance, |parallel| {
        if parallel {
            entries
                .par_iter()
                .map(inspect)
                .collect::<Result<Vec<_>, _>>()
        } else {
            entries.iter().map(inspect).collect::<Result<Vec<_>, _>>()
        }
    })?;

    let mut diffs = Vec::new();
    let mut cache_updates = Vec::new();
    for (diff, update) in results {
        if let Some(d) = diff {
            diffs.push(d);
        }
        if let Some(entry) = update {
            cache_updates.push(entry);
        }
    }

    if let Some(digest) = index_digest {
        let needs_prune = loaded_cache
            .as_ref()
            .is_some_and(|c| c.entries.keys().any(|k| !index.entries.contains_key(k)));
        if !cache_was_present || !cache_updates.is_empty() || needs_prune {
            let mut next_cache = loaded_cache.unwrap_or_else(|| StatCache::new(digest));
            next_cache
                .entries
                .retain(|k, _| index.entries.contains_key(k));
            for entry in cache_updates {
                next_cache.entries.insert(entry.path.clone(), entry);
            }
            next_cache.save_best_effort(repo_root);
        }
    }

    diffs.sort_by(|a, b| a.path.cmp(&b.path));
    Ok(diffs)
}

/// Diff index (staged changes) against HEAD
fn diff_staged(
    repo_root: &std::path::Path,
    store: &ObjectStore,
) -> Result<Vec<FileDiff>, crate::errors::LitError> {
    let config = LitConfig::load(Some(repo_root));
    let index = Index::load(repo_root)?;

    // Get HEAD tree entries; only unborn HEAD maps to an empty tree.
    let head_files = get_head_tree_entries(repo_root, store)?;

    let entries: Vec<(&String, &IndexEntry)> = index.entries.iter().collect();
    let inspect = |&(path, entry): &(&String, &IndexEntry)| -> Result<
        Option<FileDiff>,
        crate::errors::LitError,
    > {
        if let Some(old_entry) = head_files.get(path) {
            let old_hash_str = old_entry.hash.to_string();
            if entry.mode == "160000" || old_entry.mode == "160000" {
                if entry.hash != old_hash_str || entry.mode != old_entry.mode {
                    return Ok(Some(FileDiff {
                        path: path.clone(),
                        status: FileStatus::Modified,
                        hunks: vec![],
                        old_hash: Some(old_hash_str),
                        new_hash: Some(entry.hash.clone()),
                        is_binary: true,
                        additions: 0,
                        deletions: 0,
                    }));
                }
                return Ok(None);
            }
            if entry.hash != old_hash_str {
                let old_content = read_blob_by_hash_str(store, &old_hash_str)?;
                let new_content = read_blob_by_hash_str(store, &entry.hash)?;
                Ok(Some(diff_blobs(
                    path,
                    Some(&old_content),
                    Some(&new_content),
                    Some(old_hash_str),
                    Some(entry.hash.clone()),
                )))
            } else if entry.mode != old_entry.mode {
                Ok(Some(mode_only_diff(path, &entry.hash)))
            } else {
                Ok(None)
            }
        } else if entry.mode == "160000" {
            Ok(Some(FileDiff {
                path: path.clone(),
                status: FileStatus::Added,
                hunks: vec![],
                old_hash: None,
                new_hash: Some(entry.hash.clone()),
                is_binary: true,
                additions: 0,
                deletions: 0,
            }))
        } else {
            let new_content = read_blob_by_hash_str(store, &entry.hash)?;
            Ok(Some(diff_blobs(
                path,
                None,
                Some(&new_content),
                None,
                Some(entry.hash.clone()),
            )))
        }
    };

    let mut diffs: Vec<FileDiff> = with_configured_pool(&config.performance, |parallel| {
        if parallel {
            entries
                .par_iter()
                .map(inspect)
                .collect::<Result<Vec<_>, _>>()
        } else {
            entries.iter().map(inspect).collect::<Result<Vec<_>, _>>()
        }
    })?
    .into_iter()
    .flatten()
    .collect();

    // Emit staged deletions (present in HEAD tree, absent from index).
    for (path, old_entry) in &head_files {
        if !index.entries.contains_key(path) {
            if old_entry.mode == "160000" {
                diffs.push(FileDiff {
                    path: path.clone(),
                    status: FileStatus::Deleted,
                    hunks: vec![],
                    old_hash: Some(old_entry.hash.to_string()),
                    new_hash: None,
                    is_binary: true,
                    additions: 0,
                    deletions: 0,
                });
            } else {
                let old_content = read_blob_by_hash_str(store, old_entry.hash.as_str())?;
                diffs.push(diff_blobs(
                    path,
                    Some(&old_content),
                    None,
                    Some(old_entry.hash.to_string()),
                    None,
                ));
            }
        }
    }

    diffs.sort_by(|a, b| a.path.cmp(&b.path));
    Ok(diffs)
}

/// Diff two refs (commits or branches)
fn diff_refs(
    repo_root: &std::path::Path,
    store: &ObjectStore,
    ref1: &str,
    ref2: &str,
) -> Result<Vec<FileDiff>, crate::errors::LitError> {
    let hash1 = crate::core::revparse::resolve_commit(repo_root, ref1)?;
    let hash2 = crate::core::revparse::resolve_commit(repo_root, ref2)?;

    let tree1 = get_commit_tree(store, &hash1)?;
    let tree2 = get_commit_tree(store, &hash2)?;

    diff_trees(&tree1, &tree2, store).map_err(Into::into)
}

/// Get all entries (including modes and gitlinks) from HEAD's tree.
/// Returns an empty map strictly when HEAD is unborn; propagates read/corruption errors.
fn get_head_tree_entries(
    repo_root: &std::path::Path,
    store: &ObjectStore,
) -> Result<HashMap<String, crate::core::TreeEntry>, crate::errors::LitError> {
    match crate::core::refs::read_head_state(repo_root)? {
        crate::core::refs::HeadState::Unborn { .. } => Ok(HashMap::new()),
        crate::core::refs::HeadState::Attached { target, .. }
        | crate::core::refs::HeadState::Detached { target } => {
            let commit_hash = ObjectHash::from_hex(target);
            let tree = get_commit_tree(store, &commit_hash)?;
            let entries = crate::core::trees::collect_tree_entries_with_gitlinks(&tree, store, "")?;
            Ok(entries.into_iter().collect())
        }
    }
}

/// Get the tree object from a commit
fn get_commit_tree(
    store: &ObjectStore,
    commit_hash: &ObjectHash,
) -> Result<crate::core::Tree, crate::errors::LitError> {
    let commit = match store.read(commit_hash)? {
        Object::Commit(c) => c,
        _ => return Err(format!("Expected commit object for {}", commit_hash).into()),
    };

    match store.read(&commit.tree)? {
        Object::Tree(t) => Ok(t),
        _ => Err(format!("Expected tree object for {}", commit.tree).into()),
    }
}

/// Read a blob by its hash string
fn read_blob_by_hash_str(
    store: &ObjectStore,
    hash: &str,
) -> Result<Vec<u8>, crate::errors::LitError> {
    let obj_hash = ObjectHash::from_hex(hash.to_string());
    match store.read(&obj_hash)? {
        Object::Blob(b) => Ok(b.content),
        _ => Err(format!("Expected blob object for hash {}", hash).into()),
    }
}
