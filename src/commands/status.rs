use crate::config::LitConfig;
use crate::core::ignore::IgnoreMatcher;
use crate::core::{Blob, Object, ObjectHash, TreeEntry};
use crate::crypto::encryption::require_rotation_complete;
use crate::response::StatusResponse;
use crate::storage::binary_index::{file_stat, with_configured_pool, StatCache, StatCacheEntry};
use crate::storage::index::IndexEntry;
use crate::storage::{Index, ObjectStore};
use rayon::prelude::*;
use std::collections::HashMap;
use std::fs;
use std::io::ErrorKind;
use std::path::Path;
use walkdir::WalkDir;

pub fn execute() -> Result<StatusResponse, crate::errors::LitError> {
    let ctx = crate::context::RepoContext::discover()?;
    execute_in(&ctx)
}

pub fn execute_in(
    ctx: &crate::context::RepoContext,
) -> Result<StatusResponse, crate::errors::LitError> {
    let repo_root = ctx.root.clone();
    // Always enforce key-rotation completeness even when `.lit/index` is absent.
    require_rotation_complete(&repo_root)?;
    let config = LitConfig::load(Some(&repo_root));
    let index_path = repo_root.join(".lit").join("index");
    let (index, index_digest) = match fs::read(&index_path) {
        Ok(raw) => {
            let digest = StatCache::digest_index_bytes(&raw);
            let idx = Index::decode(&repo_root, &raw, None)?;
            (idx, Some(digest))
        }
        Err(e) if e.kind() == ErrorKind::NotFound => (Index::new(), None),
        Err(e) => return Err(format!("Failed to read index: {e}").into()),
    };

    let (branch, head) = match crate::core::refs::read_head_state(&repo_root)? {
        crate::core::refs::HeadState::Attached { branch, target } => (Some(branch), Some(target)),
        crate::core::refs::HeadState::Detached { target } => (None, Some(target)),
        crate::core::refs::HeadState::Unborn { branch } => (Some(branch), None),
    };
    let committed = head_entries(&repo_root, head.as_deref())?;
    let ignore = IgnoreMatcher::load(&repo_root).with_default_status_dirs();

    // Capture the racy observation boundary BEFORE scanning any file on disk.
    let scan_started_sec = StatCache::observe_now_sec();

    let loaded_cache = index_digest
        .as_ref()
        .and_then(|digest| StatCache::load(&repo_root, digest));
    let cache_was_present = loaded_cache.is_some();
    let cache_ref = loaded_cache.as_ref();

    let entries: Vec<(&String, &IndexEntry)> = index.entries.iter().collect();
    let inspect_entry = |&(path, entry): &(&String, &IndexEntry)| -> Result<
        (bool, bool, Option<StatCacheEntry>),
        crate::errors::LitError,
    > {
        let is_staged = committed
            .get(path)
            .is_none_or(|old| old.hash.as_str() != entry.hash || old.mode != entry.mode);
        let path_on_disk = repo_root.join(path);

        let (changed, updated_cache) = if entry.mode == "160000" {
            (false, None)
        } else if entry.mode == "120000" {
            let changed = super::worktree::working_bytes(&path_on_disk, &entry.mode)
                .map(|bytes| Object::Blob(Blob::new(bytes)).hash().as_str() != entry.hash)
                .unwrap_or(true);
            (changed, None)
        } else {
            match file_stat(&path_on_disk) {
                Ok(stat) if !stat.is_symlink && is_regular_file(&path_on_disk) => {
                    if let Some(cached_hash) = cache_ref.and_then(|c| c.lookup_hash(path, &stat)) {
                        let changed =
                            cached_hash != entry.hash || stat_mode_changed(&stat, &entry.mode);
                        (changed, None)
                    } else {
                        let bytes = fs::read(&path_on_disk).map_err(|e| e.to_string())?;
                        let post_stat = file_stat(&path_on_disk).ok();
                        let hash = Object::Blob(Blob::new(bytes)).hash().as_str().to_owned();
                        let changed = hash != entry.hash || stat_mode_changed(&stat, &entry.mode);
                        // Only cache if pre-read and post-read metadata match identically.
                        let new_entry = post_stat.filter(|post| *post == stat).map(|_| {
                            StatCacheEntry::from_stat(path.clone(), hash, &stat, scan_started_sec)
                        });
                        (changed, new_entry)
                    }
                }
                Ok(_) => (true, None),
                Err(e) if matches!(e.kind(), ErrorKind::NotFound | ErrorKind::NotADirectory) => {
                    (true, None)
                }
                Err(e) => return Err(format!("Failed to inspect {path}: {e}").into()),
            }
        };
        Ok((is_staged, changed, updated_cache))
    };

    let results = with_configured_pool(&config.performance, |parallel| {
        if parallel {
            entries
                .par_iter()
                .map(inspect_entry)
                .collect::<Result<Vec<_>, _>>()
        } else {
            entries
                .iter()
                .map(inspect_entry)
                .collect::<Result<Vec<_>, _>>()
        }
    })?;

    let mut staged = Vec::new();
    let mut modified = Vec::new();
    let mut cache_updates = Vec::new();
    for ((path, _), (is_staged, is_modified, update)) in entries.into_iter().zip(results) {
        if is_staged {
            staged.push(path.clone());
        }
        if is_modified {
            modified.push(path.clone());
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
            next_cache.save_best_effort(&repo_root);
        }
    }

    staged.extend(
        committed
            .into_keys()
            .filter(|path| !index.entries.contains_key(path)),
    );

    let mut untracked = Vec::new();
    let mut scan_complete = true;
    for entry in WalkDir::new(&repo_root).into_iter().filter_entry(|entry| {
        if entry.depth() == 0 {
            return true;
        }
        let rel = entry
            .path()
            .strip_prefix(&repo_root)
            .unwrap_or(entry.path())
            .to_string_lossy()
            .to_string();
        #[cfg(windows)]
        let rel = rel.replace('\\', "/");
        if entry.file_type().is_dir() {
            !ignore.should_prune_dir(&rel)
        } else {
            true
        }
    }) {
        let entry = match entry {
            Ok(entry) => entry,
            Err(_) => {
                scan_complete = false;
                continue;
            }
        };
        if entry.file_type().is_file() || entry.file_type().is_symlink() {
            let path = entry
                .path()
                .strip_prefix(&repo_root)
                .expect("walk starts at repo root");
            let path = path.to_string_lossy().to_string();
            #[cfg(windows)]
            let path = path.replace('\\', "/");
            if !index.entries.contains_key(&path) && !ignore.is_ignored(&path, false) {
                untracked.push(path);
            }
        }
    }

    staged.sort();
    modified.sort();
    untracked.sort();
    let clean = scan_complete && staged.is_empty() && modified.is_empty() && untracked.is_empty();
    Ok(StatusResponse {
        branch,
        head,
        staged,
        modified,
        untracked,
        clean,
        scan_complete,
    })
}

pub(crate) fn head_entries(
    repo_root: &Path,
    head: Option<&str>,
) -> Result<HashMap<String, TreeEntry>, crate::errors::LitError> {
    let Some(head) = head else {
        return Ok(HashMap::new());
    };
    let store = ObjectStore::new(repo_root);
    let Object::Commit(commit) = store.read(&ObjectHash::from_hex(head.to_owned()))? else {
        return Err("HEAD does not reference a commit".into());
    };
    let Object::Tree(tree) = store.read(&commit.tree)? else {
        return Err("HEAD commit does not reference a tree".into());
    };
    Ok(
        crate::core::trees::collect_tree_entries_with_gitlinks(&tree, &store, "")?
            .into_iter()
            .collect(),
    )
}

pub(crate) fn regular_file_mode(meta: &fs::Metadata) -> &'static str {
    crate::storage::binary_index::regular_file_mode(meta)
}

fn is_regular_file(path: &Path) -> bool {
    fs::symlink_metadata(path).is_ok_and(|m| m.file_type().is_file())
}

fn stat_mode_changed(stat: &crate::storage::binary_index::FileStat, indexed: &str) -> bool {
    cfg!(unix) && matches!(indexed, "100644" | "100755") && stat.mode != indexed
}
