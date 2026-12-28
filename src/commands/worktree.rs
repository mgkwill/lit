use crate::core::{Blob, Object};
use crate::errors::LitError;
use crate::storage::{Index, ObjectStore};
use std::collections::BTreeSet;
use std::fs;
use std::io::{ErrorKind, Write};
use std::path::{Component, Path, PathBuf};

pub(super) const WORKSPACE_BASE_REF: &str = "workspace/base";

/// Install a commit in a fresh clone or fast-forward a clean checkout.
/// Keep original files until the index and ref have been published.
pub(super) fn install(
    root: &Path,
    old: Option<&str>,
    new: &str,
    branch: Option<&str>,
) -> Result<(), LitError> {
    let reference = branch.map(|branch| root.join(".lit/refs/heads").join(branch));
    install_checkout(root, old, new, reference.as_deref(), false)
}

pub(super) fn install_merge(root: &Path, old: &str, new: &str) -> Result<(), LitError> {
    let reference = if let Ok(branch) = crate::core::get_current_branch(root) {
        super::remote::validate_ref(&branch)?;
        root.join(".lit/refs/heads").join(branch)
    } else {
        root.join(".lit/HEAD")
    };
    install_checkout(root, Some(old), new, Some(&reference), true)
}

/// HEAD update performed atomically at the end of a branch/commit switch.
pub(super) enum HeadTarget<'a> {
    Branch(&'a str),
    Detached,
}

/// Safely switch working tree, index, and HEAD from commit `old` to commit `new`.
///
/// Rejects staged changes or dirty/untracked files that would be overwritten, removes
/// vanished tracked files (and empty parent directories), preserves modes/symlinks
/// and `160000` gitlinks, handles file <-> directory replacements, and rolls back on failure.
pub(super) fn switch_commit(
    root: &Path,
    old: &str,
    new: &str,
    head_target: HeadTarget<'_>,
) -> Result<(), LitError> {
    let previous = super::status::head_entries(root, Some(old))?;
    let next = super::status::head_entries(root, Some(new))?;
    check_tree_prefix_collisions(next.keys().map(String::as_str))?;
    let index = Index::load(root)?;
    let legacy_clone = index.entries.is_empty() && !previous.is_empty();
    if !legacy_clone {
        let mut conflicting = Vec::new();
        let all_paths: BTreeSet<_> = previous
            .keys()
            .chain(next.keys())
            .chain(index.entries.keys())
            .collect();
        for path in all_paths {
            let p = previous.get(path);
            let n = next.get(path);
            let idx = index.entries.get(path);
            let old_eq_new = match (p, n) {
                (Some(a), Some(b)) => a.hash == b.hash && a.mode == b.mode,
                (None, None) => true,
                _ => false,
            };
            let idx_eq_old = match (idx, p) {
                (Some(i), Some(o)) => i.hash == o.hash.as_str() && i.mode == o.mode,
                (None, None) => true,
                _ => false,
            };
            if !idx_eq_old && !old_eq_new {
                conflicting.push(path.clone());
            }
        }
        if !conflicting.is_empty() {
            return Err(format!(
                "Cannot switch branch with staged changes in: {}",
                conflicting.join(", ")
            )
            .into());
        }
    }

    let metadata = root.join(".lit");
    let staging = tempfile::tempdir_in(&metadata).map_err(io_error)?;
    let store = ObjectStore::new(root);
    let mut new_index = Index::new();
    for (path, entry) in &next {
        // Preserve staged deletions on paths unchanged between old and new commits.
        let p = previous.get(path);
        let unchanged = p.is_some_and(|a| a.hash == entry.hash && a.mode == entry.mode);
        if !legacy_clone && unchanged && !index.entries.contains_key(path) {
            continue;
        }
        new_index.add(path.clone(), entry.hash.to_string(), entry.mode.clone());
    }
    // Preserve non-conflicting staged modifications and newly staged additions.
    for (path, entry) in &index.entries {
        let p = previous.get(path);
        let n = next.get(path);
        let old_eq_new = match (p, n) {
            (Some(a), Some(b)) => a.hash == b.hash && a.mode == b.mode,
            (None, None) => true,
            _ => false,
        };
        let idx_eq_old = match p {
            Some(o) => entry.hash == o.hash.as_str() && entry.mode == o.mode,
            None => false,
        };
        if old_eq_new && !idx_eq_old {
            new_index.add(path.clone(), entry.hash.clone(), entry.mode.clone());
        }
    }

    let paths: BTreeSet<_> = previous.keys().chain(next.keys()).collect();
    let removable_files: BTreeSet<&str> = previous
        .iter()
        .filter(|(p, e)| !is_gitlink_entry(e) && !next.contains_key(*p))
        .map(|(p, _)| p.as_str())
        .collect();
    let mut changes = Vec::new();
    for (number, path) in paths.into_iter().enumerate() {
        let old_entry = previous.get(path);
        let new_entry = next.get(path);
        if old_entry
            .zip(new_entry)
            .is_some_and(|(a, b)| a.hash == b.hash && a.mode == b.mode)
        {
            continue;
        }
        let is_old_gitlink = old_entry.is_some_and(is_gitlink_entry);
        let is_new_gitlink = new_entry.is_some_and(is_gitlink_entry);
        if (is_old_gitlink && (new_entry.is_none() || is_new_gitlink))
            || (is_new_gitlink && old_entry.is_none())
        {
            continue;
        }
        let target = safe_path_with_removals(root, path, &removable_files)?;
        if let Some(old_e) = old_entry.filter(|_| !is_old_gitlink) {
            let bytes = working_bytes(&target, &old_e.mode).map_err(|_| {
                format!("Cannot checkout: local changes to '{path}' would be overwritten")
            })?;
            if Object::Blob(Blob::new(bytes)).hash() != old_e.hash {
                return Err(format!(
                    "Cannot checkout: local changes to '{path}' would be overwritten"
                )
                .into());
            }
        } else if let Ok(meta) = target.symlink_metadata() {
            if !(meta.is_dir() && dir_wholly_removable(root, path, &removable_files)) {
                return Err(format!(
                    "Cannot checkout: untracked file '{path}' would be overwritten"
                )
                .into());
            }
        }
        let incoming = if let Some(new_e) = new_entry.filter(|_| !is_new_gitlink) {
            let Object::Blob(blob) = store.read(&new_e.hash)? else {
                return Err(format!("Expected a blob for {path}").into());
            };
            let prepared = staging.path().join(format!("new-{number}"));
            materialize(&prepared, &new_e.mode, &blob.content)?;
            Some(prepared)
        } else {
            None
        };
        let backup = old_entry
            .filter(|_| !is_old_gitlink)
            .map(|e| (staging.path().join(format!("old-{number}")), e.clone()));
        changes.push((path.clone(), target, incoming, backup));
    }

    let index_path = metadata.join("index");
    let old_index = fs::read(&index_path).ok();
    let head_path = metadata.join("HEAD");
    let head_text = match head_target {
        HeadTarget::Branch(branch) => {
            super::remote::validate_ref(branch)?;
            format!("ref: refs/heads/{branch}\n")
        }
        HeadTarget::Detached => format!("{new}\n"),
    };
    let head_bytes = crate::core::refs::encode_ref_file(root, &head_path, &head_text)?;

    apply_worktree_changes(
        root,
        staging,
        &changes,
        &index_path,
        old_index.as_deref(),
        &new_index.encode(root, None)?,
        Some((&head_path, &head_bytes)),
    )
}

/// Remove empty parent directories of `file_path` strictly below `root`.
pub(super) fn remove_empty_parents(root: &Path, file_path: &Path) {
    let mut current = file_path.parent();
    while let Some(dir) = current {
        if dir == root || !dir.starts_with(root) {
            break;
        }
        if dir
            .file_name()
            .is_some_and(|n| crate::core::trees::is_reserved_vcs_component(&n.to_string_lossy()))
        {
            break;
        }
        match fs::remove_dir(dir) {
            Ok(()) => current = dir.parent(),
            Err(_) => break,
        }
    }
}

/// Optional atomic ref/HEAD update performed at the end of `transition_tree`.
pub(super) enum RefPublication<'a> {
    Branch { name: &'a str, hash: &'a str },
    Detached { hash: &'a str },
    HeadToBranch { name: &'a str },
    None,
}

/// Safely transition working tree and index between two tree objects, preserving
/// gitlinks (`160000`) and non-conflicting staged/working edits on unchanged paths,
/// rejecting dirty/untracked collisions on differing paths, and rolling back on error.
pub(super) fn transition_tree(
    root: &Path,
    store: &ObjectStore,
    old_tree: &crate::core::ObjectHash,
    new_tree: &crate::core::ObjectHash,
    publication: RefPublication<'_>,
) -> Result<(), LitError> {
    let Object::Tree(old_t) = store.read(old_tree)? else {
        return Err("Source object is not a tree".into());
    };
    let Object::Tree(new_t) = store.read(new_tree)? else {
        return Err("Target object is not a tree".into());
    };
    let previous: std::collections::BTreeMap<String, crate::core::TreeEntry> =
        crate::core::trees::collect_tree_entries_with_gitlinks(&old_t, store, "")?
            .into_iter()
            .collect();
    let next: std::collections::BTreeMap<String, crate::core::TreeEntry> =
        crate::core::trees::collect_tree_entries_with_gitlinks(&new_t, store, "")?
            .into_iter()
            .collect();
    check_tree_prefix_collisions(next.keys().map(String::as_str))?;

    let index = Index::load(root)?;
    let legacy_empty = index.entries.is_empty() && !previous.is_empty();
    let mut conflicting = Vec::new();
    if !legacy_empty {
        let all_paths: BTreeSet<_> = previous
            .keys()
            .chain(next.keys())
            .chain(index.entries.keys())
            .collect();
        for path in all_paths {
            let p = previous.get(path);
            let n = next.get(path);
            let idx = index.entries.get(path);
            let old_eq_new = match (p, n) {
                (Some(a), Some(b)) => a.hash == b.hash && a.mode == b.mode,
                (None, None) => true,
                _ => false,
            };
            let idx_eq_old = match (idx, p) {
                (Some(i), Some(o)) => i.hash == o.hash.as_str() && i.mode == o.mode,
                (None, None) => true,
                _ => false,
            };
            if !idx_eq_old && !old_eq_new {
                conflicting.push(path.clone());
            }
        }
        if !conflicting.is_empty() {
            return Err(format!(
                "Refusing to overwrite staged changes in: {}",
                conflicting.join(", ")
            )
            .into());
        }
    }

    let metadata = root.join(".lit");
    let staging = tempfile::tempdir_in(&metadata).map_err(io_error)?;
    let mut new_index = Index::new();
    for (path, entry) in &next {
        let p = previous.get(path);
        let unchanged = p.is_some_and(|a| a.hash == entry.hash && a.mode == entry.mode);
        if !legacy_empty && unchanged && !index.entries.contains_key(path) {
            continue;
        }
        new_index.add(path.clone(), entry.hash.to_string(), entry.mode.clone());
    }
    for (path, entry) in &index.entries {
        let p = previous.get(path);
        let n = next.get(path);
        let old_eq_new = match (p, n) {
            (Some(a), Some(b)) => a.hash == b.hash && a.mode == b.mode,
            (None, None) => true,
            _ => false,
        };
        let idx_eq_old = match p {
            Some(o) => entry.hash == o.hash.as_str() && entry.mode == o.mode,
            None => false,
        };
        if old_eq_new && !idx_eq_old {
            new_index.add(path.clone(), entry.hash.clone(), entry.mode.clone());
        }
    }

    let paths: BTreeSet<_> = previous.keys().chain(next.keys()).collect();
    let removable_files: BTreeSet<&str> = previous
        .iter()
        .filter(|(p, e)| !is_gitlink_entry(e) && !next.contains_key(*p))
        .map(|(p, _)| p.as_str())
        .collect();
    let mut changes = Vec::new();
    for (number, path) in paths.into_iter().enumerate() {
        let old_entry = previous.get(path);
        let new_entry = next.get(path);
        if old_entry
            .zip(new_entry)
            .is_some_and(|(a, b)| a.hash == b.hash && a.mode == b.mode)
        {
            continue;
        }
        let is_old_gitlink = old_entry.is_some_and(is_gitlink_entry);
        let is_new_gitlink = new_entry.is_some_and(is_gitlink_entry);
        if is_old_gitlink && (new_entry.is_none() || is_new_gitlink) {
            continue;
        }
        if is_new_gitlink && old_entry.is_none() {
            continue;
        }
        let target = safe_path_with_removals(root, path, &removable_files)?;
        if let Some(old_e) = old_entry.filter(|_| !is_old_gitlink) {
            let bytes = working_bytes(&target, &old_e.mode)
                .map_err(|_| format!("Refusing to overwrite local changes to '{path}'"))?;
            if Object::Blob(Blob::new(bytes)).hash() != old_e.hash {
                return Err(format!("Refusing to overwrite local changes to '{path}'").into());
            }
        } else if let Ok(meta) = target.symlink_metadata() {
            if !(meta.is_dir() && dir_wholly_removable(root, path, &removable_files)) {
                return Err(format!("Refusing to overwrite untracked file '{path}'").into());
            }
        }
        let incoming = if let Some(new_e) = new_entry.filter(|_| !is_new_gitlink) {
            let Object::Blob(blob) = store.read(&new_e.hash)? else {
                return Err(format!("Expected a blob for {path}").into());
            };
            let prepared = staging.path().join(format!("new-{number}"));
            materialize(&prepared, &new_e.mode, &blob.content)?;
            Some(prepared)
        } else {
            None
        };
        let backup = old_entry
            .filter(|_| !is_old_gitlink)
            .map(|e| (staging.path().join(format!("old-{number}")), e.clone()));
        changes.push((path.clone(), target, incoming, backup));
    }

    let index_path = metadata.join("index");
    let old_index = fs::read(&index_path).ok();
    let encoded_index = new_index.encode(root, None)?;

    let ref_write: Option<(PathBuf, Vec<u8>)> = match publication {
        RefPublication::Branch { name, hash } => {
            super::remote::validate_ref(name)?;
            let p = metadata.join("refs/heads").join(name);
            let b = crate::core::refs::encode_ref_file(root, &p, &format!("{hash}\n"))?;
            Some((p, b))
        }
        RefPublication::Detached { hash } => {
            let p = metadata.join("HEAD");
            let b = crate::core::refs::encode_ref_file(root, &p, &format!("{hash}\n"))?;
            Some((p, b))
        }
        RefPublication::HeadToBranch { name } => {
            super::remote::validate_ref(name)?;
            let p = metadata.join("HEAD");
            let b =
                crate::core::refs::encode_ref_file(root, &p, &format!("ref: refs/heads/{name}\n"))?;
            Some((p, b))
        }
        RefPublication::None => None,
    };

    apply_worktree_changes(
        root,
        staging,
        &changes,
        &index_path,
        old_index.as_deref(),
        &encoded_index,
        ref_write.as_ref().map(|(p, b)| (p.as_path(), b.as_slice())),
    )
}

/// Force-reconcile working tree and index to `target_tree`, removing any paths in
/// `old_tracked` that are absent from `target_tree` (cleaning up empty parent dirs).
/// Preserves `160000` gitlink entries in the index without touching the filesystem.
pub(super) fn force_install_tree(
    root: &Path,
    store: &ObjectStore,
    old_tracked: &BTreeSet<String>,
    target_tree: &crate::core::ObjectHash,
) -> Result<(), LitError> {
    let Object::Tree(tree) = store.read(target_tree)? else {
        return Err("Target object is not a tree".into());
    };
    let next: std::collections::BTreeMap<String, crate::core::TreeEntry> =
        crate::core::trees::collect_tree_entries_with_gitlinks(&tree, store, "")?
            .into_iter()
            .collect();
    check_tree_prefix_collisions(next.keys().map(String::as_str))?;

    let metadata = root.join(".lit");
    let staging = tempfile::tempdir_in(&metadata).map_err(io_error)?;
    let mut new_index = Index::new();
    for (path, entry) in &next {
        new_index.add(path.clone(), entry.hash.to_string(), entry.mode.clone());
    }

    let removable_files: BTreeSet<&str> = old_tracked
        .iter()
        .filter(|p| !next.contains_key(*p))
        .map(String::as_str)
        .collect();

    let mut changes = Vec::new();
    let mut counter = 0usize;
    for path in &removable_files {
        let target = safe_path_with_removals(root, path, &removable_files)?;
        match target.symlink_metadata() {
            Ok(meta) if meta.is_file() || meta.is_symlink() => {
                let bpath = staging.path().join(format!("old-{counter}"));
                counter += 1;
                let mode = if meta.file_type().is_symlink() {
                    "120000".to_string()
                } else {
                    super::status::regular_file_mode(&meta).to_string()
                };
                let bytes = working_bytes(&target, &mode).map_err(io_error)?;
                let dummy = crate::core::TreeEntry {
                    mode,
                    name: String::new(),
                    hash: Object::Blob(Blob::new(bytes)).hash(),
                    object_type: "blob".to_string(),
                };
                changes.push(((*path).to_string(), target, None, Some((bpath, dummy))));
            }
            Ok(_) => {}
            Err(e) if e.kind() == ErrorKind::NotFound => {}
            Err(e) => return Err(io_error(e)),
        }
    }

    for (path, entry) in &next {
        if is_gitlink_entry(entry) {
            continue;
        }
        let target = safe_path_with_removals(root, path, &removable_files)?;
        let backup = match target.symlink_metadata() {
            Ok(meta) if meta.is_dir() => {
                if !dir_wholly_removable(root, path, &removable_files) {
                    return Err(format!("Cannot replace directory '{path}' with file").into());
                }
                None
            }
            Ok(meta) if meta.is_file() || meta.is_symlink() => {
                let bpath = staging.path().join(format!("old-{counter}"));
                counter += 1;
                let mode = if meta.file_type().is_symlink() {
                    "120000".to_string()
                } else {
                    super::status::regular_file_mode(&meta).to_string()
                };
                let bytes = working_bytes(&target, &mode).map_err(io_error)?;
                let dummy = crate::core::TreeEntry {
                    mode,
                    name: String::new(),
                    hash: Object::Blob(Blob::new(bytes)).hash(),
                    object_type: "blob".to_string(),
                };
                Some((bpath, dummy))
            }
            Ok(_) => return Err(format!("Cannot replace non-regular path '{path}'").into()),
            Err(e) if e.kind() == ErrorKind::NotFound => None,
            Err(e) => return Err(io_error(e)),
        };
        let Object::Blob(blob) = store.read(&entry.hash)? else {
            return Err(format!("Expected a blob for {path}").into());
        };
        let prepared = staging.path().join(format!("new-{counter}"));
        counter += 1;
        materialize(&prepared, &entry.mode, &blob.content)?;
        changes.push((path.clone(), target, Some(prepared), backup));
    }

    let index_path = metadata.join("index");
    let old_index = fs::read(&index_path).ok();
    let encoded_index = new_index.encode(root, None)?;

    apply_worktree_changes(
        root,
        staging,
        &changes,
        &index_path,
        old_index.as_deref(),
        &encoded_index,
        None,
    )
}

fn install_checkout(
    root: &Path,
    old: Option<&str>,
    new: &str,
    reference: Option<&Path>,
    allow_matching_untracked: bool,
) -> Result<(), LitError> {
    let previous = super::status::head_entries(root, old)?;
    let next = super::status::head_entries(root, Some(new))?;
    check_tree_prefix_collisions(next.keys().map(String::as_str))?;
    let index = Index::load(root)?;
    let legacy_clone = index.entries.is_empty() && !previous.is_empty();
    if !legacy_clone
        && (index.entries.len() != previous.len()
            || index.entries.iter().any(|(path, entry)| {
                previous
                    .get(path)
                    .is_none_or(|old| old.mode != entry.mode || old.hash.as_str() != entry.hash)
            }))
    {
        let operation = if allow_matching_untracked {
            "merge"
        } else {
            "pull"
        };
        return Err(format!("Cannot {operation} with staged changes").into());
    }
    let metadata = root.join(".lit");
    let staging = tempfile::tempdir_in(&metadata).map_err(io_error)?;
    let store = ObjectStore::new(root);
    let mut new_index = Index::new();
    for (path, entry) in &next {
        new_index.add(path.clone(), entry.hash.to_string(), entry.mode.clone());
    }
    let paths: BTreeSet<_> = previous.keys().chain(next.keys()).collect();
    let removable_files: BTreeSet<&str> = previous
        .iter()
        .filter(|(p, e)| !is_gitlink_entry(e) && !next.contains_key(*p))
        .map(|(p, _)| p.as_str())
        .collect();
    let mut changes = Vec::new();
    for (number, path) in paths.into_iter().enumerate() {
        let old = previous.get(path);
        let new = next.get(path);
        if old
            .zip(new)
            .is_some_and(|(a, b)| a.hash == b.hash && a.mode == b.mode)
        {
            continue;
        }
        let is_old_gitlink = old.is_some_and(is_gitlink_entry);
        let is_new_gitlink = new.is_some_and(is_gitlink_entry);
        if (is_old_gitlink && (new.is_none() || is_new_gitlink))
            || (is_new_gitlink && old.is_none())
        {
            continue;
        }
        let target = safe_path_with_removals(root, path, &removable_files)?;
        if let Some(old) = old.filter(|_| !is_old_gitlink) {
            let bytes = working_bytes(&target, &old.mode)
                .map_err(|_| format!("Cannot overwrite modified path {path}"))?;
            if Object::Blob(Blob::new(bytes)).hash() != old.hash {
                return Err(format!("Cannot overwrite modified path {path}").into());
            }
        } else if let Ok(meta) = target.symlink_metadata() {
            if allow_matching_untracked
                && new.filter(|_| !is_new_gitlink).is_some_and(|entry| {
                    working_bytes(&target, &entry.mode)
                        .is_ok_and(|bytes| Object::Blob(Blob::new(bytes)).hash() == entry.hash)
                })
            {
                // The merge can index an identical existing file without replacing it.
                continue;
            }
            if !(meta.is_dir() && dir_wholly_removable(root, path, &removable_files)) {
                return Err(format!("Cannot overwrite untracked path {path}").into());
            }
        }
        let incoming = if let Some(new) = new.filter(|_| !is_new_gitlink) {
            let Object::Blob(blob) = store.read(&new.hash)? else {
                return Err(format!("Expected a blob for {path}").into());
            };
            let prepared = staging.path().join(format!("new-{number}"));
            materialize(&prepared, &new.mode, &blob.content)?;
            Some(prepared)
        } else {
            None
        };
        let backup = old
            .filter(|_| !is_old_gitlink)
            .map(|e| (staging.path().join(format!("old-{number}")), e.clone()));
        changes.push((path.clone(), target, incoming, backup));
    }

    let index_path = metadata.join("index");
    let old_index = fs::read(&index_path).ok();
    let encoded_index = new_index.encode(root, None)?;
    let ref_bytes = match reference {
        Some(path) => Some((
            path,
            crate::core::refs::encode_ref_file(root, path, &format!("{new}\n"))?,
        )),
        None => None,
    };

    apply_worktree_changes(
        root,
        staging,
        &changes,
        &index_path,
        old_index.as_deref(),
        &encoded_index,
        ref_bytes.as_ref().map(|(p, b)| (*p, b.as_slice())),
    )
}

fn is_gitlink_entry(entry: &crate::core::TreeEntry) -> bool {
    entry.object_type == "gitlink" || entry.mode == "160000"
}

/// Reject exact and case-folded path prefix collisions inside an incoming tree
/// (e.g., `"Sub"` symlink alongside `"sub/config.toml"` on case-insensitive filesystems).
fn check_tree_prefix_collisions<'a>(paths: impl Iterator<Item = &'a str>) -> Result<(), LitError> {
    let mut exact_files = BTreeSet::new();
    let mut folded_files = std::collections::HashMap::<String, String>::new();
    let mut all_paths = Vec::new();
    for p in paths {
        exact_files.insert(p);
        folded_files.insert(p.to_lowercase(), p.to_owned());
        all_paths.push(p);
    }
    for p in all_paths {
        for (idx, _) in p.match_indices('/') {
            let prefix = &p[..idx];
            if exact_files.contains(prefix) {
                return Err(format!("Tree path collision between '{prefix}' and '{p}'").into());
            }
            let folded = prefix.to_lowercase();
            if let Some(existing) = folded_files.get(&folded) {
                if existing != prefix {
                    return Err(format!(
                        "Case-folded tree path collision between '{existing}' and '{p}'"
                    )
                    .into());
                }
            }
        }
    }
    Ok(())
}

/// Return true if every descendant entry under `dir_rel` on disk is a tracked file
/// scheduled for removal in `removable_files` (allowing safe dir -> file transitions).
fn dir_wholly_removable(root: &Path, dir_rel: &str, removable_files: &BTreeSet<&str>) -> bool {
    let dir_path = root.join(dir_rel);
    let mut found_any = false;
    for entry in walkdir::WalkDir::new(&dir_path).follow_links(false) {
        let Ok(entry) = entry else {
            return false;
        };
        let ft = entry.file_type();
        if ft.is_dir() {
            continue;
        }
        let Ok(rel) = entry.path().strip_prefix(root) else {
            return false;
        };
        let Some(rel_str) = rel.to_str() else {
            return false;
        };
        #[cfg(windows)]
        let rel_norm = rel_str.replace('\\', "/");
        #[cfg(not(windows))]
        let rel_norm = rel_str.to_owned();
        if !removable_files.contains(rel_norm.as_str()) {
            return false;
        }
        found_any = true;
    }
    found_any || dir_path.read_dir().is_ok_and(|mut it| it.next().is_none())
}

/// Ensure every parent component of `rel_path` under `root` exists as a REAL non-symlink
/// directory, creating missing directories one component at a time without following symlinks.
pub(super) fn ensure_parent_dirs_nofollow(
    root: &Path,
    rel_path: &str,
    created_dirs: &mut Vec<PathBuf>,
) -> Result<(), LitError> {
    let mut cur = root.to_path_buf();
    let mut parts = Path::new(rel_path).components().peekable();
    while let Some(part) = parts.next() {
        if parts.peek().is_none() {
            break;
        }
        let Component::Normal(name) = part else {
            return Err(format!("Invalid worktree path {rel_path}").into());
        };
        if crate::core::trees::is_reserved_vcs_component(&name.to_string_lossy()) {
            return Err(format!("Invalid worktree path {rel_path}").into());
        }
        cur.push(name);
        match fs::symlink_metadata(&cur) {
            Ok(meta) => {
                if meta.file_type().is_symlink() || !meta.is_dir() {
                    return Err(format!("Refusing non-directory parent for '{rel_path}'").into());
                }
            }
            Err(e) if e.kind() == ErrorKind::NotFound => {
                fs::create_dir(&cur).map_err(io_error)?;
                created_dirs.push(cur.clone());
            }
            Err(e) => return Err(io_error(e)),
        }
    }
    Ok(())
}

type WorktreeChange = (
    String,
    PathBuf,
    Option<PathBuf>,
    Option<(PathBuf, crate::core::TreeEntry)>,
);

/// Execute worktree changes in two phases (displace deletions first so file<->dir
/// replacements succeed, then create dirs without following symlinks and install new files)
/// with full rollback on any error.
fn apply_worktree_changes(
    root: &Path,
    staging: tempfile::TempDir,
    changes: &[WorktreeChange],
    index_path: &Path,
    old_index: Option<&[u8]>,
    encoded_index: &[u8],
    ref_write: Option<(&Path, &[u8])>,
) -> Result<(), LitError> {
    let mut displaced: Vec<(&PathBuf, &PathBuf)> = Vec::new();
    let mut installed: Vec<(&PathBuf, &PathBuf)> = Vec::new();
    let mut created_dirs: Vec<PathBuf> = Vec::new();
    let mut removed_parents: Vec<PathBuf> = Vec::new();

    let result = (|| {
        // Phase 1: Displace all files being deleted or overwritten (frees paths for file<->dir).
        for (rel_path, target, incoming, backup) in changes {
            if let Some((bpath, expected)) = backup {
                fs::rename(target, bpath).map_err(io_error)?;
                displaced.push((target, bpath));
                let actual = working_bytes(bpath, &expected.mode).map_err(|_| {
                    format!(
                        "Path '{}' changed concurrently during update; rolling back",
                        rel_path
                    )
                })?;
                if Object::Blob(Blob::new(actual)).hash() != expected.hash {
                    return Err(format!(
                        "Path '{}' changed concurrently during update; rolling back",
                        rel_path
                    )
                    .into());
                }
                if incoming.is_none() {
                    removed_parents.push(target.clone());
                }
            }
        }
        // Prune directories emptied by Phase 1 so dir -> file replacements succeed.
        let mut pruned_dirs: Vec<PathBuf> = Vec::new();
        for removed in &removed_parents {
            let mut current = removed.parent();
            while let Some(dir) = current {
                if dir == root || !dir.starts_with(root) {
                    break;
                }
                if dir.file_name().is_some_and(|n| {
                    crate::core::trees::is_reserved_vcs_component(&n.to_string_lossy())
                }) {
                    break;
                }
                match fs::remove_dir(dir) {
                    Ok(()) => {
                        pruned_dirs.push(dir.to_owned());
                        current = dir.parent();
                    }
                    Err(_) => break,
                }
            }
        }

        // Phase 2: Create missing parent directories safely (no symlink follow) and install files.
        for (rel_path, target, incoming, _backup) in changes {
            if let Some(incoming) = incoming {
                ensure_parent_dirs_nofollow(root, rel_path, &mut created_dirs)?;
                fs::hard_link(incoming, target).map_err(io_error)?;
                installed.push((target, incoming));
            }
        }

        replace(index_path, encoded_index)?;
        if let Some((path, bytes)) = ref_write {
            fs::create_dir_all(path.parent().ok_or("Ref has no parent")?).map_err(io_error)?;
            replace(path, bytes)?;
        }
        let _ = pruned_dirs;
        Ok::<_, LitError>(())
    })();

    if let Err(error) = result {
        let mut restored = match old_index {
            Some(bytes) => replace(index_path, bytes).is_ok(),
            None => match fs::remove_file(index_path) {
                Ok(()) => true,
                Err(e) if e.kind() == ErrorKind::NotFound => true,
                Err(_) => false,
            },
        };
        for (target, src) in installed.into_iter().rev() {
            restored &= remove_if_installed(target, src);
        }
        for dir in created_dirs.into_iter().rev() {
            let _ = fs::remove_dir(dir);
        }
        for (target, backup) in displaced.into_iter().rev() {
            if let Some(parent) = target.parent() {
                let _ = fs::create_dir_all(parent);
            }
            // Never overwrite a target recreated concurrently after displacement.
            if target.symlink_metadata().is_ok() {
                restored = false;
            } else {
                restored &= fs::rename(backup, target).is_ok();
            }
        }
        if !restored {
            let recovery = staging.keep();
            return Err(format!(
                "{error}; worktree backups retained at {}",
                recovery.display()
            )
            .into());
        }
        return Err(error);
    }

    for removed in removed_parents {
        remove_empty_parents(root, &removed);
    }
    Ok(())
}

pub(super) fn safe_path(root: &Path, path: &str) -> Result<PathBuf, LitError> {
    safe_path_with_removals(root, path, &BTreeSet::new())
}

fn safe_path_with_removals(
    root: &Path,
    path: &str,
    removable_files: &BTreeSet<&str>,
) -> Result<PathBuf, LitError> {
    let mut target = root.to_owned();
    let mut parts = Path::new(path).components().peekable();
    if parts.peek().is_none()
        || path.contains('\\')
        || path
            .split('/')
            .any(crate::core::trees::is_reserved_vcs_component)
    {
        return Err(format!("Invalid worktree path {path}").into());
    }
    let mut prefix = String::new();
    while let Some(part) = parts.next() {
        let Component::Normal(name) = part else {
            return Err(format!("Invalid worktree path {path}").into());
        };
        if !prefix.is_empty() {
            prefix.push('/');
        }
        prefix.push_str(&name.to_string_lossy());
        target.push(name);
        if parts.peek().is_some() {
            match target.symlink_metadata() {
                Ok(meta) if !meta.is_dir() => {
                    // Allow a blocking non-directory ancestor ONLY if it is a tracked,
                    // unmodified non-symlink path scheduled for removal in this transition.
                    let removable =
                        !meta.file_type().is_symlink() && removable_files.contains(prefix.as_str());
                    if !removable {
                        return Err(format!("Blocked parent for {path}").into());
                    }
                }
                Ok(_) => {}
                Err(e) if e.kind() == ErrorKind::NotFound => {}
                Err(e) => return Err(io_error(e)),
            }
        }
    }
    Ok(target)
}

pub(super) fn working_bytes(path: &Path, mode: &str) -> std::io::Result<Vec<u8>> {
    let metadata = path.symlink_metadata()?;
    #[cfg(unix)]
    if mode == "120000" && metadata.is_symlink() {
        use std::os::unix::ffi::OsStrExt;
        return Ok(fs::read_link(path)?.as_os_str().as_bytes().to_vec());
    }
    if !metadata.is_file()
        || mode == "120000"
        || (cfg!(unix) && super::status::regular_file_mode(&metadata) != mode)
    {
        return Err(std::io::Error::other("File type or mode differs"));
    }
    fs::read(path)
}

pub(super) fn materialize(path: &Path, mode: &str, bytes: &[u8]) -> Result<(), LitError> {
    #[cfg(unix)]
    if mode == "120000" {
        use std::os::unix::{ffi::OsStrExt, fs::symlink};
        symlink(std::ffi::OsStr::from_bytes(bytes), path).map_err(io_error)?;
        return Ok(());
    }
    if !matches!(mode, "100644" | "100755") {
        return Err(format!("Unsupported worktree file mode {mode}").into());
    }
    fs::write(path, bytes).map_err(io_error)?;
    #[cfg(unix)]
    if mode == "100755" {
        use std::os::unix::fs::PermissionsExt;
        let mut perms = fs::metadata(path).map_err(io_error)?.permissions();
        perms.set_mode(perms.mode() | 0o111);
        fs::set_permissions(path, perms).map_err(io_error)?;
    }
    Ok(())
}

/// Remove `target` during rollback ONLY if it still references the exact inode hard-linked
/// from `installed_from`, so a concurrent replacement at `target` is never deleted.
pub(super) fn remove_if_installed(target: &Path, installed_from: &Path) -> bool {
    #[cfg(not(unix))]
    {
        let _ = (target, installed_from);
        // Without atomic inode verification, keep backups and never risk deleting user edits.
        false
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        let Some(staging_dir) = installed_from.parent() else {
            return false;
        };
        let Ok(quarantine) = tempfile::Builder::new()
            .prefix("rollback-")
            .tempfile_in(staging_dir)
        else {
            return false;
        };
        let qpath = quarantine.into_temp_path();
        if fs::rename(target, &qpath).is_err() {
            return false;
        }

        let is_same = match (qpath.symlink_metadata(), installed_from.symlink_metadata()) {
            (Ok(q_meta), Ok(i_meta)) => {
                q_meta.dev() == i_meta.dev() && q_meta.ino() == i_meta.ino()
            }
            _ => false,
        };

        if is_same {
            fs::remove_file(&qpath).is_ok()
        } else {
            // Atomically restore the concurrently written file without overwriting any newer
            // replacement (`hard_link` fails with EEXIST); otherwise retain it in staging.
            if fs::hard_link(&qpath, target).is_ok() {
                let _ = fs::remove_file(&qpath);
            } else {
                let _ = qpath.keep();
            }
            false
        }
    }
}

pub(super) fn replace(path: &Path, bytes: &[u8]) -> Result<(), LitError> {
    let mut file =
        tempfile::NamedTempFile::new_in(path.parent().ok_or("Metadata path has no parent")?)
            .map_err(io_error)?;
    file.write_all(bytes).map_err(io_error)?;
    file.as_file().sync_all().map_err(io_error)?;
    file.persist(path).map_err(|e| io_error(e.error))?;
    Ok(())
}

fn io_error(error: std::io::Error) -> LitError {
    LitError::io(format!("Apply worktree update: {error}"))
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
pub(super) fn publish_new_directory(source: &Path, target: &Path) -> Result<(), LitError> {
    use std::ffi::CString;
    use std::io;
    use std::os::unix::ffi::OsStrExt;

    let path_arg = |path: &Path| {
        CString::new(path.as_os_str().as_bytes()).map_err(|error| LitError::io(error.to_string()))
    };
    let from = path_arg(source)?;
    let to = path_arg(target)?;
    // The kernel performs the no-replace check together with the rename.
    #[cfg(target_os = "linux")]
    let result = unsafe {
        libc::renameat2(
            libc::AT_FDCWD,
            from.as_ptr(),
            libc::AT_FDCWD,
            to.as_ptr(),
            libc::RENAME_NOREPLACE,
        )
    };
    #[cfg(target_os = "macos")]
    let result = unsafe { libc::renamex_np(from.as_ptr(), to.as_ptr(), libc::RENAME_EXCL) };
    if result != 0 {
        let os_err = io::Error::last_os_error();
        return Err(LitError::structured(
            crate::errors::ErrorCode::IoError,
            format!("Cannot publish destination: {os_err}"),
            format!("Cannot publish {}: {os_err}", target.display()),
            false,
        ));
    }
    Ok(())
}

#[cfg(windows)]
#[allow(dead_code)]
pub(super) fn publish_new_directory(source: &Path, target: &Path) -> Result<(), LitError> {
    use std::os::windows::ffi::OsStrExt;
    use windows::core::PCWSTR;
    use windows::Win32::Storage::FileSystem::{MoveFileExW, MOVE_FILE_FLAGS};

    let wide = |path: &Path| -> Vec<u16> {
        path.as_os_str()
            .encode_wide()
            .chain(std::iter::once(0))
            .collect()
    };
    let from = wide(source);
    let to = wide(target);
    // Zero flags omits both MOVEFILE_REPLACE_EXISTING and MOVEFILE_COPY_ALLOWED,
    // ensuring an atomic same-volume no-replace directory rename.
    let result = unsafe {
        MoveFileExW(
            PCWSTR(from.as_ptr()),
            PCWSTR(to.as_ptr()),
            MOVE_FILE_FLAGS(0),
        )
    };
    if let Err(win_err) = result {
        return Err(LitError::structured(
            crate::errors::ErrorCode::IoError,
            format!("Cannot publish destination: {win_err}"),
            format!("Cannot publish {}: {win_err}", target.display()),
            false,
        ));
    }
    Ok(())
}
