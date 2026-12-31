use crate::core::ignore::IgnoreMatcher;
use crate::core::{Blob, Object};
use crate::response::AddResponse;
use crate::storage::{Index, ObjectStore};
use std::collections::HashSet;
use std::fs;
use std::io::ErrorKind;
use std::path::{Component, Path, PathBuf};
use walkdir::WalkDir;

pub fn execute(files: Vec<String>) -> Result<AddResponse, crate::errors::LitError> {
    let ctx = crate::context::RepoContext::discover()?;
    execute_in(&ctx, files)
}

pub fn execute_in(
    ctx: &crate::context::RepoContext,
    files: Vec<String>,
) -> Result<AddResponse, crate::errors::LitError> {
    if ctx.principal.as_ref().is_some_and(|p| p.read_only) {
        return Err(crate::errors::LitError::with_code(
            crate::errors::ErrorCode::AuthFailed,
            "Read-only principal cannot modify repository state",
        ));
    }
    let _guard = super::transaction::lock_writes(&ctx.root)?;
    execute_locked_in_with_mode(ctx, files, true)
}

/// Server-safe staging entrypoint (REST/MCP): rejects special files such as FIFOs,
/// sockets, and device nodes so bounded worker pools cannot block indefinitely.
pub fn execute_in_regular_only(
    ctx: &crate::context::RepoContext,
    files: Vec<String>,
) -> Result<AddResponse, crate::errors::LitError> {
    if ctx.principal.as_ref().is_some_and(|p| p.read_only) {
        return Err(crate::errors::LitError::with_code(
            crate::errors::ErrorCode::AuthFailed,
            "Read-only principal cannot modify repository state",
        ));
    }
    let _guard = super::transaction::lock_writes(&ctx.root)?;
    execute_locked_in_with_mode(ctx, files, false)
}

pub(super) fn execute_locked_in(
    ctx: &crate::context::RepoContext,
    files: Vec<String>,
) -> Result<AddResponse, crate::errors::LitError> {
    execute_locked_in_with_mode(ctx, files, true)
}

fn execute_locked_in_with_mode(
    ctx: &crate::context::RepoContext,
    files: Vec<String>,
    allow_special: bool,
) -> Result<AddResponse, crate::errors::LitError> {
    let repo_root = &ctx.root;
    let store = ObjectStore::new(repo_root);
    let mut index = Index::load(repo_root)?;

    let original: HashSet<_> = index.entries.keys().cloned().collect();
    let mut total_added = 0usize;

    for file_pattern in &files {
        if file_pattern == "." {
            let start_dir = if ctx.invocation_prefix.as_os_str().is_empty() {
                repo_root.to_path_buf()
            } else {
                repo_root.join(&ctx.invocation_prefix)
            };
            total_added += add_directory(repo_root, &start_dir, &store, &mut index, allow_special)?;
        } else {
            // HIGH-06: Validate parent directory through RepoContext without following final symlink.
            let raw_path = Path::new(file_pattern);
            let normalized_parts: Vec<Component<'_>> = raw_path
                .components()
                .filter(|c| !matches!(c, Component::CurDir))
                .collect();
            let base_dir = if ctx.invocation_prefix.as_os_str().is_empty() {
                repo_root.to_path_buf()
            } else {
                repo_root.join(&ctx.invocation_prefix)
            };
            let is_rel_normal = !raw_path.is_absolute()
                && !normalized_parts.is_empty()
                && normalized_parts
                    .iter()
                    .all(|c| matches!(c, Component::Normal(_)));
            let direct_symlink_candidate = if is_rel_normal {
                let mut parent_rel = PathBuf::new();
                for c in &normalized_parts[..normalized_parts.len() - 1] {
                    parent_rel.push(c.as_os_str());
                }
                let resolved_parent = if parent_rel.as_os_str().is_empty() {
                    base_dir.clone()
                } else {
                    ctx.resolve_path(&parent_rel.to_string_lossy())?
                };
                let leaf = normalized_parts[normalized_parts.len() - 1].as_os_str();
                let candidate = resolved_parent.join(leaf);
                if fs::symlink_metadata(&candidate).is_ok_and(|m| m.file_type().is_symlink()) {
                    Some(candidate)
                } else {
                    None
                }
            } else {
                None
            };
            let full_path = if let Some(candidate) = direct_symlink_candidate {
                if candidate.starts_with(repo_root.join(".lit"))
                    || candidate.starts_with(repo_root.join(".git"))
                {
                    return Err(format!("Refusing to stage metadata path: {file_pattern}").into());
                }
                candidate
            } else {
                ctx.resolve_path(file_pattern)?
            };

            match fs::symlink_metadata(&full_path) {
                Err(e) if e.kind() == ErrorKind::NotFound => {
                    if !stage_deleted_file(repo_root, &full_path, &mut index) {
                        return Err(format!("File not found: {file_pattern}").into());
                    }
                    total_added += 1;
                }
                Err(e) => return Err(format!("Failed to inspect {file_pattern}: {e}").into()),
                Ok(meta) if meta.file_type().is_symlink() => {
                    add_symlink(repo_root, &full_path, &store, &mut index)?;
                    total_added += 1;
                }
                Ok(meta) if meta.is_dir() => {
                    if is_registered_gitlink(repo_root, &full_path, &index) {
                        // Preserve existing 160000 gitlink entry untouched instead of recursing.
                        continue;
                    }
                    total_added +=
                        add_directory(repo_root, &full_path, &store, &mut index, allow_special)?;
                }
                Ok(meta) if meta.is_file() => {
                    add_file(repo_root, &full_path, &store, &mut index, allow_special)?;
                    total_added += 1;
                }
                Ok(_) if allow_special => {
                    // Explicit non-dir/non-symlink paths on local CLI (including FIFOs used by
                    // crash-recovery lock tests) go through `add_file` while directory walks
                    // skip non-regular entries.
                    add_file(repo_root, &full_path, &store, &mut index, true)?;
                    total_added += 1;
                }
                Ok(_) => {
                    return Err(crate::errors::LitError::with_code(
                        crate::errors::ErrorCode::InvalidInput,
                        "Unsupported special file type on server entrypoint",
                    ));
                }
            }
        }
    }

    // A file and its descendants cannot coexist in a tree. Reconcile only
    // replacements actually staged, leaving unrelated index entries alone.
    let mut obsolete = HashSet::new();
    for path in index.entries.keys() {
        for (i, _) in path.match_indices('/') {
            let parent = &path[..i];
            if let Some(entry) = index.entries.get(parent) {
                if entry.mode == "160000" || index.entries[path].mode == "160000" {
                    return Err(format!("Path conflicts with a registered gitlink: {path}").into());
                }
                match (original.contains(parent), original.contains(path)) {
                    (true, false) => obsolete.insert(parent.to_owned()),
                    (false, true) => obsolete.insert(path.clone()),
                    _ => return Err(format!("Conflicting index paths: {parent} and {path}").into()),
                };
            }
        }
    }
    for path in obsolete {
        index.remove(&path);
    }
    index.save(repo_root)?;

    Ok(AddResponse {
        files_added: total_added,
    })
}

fn rel_posix(repo_root: &Path, path: &Path) -> Result<String, crate::errors::LitError> {
    Ok(path
        .strip_prefix(repo_root)
        .map_err(|e| format!("Path error: {e}"))?
        .to_string_lossy()
        .replace('\\', "/"))
}

fn is_registered_gitlink(repo_root: &Path, dir_path: &Path, index: &Index) -> bool {
    let Ok(rel) = rel_posix(repo_root, dir_path) else {
        return false;
    };
    index.entries.get(&rel).is_some_and(|e| e.mode == "160000")
}

fn stage_deleted_file(repo_root: &Path, file_path: &Path, index: &mut Index) -> bool {
    if !matches!(fs::symlink_metadata(file_path), Err(error) if error.kind() == ErrorKind::NotFound)
    {
        return false;
    }
    let Ok(relative) = file_path.strip_prefix(repo_root) else {
        return false;
    };
    if !relative
        .components()
        .all(|part| matches!(part, Component::Normal(_)))
    {
        return false;
    }
    let normalized: PathBuf = relative.components().collect();
    normalized.to_str().is_some_and(|path| {
        index
            .remove(&path.replace(std::path::MAIN_SEPARATOR, "/"))
            .is_some()
    })
}

fn add_symlink(
    repo_root: &Path,
    link_path: &Path,
    store: &ObjectStore,
    index: &mut Index,
) -> Result<(), crate::errors::LitError> {
    if link_path.starts_with(repo_root.join(".lit"))
        || link_path.starts_with(repo_root.join(".git"))
    {
        return Ok(());
    }
    #[cfg(unix)]
    {
        use std::os::unix::ffi::OsStrExt;
        let target = fs::read_link(link_path)
            .map_err(|e| format!("Failed to read symlink {}: {e}", link_path.display()))?;
        let content = target.as_os_str().as_bytes().to_vec();
        let hash = store.write(&Object::Blob(Blob::new(content)))?;
        let rel_path = rel_posix(repo_root, link_path)?;
        index.add(rel_path, hash.to_string(), "120000".to_string());
        Ok(())
    }
    #[cfg(not(unix))]
    {
        let _ = (store, index);
        Err(format!(
            "Symlink staging is only supported on Unix: {}",
            link_path.display()
        )
        .into())
    }
}

fn add_file(
    repo_root: &Path,
    file_path: &Path,
    store: &ObjectStore,
    index: &mut Index,
    allow_special: bool,
) -> Result<(), crate::errors::LitError> {
    // Skip .lit and .git metadata directories
    if file_path.starts_with(repo_root.join(".lit"))
        || file_path.starts_with(repo_root.join(".git"))
    {
        return Ok(());
    }

    let (metadata, content) = if allow_special {
        let metadata = fs::symlink_metadata(file_path)
            .map_err(|e| format!("Failed to inspect file {}: {e}", file_path.display()))?;
        if metadata.file_type().is_symlink() {
            return add_symlink(repo_root, file_path, store, index);
        }
        let content = fs::read(file_path)
            .map_err(|e| format!("Failed to read file {}: {e}", file_path.display()))?;
        (metadata, content)
    } else {
        use std::io::Read;
        let pre_meta = fs::symlink_metadata(file_path)
            .map_err(|e| format!("Failed to inspect file {}: {e}", file_path.display()))?;
        if pre_meta.file_type().is_symlink() {
            return add_symlink(repo_root, file_path, store, index);
        }
        let mut opts = fs::OpenOptions::new();
        opts.read(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
        }
        let mut file = opts.open(file_path).map_err(|_| {
            crate::errors::LitError::with_code(
                crate::errors::ErrorCode::InvalidInput,
                "Unsupported special file type on server entrypoint",
            )
        })?;
        let metadata = file
            .metadata()
            .map_err(|e| format!("Failed to inspect file {}: {e}", file_path.display()))?;
        if !metadata.file_type().is_file() {
            return Err(crate::errors::LitError::with_code(
                crate::errors::ErrorCode::InvalidInput,
                "Unsupported special file type on server entrypoint",
            ));
        }
        let mut content = Vec::new();
        file.read_to_end(&mut content)
            .map_err(|e| format!("Failed to read file {}: {e}", file_path.display()))?;
        (metadata, content)
    };

    let hash = store.write(&Object::Blob(Blob::new(content)))?;
    let rel_path = rel_posix(repo_root, file_path)?;
    let mode = crate::commands::status::regular_file_mode(&metadata);
    index.add(rel_path, hash.to_string(), mode.to_string());

    Ok(())
}

fn add_directory(
    repo_root: &Path,
    dir_path: &Path,
    store: &ObjectStore,
    index: &mut Index,
    allow_special: bool,
) -> Result<usize, crate::errors::LitError> {
    let ignore = if allow_special {
        IgnoreMatcher::load(repo_root)
    } else {
        IgnoreMatcher::load_strict_regular(repo_root).map_err(|e| {
            crate::errors::LitError::with_code(crate::errors::ErrorCode::InvalidInput, e)
        })?
    };
    let gitlink_paths: std::collections::HashSet<String> = index
        .entries
        .iter()
        .filter(|(_, e)| e.mode == "160000")
        .map(|(p, _)| p.clone())
        .collect();
    let mut count = 0usize;
    let dir_rel_prefix = dir_path
        .strip_prefix(repo_root)
        .ok()
        .map(|p| p.to_string_lossy().replace('\\', "/"))
        .unwrap_or_default();
    let prefix_slash = if dir_rel_prefix.is_empty() {
        String::new()
    } else {
        format!("{dir_rel_prefix}/")
    };
    let deleted_tracked: Vec<String> = index
        .entries
        .iter()
        .filter(|(rel, e)| {
            e.mode != "160000"
                && (prefix_slash.is_empty() || rel.starts_with(&prefix_slash))
                && matches!(
                    fs::symlink_metadata(repo_root.join(rel)),
                    Err(err) if err.kind() == ErrorKind::NotFound
                )
        })
        .map(|(rel, _)| rel.clone())
        .collect();
    for rel in deleted_tracked {
        index.remove(&rel);
        count += 1;
    }

    // Ignore rules select untracked files. Still visit tracked descendants.
    let tracked_dirs: HashSet<String> = index
        .entries
        .keys()
        .flat_map(|path| path.match_indices('/').map(|(i, _)| path[..i].to_owned()))
        .collect();
    for entry in WalkDir::new(dir_path).into_iter().filter_entry(|e| {
        if e.depth() == 0 {
            return true;
        }
        let name = e.file_name().to_string_lossy();
        if name == ".lit" || name == ".git" {
            return false;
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
            tracked_dirs.contains(&rel) || !ignore.should_prune_dir(&rel)
        } else {
            true
        }
    }) {
        let entry = entry.map_err(|e| format!("Failed to read directory: {e}"))?;
        let ft = entry.file_type();
        if ft.is_symlink() {
            let rel = entry
                .path()
                .strip_prefix(repo_root)
                .unwrap_or(entry.path())
                .to_string_lossy()
                .replace('\\', "/");
            if gitlink_paths.contains(&rel)
                || (!index.entries.contains_key(&rel) && ignore.is_ignored(&rel, false))
            {
                continue;
            }
            add_symlink(repo_root, entry.path(), store, index)?;
            count += 1;
        } else if ft.is_file() {
            let rel = entry
                .path()
                .strip_prefix(repo_root)
                .unwrap_or(entry.path())
                .to_string_lossy()
                .replace('\\', "/");
            if !index.entries.contains_key(&rel) && ignore.is_ignored(&rel, false) {
                continue;
            }
            add_file(repo_root, entry.path(), store, index, allow_special)?;
            count += 1;
        }
    }

    Ok(count)
}
