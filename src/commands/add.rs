use crate::core::ignore::IgnoreMatcher;
use crate::core::{Blob, Object};
use crate::response::AddResponse;
use crate::storage::{Index, ObjectStore};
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
    execute_locked_in(ctx, files)
}

pub(super) fn execute_locked_in(
    ctx: &crate::context::RepoContext,
    files: Vec<String>,
) -> Result<AddResponse, crate::errors::LitError> {
    let repo_root = &ctx.root;
    let store = ObjectStore::new(repo_root);
    let mut index = Index::load(repo_root)?;

    let mut total_added = 0usize;

    for file_pattern in &files {
        if file_pattern == "." {
            total_added += add_directory(repo_root, repo_root, &store, &mut index)?;
        } else {
            let full_path = ctx.resolve_path(file_pattern)?;

            if !full_path.exists() {
                if !stage_deleted_file(repo_root, &full_path, &mut index) {
                    return Err(format!("File not found: {}", file_pattern).into());
                }
                total_added += 1;
            } else if full_path.is_dir() {
                total_added += add_directory(repo_root, &full_path, &store, &mut index)?;
            } else {
                add_file(repo_root, &full_path, &store, &mut index)?;
                total_added += 1;
            }
        }
    }

    index.save(repo_root)?;

    Ok(AddResponse {
        files_added: total_added,
    })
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

fn add_file(
    repo_root: &Path,
    file_path: &Path,
    store: &ObjectStore,
    index: &mut Index,
) -> Result<(), crate::errors::LitError> {
    // Skip .lit directory
    if file_path.starts_with(repo_root.join(".lit")) {
        return Ok(());
    }

    // Read file content
    let content = fs::read(file_path)
        .map_err(|e| format!("Failed to read file {}: {}", file_path.display(), e))?;

    // Create blob object
    let blob = Blob::new(content);
    let object = Object::Blob(blob);

    // Write to object store
    let hash = store.write(&object)?;

    // Get relative path from repo root
    let rel_path = file_path
        .strip_prefix(repo_root)
        .map_err(|e| format!("Path error: {}", e))?
        .to_string_lossy()
        .replace('\\', "/");

    // Add to index
    let metadata = fs::metadata(file_path).map_err(|e| e.to_string())?;
    let mode = crate::commands::status::regular_file_mode(&metadata);
    index.add(rel_path, hash.to_string(), mode.to_string());

    Ok(())
}

fn add_directory(
    repo_root: &Path,
    dir_path: &Path,
    store: &ObjectStore,
    index: &mut Index,
) -> Result<usize, crate::errors::LitError> {
    let ignore = IgnoreMatcher::load(repo_root);
    let mut count = 0usize;
    for entry in WalkDir::new(dir_path).into_iter().filter_entry(|e| {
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
        let entry = entry.map_err(|e| format!("Failed to read directory: {}", e))?;

        if entry.file_type().is_file() {
            let rel = entry
                .path()
                .strip_prefix(repo_root)
                .unwrap_or(entry.path())
                .to_string_lossy()
                .replace('\\', "/");
            if ignore.is_ignored(&rel, false) {
                continue;
            }
            add_file(repo_root, entry.path(), store, index)?;
            count += 1;
        }
    }

    Ok(count)
}
