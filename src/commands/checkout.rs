use super::worktree::{safe_path, switch_commit, HeadTarget};
use crate::core::refs::{write_ref_cas_locked, ExpectedRef, HeadState};
use crate::core::revparse::resolve_commit;
use crate::core::{read_head_state, read_ref, update_head, Object, ObjectHash};
use crate::errors::LitError;
use crate::response::CheckoutResponse;
use crate::storage::{Index, ObjectStore};
use std::fs;
use std::path::Path;

pub fn execute(target: String, create_new: bool) -> Result<CheckoutResponse, LitError> {
    execute_with_paths(Some(target), create_new, Vec::new())
}

pub fn execute_with_paths(
    target: Option<String>,
    create_new: bool,
    paths: Vec<String>,
) -> Result<CheckoutResponse, LitError> {
    let ctx = crate::context::RepoContext::discover()?;
    let repo_root = ctx.root.clone();
    let _guard = super::transaction::lock_writes(&repo_root)?;
    super::merge::require_inactive(&repo_root)?;
    super::rebase::require_inactive(&repo_root)?;
    super::transaction::require_inactive(&repo_root, "checking out another revision")?;

    // Single-file (or path list) restore: `lit checkout [<rev>] -- <path>...`
    if !paths.is_empty() {
        if create_new {
            return Err("Cannot use -b with path checkout".into());
        }
        let label = target.as_deref().unwrap_or("INDEX").to_string();
        match target.as_deref() {
            Some(rev_spec) => {
                let commit_hash = resolve_commit(&repo_root, rev_spec)?;
                restore_paths(&ctx, Some(&commit_hash), &paths)?;
            }
            None => {
                // Restore working-tree files from `.lit/index` without clobbering staged changes.
                restore_paths(&ctx, None, &paths)?;
            }
        }
        return Ok(CheckoutResponse {
            target: label,
            is_new_branch: false,
            is_detached: false,
        });
    }

    let target = target.ok_or("Checkout target (branch, commit, or -- <file>) is required")?;
    let head_state = read_head_state(&repo_root)?;
    let (old_hash, current_branch) = match &head_state {
        HeadState::Attached { branch, target } => (target.clone(), Some(branch.clone())),
        HeadState::Detached { target } => (target.clone(), None),
        HeadState::Unborn { branch } => {
            return Err(format!(
                "Cannot checkout: branch '{branch}' does not have any commits yet"
            )
            .into());
        }
    };

    if create_new {
        super::remote::validate_ref(&target)?;
        super::reflog::validate_head_reflog(&repo_root, Some(&target))?;
        // Non-clobbering: reject if the branch already exists.
        write_ref_cas_locked(
            &repo_root,
            &format!("heads/{target}"),
            ExpectedRef::Absent,
            &old_hash,
        )?;
        update_head(&repo_root, &target)?;
        // New branch starts from ZERO_HASH -> old_hash; HEAD moves old_hash -> old_hash.
        super::reflog::append_reflog(
            &repo_root,
            &target,
            super::reflog::ZERO_HASH,
            &old_hash,
            "checkout",
            &format!("created branch '{target}'"),
        )?;
        super::reflog::append_reflog(
            &repo_root,
            "HEAD",
            &old_hash,
            &old_hash,
            "checkout",
            &format!("created branch '{target}'"),
        )?;
        return Ok(CheckoutResponse {
            target,
            is_new_branch: true,
            is_detached: false,
        });
    }

    // Validate target before probing `.lit/refs/heads` and treat ENOTDIR as not a local branch.
    let is_local_branch = if crate::core::refs::validate_ref_name(&target).is_ok() {
        let branch_ref_path = repo_root.join(".lit/refs/heads").join(&target);
        match fs::symlink_metadata(&branch_ref_path) {
            Ok(meta) => meta.is_file(),
            Err(e)
                if matches!(
                    e.kind(),
                    std::io::ErrorKind::NotFound | std::io::ErrorKind::NotADirectory
                ) =>
            {
                false
            }
            #[cfg(unix)]
            Err(e) if e.raw_os_error() == Some(libc::ENOTDIR) => false,
            Err(e) => return Err(format!("Failed to inspect branch '{target}': {e}").into()),
        }
    } else {
        false
    };

    if is_local_branch {
        let commit_hash = read_ref(&repo_root, &format!("heads/{target}"))?;
        if current_branch.as_deref() == Some(target.as_str()) && commit_hash == old_hash {
            // Same-branch checkout restores missing/modified tracked files cleanly.
            restore_commit_files(&repo_root, &ObjectHash::from_hex(commit_hash))?;
            return Ok(CheckoutResponse {
                target,
                is_new_branch: false,
                is_detached: false,
            });
        }
        super::reflog::validate_reflog(&repo_root, "HEAD")?;
        switch_commit(
            &repo_root,
            &old_hash,
            &commit_hash,
            HeadTarget::Branch(&target),
        )?;
        // Record only HEAD movement — switching to branch B does not move branch B's ref.
        super::reflog::append_reflog(
            &repo_root,
            "HEAD",
            &old_hash,
            &commit_hash,
            "checkout",
            &format!("moving to {target}"),
        )?;
        return Ok(CheckoutResponse {
            target,
            is_new_branch: false,
            is_detached: false,
        });
    }

    // Otherwise resolve as commit / tag / remote ref / HEAD~N / abbreviated hash.
    let resolved = resolve_commit(&repo_root, &target)?;
    super::reflog::validate_reflog(&repo_root, "HEAD")?;
    switch_commit(
        &repo_root,
        &old_hash,
        resolved.as_str(),
        HeadTarget::Detached,
    )?;
    super::reflog::record_head_move(
        &repo_root,
        None,
        &old_hash,
        resolved.as_str(),
        "checkout",
        &format!("moving to {} (detached)", resolved.short()),
    )?;
    Ok(CheckoutResponse {
        target: resolved.to_string(),
        is_new_branch: false,
        is_detached: true,
    })
}

fn restore_commit_files(repo_root: &Path, commit_hash: &ObjectHash) -> Result<(), LitError> {
    let store = ObjectStore::new(repo_root);
    let commit = match store.read(commit_hash)? {
        Object::Commit(c) => c,
        _ => return Err("Not a commit".into()),
    };
    let tree = match store.read(&commit.tree)? {
        Object::Tree(t) => t,
        _ => return Err("Not a tree".into()),
    };

    let index_path = repo_root.join(".lit").join("index");
    let had_index = index_path.exists();
    let mut index = Index::load(repo_root)?;
    let staging = tempfile::tempdir_in(repo_root.join(".lit")).map_err(|e| e.to_string())?;
    let entries = crate::core::trees::collect_tree_entries_with_gitlinks(&tree, &store, "")?;
    let mut files = Vec::with_capacity(entries.len());
    for (number, (path, entry)) in entries.into_iter().enumerate() {
        // Rebuild a missing index from HEAD, but preserve existing staged entries otherwise.
        if !had_index {
            index.add(path.clone(), entry.hash.to_string(), entry.mode.clone());
        }
        if entry.object_type == "gitlink" || entry.mode == "160000" {
            continue;
        }
        let target = safe_path(repo_root, &path)?;
        if target.symlink_metadata().is_ok_and(|meta| meta.is_dir()) {
            return Err(format!("Cannot replace checkout directory {path}").into());
        }
        let Object::Blob(blob) = store.read(&entry.hash)? else {
            return Err(format!("Expected a blob for {path}").into());
        };
        let prepared = staging.path().join(number.to_string());
        super::worktree::materialize(&prepared, &entry.mode, &blob.content)?;
        files.push((path, prepared));
    }
    let mut created_dirs = Vec::new();
    for (path, prepared) in files {
        let target = safe_path(repo_root, &path)?;
        super::worktree::ensure_parent_dirs_nofollow(repo_root, &path, &mut created_dirs)?;
        // Renaming replaces the directory entry without following its old symlink.
        replace_checkout_file(&prepared, &target)?;
    }
    if !had_index {
        index.save(repo_root)?;
    }
    Ok(())
}

fn restore_paths(
    ctx: &crate::context::RepoContext,
    commit_hash: Option<&ObjectHash>,
    paths: &[String],
) -> Result<(), LitError> {
    let repo_root = &ctx.root;
    let store = ObjectStore::new(repo_root);
    let mut index = Index::load(repo_root)?;

    let entries: std::collections::BTreeMap<String, crate::core::TreeEntry> = match commit_hash {
        Some(hash) => {
            let Object::Commit(commit) = store.read(hash)? else {
                return Err("Not a commit".into());
            };
            let Object::Tree(tree) = store.read(&commit.tree)? else {
                return Err("Not a tree".into());
            };
            crate::core::trees::collect_tree_entries_with_gitlinks(&tree, &store, "")?
                .into_iter()
                .collect()
        }
        None => index
            .entries
            .iter()
            .map(|(p, e)| {
                (
                    p.clone(),
                    crate::core::TreeEntry {
                        mode: e.mode.clone(),
                        name: p.clone(),
                        hash: ObjectHash::from_hex(e.hash.clone()),
                        object_type: if e.mode == "160000" {
                            "gitlink".to_string()
                        } else {
                            "blob".to_string()
                        },
                    },
                )
            })
            .collect(),
    };

    let staging = tempfile::tempdir_in(repo_root.join(".lit")).map_err(|e| e.to_string())?;
    let mut staged_writes = Vec::new();
    let mut counter = 0usize;

    for raw_path in paths {
        let mut normalized = raw_path
            .replace('\\', "/")
            .trim_start_matches("./")
            .trim_end_matches('/')
            .to_string();
        let prefix_str = ctx.invocation_prefix.to_string_lossy().replace('\\', "/");
        if normalized == "." || raw_path == "./" {
            normalized = prefix_str;
        } else if !prefix_str.is_empty() && !normalized.starts_with('/') {
            normalized = format!("{}/{}", prefix_str.trim_end_matches('/'), normalized);
        }
        if normalized.is_empty() {
            // Matching whole repo when invoked as `checkout -- .` at repo root.
            if raw_path != "." && raw_path != "./" {
                return Err("Path cannot be empty".into());
            }
        } else {
            let _ = safe_path(repo_root, &normalized)?;
        }

        let prefix = if normalized.is_empty() {
            String::new()
        } else {
            format!("{normalized}/")
        };
        let matched: Vec<(&String, &crate::core::TreeEntry)> = entries
            .iter()
            .filter(|(k, _)| {
                normalized.is_empty() || k.as_str() == normalized || k.starts_with(&prefix)
            })
            .collect();

        if matched.is_empty() {
            let source = if commit_hash.is_some() {
                "revision"
            } else {
                "index"
            };
            return Err(format!("Pathspec '{raw_path}' did not match any file in {source}").into());
        }

        for (path, entry) in matched {
            if entry.object_type == "gitlink" || entry.mode == "160000" {
                continue;
            }
            let target = safe_path(repo_root, path)?;
            if target.symlink_metadata().is_ok_and(|meta| meta.is_dir()) {
                return Err(format!("Cannot replace checkout directory {path}").into());
            }
            let Object::Blob(blob) = store.read(&entry.hash)? else {
                return Err(format!("Expected a blob for {path}").into());
            };
            let prepared = staging.path().join(counter.to_string());
            counter += 1;
            super::worktree::materialize(&prepared, &entry.mode, &blob.content)?;
            staged_writes.push((
                path.clone(),
                entry.hash.to_string(),
                entry.mode.clone(),
                prepared,
            ));
        }
    }

    let mut created_dirs = Vec::new();
    for (path, hash, mode, prepared) in staged_writes {
        let target = safe_path(repo_root, &path)?;
        super::worktree::ensure_parent_dirs_nofollow(repo_root, &path, &mut created_dirs)?;
        replace_checkout_file(&prepared, &target)?;
        if commit_hash.is_some() {
            index.add(path, hash, mode);
        }
    }
    if commit_hash.is_some() {
        index.save(repo_root)?;
    }
    Ok(())
}

fn replace_checkout_file(prepared: &Path, target: &Path) -> Result<(), LitError> {
    #[cfg(unix)]
    {
        fs::rename(prepared, target).map_err(|e| e.to_string().into())
    }
    #[cfg(windows)]
    {
        use std::io;
        let parent = target.parent().ok_or("Checkout path has no parent")?;
        let mut src = fs::File::open(prepared).map_err(|e| e.to_string())?;
        let mut tmp = tempfile::NamedTempFile::new_in(parent).map_err(|e| e.to_string())?;
        io::copy(&mut src, &mut tmp).map_err(|e| e.to_string())?;
        tmp.as_file().sync_all().map_err(|e| e.to_string())?;
        tmp.persist(target).map_err(|e| e.error.to_string())?;
        let _ = fs::remove_file(prepared);
        Ok(())
    }
}
