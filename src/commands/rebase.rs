use super::merge::{entries as tree_entries, get_commit_tree, read_tree, write_conflict_markers};
use super::worktree::{safe_path, transition_tree, RefPublication};
use crate::core::merge::{
    find_merge_base, has_conflict_markers, is_ancestor, merge_trees, FileMergeStatus, MergeStrategy,
};
use crate::core::refs::HeadState;
use crate::core::revparse::resolve_commit;
use crate::core::trees::build_tree_from_index;
use crate::core::{
    find_repo_root, read_head_state, set_head_detached, write_ref, Blob, Commit, Object, ObjectHash,
};
use crate::errors::LitError;
use crate::response::RebaseResponse;
use crate::storage::{Index, ObjectStore};
use serde::{Deserialize, Serialize};
use std::collections::{HashSet, VecDeque};
use std::fs;
use std::path::Path;

/// Rebase todo entry for interactive rebase
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RebaseTodoEntry {
    pub action: String,
    pub hash: String,
    pub short_hash: String,
    pub message: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
struct RebaseProgress {
    detached: bool,
    current_parent: String,
    next_index: usize,
    replayed: usize,
    #[serde(default)]
    previous_commit: Option<String>,
    #[serde(default)]
    previous_message: Option<String>,
    #[serde(default)]
    conflict_files: Vec<String>,
    #[serde(default)]
    paused_action: Option<String>,
    #[serde(default)]
    paused_message: Option<String>,
    #[serde(default)]
    paused_author: Option<String>,
    /// Tree installed when pausing on a conflict (or after resolving it), so
    /// continuation and abort diff against the paused tree rather than `orig_head`.
    #[serde(default)]
    paused_tree: Option<String>,
    #[serde(default)]
    had_conflict: bool,
}

pub(super) fn require_inactive(root: &Path) -> Result<(), LitError> {
    if root.join(".lit").join("rebase").exists() {
        return Err(
            "A rebase is in progress. Run 'lit rebase --continue' or 'lit rebase --abort'.".into(),
        );
    }
    Ok(())
}

pub fn execute(
    base: String,
    interactive: bool,
    onto: Option<String>,
    abort: bool,
    cont: bool,
) -> Result<RebaseResponse, LitError> {
    execute_with_options(Some(base), interactive, onto, abort, cont)
}

pub fn execute_with_options(
    base: Option<String>,
    interactive: bool,
    onto: Option<String>,
    abort: bool,
    cont: bool,
) -> Result<RebaseResponse, LitError> {
    let repo_root = find_repo_root()?;
    let _guard = super::transaction::lock_writes(&repo_root)?;
    super::merge::require_inactive(&repo_root)?;

    if abort {
        return rebase_abort(&repo_root);
    }

    if cont {
        return rebase_continue(&repo_root);
    }

    let base = base.ok_or("Base branch or commit is required for rebase")?;

    if repo_root.join(".lit").join("rebase").exists() {
        return Err(
            "A rebase is already in progress. Run 'lit rebase --continue' or 'lit rebase --abort'."
                .into(),
        );
    }

    if interactive {
        return rebase_interactive(&repo_root, &base, onto);
    }

    rebase_noninteractive(&repo_root, &base, onto)
}

fn rebase_noninteractive(
    repo_root: &Path,
    base: &str,
    onto: Option<String>,
) -> Result<RebaseResponse, LitError> {
    let store = ObjectStore::new(repo_root);

    let base_hash = resolve_commit(repo_root, base)?;
    let onto_hash = match &onto {
        Some(o) => resolve_commit(repo_root, o)?,
        None => base_hash.clone(),
    };

    let head_state = read_head_state(repo_root)?;
    let (current_branch, head_hash, detached) = match head_state {
        HeadState::Attached { branch, target } => (branch, ObjectHash::from_hex(target), false),
        HeadState::Detached { target } => {
            super::transaction::require_inactive(repo_root, "rebasing on a detached HEAD")?;
            ("HEAD".to_string(), ObjectHash::from_hex(target), true)
        }
        HeadState::Unborn { branch } => {
            return Err(format!("Branch '{branch}' does not have any commits yet").into());
        }
    };

    // H8: Check direct ancestry (already up to date / fast-forward) BEFORE calling
    // find_merge_base, so an older BFS intersection can never replay integrated commits.
    if head_hash == base_hash && onto_hash == base_hash {
        return Ok(RebaseResponse {
            rebased_commits: 0,
            onto: onto_hash.short(),
            branch: current_branch,
            message: "Already up to date, nothing to rebase".to_string(),
            todo: None,
        });
    }
    if onto_hash == base_hash && is_ancestor(&store, &head_hash, &base_hash)? {
        super::reflog::validate_head_reflog(
            repo_root,
            if detached {
                None
            } else {
                Some(current_branch.as_str())
            },
        )?;
        let head_tree = match store.read(&head_hash)? {
            Object::Commit(c) => c.tree,
            _ => return Err("HEAD is not a commit".into()),
        };
        let onto_tree = match store.read(&onto_hash)? {
            Object::Commit(c) => c.tree,
            _ => return Err("Target rebase base is not a commit".into()),
        };
        let publication = if detached {
            RefPublication::Detached {
                hash: onto_hash.as_str(),
            }
        } else {
            RefPublication::Branch {
                name: &current_branch,
                hash: onto_hash.as_str(),
            }
        };
        transition_tree(repo_root, &store, &head_tree, &onto_tree, publication)?;
        super::reflog::record_head_move(
            repo_root,
            if detached {
                None
            } else {
                Some(current_branch.as_str())
            },
            head_hash.as_str(),
            onto_hash.as_str(),
            "rebase",
            &format!("rebase fast-forward to {}", onto_hash.short()),
        )?;
        return Ok(RebaseResponse {
            rebased_commits: 0,
            onto: onto_hash.short(),
            branch: current_branch,
            message: format!("Fast-forwarded to {}", onto_hash.short()),
            todo: None,
        });
    }

    let fork_point = find_merge_base(&store, &head_hash, &base_hash)?;
    let commits_to_replay = collect_commits_since(&store, &head_hash, fork_point.as_ref())?;

    if commits_to_replay.is_empty() {
        if onto_hash != head_hash {
            super::reflog::validate_head_reflog(
                repo_root,
                if detached {
                    None
                } else {
                    Some(current_branch.as_str())
                },
            )?;
            let head_tree = match store.read(&head_hash)? {
                Object::Commit(c) => c.tree,
                _ => return Err("HEAD is not a commit".into()),
            };
            let onto_tree = match store.read(&onto_hash)? {
                Object::Commit(c) => c.tree,
                _ => return Err("Target rebase onto is not a commit".into()),
            };
            let publication = if detached {
                RefPublication::Detached {
                    hash: onto_hash.as_str(),
                }
            } else {
                RefPublication::Branch {
                    name: &current_branch,
                    hash: onto_hash.as_str(),
                }
            };
            transition_tree(repo_root, &store, &head_tree, &onto_tree, publication)?;
            super::reflog::record_head_move(
                repo_root,
                if detached {
                    None
                } else {
                    Some(current_branch.as_str())
                },
                head_hash.as_str(),
                onto_hash.as_str(),
                "rebase",
                &format!("rebase onto {}", onto_hash.short()),
            )?;
            return Ok(RebaseResponse {
                rebased_commits: 0,
                onto: onto_hash.short(),
                branch: current_branch,
                message: format!("Moved to {}", onto_hash.short()),
                todo: None,
            });
        }
        return Ok(RebaseResponse {
            rebased_commits: 0,
            onto: onto_hash.short(),
            branch: current_branch,
            message: "Already up to date, nothing to rebase".to_string(),
            todo: None,
        });
    }

    let todo: Vec<RebaseTodoEntry> = commits_to_replay
        .iter()
        .rev()
        .map(|(hash, commit)| RebaseTodoEntry {
            action: "pick".to_string(),
            hash: hash.clone(),
            short_hash: hash[..16.min(hash.len())].to_string(),
            message: commit.message.clone(),
        })
        .collect();

    let progress = RebaseProgress {
        detached,
        current_parent: onto_hash.to_string(),
        next_index: 0,
        replayed: 0,
        ..Default::default()
    };
    super::reflog::validate_head_reflog(
        repo_root,
        if detached {
            None
        } else {
            Some(current_branch.as_str())
        },
    )?;

    save_rebase_state(
        repo_root,
        &current_branch,
        head_hash.as_str(),
        onto_hash.as_str(),
        &todo,
        &progress,
    )?;

    let result = run_rebase_loop(
        repo_root,
        &store,
        &current_branch,
        head_hash.as_str(),
        onto_hash.as_str(),
        &todo,
        progress,
    );
    if result.is_err() {
        // C1: Clean up rebase metadata if a non-interactive rebase failed BEFORE pausing
        // on a conflict (e.g. dirty worktree rejection), so no stale checkpoint remains.
        let paused = fs::read_to_string(repo_root.join(".lit/rebase/progress.json"))
            .ok()
            .and_then(|s| serde_json::from_str::<RebaseProgress>(&s).ok())
            .is_some_and(|p| !p.conflict_files.is_empty());
        if !paused {
            let _ = cleanup_rebase_state(repo_root);
        }
    }
    result
}

fn rebase_interactive(
    repo_root: &Path,
    base: &str,
    onto: Option<String>,
) -> Result<RebaseResponse, LitError> {
    let store = ObjectStore::new(repo_root);

    let base_hash = resolve_commit(repo_root, base)?;
    let onto_hash = match &onto {
        Some(o) => resolve_commit(repo_root, o)?,
        None => base_hash.clone(),
    };
    let head_state = read_head_state(repo_root)?;
    let (current_branch, head_hash, detached) = match head_state {
        HeadState::Attached { branch, target } => (branch, ObjectHash::from_hex(target), false),
        HeadState::Detached { target } => {
            super::transaction::require_inactive(repo_root, "rebasing on a detached HEAD")?;
            ("HEAD".to_string(), ObjectHash::from_hex(target), true)
        }
        HeadState::Unborn { branch } => {
            return Err(format!("Branch '{branch}' does not have any commits yet").into());
        }
    };

    // H8: If HEAD is already an ancestor of `base` (even when `onto != base`),
    // there are no unique commits on this branch to replay.
    if is_ancestor(&store, &head_hash, &base_hash)? {
        return Ok(RebaseResponse {
            rebased_commits: 0,
            onto: onto_hash.short(),
            branch: current_branch,
            message: "Nothing to rebase".to_string(),
            todo: None,
        });
    }

    let fork_point = find_merge_base(&store, &head_hash, &base_hash)?;
    let commits = collect_commits_since(&store, &head_hash, fork_point.as_ref())?;

    if commits.is_empty() {
        return Ok(RebaseResponse {
            rebased_commits: 0,
            onto: onto_hash.short(),
            branch: current_branch,
            message: "Nothing to rebase".to_string(),
            todo: None,
        });
    }

    let todo: Vec<RebaseTodoEntry> = commits
        .iter()
        .rev()
        .map(|(hash, commit)| RebaseTodoEntry {
            action: "pick".to_string(),
            hash: hash.clone(),
            short_hash: hash[..16.min(hash.len())].to_string(),
            message: commit.message.clone(),
        })
        .collect();

    let progress = RebaseProgress {
        detached,
        current_parent: onto_hash.to_string(),
        next_index: 0,
        replayed: 0,
        ..Default::default()
    };

    save_rebase_state(
        repo_root,
        &current_branch,
        head_hash.as_str(),
        onto_hash.as_str(),
        &todo,
        &progress,
    )?;

    Ok(RebaseResponse {
        rebased_commits: 0,
        onto: onto_hash.short(),
        branch: current_branch,
        message: format!(
            "Interactive rebase started with {} commit(s). Edit .lit/rebase/todo.json and run `lit rebase --continue`",
            todo.len()
        ),
        todo: Some(serde_json::to_value(&todo).unwrap_or_default()),
    })
}

fn rebase_continue(repo_root: &Path) -> Result<RebaseResponse, LitError> {
    let rebase_dir = repo_root.join(".lit").join("rebase");
    if !rebase_dir.exists() {
        return Err("No rebase in progress".into());
    }

    let store = ObjectStore::new(repo_root);
    let branch = fs::read_to_string(rebase_dir.join("branch"))
        .map_err(|e| format!("Failed to read rebase state: {}", e))?
        .trim()
        .to_string();
    let orig_head = fs::read_to_string(rebase_dir.join("orig_head"))
        .map_err(|e| format!("Failed to read rebase state: {}", e))?
        .trim()
        .to_string();
    let onto_hash = fs::read_to_string(rebase_dir.join("onto"))
        .map_err(|e| format!("Failed to read rebase state: {}", e))?
        .trim()
        .to_string();

    let todo_json = fs::read_to_string(rebase_dir.join("todo.json"))
        .map_err(|e| format!("Failed to read rebase todo: {}", e))?;
    let todo: Vec<RebaseTodoEntry> = serde_json::from_str(&todo_json)
        .map_err(|e| format!("Failed to parse rebase todo: {}", e))?;

    let mut progress: RebaseProgress = match fs::read_to_string(rebase_dir.join("progress.json")) {
        Ok(data) => serde_json::from_str(&data)
            .map_err(|e| format!("Failed to parse rebase progress: {}", e))?,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => RebaseProgress {
            detached: branch == "HEAD",
            current_parent: onto_hash.clone(),
            ..Default::default()
        },
        Err(e) => return Err(format!("Failed to read rebase progress: {}", e).into()),
    };

    // Guard against intervening branch switches or commits made after pausing.
    verify_rebase_head(repo_root, &branch, &orig_head, progress.detached)?;
    if progress.detached {
        super::transaction::require_inactive(repo_root, "continuing rebase on a detached HEAD")?;
    }
    super::reflog::validate_head_reflog(
        repo_root,
        if progress.detached {
            None
        } else {
            Some(branch.as_str())
        },
    )?;

    // If paused on a conflict, validate markers are cleared and finalize the paused commit.
    if !progress.conflict_files.is_empty() {
        if !repo_root.join(".lit").join("index").exists() {
            return Err(
                "Staging index (.lit/index) is missing; refusing to continue rebase".into(),
            );
        }
        let mut index = Index::load(repo_root)?;
        // H1: Build the resolved commit tree from `paused_tree` updated ONLY with
        // `progress.conflict_files`, so unrelated staged changes are never swept into it!
        let base_paused_tree_hash = match &progress.paused_tree {
            Some(h) => ObjectHash::from_hex(h.clone()),
            None => match store.read(&ObjectHash::from_hex(orig_head.clone()))? {
                Object::Commit(c) => c.tree,
                _ => return Err("Original HEAD is not a commit".into()),
            },
        };
        let base_paused_tree = read_tree(&store, &base_paused_tree_hash)?;
        let mut resolved_entries: std::collections::BTreeMap<String, (String, String)> =
            crate::core::trees::collect_tree_entries_with_gitlinks(&base_paused_tree, &store, "")?
                .into_iter()
                .map(|(p, e)| (p, (e.hash.to_string(), e.mode)))
                .collect();

        for path in &progress.conflict_files {
            let full = safe_path(repo_root, path)?;
            match full.symlink_metadata() {
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                    index.remove(path);
                    resolved_entries.remove(path);
                }
                Err(e) => return Err(format!("Failed to inspect '{path}': {e}").into()),
                Ok(meta) if meta.file_type().is_symlink() => {
                    #[cfg(unix)]
                    {
                        use std::os::unix::ffi::OsStrExt;
                        let target = fs::read_link(&full)
                            .map_err(|e| format!("Failed to read symlink '{path}': {e}"))?;
                        let blob_hash = store.write(&Object::Blob(Blob::new(
                            target.as_os_str().as_bytes().to_vec(),
                        )))?;
                        index.add(path.clone(), blob_hash.to_string(), "120000".to_string());
                        resolved_entries
                            .insert(path.clone(), (blob_hash.to_string(), "120000".to_string()));
                    }
                    #[cfg(not(unix))]
                    {
                        return Err(format!(
                            "Unsupported symlink conflict resolution for '{path}'"
                        )
                        .into());
                    }
                }
                Ok(meta) if meta.is_file() => {
                    let bytes =
                        fs::read(&full).map_err(|e| format!("Failed to read '{path}': {e}"))?;
                    if let Ok(text) = std::str::from_utf8(&bytes) {
                        if has_conflict_markers(text) {
                            return Err(format!(
                                "Unresolved conflict markers remain in '{path}'. Resolve conflicts before running 'lit rebase --continue'."
                            )
                            .into());
                        }
                    }
                    let blob_hash = store.write(&Object::Blob(Blob::new(bytes)))?;
                    let mode = super::status::regular_file_mode(&meta).to_string();
                    index.add(path.clone(), blob_hash.to_string(), mode.clone());
                    resolved_entries.insert(path.clone(), (blob_hash.to_string(), mode));
                }
                Ok(_) => {
                    return Err(format!(
                        "Conflicting path '{path}' must be a regular file, symlink, or deleted to continue rebase"
                    )
                    .into());
                }
            }
        }
        index.save(repo_root)?;

        let tree_hash = build_tree_from_index(
            &store,
            resolved_entries.into_iter().map(|(p, (h, m))| (p, h, m)),
        )?;

        let action = progress
            .paused_action
            .take()
            .unwrap_or_else(|| "pick".to_string());
        let commit_msg = progress.paused_message.take().unwrap_or_default();
        let author = progress.paused_author.take().unwrap_or_else(default_author);

        apply_commit_result(
            &store,
            &mut progress,
            &action,
            tree_hash.clone(),
            author,
            commit_msg,
        )?;
        progress.conflict_files.clear();
        progress.paused_tree = Some(tree_hash.to_string());
        progress.next_index += 1;
        save_rebase_state(repo_root, &branch, &orig_head, &onto_hash, &todo, &progress)?;
    }

    run_rebase_loop(
        repo_root, &store, &branch, &orig_head, &onto_hash, &todo, progress,
    )
}

#[allow(clippy::too_many_arguments)]
fn run_rebase_loop(
    repo_root: &Path,
    store: &ObjectStore,
    branch: &str,
    orig_head: &str,
    onto_hash: &str,
    todo: &[RebaseTodoEntry],
    mut progress: RebaseProgress,
) -> Result<RebaseResponse, LitError> {
    while progress.next_index < todo.len() {
        let entry = &todo[progress.next_index];
        let action = entry.action.as_str();
        match action {
            "drop" | "d" => {
                progress.next_index += 1;
                continue;
            }
            "pick" | "p" | "reword" | "r" | "squash" | "s" | "fixup" | "f" => {
                if matches!(action, "squash" | "s" | "fixup" | "f")
                    && progress.previous_commit.is_none()
                {
                    return Err(format!(
                        "Cannot '{action}' the first commit (no previous commit to combine into)"
                    )
                    .into());
                }

                let hash = resolve_commit(repo_root, &entry.hash)?;
                let commit = match store.read(&hash)? {
                    Object::Commit(c) => c,
                    _ => return Err(format!("'{}' is not a commit", entry.hash).into()),
                };

                let orig_parent_tree = match commit.parents.first() {
                    Some(orig_parent) => Some(get_commit_tree(store, orig_parent)?),
                    None => None,
                };
                let current_parent_obj = ObjectHash::from_hex(progress.current_parent.clone());
                let ours_tree = get_commit_tree(store, &current_parent_obj)?;
                let theirs_tree = read_tree(store, &commit.tree)?;

                let merge_result = merge_trees(
                    store,
                    orig_parent_tree.as_ref(),
                    &ours_tree,
                    &theirs_tree,
                    MergeStrategy::Recursive,
                )?;
                let merged_tree_hash = merge_result
                    .tree
                    .ok_or("Rebase merge failed to produce a tree")?;

                let message = if matches!(action, "reword" | "r") {
                    entry.message.clone()
                } else {
                    commit.message.clone()
                };

                if merge_result.has_conflicts {
                    let base_entries = orig_parent_tree
                        .as_ref()
                        .map(|t| tree_entries(store, t))
                        .transpose()?
                        .unwrap_or_default();
                    let ours_entries = tree_entries(store, &ours_tree)?;
                    let theirs_entries = tree_entries(store, &theirs_tree)?;
                    let mut planned = tree_entries(store, &read_tree(store, &merged_tree_hash)?)?;

                    write_conflict_markers(
                        store,
                        &merge_result.file_results,
                        &base_entries,
                        &ours_entries,
                        &theirs_entries,
                        &entry.short_hash,
                        &mut planned,
                    )?;

                    let planned_tree_hash = crate::core::trees::build_flat_tree(
                        store,
                        &planned.into_iter().collect::<Vec<_>>(),
                    )?;
                    let source_tree_hash = match &progress.paused_tree {
                        Some(h) => ObjectHash::from_hex(h.clone()),
                        None => match store.read(&ObjectHash::from_hex(orig_head.to_string()))? {
                            Object::Commit(c) => c.tree,
                            _ => return Err("Original HEAD is not a commit".into()),
                        },
                    };
                    transition_tree(
                        repo_root,
                        store,
                        &source_tree_hash,
                        &planned_tree_hash,
                        RefPublication::None,
                    )?;

                    let conflicts: Vec<String> = merge_result
                        .file_results
                        .into_iter()
                        .filter(|r| r.status == FileMergeStatus::Conflict)
                        .map(|r| r.path)
                        .collect();
                    progress.conflict_files = conflicts.clone();
                    progress.paused_action = Some(action.to_string());
                    progress.paused_message = Some(message);
                    progress.paused_author = Some(commit.author);
                    progress.paused_tree = Some(planned_tree_hash.to_string());
                    progress.had_conflict = true;
                    save_rebase_state(repo_root, branch, orig_head, onto_hash, todo, &progress)?;

                    return Err(format!(
                        "CONFLICT during rebase of {} in: {}. Resolve conflicts, remove markers, and run 'lit rebase --continue' (or 'lit rebase --abort').",
                        entry.short_hash,
                        conflicts.join(", ")
                    )
                    .into());
                }

                apply_commit_result(
                    store,
                    &mut progress,
                    action,
                    merged_tree_hash,
                    commit.author,
                    message,
                )?;
                progress.next_index += 1;
            }
            other => {
                return Err(format!("Unknown rebase action: '{other}'").into());
            }
        }
    }

    // Rebase complete: update working tree/index and publish branch or detached HEAD safely.
    let final_hash = ObjectHash::from_hex(progress.current_parent.clone());
    let final_tree = match store.read(&final_hash)? {
        Object::Commit(c) => c.tree,
        _ => return Err("Rebased HEAD is not a commit".into()),
    };
    let orig_tree = match store.read(&ObjectHash::from_hex(orig_head.to_string()))? {
        Object::Commit(c) => c.tree,
        _ => return Err("Original HEAD is not a commit".into()),
    };

    let source_tree = match &progress.paused_tree {
        Some(h) => ObjectHash::from_hex(h.clone()),
        None => orig_tree,
    };
    let publication = if progress.detached {
        RefPublication::Detached {
            hash: final_hash.as_str(),
        }
    } else {
        RefPublication::Branch {
            name: branch,
            hash: final_hash.as_str(),
        }
    };
    transition_tree(repo_root, store, &source_tree, &final_tree, publication)?;

    if progress.detached {
        super::reflog::record_head_move(
            repo_root,
            None,
            orig_head,
            final_hash.as_str(),
            "rebase",
            &format!("rebase finished on {}", final_hash.short()),
        )?;
    } else {
        super::reflog::record_head_move(
            repo_root,
            Some(branch),
            orig_head,
            final_hash.as_str(),
            "rebase",
            &format!(
                "rebase finished: {branch} onto {}",
                &onto_hash[..16.min(onto_hash.len())]
            ),
        )?;
    }

    cleanup_rebase_state(repo_root)?;

    Ok(RebaseResponse {
        rebased_commits: progress.replayed,
        onto: onto_hash[..16.min(onto_hash.len())].to_string(),
        branch: branch.to_string(),
        message: format!(
            "Successfully rebased {} commit(s) onto {}",
            progress.replayed,
            &onto_hash[..16.min(onto_hash.len())]
        ),
        todo: None,
    })
}

fn apply_commit_result(
    store: &ObjectStore,
    progress: &mut RebaseProgress,
    action: &str,
    tree_hash: ObjectHash,
    author: String,
    message: String,
) -> Result<(), LitError> {
    match action {
        "squash" | "s" | "fixup" | "f" => {
            let prev_hash = progress
                .previous_commit
                .as_ref()
                .ok_or("No previous commit to squash/fixup into")?;
            let prev_obj = match store.read(&ObjectHash::from_hex(prev_hash.clone()))? {
                Object::Commit(c) => c,
                _ => return Err("Previous rebased commit not found".into()),
            };
            let prev_msg = progress
                .previous_message
                .clone()
                .unwrap_or_else(|| prev_obj.message.clone());
            let combined_message = if matches!(action, "squash" | "s") {
                format!("{prev_msg}\n\n{message}")
            } else {
                prev_msg
            };
            let new_commit = Commit::new(
                tree_hash,
                prev_obj.parents,
                prev_obj.author,
                combined_message.clone(),
            );
            let new_hash = store.write(&Object::Commit(new_commit))?;
            progress.current_parent = new_hash.to_string();
            progress.previous_commit = Some(new_hash.to_string());
            progress.previous_message = Some(combined_message);
        }
        _ => {
            let parent_obj = ObjectHash::from_hex(progress.current_parent.clone());
            let new_commit = Commit::new(tree_hash, vec![parent_obj], author, message.clone());
            let new_hash = store.write(&Object::Commit(new_commit))?;
            progress.current_parent = new_hash.to_string();
            progress.previous_commit = Some(new_hash.to_string());
            progress.previous_message = Some(message);
            progress.replayed += 1;
        }
    }
    Ok(())
}

fn rebase_abort(repo_root: &Path) -> Result<RebaseResponse, LitError> {
    let rebase_dir = repo_root.join(".lit").join("rebase");
    if !rebase_dir.exists() {
        return Err("No rebase in progress".into());
    }

    let store = ObjectStore::new(repo_root);
    let branch = fs::read_to_string(rebase_dir.join("branch"))
        .map_err(|e| format!("Failed to read rebase state: {}", e))?
        .trim()
        .to_string();
    let orig_head = fs::read_to_string(rebase_dir.join("orig_head"))
        .map_err(|e| format!("Failed to read rebase state: {}", e))?
        .trim()
        .to_string();
    let progress_opt = fs::read_to_string(rebase_dir.join("progress.json"))
        .ok()
        .and_then(|s| serde_json::from_str::<RebaseProgress>(&s).ok());
    let detached = branch == "HEAD" || progress_opt.as_ref().is_some_and(|p| p.detached);

    // Verify HEAD still belongs to this rebase before touching worktree or refs.
    verify_rebase_head(repo_root, &branch, &orig_head, detached)?;
    if detached {
        super::transaction::require_inactive(repo_root, "aborting rebase on a detached HEAD")?;
    }

    let orig_obj = ObjectHash::from_hex(orig_head.clone());
    let orig_tree = match store.read(&orig_obj)? {
        Object::Commit(c) => c.tree,
        _ => return Err("Original HEAD is not a commit".into()),
    };
    // Always use safe transition_tree against `paused_tree` so abort never destroys
    // unrelated unstaged edits or unrelated staged additions.
    let source_tree = progress_opt
        .as_ref()
        .and_then(|p| p.paused_tree.as_deref())
        .map(|h| ObjectHash::from_hex(h.to_string()))
        .unwrap_or_else(|| orig_tree.clone());
    // Restore paused conflict files back to their paused_tree content so edited
    // conflict files do not block `lit rebase --abort`, while still protecting all
    // unrelated dirty/untracked files via `transition_tree`.
    if let Some(ref progress) = progress_opt {
        if let Some(ref paused_tree_hex) = progress.paused_tree {
            if !progress.conflict_files.is_empty() {
                let Object::Tree(ptree) =
                    store.read(&ObjectHash::from_hex(paused_tree_hex.clone()))?
                else {
                    return Err("Paused rebase tree is invalid".into());
                };
                let p_entries: std::collections::BTreeMap<String, crate::core::TreeEntry> =
                    crate::core::trees::collect_tree_entries_with_gitlinks(&ptree, &store, "")?
                        .into_iter()
                        .collect();
                let mut index = Index::load(repo_root)?;
                let mut created_dirs = Vec::new();
                for path in &progress.conflict_files {
                    let target = safe_path(repo_root, path)?;
                    if let Some(entry) = p_entries.get(path) {
                        if entry.object_type == "gitlink" || entry.mode == "160000" {
                            continue;
                        }
                        let Object::Blob(blob) = store.read(&entry.hash)? else {
                            return Err(format!("Expected blob for conflict file '{path}'").into());
                        };
                        super::worktree::ensure_parent_dirs_nofollow(
                            repo_root,
                            path,
                            &mut created_dirs,
                        )?;
                        let _ = fs::remove_file(&target);
                        super::worktree::materialize(&target, &entry.mode, &blob.content)?;
                        index.add(path.clone(), entry.hash.to_string(), entry.mode.clone());
                    } else if target
                        .symlink_metadata()
                        .is_ok_and(|m| m.is_file() || m.file_type().is_symlink())
                    {
                        fs::remove_file(&target).map_err(|e| e.to_string())?;
                        index.remove(path);
                    }
                }
                index.save(repo_root)?;
            }
        }
    }
    if source_tree != orig_tree {
        transition_tree(
            repo_root,
            &store,
            &source_tree,
            &orig_tree,
            RefPublication::None,
        )?;
    }

    if detached {
        set_head_detached(repo_root, &orig_head)?;
        super::reflog::record_head_move(
            repo_root,
            None,
            &orig_head,
            &orig_head,
            "rebase",
            "rebase aborted",
        )?;
    } else {
        write_ref(repo_root, &format!("heads/{branch}"), &orig_head)?;
        super::reflog::record_head_move(
            repo_root,
            Some(&branch),
            &orig_head,
            &orig_head,
            "rebase",
            "rebase aborted",
        )?;
    }

    cleanup_rebase_state(repo_root)?;

    Ok(RebaseResponse {
        rebased_commits: 0,
        onto: String::new(),
        branch,
        message: "Rebase aborted, HEAD restored to original position".to_string(),
        todo: None,
    })
}

fn collect_commits_since(
    store: &ObjectStore,
    head: &ObjectHash,
    stop_at: Option<&ObjectHash>,
) -> Result<Vec<(String, Commit)>, String> {
    // Exclude all ancestors of stop_at so merges/diverged bases don't replay base commits.
    let mut base_ancestors = HashSet::new();
    if let Some(base) = stop_at {
        let mut queue = VecDeque::new();
        queue.push_back(base.clone());
        while let Some(h) = queue.pop_front() {
            if !base_ancestors.insert(h.to_string()) {
                continue;
            }
            match store.read(&h)? {
                Object::Commit(c) => {
                    for p in c.parents {
                        queue.push_back(p);
                    }
                }
                other => {
                    return Err(format!(
                        "Expected commit object for {}, found {}",
                        h.short(),
                        other.type_name()
                    ));
                }
            }
        }
    }

    let mut commits = Vec::new();
    let mut current = head.clone();
    loop {
        if base_ancestors.contains(current.as_str()) {
            break;
        }
        let commit = match store.read(&current)? {
            Object::Commit(c) => c,
            _ => return Err("Not a commit in history".into()),
        };
        let parent = commit.parents.first().cloned();
        commits.push((current.to_string(), commit));
        match parent {
            Some(p) => current = p,
            None => break,
        }
    }
    Ok(commits)
}

fn verify_rebase_head(
    repo_root: &Path,
    expected_branch: &str,
    expected_orig_head: &str,
    expected_detached: bool,
) -> Result<(), LitError> {
    match read_head_state(repo_root)? {
        HeadState::Attached { branch, target }
            if !expected_detached && branch == expected_branch && target == expected_orig_head =>
        {
            Ok(())
        }
        HeadState::Detached { target } if expected_detached && target == expected_orig_head => {
            Ok(())
        }
        _ => Err(format!(
            "HEAD changed since rebase started (expected {expected_branch} at {}). Restore the original checkout before continuing or aborting.",
            &expected_orig_head[..16.min(expected_orig_head.len())]
        )
        .into()),
    }
}

fn default_author() -> String {
    std::env::var("USER")
        .or_else(|_| std::env::var("USERNAME"))
        .unwrap_or_else(|_| "Unknown".to_string())
}

fn save_rebase_state(
    repo_root: &Path,
    branch: &str,
    orig_head: &str,
    onto: &str,
    todo: &[RebaseTodoEntry],
    progress: &RebaseProgress,
) -> Result<(), LitError> {
    let rebase_dir = repo_root.join(".lit").join("rebase");
    fs::create_dir_all(&rebase_dir)
        .map_err(|e| format!("Failed to create rebase directory: {}", e))?;
    super::worktree::replace(&rebase_dir.join("branch"), branch.as_bytes())?;
    super::worktree::replace(&rebase_dir.join("orig_head"), orig_head.as_bytes())?;
    super::worktree::replace(&rebase_dir.join("onto"), onto.as_bytes())?;
    let todo_bytes = serde_json::to_vec_pretty(todo)
        .map_err(|e| format!("Failed to serialize rebase todo: {}", e))?;
    super::worktree::replace(&rebase_dir.join("todo.json"), &todo_bytes)?;
    let progress_bytes = serde_json::to_vec_pretty(progress)
        .map_err(|e| format!("Failed to serialize rebase progress: {}", e))?;
    super::worktree::replace(&rebase_dir.join("progress.json"), &progress_bytes)?;
    Ok(())
}

fn cleanup_rebase_state(repo_root: &Path) -> Result<(), LitError> {
    let rebase_dir = repo_root.join(".lit").join("rebase");
    if rebase_dir.exists() {
        fs::remove_dir_all(&rebase_dir)
            .map_err(|e| format!("Failed to clean up rebase state: {}", e))?;
    }
    Ok(())
}
