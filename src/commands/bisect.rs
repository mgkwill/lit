use super::worktree::{transition_tree, RefPublication};
use crate::core::refs::HeadState;
use crate::core::revparse::resolve_commit;
use crate::core::{find_repo_root, read_head_state, update_head, Object, ObjectHash};
use crate::errors::LitError;
use crate::response::BisectResponse;
use crate::storage::ObjectStore;
use serde::{Deserialize, Serialize};
use std::collections::{HashSet, VecDeque};
use std::fs;
use std::path::Path;

#[derive(Debug, Clone, Serialize, Deserialize)]
struct BisectState {
    good: Vec<String>,
    bad: Vec<String>,
    current: Option<String>,
    remaining: Vec<String>,
    steps: usize,
    #[serde(default)]
    orig_branch: Option<String>,
    #[serde(default)]
    orig_commit: Option<String>,
}

pub fn execute(command: Option<crate::BisectCommands>) -> Result<BisectResponse, LitError> {
    let repo_root = find_repo_root()?;
    let _guard = if command.is_none() {
        None
    } else {
        Some(super::transaction::lock_writes(&repo_root)?)
    };
    if command.is_some() {
        super::merge::require_inactive(&repo_root)?;
        super::rebase::require_inactive(&repo_root)?;
        super::transaction::require_inactive(&repo_root, "bisecting")?;
    }

    match command {
        Some(crate::BisectCommands::Start) => bisect_start(&repo_root),
        Some(crate::BisectCommands::Good { commit }) => bisect_mark(&repo_root, &commit, true),
        Some(crate::BisectCommands::Bad { commit }) => bisect_mark(&repo_root, &commit, false),
        Some(crate::BisectCommands::Reset) => bisect_reset(&repo_root),
        None => {
            let state = load_bisect_state(&repo_root)?;
            Ok(BisectResponse {
                action: "status".to_string(),
                current: state
                    .current
                    .as_ref()
                    .map(|c| c[..16.min(c.len())].to_string()),
                remaining: state.remaining.len(),
                steps: state.steps,
                message: format!("Bisecting: {} commits left to test", state.remaining.len()),
            })
        }
    }
}

fn bisect_start(repo_root: &Path) -> Result<BisectResponse, LitError> {
    if repo_root.join(".lit").join("bisect.json").exists() {
        return Err(
            "A bisect session is already in progress. Run `lit bisect reset` first.".into(),
        );
    }
    let (orig_branch, orig_commit) = match read_head_state(repo_root) {
        Ok(HeadState::Attached { branch, target }) => (Some(branch), Some(target)),
        Ok(HeadState::Detached { target }) => (None, Some(target)),
        Ok(HeadState::Unborn { branch }) => (Some(branch), None),
        Err(e) => return Err(e.into()),
    };

    let state = BisectState {
        good: Vec::new(),
        bad: Vec::new(),
        current: None,
        remaining: Vec::new(),
        steps: 0,
        orig_branch,
        orig_commit,
    };

    save_bisect_state(repo_root, &state)?;

    Ok(BisectResponse {
        action: "start".to_string(),
        current: None,
        remaining: 0,
        steps: 0,
        message: "Bisect started. Mark commits as good or bad.".to_string(),
    })
}

fn bisect_mark(repo_root: &Path, commit: &str, is_good: bool) -> Result<BisectResponse, LitError> {
    let mut state = load_bisect_state(repo_root)?;
    let store = ObjectStore::new(repo_root);

    let hash = resolve_commit(repo_root, commit)?.to_string();

    if is_good {
        if state.bad.contains(&hash) {
            return Err("Commit is already marked as bad".into());
        }
        if !state.good.contains(&hash) {
            state.good.push(hash.clone());
        }
    } else {
        if state.good.contains(&hash) {
            return Err("Commit is already marked as good".into());
        }
        if !state.bad.contains(&hash) {
            state.bad.push(hash.clone());
        }
    }

    if state.good.is_empty() || state.bad.is_empty() {
        save_bisect_state(repo_root, &state)?;
        return Ok(BisectResponse {
            action: if is_good { "good" } else { "bad" }.to_string(),
            current: None,
            remaining: 0,
            steps: 0,
            message: format!(
                "Marked {} as {}. Need both good and bad commits to start bisecting.",
                &hash[..16.min(hash.len())],
                if is_good { "good" } else { "bad" }
            ),
        });
    }

    // Collect ancestors of all known good commits.
    let good_ancestors = collect_ancestors(&store, &state.good)?;

    // Pick the earliest known bad commit (one that has no other known bad commit as ancestor).
    let bad_set: HashSet<&str> = state.bad.iter().map(|s| s.as_str()).collect();
    let mut target_bad = state.bad.last().unwrap().clone();
    for b in &state.bad {
        let anc = collect_ancestors(&store, std::slice::from_ref(b))?;
        if !anc
            .iter()
            .any(|a| a.as_str() != b.as_str() && bad_set.contains(a.as_str()))
        {
            target_bad = b.clone();
            break;
        }
    }

    if good_ancestors.contains(&target_bad) {
        return Err("Good commit must be an ancestor of the bad commit (good >= bad)".into());
    }

    // Collect all commits reachable from `target_bad` excluding `good_ancestors` AND `target_bad` itself.
    let untested = collect_untested(&store, &target_bad, &good_ancestors)?;
    state.remaining = untested;

    if state.remaining.is_empty() {
        // Adjacent commits: `target_bad` is the first bad commit!
        state.current = Some(target_bad.clone());
        checkout_detached(repo_root, &store, &target_bad)?;
        save_bisect_state(repo_root, &state)?;
        let short = target_bad[..16.min(target_bad.len())].to_string();
        return Ok(BisectResponse {
            action: if is_good { "good" } else { "bad" }.to_string(),
            current: Some(short.clone()),
            remaining: 0,
            steps: state.steps,
            message: format!("First bad commit: {short}"),
        });
    }

    let mid = state.remaining.len() / 2;
    let mid_hash = state.remaining[mid].clone();
    state.current = Some(mid_hash.clone());
    state.steps += 1;

    checkout_detached(repo_root, &store, &mid_hash)?;

    let est_steps = ((state.remaining.len() + 1) as f64).log2().ceil() as usize;
    save_bisect_state(repo_root, &state)?;

    let current_short = mid_hash[..16.min(mid_hash.len())].to_string();

    Ok(BisectResponse {
        action: if is_good { "good" } else { "bad" }.to_string(),
        current: Some(current_short),
        remaining: state.remaining.len(),
        steps: est_steps,
        message: format!(
            "Bisecting: {} commits left to test (~{} steps)",
            state.remaining.len(),
            est_steps
        ),
    })
}

fn bisect_reset(repo_root: &Path) -> Result<BisectResponse, LitError> {
    let bisect_path = repo_root.join(".lit").join("bisect.json");
    if bisect_path.exists() {
        let state = load_bisect_state(repo_root)?;
        let store = ObjectStore::new(repo_root);
        let old_head = match read_head_state(repo_root)? {
            HeadState::Attached { target, .. } | HeadState::Detached { target } => Some(target),
            HeadState::Unborn { .. } => None,
        };
        let (target_commit, target_branch) = if let Some(branch) = &state.orig_branch {
            match crate::core::refs::read_ref(repo_root, &format!("heads/{branch}")) {
                Ok(tip) => (Some(tip), Some(branch.as_str())),
                Err(_) => (state.orig_commit.clone(), None),
            }
        } else {
            (state.orig_commit.clone(), None)
        };
        if let Some(ref commit_hex) = target_commit {
            let obj = ObjectHash::from_hex(commit_hex.clone());
            let target_tree = match store.read(&obj)? {
                Object::Commit(c) => c.tree,
                _ => return Err("Original HEAD is not a commit".into()),
            };
            let current_tree = current_head_tree(repo_root, &store)?;
            let publication = match target_branch {
                Some(branch) => RefPublication::HeadToBranch { name: branch },
                None => RefPublication::Detached { hash: commit_hex },
            };
            if let Some(cur_t) = current_tree {
                transition_tree(repo_root, &store, &cur_t, &target_tree, publication)?;
            } else {
                match target_branch {
                    Some(branch) => update_head(repo_root, branch)?,
                    None => crate::core::set_head_detached(repo_root, commit_hex)?,
                }
            }
            if let Some(prev) = old_head.as_deref() {
                let _ = super::reflog::append_reflog(
                    repo_root,
                    "HEAD",
                    prev,
                    commit_hex,
                    "bisect",
                    "bisect reset",
                );
            }
        } else if let Some(branch) = &state.orig_branch {
            update_head(repo_root, branch)?;
        }
        fs::remove_file(&bisect_path)
            .map_err(|e| format!("Failed to remove bisect state: {}", e))?;
    }

    Ok(BisectResponse {
        action: "reset".to_string(),
        current: None,
        remaining: 0,
        steps: 0,
        message: "Bisect reset".to_string(),
    })
}

fn checkout_detached(
    repo_root: &Path,
    store: &ObjectStore,
    commit_hex: &str,
) -> Result<(), LitError> {
    let old_head = match read_head_state(repo_root)? {
        HeadState::Attached { target, .. } | HeadState::Detached { target } => Some(target),
        HeadState::Unborn { .. } => None,
    };
    let hash = ObjectHash::from_hex(commit_hex.to_string());
    let tree_hash = match store.read(&hash)? {
        Object::Commit(c) => c.tree,
        _ => return Err("Bisect target is not a commit".into()),
    };
    let current_tree = current_head_tree(repo_root, store)?
        .ok_or("Cannot bisect without a valid current HEAD commit")?;
    transition_tree(
        repo_root,
        store,
        &current_tree,
        &tree_hash,
        RefPublication::Detached { hash: commit_hex },
    )?;
    if let Some(prev) = old_head.as_deref() {
        let _ = super::reflog::append_reflog(
            repo_root,
            "HEAD",
            prev,
            commit_hex,
            "bisect",
            "bisect checkout",
        );
    }
    Ok(())
}

fn current_head_tree(
    repo_root: &Path,
    store: &ObjectStore,
) -> Result<Option<ObjectHash>, LitError> {
    match read_head_state(repo_root)? {
        HeadState::Attached { target, .. } | HeadState::Detached { target } => {
            match store.read(&ObjectHash::from_hex(target))? {
                Object::Commit(c) => Ok(Some(c.tree)),
                _ => Err("Current HEAD is not a commit".into()),
            }
        }
        HeadState::Unborn { .. } => Ok(None),
    }
}

fn collect_ancestors(store: &ObjectStore, roots: &[String]) -> Result<HashSet<String>, LitError> {
    let mut visited = HashSet::new();
    let mut queue = VecDeque::new();
    for r in roots {
        queue.push_back(r.clone());
    }
    while let Some(hash) = queue.pop_front() {
        if !visited.insert(hash.clone()) {
            continue;
        }
        match store.read(&ObjectHash::from_hex(hash))? {
            Object::Commit(c) => {
                for p in c.parents {
                    queue.push_back(p.to_string());
                }
            }
            other => {
                return Err(format!(
                    "Expected commit object during bisect, found {}",
                    other.type_name()
                )
                .into());
            }
        }
    }
    Ok(visited)
}

fn collect_untested(
    store: &ObjectStore,
    bad: &str,
    good_ancestors: &HashSet<String>,
) -> Result<Vec<String>, LitError> {
    let mut seen = HashSet::new();
    let mut queue = VecDeque::new();
    let mut result = Vec::new();
    queue.push_back(bad.to_string());
    while let Some(hash) = queue.pop_front() {
        if good_ancestors.contains(&hash) || !seen.insert(hash.clone()) {
            continue;
        }
        if hash != bad {
            result.push(hash.clone());
        }
        match store.read(&ObjectHash::from_hex(hash))? {
            Object::Commit(c) => {
                for p in c.parents {
                    queue.push_back(p.to_string());
                }
            }
            other => {
                return Err(format!(
                    "Expected commit object during bisect, found {}",
                    other.type_name()
                )
                .into());
            }
        }
    }
    Ok(result)
}

fn load_bisect_state(repo_root: &Path) -> Result<BisectState, LitError> {
    let path = repo_root.join(".lit").join("bisect.json");
    if !path.exists() {
        return Err("No bisect in progress. Run `lit bisect start` first.".into());
    }
    let data =
        fs::read_to_string(&path).map_err(|e| format!("Failed to read bisect state: {}", e))?;
    serde_json::from_str(&data).map_err(|e| format!("Failed to parse bisect state: {}", e).into())
}

fn save_bisect_state(repo_root: &Path, state: &BisectState) -> Result<(), LitError> {
    let path = repo_root.join(".lit").join("bisect.json");
    let data = serde_json::to_vec_pretty(state)
        .map_err(|e| format!("Failed to serialize bisect state: {}", e))?;
    super::worktree::replace(&path, &data)
}
