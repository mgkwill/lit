use crate::core::find_repo_root;
use crate::errors::LitError;
use crate::response::SwarmResponse;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::fs;
use std::io::ErrorKind;
use std::path::{Component, Path, PathBuf};

/// Lease state for exclusive file access
#[derive(Debug, Clone, Serialize, Deserialize)]
struct FileLease {
    agent_id: String,
    path: String,
    acquired_at: i64,
    expires_at: i64,
}

/// Agent registration record
#[derive(Debug, Clone, Serialize, Deserialize)]
struct AgentRecord {
    agent_id: String,
    registered_at: i64,
    branches: Vec<String>,
    leases: Vec<String>,
}

fn swarm_dir(repo_root: &Path) -> PathBuf {
    repo_root.join(".lit").join("swarm")
}

fn leases_dir(repo_root: &Path) -> PathBuf {
    swarm_dir(repo_root).join("leases")
}

fn agents_dir(repo_root: &Path) -> PathBuf {
    swarm_dir(repo_root).join("agents")
}

fn validate_agent_id(agent_id: &str) -> Result<(), LitError> {
    if agent_id.is_empty()
        || !agent_id
            .bytes()
            .all(|c| c.is_ascii_alphanumeric() || c == b'-' || c == b'_')
    {
        return Err("Agent IDs must contain only letters, digits, hyphens, and underscores".into());
    }
    Ok(())
}

fn read_enforce_flag(path: &Path) -> bool {
    let content = match fs::read_to_string(path) {
        Ok(text) => text,
        Err(_) => return false,
    };
    let parsed: toml::Value = match toml::from_str(&content) {
        Ok(val) => val,
        Err(_) => return false,
    };
    parsed
        .get("swarm")
        .and_then(|section| section.get("enforce_leases"))
        .and_then(toml::Value::as_bool)
        .unwrap_or(false)
}

/// Returns true when `swarm.enforce_leases = true` is configured in either
/// `~/.litconfig.toml` or `<repo_root>/.lit/config.toml`. Off by default.
pub fn enforce_leases_enabled(repo_root: &Path) -> bool {
    let global = std::env::var_os("HOME")
        .map(PathBuf::from)
        .filter(|p| p.is_absolute())
        .or_else(dirs::home_dir)
        .is_some_and(|home| read_enforce_flag(&home.join(".litconfig.toml")));
    global || read_enforce_flag(&repo_root.join(".lit").join("config.toml"))
}

/// Enforce active file leases when `swarm.enforce_leases = true`.
/// Always returns `Ok(())` when enforcement is disabled (default).
#[allow(dead_code)]
pub fn check_lease_enforcement(
    repo_root: &Path,
    paths: &[String],
    agent_id: Option<&str>,
) -> Result<(), LitError> {
    if !enforce_leases_enabled(repo_root) {
        return Ok(());
    }
    let state = lease_state_path(repo_root)?;
    let leases = load_leases(repo_root, &state)?;
    let now = chrono::Utc::now().timestamp();
    for raw in paths {
        let key = lease_key(raw)?;
        if let Some(lease) = leases.get(&key) {
            if lease.expires_at > now && Some(lease.agent_id.as_str()) != agent_id {
                return Err(format!(
                    "Lease enforcement blocked '{key}': leased by agent '{}' until timestamp {}",
                    lease.agent_id, lease.expires_at
                )
                .into());
            }
        }
    }
    Ok(())
}

fn count_agent_branches(repo_root: &Path, agent_id: &str) -> usize {
    let base = repo_root
        .join(".lit")
        .join("refs")
        .join("agents")
        .join(agent_id);
    if !base.symlink_metadata().is_ok_and(|m| m.is_dir()) {
        return 0;
    }
    let mut stack = vec![base];
    let mut count = 0usize;
    while let Some(dir) = stack.pop() {
        let entries = match fs::read_dir(&dir) {
            Ok(iter) => iter,
            Err(_) => continue,
        };
        for entry in entries.flatten() {
            let meta = match entry.path().symlink_metadata() {
                Ok(m) => m,
                Err(_) => continue,
            };
            if meta.is_file() {
                count += 1;
            } else if meta.is_dir() {
                stack.push(entry.path());
            }
        }
    }
    count
}

fn prune_expired_leases(leases: &mut BTreeMap<String, FileLease>, now: i64) -> usize {
    let before = leases.len();
    leases.retain(|_, lease| lease.expires_at > now);
    before - leases.len()
}

/// Register an agent in the swarm — creates namespaced branch prefix
pub fn execute_register(agent_id: String) -> Result<SwarmResponse, crate::errors::LitError> {
    validate_agent_id(&agent_id)?;
    let repo_root = find_repo_root()?;
    let metadata = repo_root.join(".lit");
    if !metadata
        .symlink_metadata()
        .is_ok_and(|entry| entry.is_dir())
    {
        return Err("Expected a local .lit metadata directory".into());
    }
    let _guard = super::transaction::lock_writes(&repo_root)?;
    let agent_refs = super::worktree::safe_path(&metadata, &format!("refs/agents/{agent_id}"))?;
    let path = super::worktree::safe_path(&metadata, &format!("swarm/agents/{agent_id}.json"))?;
    let leases = super::worktree::safe_path(&metadata, "swarm/leases")?;
    if agent_refs
        .symlink_metadata()
        .is_ok_and(|entry| !entry.is_dir())
    {
        return Err("Agent ref namespace is blocked".into());
    }
    if leases.symlink_metadata().is_ok_and(|entry| !entry.is_dir()) {
        return Err("Swarm lease directory is blocked".into());
    }
    let record = match path.symlink_metadata() {
        Ok(entry) if entry.is_file() => {
            let record: AgentRecord =
                serde_json::from_slice(&fs::read(&path).map_err(|e| e.to_string())?)
                    .map_err(|e| format!("Invalid agent record: {e}"))?;
            if record.agent_id != agent_id {
                return Err("Agent ID conflicts with an existing registration".into());
            }
            None
        }
        Ok(_) => return Err("Agent registration path is blocked".into()),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Some(AgentRecord {
            agent_id: agent_id.clone(),
            registered_at: chrono::Utc::now().timestamp(),
            branches: Vec::new(),
            leases: Vec::new(),
        }),
        Err(error) => return Err(crate::errors::LitError::io(error.to_string())),
    };
    fs::create_dir_all(agents_dir(&repo_root))
        .map_err(|e| format!("Failed to create swarm dir: {e}"))?;
    fs::create_dir_all(leases).map_err(|e| format!("Failed to create leases dir: {e}"))?;
    fs::create_dir_all(agent_refs).map_err(|e| format!("Failed to create agent refs: {e}"))?;
    if let Some(record) = record {
        let data = serde_json::to_vec_pretty(&record).map_err(|e| e.to_string())?;
        super::worktree::replace(&path, &data)?;
    }

    Ok(SwarmResponse {
        action: "register".to_string(),
        agent_id: Some(agent_id.clone()),
        message: format!(
            "Agent '{}' registered. Branch namespace: agents/{}/",
            agent_id, agent_id
        ),
        details: Some(serde_json::json!({
            "namespace": format!("agents/{}", agent_id),
            "refs_path": format!(".lit/refs/agents/{}", agent_id),
        })),
    })
}

/// Unregister an agent from the swarm if it holds no active leases.
pub fn execute_unregister(agent_id: String) -> Result<SwarmResponse, LitError> {
    validate_agent_id(&agent_id)?;
    let repo_root = find_repo_root()?;
    let metadata = repo_root.join(".lit");
    if !metadata
        .symlink_metadata()
        .is_ok_and(|entry| entry.is_dir())
    {
        return Err("Expected a local .lit metadata directory".into());
    }
    let _guard = super::transaction::lock_writes(&repo_root)?;
    let path = super::worktree::safe_path(&metadata, &format!("swarm/agents/{agent_id}.json"))?;
    match path.symlink_metadata() {
        Ok(entry) if entry.is_file() => {}
        Ok(_) => return Err("Agent registration path is blocked".into()),
        Err(error) if error.kind() == ErrorKind::NotFound => {
            return Err(format!("Agent '{agent_id}' is not registered").into());
        }
        Err(error) => return Err(LitError::io(error.to_string())),
    }

    let state = lease_state_path(&repo_root)?;
    let mut leases = load_leases(&repo_root, &state)?;
    let now = chrono::Utc::now().timestamp();
    let pruned = prune_expired_leases(&mut leases, now);
    if pruned > 0 {
        save_leases(&state, &leases)?;
    }
    let active_count = leases.values().filter(|l| l.agent_id == agent_id).count();
    if active_count > 0 {
        return Err(format!(
            "Cannot unregister agent '{agent_id}': holds {active_count} active lease(s)"
        )
        .into());
    }

    fs::remove_file(&path).map_err(|e| format!("Failed to remove agent record: {e}"))?;
    let refs_removed = {
        let agent_refs = super::worktree::safe_path(&metadata, &format!("refs/agents/{agent_id}"))?;
        if agent_refs.symlink_metadata().is_ok_and(|m| m.is_dir()) {
            let empty = fs::read_dir(&agent_refs)
                .map_err(|e| e.to_string())?
                .next()
                .is_none();
            if empty {
                fs::remove_dir(&agent_refs).is_ok()
            } else {
                false
            }
        } else {
            false
        }
    };

    Ok(SwarmResponse {
        action: "unregister".to_string(),
        agent_id: Some(agent_id.clone()),
        message: format!("Agent '{agent_id}' unregistered"),
        details: Some(serde_json::json!({
            "expired_leases_pruned": pruned,
            "refs_namespace_removed": refs_removed,
        })),
    })
}

/// List registered agents with live branch and active lease counts.
pub fn execute_list() -> Result<SwarmResponse, crate::errors::LitError> {
    let repo_root = find_repo_root()?;
    let agents = agents_dir(&repo_root);

    if !agents.exists() {
        return Ok(SwarmResponse {
            action: "list".to_string(),
            agent_id: None,
            message: "No agents registered".to_string(),
            details: Some(serde_json::json!({
                "agents": [],
                "enforce_leases": false,
                "enforce_leases_config": enforce_leases_enabled(&repo_root),
                "lease_enforcement_note": "Advisories only: write-path lease enforcement is not active",
            })),
        });
    }

    let now = chrono::Utc::now().timestamp();
    let state = lease_state_path(&repo_root)?;
    let leases = load_leases(&repo_root, &state)?;
    let mut lease_counts: BTreeMap<String, usize> = BTreeMap::new();
    for lease in leases.values() {
        if lease.expires_at > now {
            *lease_counts.entry(lease.agent_id.clone()).or_insert(0) += 1;
        }
    }

    let mut agent_list = Vec::new();
    for entry in fs::read_dir(&agents).map_err(|e| format!("Failed to read agents dir: {}", e))? {
        let entry = entry.map_err(|e| e.to_string())?;
        if entry
            .path()
            .extension()
            .map(|e| e == "json")
            .unwrap_or(false)
        {
            let data = fs::read_to_string(entry.path()).map_err(|e| e.to_string())?;
            if let Ok(record) = serde_json::from_str::<AgentRecord>(&data) {
                let live_branches = count_agent_branches(&repo_root, &record.agent_id);
                let live_leases = lease_counts.get(&record.agent_id).copied().unwrap_or(0);
                agent_list.push(serde_json::json!({
                    "agent_id": record.agent_id,
                    "registered_at": record.registered_at,
                    "branches": live_branches,
                    "leases": live_leases,
                }));
            }
        }
    }

    Ok(SwarmResponse {
        action: "list".to_string(),
        agent_id: None,
        message: format!("{} agent(s) registered", agent_list.len()),
        details: Some(serde_json::json!({
            "agents": agent_list,
            "enforce_leases": false,
            "enforce_leases_config": enforce_leases_enabled(&repo_root),
            "lease_enforcement_note": "Advisories only: write-path lease enforcement is not active",
        })),
    })
}

/// Acquire an exclusive file lease
pub fn execute_lease_acquire(
    agent_id: String,
    file_path: String,
    duration_secs: u64,
) -> Result<SwarmResponse, crate::errors::LitError> {
    validate_agent_id(&agent_id)?;
    let file_path = lease_key(&file_path)?;
    let repo_root = find_repo_root()?;
    let state = lease_state_path(&repo_root)?;
    let _guard = super::transaction::lock_writes(&repo_root)?;
    let enforced = enforce_leases_enabled(&repo_root);
    if enforced {
        let agent_record = super::worktree::safe_path(
            &repo_root.join(".lit"),
            &format!("swarm/agents/{agent_id}.json"),
        )?;
        if !agent_record.symlink_metadata().is_ok_and(|m| m.is_file()) {
            return Err(format!("Lease enforcement requires registered agent '{agent_id}'").into());
        }
    }
    let now = chrono::Utc::now().timestamp();
    let expires_at = i64::try_from(duration_secs)
        .ok()
        .filter(|duration| *duration > 0)
        .and_then(|duration| now.checked_add(duration))
        .ok_or("Lease duration must be positive and fit in the expiry timestamp")?;

    let mut leases = load_leases(&repo_root, &state)?;
    let pruned = prune_expired_leases(&mut leases, now);
    if let Some(existing) = leases.get(&file_path) {
        if existing.agent_id != agent_id {
            if pruned > 0 {
                save_leases(&state, &leases)?;
            }
            return Err(format!(
                "File '{}' is leased by agent '{}' until timestamp {}",
                file_path, existing.agent_id, existing.expires_at
            )
            .into());
        }
    }

    let lease = FileLease {
        agent_id: agent_id.clone(),
        path: file_path.clone(),
        acquired_at: now,
        expires_at,
    };
    leases.insert(file_path.clone(), lease);
    save_leases(&state, &leases)?;

    Ok(SwarmResponse {
        action: "lease-acquire".to_string(),
        agent_id: Some(agent_id),
        message: format!(
            "Lease acquired on '{}' for {} seconds",
            file_path, duration_secs
        ),
        details: Some(serde_json::json!({
            "path": file_path,
            "expires_at": expires_at,
            "expired_leases_pruned": pruned,
            "enforced": false,
            "enforce_leases_config": enforced,
            "note": "Lease is advisory; write commands do not yet reject leased paths",
        })),
    })
}

/// Release a file lease
pub fn execute_lease_release(
    agent_id: String,
    file_path: String,
) -> Result<SwarmResponse, crate::errors::LitError> {
    let file_path = lease_key(&file_path)?;
    let repo_root = find_repo_root()?;
    let state = lease_state_path(&repo_root)?;
    let _guard = super::transaction::lock_writes(&repo_root)?;
    let mut leases = load_leases(&repo_root, &state)?;
    let existing = leases
        .get(&file_path)
        .ok_or_else(|| format!("No lease exists for '{file_path}'"))?;

    if existing.agent_id != agent_id {
        return Err(format!(
            "Lease on '{}' is held by agent '{}', not '{}'",
            file_path, existing.agent_id, agent_id
        )
        .into());
    }

    leases.remove(&file_path);
    save_leases(&state, &leases)?;

    Ok(SwarmResponse {
        action: "lease-release".to_string(),
        agent_id: Some(agent_id),
        message: format!("Lease released on '{}'", file_path),
        details: None,
    })
}

/// List active leases, pruning any expired entries.
pub fn execute_lease_list() -> Result<SwarmResponse, LitError> {
    let repo_root = find_repo_root()?;
    let state = lease_state_path(&repo_root)?;
    let _guard = super::transaction::lock_writes(&repo_root)?;
    let now = chrono::Utc::now().timestamp();
    let mut loaded = load_leases(&repo_root, &state)?;
    let pruned = prune_expired_leases(&mut loaded, now);
    if pruned > 0 {
        save_leases(&state, &loaded)?;
    }
    let leases: Vec<_> = loaded
        .into_values()
        .map(|lease| {
            serde_json::json!({
                "agent_id": lease.agent_id,
                "path": lease.path,
                "acquired_at": lease.acquired_at,
                "expires_at": lease.expires_at,
                "expired": false,
            })
        })
        .collect();
    Ok(SwarmResponse {
        action: "lease-list".to_string(),
        agent_id: None,
        message: format!("{} lease(s)", leases.len()),
        details: Some(serde_json::json!({
            "leases": leases,
            "expired_leases_pruned": pruned,
            "enforce_leases": false,
            "enforce_leases_config": enforce_leases_enabled(&repo_root),
            "lease_enforcement_note": "Advisories only: write-path lease enforcement is not active",
        })),
    })
}

fn lease_key(path: &str) -> Result<String, LitError> {
    if path.contains('\\') {
        return Err("Use a repository-relative path with / separators".into());
    }
    let mut parts = Vec::new();
    for part in Path::new(path).components() {
        match part {
            Component::CurDir => {}
            Component::Normal(name) => {
                let name = name.to_str().ok_or("Invalid lease path")?;
                if crate::core::trees::is_reserved_vcs_component(name) {
                    return Err("Repository metadata cannot be leased".into());
                }
                parts.push(name);
            }
            _ => return Err("Use a repository-relative path without parent traversal".into()),
        }
    }
    if parts.is_empty() {
        return Err("Provide a file path to lease".into());
    }
    Ok(parts.join("/"))
}

fn lease_state_path(root: &Path) -> Result<PathBuf, LitError> {
    let metadata = root.join(".lit");
    if !metadata
        .symlink_metadata()
        .is_ok_and(|entry| entry.is_dir())
    {
        return Err("Expected a local .lit metadata directory".into());
    }
    super::worktree::safe_path(&metadata, "swarm/file-leases-v2.json")
}

fn load_leases(root: &Path, state: &Path) -> Result<BTreeMap<String, FileLease>, LitError> {
    match state.symlink_metadata() {
        Ok(entry) if entry.is_file() => {
            let bytes = fs::read(state).map_err(|e| e.to_string())?;
            return serde_json::from_slice(&bytes)
                .map_err(|e| format!("Invalid swarm lease state: {e}").into());
        }
        Ok(_) => return Err("Swarm lease state path is blocked".into()),
        Err(error) if error.kind() == ErrorKind::NotFound => {}
        Err(error) => return Err(LitError::io(error.to_string())),
    }

    // Import legacy records by their stored path, which retains the original
    // spelling even where the old filename encoding was lossy.
    let legacy = leases_dir(root);
    match legacy.symlink_metadata() {
        Ok(entry) if entry.is_dir() => {}
        Ok(_) => return Err("Swarm lease directory is blocked".into()),
        Err(error) if error.kind() == ErrorKind::NotFound => return Ok(BTreeMap::new()),
        Err(error) => return Err(LitError::io(error.to_string())),
    }
    let now = chrono::Utc::now().timestamp();
    let mut leases = BTreeMap::<String, FileLease>::new();
    for entry in fs::read_dir(legacy).map_err(|e| e.to_string())? {
        let entry = entry.map_err(|e| e.to_string())?;
        if !entry
            .path()
            .extension()
            .is_some_and(|value| value == "json")
        {
            continue;
        }
        if !entry.file_type().map_err(|e| e.to_string())?.is_file() {
            return Err("Legacy swarm lease path is blocked".into());
        }
        let bytes = fs::read(entry.path()).map_err(|e| e.to_string())?;
        let mut lease: FileLease = serde_json::from_slice(&bytes)
            .map_err(|e| format!("Invalid legacy swarm lease: {e}"))?;
        lease.path = lease_key(&lease.path)?;
        if let Some(existing) = leases.get(&lease.path) {
            if existing.agent_id != lease.agent_id
                && existing.expires_at.min(lease.expires_at) > now
            {
                return Err(format!("Conflicting active legacy leases for {}", lease.path).into());
            }
            if existing.expires_at >= lease.expires_at {
                continue;
            }
        }
        leases.insert(lease.path.clone(), lease);
    }
    Ok(leases)
}

fn save_leases(state: &Path, leases: &BTreeMap<String, FileLease>) -> Result<(), LitError> {
    fs::create_dir_all(state.parent().ok_or("Lease state has no parent")?)
        .map_err(|e| e.to_string())?;
    let data = serde_json::to_vec(leases).map_err(|e| e.to_string())?;
    super::worktree::replace(state, &data)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn init_repo(dir: &Path) {
        fs::create_dir_all(dir.join(".lit/refs/agents")).unwrap();
        fs::create_dir_all(dir.join(".lit/swarm/agents")).unwrap();
        fs::create_dir_all(dir.join(".lit/swarm/leases")).unwrap();
    }

    #[test]
    fn enforce_leases_defaults_false_and_reads_repo_config() {
        let tmp = tempfile::tempdir().unwrap();
        init_repo(tmp.path());
        assert!(!read_enforce_flag(&tmp.path().join(".lit/config.toml")));
        fs::write(
            tmp.path().join(".lit/config.toml"),
            "[swarm]\nenforce_leases = true\n",
        )
        .unwrap();
        assert!(read_enforce_flag(&tmp.path().join(".lit/config.toml")));
        fs::write(
            tmp.path().join(".lit/config.toml"),
            "[swarm]\nenforce_leases = false\n",
        )
        .unwrap();
        assert!(!read_enforce_flag(&tmp.path().join(".lit/config.toml")));
    }

    #[test]
    fn prune_expired_leases_removes_only_expired() {
        let mut leases = BTreeMap::new();
        leases.insert(
            "old.rs".into(),
            FileLease {
                agent_id: "a".into(),
                path: "old.rs".into(),
                acquired_at: 1,
                expires_at: 10,
            },
        );
        leases.insert(
            "new.rs".into(),
            FileLease {
                agent_id: "b".into(),
                path: "new.rs".into(),
                acquired_at: 1,
                expires_at: 100,
            },
        );
        assert_eq!(prune_expired_leases(&mut leases, 50), 1);
        assert!(!leases.contains_key("old.rs"));
        assert!(leases.contains_key("new.rs"));
    }

    #[test]
    fn count_agent_branches_counts_nested_regular_refs() {
        let tmp = tempfile::tempdir().unwrap();
        let refs = tmp.path().join(".lit/refs/agents/worker-1/feat");
        fs::create_dir_all(&refs).unwrap();
        fs::write(refs.join("one"), "abc\n").unwrap();
        fs::write(tmp.path().join(".lit/refs/agents/worker-1/main"), "def\n").unwrap();
        assert_eq!(count_agent_branches(tmp.path(), "worker-1"), 2);
        assert_eq!(count_agent_branches(tmp.path(), "missing"), 0);
    }

    #[test]
    fn check_lease_enforcement_blocks_conflicts_when_enabled() {
        let tmp = tempfile::tempdir().unwrap();
        init_repo(tmp.path());
        let state = lease_state_path(tmp.path()).unwrap();
        let now = chrono::Utc::now().timestamp();
        let mut leases = BTreeMap::new();
        leases.insert(
            "src/lib.rs".into(),
            FileLease {
                agent_id: "owner-a".into(),
                path: "src/lib.rs".into(),
                acquired_at: now,
                expires_at: now + 300,
            },
        );
        save_leases(&state, &leases).unwrap();

        // Off by default: other agent allowed
        assert!(
            check_lease_enforcement(tmp.path(), &["src/lib.rs".to_string()], Some("owner-b"))
                .is_ok()
        );

        // Turn on enforcement
        fs::write(
            tmp.path().join(".lit/config.toml"),
            "[swarm]\nenforce_leases = true\n",
        )
        .unwrap();
        assert!(
            check_lease_enforcement(tmp.path(), &["src/lib.rs".to_string()], Some("owner-a"))
                .is_ok()
        );
        assert!(
            check_lease_enforcement(tmp.path(), &["src/lib.rs".to_string()], Some("owner-b"))
                .is_err()
        );
    }
}
