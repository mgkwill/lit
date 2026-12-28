//! Two-class configuration separating repository preferences from operator-controlled policy.
//!
//! - **Repository preferences (`LitConfig`)**: CLI > env > repo `.lit/config.toml` >
//!   user `~/.litconfig.toml` > defaults, using `Option<T>` overlays so explicit `false`,
//!   `0`, or empty lists override higher layers properly.
//! - **Operator-controlled policy (`TrustedPolicy`)**: Monotonically tightened — repo-local
//!   configuration may *tighten* restrictions (e.g., enable airgap or strict mode), never
//!   weaken operator-configured policy.

use crate::errors::{ErrorCode, LitError};
use serde::{Deserialize, Serialize};
use std::io::ErrorKind;
use std::path::Path;
use std::process::Command;

/// Environment variables carrying repository encryption secrets or auth tokens
/// that must never leak to external subprocesses (`git`, `ssh`, etc.).
pub const SECRET_ENV_VARS: &[&str] = &[
    "LIT_PASSPHRASE",
    "LIT_PASSPHRASE_FILE",
    "LIT_NEW_PASSPHRASE_FILE",
    "LIT_SIGNING_PASSPHRASE",
    "LIT_SIGNING_PASSPHRASE_FILE",
    "LIT_RECIPIENT_PASSPHRASE",
    "LIT_RECIPIENT_PASSPHRASE_FILE",
    "LIT_API_TOKEN",
    "LIT_MCP_TOKEN",
    "LIT_TOKEN",
];

/// Remove OpenLit encryption secret variables from a child process `Command`.
pub fn scrub_secret_env(command: &mut Command) {
    for var in SECRET_ENV_VARS {
        command.env_remove(var);
    }
}

/// Operator-controlled security policy. Repository-local settings can tighten,
/// never weaken, these fields.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct TrustedPolicy {
    pub airgap_enabled: bool,
    pub airgap_strict_mode: bool,
    pub fips_mode: bool,
    pub audit_log: bool,
    pub allow_loopback: bool,
    pub allowed_networks: Vec<String>,
    pub allowed_hosts: Vec<String>,
}

impl Default for TrustedPolicy {
    fn default() -> Self {
        Self {
            airgap_enabled: false,
            airgap_strict_mode: false,
            fips_mode: false,
            audit_log: true,
            allow_loopback: true,
            allowed_networks: Vec::new(),
            allowed_hosts: Vec::new(),
        }
    }
}

impl TrustedPolicy {
    /// Tighten this policy using a repo-local overlay. Repo settings may ONLY
    /// make the policy stricter, never weaker.
    pub fn tighten_with(&mut self, repo_security: &SecurityOverlay) {
        if repo_security.fips_mode == Some(true) {
            self.fips_mode = true;
        }
        if repo_security.audit_log == Some(true) {
            self.audit_log = true;
        }
        if repo_security.airgap_enabled == Some(true) {
            self.airgap_enabled = true;
        }
        if repo_security.airgap_strict_mode == Some(true) {
            self.airgap_strict_mode = true;
        }
        // NOTE: Repository-local config is intentionally forbidden from relaxing
        // airgap_enabled, airgap_strict_mode, fips_mode, audit_log, allow_loopback,
        // allowed_networks, allowed_hosts, or trusted_signers_file.
    }
}

/// Unified repository preferences.
#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct LitConfig {
    #[serde(default)]
    pub core: CoreConfig,
    #[serde(default)]
    pub agent: AgentConfig,
    #[serde(default)]
    pub merge: MergeConfig,
    #[serde(default)]
    pub security: SecurityConfig,
    #[serde(default)]
    pub performance: PerformanceConfig,
    #[serde(default)]
    pub lfs: LfsConfig,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CoreConfig {
    pub default_branch: String,
    pub default_output: String,
}

impl Default for CoreConfig {
    fn default() -> Self {
        CoreConfig {
            default_branch: "main".to_string(),
            default_output: "json".to_string(),
        }
    }
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct AgentConfig {
    pub auto_sign: bool,
    pub default_metadata: Option<serde_json::Value>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MergeConfig {
    pub default_strategy: String,
    pub auto_resolve: bool,
}

impl Default for MergeConfig {
    fn default() -> Self {
        MergeConfig {
            default_strategy: "recursive".to_string(),
            auto_resolve: false,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SecurityConfig {
    pub encryption: String,
    pub fips_mode: bool,
    pub audit_log: bool,
}

impl Default for SecurityConfig {
    fn default() -> Self {
        SecurityConfig {
            encryption: "aes-256-gcm".to_string(),
            fips_mode: false,
            audit_log: true,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PerformanceConfig {
    pub parallel_io: bool,
    pub threads: usize,
    pub auto_pack_threshold: usize,
    pub lfs_threshold: u64,
}

impl Default for PerformanceConfig {
    fn default() -> Self {
        PerformanceConfig {
            parallel_io: true,
            threads: 0,
            auto_pack_threshold: 1000,
            lfs_threshold: 10 * 1024 * 1024,
        }
    }
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct LfsConfig {
    pub enabled: bool,
    pub track_patterns: Vec<String>,
}

// ── Option<T> overlays so explicit false/0/[] override lower layers ──

#[derive(Debug, Clone, Default, Deserialize)]
pub struct LitConfigOverlay {
    #[serde(default)]
    pub core: CoreOverlay,
    #[serde(default)]
    pub agent: AgentOverlay,
    #[serde(default)]
    pub merge: MergeOverlay,
    #[serde(default)]
    pub security: SecurityOverlay,
    #[serde(default)]
    pub performance: PerformanceOverlay,
    #[serde(default)]
    pub lfs: LfsOverlay,
}

#[derive(Debug, Clone, Default, Deserialize)]
pub struct CoreOverlay {
    pub default_branch: Option<String>,
    pub default_output: Option<String>,
}

#[derive(Debug, Clone, Default, Deserialize)]
pub struct AgentOverlay {
    pub auto_sign: Option<bool>,
    pub default_metadata: Option<serde_json::Value>,
}

#[derive(Debug, Clone, Default, Deserialize)]
pub struct MergeOverlay {
    pub default_strategy: Option<String>,
    pub auto_resolve: Option<bool>,
}

#[derive(Debug, Clone, Default, Deserialize)]
pub struct SecurityOverlay {
    pub encryption: Option<String>,
    pub fips_mode: Option<bool>,
    pub audit_log: Option<bool>,
    pub airgap_enabled: Option<bool>,
    pub airgap_strict_mode: Option<bool>,
}

#[derive(Debug, Clone, Default, Deserialize)]
pub struct PerformanceOverlay {
    pub parallel_io: Option<bool>,
    pub threads: Option<usize>,
    pub auto_pack_threshold: Option<usize>,
    pub lfs_threshold: Option<u64>,
}

#[derive(Debug, Clone, Default, Deserialize)]
pub struct LfsOverlay {
    pub enabled: Option<bool>,
    pub track_patterns: Option<Vec<String>>,
}

fn read_overlay_file(path: &Path) -> Result<Option<LitConfigOverlay>, LitError> {
    match std::fs::read_to_string(path) {
        Ok(content) => {
            let overlay: LitConfigOverlay = toml::from_str(&content).map_err(|e| {
                LitError::structured(
                    ErrorCode::ConfigError,
                    format!(
                        "Malformed configuration file: {}",
                        path.file_name()
                            .and_then(|n| n.to_str())
                            .unwrap_or("config")
                    ),
                    format!("Failed to parse {}: {e}", path.display()),
                    false,
                )
            })?;
            Ok(Some(overlay))
        }
        Err(e) if e.kind() == ErrorKind::NotFound => Ok(None),
        Err(e) => Err(LitError::structured(
            ErrorCode::ConfigError,
            format!(
                "Cannot read configuration file: {}",
                path.file_name()
                    .and_then(|n| n.to_str())
                    .unwrap_or("config")
            ),
            format!("Failed to read {}: {e}", path.display()),
            false,
        )),
    }
}

impl LitConfig {
    /// Load both repository preferences and operator-controlled policy cleanly.
    /// Distinguishes missing files from malformed TOML.
    pub fn load_with_policy(repo_path: Option<&Path>) -> Result<(Self, TrustedPolicy), LitError> {
        let mut config = LitConfig::default();
        let mut policy = TrustedPolicy::default();

        // Layer 1: Legacy user-global network config (~/.litconfig)
        let net = crate::network::NetworkConfig::load().map_err(|e| {
            LitError::structured(
                ErrorCode::ConfigError,
                "Malformed network configuration file",
                e,
                false,
            )
        })?;
        policy.allowed_networks = net.allowed_networks;
        policy.allowed_hosts = net.allowed_hosts;
        policy.audit_log = net.audit_log;
        policy.allow_loopback = net.allow_loopback;

        // Layer 2: Legacy user-global airgap config (~/.lit/airgap.toml)
        let airgap = crate::network::AirgapConfig::load().map_err(|e| {
            LitError::structured(
                ErrorCode::ConfigError,
                "Malformed airgap configuration file",
                e,
                false,
            )
        })?;
        if airgap.enabled {
            policy.airgap_enabled = true;
        }
        if airgap.strict_mode {
            policy.airgap_strict_mode = true;
        }

        // Layer 3: User-global unified config (~/.litconfig.toml)
        let home_opt = std::env::var_os("HOME")
            .map(std::path::PathBuf::from)
            .filter(|path| path.is_absolute())
            .or_else(dirs::home_dir);
        if let Some(home) = home_opt {
            if let Some(global) = read_overlay_file(&home.join(".litconfig.toml"))? {
                if let Some(v) = global.security.fips_mode {
                    policy.fips_mode = v;
                }
                if let Some(v) = global.security.audit_log {
                    policy.audit_log = v;
                }
                // Monotonically tighten against legacy ~/.lit/airgap.toml restrictions
                if global.security.airgap_enabled == Some(true) {
                    policy.airgap_enabled = true;
                }
                if global.security.airgap_strict_mode == Some(true) {
                    policy.airgap_strict_mode = true;
                }
                config.apply_overlay(global);
            }
        }

        // Layer 4: Repo-local config (.lit/config.toml)
        // Preferences override global; policy can ONLY tighten.
        if let Some(repo) = repo_path {
            if let Some(local) = read_overlay_file(&repo.join(".lit").join("config.toml"))? {
                policy.tighten_with(&local.security);
                config.apply_overlay(local);
            }
        }

        // Layer 5: Environment variables
        if let Ok(v) = std::env::var("LIT_DEFAULT_BRANCH") {
            config.core.default_branch = v;
        }
        if let Ok(v) = std::env::var("LIT_OUTPUT") {
            config.core.default_output = v;
        }
        if let Ok(v) = std::env::var("LIT_FIPS_MODE") {
            let enabled = v == "true" || v == "1";
            config.security.fips_mode = enabled;
            if enabled {
                policy.fips_mode = true;
            }
        }
        if let Ok(v) = std::env::var("LIT_PARALLEL") {
            config.performance.parallel_io = v != "false" && v != "0";
        }
        if crate::network::AirgapConfig::is_airgap_mode() {
            policy.airgap_enabled = true;
        }

        // Keep reflected security fields consistent with effective policy
        config.security.fips_mode = policy.fips_mode;
        config.security.audit_log = policy.audit_log;

        Ok((config, policy))
    }

    /// Backwards-compatible loader returning preferences with best-effort fallback on parse error.
    pub fn load(repo_path: Option<&Path>) -> Self {
        Self::load_with_policy(repo_path)
            .map(|(cfg, _)| cfg)
            .unwrap_or_default()
    }

    /// Apply a partial overlay, allowing explicit `false`, `0`, and `[]` to override prior values.
    pub fn apply_overlay(&mut self, overlay: LitConfigOverlay) {
        if let Some(v) = overlay.core.default_branch {
            self.core.default_branch = v;
        }
        if let Some(v) = overlay.core.default_output {
            self.core.default_output = v;
        }
        if let Some(v) = overlay.agent.auto_sign {
            self.agent.auto_sign = v;
        }
        if overlay.agent.default_metadata.is_some() {
            self.agent.default_metadata = overlay.agent.default_metadata;
        }
        if let Some(v) = overlay.merge.default_strategy {
            self.merge.default_strategy = v;
        }
        if let Some(v) = overlay.merge.auto_resolve {
            self.merge.auto_resolve = v;
        }
        if let Some(v) = overlay.security.encryption {
            self.security.encryption = v;
        }
        if let Some(v) = overlay.security.fips_mode {
            self.security.fips_mode = v;
        }
        if let Some(v) = overlay.security.audit_log {
            self.security.audit_log = v;
        }
        if let Some(v) = overlay.performance.parallel_io {
            self.performance.parallel_io = v;
        }
        if let Some(v) = overlay.performance.threads {
            self.performance.threads = v;
        }
        if let Some(v) = overlay.performance.auto_pack_threshold {
            self.performance.auto_pack_threshold = v;
        }
        if let Some(v) = overlay.performance.lfs_threshold {
            self.performance.lfs_threshold = v;
        }
        if let Some(v) = overlay.lfs.enabled {
            self.lfs.enabled = v;
        }
        if let Some(v) = overlay.lfs.track_patterns {
            self.lfs.track_patterns = v;
        }
    }

    /// Save repo-local configuration (preserving unknown keys in existing TOML).
    pub fn save_local(&self, repo_path: &Path) -> Result<(), String> {
        let config_path = repo_path.join(".lit").join("config.toml");
        save_preserving_unknown(&config_path, self)
    }

    /// Save user-global configuration (preserving unknown keys in existing TOML).
    pub fn save_global(&self) -> Result<(), String> {
        let home = std::env::var_os("HOME")
            .map(std::path::PathBuf::from)
            .filter(|path| path.is_absolute())
            .or_else(dirs::home_dir)
            .ok_or("Could not determine home directory")?;
        let config_path = home.join(".litconfig.toml");
        save_preserving_unknown(&config_path, self)
    }

    /// Get a config value by dotted key path.
    pub fn get(&self, key: &str) -> Option<String> {
        match key {
            "core.default_branch" => Some(self.core.default_branch.clone()),
            "core.default_output" => Some(self.core.default_output.clone()),
            "agent.auto_sign" => Some(self.agent.auto_sign.to_string()),
            "merge.default_strategy" => Some(self.merge.default_strategy.clone()),
            "merge.auto_resolve" => Some(self.merge.auto_resolve.to_string()),
            "security.encryption" => Some(self.security.encryption.clone()),
            "security.fips_mode" => Some(self.security.fips_mode.to_string()),
            "security.audit_log" => Some(self.security.audit_log.to_string()),
            "performance.parallel_io" => Some(self.performance.parallel_io.to_string()),
            "performance.threads" => Some(self.performance.threads.to_string()),
            "performance.auto_pack_threshold" => {
                Some(self.performance.auto_pack_threshold.to_string())
            }
            "performance.lfs_threshold" => Some(self.performance.lfs_threshold.to_string()),
            "lfs.enabled" => Some(self.lfs.enabled.to_string()),
            _ => None,
        }
    }

    /// Set a config value by dotted key path.
    pub fn set(&mut self, key: &str, value: &str) -> Result<(), String> {
        match key {
            "core.default_branch" => {
                if value.is_empty()
                    || crate::core::refs::validate_ref_name(&format!("heads/{value}")).is_err()
                {
                    return Err(format!("Invalid default branch name: {value}"));
                }
                self.core.default_branch = value.to_string();
            }
            "core.default_output" => {
                if !matches!(value, "json" | "human" | "text" | "msgpack") {
                    return Err(format!(
                        "Invalid default output format '{value}' (expected json, human, text, or msgpack)"
                    ));
                }
                self.core.default_output = value.to_string();
            }
            "agent.auto_sign" => {
                self.agent.auto_sign = parse_bool(value, key)?;
            }
            "merge.default_strategy" => {
                if !matches!(value, "recursive" | "ours" | "theirs" | "fast-forward") {
                    return Err(format!(
                        "Invalid merge strategy '{value}' (expected recursive, ours, theirs, or fast-forward)"
                    ));
                }
                self.merge.default_strategy = value.to_string();
            }
            "merge.auto_resolve" => {
                self.merge.auto_resolve = parse_bool(value, key)?;
            }
            "security.encryption" => self.security.encryption = value.to_string(),
            "security.fips_mode" => {
                self.security.fips_mode = parse_bool(value, key)?;
            }
            "security.audit_log" => {
                self.security.audit_log = parse_bool(value, key)?;
            }
            "performance.parallel_io" => {
                self.performance.parallel_io = parse_bool(value, key)?;
            }
            "performance.threads" => {
                self.performance.threads = value
                    .parse()
                    .map_err(|_| format!("Invalid thread count: {}", value))?;
            }
            "performance.auto_pack_threshold" => {
                self.performance.auto_pack_threshold = value
                    .parse()
                    .map_err(|_| format!("Invalid threshold: {}", value))?;
            }
            "performance.lfs_threshold" => {
                self.performance.lfs_threshold = value
                    .parse()
                    .map_err(|_| format!("Invalid threshold: {}", value))?;
            }
            "lfs.enabled" => {
                self.lfs.enabled = parse_bool(value, key)?;
            }
            _ => return Err(format!("Unknown config key: {}", key)),
        }
        Ok(())
    }

    /// Get all config entries as key-value pairs.
    pub fn entries(&self) -> Vec<(String, String)> {
        vec![
            (
                "core.default_branch".into(),
                self.core.default_branch.clone(),
            ),
            (
                "core.default_output".into(),
                self.core.default_output.clone(),
            ),
            ("agent.auto_sign".into(), self.agent.auto_sign.to_string()),
            (
                "merge.default_strategy".into(),
                self.merge.default_strategy.clone(),
            ),
            (
                "merge.auto_resolve".into(),
                self.merge.auto_resolve.to_string(),
            ),
            (
                "security.encryption".into(),
                self.security.encryption.clone(),
            ),
            (
                "security.fips_mode".into(),
                self.security.fips_mode.to_string(),
            ),
            (
                "security.audit_log".into(),
                self.security.audit_log.to_string(),
            ),
            (
                "performance.parallel_io".into(),
                self.performance.parallel_io.to_string(),
            ),
            (
                "performance.threads".into(),
                self.performance.threads.to_string(),
            ),
            (
                "performance.auto_pack_threshold".into(),
                self.performance.auto_pack_threshold.to_string(),
            ),
            (
                "performance.lfs_threshold".into(),
                self.performance.lfs_threshold.to_string(),
            ),
            ("lfs.enabled".into(), self.lfs.enabled.to_string()),
        ]
    }
}

fn parse_bool(value: &str, key: &str) -> Result<bool, String> {
    match value {
        "true" | "1" => Ok(true),
        "false" | "0" => Ok(false),
        _ => Err(format!(
            "Invalid boolean for '{key}': {value} (use true/false)"
        )),
    }
}

fn save_preserving_unknown(path: &Path, config: &LitConfig) -> Result<(), String> {
    let mut table = match std::fs::read_to_string(path) {
        Ok(existing) => toml::from_str::<toml::Value>(&existing)
            .map_err(|e| format!("Refusing to overwrite malformed config: {e}"))?
            .as_table()
            .cloned()
            .ok_or_else(|| "Existing configuration root must be a TOML table".to_string())?,
        Err(e) if e.kind() == ErrorKind::NotFound => toml::map::Map::new(),
        Err(e) => return Err(format!("Failed to read existing config: {e}")),
    };
    let serialized =
        toml::Value::try_from(config).map_err(|e| format!("Failed to serialize config: {e}"))?;
    if let Some(new_table) = serialized.as_table() {
        merge_toml_tables(&mut table, new_table);
    }
    let content = toml::to_string_pretty(&toml::Value::Table(table))
        .map_err(|e| format!("Failed to serialize config: {e}"))?;
    let target = match std::fs::symlink_metadata(path) {
        Ok(meta) if meta.file_type().is_symlink() => std::fs::canonicalize(path)
            .map_err(|e| format!("Failed to resolve config symlink: {e}"))?,
        _ => path.to_path_buf(),
    };
    let parent = target
        .parent()
        .ok_or_else(|| "Config path has no parent directory".to_string())?;
    std::fs::create_dir_all(parent).map_err(|e| format!("Failed to create config dir: {e}"))?;
    let existing_perms = std::fs::metadata(&target).ok().map(|m| m.permissions());
    let mut tmp = tempfile::NamedTempFile::new_in(parent)
        .map_err(|e| format!("Failed to create temp config: {e}"))?;
    std::io::Write::write_all(&mut tmp, content.as_bytes())
        .map_err(|e| format!("Failed to write temp config: {e}"))?;
    if let Some(perms) = existing_perms {
        tmp.as_file()
            .set_permissions(perms)
            .map_err(|e| format!("Failed to preserve config permissions: {e}"))?;
    }
    tmp.as_file()
        .sync_all()
        .map_err(|e| format!("Failed to sync temp config: {e}"))?;
    tmp.persist(&target)
        .map_err(|e| format!("Failed to persist config: {}", e.error))?;
    Ok(())
}

fn merge_toml_tables(
    dst: &mut toml::map::Map<String, toml::Value>,
    src: &toml::map::Map<String, toml::Value>,
) {
    for (k, v) in src {
        match (dst.get_mut(k), v) {
            (Some(toml::Value::Table(dst_sub)), toml::Value::Table(src_sub)) => {
                merge_toml_tables(dst_sub, src_sub);
            }
            _ => {
                dst.insert(k.clone(), v.clone());
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn explicit_false_and_zero_override_prior_layer() {
        let mut cfg = LitConfig::default();
        cfg.performance.parallel_io = true;
        cfg.performance.threads = 8;
        let overlay: LitConfigOverlay =
            toml::from_str("[performance]\nparallel_io = false\nthreads = 0\n").unwrap();
        cfg.apply_overlay(overlay);
        assert!(!cfg.performance.parallel_io);
        assert_eq!(cfg.performance.threads, 0);
    }

    #[test]
    fn repo_policy_cannot_weaken_operator_policy() {
        let mut policy = TrustedPolicy {
            airgap_enabled: true,
            airgap_strict_mode: true,
            fips_mode: true,
            audit_log: true,
            ..Default::default()
        };
        let hostile: LitConfigOverlay = toml::from_str(
            "[security]\nairgap_enabled = false\nairgap_strict_mode = false\nfips_mode = false\naudit_log = false\n",
        )
        .unwrap();
        policy.tighten_with(&hostile.security);
        assert!(policy.airgap_enabled);
        assert!(policy.airgap_strict_mode);
        assert!(policy.fips_mode);
        assert!(policy.audit_log);
    }

    #[test]
    fn malformed_toml_returns_config_error() {
        let dir = tempfile::TempDir::new().unwrap();
        let bad = dir.path().join("config.toml");
        std::fs::write(&bad, "not = [valid toml").unwrap();
        let err = read_overlay_file(&bad).unwrap_err();
        assert_eq!(err.error_code(), "CONFIG_ERROR");
    }
}
