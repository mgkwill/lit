use crate::config::{LitConfig, TrustedPolicy};
use crate::core::find_repo_root;
use crate::errors::LitError;
use crate::network::{AirgapConfig, NetworkConfig};
use crate::response::{ConfigEntry, ConfigResponse};

pub fn execute(command: Option<crate::ConfigCommands>) -> Result<ConfigResponse, LitError> {
    match command {
        Some(crate::ConfigCommands::Show) | None => show_config(),
        Some(crate::ConfigCommands::Get { key }) => get_config(&key),
        Some(crate::ConfigCommands::Set { key, value }) => set_config(&key, &value),
    }
}

struct LoadedConfigView {
    lit: LitConfig,
    policy: TrustedPolicy,
    network: NetworkConfig,
    airgap: AirgapConfig,
}

impl LoadedConfigView {
    fn load() -> Result<Self, LitError> {
        let repo_root = find_repo_root().ok();
        let network = NetworkConfig::load()?;
        let airgap = AirgapConfig::load()?;
        let (lit, policy) = LitConfig::load_with_policy(repo_root.as_deref())?;
        Ok(Self {
            lit,
            policy,
            network,
            airgap,
        })
    }

    fn effective_airgap_enabled(&self) -> bool {
        self.policy.airgap_enabled || self.airgap.enabled
    }

    fn effective_airgap_strict_mode(&self) -> bool {
        self.policy.airgap_strict_mode || self.airgap.strict_mode
    }

    fn effective_allow_loopback(&self) -> bool {
        self.policy.allow_loopback && self.network.allow_loopback
    }

    fn get_value(&self, key: &str) -> Option<String> {
        match key {
            "airgap.enabled" => Some(self.effective_airgap_enabled().to_string()),
            "airgap.strict_mode" => Some(self.effective_airgap_strict_mode().to_string()),
            "airgap.allowed_transports" => Some(format!("{:?}", self.airgap.allowed_transports)),
            "airgap.allowed_media" => Some(self.airgap.allowed_media.join(", ")),
            "airgap.allowed_shares" => Some(self.airgap.allowed_shares.join(", ")),
            "network.allow_loopback" => Some(self.effective_allow_loopback().to_string()),
            "network.allowed_networks" => Some(self.network.allowed_networks.join(", ")),
            "network.allowed_hosts" => Some(self.network.allowed_hosts.join(", ")),
            "security.network_audit_log" => Some(self.network.audit_log.to_string()),
            "security.network_audit_log_path" => {
                Some(self.network.audit_log_path.clone().unwrap_or_default())
            }
            "security.audit_log_path" => Some(
                crate::network::audit::AuditLog::select_configured_log_path(None)
                    .map(|p| p.display().to_string())
                    .unwrap_or_else(|_| self.network.audit_log_path.clone().unwrap_or_default()),
            ),
            "security.airgap_audit_log" => Some(self.airgap.audit_log.to_string()),
            "security.airgap_audit_log_path" => {
                Some(self.airgap.audit_log_path.clone().unwrap_or_default())
            }
            other => self.lit.get(other),
        }
    }
}

fn show_config() -> Result<ConfigResponse, LitError> {
    let view = LoadedConfigView::load()?;
    let mut entries = Vec::new();

    // Two-class LitConfig entries (preferences + effective security flags).
    for (key, value) in view.lit.entries() {
        entries.push(ConfigEntry { key, value });
    }

    // Airgap and network policy entries.
    entries.push(ConfigEntry {
        key: "airgap.enabled".to_string(),
        value: view.effective_airgap_enabled().to_string(),
    });
    entries.push(ConfigEntry {
        key: "airgap.strict_mode".to_string(),
        value: view.effective_airgap_strict_mode().to_string(),
    });
    entries.push(ConfigEntry {
        key: "airgap.allowed_transports".to_string(),
        value: format!("{:?}", view.airgap.allowed_transports),
    });
    if !view.airgap.allowed_media.is_empty() {
        entries.push(ConfigEntry {
            key: "airgap.allowed_media".to_string(),
            value: view.airgap.allowed_media.join(", "),
        });
    }
    if !view.airgap.allowed_shares.is_empty() {
        entries.push(ConfigEntry {
            key: "airgap.allowed_shares".to_string(),
            value: view.airgap.allowed_shares.join(", "),
        });
    }
    entries.push(ConfigEntry {
        key: "network.allow_loopback".to_string(),
        value: view.effective_allow_loopback().to_string(),
    });
    entries.push(ConfigEntry {
        key: "network.allowed_networks".to_string(),
        value: view.network.allowed_networks.join(", "),
    });
    entries.push(ConfigEntry {
        key: "network.allowed_hosts".to_string(),
        value: view.network.allowed_hosts.join(", "),
    });
    entries.push(ConfigEntry {
        key: "security.network_audit_log".to_string(),
        value: view.network.audit_log.to_string(),
    });
    if let Some(val) = view.get_value("security.audit_log_path") {
        if !val.is_empty() {
            entries.push(ConfigEntry {
                key: "security.audit_log_path".to_string(),
                value: val,
            });
        }
    }
    if let Some(path) = &view.network.audit_log_path {
        entries.push(ConfigEntry {
            key: "security.network_audit_log_path".to_string(),
            value: path.clone(),
        });
    }
    entries.push(ConfigEntry {
        key: "security.airgap_audit_log".to_string(),
        value: view.airgap.audit_log.to_string(),
    });
    if let Some(path) = &view.airgap.audit_log_path {
        entries.push(ConfigEntry {
            key: "security.airgap_audit_log_path".to_string(),
            value: path.clone(),
        });
    }

    Ok(ConfigResponse::Show { entries })
}

fn get_config(key: &str) -> Result<ConfigResponse, LitError> {
    let view = LoadedConfigView::load()?;
    let value = view
        .get_value(key)
        .ok_or_else(|| format!("Unknown configuration key: {}", key))?;

    Ok(ConfigResponse::Get {
        key: key.to_string(),
        value,
    })
}

fn parse_strict_bool(value: &str) -> Result<bool, LitError> {
    value.parse::<bool>().map_err(|_| {
        "Invalid boolean value (use 'true' or 'false')"
            .to_string()
            .into()
    })
}

fn set_config(key: &str, value: &str) -> Result<ConfigResponse, LitError> {
    match key {
        "airgap.enabled" => {
            let mut config = AirgapConfig::load()?;
            config.enabled = parse_strict_bool(value)?;
            config.save()?;
            Ok(ConfigResponse::Set {
                key: key.to_string(),
                value: value.to_string(),
            })
        }
        "airgap.strict_mode" => {
            let mut config = AirgapConfig::load()?;
            config.strict_mode = parse_strict_bool(value)?;
            config.save()?;
            Ok(ConfigResponse::Set {
                key: key.to_string(),
                value: value.to_string(),
            })
        }
        "network.allow_loopback" => {
            let mut config = NetworkConfig::load()?;
            config.allow_loopback = parse_strict_bool(value)?;
            config.save()?;
            Ok(ConfigResponse::Set {
                key: key.to_string(),
                value: value.to_string(),
            })
        }
        "core.default_branch"
        | "core.default_output"
        | "merge.default_strategy"
        | "merge.auto_resolve"
        | "performance.parallel_io"
        | "performance.threads"
        | "performance.auto_pack_threshold"
        | "performance.lfs_threshold"
        | "lfs.enabled" => {
            // Validate value using LitConfig::set before touching any file.
            let mut validator = LitConfig::default();
            validator.set(key, value)?;

            // Propagate real repo errors (e.g. corrupt/unsupported format) instead
            // of collapsing them into a global config write.
            let target_path = match find_repo_root() {
                Ok(root) => root.join(".lit").join("config.toml"),
                Err(err) if err == "Not in a Lit repository" => {
                    let home = std::env::var_os("HOME")
                        .map(std::path::PathBuf::from)
                        .filter(|p| p.is_absolute())
                        .or_else(dirs::home_dir)
                        .ok_or_else(|| LitError::config("Could not determine home directory"))?;
                    home.join(".litconfig.toml")
                }
                Err(err) => return Err(LitError::repository(err)),
            };
            write_single_toml_key(&target_path, key, value)?;
            Ok(ConfigResponse::Set {
                key: key.to_string(),
                value: value.to_string(),
            })
        }
        "agent.auto_sign" => Err(
            "Setting 'agent.auto_sign' via repo-local config is disabled. Configure signing policy via ~/.litconfig.toml or pass --sign explicitly."
                .into(),
        ),
        _ => Err(format!(
            "Setting '{}' is not supported via command line.\n\
             Supported keys: airgap.enabled, airgap.strict_mode, network.allow_loopback, \
             core.*, merge.*, performance.*, lfs.enabled\n\
             For operator policy settings (including agent.auto_sign), edit ~/.litconfig.toml, ~/.lit/airgap.toml, or ~/.litconfig directly.",
            key
        )
        .into()),
    }
}

/// Update only a single dotted TOML key without persisting unrelated inherited
/// preferences or transient environment overrides.
fn write_single_toml_key(path: &std::path::Path, key: &str, value: &str) -> Result<(), LitError> {
    let (section, field) = key
        .split_once('.')
        .ok_or_else(|| LitError::config(format!("Invalid config key: {key}")))?;
    let mut table = match std::fs::read_to_string(path) {
        Ok(existing) => toml::from_str::<toml::Value>(&existing)
            .map_err(|e| LitError::config(format!("Refusing to overwrite malformed config: {e}")))?
            .as_table()
            .cloned()
            .ok_or_else(|| LitError::config("Existing configuration root must be a TOML table"))?,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => toml::map::Map::new(),
        Err(e) => return Err(LitError::io(format!("Failed to read existing config: {e}"))),
    };
    let typed_val = match key {
        "agent.auto_sign" | "merge.auto_resolve" | "performance.parallel_io" | "lfs.enabled" => {
            toml::Value::Boolean(matches!(value, "true" | "1"))
        }
        "performance.threads" | "performance.auto_pack_threshold" | "performance.lfs_threshold" => {
            let n: i64 = value
                .parse()
                .map_err(|_| LitError::config(format!("Invalid integer for '{key}': {value}")))?;
            toml::Value::Integer(n)
        }
        _ => toml::Value::String(value.to_string()),
    };
    let entry = table
        .entry(section.to_string())
        .or_insert_with(|| toml::Value::Table(toml::map::Map::new()));
    let sub = entry
        .as_table_mut()
        .ok_or_else(|| LitError::config(format!("Config section '{section}' is not a table")))?;
    sub.insert(field.to_string(), typed_val);
    let content = toml::to_string_pretty(&toml::Value::Table(table))
        .map_err(|e| LitError::config(format!("Failed to serialize config: {e}")))?;
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent)
            .map_err(|e| LitError::io(format!("Failed to create config dir: {e}")))?;
    }
    std::fs::write(path, content).map_err(|e| LitError::io(format!("Failed to write config: {e}")))
}
