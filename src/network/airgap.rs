use super::audit::AuditLog;
use super::endpoint::{
    expand_tilde_string, home_dir, is_legacy_airgap_log_path, validate_network_share_path,
    validate_removable_media_path, TypedEndpoint,
};
use serde::{Deserialize, Serialize};
use std::fs;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};

/// Global airgap mode flag
static AIRGAP_MODE_ENABLED: AtomicBool = AtomicBool::new(false);

/// Airgap configuration for isolated network environments
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct AirgapConfig {
    /// Enable airgap mode (blocks all network protocols)
    pub enabled: bool,

    /// Allowed transport types
    pub allowed_transports: Vec<TransportType>,

    /// Allowed removable media paths (USB drives, etc.)
    pub allowed_media: Vec<String>,

    /// Allowed network shares (SMB/CIFS paths)
    pub allowed_shares: Vec<String>,

    /// Enable strict mode (blocks even LAN protocols)
    pub strict_mode: bool,

    /// Audit logging for transport access
    pub audit_log: bool,

    /// Audit log path (signed hash-chained audit log)
    pub audit_log_path: Option<String>,
}

/// Transport types for airgapped environments
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum TransportType {
    /// Local filesystem (always allowed)
    LocalFilesystem,

    /// USB/removable media drives
    RemovableMedia,

    /// Network file shares (SMB/CIFS)
    NetworkShare,

    /// Direct file:// protocol
    FileProtocol,

    /// Blocked: HTTP/HTTPS
    Http,

    /// Blocked: SSH/SCP
    Ssh,

    /// Blocked: Custom lit:// network protocol
    LitProtocol,

    /// Blocked: FTP/FTPS
    Ftp,

    /// Blocked: Any other network protocol
    Other,
}

impl Default for AirgapConfig {
    fn default() -> Self {
        AirgapConfig {
            enabled: false,
            allowed_transports: vec![
                TransportType::LocalFilesystem,
                TransportType::RemovableMedia,
                TransportType::NetworkShare,
                TransportType::FileProtocol,
            ],
            allowed_media: vec![],
            allowed_shares: vec![],
            strict_mode: false,
            audit_log: true,
            audit_log_path: Some("~/.lit/audit.log".to_string()),
        }
    }
}

impl AirgapConfig {
    /// Load configuration from file
    pub fn load() -> Result<Self, String> {
        let config_path = Self::config_path()?;

        if !config_path.exists() {
            return Ok(AirgapConfig::default());
        }

        let content = fs::read_to_string(&config_path)
            .map_err(|e| format!("Failed to read airgap config: {}", e))?;

        toml::from_str(&content).map_err(|e| format!("Failed to parse airgap config: {}", e))
    }

    /// Get the config file path
    fn config_path() -> Result<PathBuf, String> {
        Ok(home_dir()?.join(".lit").join("airgap.toml"))
    }

    /// Save configuration to file
    pub fn save(&self) -> Result<(), String> {
        let config_path = Self::config_path()?;

        if let Some(parent) = config_path.parent() {
            fs::create_dir_all(parent)
                .map_err(|e| format!("Failed to create config directory: {}", e))?;
        }

        let content = toml::to_string_pretty(self)
            .map_err(|e| format!("Failed to serialize config: {}", e))?;

        fs::write(&config_path, content).map_err(|e| format!("Failed to write config: {}", e))
    }

    /// Enable airgap mode globally
    pub fn enable_airgap_mode() {
        AIRGAP_MODE_ENABLED.store(true, Ordering::SeqCst);
    }

    /// Disable airgap mode globally
    pub fn disable_airgap_mode() {
        AIRGAP_MODE_ENABLED.store(false, Ordering::SeqCst);
    }

    /// Check if airgap mode is enabled
    pub fn is_airgap_mode() -> bool {
        AIRGAP_MODE_ENABLED.load(Ordering::SeqCst)
    }
}

/// Airgap validator for transport restrictions
pub struct AirgapValidator {
    config: AirgapConfig,
}

impl AirgapValidator {
    /// Create a new validator
    pub fn new() -> Result<Self, String> {
        let config = AirgapConfig::load()?;

        if config.enabled {
            AirgapConfig::enable_airgap_mode();
        }

        Ok(AirgapValidator { config })
    }

    /// Create a validator with an explicit `AirgapConfig`.
    pub fn from_config(config: AirgapConfig) -> Self {
        AirgapValidator { config }
    }

    /// Validate a path/URL for airgapped access
    pub fn validate_transport(&self, path: &str) -> Result<TransportInfo, String> {
        let endpoint = TypedEndpoint::parse(path)?;
        let transport_type = endpoint.transport_type();

        if !self.config.enabled && !AirgapConfig::is_airgap_mode() {
            return Ok(TransportInfo {
                transport_type,
                normalized_path: path.to_string(),
                is_allowed: true,
            });
        }

        // Defense-in-depth across ALL endpoint variants: reject anything the legacy
        // transport dispatcher would route over a network transport (SSH/HTTPS/lit://).
        if super::transport::detect_transport(endpoint.raw())
            != super::transport::TransportKind::Local
        {
            return Err(
                "AIRGAP MODE: Endpoint could be dispatched over a network transport and is blocked. \
                 Disable airgap mode with 'lit config set airgap.enabled false' or omit --airgapped."
                    .to_string(),
            );
        }

        if !self.config.allowed_transports.contains(&transport_type) {
            return Err(format!(
                "AIRGAP MODE: Transport type {:?} is blocked. \
                 Only physical transports allowed (USB, network shares, local filesystem). \
                 Disable airgap mode with 'lit config set airgap.enabled false' or omit --airgapped.",
                transport_type
            ));
        }

        match &endpoint {
            TypedEndpoint::RemovableMedia { path: media_path } => {
                validate_removable_media_path(media_path, &self.config.allowed_media)?;
            }
            TypedEndpoint::NetworkShare { path: share_path } => {
                if self.config.strict_mode {
                    return Err(
                        "AIRGAP STRICT MODE: Network shares are blocked in strict mode. \
                         Use USB/removable media only."
                            .to_string(),
                    );
                }
                validate_network_share_path(share_path, &self.config.allowed_shares)?;
            }
            TypedEndpoint::FileUrl {
                host,
                path: file_path,
                ..
            } => {
                if let Some(h) = host {
                    if self.config.strict_mode {
                        return Err(
                            "AIRGAP STRICT MODE: Network shares are blocked in strict mode. \
                             Use USB/removable media only."
                                .to_string(),
                        );
                    }
                    let unc = format!("//{h}{file_path}");
                    validate_network_share_path(&unc, &self.config.allowed_shares)?;
                } else if file_path.starts_with("//") && !file_path.starts_with("///") {
                    if self.config.strict_mode {
                        return Err(
                            "AIRGAP STRICT MODE: Network shares are blocked in strict mode. \
                             Use USB/removable media only."
                                .to_string(),
                        );
                    }
                    validate_network_share_path(file_path, &self.config.allowed_shares)?;
                } else if transport_type == TransportType::RemovableMedia {
                    validate_removable_media_path(file_path, &self.config.allowed_media)?;
                }
            }
            TypedEndpoint::Http { .. }
            | TypedEndpoint::GitHttp { .. }
            | TypedEndpoint::Ssh { .. }
            | TypedEndpoint::ScpSsh { .. }
            | TypedEndpoint::GitSsh { .. }
            | TypedEndpoint::LitProtocol { .. }
            | TypedEndpoint::Ftp { .. }
            | TypedEndpoint::Other { .. } => {
                return Err(format!(
                    "AIRGAP MODE: Network protocol {:?} is blocked. \
                     Use file://, USB drives, or network shares only. \
                     Disable airgap mode with 'lit config set airgap.enabled false' or omit --airgapped.",
                    transport_type
                ));
            }
            TypedEndpoint::LocalPath { .. } => {}
        }

        if self.config.audit_log {
            self.log_transport_access(&endpoint.sanitized_display(), &transport_type)?;
        }

        Ok(TransportInfo {
            transport_type,
            normalized_path: self.normalize_path(path)?,
            is_allowed: true,
        })
    }

    /// Detect the transport type from a path/URL using `TypedEndpoint`.
    #[cfg(test)]
    fn detect_transport_type(&self, path: &str) -> Result<TransportType, String> {
        Ok(TypedEndpoint::parse(path)?.transport_type())
    }

    /// Normalize a path for consistent handling
    fn normalize_path(&self, path: &str) -> Result<String, String> {
        let path = path.strip_prefix("file://").unwrap_or(path);
        // SECURITY: Only expand tilde (~), not arbitrary environment variables.
        Ok(expand_tilde_string(path))
    }

    /// Record a sanitized transport access event in the signed, hash-chained audit log.
    /// Legacy unsigned `~/.lit/airgap_audit.log` is intentionally kept separate.
    fn log_transport_access(
        &self,
        sanitized_target: &str,
        transport_type: &TransportType,
    ) -> Result<(), String> {
        let log_path = match self.config.audit_log_path.as_deref() {
            Some(p) if is_legacy_airgap_log_path(p) => None, // Keep actual legacy file separate.
            other => other,
        };
        let audit = AuditLog::open_configured(log_path)?;
        audit.log_structured(
            "AIRGAP_TRANSPORT",
            &format!("allowed {:?}", transport_type),
            Some(sanitized_target),
        )
    }

    /// Get current configuration
    pub fn config(&self) -> &AirgapConfig {
        &self.config
    }
}

/// Information about a validated transport
#[derive(Debug, Clone)]
pub struct TransportInfo {
    /// The detected transport type
    pub transport_type: TransportType,

    /// Normalized path (expanded variables, etc.)
    pub normalized_path: String,

    /// Whether this transport is allowed
    pub is_allowed: bool,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_transport_detection_http() {
        let validator = AirgapValidator::from_config(AirgapConfig::default());
        assert_eq!(
            validator
                .detect_transport_type("http://example.com")
                .unwrap(),
            TransportType::Http
        );
        assert_eq!(
            validator
                .detect_transport_type("https://example.com")
                .unwrap(),
            TransportType::Http
        );
    }

    #[test]
    fn test_transport_detection_ssh_and_scp() {
        let validator = AirgapValidator::from_config(AirgapConfig::default());
        assert_eq!(
            validator
                .detect_transport_type("ssh://server/repo")
                .unwrap(),
            TransportType::Ssh
        );
        assert_eq!(
            validator
                .detect_transport_type("scp://server/repo")
                .unwrap(),
            TransportType::Ssh
        );
        assert_eq!(
            validator
                .detect_transport_type("git@github.com:org/repo.git")
                .unwrap(),
            TransportType::Ssh
        );
    }

    #[test]
    fn test_transport_detection_lit() {
        let validator = AirgapValidator::from_config(AirgapConfig::default());
        assert_eq!(
            validator
                .detect_transport_type("lit://192.168.1.100/repo")
                .unwrap(),
            TransportType::LitProtocol
        );
    }

    #[test]
    fn test_transport_detection_network_share() {
        let validator = AirgapValidator::from_config(AirgapConfig::default());
        assert_eq!(
            validator
                .detect_transport_type(r"\\server\share\repo")
                .unwrap(),
            TransportType::NetworkShare
        );
        assert_eq!(
            validator
                .detect_transport_type("//server/share/repo")
                .unwrap(),
            TransportType::NetworkShare
        );
    }

    #[test]
    fn test_transport_detection_file_protocol() {
        let validator = AirgapValidator::from_config(AirgapConfig::default());
        assert_eq!(
            validator
                .detect_transport_type("file:///path/to/repo")
                .unwrap(),
            TransportType::FileProtocol
        );
    }

    #[test]
    fn test_airgap_blocks_network_protocols_including_scp() {
        let config = AirgapConfig {
            enabled: true,
            audit_log: false,
            ..Default::default()
        };
        let validator = AirgapValidator::from_config(config);

        assert!(validator.validate_transport("http://example.com").is_err());
        assert!(validator.validate_transport("ssh://server/repo").is_err());
        assert!(validator
            .validate_transport("git@github.com:org/repo.git")
            .is_err());
        assert!(validator
            .validate_transport("lit://192.168.1.100/repo")
            .is_err());
        assert!(validator
            .validate_transport("git://example.com/repo")
            .is_err());
        assert!(validator
            .validate_transport("/Volumes/user@host:repo")
            .is_err());
        assert!(validator
            .validate_transport("//server/user@host:repo")
            .is_err());
        assert!(validator
            .validate_transport("user@host:a@b/repo.git")
            .is_err());
    }

    #[test]
    fn test_airgap_allows_local_filesystem() {
        let config = AirgapConfig {
            enabled: true,
            audit_log: false,
            ..Default::default()
        };
        let validator = AirgapValidator::from_config(config);

        assert!(validator.validate_transport("/path/to/repo").is_ok());
        assert!(validator.validate_transport("./relative/path").is_ok());
        assert!(validator.validate_transport("file:///path/to/repo").is_ok());
    }

    #[test]
    fn test_airgap_strict_mode_blocks_shares() {
        let config = AirgapConfig {
            enabled: true,
            strict_mode: true,
            audit_log: false,
            ..Default::default()
        };
        let validator = AirgapValidator::from_config(config);

        assert!(validator.validate_transport(r"\\server\share").is_err());
        assert!(validator
            .validate_transport("file://server/share/repo")
            .is_err());
    }

    #[test]
    fn test_airgap_component_allowlists() {
        let config = AirgapConfig {
            enabled: true,
            audit_log: false,
            allowed_media: vec!["/Volumes/ALLOWED".to_string()],
            allowed_shares: vec!["//server/allowed".to_string()],
            ..Default::default()
        };
        let validator = AirgapValidator::from_config(config);

        assert!(validator
            .validate_transport("/Volumes/ALLOWED/repo")
            .is_ok());
        assert!(validator
            .validate_transport("/Volumes/ALLOWED2/repo")
            .is_err());
        assert!(validator
            .validate_transport("/Volumes/ALLOWED/../SECRET/repo")
            .is_err());
        assert!(validator
            .validate_transport("//server/allowed/repo")
            .is_ok());
        assert!(validator
            .validate_transport("//server/allowed2/repo")
            .is_err());
        assert!(validator
            .validate_transport("//server/allowed/../secret/repo")
            .is_err());
    }

    #[test]
    fn test_path_normalization() {
        let validator = AirgapValidator::from_config(AirgapConfig::default());
        assert_eq!(
            validator.normalize_path("file:///tmp/test").unwrap(),
            "/tmp/test"
        );
    }

    #[test]
    fn test_error_hint_is_accurate() {
        let config = AirgapConfig {
            enabled: true,
            audit_log: false,
            ..Default::default()
        };
        let validator = AirgapValidator::from_config(config);
        let err = validator
            .validate_transport("https://example.com/repo")
            .unwrap_err();
        assert!(!err.contains("--airgapped=false"));
    }
}
