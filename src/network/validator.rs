use serde::{Deserialize, Serialize};
use std::fs;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::path::PathBuf;

use super::audit::AuditLog;
use super::endpoint::{home_dir, TypedEndpoint};

fn default_allow_loopback() -> bool {
    true
}

/// Network configuration for LAN restrictions
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct NetworkConfig {
    /// Allowed IP networks in CIDR notation (IPv4 or IPv6)
    pub allowed_networks: Vec<String>,

    /// Allowed hostnames/domains
    pub allowed_hosts: Vec<String>,

    /// Allow loopback addresses (`127.0.0.0/8` and `::1`)
    #[serde(default = "default_allow_loopback")]
    pub allow_loopback: bool,

    /// Enable audit logging
    pub audit_log: bool,

    /// Audit log path
    pub audit_log_path: Option<String>,
}

impl Default for NetworkConfig {
    fn default() -> Self {
        NetworkConfig {
            allowed_networks: vec![
                "10.0.0.0/8".to_string(),
                "172.16.0.0/12".to_string(),
                "192.168.0.0/16".to_string(),
            ],
            allowed_hosts: vec![],
            allow_loopback: true,
            audit_log: true,
            audit_log_path: Some("~/.lit/audit.log".to_string()),
        }
    }
}

impl NetworkConfig {
    /// Load configuration from file
    pub fn load() -> Result<Self, String> {
        let config_path = Self::config_path()?;

        if !config_path.exists() {
            return Ok(NetworkConfig::default());
        }

        let content = fs::read_to_string(&config_path)
            .map_err(|e| format!("Failed to read config: {}", e))?;

        toml::from_str(&content).map_err(|e| format!("Failed to parse config: {}", e))
    }

    /// Get the config file path
    fn config_path() -> Result<PathBuf, String> {
        Ok(home_dir()?.join(".litconfig"))
    }

    /// Save configuration to file
    pub fn save(&self) -> Result<(), String> {
        let config_path = Self::config_path()?;

        let content = toml::to_string_pretty(self)
            .map_err(|e| format!("Failed to serialize config: {}", e))?;

        fs::write(&config_path, content).map_err(|e| format!("Failed to write config: {}", e))
    }
}

/// URL validator for LAN-only access
pub struct NetworkValidator {
    config: NetworkConfig,
}

impl NetworkValidator {
    /// Create a new validator
    pub fn new() -> Result<Self, String> {
        let config = NetworkConfig::load()?;
        Ok(NetworkValidator { config })
    }

    /// Create a validator with an explicit `NetworkConfig`.
    pub fn from_config(config: NetworkConfig) -> Self {
        NetworkValidator { config }
    }

    /// Validate a URL for LAN access
    pub fn validate_url(&self, url: &str) -> Result<(), String> {
        let endpoint = TypedEndpoint::parse(url)?;
        self.validate_endpoint(&endpoint)
    }

    /// Validate an already-parsed `TypedEndpoint` for LAN access.
    pub fn validate_endpoint(&self, endpoint: &TypedEndpoint) -> Result<(), String> {
        let (host, has_userinfo) = match endpoint {
            TypedEndpoint::LitProtocol {
                host, has_userinfo, ..
            } => (host.as_str(), *has_userinfo),
            TypedEndpoint::Http { scheme, .. }
            | TypedEndpoint::GitHttp { scheme, .. }
            | TypedEndpoint::Ssh { scheme, .. }
            | TypedEndpoint::Ftp { scheme, .. }
            | TypedEndpoint::Other { scheme, .. } => {
                return Err(format!(
                    "Invalid protocol '{}'. Only 'lit://' protocol is allowed for LAN operations",
                    scheme
                ));
            }
            TypedEndpoint::GitSsh { .. } | TypedEndpoint::ScpSsh { .. } => {
                return Err(
                    "Invalid protocol 'ssh'. Only 'lit://' protocol is allowed for LAN operations"
                        .to_string(),
                );
            }
            TypedEndpoint::FileUrl { .. } => {
                return Err(
                    "Invalid protocol 'file'. Only 'lit://' protocol is allowed for LAN operations"
                        .to_string(),
                );
            }
            _ => {
                return Err(
                    "Invalid URL format. Only 'lit://' protocol is allowed for LAN operations"
                        .to_string(),
                );
            }
        };

        if has_userinfo {
            return Err("Credentials are not allowed in lit:// URLs".to_string());
        }

        self.validate_host(host)?;

        if self.config.audit_log {
            self.log_access(&endpoint.sanitized_display())?;
        }

        Ok(())
    }

    /// Validate a host against the whitelist
    fn validate_host(&self, host: &str) -> Result<(), String> {
        if let Ok(ip) = host.parse::<IpAddr>() {
            return self.validate_ip(&ip);
        }

        if host.eq_ignore_ascii_case("localhost") {
            return if self.config.allow_loopback {
                Ok(())
            } else {
                Err(
                    "Loopback host 'localhost' is disabled by policy (allow_loopback = false)"
                        .to_string(),
                )
            };
        }

        if self
            .config
            .allowed_hosts
            .iter()
            .any(|h| h.eq_ignore_ascii_case(host))
        {
            return Ok(());
        }

        Err(format!(
            "Host '{}' is not in the allowed LAN hosts list. \
             Configure allowed hosts in ~/.litconfig",
            host
        ))
    }

    /// Validate an IP address against allowed networks and loopback policy.
    fn validate_ip(&self, ip: &IpAddr) -> Result<(), String> {
        match ip {
            IpAddr::V4(ipv4) => self.validate_ipv4(ipv4),
            IpAddr::V6(ipv6) => {
                // Unwrap IPv4-mapped IPv6 addresses so `::ffff:8.8.8.8` cannot bypass IPv4 rules.
                if let Some(mapped) = ipv6.to_ipv4_mapped() {
                    return self.validate_ipv4(&mapped);
                }
                self.validate_ipv6(ipv6)
            }
        }
    }

    /// Validate an IPv4 address against loopback policy and CIDR ranges.
    fn validate_ipv4(&self, ip: &Ipv4Addr) -> Result<(), String> {
        if ip.is_loopback() {
            return if self.config.allow_loopback {
                Ok(())
            } else {
                Err(format!(
                    "Loopback IP address '{}' is disabled by policy (allow_loopback = false)",
                    ip
                ))
            };
        }
        for network in &self.config.allowed_networks {
            if self.ipv4_in_cidr(ip, network)? {
                return Ok(());
            }
        }

        Err(format!(
            "IP address '{}' is not in any allowed LAN network range. \
             Configure allowed networks in ~/.litconfig",
            ip
        ))
    }

    /// Validate an IPv6 address against loopback policy and IPv6 CIDR ranges.
    fn validate_ipv6(&self, ip: &Ipv6Addr) -> Result<(), String> {
        if ip.is_loopback() {
            return if self.config.allow_loopback {
                Ok(())
            } else {
                Err(format!(
                    "Loopback IP address '{}' is disabled by policy (allow_loopback = false)",
                    ip
                ))
            };
        }
        for network in &self.config.allowed_networks {
            if self.ipv6_in_cidr(ip, network)? {
                return Ok(());
            }
        }

        Err(format!(
            "IP address '{}' is not in any allowed LAN network range. \
             Configure allowed networks in ~/.litconfig",
            ip
        ))
    }

    /// Check if an IPv4 address matches a CIDR range (ignores IPv6 CIDRs).
    fn ipv4_in_cidr(&self, ip: &Ipv4Addr, cidr: &str) -> Result<bool, String> {
        let Some((addr_str, prefix_str)) = cidr.split_once('/') else {
            return Err(format!("Invalid CIDR notation: {}", cidr));
        };
        let Ok(network_ip) = addr_str.parse::<Ipv4Addr>() else {
            // Skip valid IPv6 CIDRs when checking an IPv4 address.
            if addr_str.parse::<Ipv6Addr>().is_ok() {
                return Ok(false);
            }
            return Err(format!("Invalid IP in CIDR: {}", cidr));
        };
        let prefix_len: u8 = prefix_str
            .parse()
            .map_err(|e| format!("Invalid prefix length in CIDR: {}", e))?;
        if prefix_len > 32 {
            return Err("Invalid prefix length: must be 0-32".to_string());
        }
        let mask = if prefix_len == 0 {
            0u32
        } else {
            !0u32 << (32 - prefix_len)
        };
        let network_int = u32::from_be_bytes(network_ip.octets());
        let ip_int = u32::from_be_bytes(ip.octets());
        Ok((network_int & mask) == (ip_int & mask))
    }

    /// Check if an IPv6 address matches a CIDR range (ignores IPv4 CIDRs).
    fn ipv6_in_cidr(&self, ip: &Ipv6Addr, cidr: &str) -> Result<bool, String> {
        let Some((addr_str, prefix_str)) = cidr.split_once('/') else {
            return Err(format!("Invalid CIDR notation: {}", cidr));
        };
        let Ok(network_ip) = addr_str.parse::<Ipv6Addr>() else {
            if addr_str.parse::<Ipv4Addr>().is_ok() {
                return Ok(false);
            }
            return Err(format!("Invalid IP in CIDR: {}", cidr));
        };
        let prefix_len: u8 = prefix_str
            .parse()
            .map_err(|e| format!("Invalid prefix length in CIDR: {}", e))?;
        if prefix_len > 128 {
            return Err("Invalid prefix length: must be 0-128".to_string());
        }
        let mask = if prefix_len == 0 {
            0u128
        } else {
            !0u128 << (128 - prefix_len)
        };
        let network_int = u128::from_be_bytes(network_ip.octets());
        let ip_int = u128::from_be_bytes(ip.octets());
        Ok((network_int & mask) == (ip_int & mask))
    }

    /// Log a sanitized network access attempt via the hardened HMAC audit log.
    fn log_access(&self, sanitized_url: &str) -> Result<(), String> {
        if self.config.audit_log {
            let audit_path = self.config.audit_log_path.as_deref();
            let audit = AuditLog::open_configured(audit_path)?;
            audit.log_structured(
                "NETWORK_ACCESS",
                "allowed lit:// endpoint",
                Some(sanitized_url),
            )?;
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn test_config() -> NetworkConfig {
        NetworkConfig {
            audit_log: false,
            ..Default::default()
        }
    }

    #[test]
    fn test_cidr_matching() {
        let validator = NetworkValidator::from_config(test_config());

        let ip: Ipv4Addr = "192.168.1.100".parse().unwrap();
        assert!(validator.ipv4_in_cidr(&ip, "192.168.0.0/16").unwrap());
        assert!(!validator.ipv4_in_cidr(&ip, "10.0.0.0/8").unwrap());
    }

    #[test]
    fn test_lit_port_and_ipv6() {
        let mut cfg = test_config();
        cfg.allowed_networks.push("fd00::/8".to_string());
        let validator = NetworkValidator::from_config(cfg);

        assert!(validator
            .validate_url("lit://192.168.1.100:9418/repo.lit")
            .is_ok());
        assert!(validator.validate_url("lit://[::1]:9418/repo.lit").is_ok());
        assert!(validator
            .validate_url("lit://[fd00::42]:9418/repo.lit")
            .is_ok());
        assert!(validator.validate_url("lit://[2001:db8::1]/repo").is_err());
        assert!(validator
            .validate_url("lit://[::ffff:8.8.8.8]/repo")
            .is_err());
        assert!(validator
            .validate_url("lit://[::ffff:192.168.1.5]:9418/repo")
            .is_ok());
    }

    #[test]
    fn test_loopback_toggle() {
        let mut cfg = test_config();
        cfg.allow_loopback = true;
        let allow = NetworkValidator::from_config(cfg.clone());
        assert!(allow.validate_url("lit://127.0.0.1:9418/repo").is_ok());
        assert!(allow.validate_url("lit://[::1]:9418/repo").is_ok());

        cfg.allow_loopback = false;
        let deny = NetworkValidator::from_config(cfg);
        assert!(deny.validate_url("lit://127.0.0.1:9418/repo").is_err());
        assert!(deny.validate_url("lit://[::1]:9418/repo").is_err());
    }
}
