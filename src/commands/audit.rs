//! Tamper-evident audit log verification command.

use crate::errors::{ErrorCode, LitError};
use crate::network::audit::AuditLog;
use crate::response::{AuditInvalidEntry, AuditVerifyResponse, LegacyAuditSummary};

pub fn verify(log_path: Option<String>) -> Result<AuditVerifyResponse, LitError> {
    let resolved = AuditLog::configured_log_path(log_path.as_deref())
        .map_err(|e| LitError::structured(ErrorCode::ConfigError, e.clone(), e, false))?;
    // When using the configured destination (no explicit `--log`), fail closed if
    // a different previously active default audit log (`~/.lit/audit.log` or `.v2.log`)
    // also contains history so configuration changes cannot silently abandon logs.
    if log_path.is_none() {
        let default_log = AuditLog::default_log_path()
            .map_err(|e| LitError::structured(ErrorCode::ConfigError, e.clone(), e, false))?;
        if resolved != default_log {
            let default_v2 = default_log.with_file_name("audit.v2.log");
            let has_default = [default_log.as_path(), default_v2.as_path()].iter().any(
                |p| matches!(std::fs::symlink_metadata(p), Ok(m) if m.is_file() && m.len() > 0),
            );
            if has_default {
                return Err(LitError::structured(
                    ErrorCode::ConfigError,
                    "Ambiguous audit history: default audit log contains entries while a different audit_log_path is configured. Migrate explicitly or pass --log.",
                    format!(
                        "Default audit log '{}' (or companion v2 log) exists alongside configured path '{}'",
                        default_log.display(),
                        resolved.display()
                    ),
                    false,
                ));
            }
        }
    }
    let resolved_str = resolved.to_str().ok_or_else(|| {
        LitError::structured(
            ErrorCode::ConfigError,
            "Configured audit log path is not valid UTF-8",
            "Configured audit log path is not valid UTF-8",
            false,
        )
    })?;
    let result = AuditLog::verify_readonly(Some(resolved_str), None)
        .map_err(|e| LitError::structured(ErrorCode::CryptoError, e.clone(), e, false))?;

    let valid = result.is_valid();
    let legacy_unsigned = result
        .legacy_boundary
        .as_ref()
        .map(|info| LegacyAuditSummary {
            path: info.path.clone(),
            entries: info.entries,
            message: info.message.clone(),
        });
    let invalid_entries = result
        .invalid_entries
        .iter()
        .map(|(line, reason)| AuditInvalidEntry {
            line: *line,
            reason: reason.clone(),
        })
        .collect();
    let message = match &legacy_unsigned {
        Some(legacy) => format!("{} ({})", result.summary(), legacy.message),
        None => result.summary(),
    };

    Ok(AuditVerifyResponse {
        valid,
        log_path: result.log_path.display().to_string(),
        log_state: result.state.as_str().to_string(),
        total_entries: result.total_entries,
        valid_entries: result.valid_entries,
        invalid_entries,
        legacy_unsigned,
        message,
    })
}
