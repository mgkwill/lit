//! Tamper-evident audit log verification command.

use crate::errors::{ErrorCode, LitError};
use crate::network::audit::AuditLog;
use crate::response::{AuditInvalidEntry, AuditVerifyResponse, LegacyAuditSummary};

pub fn verify(log_path: Option<String>) -> Result<AuditVerifyResponse, LitError> {
    let resolved = AuditLog::configured_log_path(log_path.as_deref())
        .map_err(|e| LitError::structured(ErrorCode::ConfigError, e.clone(), e, false))?;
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
