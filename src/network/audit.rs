//! Audit Log with HMAC-SHA256 hash-chained integrity protection.
//!
//! Format v2 (JSON Lines): each line contains `version`, monotonic `seq`,
//! RFC 3339 `timestamp`, `event_type`, sanitized `action` (and optional
//! sanitized `target`), `prev_mac` chained to the previous entry's `entry_mac`,
//! and `entry_mac` computed with domain-separated length-prefixed HMAC-SHA256.
//!
//! Note on tail truncation: a hash chain without an external signed checkpoint
//! detects tampering, insertion, reordering, duplication, and deletion at the
//! start or middle of the log, but cannot independently detect silent deletion
//! of trailing entries.

use crate::network::endpoint::{expand_tilde_path, home_dir, sanitize_url_for_audit};
use hmac::{Hmac, Mac};
use serde::{Deserialize, Serialize};
use sha2::Sha256;
use std::fs::{self, File, OpenOptions};
use std::io::{ErrorKind, Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use zeroize::Zeroizing;

type HmacSha256 = Hmac<Sha256>;

const AUDIT_VERSION: u32 = 2;
const KEY_LEN: usize = 32;
const GENESIS_PREV_MAC: &str = "0000000000000000000000000000000000000000000000000000000000000000";

static PROCESS_AUDIT_LOCK: Mutex<()> = Mutex::new(());

/// Structured, sanitized audit entry stored as one JSON line in `audit.log`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AuditEntry {
    pub version: u32,
    pub seq: u64,
    pub timestamp: String,
    pub event_type: String,
    pub action: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub target: Option<String>,
    pub prev_mac: String,
    pub entry_mac: String,
}

/// Distinguishes a missing log file from an existing empty or populated log.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum LogState {
    Missing,
    Empty,
    Present,
}

impl LogState {
    pub fn as_str(self) -> &'static str {
        match self {
            LogState::Missing => "missing",
            LogState::Empty => "empty",
            LogState::Present => "present",
        }
    }
}

/// Information about a legacy audit log migration boundary
/// (either unsigned `~/.lit/airgap_audit.log` or pre-chain v1 `~/.lit/audit.log`).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LegacyAuditInfo {
    pub path: String,
    pub entries: usize,
    pub message: String,
}

/// Result of audit log verification.
#[derive(Debug, Clone)]
pub struct VerificationResult {
    pub state: LogState,
    pub log_path: PathBuf,
    pub total_entries: usize,
    pub valid_entries: usize,
    pub invalid_entries: Vec<(usize, String)>, // (line_number, error)
    pub legacy_boundary: Option<LegacyAuditInfo>,
}

impl VerificationResult {
    /// Check if all present entries are valid.
    pub fn is_valid(&self) -> bool {
        self.invalid_entries.is_empty()
    }

    /// Get human-readable verification summary.
    pub fn summary(&self) -> String {
        if !self.is_valid() {
            return format!(
                "Verification failed: {}/{} entries invalid",
                self.invalid_entries.len(),
                self.total_entries
            );
        }
        match self.state {
            LogState::Missing => "No audit log file found (missing)".to_string(),
            LogState::Empty => "Audit log exists and is empty (0 entries)".to_string(),
            LogState::Present => format!(
                "All {} audit log entries verified successfully",
                self.total_entries
            ),
        }
    }
}

/// Audit log manager with HMAC-SHA256 hash chaining and locked appends.
pub struct AuditLog {
    log_path: PathBuf,
    key_path: PathBuf,
    signing_key: Zeroizing<Vec<u8>>,
}

impl AuditLog {
    /// Create or load an audit log using the default signing key (`~/.lit/audit.key`).
    pub fn new(log_path: Option<&str>) -> Result<Self, String> {
        let log_path = resolve_log_path(log_path)?;
        let key_path = Self::signing_key_path()?;
        Self::with_key_path_inner(log_path, key_path)
    }

    /// Production writer entry point: normalizes `~/.lit/audit.v2.log` to the
    /// default history pair (`~/.lit/audit.log` + `.v2.log`) and enforces
    /// `check_no_competing_default_history` consistently across all writers.
    pub fn open_configured(log_path: Option<&str>) -> Result<Self, String> {
        let raw_resolved = resolve_log_path(log_path)?;
        let default_log = Self::default_log_path()?;
        let default_v2 = companion_v2_log_path(&default_log);
        let resolved = if raw_resolved == default_v2 {
            default_log
        } else {
            raw_resolved
        };
        Self::check_no_competing_default_history(&resolved)?;
        let key_path = Self::signing_key_path()?;
        Self::with_key_path_inner(resolved, key_path)
    }

    /// Create or load an audit log with an explicit signing key path (useful for
    /// isolated tests and custom deployments).
    pub fn with_key_path(log_path: &Path, key_path: &Path) -> Result<Self, String> {
        Self::with_key_path_inner(log_path.to_path_buf(), key_path.to_path_buf())
    }

    fn with_key_path_inner(mut log_path: PathBuf, key_path: PathBuf) -> Result<Self, String> {
        if let Some(parent) = log_path.parent() {
            if !parent.as_os_str().is_empty() {
                fs::create_dir_all(parent)
                    .map_err(|e| format!("Failed to create log directory: {}", e))?;
            }
        }
        if let Some(parent) = key_path.parent() {
            if !parent.as_os_str().is_empty() {
                fs::create_dir_all(parent)
                    .map_err(|e| format!("Failed to create key directory: {}", e))?;
            }
        }

        let signing_key = get_or_create_signing_key(&key_path)?;

        // Always prefer an existing companion `.v2.log` so archiving or emptying
        // a legacy v1 file never silently abandons migrated v2 history.
        let v2_path = companion_v2_log_path(&log_path);
        match inspect_regular_file(&v2_path)? {
            FileInspection::Exists(_) => {
                // Reject ambiguous split history if original log also contains v2 records.
                if let FileInspection::Exists(meta) = inspect_regular_file(&log_path)? {
                    if meta.len() > 0 && !is_pure_legacy_v1_log(&log_path, &signing_key) {
                        return Err(format!(
                            "Ambiguous audit history: both '{}' and '{}' contain non-legacy records",
                            log_path.display(),
                            v2_path.display()
                        ));
                    }
                }
                log_path = v2_path;
            }
            FileInspection::Missing => {
                // If the target path is a pre-migration legacy v1 pipe-delimited log
                // (and NOT a corrupted v2 JSONL log), preserve it untouched and route
                // hash-chained v2 entries to the companion `<stem>.v2.log` file.
                if matches!(inspect_regular_file(&log_path)?, FileInspection::Exists(_))
                    && is_pure_legacy_v1_log(&log_path, &signing_key)
                {
                    log_path = v2_path;
                }
            }
        }

        Ok(AuditLog {
            log_path,
            key_path,
            signing_key,
        })
    }

    /// Return the path to the audit log file.
    pub fn log_path(&self) -> &Path {
        &self.log_path
    }

    /// Return the path to the signing key file.
    pub fn key_path(&self) -> &Path {
        &self.key_path
    }

    /// Append a signed, hash-chained entry to the audit log.
    /// Raw URL credentials in `message` are sanitized before signing and writing.
    pub fn log(&self, event_type: &str, message: &str) -> Result<(), String> {
        let sanitized_action = sanitize_message_for_audit(message);
        self.log_structured(event_type, &sanitized_action, None)
    }

    /// Append a structured, sanitized, hash-chained entry to the audit log.
    pub fn log_structured(
        &self,
        event_type: &str,
        action: &str,
        target: Option<&str>,
    ) -> Result<(), String> {
        let sanitized_event = sanitize_control_chars(event_type);
        let sanitized_action = sanitize_message_for_audit(action);
        let sanitized_target = target.map(sanitize_url_for_audit);

        let _proc_guard = PROCESS_AUDIT_LOCK.lock().unwrap_or_else(|e| e.into_inner());

        let mut opts = OpenOptions::new();
        opts.read(true).write(true).create(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600).custom_flags(libc::O_NOFOLLOW);
        }
        let mut file = opts
            .open(&self.log_path)
            .map_err(|e| format!("Failed to open log file: {}", e))?;
        if !file
            .metadata()
            .map_err(|e| format!("Failed to stat log file: {}", e))?
            .file_type()
            .is_file()
        {
            return Err("Audit log path must be a regular file".to_string());
        }

        let _file_lock = lock_exclusive(&file, &self.log_path)?;

        let mut content = String::new();
        file.seek(SeekFrom::Start(0))
            .map_err(|e| format!("Failed to seek log file: {}", e))?;
        file.read_to_string(&mut content)
            .map_err(|e| format!("Failed to read existing log file: {}", e))?;

        let (prev_seq, prev_mac) = if content.is_empty() {
            (0u64, GENESIS_PREV_MAC.to_string())
        } else {
            if !content.ends_with('\n') {
                return Err(
                    "Audit log tail is truncated (missing trailing newline); refusing to append"
                        .to_string(),
                );
            }
            // Validate full chain continuity under the exclusive lock before extending.
            let mut expected_seq = 1u64;
            let mut expected_prev_mac = GENESIS_PREV_MAC.to_string();
            for (idx, line) in content.lines().enumerate() {
                let line_num = idx + 1;
                let entry: AuditEntry = serde_json::from_str(line).map_err(|_| {
                    format!("Audit log line {line_num} is not a valid v2 entry; refusing to append")
                })?;
                if entry.version != AUDIT_VERSION {
                    return Err(format!(
                        "Audit log line {line_num} has unsupported version {}; refusing to append",
                        entry.version
                    ));
                }
                if entry.seq != expected_seq {
                    return Err(format!(
                        "Audit log chain broken at line {line_num}: expected seq {expected_seq}, found {}; refusing to append",
                        entry.seq
                    ));
                }
                if entry.prev_mac != expected_prev_mac {
                    return Err(format!(
                        "Audit log chain broken at line {line_num}: prev_mac mismatch; refusing to append"
                    ));
                }
                let stored_mac = hex::decode(&entry.entry_mac).map_err(|_| {
                    format!("Audit log line {line_num} has invalid entry_mac encoding; refusing to append")
                })?;
                if !verify_entry_mac(&self.signing_key, &entry, &stored_mac)? {
                    return Err(format!(
                        "Audit log line {line_num} failed HMAC verification; refusing to append"
                    ));
                }
                expected_seq = entry
                    .seq
                    .checked_add(1)
                    .ok_or_else(|| "Audit log sequence overflow".to_string())?;
                expected_prev_mac = entry.entry_mac;
            }
            (expected_seq - 1, expected_prev_mac)
        };

        let seq = prev_seq
            .checked_add(1)
            .ok_or_else(|| "Audit log sequence overflow".to_string())?;
        let timestamp = chrono::Utc::now().to_rfc3339();
        let entry_mac = compute_entry_mac(
            &self.signing_key,
            AUDIT_VERSION,
            seq,
            &timestamp,
            &sanitized_event,
            &sanitized_action,
            sanitized_target.as_deref(),
            &prev_mac,
        )?;
        let entry = AuditEntry {
            version: AUDIT_VERSION,
            seq,
            timestamp,
            event_type: sanitized_event,
            action: sanitized_action,
            target: sanitized_target,
            prev_mac,
            entry_mac: hex::encode(entry_mac),
        };

        let mut line = serde_json::to_string(&entry)
            .map_err(|e| format!("Failed to serialize audit entry: {}", e))?;
        line.push('\n');

        file.seek(SeekFrom::End(0))
            .map_err(|e| format!("Failed to seek to end of log file: {}", e))?;
        file.write_all(line.as_bytes())
            .map_err(|e| format!("Failed to write to log: {}", e))?;
        file.flush()
            .map_err(|e| format!("Failed to flush log: {}", e))?;
        file.sync_data()
            .map_err(|e| format!("Failed to sync log: {}", e))?;

        Ok(())
    }

    /// Verify the integrity and hash chain of all log entries.
    pub fn verify(&self) -> Result<VerificationResult, String> {
        verify_with_key(
            &self.log_path,
            &self.signing_key,
            check_legacy_boundary(&self.log_path),
        )
    }

    /// Read-only verification that never creates a new `audit.log` or `audit.key`.
    pub fn verify_readonly(
        log_path: Option<&str>,
        key_path: Option<&Path>,
    ) -> Result<VerificationResult, String> {
        let log_path = resolve_log_path(log_path)?;
        let key_path = match key_path {
            Some(p) => p.to_path_buf(),
            None => Self::signing_key_path()?,
        };
        let legacy_boundary = check_legacy_boundary(&log_path);
        let v2_path = companion_v2_log_path(&log_path);

        let v2_inspection = inspect_regular_file(&v2_path)?;
        let primary_inspection = inspect_regular_file(&log_path)?;

        // Always inspect companion `.v2.log` when present, even if the original
        // legacy v1 log was archived, emptied, or removed.
        if let FileInspection::Exists(v2_meta) = v2_inspection {
            if v2_meta.len() == 0 {
                if let FileInspection::Exists(p_meta) = &primary_inspection {
                    if p_meta.len() > 0 {
                        let key_info = inspect_regular_file(&key_path)?;
                        if !matches!(key_info, FileInspection::Exists(_)) {
                            return Err(
                                "Audit log exists and is non-empty, but signing key is missing; cannot verify integrity"
                                    .to_string(),
                            );
                        }
                        let signing_key = read_signing_key(&key_path)?;
                        if !is_pure_legacy_v1_log(&log_path, &signing_key) {
                            return Err(format!(
                                "Ambiguous audit history: '{}' is non-legacy while companion '{}' also exists",
                                log_path.display(),
                                v2_path.display()
                            ));
                        }
                        let v1_count = fs::read_to_string(&log_path)
                            .map_err(|e| format!("Failed to read legacy audit log: {}", e))?
                            .lines()
                            .filter(|l| !l.trim().is_empty())
                            .count();
                        return Ok(VerificationResult {
                            state: LogState::Empty,
                            log_path: v2_path,
                            total_entries: 0,
                            valid_entries: 0,
                            invalid_entries: vec![],
                            legacy_boundary: merge_v1_boundary(
                                legacy_boundary,
                                &log_path,
                                v1_count,
                            ),
                        });
                    }
                }
                return Ok(VerificationResult {
                    state: LogState::Empty,
                    log_path: v2_path,
                    total_entries: 0,
                    valid_entries: 0,
                    invalid_entries: vec![],
                    legacy_boundary,
                });
            }

            if !matches!(inspect_regular_file(&key_path)?, FileInspection::Exists(_)) {
                return Err(
                    "Audit log exists and is non-empty, but signing key is missing; cannot verify integrity"
                        .to_string(),
                );
            }
            let signing_key = read_signing_key(&key_path)?;
            let mut result = verify_with_key(&v2_path, &signing_key, legacy_boundary)?;
            if let FileInspection::Exists(p_meta) = primary_inspection {
                if p_meta.len() > 0 {
                    if is_pure_legacy_v1_log(&log_path, &signing_key) {
                        let v1_count = fs::read_to_string(&log_path)
                            .map_err(|e| format!("Failed to read legacy audit log: {}", e))?
                            .lines()
                            .filter(|l| !l.trim().is_empty())
                            .count();
                        result.legacy_boundary =
                            merge_v1_boundary(result.legacy_boundary.take(), &log_path, v1_count);
                    } else {
                        result.invalid_entries.push((
                            0,
                            "Legacy audit log failed HMAC verification or contains non-legacy entries alongside companion v2 log"
                                .to_string(),
                        ));
                    }
                }
            }
            return Ok(result);
        }

        let meta = match primary_inspection {
            FileInspection::Missing => {
                return Ok(VerificationResult {
                    state: LogState::Missing,
                    log_path,
                    total_entries: 0,
                    valid_entries: 0,
                    invalid_entries: vec![],
                    legacy_boundary,
                });
            }
            FileInspection::Exists(meta) => meta,
        };
        if meta.len() == 0 {
            return Ok(VerificationResult {
                state: LogState::Empty,
                log_path,
                total_entries: 0,
                valid_entries: 0,
                invalid_entries: vec![],
                legacy_boundary,
            });
        }

        if !matches!(inspect_regular_file(&key_path)?, FileInspection::Exists(_)) {
            return Err(
                "Audit log exists and is non-empty, but signing key is missing; cannot verify integrity"
                    .to_string(),
            );
        }
        let signing_key = read_signing_key(&key_path)?;
        if is_pure_legacy_v1_log(&log_path, &signing_key) {
            let v1_count = fs::read_to_string(&log_path)
                .map_err(|e| format!("Failed to read legacy audit log: {}", e))?
                .lines()
                .filter(|l| !l.trim().is_empty())
                .count();
            return Ok(VerificationResult {
                state: LogState::Empty,
                log_path: v2_path,
                total_entries: 0,
                valid_entries: 0,
                invalid_entries: vec![],
                legacy_boundary: merge_v1_boundary(legacy_boundary, &log_path, v1_count),
            });
        }
        verify_with_key(&log_path, &signing_key, legacy_boundary)
    }

    /// Pure configured audit log path selection (no competing-history inspection),
    /// so `lit config get` never misreports a different path due to inspection errors.
    pub fn select_configured_log_path(override_path: Option<&str>) -> Result<PathBuf, String> {
        if let Some(path) = override_path {
            return Ok(expand_tilde_path(path));
        }
        let default_log = Self::default_log_path()?;
        let default_v2 = companion_v2_log_path(&default_log);
        let net_raw = crate::network::NetworkConfig::load()?.audit_log_path;
        let net_resolved = net_raw.as_deref().map(|p| {
            let pb = expand_tilde_path(p);
            if pb == default_v2 {
                default_log.clone()
            } else {
                pb
            }
        });
        let airgap_custom = crate::network::AirgapConfig::load()?
            .audit_log_path
            .filter(|p| !crate::network::endpoint::is_legacy_airgap_log_path(p));
        let selected = match &net_resolved {
            None => airgap_custom.map(|p| expand_tilde_path(&p)),
            Some(p) if *p == default_log => airgap_custom
                .map(|ap| expand_tilde_path(&ap))
                .or_else(|| Some(default_log.clone())),
            Some(p) => Some(p.clone()),
        };
        let resolved = selected.unwrap_or_else(|| default_log.clone());
        if resolved == default_v2 {
            Ok(default_log)
        } else {
            Ok(resolved)
        }
    }

    /// Resolve the active configured audit log path (CLI override, then network config,
    /// then non-legacy airgap config, then default `~/.lit/audit.log`), enforcing
    /// competing-default-history checks when using the configured path.
    pub fn configured_log_path(override_path: Option<&str>) -> Result<PathBuf, String> {
        let resolved = Self::select_configured_log_path(override_path)?;
        if override_path.is_none() {
            Self::check_no_competing_default_history(&resolved)?;
        }
        Ok(resolved)
    }

    /// Strict fail-closed check: refuse if any competing default candidate
    /// (`~/.lit/audit.log`, `~/.lit/audit.v2.log`, or historical `~/.lit/audit.v2.v2.log`)
    /// is non-empty, non-regular (e.g. symlink), or unreadable.
    pub fn check_no_competing_default_history(resolved: &Path) -> Result<(), String> {
        let default_log = Self::default_log_path()?;
        Self::check_no_competing_default_history_at(&default_log, resolved)
    }

    fn check_no_competing_default_history_at(
        default_log: &Path,
        resolved: &Path,
    ) -> Result<(), String> {
        let default_v2 = companion_v2_log_path(default_log);
        let legacy_v2_v2 = companion_v2_log_path(&default_v2);
        let candidates: Vec<&Path> = if resolved == default_log {
            vec![legacy_v2_v2.as_path()]
        } else if resolved == default_v2 {
            vec![default_log, legacy_v2_v2.as_path()]
        } else {
            vec![default_log, default_v2.as_path(), legacy_v2_v2.as_path()]
        };
        for candidate in candidates {
            if candidate == resolved {
                continue;
            }
            match inspect_regular_file(candidate)? {
                FileInspection::Missing => {}
                FileInspection::Exists(meta) if meta.len() > 0 => {
                    return Err(format!(
                        "Ambiguous audit history: default audit log '{}' contains entries while configured path is '{}'",
                        candidate.display(),
                        resolved.display()
                    ));
                }
                FileInspection::Exists(_) => {}
            }
        }
        Ok(())
    }

    /// Get default log path (`~/.lit/audit.log`).
    pub fn default_log_path() -> Result<PathBuf, String> {
        Ok(home_dir()?.join(".lit").join("audit.log"))
    }

    /// Get default signing key path (`~/.lit/audit.key`).
    pub fn signing_key_path() -> Result<PathBuf, String> {
        Ok(home_dir()?.join(".lit").join("audit.key"))
    }

    /// Get legacy unsigned airgap audit log path (`~/.lit/airgap_audit.log`).
    pub fn legacy_airgap_log_path() -> Result<PathBuf, String> {
        Ok(home_dir()?.join(".lit").join("airgap_audit.log"))
    }
}

fn resolve_log_path(log_path: Option<&str>) -> Result<PathBuf, String> {
    if let Some(path) = log_path {
        Ok(expand_tilde_path(path))
    } else {
        AuditLog::default_log_path()
    }
}

fn companion_v2_log_path(path: &Path) -> PathBuf {
    let stem = path.file_stem().and_then(|s| s.to_str()).unwrap_or("audit");
    let ext = path.extension().and_then(|s| s.to_str());
    let file_name = match ext {
        Some(ext) if !ext.is_empty() => format!("{stem}.v2.{ext}"),
        _ => format!("{stem}.v2.log"),
    };
    path.with_file_name(file_name)
}

/// Returns `true` only when `path` is a non-empty legacy v1 pipe-delimited log
/// whose EVERY line is a valid v1 HMAC-SHA256 entry signed with `signing_key`.
/// This prevents attackers from spoofing a v1 header to bypass v2 verification.
fn is_pure_legacy_v1_log(path: &Path, signing_key: &[u8]) -> bool {
    let Ok(content) = fs::read_to_string(path) else {
        return false;
    };
    let lines: Vec<&str> = content.lines().filter(|l| !l.trim().is_empty()).collect();
    if lines.is_empty() {
        return false;
    }
    for line in lines {
        if line.trim_start().starts_with('{') {
            return false;
        }
        let parts: Vec<&str> = line.rsplitn(2, " | ").collect();
        if parts.len() != 2 {
            return false;
        }
        let Ok(sig) = hex::decode(parts[0]) else {
            return false;
        };
        if sig.len() != KEY_LEN {
            return false;
        }
        let Ok(mut mac) = HmacSha256::new_from_slice(signing_key) else {
            return false;
        };
        mac.update(parts[1].as_bytes());
        if mac.verify_slice(&sig).is_err() {
            return false;
        }
    }
    true
}

enum FileInspection {
    Missing,
    Exists(fs::Metadata),
}

fn inspect_regular_file(path: &Path) -> Result<FileInspection, String> {
    match fs::symlink_metadata(path) {
        Ok(meta) if meta.is_file() => Ok(FileInspection::Exists(meta)),
        Ok(_) => Err(format!(
            "Audit path '{}' is not a regular file",
            path.display()
        )),
        Err(e) if e.kind() == ErrorKind::NotFound => {
            // On Windows, traversing through a non-directory (e.g. `file\audit.log`) maps to
            // `ErrorKind::NotFound` rather than `NotADirectory`. Fail closed when any existing
            // ancestor is not a directory.
            let mut ancestor = path.parent();
            while let Some(dir) = ancestor {
                if dir.as_os_str().is_empty() {
                    break;
                }
                match fs::metadata(dir) {
                    Ok(meta) if meta.is_dir() => break,
                    Ok(_) => {
                        return Err(format!(
                            "Failed to inspect audit path '{}': ancestor '{}' is not a directory",
                            path.display(),
                            dir.display()
                        ));
                    }
                    Err(ae) if ae.kind() == ErrorKind::NotFound => ancestor = dir.parent(),
                    Err(ae) => {
                        return Err(format!(
                            "Failed to inspect audit path '{}': {}",
                            path.display(),
                            ae
                        ));
                    }
                }
            }
            Ok(FileInspection::Missing)
        }
        Err(e) => Err(format!(
            "Failed to inspect audit path '{}': {}",
            path.display(),
            e
        )),
    }
}

fn merge_v1_boundary(
    existing: Option<LegacyAuditInfo>,
    v1_path: &Path,
    v1_count: usize,
) -> Option<LegacyAuditInfo> {
    let v1_note = format!(
        "Legacy v1 HMAC audit log detected at {} ({v1_count} verified line(s), no hash chaining); \
         preserved separate from v2 log.",
        v1_path.display()
    );
    Some(match existing {
        Some(ex) => LegacyAuditInfo {
            path: ex.path,
            entries: ex.entries + v1_count,
            message: format!("{} {}", ex.message, v1_note),
        },
        None => LegacyAuditInfo {
            path: v1_path.display().to_string(),
            entries: v1_count,
            message: v1_note,
        },
    })
}

fn check_legacy_boundary(log_path: &Path) -> Option<LegacyAuditInfo> {
    let default_log = AuditLog::default_log_path().ok()?;
    let legacy_path = AuditLog::legacy_airgap_log_path().ok()?;
    if log_path != default_log {
        return None;
    }
    if !matches!(
        inspect_regular_file(&legacy_path),
        Ok(FileInspection::Exists(_))
    ) {
        return None;
    }
    let content = fs::read_to_string(&legacy_path).ok()?;
    let entries = content.lines().filter(|l| !l.trim().is_empty()).count();
    Some(LegacyAuditInfo {
        path: legacy_path.display().to_string(),
        entries,
        message: format!(
            "Legacy unsigned airgap_audit.log detected ({entries} line(s)); \
             pre-migration entries are NOT HMAC-verified and remain separate from audit.log."
        ),
    })
}

fn verify_with_key(
    log_path: &Path,
    signing_key: &[u8],
    legacy_boundary: Option<LegacyAuditInfo>,
) -> Result<VerificationResult, String> {
    if matches!(inspect_regular_file(log_path)?, FileInspection::Missing) {
        return Ok(VerificationResult {
            state: LogState::Missing,
            log_path: log_path.to_path_buf(),
            total_entries: 0,
            valid_entries: 0,
            invalid_entries: vec![],
            legacy_boundary,
        });
    }

    let _proc_guard = PROCESS_AUDIT_LOCK.lock().unwrap_or_else(|e| e.into_inner());

    let mut opts = OpenOptions::new();
    opts.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.custom_flags(libc::O_NOFOLLOW);
    }
    let mut file = opts
        .open(log_path)
        .map_err(|e| format!("Failed to open log file: {}", e))?;
    if !file
        .metadata()
        .map_err(|e| format!("Failed to stat log file: {}", e))?
        .file_type()
        .is_file()
    {
        return Err("Audit log path must be a regular file".to_string());
    }
    let _file_lock = lock_shared(&file, log_path)?;

    let mut content = String::new();
    file.read_to_string(&mut content)
        .map_err(|e| format!("Failed to read log file: {}", e))?;

    if content.is_empty() {
        return Ok(VerificationResult {
            state: LogState::Empty,
            log_path: log_path.to_path_buf(),
            total_entries: 0,
            valid_entries: 0,
            invalid_entries: vec![],
            legacy_boundary,
        });
    }

    let mut total = 0usize;
    let mut valid = 0usize;
    let mut invalid = Vec::new();
    let mut expected_seq = 1u64;
    let mut expected_prev_mac = GENESIS_PREV_MAC.to_string();

    for (idx, line) in content.lines().enumerate() {
        let line_num = idx + 1;
        total += 1;

        let entry: AuditEntry = match serde_json::from_str(line) {
            Ok(e) => e,
            Err(_) => {
                invalid.push((
                    line_num,
                    "Invalid audit entry format (expected v2 JSONL record)".to_string(),
                ));
                continue;
            }
        };

        if entry.version != AUDIT_VERSION {
            invalid.push((
                line_num,
                format!("Unsupported audit entry version: {}", entry.version),
            ));
            continue;
        }

        if entry.seq != expected_seq {
            invalid.push((
                line_num,
                format!(
                    "Sequence mismatch: expected {}, found {} (possible deletion or reordering)",
                    expected_seq, entry.seq
                ),
            ));
            // Resync chain expectation so subsequent entries report accurately.
            expected_seq = entry.seq.saturating_add(1);
            expected_prev_mac = entry.entry_mac.clone();
            continue;
        }

        if entry.prev_mac != expected_prev_mac {
            invalid.push((
                line_num,
                "Hash chain broken: prev_mac does not match previous entry_mac".to_string(),
            ));
            expected_seq = entry.seq.saturating_add(1);
            expected_prev_mac = entry.entry_mac.clone();
            continue;
        }

        let stored_mac = match hex::decode(&entry.entry_mac) {
            Ok(sig) => sig,
            Err(_) => {
                invalid.push((line_num, "Invalid entry_mac hex encoding".to_string()));
                expected_seq = entry.seq.saturating_add(1);
                expected_prev_mac = entry.entry_mac.clone();
                continue;
            }
        };

        match verify_entry_mac(signing_key, &entry, &stored_mac) {
            Ok(true) => valid += 1,
            Ok(false) => invalid.push((line_num, "Invalid HMAC signature".to_string())),
            Err(e) => invalid.push((line_num, format!("Verification error: {}", e))),
        }

        expected_seq = entry.seq.saturating_add(1);
        expected_prev_mac = entry.entry_mac;
    }

    if !content.ends_with('\n') {
        invalid.push((
            total.max(1),
            "Audit log is missing trailing newline (possible partial write or truncation)"
                .to_string(),
        ));
    }

    Ok(VerificationResult {
        state: LogState::Present,
        log_path: log_path.to_path_buf(),
        total_entries: total,
        valid_entries: valid,
        invalid_entries: invalid,
        legacy_boundary,
    })
}

#[allow(clippy::too_many_arguments)]
fn compute_entry_mac(
    key: &[u8],
    version: u32,
    seq: u64,
    timestamp: &str,
    event_type: &str,
    action: &str,
    target: Option<&str>,
    prev_mac: &str,
) -> Result<Vec<u8>, String> {
    let mut mac = HmacSha256::new_from_slice(key)
        .map_err(|e| format!("HMAC initialization failed: {}", e))?;
    mac.update(b"openlit-audit-v2\0");
    mac.update(&version.to_be_bytes());
    mac.update(&seq.to_be_bytes());
    for field in [
        timestamp,
        event_type,
        action,
        target.unwrap_or(""),
        prev_mac,
    ] {
        mac.update(&(field.len() as u64).to_be_bytes());
        mac.update(field.as_bytes());
    }
    mac.update(&[u8::from(target.is_some())]);
    Ok(mac.finalize().into_bytes().to_vec())
}

fn verify_entry_mac(key: &[u8], entry: &AuditEntry, signature: &[u8]) -> Result<bool, String> {
    let mut mac = HmacSha256::new_from_slice(key)
        .map_err(|e| format!("HMAC initialization failed: {}", e))?;
    mac.update(b"openlit-audit-v2\0");
    mac.update(&entry.version.to_be_bytes());
    mac.update(&entry.seq.to_be_bytes());
    for field in [
        entry.timestamp.as_str(),
        entry.event_type.as_str(),
        entry.action.as_str(),
        entry.target.as_deref().unwrap_or(""),
        entry.prev_mac.as_str(),
    ] {
        mac.update(&(field.len() as u64).to_be_bytes());
        mac.update(field.as_bytes());
    }
    mac.update(&[u8::from(entry.target.is_some())]);
    Ok(mac.verify_slice(signature).is_ok())
}

fn get_or_create_signing_key(key_path: &Path) -> Result<Zeroizing<Vec<u8>>, String> {
    use aes_gcm::aead::rand_core::RngCore;
    use aes_gcm::aead::OsRng;

    if matches!(inspect_regular_file(key_path)?, FileInspection::Exists(_)) {
        return read_signing_key(key_path);
    }

    let mut candidate = Zeroizing::new(vec![0u8; KEY_LEN]);
    OsRng.fill_bytes(&mut candidate);

    // Stage the full key with 0600 permissions before atomically linking it into
    // place so concurrent readers can never observe an empty or partial key file.
    let parent = key_path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    let tmp_path = parent.join(format!(".audit.key.tmp.{}", uuid::Uuid::new_v4()));
    let mut opts = OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    let mut tmp = opts
        .open(&tmp_path)
        .map_err(|e| format!("Failed to stage signing key: {}", e))?;
    if let Err(e) = tmp.write_all(&candidate).and_then(|()| tmp.sync_all()) {
        let _ = fs::remove_file(&tmp_path);
        return Err(format!("Failed to write signing key: {}", e));
    }
    drop(tmp);

    let link_res = fs::hard_link(&tmp_path, key_path);
    let _ = fs::remove_file(&tmp_path);
    match link_res {
        Ok(()) => {
            #[cfg(windows)]
            {
                let mut perms = fs::metadata(key_path)
                    .map_err(|e| format!("Failed to get key file metadata: {}", e))?
                    .permissions();
                perms.set_readonly(true);
                fs::set_permissions(key_path, perms)
                    .map_err(|e| format!("Failed to set key file permissions: {}", e))?;
            }
            Ok(candidate)
        }
        Err(e) if e.kind() == ErrorKind::AlreadyExists => read_signing_key(key_path),
        Err(e) => Err(format!("Failed to publish signing key: {}", e)),
    }
}

fn read_signing_key(key_path: &Path) -> Result<Zeroizing<Vec<u8>>, String> {
    if !matches!(inspect_regular_file(key_path)?, FileInspection::Exists(_)) {
        return Err(format!(
            "Audit signing key '{}' is missing or not a regular file",
            key_path.display()
        ));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let meta = fs::metadata(key_path)
            .map_err(|e| format!("Failed to inspect signing key metadata: {}", e))?;
        let mode = meta.permissions().mode() & 0o777;
        if mode & 0o077 != 0 {
            return Err(format!(
                "Audit signing key has overly permissive mode {:o}; expected 0600",
                mode
            ));
        }
    }
    let key_data = fs::read(key_path).map_err(|e| format!("Failed to read signing key: {}", e))?;
    if key_data.len() != KEY_LEN {
        return Err(format!(
            "Audit signing key has invalid length ({} bytes; expected {})",
            key_data.len(),
            KEY_LEN
        ));
    }
    Ok(Zeroizing::new(key_data))
}

fn sanitize_control_chars(input: &str) -> String {
    input
        .chars()
        .map(|c| if c.is_control() { ' ' } else { c })
        .collect()
}

fn sanitize_message_for_audit(message: &str) -> String {
    let cleaned = sanitize_control_chars(message);
    cleaned
        .split(' ')
        .map(|token| {
            if token.contains("://") || (token.contains('@') && token.contains(':')) {
                sanitize_url_for_audit(token)
            } else {
                token.to_string()
            }
        })
        .collect::<Vec<_>>()
        .join(" ")
}

#[cfg(any(target_os = "macos", target_os = "linux"))]
struct FileLock {
    fd: std::os::unix::io::RawFd,
}

#[cfg(any(target_os = "macos", target_os = "linux"))]
impl FileLock {
    fn exclusive(file: &File) -> Result<Self, String> {
        use std::os::unix::io::AsRawFd;
        let fd = file.as_raw_fd();
        let rc = unsafe { libc::flock(fd, libc::LOCK_EX) };
        if rc != 0 {
            return Err(format!(
                "Failed to acquire exclusive audit log lock: {}",
                std::io::Error::last_os_error()
            ));
        }
        Ok(Self { fd })
    }

    fn shared(file: &File) -> Result<Self, String> {
        use std::os::unix::io::AsRawFd;
        let fd = file.as_raw_fd();
        let rc = unsafe { libc::flock(fd, libc::LOCK_SH) };
        if rc != 0 {
            return Err(format!(
                "Failed to acquire shared audit log lock: {}",
                std::io::Error::last_os_error()
            ));
        }
        Ok(Self { fd })
    }
}

#[cfg(any(target_os = "macos", target_os = "linux"))]
impl Drop for FileLock {
    fn drop(&mut self) {
        unsafe {
            libc::flock(self.fd, libc::LOCK_UN);
        }
    }
}

#[cfg(not(any(target_os = "macos", target_os = "linux")))]
struct FileLock {
    lock_path: PathBuf,
}

#[cfg(not(any(target_os = "macos", target_os = "linux")))]
impl FileLock {
    fn acquire(lock_path: PathBuf) -> Result<Self, String> {
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(10);
        loop {
            match OpenOptions::new()
                .write(true)
                .create_new(true)
                .open(&lock_path)
            {
                Ok(_) => return Ok(Self { lock_path }),
                Err(e) if e.kind() == ErrorKind::AlreadyExists => {
                    if std::time::Instant::now() >= deadline {
                        return Err(format!(
                            "Timed out waiting for audit log lock '{}'",
                            lock_path.display()
                        ));
                    }
                    std::thread::sleep(std::time::Duration::from_millis(5));
                }
                Err(e) => {
                    return Err(format!(
                        "Failed to create audit log lock '{}': {}",
                        lock_path.display(),
                        e
                    ));
                }
            }
        }
    }

    fn exclusive_path(log_path: &Path) -> Result<Self, String> {
        Self::acquire(log_path.with_extension("lock"))
    }

    fn shared_path(log_path: &Path) -> Result<Self, String> {
        Self::acquire(log_path.with_extension("lock"))
    }
}

#[cfg(not(any(target_os = "macos", target_os = "linux")))]
impl Drop for FileLock {
    fn drop(&mut self) {
        let _ = fs::remove_file(&self.lock_path);
    }
}

#[cfg(any(target_os = "macos", target_os = "linux"))]
fn lock_exclusive(file: &File, _log_path: &Path) -> Result<FileLock, String> {
    FileLock::exclusive(file)
}

#[cfg(any(target_os = "macos", target_os = "linux"))]
fn lock_shared(file: &File, _log_path: &Path) -> Result<FileLock, String> {
    FileLock::shared(file)
}

#[cfg(not(any(target_os = "macos", target_os = "linux")))]
fn lock_exclusive(_file: &File, log_path: &Path) -> Result<FileLock, String> {
    FileLock::exclusive_path(log_path)
}

#[cfg(not(any(target_os = "macos", target_os = "linux")))]
fn lock_shared(_file: &File, log_path: &Path) -> Result<FileLock, String> {
    FileLock::shared_path(log_path)
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::NamedTempFile;

    #[test]
    fn test_audit_log_signing() {
        let temp_log = NamedTempFile::new().unwrap();
        let log_path = temp_log.path().to_str().unwrap();

        let audit = AuditLog::new(Some(log_path)).unwrap();

        // Log some events
        audit.log("TEST", "First test event").unwrap();
        audit.log("TEST", "Second test event").unwrap();

        // Verify
        let result = audit.verify().unwrap();
        assert_eq!(result.state, LogState::Present);
        assert_eq!(result.total_entries, 2);
        assert_eq!(result.valid_entries, 2);
        assert!(result.is_valid());
    }

    #[test]
    fn test_tamper_detection() {
        let temp_log = NamedTempFile::new().unwrap();
        let log_path = temp_log.path().to_str().unwrap();

        let audit = AuditLog::new(Some(log_path)).unwrap();

        // Log an event
        audit.log("TEST", "Original message").unwrap();

        // Tamper with the log file
        let mut content = fs::read_to_string(&temp_log).unwrap();
        content = content.replace("Original message", "Tampered message");
        fs::write(&temp_log, content).unwrap();

        // Verify should fail
        let result = audit.verify().unwrap();
        assert!(!result.is_valid());
        assert_eq!(result.invalid_entries.len(), 1);
    }

    #[test]
    fn test_deletion_and_reordering_detection() {
        let temp_dir = tempfile::tempdir().unwrap();
        let log_path = temp_dir.path().join("audit.log");
        let key_path = temp_dir.path().join("audit.key");

        let audit = AuditLog::with_key_path(&log_path, &key_path).unwrap();
        audit.log("EV", "one").unwrap();
        audit.log("EV", "two").unwrap();
        audit.log("EV", "three").unwrap();

        let lines: Vec<String> = fs::read_to_string(&log_path)
            .unwrap()
            .lines()
            .map(String::from)
            .collect();
        assert_eq!(lines.len(), 3);

        // Delete middle line
        fs::write(&log_path, format!("{}\n{}\n", lines[0], lines[2])).unwrap();
        let del_result = audit.verify().unwrap();
        assert!(!del_result.is_valid());

        // Delete first line
        fs::write(&log_path, format!("{}\n{}\n", lines[1], lines[2])).unwrap();
        let head_del_result = audit.verify().unwrap();
        assert!(!head_del_result.is_valid());

        // Reorder lines
        fs::write(
            &log_path,
            format!("{}\n{}\n{}\n", lines[0], lines[2], lines[1]),
        )
        .unwrap();
        let reorder_result = audit.verify().unwrap();
        assert!(!reorder_result.is_valid());
    }

    #[test]
    fn test_missing_vs_empty_log() {
        let temp_dir = tempfile::tempdir().unwrap();
        let log_path = temp_dir.path().join("missing.log");
        let key_path = temp_dir.path().join("missing.key");

        let missing =
            AuditLog::verify_readonly(Some(log_path.to_str().unwrap()), Some(&key_path)).unwrap();
        assert_eq!(missing.state, LogState::Missing);
        assert!(missing.is_valid());
        assert!(!key_path.exists());

        fs::write(&log_path, "").unwrap();
        let empty =
            AuditLog::verify_readonly(Some(log_path.to_str().unwrap()), Some(&key_path)).unwrap();
        assert_eq!(empty.state, LogState::Empty);
        assert!(empty.is_valid());
    }

    #[test]
    fn test_sanitizes_credentials_in_log() {
        let temp_dir = tempfile::tempdir().unwrap();
        let log_path = temp_dir.path().join("audit.log");
        let key_path = temp_dir.path().join("audit.key");
        let audit = AuditLog::with_key_path(&log_path, &key_path).unwrap();
        audit
            .log(
                "NETWORK_ACCESS",
                "https://alice:topsecret@example.com/repo.lit?token=abc",
            )
            .unwrap();
        let raw = fs::read_to_string(&log_path).unwrap();
        let entry: AuditEntry = serde_json::from_str(raw.trim()).unwrap();
        assert!(!entry.action.contains("topsecret"));
        assert!(!entry.action.contains("abc"));
        assert!(entry.target.is_none());
        assert!(audit.verify().unwrap().is_valid());
    }

    #[test]
    fn test_inaccessible_path_fails_verification() {
        let temp_dir = tempfile::tempdir().unwrap();
        let regular_file = temp_dir.path().join("not_a_dir");
        fs::write(&regular_file, "x").unwrap();
        let impossible = regular_file.join("audit.log");
        let key_path = temp_dir.path().join("audit.key");
        let res = AuditLog::verify_readonly(Some(impossible.to_str().unwrap()), Some(&key_path));
        assert!(res.is_err(), "Inaccessible audit path must fail closed");
    }

    #[test]
    fn test_archived_legacy_v1_retains_v2_history() {
        let temp_dir = tempfile::tempdir().unwrap();
        let legacy_path = temp_dir.path().join("audit.log");
        let key_path = temp_dir.path().join("audit.key");

        let key = get_or_create_signing_key(&key_path).unwrap();
        let payload = "2026-01-01T00:00:00Z | NETWORK_ACCESS | lit://192.168.1.1/repo";
        let mut mac = HmacSha256::new_from_slice(&key).unwrap();
        mac.update(payload.as_bytes());
        let v1_line = format!("{payload} | {}\n", hex::encode(mac.finalize().into_bytes()));
        fs::write(&legacy_path, &v1_line).unwrap();

        let audit = AuditLog::with_key_path(&legacy_path, &key_path).unwrap();
        audit.log("TEST", "entry one").unwrap();

        // Archive/remove the original legacy v1 file; v2 history must still be selected.
        fs::remove_file(&legacy_path).unwrap();
        let verified =
            AuditLog::verify_readonly(Some(legacy_path.to_str().unwrap()), Some(&key_path))
                .unwrap();
        assert!(verified.is_valid());
        assert_eq!(verified.total_entries, 1);

        // Appending after archival must continue the existing .v2.log chain.
        let audit2 = AuditLog::with_key_path(&legacy_path, &key_path).unwrap();
        assert_eq!(audit2.log_path(), temp_dir.path().join("audit.v2.log"));
        audit2.log("TEST", "entry two").unwrap();
        let verified2 =
            AuditLog::verify_readonly(Some(legacy_path.to_str().unwrap()), Some(&key_path))
                .unwrap();
        assert!(verified2.is_valid());
        assert_eq!(verified2.total_entries, 2);
    }

    #[test]
    fn test_append_rejects_corrupted_tail_mac() {
        let temp_dir = tempfile::tempdir().unwrap();
        let log_path = temp_dir.path().join("audit.log");
        let key_path = temp_dir.path().join("audit.key");
        let audit = AuditLog::with_key_path(&log_path, &key_path).unwrap();
        audit.log("TEST", "good entry").unwrap();

        let raw = fs::read_to_string(&log_path).unwrap();
        let mut entry: AuditEntry = serde_json::from_str(raw.trim()).unwrap();
        entry.action = "tampered entry".to_string();
        let bad = format!("{}\n", serde_json::to_string(&entry).unwrap());
        fs::write(&log_path, bad).unwrap();

        assert!(audit.log("TEST", "second").is_err());
    }

    #[test]
    fn test_append_rejects_corrupted_interior_entry_and_preserves_bytes() {
        let temp_dir = tempfile::tempdir().unwrap();
        let log_path = temp_dir.path().join("audit.log");
        let key_path = temp_dir.path().join("audit.key");
        let audit = AuditLog::with_key_path(&log_path, &key_path).unwrap();
        audit.log("TEST", "entry one").unwrap();
        audit.log("TEST", "entry two").unwrap();
        audit.log("TEST", "entry three").unwrap();

        let original = fs::read_to_string(&log_path).unwrap();
        let mut lines: Vec<String> = original.lines().map(String::from).collect();
        // Delete interior entry two while keeping valid entry one and authentic entry three!
        lines.remove(1);
        let corrupted = format!("{}\n", lines.join("\n"));
        fs::write(&log_path, &corrupted).unwrap();
        let before_bytes = fs::read(&log_path).unwrap();

        assert!(audit.log("TEST", "entry four").is_err());
        assert_eq!(fs::read(&log_path).unwrap(), before_bytes);
    }

    #[cfg(unix)]
    #[test]
    fn test_competing_default_symlink_fails_closed() {
        let temp_dir = tempfile::tempdir().unwrap();
        let lit_dir = temp_dir.path().join(".lit");
        fs::create_dir_all(&lit_dir).unwrap();
        let target = temp_dir.path().join("real.log");
        fs::write(&target, "").unwrap();
        let default_log = lit_dir.join("audit.log");
        let custom_log = temp_dir.path().join("custom.log");
        let default_v2 = companion_v2_log_path(&default_log);
        std::os::unix::fs::symlink(&target, &default_log).unwrap();

        // Symlink at default_log must fail competing-history guard for BOTH custom_log and default_v2.
        assert!(
            AuditLog::check_no_competing_default_history_at(&default_log, &custom_log).is_err()
        );
        assert!(
            AuditLog::check_no_competing_default_history_at(&default_log, &default_v2).is_err()
        );
        // Populated default_log must also fail guard when caller targets default_v2 directly.
        fs::remove_file(&default_log).unwrap();
        fs::write(&default_log, "existing").unwrap();
        assert!(
            AuditLog::check_no_competing_default_history_at(&default_log, &default_v2).is_err()
        );
        // Historical audit.v2.v2.log must also trigger competing-history guard even for default_log.
        let legacy_v2_v2 = companion_v2_log_path(&default_v2);
        fs::write(&legacy_v2_v2, "historical").unwrap();
        assert!(
            AuditLog::check_no_competing_default_history_at(&default_log, &default_log).is_err()
        );
    }

    #[cfg(unix)]
    #[test]
    fn test_key_created_with_0600_mode() {
        use std::os::unix::fs::PermissionsExt;
        let temp_dir = tempfile::tempdir().unwrap();
        let log_path = temp_dir.path().join("audit.log");
        let key_path = temp_dir.path().join("audit.key");
        let _audit = AuditLog::with_key_path(&log_path, &key_path).unwrap();
        let mode = fs::metadata(&key_path).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600);
    }

    #[test]
    fn test_signing_key_persistence() {
        let temp_dir = tempfile::tempdir().unwrap();
        let log_path = temp_dir.path().join("test.log");

        // Create first instance
        let audit1 = AuditLog::new(Some(log_path.to_str().unwrap())).unwrap();
        audit1.log("TEST", "Test event").unwrap();

        // Create second instance (should load same key)
        let audit2 = AuditLog::new(Some(log_path.to_str().unwrap())).unwrap();
        let result = audit2.verify().unwrap();

        assert!(result.is_valid());
    }

    #[test]
    fn test_legacy_v1_boundary_and_v2_injection_rejected() {
        let temp_dir = tempfile::tempdir().unwrap();
        let legacy_path = temp_dir.path().join("audit.log");
        let key_path = temp_dir.path().join("audit.key");

        // Seed key and a valid legacy v1 pipe-delimited line.
        let key = get_or_create_signing_key(&key_path).unwrap();
        let payload = "2026-01-01T00:00:00Z | NETWORK_ACCESS | lit://192.168.1.1/repo";
        let mut mac = HmacSha256::new_from_slice(&key).unwrap();
        mac.update(payload.as_bytes());
        let v1_line = format!("{payload} | {}\n", hex::encode(mac.finalize().into_bytes()));
        fs::write(&legacy_path, &v1_line).unwrap();

        // Opening preserves legacy v1 untouched and writes v2 entries to audit.v2.log.
        let audit = AuditLog::with_key_path(&legacy_path, &key_path).unwrap();
        assert_eq!(audit.log_path(), temp_dir.path().join("audit.v2.log"));
        audit.log("TEST", "post-migration event").unwrap();
        assert_eq!(fs::read_to_string(&legacy_path).unwrap(), v1_line);

        let verified =
            AuditLog::verify_readonly(Some(legacy_path.to_str().unwrap()), Some(&key_path))
                .unwrap();
        assert!(verified.is_valid());
        assert_eq!(verified.total_entries, 1);
        assert!(verified.legacy_boundary.is_some());

        // Injecting a v1 line into a v2 log MUST fail verification.
        let mut v2_content = fs::read_to_string(audit.log_path()).unwrap();
        v2_content.push_str(&v1_line);
        fs::write(audit.log_path(), v2_content).unwrap();
        let injected = audit.verify().unwrap();
        assert!(!injected.is_valid());

        // Tampering with legacy v1 line MUST fail verification.
        fs::write(&legacy_path, v1_line.replace("192.168.1.1", "8.8.8.8")).unwrap();
        let tampered_v1 =
            AuditLog::verify_readonly(Some(legacy_path.to_str().unwrap()), Some(&key_path))
                .unwrap();
        assert!(!tampered_v1.is_valid());
    }
}
