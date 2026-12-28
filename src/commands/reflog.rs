use crate::core::{find_repo_root, get_current_branch};
use crate::crypto::encryption::{
    lock_key_writes, require_rotation_complete, EncryptionConfig, EncryptionManager,
};
use crate::response::{ReflogEntry, ReflogResponse};
use serde::{Deserialize, Serialize};
use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};

#[derive(Debug, Clone, Serialize, Deserialize)]
struct ReflogRecord {
    pub old_hash: String,
    pub new_hash: String,
    pub action: String,
    pub message: String,
    pub timestamp: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct ReflogFile {
    entries: Vec<ReflogRecord>,
}

/// Zero OID recorded as `old_hash` for initial ref creation.
pub(crate) const ZERO_HASH: &str = "000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000";

/// Collision-free filename encoding for reflog files.
///
/// Percent-encodes every byte outside `[A-Za-z0-9-.]`, so `a/b` (`a%2Fb`) and `a_b` (`a%5Fb`)
/// never collide and traversal sequences like `..` cannot escape `.lit/reflog/`.
fn encode_ref_filename(ref_name: &str) -> String {
    let mut out = String::with_capacity(ref_name.len());
    for byte in ref_name.bytes() {
        if byte.is_ascii_alphanumeric() || byte == b'-' || byte == b'.' {
            out.push(byte as char);
        } else {
            out.push('%');
            out.push_str(&format!("{byte:02X}"));
        }
    }
    let normalized = if out.is_empty() || out == "." || out == ".." {
        out.replace('.', "%2E")
    } else {
        out
    };
    // Keep filenames safely below common 255-byte filesystem limits even for
    // valid ref names containing many percent-encoded characters (e.g. 90 underscores).
    if normalized.len() > 200 {
        let digest = blake3::hash(ref_name.as_bytes()).to_hex();
        let prefix: String = normalized.bytes().take(32).map(|b| b as char).collect();
        format!("h-{prefix}-{digest}")
    } else {
        normalized
    }
}

fn reflog_path(repo_root: &Path, ref_name: &str) -> PathBuf {
    repo_root
        .join(".lit")
        .join("reflog")
        .join(encode_ref_filename(ref_name))
}

fn decode_reflog_bytes(repo_root: &Path, bytes: &[u8]) -> Result<String, crate::errors::LitError> {
    if crate::core::refs::is_encrypted_ref(bytes) {
        let config = EncryptionConfig::load(repo_root)?;
        if !config.enabled {
            return Err("Encrypted reflog requires repository encryption".into());
        }
        let manager = EncryptionManager::for_repository(repo_root, None, false)?;
        let decoded = manager.decrypt(bytes)?;
        String::from_utf8(decoded)
            .map_err(|e| format!("Invalid UTF-8 in decrypted reflog: {e}").into())
    } else if EncryptionConfig::load(repo_root)?.enabled {
        Err(
            "Unencrypted reflog in encrypted repository. Run 'lit rotate-key' to encrypt it."
                .into(),
        )
    } else {
        std::str::from_utf8(bytes)
            .map(str::to_owned)
            .map_err(|e| format!("Invalid UTF-8 in reflog: {e}").into())
    }
}

/// Read a reflog file, decrypting transparently on encrypted repositories under the shared
/// key-write guard and rotation-completeness check.
pub(crate) fn read_reflog_text(
    repo_root: &Path,
    path: &Path,
) -> Result<String, crate::errors::LitError> {
    let _key_guard =
        lock_key_writes(repo_root, false).map_err(|e| format!("Lock encryption key: {e}"))?;
    require_rotation_complete(repo_root)?;
    let bytes = fs::read(path).map_err(|e| format!("Failed to read reflog: {e}"))?;
    decode_reflog_bytes(repo_root, &bytes)
}

fn write_reflog_atomic(
    repo_root: &Path,
    path: &Path,
    json_bytes: &[u8],
) -> Result<(), crate::errors::LitError> {
    let _key_guard =
        lock_key_writes(repo_root, false).map_err(|e| format!("Lock encryption key: {e}"))?;
    require_rotation_complete(repo_root)?;
    let config = EncryptionConfig::load(repo_root)?;
    let existing_encrypted = match fs::read(path) {
        Ok(bytes) => crate::core::refs::is_encrypted_ref(&bytes),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => false,
        Err(e) => return Err(format!("Cannot inspect existing reflog: {e}").into()),
    };
    if existing_encrypted && !config.enabled {
        return Err("Encrypted reflog requires repository encryption".into());
    }
    if config.enabled {
        let manager = EncryptionManager::for_repository(repo_root, None, true)?;
        let ciphertext = manager.encrypt(json_bytes)?;
        let parent = path.parent().ok_or("Reflog path has no parent directory")?;
        fs::create_dir_all(parent)?;
        let mut tmp = tempfile::NamedTempFile::new_in(parent)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            tmp.as_file()
                .set_permissions(fs::Permissions::from_mode(0o600))?;
        }
        tmp.write_all(&ciphertext)?;
        tmp.as_file().sync_all()?;
        tmp.persist(path).map_err(|e| e.error)?;
        #[cfg(unix)]
        {
            let _ = fs::File::open(parent).and_then(|d| d.sync_all());
        }
        Ok(())
    } else {
        super::worktree::replace(path, json_bytes)
    }
}

/// Validate that an existing reflog file (if present) is readable and valid JSON
/// BEFORE mutating any branch ref or HEAD.
pub(crate) fn validate_reflog(
    repo_root: &Path,
    ref_name: &str,
) -> Result<(), crate::errors::LitError> {
    if ref_name.is_empty() {
        return Err("Reflog ref name cannot be empty".into());
    }
    let path = reflog_path(repo_root, ref_name);
    if !path.exists() {
        return Ok(());
    }
    let data = read_reflog_text(repo_root, &path)?;
    let _: ReflogFile = serde_json::from_str(&data)
        .map_err(|e| format!("Malformed reflog for '{}': {}", ref_name, e))?;
    Ok(())
}

/// Pre-validate both the active branch reflog (if attached) and `HEAD` reflog.
pub(crate) fn validate_head_reflog(
    repo_root: &Path,
    branch: Option<&str>,
) -> Result<(), crate::errors::LitError> {
    if let Some(branch_name) = branch {
        validate_reflog(repo_root, branch_name)?;
    }
    validate_reflog(repo_root, "HEAD")
}

/// Return the latest recorded `new_hash` for `ref_name`, if any.
pub(crate) fn latest_new_hash(
    repo_root: &Path,
    ref_name: &str,
) -> Result<Option<String>, crate::errors::LitError> {
    let path = reflog_path(repo_root, ref_name);
    if !path.exists() {
        return Ok(None);
    }
    let data = read_reflog_text(repo_root, &path)?;
    let reflog: ReflogFile = serde_json::from_str(&data)
        .map_err(|e| format!("Malformed reflog for '{}': {}", ref_name, e))?;
    Ok(reflog.entries.last().map(|r| r.new_hash.clone()))
}

/// Append a reflog entry (called from other commands).
///
/// Never silently discards malformed reflog data; returns an explicit error instead.
pub fn append_reflog(
    repo_root: &Path,
    ref_name: &str,
    old_hash: &str,
    new_hash: &str,
    action: &str,
    message: &str,
) -> Result<(), crate::errors::LitError> {
    if ref_name.is_empty() {
        return Err("Reflog ref name cannot be empty".into());
    }
    let reflog_dir = repo_root.join(".lit").join("reflog");
    fs::create_dir_all(&reflog_dir)
        .map_err(|e| format!("Failed to create reflog directory: {}", e))?;

    let path = reflog_path(repo_root, ref_name);

    let mut reflog = if path.exists() {
        let data = read_reflog_text(repo_root, &path)?;
        serde_json::from_str(&data)
            .map_err(|e| format!("Malformed reflog for '{}': {}", ref_name, e))?
    } else {
        ReflogFile {
            entries: Vec::new(),
        }
    };

    reflog.entries.push(ReflogRecord {
        old_hash: old_hash.to_string(),
        new_hash: new_hash.to_string(),
        action: action.to_string(),
        message: message.to_string(),
        timestamp: chrono::Utc::now().timestamp(),
    });

    let data = serde_json::to_vec_pretty(&reflog)
        .map_err(|e| format!("Failed to serialize reflog: {}", e))?;
    write_reflog_atomic(repo_root, &path, &data)
}

/// Record a HEAD movement in both the active branch reflog (when attached) and `HEAD`.
pub(crate) fn record_head_move(
    repo_root: &Path,
    branch: Option<&str>,
    old_hash: &str,
    new_hash: &str,
    action: &str,
    message: &str,
) -> Result<(), crate::errors::LitError> {
    if let Some(branch_name) = branch {
        append_reflog(repo_root, branch_name, old_hash, new_hash, action, message)?;
    }
    append_reflog(repo_root, "HEAD", old_hash, new_hash, action, message)
}

pub(super) fn rename_reflog(
    repo_root: &Path,
    old_ref: &str,
    new_ref: &str,
) -> Result<(), crate::errors::LitError> {
    let old_path = reflog_path(repo_root, old_ref);
    if !old_path.exists() {
        return Ok(());
    }
    let new_path = reflog_path(repo_root, new_ref);
    if let Some(parent) = new_path.parent() {
        fs::create_dir_all(parent).map_err(|e| format!("Failed to create reflog dir: {e}"))?;
    }
    fs::rename(&old_path, &new_path)
        .map_err(|e| format!("Failed to move reflog from '{old_ref}' to '{new_ref}': {e}").into())
}

pub fn execute(
    ref_name: Option<String>,
    count: usize,
) -> Result<ReflogResponse, crate::errors::LitError> {
    let repo_root = find_repo_root()?;

    let target_ref = match ref_name {
        Some(r) => {
            if r != "HEAD" {
                crate::core::refs::validate_ref_name(&r)?;
            }
            r
        }
        None => get_current_branch(&repo_root).unwrap_or_else(|_| "HEAD".to_string()),
    };

    let path = reflog_path(&repo_root, &target_ref);
    let legacy_path = if !path.exists() && target_ref.contains('/') {
        let legacy_name = target_ref.replace('/', "_");
        let has_literal_ref = repo_root
            .join(".lit/refs/heads")
            .join(&legacy_name)
            .exists()
            || repo_root.join(".lit/refs/tags").join(&legacy_name).exists();
        let candidate = repo_root.join(".lit").join("reflog").join(&legacy_name);
        if !has_literal_ref && candidate.exists() {
            candidate
        } else {
            path
        }
    } else {
        path
    };

    if !legacy_path.exists() {
        return Ok(ReflogResponse {
            ref_name: target_ref,
            entries: Vec::new(),
        });
    }

    let data = read_reflog_text(&repo_root, &legacy_path)?;
    let reflog: ReflogFile = serde_json::from_str(&data)
        .map_err(|e| format!("Failed to parse reflog for '{}': {}", target_ref, e))?;

    let entries: Vec<ReflogEntry> = reflog
        .entries
        .iter()
        .rev()
        .take(count)
        .enumerate()
        .map(|(i, r)| ReflogEntry {
            index: i,
            old_hash: r.old_hash[..16.min(r.old_hash.len())].to_string(),
            new_hash: r.new_hash[..16.min(r.new_hash.len())].to_string(),
            action: r.action.clone(),
            message: r.message.clone(),
            timestamp: r.timestamp,
        })
        .collect();

    Ok(ReflogResponse {
        ref_name: target_ref,
        entries,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::TempDir;

    #[test]
    fn encodes_ref_names_without_collisions() {
        let a = encode_ref_filename("feature/foo");
        let b = encode_ref_filename("feature_foo");
        let c = encode_ref_filename("feature%2Ffoo");
        assert_ne!(a, b);
        assert_ne!(a, c);
        assert_ne!(b, c);
        assert!(!a.contains('/'));
        assert!(!b.contains('/'));
        assert_ne!(encode_ref_filename(".."), "..");
    }

    #[test]
    fn rejects_malformed_reflog_without_wiping() {
        let temp = TempDir::new().unwrap();
        let dir = temp.path().join(".lit/reflog");
        fs::create_dir_all(&dir).unwrap();
        let path = reflog_path(temp.path(), "main");
        fs::write(&path, "{not valid json").unwrap();

        let err = append_reflog(temp.path(), "main", "a", "b", "commit", "msg");
        assert!(err.is_err());
        assert_eq!(fs::read_to_string(&path).unwrap(), "{not valid json");
    }
}
