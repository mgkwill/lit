use crate::core::{find_repo_root, ObjectHash};
use crate::crypto::encryption::{
    lock_key_writes, require_rotation_complete, EncryptionConfig, EncryptionManager,
};
use crate::response::{LfsMigrateResponse, LfsTrackResponse};
use serde::{Deserialize, Serialize};
use std::fs;
use std::io::{self, Write};
use std::path::{Path, PathBuf};

/// Canonical Lit LFS pointer specification version.
pub const LFS_SPEC_VERSION: &str = "https://lit-lfs.spec/v1";
/// Maximum allowed byte length of a valid LFS pointer file.
pub const MAX_LFS_POINTER_BYTES: usize = 1024;

/// LFS pointer file content format
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LfsPointer {
    /// LFS spec version
    pub version: String,
    /// SHA3-512 + BLAKE3 composite lowercase hex hash (192 chars) of original content
    pub oid: String,
    /// Original file size in bytes
    pub size: u64,
}

impl LfsPointer {
    /// Create a new LFS pointer from content
    pub fn from_content(content: &[u8]) -> Self {
        let hash = ObjectHash::from_content_bytes(content);
        LfsPointer {
            version: LFS_SPEC_VERSION.to_string(),
            oid: hash,
            size: content.len() as u64,
        }
    }

    /// Strictly validate version, OID format, and canonical fields.
    pub fn validate(&self) -> Result<(), String> {
        if self.version != LFS_SPEC_VERSION {
            return Err(format!(
                "Unsupported LFS pointer version '{}': expected '{}'",
                self.version, LFS_SPEC_VERSION
            ));
        }
        validate_lfs_oid(&self.oid)?;
        Ok(())
    }

    /// Serialize to pointer file text
    pub fn to_pointer_text(&self) -> String {
        format!(
            "version {}\noid sha3-blake3:{}\nsize {}\n",
            self.version, self.oid, self.size
        )
    }

    /// Strictly parse from pointer file text.
    /// Rejects oversized payloads, unknown lines, duplicate keys, non-canonical
    /// sizes, unsupported versions, and malformed OIDs.
    pub fn from_pointer_text(text: &str) -> Option<Self> {
        if text.len() > MAX_LFS_POINTER_BYTES {
            return None;
        }
        let mut version: Option<String> = None;
        let mut oid: Option<String> = None;
        let mut size: Option<u64> = None;

        for line in text.lines() {
            if let Some(v) = line.strip_prefix("version ") {
                if version.is_some() || v != LFS_SPEC_VERSION {
                    return None;
                }
                version = Some(v.to_string());
            } else if let Some(o) = line.strip_prefix("oid sha3-blake3:") {
                if oid.is_some() || validate_lfs_oid(o).is_err() {
                    return None;
                }
                oid = Some(o.to_string());
            } else {
                let s = line.strip_prefix("size ")?;
                if size.is_some() {
                    return None;
                }
                let parsed = s.parse::<u64>().ok()?;
                if parsed.to_string() != s {
                    return None;
                }
                size = Some(parsed);
            }
        }

        let ptr = LfsPointer {
            version: version?,
            oid: oid?,
            size: size?,
        };
        ptr.validate().ok()?;
        Some(ptr)
    }

    /// Check if a byte slice is a valid LFS pointer
    pub fn is_pointer(data: &[u8]) -> bool {
        if data.len() > MAX_LFS_POINTER_BYTES {
            return false;
        }
        std::str::from_utf8(data)
            .ok()
            .and_then(Self::from_pointer_text)
            .is_some()
    }
}

trait HashHelper {
    fn from_content_bytes(content: &[u8]) -> String;
}

impl HashHelper for ObjectHash {
    fn from_content_bytes(content: &[u8]) -> String {
        ObjectHash::from_bytes(content).as_str().to_string()
    }
}

/// Validate that an LFS OID is an exact 192-character lowercase hexadecimal digest.
/// Prevents path traversal, separator injection, and case-aliasing bugs.
pub(crate) fn validate_lfs_oid(oid: &str) -> Result<(), String> {
    if oid.len() != 192
        || !oid
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    {
        return Err("Invalid LFS OID: expected 192 lowercase hexadecimal characters".to_string());
    }
    Ok(())
}

/// Resolve a path-confined LFS object path under `.lit/lfs/objects/`,
/// rejecting any symlink including `.lit` itself.
pub(crate) fn lfs_object_path(repo_root: &Path, oid: &str) -> Result<PathBuf, String> {
    validate_lfs_oid(oid)?;
    let parts = [".lit", "lfs", "objects", &oid[..4], &oid[4..]];
    let mut path = crate::core::refs::win_long_path(repo_root);
    for part in parts {
        path.push(part);
        match fs::symlink_metadata(&path) {
            Ok(meta) if meta.file_type().is_symlink() => {
                return Err(format!(
                    "Refusing symlink in LFS storage path: {}",
                    path.display()
                ));
            }
            Ok(_) => {}
            Err(e) if e.kind() == io::ErrorKind::NotFound => {}
            Err(e) => return Err(format!("Cannot inspect LFS path: {e}")),
        }
    }
    Ok(path)
}

fn atomic_write_lfs(path: &Path, bytes: &[u8], private: bool) -> Result<(), String> {
    let parent = path
        .parent()
        .ok_or_else(|| "LFS object path has no parent directory".to_string())?;
    fs::create_dir_all(parent).map_err(|e| format!("Failed to create LFS dir: {e}"))?;
    let mut tmp = tempfile::NamedTempFile::new_in(parent)
        .map_err(|e| format!("Failed to create temp LFS object: {e}"))?;
    #[cfg(unix)]
    if private {
        use std::os::unix::fs::PermissionsExt;
        tmp.as_file()
            .set_permissions(fs::Permissions::from_mode(0o600))
            .map_err(|e| format!("Failed to set LFS object permissions: {e}"))?;
    }
    #[cfg(not(unix))]
    let _ = private;
    tmp.write_all(bytes)
        .map_err(|e| format!("Failed to write LFS object: {e}"))?;
    tmp.as_file()
        .sync_all()
        .map_err(|e| format!("Failed to sync LFS object: {e}"))?;
    tmp.persist(path)
        .map_err(|e| format!("Failed to publish LFS object: {}", e.error))?;
    #[cfg(unix)]
    {
        let _ = fs::File::open(parent).and_then(|d| d.sync_all());
    }
    Ok(())
}

/// Get LFS tracking patterns from .litattributes
fn load_track_patterns(repo_root: &Path) -> Vec<String> {
    let attrs_path = repo_root.join(".litattributes");
    if let Ok(content) = fs::read_to_string(&attrs_path) {
        content
            .lines()
            .filter_map(|line| {
                let line = line.trim();
                if line.contains("filter=lfs") {
                    line.split_whitespace().next().map(|s| s.to_string())
                } else {
                    None
                }
            })
            .collect()
    } else {
        Vec::new()
    }
}

/// Save LFS tracking patterns to .litattributes atomically
fn save_track_patterns(
    repo_root: &Path,
    patterns: &[String],
) -> Result<(), crate::errors::LitError> {
    let attrs_path = repo_root.join(".litattributes");

    let existing = match fs::read_to_string(&attrs_path) {
        Ok(s) => s,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => String::new(),
        Err(e) => return Err(format!("Failed to read .litattributes: {e}").into()),
    };

    let mut lines: Vec<String> = existing
        .lines()
        .filter(|l| !l.contains("filter=lfs"))
        .map(|s| s.to_string())
        .collect();

    for pat in patterns {
        lines.push(format!("{} filter=lfs diff=lfs merge=lfs -text", pat));
    }

    let content = lines.join("\n") + "\n";
    super::worktree::replace(&attrs_path, content.as_bytes())
}

fn validate_lfs_pattern(pattern: &str) -> Result<(), crate::errors::LitError> {
    if pattern.is_empty() || pattern.chars().any(|c| c.is_whitespace() || c.is_control()) {
        return Err(crate::errors::LitError::with_code(
            crate::errors::ErrorCode::InvalidInput,
            format!("Invalid LFS pattern: {pattern:?} (must be non-empty without whitespace or control characters)"),
        ));
    }
    Ok(())
}

/// Check if a file matches any LFS pattern (supports `*.ext`, exact paths, and globs).
fn matches_lfs_pattern(file_path: &str, patterns: &[String]) -> bool {
    for pattern in patterns {
        if let Some(ext) = pattern.strip_prefix("*.") {
            if !ext.contains(['*', '?', '[', '/']) && file_path.ends_with(&format!(".{ext}")) {
                return true;
            }
        }
        if file_path == pattern {
            return true;
        }
        if pattern.contains(['*', '?', '[']) {
            if let Ok(re) = super::watch::compile_glob_pattern(pattern) {
                if re.is_match(file_path) {
                    return true;
                }
            }
        }
    }
    false
}

/// Store a large file in path-confined LFS storage, encrypting its payload
/// whenever repository encryption is enabled.
pub fn store_lfs_object(
    repo_root: &Path,
    content: &[u8],
) -> Result<LfsPointer, crate::errors::LitError> {
    let pointer = LfsPointer::from_content(content);
    // Validate `.lit` and LFS path components BEFORE opening/creating encryption.guard.
    let _ = lfs_object_path(repo_root, &pointer.oid)?;
    let _key_guard =
        lock_key_writes(repo_root, false).map_err(|e| format!("Lock encryption key: {e}"))?;
    require_rotation_complete(repo_root)?;
    store_lfs_object_locked(repo_root, content)
}

/// Store an LFS object while the caller already holds the shared key-write guard
/// and has checked `require_rotation_complete`.
pub(crate) fn store_lfs_object_locked(
    repo_root: &Path,
    content: &[u8],
) -> Result<LfsPointer, crate::errors::LitError> {
    let pointer = LfsPointer::from_content(content);
    let obj_path = lfs_object_path(repo_root, &pointer.oid)?;
    let config = EncryptionConfig::load(repo_root)?;
    if config.enabled {
        let manager = EncryptionManager::for_repository(repo_root, None, true)?;
        let ciphertext = manager.encrypt(content)?;
        atomic_write_lfs(&obj_path, &ciphertext, true)?;
    } else {
        atomic_write_lfs(&obj_path, content, false)?;
    }

    Ok(pointer)
}

/// Retrieve and verify a large file from path-confined LFS storage,
/// decrypting its payload when repository encryption is enabled.
pub fn read_lfs_object(
    repo_root: &Path,
    pointer: &LfsPointer,
) -> Result<Vec<u8>, crate::errors::LitError> {
    pointer.validate()?;
    // Validate `.lit` and LFS path components BEFORE opening/creating encryption.guard.
    let _ = lfs_object_path(repo_root, &pointer.oid)?;
    let _key_guard =
        lock_key_writes(repo_root, false).map_err(|e| format!("Lock encryption key: {e}"))?;
    require_rotation_complete(repo_root)?;
    let obj_path = lfs_object_path(repo_root, &pointer.oid)?;
    let meta = fs::symlink_metadata(&obj_path)
        .map_err(|e| format!("Failed to inspect LFS object: {e}"))?;
    if !meta.is_file() {
        return Err("LFS object path is not a regular file".into());
    }
    let stored = fs::read(&obj_path).map_err(|e| format!("Failed to read LFS object: {e}"))?;

    let config = EncryptionConfig::load(repo_root)?;
    let plaintext = if config.enabled {
        let manager = EncryptionManager::for_repository(repo_root, None, false)?;
        match manager.decrypt(&stored) {
            Ok(bytes) => bytes,
            Err(decrypt_err) => {
                if stored.len() as u64 == pointer.size
                    && ObjectHash::from_bytes(&stored).as_str() == pointer.oid
                {
                    return Err(
                        "Legacy plaintext LFS object found in encrypted repository; run 'lit rotate-key' to encrypt it"
                            .into(),
                    );
                }
                return Err(decrypt_err.into());
            }
        }
    } else {
        stored
    };

    if plaintext.len() as u64 != pointer.size {
        return Err(format!(
            "LFS object size mismatch: expected {}, got {}",
            pointer.size,
            plaintext.len()
        )
        .into());
    }
    let actual_oid = ObjectHash::from_bytes(&plaintext);
    if actual_oid.as_str() != pointer.oid {
        return Err("LFS object content does not match pointer OID".into());
    }
    Ok(plaintext)
}

/// Read, decrypt (if encrypted), and verify an LFS object by OID under the shared
/// key-write guard and rotation-completeness check. Returns `Ok(None)` if absent.
pub(crate) fn read_lfs_object_by_oid(
    repo_root: &Path,
    oid: &str,
) -> Result<Option<Vec<u8>>, crate::errors::LitError> {
    let _ = lfs_object_path(repo_root, oid)?;
    let _key_guard =
        lock_key_writes(repo_root, false).map_err(|e| format!("Lock encryption key: {e}"))?;
    require_rotation_complete(repo_root)?;
    read_lfs_object_by_oid_locked(repo_root, oid)
}

fn read_lfs_object_by_oid_locked(
    repo_root: &Path,
    oid: &str,
) -> Result<Option<Vec<u8>>, crate::errors::LitError> {
    let obj_path = lfs_object_path(repo_root, oid)?;
    let meta = match fs::symlink_metadata(&obj_path) {
        Ok(m) if m.is_file() => m,
        Ok(_) => return Err("LFS object path is not a regular file".into()),
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(format!("Failed to inspect LFS object: {e}").into()),
    };
    let _ = meta;
    let stored = fs::read(&obj_path).map_err(|e| format!("Failed to read LFS object: {e}"))?;
    let config = EncryptionConfig::load(repo_root)?;
    let plaintext = if config.enabled {
        let manager = EncryptionManager::for_repository(repo_root, None, false)?;
        match manager.decrypt(&stored) {
            Ok(bytes) => bytes,
            Err(decrypt_err) => {
                if ObjectHash::from_bytes(&stored).as_str() == oid {
                    return Err(
                        "Legacy plaintext LFS object found in encrypted repository; run 'lit rotate-key' to encrypt it"
                            .into(),
                    );
                }
                return Err(decrypt_err.into());
            }
        }
    } else {
        stored
    };
    if ObjectHash::from_bytes(&plaintext).as_str() != oid {
        return Err("Stored LFS object failed integrity check".into());
    }
    Ok(Some(plaintext))
}

/// Return the plaintext byte size of an LFS object (or `Ok(None)` if missing) in O(1) time.
/// On encrypted repositories, verifies the version header and minimum GCM framing overhead
/// without decrypting or loading the full payload into memory.
pub(crate) fn lfs_object_plaintext_size(
    repo_root: &Path,
    oid: &str,
) -> Result<Option<u64>, crate::errors::LitError> {
    use std::io::Read;
    let _ = lfs_object_path(repo_root, oid)?;
    let _key_guard =
        lock_key_writes(repo_root, false).map_err(|e| format!("Lock encryption key: {e}"))?;
    require_rotation_complete(repo_root)?;
    let obj_path = lfs_object_path(repo_root, oid)?;
    let meta = match fs::symlink_metadata(&obj_path) {
        Ok(m) if m.is_file() => m,
        Ok(_) => return Err("LFS object path is not a regular file".into()),
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(format!("Failed to inspect LFS object: {e}").into()),
    };
    let config = EncryptionConfig::load(repo_root)?;
    if !config.enabled {
        return Ok(Some(meta.len()));
    }
    let overhead = crate::crypto::encryption::ENCRYPTION_OVERHEAD as u64;
    if meta.len() < overhead {
        return Err("Stored LFS object failed integrity check".into());
    }
    let mut opts = fs::OpenOptions::new();
    opts.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
    }
    let mut file = opts
        .open(&obj_path)
        .map_err(|e| format!("Failed to open LFS object: {e}"))?;
    let fmeta = file
        .metadata()
        .map_err(|e| format!("Failed to stat LFS object: {e}"))?;
    if !fmeta.file_type().is_file() || fmeta.len() < overhead {
        return Err("LFS object path is not a regular file".into());
    }
    let mut version = [0u8; 1];
    file.read_exact(&mut version)
        .map_err(|e| format!("Failed to read LFS object header: {e}"))?;
    if !crate::crypto::encryption::is_encrypted_version_byte(version[0]) {
        return Err(
            "Legacy plaintext LFS object found in encrypted repository; run 'lit rotate-key' to encrypt it"
                .into(),
        );
    }
    Ok(Some(fmeta.len() - overhead))
}

/// Execute `lfs track` — add tracking patterns for large files
pub fn execute_track(patterns: Vec<String>) -> Result<LfsTrackResponse, crate::errors::LitError> {
    let repo_root = find_repo_root()?;

    let _guard = super::transaction::lock_writes(&repo_root)?;
    let mut current = load_track_patterns(&repo_root);
    let mut added = Vec::new();

    for pat in &patterns {
        validate_lfs_pattern(pat)?;
        if !current.contains(pat) {
            current.push(pat.clone());
            added.push(pat.clone());
        }
    }

    save_track_patterns(&repo_root, &current)?;

    Ok(LfsTrackResponse {
        patterns: current,
        message: if added.is_empty() {
            "No new patterns added".to_string()
        } else {
            format!("Tracking {} new pattern(s)", added.len())
        },
    })
}

/// Execute `lfs migrate` — convert existing large files to LFS pointers
pub fn execute_migrate(
    threshold: Option<u64>,
) -> Result<LfsMigrateResponse, crate::errors::LitError> {
    let repo_root = find_repo_root()?;
    let _guard = super::transaction::lock_writes(&repo_root)?;
    super::merge::require_inactive(&repo_root)?;
    super::rebase::require_inactive(&repo_root)?;
    let threshold = threshold.unwrap_or(10 * 1024 * 1024);

    let ignore = crate::core::ignore::IgnoreMatcher::load(&repo_root);
    let patterns = load_track_patterns(&repo_root);
    let mut files_migrated = 0u64;
    let mut bytes_saved = 0u64;

    for entry in walkdir::WalkDir::new(&repo_root)
        .follow_links(false)
        .into_iter()
        .filter_entry(|e| {
            if e.depth() == 0 {
                return true;
            }
            let name = e.file_name().to_string_lossy();
            if crate::core::trees::is_reserved_vcs_component(&name) {
                return false;
            }
            let rel = e
                .path()
                .strip_prefix(&repo_root)
                .unwrap_or(e.path())
                .to_string_lossy()
                .replace('\\', "/");
            if e.file_type().is_dir() {
                !ignore.should_prune_dir(&rel)
            } else {
                true
            }
        })
    {
        let entry = match entry {
            Ok(e) => e,
            Err(_) => continue,
        };

        if !entry.file_type().is_file() {
            continue;
        }

        let path = entry.path();
        let rel_path = path
            .strip_prefix(&repo_root)
            .unwrap_or(path)
            .to_string_lossy()
            .replace('\\', "/");

        if rel_path == ".litattributes" || ignore.is_ignored(&rel_path, false) {
            continue;
        }

        let meta = match fs::symlink_metadata(path) {
            Ok(m) if m.is_file() => m,
            _ => continue,
        };

        let should_migrate = meta.len() >= threshold || matches_lfs_pattern(&rel_path, &patterns);
        if !should_migrate {
            continue;
        }

        let content = match fs::read(path) {
            Ok(c) => c,
            Err(_) => continue,
        };

        if LfsPointer::is_pointer(&content) {
            continue;
        }

        let original_size = content.len() as u64;
        let pointer = store_lfs_object(&repo_root, &content)?;
        let pointer_text = pointer.to_pointer_text();

        // Re-verify the file is still a regular non-symlink with unchanged content before atomic replace.
        let post_meta = fs::symlink_metadata(path)
            .map_err(|e| format!("Failed to re-inspect {}: {}", rel_path, e))?;
        if !post_meta.is_file() {
            return Err(
                format!("Path '{rel_path}' changed to non-regular file during migrate").into(),
            );
        }
        let post_content =
            fs::read(path).map_err(|e| format!("Failed to re-read {}: {}", rel_path, e))?;
        if post_content != content {
            return Err(format!("File '{rel_path}' changed concurrently during migrate").into());
        }

        let parent = path.parent().ok_or("Migrated file has no parent")?;
        let mut tmp = tempfile::NamedTempFile::new_in(parent)
            .map_err(|e| format!("Failed to stage pointer for {}: {}", rel_path, e))?;
        std::io::Write::write_all(&mut tmp, pointer_text.as_bytes())
            .map_err(|e| format!("Failed to write pointer for {}: {}", rel_path, e))?;
        tmp.as_file()
            .set_permissions(post_meta.permissions())
            .map_err(|e| format!("Failed to preserve permissions for {}: {}", rel_path, e))?;
        tmp.as_file()
            .sync_all()
            .map_err(|e| format!("Failed to sync pointer for {}: {}", rel_path, e))?;
        tmp.persist(path)
            .map_err(|e| format!("Failed to replace {}: {}", rel_path, e.error))?;

        bytes_saved += original_size.saturating_sub(pointer_text.len() as u64);
        files_migrated += 1;
    }

    Ok(LfsMigrateResponse {
        files_migrated,
        bytes_saved,
        message: format!(
            "Migrated {} file(s) to LFS, saved {} bytes",
            files_migrated, bytes_saved
        ),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_lfs_pointer_strict_validation() {
        let valid = LfsPointer::from_content(b"hello lfs");
        let text = valid.to_pointer_text();
        assert_eq!(LfsPointer::from_pointer_text(&text), Some(valid.clone()));
        assert!(LfsPointer::is_pointer(text.as_bytes()));

        // Path traversal OID rejected
        let traversal =
            format!("version {LFS_SPEC_VERSION}\noid sha3-blake3:../../etc/passwd\nsize 10\n");
        assert!(LfsPointer::from_pointer_text(&traversal).is_none());
        assert!(!LfsPointer::is_pointer(traversal.as_bytes()));

        // Wrong version rejected
        let bad_ver = format!(
            "version https://evil.example/v1\noid sha3-blake3:{}\nsize 9\n",
            valid.oid
        );
        assert!(LfsPointer::from_pointer_text(&bad_ver).is_none());

        // Extra unknown line rejected
        let extra = format!("{text}ext https://evil\n");
        assert!(LfsPointer::from_pointer_text(&extra).is_none());

        // Duplicate field rejected
        let dup = format!("{text}size 9\n");
        assert!(LfsPointer::from_pointer_text(&dup).is_none());

        // Non-canonical size rejected
        let leading_zero = format!(
            "version {LFS_SPEC_VERSION}\noid sha3-blake3:{}\nsize 09\n",
            valid.oid
        );
        assert!(LfsPointer::from_pointer_text(&leading_zero).is_none());

        // Uppercase OID rejected
        let upper = format!(
            "version {LFS_SPEC_VERSION}\noid sha3-blake3:{}\nsize 9\n",
            valid.oid.to_uppercase()
        );
        assert!(LfsPointer::from_pointer_text(&upper).is_none());
    }
}
