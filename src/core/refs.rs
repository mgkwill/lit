use crate::crypto::encryption::{
    lock_key_writes, require_rotation_complete, EncryptionConfig, EncryptionManager,
};
use serde::{Deserialize, Serialize};
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

/// Reference - points to a commit (branch, tag, HEAD)
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Reference {
    pub name: String,
    pub hash: String,
}

/// Get the Lit directory path
pub fn get_lit_dir(repo_path: &Path) -> PathBuf {
    repo_path.join(".lit")
}

/// On Windows, convert a path to an extended-length (`\\?\`) absolute path with
/// normalized components so 192-char object/LFS filenames never fail with
/// `ERROR_PATH_NOT_FOUND` (os error 3) past the 260-char `MAX_PATH` limit.
#[cfg(windows)]
pub(crate) fn win_long_path(path: &Path) -> PathBuf {
    use std::path::Component;
    let abs = std::path::absolute(path).unwrap_or_else(|_| path.to_path_buf());
    let mut normalized = PathBuf::new();
    for comp in abs.components() {
        match comp {
            Component::CurDir => {}
            Component::ParentDir => {
                normalized.pop();
            }
            other => normalized.push(other.as_os_str()),
        }
    }
    let s = normalized.to_string_lossy();
    if s.starts_with(r"\\?\") || s.starts_with(r"\\.\") {
        return normalized;
    }
    if let Some(unc) = s.strip_prefix(r"\\") {
        PathBuf::from(format!(r"\\?\UNC\{unc}"))
    } else {
        PathBuf::from(format!(r"\\?\{s}"))
    }
}

#[cfg(not(windows))]
pub(crate) fn win_long_path(path: &Path) -> PathBuf {
    path.to_path_buf()
}

/// Recognize repository metadata without mistaking user logs for a repository.
pub fn is_lit_repo(path: &Path) -> bool {
    let metadata = get_lit_dir(path);
    // Error reporting also creates ~/.lit/logs. A .lit directory alone must
    // not cause commands in unrelated descendants to operate on the home dir.
    // Retain partial/damaged repositories as candidates so discovery does not
    // silently fall through to an ancestor when one metadata file is missing.
    [
        "objects",
        "refs",
        "HEAD",
        "index",
        "config",
        "config.toml",
        "encryption.toml",
        "refs.enc",
        "repository-format.json",
    ]
    .iter()
    .any(|marker| {
        !matches!(fs::symlink_metadata(metadata.join(marker)),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound)
    })
}

/// Find the repository root from current directory
pub fn find_repo_root() -> Result<PathBuf, String> {
    let mut current =
        std::env::current_dir().map_err(|e| format!("Failed to get current directory: {}", e))?;

    loop {
        if is_lit_repo(&current) {
            super::repository_format::require_supported(&current)?;
            return Ok(current);
        }

        if !current.pop() {
            return Err("Not in a Lit repository".to_string());
        }
    }
}

pub(crate) fn read_ref_file(repo: &Path, path: &Path) -> std::io::Result<String> {
    let bytes = fs::read(path)?;
    decode_ref_bytes(repo, &bytes)
}

pub(crate) fn decode_ref_bytes(repo: &Path, bytes: &[u8]) -> std::io::Result<String> {
    let invalid = |e| std::io::Error::new(std::io::ErrorKind::InvalidData, e);
    require_rotation_complete(repo).map_err(invalid)?;
    if is_encrypted_ref(bytes) {
        let manager = EncryptionManager::for_repository(repo, None, false).map_err(invalid)?;
        if !manager.is_enabled() {
            return Err(invalid(
                "Encrypted ref requires repository encryption".into(),
            ));
        }
        let decoded = manager.decrypt(bytes).map_err(invalid)?;
        String::from_utf8(decoded).map_err(|e| invalid(e.to_string()))
    } else if EncryptionConfig::load(repo).map_err(invalid)?.enabled {
        Err(invalid(
            "Unencrypted ref in encrypted repository. Run 'lit rotate-key' to encrypt it.".into(),
        ))
    } else {
        std::str::from_utf8(bytes)
            .map(str::to_owned)
            .map_err(|e| invalid(e.to_string()))
    }
}

pub(crate) fn is_encrypted_ref(bytes: &[u8]) -> bool {
    bytes
        .first()
        .is_some_and(|&b| crate::crypto::encryption::is_encrypted_version_byte(b))
}

fn write_encoded_ref_atomic(
    repo_path: &Path,
    destination: &Path,
    text: &str,
) -> Result<(), String> {
    // Hold the shared key-write guard from config check through durable publication
    // so concurrent encryption enablement/rotation cannot race with ref writes.
    let _key_guard =
        lock_key_writes(repo_path, false).map_err(|e| format!("Lock encryption key: {e}"))?;
    let bytes = encode_ref_file(repo_path, destination, text)?;
    atomic_write_file(repo_path, destination, &bytes)
}

pub(crate) fn encode_ref_file(
    repo: &Path,
    destination: &Path,
    text: &str,
) -> Result<Vec<u8>, String> {
    require_rotation_complete(repo)?;
    let config = EncryptionConfig::load(repo)?;
    let existing_encrypted = match fs::read(destination) {
        Ok(bytes) => is_encrypted_ref(&bytes),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => false,
        Err(e) => return Err(format!("Cannot inspect existing ref: {e}")),
    };
    if existing_encrypted && !config.enabled {
        return Err("Encrypted ref requires repository encryption".into());
    }
    if config.enabled {
        let manager = EncryptionManager::for_repository(repo, None, true)?;
        return manager.encrypt(text.as_bytes());
    }
    Ok(text.as_bytes().to_owned())
}

/// Read a reference file
pub fn read_ref(repo_path: &Path, ref_name: &str) -> Result<String, String> {
    let ref_path = resolve_confined_ref_path(repo_path, ref_name)?;
    if !ref_path.exists() {
        return Err(format!("Reference '{}' not found", ref_name));
    }

    read_ref_file(repo_path, &ref_path)
        .map_err(|e| format!("Failed to read reference: {}", e))
        .map(|s| s.trim().to_string())
}

/// Read an encrypted reference file
pub fn read_ref_encrypted(
    repo_path: &Path,
    ref_name: &str,
    encryption: &Arc<Mutex<EncryptionManager>>,
) -> Result<String, String> {
    let ref_path = resolve_confined_ref_path(repo_path, ref_name)?;

    if !ref_path.exists() {
        return Err(format!("Reference '{}' not found", ref_name));
    }

    let encrypted_data =
        fs::read(&ref_path).map_err(|e| format!("Failed to read reference: {}", e))?;

    let enc_guard = encryption
        .lock()
        .map_err(|_| "Failed to lock encryption manager".to_string())?;

    let decrypted = enc_guard.decrypt(&encrypted_data)?;

    String::from_utf8(decrypted)
        .map_err(|e| format!("Invalid UTF-8 in decrypted reference: {}", e))
        .map(|s| s.trim().to_string())
}

/// Typed state of a repository's `HEAD` reference.
/// Distinguishes unborn branches, attached branches, and detached commits so
/// read/decryption/corruption errors never masquerade as initial commits or `main`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HeadState {
    Unborn { branch: String },
    Attached { branch: String, target: String },
    Detached { target: String },
}

/// Precondition for conditional (compare-and-swap) reference updates.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ExpectedRef {
    Absent,
    Exact(String),
    Any,
}

pub(crate) fn atomic_write_file(repo_root: &Path, path: &Path, bytes: &[u8]) -> Result<(), String> {
    use std::io::Write;
    let parent = path
        .parent()
        .ok_or_else(|| "Reference path has no parent directory".to_string())?;
    fs::create_dir_all(parent).map_err(|e| format!("Failed to create ref directory: {e}"))?;

    // Stage outside `.lit/refs/` so concurrent ref enumeration, verify, and
    // key rotation never observe temporary or phantom reference files.
    let tmp_dir = get_lit_dir(repo_root).join("tmp");
    fs::create_dir_all(&tmp_dir).map_err(|e| format!("Failed to create staging directory: {e}"))?;
    let mut tmp = tempfile::NamedTempFile::new_in(&tmp_dir)
        .map_err(|e| format!("Failed to create temp reference: {e}"))?;
    #[cfg(unix)]
    if is_encrypted_ref(bytes) {
        use std::os::unix::fs::PermissionsExt;
        tmp.as_file()
            .set_permissions(fs::Permissions::from_mode(0o600))
            .map_err(|e| format!("Failed to set reference permissions: {e}"))?;
    }
    tmp.write_all(bytes)
        .map_err(|e| format!("Failed to write temp reference: {e}"))?;
    tmp.as_file()
        .sync_all()
        .map_err(|e| format!("Failed to sync temp reference: {e}"))?;
    #[cfg(not(windows))]
    tmp.persist(path)
        .map_err(|e| format!("Failed to persist reference: {}", e.error))?;
    #[cfg(windows)]
    {
        // On Windows NTFS, concurrent `MoveFileExW` replacements or brief reader handles
        // on the same ref file transiently return ERROR_ACCESS_DENIED (PermissionDenied).
        let mut pending = tmp;
        let mut attempt = 0u32;
        loop {
            match pending.persist(path) {
                Ok(_) => break,
                Err(e)
                    if e.error.kind() == std::io::ErrorKind::PermissionDenied && attempt < 20 =>
                {
                    pending = e.file;
                    attempt += 1;
                    let delay_ms = (5u64 * attempt as u64).min(50);
                    std::thread::sleep(std::time::Duration::from_millis(delay_ms));
                }
                Err(e) => return Err(format!("Failed to persist reference: {}", e.error)),
            }
        }
    }
    #[cfg(unix)]
    {
        fs::File::open(parent)
            .and_then(|dir| dir.sync_all())
            .map_err(|e| format!("Failed to sync reference directory: {e}"))?;
    }
    Ok(())
}

pub(crate) fn validate_ref_name(ref_name: &str) -> Result<(), String> {
    if ref_name.is_empty() || ref_name.len() > 256 {
        return Err(format!("Invalid reference name: '{ref_name}'"));
    }
    if ref_name.starts_with('/')
        || ref_name.ends_with('/')
        || ref_name.contains("..")
        || ref_name.contains("//")
        || ref_name.contains('\\')
        || ref_name.contains("@{")
        || ref_name
            .bytes()
            .any(|b| b <= 0x20 || b == 0x7f || matches!(b, b'~' | b'^' | b':' | b'?' | b'*' | b'['))
    {
        return Err(format!("Invalid reference name: '{ref_name}'"));
    }
    for component in ref_name.split('/') {
        if component.is_empty()
            || component == "."
            || component == ".."
            || component.starts_with('.')
            || component.ends_with('.')
            || component.ends_with(".lock")
        {
            return Err(format!("Invalid reference name: '{ref_name}'"));
        }
    }
    Ok(())
}

fn resolve_confined_ref_path(repo_path: &Path, ref_name: &str) -> Result<PathBuf, String> {
    validate_ref_name(ref_name)?;
    let mut cur = repo_path.to_path_buf();
    for part in [".lit", "refs"] {
        cur.push(part);
        match fs::symlink_metadata(&cur) {
            Ok(meta) if meta.file_type().is_symlink() => {
                return Err(format!(
                    "Refusing symlink in reference path '{}': {}",
                    ref_name,
                    cur.display()
                ));
            }
            Ok(_) => {}
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => {
                return Err(format!("Cannot inspect reference path '{}': {e}", ref_name));
            }
        }
    }
    let refs_root = cur.clone();
    for part in ref_name.split('/') {
        cur.push(part);
        match fs::symlink_metadata(&cur) {
            Ok(meta) if meta.file_type().is_symlink() => {
                return Err(format!(
                    "Refusing symlink in reference path '{}': {}",
                    ref_name,
                    cur.display()
                ));
            }
            Ok(_) => {}
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => {
                return Err(format!("Cannot inspect reference path '{}': {e}", ref_name));
            }
        }
    }
    if refs_root.exists() {
        let canon_root = fs::canonicalize(&refs_root)
            .map_err(|e| format!("Failed to canonicalize refs directory: {e}"))?;
        let mut probe = cur.as_path();
        loop {
            if probe.exists() {
                let canon_existing = fs::canonicalize(probe).map_err(|e| {
                    format!("Failed to canonicalize reference path '{}': {e}", ref_name)
                })?;
                if !canon_existing.starts_with(&canon_root) {
                    return Err(format!("Reference '{}' escapes refs directory", ref_name));
                }
                break;
            }
            if probe == refs_root {
                break;
            }
            match probe.parent() {
                Some(parent) => probe = parent,
                None => break,
            }
        }
    }
    Ok(cur)
}

/// Read HEAD as a typed `HeadState`, preserving real I/O, corruption, and decryption errors.
pub fn read_head_state(repo_path: &Path) -> Result<HeadState, String> {
    let head_path = get_lit_dir(repo_path).join("HEAD");
    if !head_path.exists() {
        return Err("HEAD not found".to_string());
    }
    let content =
        read_ref_file(repo_path, &head_path).map_err(|e| format!("Failed to read HEAD: {e}"))?;
    let trimmed = content.trim();
    if let Some(branch) = trimmed.strip_prefix("ref: refs/heads/") {
        let ref_path = resolve_confined_ref_path(repo_path, &format!("heads/{branch}"))?;
        match fs::read(&ref_path) {
            Ok(bytes) => {
                let target = decode_ref_bytes(repo_path, &bytes)
                    .map_err(|e| format!("Failed to read branch '{branch}': {e}"))?;
                let target = target.trim();
                if !crate::core::ObjectHash::is_full_hex(target) {
                    return Err(format!("Malformed branch target in '{branch}'"));
                }
                Ok(HeadState::Attached {
                    branch: branch.to_string(),
                    target: target.to_string(),
                })
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(HeadState::Unborn {
                branch: branch.to_string(),
            }),
            Err(e) => Err(format!("Failed to read branch '{branch}': {e}")),
        }
    } else if let Some(ref_name) = trimmed.strip_prefix("ref: ") {
        let stripped = ref_name.strip_prefix("refs/").unwrap_or(ref_name);
        let target = read_ref(repo_path, stripped)?;
        if !crate::core::ObjectHash::is_full_hex(&target) {
            return Err(format!("Malformed ref target in '{stripped}'"));
        }
        Ok(HeadState::Detached { target })
    } else if !crate::core::ObjectHash::is_full_hex(trimmed) {
        Err("Malformed HEAD target".to_string())
    } else {
        Ok(HeadState::Detached {
            target: trimmed.to_string(),
        })
    }
}

/// Atomically write a reference after verifying an explicit expected old value,
/// serialized under the repository write guard.
pub fn write_ref_cas(
    repo_path: &Path,
    ref_name: &str,
    expected: ExpectedRef,
    new_hash: &str,
) -> Result<(), String> {
    let _guard = crate::commands::transaction::lock_writes(repo_path)
        .map_err(|e| e.internal_message().to_string())?;
    write_ref_cas_locked(repo_path, ref_name, expected, new_hash)
}

/// Conditional reference update for callers that already hold the repository write guard.
pub fn write_ref_cas_locked(
    repo_path: &Path,
    ref_name: &str,
    expected: ExpectedRef,
    new_hash: &str,
) -> Result<(), String> {
    let ref_path = resolve_confined_ref_path(repo_path, ref_name)?;
    require_rotation_complete(repo_path)?;
    let current: Option<String> = match fs::read(&ref_path) {
        Ok(bytes) => Some(
            decode_ref_bytes(repo_path, &bytes)
                .map_err(|e| format!("Failed to read existing reference '{ref_name}': {e}"))?
                .trim()
                .to_string(),
        ),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => None,
        Err(e) => return Err(format!("Failed to inspect reference '{ref_name}': {e}")),
    };

    match expected {
        ExpectedRef::Absent => {
            if let Some(existing) = current {
                return Err(format!(
                    "Ref conflict on '{ref_name}': expected absent, found {existing}"
                ));
            }
        }
        ExpectedRef::Exact(want) => match current {
            Some(existing) if existing == want => {}
            Some(existing) => {
                return Err(format!(
                    "Ref conflict on '{ref_name}': expected {want}, found {existing}"
                ));
            }
            None => {
                return Err(format!(
                    "Ref conflict on '{ref_name}': expected {want}, found absent"
                ));
            }
        },
        ExpectedRef::Any => {}
    }

    if let Some(parent) = ref_path.parent() {
        fs::create_dir_all(parent).map_err(|e| format!("Failed to create ref directory: {e}"))?;
    }
    write_encoded_ref_atomic(repo_path, &ref_path, &format!("{new_hash}\n"))
}

/// Write a reference file
pub fn write_ref(repo_path: &Path, ref_name: &str, hash: &str) -> Result<(), String> {
    let ref_path = resolve_confined_ref_path(repo_path, ref_name)?;

    if let Some(parent) = ref_path.parent() {
        fs::create_dir_all(parent).map_err(|e| format!("Failed to create ref directory: {}", e))?;
    }

    write_encoded_ref_atomic(repo_path, &ref_path, &format!("{hash}\n"))
}

/// Write an encrypted reference file
pub fn write_ref_encrypted(
    repo_path: &Path,
    ref_name: &str,
    hash: &str,
    encryption: &Arc<Mutex<EncryptionManager>>,
) -> Result<(), String> {
    let ref_path = resolve_confined_ref_path(repo_path, ref_name)?;
    let _key_guard =
        lock_key_writes(repo_path, false).map_err(|e| format!("Lock encryption key: {e}"))?;
    require_rotation_complete(repo_path)?;
    let config = EncryptionConfig::load(repo_path)?;

    let data = format!("{}\n", hash);

    let enc_guard = encryption
        .lock()
        .map_err(|_| "Failed to lock encryption manager".to_string())?;
    if !enc_guard.matches_config(&config) {
        return Err("Repository encryption config changed; reload EncryptionManager".into());
    }

    let encrypted = enc_guard.encrypt(data.as_bytes())?;
    drop(enc_guard);

    atomic_write_file(repo_path, &ref_path, &encrypted)
}

/// Delete a reference
pub fn delete_ref(repo_path: &Path, ref_name: &str) -> Result<(), String> {
    let ref_path = resolve_confined_ref_path(repo_path, ref_name)?;
    require_rotation_complete(repo_path)?;
    let meta = fs::symlink_metadata(&ref_path).map_err(|e| {
        if e.kind() == std::io::ErrorKind::NotFound {
            format!("Reference '{}' not found", ref_name)
        } else {
            format!("Failed to inspect reference '{}': {}", ref_name, e)
        }
    })?;
    if !meta.file_type().is_file() {
        return Err(format!("Reference '{}' is not a regular file", ref_name));
    }

    fs::remove_file(&ref_path).map_err(|e| format!("Failed to delete reference: {}", e))?;
    // Prune empty parent subdirectories strictly below `.lit/refs/{heads,tags,remotes}`.
    let refs_root = get_lit_dir(repo_path).join("refs");
    let heads_root = refs_root.join("heads");
    let tags_root = refs_root.join("tags");
    let remotes_root = refs_root.join("remotes");
    let mut cur = ref_path.parent();
    while let Some(dir) = cur {
        if dir == refs_root || dir == heads_root || dir == tags_root || dir == remotes_root {
            break;
        }
        if !dir.starts_with(&refs_root) {
            break;
        }
        match fs::remove_dir(dir) {
            Ok(()) => cur = dir.parent(),
            Err(_) => break,
        }
    }
    Ok(())
}

/// List all references
pub fn list_refs(repo_path: &Path, prefix: &str) -> Result<Vec<Reference>, String> {
    let mut refs_root = repo_path.to_path_buf();
    for part in [".lit", "refs"] {
        refs_root.push(part);
        match fs::symlink_metadata(&refs_root) {
            Ok(meta) if meta.file_type().is_symlink() => {
                return Err(format!(
                    "Refusing symlink in refs directory: {}",
                    refs_root.display()
                ));
            }
            Ok(meta) if !meta.is_dir() => {
                return Err(format!(
                    "Expected refs directory at {}",
                    refs_root.display()
                ));
            }
            Ok(_) => {}
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
            Err(e) => return Err(format!("Failed to inspect refs directory: {e}")),
        }
    }
    let refs_dir = if prefix.is_empty() {
        refs_root.clone()
    } else {
        resolve_confined_ref_path(repo_path, prefix)?
    };

    match fs::symlink_metadata(&refs_dir) {
        Ok(meta) if meta.file_type().is_symlink() => {
            return Err(format!("Refusing symlink in refs namespace '{}'", prefix));
        }
        Ok(meta) if !meta.is_dir() => {
            return Err(format!("Refs namespace '{}' is not a directory", prefix));
        }
        Ok(_) => {}
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(e) => {
            return Err(format!(
                "Failed to inspect refs namespace '{}': {e}",
                prefix
            ))
        }
    }

    let canon_root = fs::canonicalize(&refs_root)
        .map_err(|e| format!("Failed to canonicalize refs directory: {e}"))?;
    let canon_refs_dir = fs::canonicalize(&refs_dir)
        .map_err(|e| format!("Failed to canonicalize refs namespace '{}': {e}", prefix))?;
    if !canon_refs_dir.starts_with(&canon_root) {
        return Err(format!(
            "Refs namespace '{}' escapes refs directory",
            prefix
        ));
    }

    let mut refs = Vec::new();

    for entry in walkdir::WalkDir::new(&refs_dir).follow_links(false) {
        let entry = entry.map_err(|e| format!("Failed to read refs: {}", e))?;
        let ft = entry.file_type();
        if ft.is_symlink() {
            return Err(format!(
                "Refusing symlink inside refs namespace '{}': {}",
                prefix,
                entry.path().display()
            ));
        }

        if ft.is_file() {
            let path = entry.path();
            let canon_path = fs::canonicalize(path)
                .map_err(|e| format!("Failed to canonicalize ref '{}': {e}", path.display()))?;
            if !canon_path.starts_with(&canon_refs_dir) {
                return Err(format!(
                    "Reference '{}' escapes refs namespace '{}'",
                    path.display(),
                    prefix
                ));
            }
            let name = path
                .strip_prefix(&refs_dir)
                .map_err(|e| format!("Path error: {}", e))?
                .to_str()
                .ok_or_else(|| "Non-UTF-8 reference name".to_string())?
                .to_string();
            #[cfg(windows)]
            let name = name.replace('\\', "/");
            let full_name = if prefix.is_empty() {
                name.clone()
            } else {
                format!("{prefix}/{name}")
            };
            validate_ref_name(&full_name)?;

            let hash = read_ref_file(repo_path, path)
                .map_err(|e| format!("Failed to read ref: {}", e))?
                .trim()
                .to_string();

            refs.push(Reference { name, hash });
        }
    }

    Ok(refs)
}

/// Read HEAD reference
pub fn read_head(repo_path: &Path) -> Result<String, String> {
    let head_path = get_lit_dir(repo_path).join("HEAD");

    if !head_path.exists() {
        return Err("HEAD not found".to_string());
    }

    let content =
        read_ref_file(repo_path, &head_path).map_err(|e| format!("Failed to read HEAD: {}", e))?;

    let content = content.trim();

    // Check if HEAD is symbolic (ref: refs/heads/main)
    if let Some(ref_name) = content.strip_prefix("ref: ") {
        read_ref(
            repo_path,
            ref_name.strip_prefix("refs/").unwrap_or(ref_name),
        )
    } else {
        // Direct hash
        Ok(content.to_string())
    }
}

/// Get current branch name
pub fn get_current_branch(repo_path: &Path) -> Result<String, String> {
    let head_path = get_lit_dir(repo_path).join("HEAD");

    let content =
        read_ref_file(repo_path, &head_path).map_err(|e| format!("Failed to read HEAD: {}", e))?;

    let content = content.trim();

    if let Some(branch) = content.strip_prefix("ref: refs/heads/") {
        Ok(branch.to_string())
    } else {
        Err("HEAD is detached".to_string())
    }
}

/// Update HEAD to point to a branch
pub fn update_head(repo_path: &Path, branch: &str) -> Result<(), String> {
    validate_ref_name(branch)?;
    let head_path = get_lit_dir(repo_path).join("HEAD");

    write_encoded_ref_atomic(
        repo_path,
        &head_path,
        &format!("ref: refs/heads/{branch}\n"),
    )
}

/// Update HEAD to point to a branch (encrypted)
pub fn update_head_encrypted(
    repo_path: &Path,
    branch: &str,
    encryption: &Arc<Mutex<EncryptionManager>>,
) -> Result<(), String> {
    validate_ref_name(branch)?;
    let _key_guard =
        lock_key_writes(repo_path, false).map_err(|e| format!("Lock encryption key: {e}"))?;
    require_rotation_complete(repo_path)?;
    let config = EncryptionConfig::load(repo_path)?;
    let head_path = get_lit_dir(repo_path).join("HEAD");

    let data = format!("ref: refs/heads/{}\n", branch);

    let enc_guard = encryption
        .lock()
        .map_err(|_| "Failed to lock encryption manager".to_string())?;
    if !enc_guard.matches_config(&config) {
        return Err("Repository encryption config changed; reload EncryptionManager".into());
    }

    let encrypted = enc_guard.encrypt(data.as_bytes())?;
    drop(enc_guard);

    atomic_write_file(repo_path, &head_path, &encrypted)
}

/// Set HEAD to a specific commit (detached)
pub fn set_head_detached(repo_path: &Path, hash: &str) -> Result<(), String> {
    let head_path = get_lit_dir(repo_path).join("HEAD");

    write_encoded_ref_atomic(repo_path, &head_path, &format!("{hash}\n"))
}

/// Set HEAD to a specific commit (detached, encrypted)
pub fn set_head_detached_encrypted(
    repo_path: &Path,
    hash: &str,
    encryption: &Arc<Mutex<EncryptionManager>>,
) -> Result<(), String> {
    let _key_guard =
        lock_key_writes(repo_path, false).map_err(|e| format!("Lock encryption key: {e}"))?;
    require_rotation_complete(repo_path)?;
    let config = EncryptionConfig::load(repo_path)?;
    let head_path = get_lit_dir(repo_path).join("HEAD");

    let data = format!("{}\n", hash);

    let enc_guard = encryption
        .lock()
        .map_err(|_| "Failed to lock encryption manager".to_string())?;
    if !enc_guard.matches_config(&config) {
        return Err("Repository encryption config changed; reload EncryptionManager".into());
    }

    let encrypted = enc_guard.encrypt(data.as_bytes())?;
    drop(enc_guard);

    atomic_write_file(repo_path, &head_path, &encrypted)
}

/// Read HEAD reference (encrypted)
pub fn read_head_encrypted(
    repo_path: &Path,
    encryption: &Arc<Mutex<EncryptionManager>>,
) -> Result<String, String> {
    let head_path = get_lit_dir(repo_path).join("HEAD");

    if !head_path.exists() {
        return Err("HEAD not found".to_string());
    }

    let encrypted_data = fs::read(&head_path).map_err(|e| format!("Failed to read HEAD: {}", e))?;

    let enc_guard = encryption
        .lock()
        .map_err(|_| "Failed to lock encryption manager".to_string())?;

    let decrypted = enc_guard.decrypt(&encrypted_data)?;
    drop(enc_guard);

    let content = String::from_utf8(decrypted)
        .map_err(|e| format!("Invalid UTF-8 in decrypted HEAD: {}", e))?;

    let content = content.trim();

    // Check if HEAD is symbolic (ref: refs/heads/main)
    if let Some(ref_name) = content.strip_prefix("ref: ") {
        read_ref_encrypted(
            repo_path,
            ref_name.strip_prefix("refs/").unwrap_or(ref_name),
            encryption,
        )
    } else {
        // Direct hash
        Ok(content.to_string())
    }
}

/// Get current branch name (encrypted)
pub fn get_current_branch_encrypted(
    repo_path: &Path,
    encryption: &Arc<Mutex<EncryptionManager>>,
) -> Result<String, String> {
    let head_path = get_lit_dir(repo_path).join("HEAD");

    let encrypted_data = fs::read(&head_path).map_err(|e| format!("Failed to read HEAD: {}", e))?;

    let enc_guard = encryption
        .lock()
        .map_err(|_| "Failed to lock encryption manager".to_string())?;

    let decrypted = enc_guard.decrypt(&encrypted_data)?;
    drop(enc_guard);

    let content = String::from_utf8(decrypted)
        .map_err(|e| format!("Invalid UTF-8 in decrypted HEAD: {}", e))?;

    let content = content.trim();

    if let Some(branch) = content.strip_prefix("ref: refs/heads/") {
        Ok(branch.to_string())
    } else {
        Err("HEAD is detached".to_string())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::crypto::encryption::EncryptionConfig;
    use tempfile::TempDir;

    #[test]
    fn test_encrypted_ref_write_read() {
        let temp = TempDir::new().unwrap();
        let temp_dir = temp.path().to_path_buf();
        fs::create_dir_all(get_lit_dir(&temp_dir).join("refs/heads")).unwrap();

        let config = EncryptionConfig {
            enabled: true,
            key_file: temp_dir
                .join("encryption.key")
                .to_string_lossy()
                .to_string(),
            ..Default::default()
        };
        config.save(&temp_dir).unwrap();

        let mut enc_manager = EncryptionManager::new(config);
        enc_manager.initialize("test-passphrase-refs-A1!").unwrap();
        let encryption = Arc::new(Mutex::new(enc_manager));

        let test_hash = "abc123def456";
        let ref_name = "heads/test-branch";

        // Write encrypted ref
        write_ref_encrypted(&temp_dir, ref_name, test_hash, &encryption).unwrap();

        // Read encrypted ref
        let read_hash = read_ref_encrypted(&temp_dir, ref_name, &encryption).unwrap();

        assert_eq!(read_hash, test_hash);
    }

    #[test]
    fn test_encrypted_head_operations() {
        let temp = TempDir::new().unwrap();
        let temp_dir = temp.path().to_path_buf();
        fs::create_dir_all(get_lit_dir(&temp_dir).join("refs/heads")).unwrap();

        let config = EncryptionConfig {
            enabled: true,
            key_file: temp_dir
                .join("encryption.key")
                .to_string_lossy()
                .to_string(),
            ..Default::default()
        };
        config.save(&temp_dir).unwrap();

        let mut enc_manager = EncryptionManager::new(config);
        enc_manager.initialize("test-passphrase-head-A1!").unwrap();
        let encryption = Arc::new(Mutex::new(enc_manager));

        let branch_name = "main";
        let commit_hash = "deadbeef123456";

        // Write branch ref
        write_ref_encrypted(&temp_dir, "heads/main", commit_hash, &encryption).unwrap();

        // Update HEAD to point to branch
        update_head_encrypted(&temp_dir, branch_name, &encryption).unwrap();

        // Get current branch
        let current = get_current_branch_encrypted(&temp_dir, &encryption).unwrap();
        assert_eq!(current, branch_name);

        // Read HEAD (should resolve to commit)
        let head_commit = read_head_encrypted(&temp_dir, &encryption).unwrap();
        assert_eq!(head_commit, commit_hash);
    }

    #[test]
    fn test_encrypted_detached_head() {
        let temp = TempDir::new().unwrap();
        let temp_dir = temp.path().to_path_buf();
        fs::create_dir_all(get_lit_dir(&temp_dir)).unwrap();

        let config = EncryptionConfig {
            enabled: true,
            key_file: temp_dir
                .join("encryption.key")
                .to_string_lossy()
                .to_string(),
            ..Default::default()
        };
        config.save(&temp_dir).unwrap();

        let mut enc_manager = EncryptionManager::new(config);
        enc_manager
            .initialize("test-passphrase-detached-A1!")
            .unwrap();
        let encryption = Arc::new(Mutex::new(enc_manager));

        let commit_hash = "cafebabe987654";

        // Set HEAD to detached state
        set_head_detached_encrypted(&temp_dir, commit_hash, &encryption).unwrap();

        // Read HEAD
        let head = read_head_encrypted(&temp_dir, &encryption).unwrap();
        assert_eq!(head, commit_hash);

        // Getting branch should fail (detached)
        assert!(get_current_branch_encrypted(&temp_dir, &encryption).is_err());
    }

    #[test]
    fn test_encrypted_ref_tamper_detection() {
        let temp = TempDir::new().unwrap();
        let temp_dir = temp.path().to_path_buf();
        fs::create_dir_all(get_lit_dir(&temp_dir).join("refs/heads")).unwrap();

        let config = EncryptionConfig {
            enabled: true,
            key_file: temp_dir
                .join("encryption.key")
                .to_string_lossy()
                .to_string(),
            ..Default::default()
        };
        config.save(&temp_dir).unwrap();

        let mut enc_manager = EncryptionManager::new(config);
        enc_manager
            .initialize("test-passphrase-tamper-A1!")
            .unwrap();
        let encryption = Arc::new(Mutex::new(enc_manager));

        let test_hash = "original123";
        let ref_name = "heads/tamper-test";

        // Write encrypted ref
        write_ref_encrypted(&temp_dir, ref_name, test_hash, &encryption).unwrap();

        // Tamper with the encrypted file
        let ref_path = get_lit_dir(&temp_dir).join("refs").join(ref_name);
        let mut data = fs::read(&ref_path).unwrap();
        let len = data.len();
        data[len - 1] ^= 0x01; // Flip a bit
        fs::write(&ref_path, data).unwrap();

        // Reading should fail due to authentication tag mismatch
        assert!(read_ref_encrypted(&temp_dir, ref_name, &encryption).is_err());
    }
}
