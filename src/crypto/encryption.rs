#![allow(unused_assignments)]
use super::key_state::{sync_directory, KeyState};
/// At-rest AES-256-GCM encryption module.
///
/// NOTE: OpenLit is NOT a FIPS-validated cryptographic module. It uses
/// standard RustCrypto implementations of AES-256-GCM and PBKDF2-HMAC-SHA512.
use aes_gcm::{
    aead::{Aead, KeyInit, OsRng, Payload},
    Aes256Gcm, Nonce,
};
use lazy_static::lazy_static;
use pbkdf2::pbkdf2_hmac;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256, Sha512};
use std::collections::{HashMap, HashSet};
use std::fs;
use std::io::{ErrorKind, Write};
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::time::{Duration, SystemTime};
use subtle::ConstantTimeEq;
use zeroize::{ZeroizeOnDrop, Zeroizing};

/// AES-256 key size in bytes
const KEY_SIZE: usize = 32;

/// Default passphrase cache timeout (5 minutes)
const DEFAULT_CACHE_TIMEOUT: Duration = Duration::from_secs(300);

/// Cached passphrase entry with expiration
/// SECURITY: Uses Zeroizing to ensure passphrase is cleared from memory on drop
struct CachedPassphrase {
    passphrase: Zeroizing<String>,
    expires_at: SystemTime,
}

lazy_static! {
    /// Global passphrase cache with thread-safe access
    static ref PASSPHRASE_CACHE: Mutex<HashMap<String, CachedPassphrase>> = Mutex::new(HashMap::new());
    /// Scoped per-process DEK memoization cache (keyed by canonical key path,
    /// exact key-file SHA-256 + length, and SHA-256 credential digest).
    static ref DEK_CACHE: Mutex<HashMap<DekCacheKey, MemoizedDek>> = Mutex::new(HashMap::new());
    /// Thread-safe in-process CLI passphrase override (replaces unsafe `std::env::set_var`).
    static ref CLI_PASSPHRASE: Mutex<Option<Zeroizing<String>>> = Mutex::new(None);
    /// Thread-safe in-process CLI passphrase file override.
    static ref CLI_PASSPHRASE_FILE: Mutex<Option<String>> = Mutex::new(None);
}

/// RAII guard that stores CLI `--passphrase` / `--passphrase-file` values in memory
/// without mutating process environment variables across threads.
pub struct CliPassphraseGuard {
    clear_passphrase: bool,
    clear_passphrase_file: bool,
}

impl CliPassphraseGuard {
    pub fn install(passphrase: Option<&str>, passphrase_file: Option<&str>) -> Self {
        let mut clear_passphrase = false;
        let mut clear_passphrase_file = false;
        if let Some(p) = passphrase {
            if let Ok(mut slot) = CLI_PASSPHRASE.lock() {
                *slot = Some(Zeroizing::new(p.to_owned()));
                clear_passphrase = true;
            }
        } else if let Some(f) = passphrase_file {
            if let Ok(mut slot) = CLI_PASSPHRASE_FILE.lock() {
                *slot = Some(f.to_owned());
                clear_passphrase_file = true;
            }
        }
        Self {
            clear_passphrase,
            clear_passphrase_file,
        }
    }
}

impl Drop for CliPassphraseGuard {
    fn drop(&mut self) {
        if self.clear_passphrase {
            if let Ok(mut slot) = CLI_PASSPHRASE.lock() {
                *slot = None;
            }
        }
        if self.clear_passphrase_file {
            if let Ok(mut slot) = CLI_PASSPHRASE_FILE.lock() {
                *slot = None;
            }
        }
    }
}

pub(crate) fn get_cli_passphrase() -> Option<Zeroizing<String>> {
    CLI_PASSPHRASE
        .lock()
        .ok()
        .and_then(|slot| slot.as_ref().map(|s| Zeroizing::new((**s).clone())))
}

pub(crate) fn get_cli_passphrase_file() -> Option<String> {
    CLI_PASSPHRASE_FILE
        .lock()
        .ok()
        .and_then(|slot| slot.clone())
}

const MAX_PASSPHRASE_FILE_BYTES: u64 = 4096;

/// Read a passphrase/secret file with bounded size, fatal error propagation,
/// and a warning if group/world permissions (`0o077`) are set on Unix.
pub(crate) fn read_passphrase_file(path: &Path, label: &str) -> Result<Zeroizing<String>, String> {
    use std::io::Read;
    let file = fs::File::open(path).map_err(|e| format!("Failed to open {label}: {e}"))?;
    let meta = file
        .metadata()
        .map_err(|e| format!("Failed to inspect {label}: {e}"))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        if meta.permissions().mode() & 0o077 != 0 {
            eprintln!(
                "Warning: {label} '{}' is accessible by group or others (recommended mode 0600)",
                path.display()
            );
        }
    }
    if meta.len() > MAX_PASSPHRASE_FILE_BYTES {
        return Err(format!(
            "{label} exceeds maximum allowed size ({MAX_PASSPHRASE_FILE_BYTES} bytes)"
        ));
    }
    let mut raw = Zeroizing::new(String::new());
    file.take(MAX_PASSPHRASE_FILE_BYTES + 1)
        .read_to_string(&mut raw)
        .map_err(|e| format!("Failed to read {label}: {e}"))?;
    if raw.len() as u64 > MAX_PASSPHRASE_FILE_BYTES {
        return Err(format!(
            "{label} exceeds maximum allowed size ({MAX_PASSPHRASE_FILE_BYTES} bytes)"
        ));
    }
    let len = raw.trim_end_matches(['\r', '\n']).len();
    raw.truncate(len);
    Ok(raw)
}

/// Multi-recipient wrapped-DEK envelope magic header (v3).
pub(crate) const KEY_ENVELOPE_MAGIC: &[u8; 8] = b"LITKEY3\0";
const KEY_ENVELOPE_VERSION: u32 = 3;
const MAX_PBKDF2_ITERATIONS: u32 = 10_000_000;
const MAX_ENVELOPE_BYTES: usize = 1024 * 1024;
const MAX_RECIPIENTS: usize = 32;
const DEFAULT_PRIMARY_RECIPIENT: &str = "primary";

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
struct DekCacheKey {
    path: PathBuf,
    file_len: u64,
    file_sha256: [u8; 32],
    cred_digest: [u8; 32],
}

#[derive(ZeroizeOnDrop)]
struct MemoizedDek {
    key_bytes: [u8; KEY_SIZE],
    #[zeroize(skip)]
    salt: [u8; SALT_SIZE],
    #[zeroize(skip)]
    managed: bool,
    #[zeroize(skip)]
    expires_at: std::time::Instant,
}

/// RAII scope that clears memoized DEKs when dropped (e.g., at command exit).
pub struct DekMemoScope {
    _private: (),
}

impl DekMemoScope {
    pub fn new() -> Self {
        Self { _private: () }
    }
}

impl Default for DekMemoScope {
    fn default() -> Self {
        Self::new()
    }
}

impl Drop for DekMemoScope {
    fn drop(&mut self) {
        clear_dek_cache();
    }
}

/// Clear all memoized DEKs from memory (zeroizing every entry on drop).
pub fn clear_dek_cache() {
    if let Ok(mut cache) = DEK_CACHE.lock() {
        cache.clear();
    }
}

/// Number of currently memoized DEK entries (used for cache lifecycle verification).
pub fn dek_cache_len() -> usize {
    DEK_CACHE.lock().map(|cache| cache.len()).unwrap_or(0)
}

/// Invalidate any memoized DEKs associated with the given key file path.
pub fn invalidate_dek_cache_for_key(key_file: &Path) {
    let canonical = canonical_key_path(key_file);
    if let Ok(mut cache) = DEK_CACHE.lock() {
        cache.retain(|k, _| k.path != canonical);
    }
}

fn canonical_key_path(key_file: &Path) -> PathBuf {
    fs::canonicalize(key_file).unwrap_or_else(|_| key_file.to_path_buf())
}

fn file_sha256(bytes: &[u8]) -> [u8; 32] {
    Sha256::digest(bytes).into()
}

fn credential_digest(passphrase: &str) -> [u8; 32] {
    let mut hash = Sha256::new();
    hash.update(b"lit-dek-memo-cred-v1\0");
    hash.update(passphrase.as_bytes());
    hash.finalize().into()
}

fn lookup_memoized_dek(
    key_file: &Path,
    raw_bytes: &[u8],
    passphrase: &str,
) -> Option<EncryptionKey> {
    let canonical = canonical_key_path(key_file);
    let sha = file_sha256(raw_bytes);
    let file_len = raw_bytes.len() as u64;
    let cred = credential_digest(passphrase);
    let now = std::time::Instant::now();
    let mut cache = DEK_CACHE.lock().ok()?;
    // Immediately evict expired entries and stale entries for this path if the key file changed.
    cache.retain(|k, v| {
        v.expires_at > now
            && (k.path != canonical || (k.file_len == file_len && k.file_sha256 == sha))
    });
    let key = DekCacheKey {
        path: canonical,
        file_len,
        file_sha256: sha,
        cred_digest: cred,
    };
    let entry = cache.get(&key)?;
    Some(EncryptionKey {
        key_bytes: entry.key_bytes,
        salt: entry.salt,
        origin: if entry.managed {
            KeyOrigin::Managed
        } else {
            KeyOrigin::Legacy(None)
        },
    })
}

fn store_memoized_dek_with_ttl(
    key_file: &Path,
    raw_bytes: &[u8],
    passphrase: &str,
    key: &EncryptionKey,
    ttl: Duration,
) {
    if ttl.is_zero() {
        return;
    }
    let managed = match key.origin {
        KeyOrigin::Managed | KeyOrigin::Fresh => true,
        KeyOrigin::Legacy(None) => false,
        // Never memoize salt-only legacy keys that have not yet been AEAD-authenticated.
        KeyOrigin::Legacy(Some(_)) => return,
    };
    let canonical = canonical_key_path(key_file);
    let sha = file_sha256(raw_bytes);
    let file_len = raw_bytes.len() as u64;
    let cred = credential_digest(passphrase);
    let expires_at = std::time::Instant::now() + ttl;
    if let Ok(mut cache) = DEK_CACHE.lock() {
        cache
            .retain(|k, _| k.path != canonical || (k.file_len == file_len && k.file_sha256 == sha));
        cache.insert(
            DekCacheKey {
                path: canonical,
                file_len,
                file_sha256: sha,
                cred_digest: cred,
            },
            MemoizedDek {
                key_bytes: key.key_bytes,
                salt: key.salt,
                managed,
                expires_at,
            },
        );
    }
}

/// Multi-recipient wrapped-DEK envelope stored in `.lit/keys/*.key` (v3 format).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct KeyEnvelope {
    pub version: u32,
    pub verifier: String,
    pub recipients: Vec<RecipientSlot>,
}

/// Single recipient slot wrapping the shared 256-bit DEK under a recipient passphrase.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RecipientSlot {
    pub id: String,
    pub salt: String,
    pub iterations: u32,
    pub nonce: String,
    pub wrapped_dek: String,
}

fn recipient_aad(
    envelope_version: u32,
    verifier: &[u8; VERIFIER_SIZE],
    recipient_id: &str,
) -> Vec<u8> {
    let mut aad = Vec::new();
    aad.extend_from_slice(b"lit-dek-wrap-v3\0");
    aad.extend_from_slice(&envelope_version.to_be_bytes());
    aad.extend_from_slice(verifier);
    aad.extend_from_slice(&(recipient_id.len() as u64).to_be_bytes());
    aad.extend_from_slice(recipient_id.as_bytes());
    aad
}

fn wrap_dek_for_recipient(
    dek: &[u8; KEY_SIZE],
    verifier: &[u8; VERIFIER_SIZE],
    recipient_id: &str,
    passphrase: &str,
) -> Result<RecipientSlot, String> {
    super::signatures::validate_key_name(recipient_id)?;
    validate_passphrase_strength(passphrase)?;
    use aes_gcm::aead::rand_core::RngCore;
    let salt = EncryptionKey::generate_salt();
    let mut kek = Zeroizing::new([0u8; KEY_SIZE]);
    pbkdf2_hmac::<Sha512>(passphrase.as_bytes(), &salt, PBKDF2_ITERATIONS, &mut *kek);
    let mut nonce_bytes = [0u8; NONCE_SIZE];
    OsRng
        .try_fill_bytes(&mut nonce_bytes)
        .map_err(|e| format!("Could not generate wrap nonce: {e}"))?;
    let cipher = Aes256Gcm::new_from_slice(&*kek)
        .map_err(|e| format!("Failed to create wrap cipher: {e}"))?;
    let aad = recipient_aad(KEY_ENVELOPE_VERSION, verifier, recipient_id);
    #[allow(deprecated)]
    let nonce = Nonce::from_slice(&nonce_bytes);
    let wrapped = cipher
        .encrypt(
            nonce,
            Payload {
                msg: dek,
                aad: &aad,
            },
        )
        .map_err(|e| format!("Failed to wrap DEK for recipient '{recipient_id}': {e}"))?;
    Ok(RecipientSlot {
        id: recipient_id.to_string(),
        salt: hex::encode(salt),
        iterations: PBKDF2_ITERATIONS,
        nonce: hex::encode(nonce_bytes),
        wrapped_dek: hex::encode(wrapped),
    })
}

fn parse_and_validate_envelope(data: &[u8]) -> Result<(KeyEnvelope, [u8; VERIFIER_SIZE]), String> {
    if data.len() > MAX_ENVELOPE_BYTES {
        return Err("Key envelope exceeds maximum allowed size".into());
    }
    let json_bytes = data
        .strip_prefix(KEY_ENVELOPE_MAGIC)
        .ok_or("Not a multi-recipient key envelope")?;
    let envelope: KeyEnvelope =
        serde_json::from_slice(json_bytes).map_err(|e| format!("Invalid key envelope: {e}"))?;
    if envelope.version != KEY_ENVELOPE_VERSION {
        return Err(format!(
            "Unsupported key envelope version: {}",
            envelope.version
        ));
    }
    if envelope.recipients.is_empty() {
        return Err("Key envelope contains no recipients".into());
    }
    if envelope.recipients.len() > MAX_RECIPIENTS {
        return Err("Key envelope exceeds maximum recipient count".into());
    }
    let verifier_bytes =
        hex::decode(&envelope.verifier).map_err(|_| "Invalid verifier hex in key envelope")?;
    let verifier: [u8; VERIFIER_SIZE] = verifier_bytes
        .try_into()
        .map_err(|_| "Invalid verifier length in key envelope")?;
    let mut seen = HashSet::new();
    for slot in &envelope.recipients {
        super::signatures::validate_key_name(&slot.id)?;
        if !seen.insert(slot.id.as_str()) {
            return Err(format!(
                "Duplicate recipient ID '{}' in key envelope",
                slot.id
            ));
        }
        if !(PBKDF2_ITERATIONS..=MAX_PBKDF2_ITERATIONS).contains(&slot.iterations) {
            return Err(format!(
                "Recipient '{}' uses out-of-range PBKDF2 iterations ({})",
                slot.id, slot.iterations
            ));
        }
        let salt_len = hex::decode(&slot.salt)
            .map_err(|_| "Invalid salt hex in key envelope")?
            .len();
        if salt_len != SALT_SIZE {
            return Err("Invalid salt length in key envelope".into());
        }
        let nonce_len = hex::decode(&slot.nonce)
            .map_err(|_| "Invalid nonce hex in key envelope")?
            .len();
        if nonce_len != NONCE_SIZE {
            return Err("Invalid nonce length in key envelope".into());
        }
        let wrapped_len = hex::decode(&slot.wrapped_dek)
            .map_err(|_| "Invalid wrapped_dek hex in key envelope")?
            .len();
        if wrapped_len != KEY_SIZE + 16 {
            return Err("Invalid wrapped_dek length in key envelope".into());
        }
    }
    Ok((envelope, verifier))
}

fn serialize_envelope(envelope: &KeyEnvelope) -> Result<Vec<u8>, String> {
    let mut out = Vec::from(KEY_ENVELOPE_MAGIC.as_slice());
    let json = serde_json::to_vec_pretty(envelope)
        .map_err(|e| format!("Failed to serialize key envelope: {e}"))?;
    out.extend_from_slice(&json);
    Ok(out)
}

fn reject_key_symlink(path: &Path) -> Result<(), String> {
    match fs::symlink_metadata(path) {
        Ok(meta) if !meta.is_file() => {
            Err("Encryption key path must be a regular file (symlinks refused)".into())
        }
        Ok(_) => Ok(()),
        Err(e) if e.kind() == ErrorKind::NotFound => Ok(()),
        Err(e) => Err(format!("Cannot inspect encryption key file: {e}")),
    }
}

fn set_private_dir_mode(dir: &Path) -> Result<(), String> {
    let mut builder = fs::DirBuilder::new();
    builder.recursive(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;
        builder.mode(0o700);
    }
    builder
        .create(dir)
        .map_err(|e| format!("Create key directory: {e}"))
}

fn lock_key_file(key_file: &Path) -> Result<fs::File, String> {
    reject_key_symlink(key_file)?;
    let parent = key_file
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    set_private_dir_mode(parent)?;
    let name = key_file
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("encryption.key");
    let lock_path = parent.join(format!(".{name}.lock"));
    reject_key_symlink(&lock_path)?;
    let mut opts = fs::OpenOptions::new();
    opts.read(true).write(true).create(true).truncate(false);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    let file = opts
        .open(&lock_path)
        .map_err(|e| format!("Failed to open key lock file: {e}"))?;
    file.lock()
        .map_err(|e| format!("Failed to lock key file: {e}"))?;
    Ok(file)
}

fn write_envelope_file(key_file: &Path, envelope: &KeyEnvelope) -> Result<(), String> {
    reject_key_symlink(key_file)?;
    let bytes = serialize_envelope(envelope)?;
    let parent = key_file
        .parent()
        .filter(|path| !path.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    set_private_dir_mode(parent)?;
    let mut temp = tempfile::NamedTempFile::new_in(parent).map_err(|e| e.to_string())?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        temp.as_file()
            .set_permissions(fs::Permissions::from_mode(0o600))
            .map_err(|e| format!("Set key file permissions: {e}"))?;
    }
    temp.write_all(&bytes).map_err(|e| e.to_string())?;
    temp.as_file().sync_all().map_err(|e| e.to_string())?;
    temp.persist(key_file)
        .map_err(|e| format!("Publish key envelope: {}", e.error))?;
    sync_directory(parent).map_err(|e| format!("Sync encryption key directory: {e}"))?;
    invalidate_dek_cache_for_key(key_file);
    Ok(())
}

/// AES-GCM nonce size in bytes (96 bits recommended)
const NONCE_SIZE: usize = 12;

/// Fixed AES-256-GCM ciphertext framing overhead: version (1) + nonce (12) + tag (16).
pub(crate) const ENCRYPTION_OVERHEAD: usize = 1 + NONCE_SIZE + 16;

/// PBKDF2 work factor used by the stored key format.
/// This parameter does not establish FIPS validation.
const PBKDF2_ITERATIONS: u32 = 600_000;

/// Salt size for PBKDF2 (16 bytes = 128 bits)
/// Meets NIST SP 800-132 requirement for >= 128 bits
const SALT_SIZE: usize = 16;

/// Encrypted data header versions
pub(crate) const ENCRYPTION_VERSION: u8 = 1;
pub(crate) const ENCRYPTION_VERSION_V2: u8 = 2;

pub(crate) fn is_encrypted_version_byte(byte: u8) -> bool {
    byte == ENCRYPTION_VERSION || byte == ENCRYPTION_VERSION_V2
}
const MANAGED_KEY_VERSION: u8 = 2;
const VERIFIER_SIZE: usize = 32;

/// Encryption configuration
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EncryptionConfig {
    /// Enable encryption for repository data
    pub enabled: bool,
    /// Path to encrypted key file
    pub key_file: String,
    /// Legacy FIPS-mode setting; does not establish product validation
    pub fips_mode: bool,
    /// Passphrase cache timeout in seconds (0 to disable caching)
    #[serde(default = "default_cache_timeout")]
    pub cache_timeout_secs: u64,
}

fn default_cache_timeout() -> u64 {
    300 // 5 minutes
}

impl Default for EncryptionConfig {
    fn default() -> Self {
        EncryptionConfig {
            enabled: false,
            key_file: "~/.lit/encryption.key".to_string(),
            fips_mode: true,
            cache_timeout_secs: default_cache_timeout(),
        }
    }
}

impl EncryptionConfig {
    /// Load configuration from repository
    pub fn load(repo_path: &Path) -> Result<Self, String> {
        let config_path = repo_path.join(".lit").join("encryption.toml");

        if !config_path.exists() {
            return Ok(Self::default());
        }

        let content = fs::read_to_string(&config_path)
            .map_err(|e| format!("Failed to read encryption config: {}", e))?;

        let mut config: Self = toml::from_str(&content)
            .map_err(|e| format!("Failed to parse encryption config: {e}"))?;
        let key = Path::new(&config.key_file);
        if !key.is_absolute() && !config.key_file.starts_with('~') {
            config.key_file = repo_path
                .join(key)
                .to_str()
                .ok_or("Repository key path is not UTF-8")?
                .to_owned();
        }
        Ok(config)
    }

    /// Save configuration to repository
    pub fn save(&self, repo_path: &Path) -> Result<(), String> {
        let config_path = repo_path.join(".lit").join("encryption.toml");

        let content = toml::to_string_pretty(self)
            .map_err(|e| format!("Failed to serialize encryption config: {}", e))?;

        fs::write(&config_path, content)
            .map_err(|e| format!("Failed to write encryption config: {}", e))
    }
}

enum KeyOrigin {
    Fresh,
    Managed,
    Legacy(Option<KeyState>),
}

/// Secure encryption key with automatic zeroization
#[derive(ZeroizeOnDrop)]
#[allow(unused_assignments)]
pub struct EncryptionKey {
    key_bytes: [u8; KEY_SIZE],
    /// Salt used to derive this key (needed for saving)
    #[zeroize(skip)]
    salt: [u8; SALT_SIZE],
    #[zeroize(skip)]
    origin: KeyOrigin,
}

impl EncryptionKey {
    /// Derive key from passphrase using PBKDF2-HMAC-SHA512
    pub fn from_passphrase(passphrase: &str, salt: &[u8]) -> Result<Self, String> {
        validate_passphrase_strength(passphrase)?;
        Self::derive(passphrase, salt)
    }

    fn derive(passphrase: &str, salt: &[u8]) -> Result<Self, String> {
        if salt.len() != SALT_SIZE {
            return Err(format!(
                "Invalid salt size: expected {}, got {}",
                SALT_SIZE,
                salt.len()
            ));
        }

        let mut key_bytes = [0u8; KEY_SIZE];
        pbkdf2_hmac::<Sha512>(
            passphrase.as_bytes(),
            salt,
            PBKDF2_ITERATIONS,
            &mut key_bytes,
        );

        let mut salt_array = [0u8; SALT_SIZE];
        salt_array.copy_from_slice(salt);

        Ok(EncryptionKey {
            key_bytes,
            salt: salt_array,
            origin: KeyOrigin::Fresh,
        })
    }

    /// Generate a random salt for key derivation
    pub fn generate_salt() -> [u8; SALT_SIZE] {
        use aes_gcm::aead::rand_core::RngCore;
        let mut salt = [0u8; SALT_SIZE];
        OsRng.fill_bytes(&mut salt);
        salt
    }

    /// Authenticate a passphrase against the stored key verifier or v3 multi-recipient envelope.
    pub fn load(key_file: &Path, passphrase: &str) -> Result<Self, String> {
        Self::load_with_ttl(key_file, passphrase, DEFAULT_CACHE_TIMEOUT)
    }

    /// Authenticate a passphrase and memoize the derived DEK for at most `ttl`.
    pub fn load_with_ttl(key_file: &Path, passphrase: &str, ttl: Duration) -> Result<Self, String> {
        reject_key_symlink(key_file)?;
        let data =
            fs::read(key_file).map_err(|e| format!("Failed to read encryption key file: {e}"))?;

        if let Some(cached) = lookup_memoized_dek(key_file, &data, passphrase) {
            return Ok(cached);
        }

        if data.starts_with(KEY_ENVELOPE_MAGIC) {
            let (envelope, verifier) = parse_and_validate_envelope(&data)?;
            let state = KeyState::new(&verifier)?;
            let attempt = state.authenticate()?;
            let mut matched: Option<EncryptionKey> = None;
            for slot in &envelope.recipients {
                let salt_vec = hex::decode(&slot.salt).map_err(|_| "Invalid salt hex")?;
                let salt: [u8; SALT_SIZE] =
                    salt_vec.try_into().map_err(|_| "Invalid salt length")?;
                let nonce_vec = hex::decode(&slot.nonce).map_err(|_| "Invalid nonce hex")?;
                let nonce_bytes: [u8; NONCE_SIZE] =
                    nonce_vec.try_into().map_err(|_| "Invalid nonce length")?;
                let wrapped =
                    hex::decode(&slot.wrapped_dek).map_err(|_| "Invalid wrapped_dek hex")?;
                let mut kek = Zeroizing::new([0u8; KEY_SIZE]);
                pbkdf2_hmac::<Sha512>(passphrase.as_bytes(), &salt, slot.iterations, &mut *kek);
                let cipher = Aes256Gcm::new_from_slice(&*kek)
                    .map_err(|e| format!("Failed to create unwrap cipher: {e}"))?;
                let aad = recipient_aad(envelope.version, &verifier, &slot.id);
                #[allow(deprecated)]
                let nonce = Nonce::from_slice(&nonce_bytes);
                if let Ok(mut raw_dek) = cipher.decrypt(
                    nonce,
                    Payload {
                        msg: &wrapped,
                        aad: &aad,
                    },
                ) {
                    if raw_dek.len() == KEY_SIZE {
                        let mut key_bytes = [0u8; KEY_SIZE];
                        key_bytes.copy_from_slice(&raw_dek);
                        zeroize::Zeroize::zeroize(&mut raw_dek);
                        let candidate = EncryptionKey {
                            key_bytes,
                            salt,
                            origin: KeyOrigin::Managed,
                        };
                        if bool::from(candidate.verifier().ct_eq(&verifier)) {
                            matched = Some(candidate);
                            break;
                        }
                    }
                    zeroize::Zeroize::zeroize(&mut raw_dek);
                }
            }
            let authenticated = matched.is_some();
            attempt.finish(authenticated)?;
            let key = matched.ok_or_else(|| "Invalid passphrase".to_string())?;
            store_memoized_dek_with_ttl(key_file, &data, passphrase, &key, ttl);
            return Ok(key);
        }

        let version = *data.get(SALT_SIZE).ok_or("Invalid key file format")?;
        let salt = &data[..SALT_SIZE];
        let verifier: Option<[u8; VERIFIER_SIZE]> = match (version, data.len()) {
            (ENCRYPTION_VERSION, size) if size == SALT_SIZE + 1 => None,
            (ENCRYPTION_VERSION | MANAGED_KEY_VERSION, size)
                if size == SALT_SIZE + 1 + VERIFIER_SIZE =>
            {
                Some(
                    data[SALT_SIZE + 1..]
                        .try_into()
                        .map_err(|_| "Invalid key verifier")?,
                )
            }
            _ => return Err("Unsupported encryption key file format".into()),
        };
        let identity = verifier.unwrap_or_else(|| {
            let mut hash = Sha256::new();
            hash.update(b"lit-legacy-salt-only-v1");
            hash.update(salt);
            hash.finalize().into()
        });
        let state = KeyState::new(&identity)?;
        let attempt = state.authenticate()?;
        // Strength rules apply when choosing a new passphrase. Every guess,
        // including a weak one, goes through the same verifier and backoff.
        let mut key = Self::derive(passphrase, salt)?;
        if let Some(verifier) = verifier {
            let authenticated = bool::from(key.verifier().ct_eq(&verifier));
            attempt.finish(authenticated)?;
            if !authenticated {
                return Err("Invalid passphrase".into());
            }
            key.origin = if version == MANAGED_KEY_VERSION {
                KeyOrigin::Managed
            } else {
                KeyOrigin::Legacy(None)
            };
            store_memoized_dek_with_ttl(key_file, &data, passphrase, &key, ttl);
        } else {
            // Salt-only keys can only prove authentication by decrypting
            // ciphertext. Consume the attempt until AEAD verifies it.
            attempt.finish(false)?;
            key.origin = KeyOrigin::Legacy(Some(state));
        }
        Ok(key)
    }

    /// Add a recipient to a managed key file (seamlessly upgrading v2 to v3 envelope
    /// without re-encrypting repository data).
    pub fn add_recipient(
        key_file: &Path,
        current_passphrase: &str,
        recipient_id: &str,
        recipient_passphrase: &str,
    ) -> Result<Vec<String>, String> {
        super::signatures::validate_key_name(recipient_id)?;
        validate_passphrase_strength(recipient_passphrase)?;
        // Serialize updates across ALL repositories sharing this key file.
        let _key_file_lock = lock_key_file(key_file)?;
        reject_key_symlink(key_file)?;
        let data =
            fs::read(key_file).map_err(|e| format!("Failed to read encryption key file: {e}"))?;
        let key = Self::load(key_file, current_passphrase)?;
        if !matches!(key.origin, KeyOrigin::Managed) {
            return Err(
                "Legacy key does not support multi-recipient envelopes. Run 'lit rotate-key' first."
                    .into(),
            );
        }
        let verifier = key.verifier();
        let mut envelope = if data.starts_with(KEY_ENVELOPE_MAGIC) {
            let (env, _) = parse_and_validate_envelope(&data)?;
            env
        } else {
            // Upgrade v2 single-passphrase key into v3 multi-recipient envelope
            // wrapping the exact same DEK so verifier and nonce ledger stay intact.
            let primary_id = if recipient_id == DEFAULT_PRIMARY_RECIPIENT {
                return Err(format!(
                    "Recipient ID '{}' is reserved when upgrading a single-passphrase key",
                    DEFAULT_PRIMARY_RECIPIENT
                ));
            } else {
                DEFAULT_PRIMARY_RECIPIENT
            };
            let primary_slot =
                wrap_dek_for_recipient(&key.key_bytes, &verifier, primary_id, current_passphrase)?;
            KeyEnvelope {
                version: KEY_ENVELOPE_VERSION,
                verifier: hex::encode(verifier),
                recipients: vec![primary_slot],
            }
        };

        if envelope.recipients.iter().any(|r| r.id == recipient_id) {
            return Err(format!("Recipient '{}' already exists", recipient_id));
        }
        if envelope.recipients.len() >= MAX_RECIPIENTS {
            return Err(format!(
                "Cannot exceed maximum of {} recipients",
                MAX_RECIPIENTS
            ));
        }
        let new_slot = wrap_dek_for_recipient(
            &key.key_bytes,
            &verifier,
            recipient_id,
            recipient_passphrase,
        )?;
        envelope.recipients.push(new_slot);
        write_envelope_file(key_file, &envelope)?;
        Ok(envelope.recipients.into_iter().map(|r| r.id).collect())
    }

    /// Remove a recipient from a v3 multi-recipient key envelope.
    /// NOTE: Removing a slot alone does not invalidate prior copies of the DEK
    /// or old key files; callers should run `lit rotate-key` to replace the DEK.
    pub fn remove_recipient(
        key_file: &Path,
        current_passphrase: &str,
        recipient_id: &str,
    ) -> Result<Vec<String>, String> {
        super::signatures::validate_key_name(recipient_id)?;
        // Serialize updates across ALL repositories sharing this key file.
        let _key_file_lock = lock_key_file(key_file)?;
        reject_key_symlink(key_file)?;
        let data =
            fs::read(key_file).map_err(|e| format!("Failed to read encryption key file: {e}"))?;
        if !data.starts_with(KEY_ENVELOPE_MAGIC) {
            return Err("Key file is not a multi-recipient envelope".into());
        }
        // Require valid authentication against this key before modifying recipients.
        let _key = Self::load(key_file, current_passphrase)?;
        let (mut envelope, _) = parse_and_validate_envelope(&data)?;
        let before = envelope.recipients.len();
        envelope.recipients.retain(|r| r.id != recipient_id);
        if envelope.recipients.len() == before {
            return Err(format!("Recipient '{}' not found", recipient_id));
        }
        if envelope.recipients.is_empty() {
            return Err("Cannot remove the last remaining recipient from key envelope".into());
        }
        write_envelope_file(key_file, &envelope)?;
        Ok(envelope.recipients.into_iter().map(|r| r.id).collect())
    }

    /// List recipient IDs configured in a key file.
    pub fn list_recipients(key_file: &Path) -> Result<Vec<String>, String> {
        reject_key_symlink(key_file)?;
        let data =
            fs::read(key_file).map_err(|e| format!("Failed to read encryption key file: {e}"))?;
        if data.starts_with(KEY_ENVELOPE_MAGIC) {
            let (envelope, _) = parse_and_validate_envelope(&data)?;
            Ok(envelope.recipients.into_iter().map(|r| r.id).collect())
        } else {
            Ok(vec![DEFAULT_PRIMARY_RECIPIENT.to_string()])
        }
    }

    fn verifier(&self) -> [u8; VERIFIER_SIZE] {
        let mut hash = Sha256::new();
        hash.update(b"lit-passphrase-verification-v1");
        hash.update(self.key_bytes);
        hash.finalize().into()
    }

    /// Publish a verifier for a freshly issued key.
    pub fn save(&self, key_file_str: &str, _passphrase: &str) -> Result<(), String> {
        let expanded = shellexpand::tilde(key_file_str);
        self.write_verifier(Path::new(expanded.as_ref()), true)
            .map(|_| ())
    }

    fn write_verifier(&self, key_file: &Path, replace: bool) -> Result<bool, String> {
        // An old key has unknown lifetime usage. Rewriting the verifier
        // would falsely certify that the old key has a fresh budget.
        if !matches!(self.origin, KeyOrigin::Fresh) {
            return Err("Issue a fresh key with a new salt before saving a verifier.".into());
        }
        let verifier = self.verifier();
        KeyState::new(&verifier)?.issue()?;

        reject_key_symlink(key_file)?;
        let parent = key_file
            .parent()
            .filter(|path| !path.as_os_str().is_empty())
            .unwrap_or_else(|| Path::new("."));
        set_private_dir_mode(parent)?;
        let mut temp = tempfile::NamedTempFile::new_in(parent).map_err(|e| e.to_string())?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            temp.as_file()
                .set_permissions(fs::Permissions::from_mode(0o600))
                .map_err(|e| format!("Set key file permissions: {e}"))?;
        }
        temp.write_all(&self.salt)
            .and_then(|_| temp.write_all(&[MANAGED_KEY_VERSION]))
            .and_then(|_| temp.write_all(&verifier))
            .map_err(|e| e.to_string())?;
        temp.as_file().sync_all().map_err(|e| e.to_string())?;
        if replace {
            temp.persist(key_file)
                .map_err(|e| format!("Publish key verifier: {}", e.error))?;
        } else if let Err(error) = temp.persist_noclobber(key_file) {
            if error.error.kind() == ErrorKind::AlreadyExists {
                return Ok(false);
            }
            return Err(format!("Publish key verifier: {}", error.error));
        }
        sync_directory(parent).map_err(|e| format!("Sync encryption key directory: {e}"))?;
        invalidate_dek_cache_for_key(key_file);
        Ok(true)
    }

    /// Get raw key bytes (used internally)
    fn as_bytes(&self) -> &[u8; KEY_SIZE] {
        &self.key_bytes
    }
}

struct Budget {
    state: KeyState,
    remaining: Mutex<u64>,
}

impl Budget {
    fn consume(&self) -> Result<(), String> {
        let mut remaining = self
            .remaining
            .lock()
            .map_err(|_| "Encryption usage reservation lock poisoned")?;
        if *remaining == 0 {
            *remaining = self.state.reserve()?;
        }
        *remaining -= 1;
        Ok(())
    }
}

/// Encryption engine using AES-256-GCM.
pub struct EncryptionEngine {
    cipher: Aes256Gcm,
    budget: Option<Budget>,
    legacy_attempt: Mutex<Option<KeyState>>,
}

impl EncryptionEngine {
    /// Create a new encryption engine with the supplied key.
    pub fn new(key: &EncryptionKey) -> Result<Self, String> {
        let cipher = Aes256Gcm::new_from_slice(key.as_bytes())
            .map_err(|e| format!("Failed to create cipher: {e}"))?;
        let (budget, legacy_attempt) = match &key.origin {
            KeyOrigin::Fresh | KeyOrigin::Managed => {
                let state = KeyState::new(&key.verifier())?;
                if matches!(key.origin, KeyOrigin::Fresh) {
                    state.issue()?;
                }
                (
                    Some(Budget {
                        state,
                        remaining: Mutex::new(0),
                    }),
                    None,
                )
            }
            KeyOrigin::Legacy(attempt) => (None, attempt.clone()),
        };
        Ok(Self {
            cipher,
            budget,
            legacy_attempt: Mutex::new(legacy_attempt),
        })
    }

    /// Encrypt data with authenticated encryption (AES-256-GCM)
    ///
    /// Format: [version: 1 byte][nonce: 12 bytes][ciphertext + auth tag]
    /// Uses a fresh 96-bit OS-random nonce for each invocation.
    #[allow(deprecated)]
    pub fn encrypt(&self, plaintext: &[u8]) -> Result<Vec<u8>, String> {
        self.budget
            .as_ref()
            .ok_or("Legacy key has no lifetime usage ledger. Run 'lit rotate-key' before writing.")?
            .consume()?;

        use aes_gcm::aead::rand_core::RngCore;
        let mut nonce_bytes = [0u8; NONCE_SIZE];
        OsRng
            .try_fill_bytes(&mut nonce_bytes)
            .map_err(|e| format!("Could not generate encryption nonce: {e}"))?;
        let nonce = Nonce::from_slice(&nonce_bytes);

        // Encrypt with authenticated encryption
        let ciphertext = self
            .cipher
            .encrypt(nonce, plaintext)
            .map_err(|e| format!("Encryption failed: {}", e))?;

        // Build output: version + nonce + ciphertext
        let mut output = Vec::with_capacity(1 + NONCE_SIZE + ciphertext.len());
        output.push(ENCRYPTION_VERSION);
        output.extend_from_slice(&nonce_bytes);
        output.extend_from_slice(&ciphertext);

        Ok(output)
    }

    /// Encrypt data with authenticated encryption and domain-separated AAD (v2 format).
    ///
    /// Format: `[version=2: 1 byte][nonce: 12 bytes][ciphertext + auth tag]`
    #[allow(deprecated)]
    pub fn encrypt_with_aad(&self, plaintext: &[u8], aad: &[u8]) -> Result<Vec<u8>, String> {
        self.budget
            .as_ref()
            .ok_or("Legacy key has no lifetime usage ledger. Run 'lit rotate-key' before writing.")?
            .consume()?;

        use aes_gcm::aead::rand_core::RngCore;
        let mut nonce_bytes = [0u8; NONCE_SIZE];
        OsRng
            .try_fill_bytes(&mut nonce_bytes)
            .map_err(|e| format!("Could not generate encryption nonce: {e}"))?;
        let nonce = Nonce::from_slice(&nonce_bytes);
        let ciphertext = self
            .cipher
            .encrypt(
                nonce,
                Payload {
                    msg: plaintext,
                    aad,
                },
            )
            .map_err(|e| format!("Encryption failed: {}", e))?;

        let mut output = Vec::with_capacity(1 + NONCE_SIZE + ciphertext.len());
        output.push(ENCRYPTION_VERSION_V2);
        output.extend_from_slice(&nonce_bytes);
        output.extend_from_slice(&ciphertext);
        Ok(output)
    }

    /// Decrypt data with authentication verification (accepts v1 without AAD and v2 with `aad`).
    #[allow(deprecated)]
    pub fn decrypt_with_aad(&self, encrypted: &[u8], aad: &[u8]) -> Result<Vec<u8>, String> {
        if encrypted.len() < 1 + NONCE_SIZE {
            return Err("Invalid encrypted data: too short".to_string());
        }
        let version = encrypted[0];
        let nonce = Nonce::from_slice(&encrypted[1..1 + NONCE_SIZE]);
        let ciphertext = &encrypted[1 + NONCE_SIZE..];
        let plaintext = match version {
            ENCRYPTION_VERSION_V2 => self
                .cipher
                .decrypt(
                    nonce,
                    Payload {
                        msg: ciphertext,
                        aad,
                    },
                )
                .map_err(|e| format!("Decryption failed (possible tampering): {}", e))?,
            ENCRYPTION_VERSION => self
                .cipher
                .decrypt(nonce, ciphertext)
                .map_err(|e| format!("Decryption failed (possible tampering): {}", e))?,
            other => return Err(format!("Unsupported encryption version: {other}")),
        };
        let mut legacy = self
            .legacy_attempt
            .lock()
            .map_err(|_| "Legacy authentication lock poisoned")?;
        if let Some(attempt) = legacy.as_ref() {
            attempt.clear_attempts()?;
            *legacy = None;
        }
        Ok(plaintext)
    }

    /// Decrypt data with authentication verification
    #[allow(deprecated)]
    pub fn decrypt(&self, encrypted: &[u8]) -> Result<Vec<u8>, String> {
        if encrypted.len() < 1 + NONCE_SIZE {
            return Err("Invalid encrypted data: too short".to_string());
        }

        // Extract version
        let version = encrypted[0];
        if version != ENCRYPTION_VERSION {
            return Err(format!("Unsupported encryption version: {}", version));
        }

        // Extract nonce
        let nonce_bytes = &encrypted[1..1 + NONCE_SIZE];
        let nonce = Nonce::from_slice(nonce_bytes);

        // Extract ciphertext
        let ciphertext = &encrypted[1 + NONCE_SIZE..];

        // Decrypt and verify authentication tag
        let plaintext = self
            .cipher
            .decrypt(nonce, ciphertext)
            .map_err(|e| format!("Decryption failed (possible tampering): {}", e))?;

        let mut legacy = self
            .legacy_attempt
            .lock()
            .map_err(|_| "Legacy authentication lock poisoned")?;
        if let Some(attempt) = legacy.as_ref() {
            attempt.clear_attempts()?;
            *legacy = None;
        }
        Ok(plaintext)
    }
}

/// Passphrase cache operations
impl CachedPassphrase {
    /// Check if cached passphrase is still valid
    fn is_valid(&self) -> bool {
        SystemTime::now() < self.expires_at
    }
}

/// Store passphrase in cache with timeout
/// SECURITY: Passphrase stored in Zeroizing wrapper for automatic memory clearing
pub fn cache_passphrase(repo_path: &str, passphrase: String, timeout: Option<Duration>) {
    let timeout = timeout.unwrap_or(DEFAULT_CACHE_TIMEOUT);
    let expires_at = SystemTime::now() + timeout;

    if let Ok(mut cache) = PASSPHRASE_CACHE.lock() {
        cache.insert(
            repo_path.to_string(),
            CachedPassphrase {
                passphrase: Zeroizing::new(passphrase),
                expires_at,
            },
        );
    }
}

/// Retrieve cached passphrase if valid
/// SECURITY: Returns clone of Zeroizing-wrapped passphrase
pub fn get_cached_passphrase(repo_path: &str) -> Option<Zeroizing<String>> {
    if let Ok(mut cache) = PASSPHRASE_CACHE.lock() {
        if let Some(entry) = cache.get(repo_path) {
            if entry.is_valid() {
                return Some(entry.passphrase.clone());
            } else {
                // Remove expired entry (passphrase auto-zeroized on drop)
                cache.remove(repo_path);
            }
        }
    }
    None
}

/// Clear all cached passphrases and memoized DEKs
pub fn clear_passphrase_cache() {
    if let Ok(mut cache) = PASSPHRASE_CACHE.lock() {
        cache.clear();
    }
    clear_dek_cache();
}

/// Clear cached passphrase for specific repository (and flush memoized DEKs).
pub fn clear_cached_passphrase(repo_path: &str) {
    if let Ok(mut cache) = PASSPHRASE_CACHE.lock() {
        cache.remove(repo_path);
    }
    clear_dek_cache();
}

/// Get passphrase from non-interactive sources
///
/// Priority: LIT_PASSPHRASE env var > LIT_PASSPHRASE_FILE env var > cache
/// Returns None if no non-interactive source is available.
/// SECURITY: Returns Zeroizing<String> to ensure passphrase is cleared from memory.
pub(crate) fn get_passphrase_non_interactive(
    repo_path: &str,
    config: &EncryptionConfig,
) -> Option<Zeroizing<String>> {
    // 1. Check in-process CLI --passphrase override
    if let Some(pass) = get_cli_passphrase() {
        if !pass.is_empty() {
            return Some(pass);
        }
    }

    // 2. Check LIT_PASSPHRASE env var
    if let Ok(pass) = std::env::var("LIT_PASSPHRASE") {
        if !pass.is_empty() {
            return Some(Zeroizing::new(pass));
        }
    }

    // 3. Check in-process CLI --passphrase-file override
    if let Some(path) = get_cli_passphrase_file() {
        if let Ok(pass) = read_passphrase_file(Path::new(&path), "passphrase file") {
            if !pass.is_empty() {
                return Some(pass);
            }
        }
    }

    // 4. Check LIT_PASSPHRASE_FILE env var
    if let Ok(path) = std::env::var("LIT_PASSPHRASE_FILE") {
        if let Ok(pass) = read_passphrase_file(Path::new(&path), "LIT_PASSPHRASE_FILE") {
            if !pass.is_empty() {
                return Some(pass);
            }
        }
    }

    // 5. Check cache
    if config.cache_timeout_secs > 0 {
        if let Some(cached) = get_cached_passphrase(repo_path) {
            return Some(cached);
        }
    }

    None
}

/// Prompt user for passphrase securely via CLI
///
/// Priority: LIT_PASSPHRASE env > LIT_PASSPHRASE_FILE > cache > interactive prompt.
/// In non-interactive mode (default for agents), returns error if no passphrase
/// is available from env/file/cache.
pub fn prompt_for_passphrase(
    repo_path: &str,
    config: &EncryptionConfig,
    prompt_text: &str,
) -> Result<Zeroizing<String>, String> {
    // Try non-interactive sources first (propagate fatal file-read errors if configured).
    if let Some(path) = get_cli_passphrase_file() {
        let pass = read_passphrase_file(Path::new(&path), "passphrase file")?;
        if !pass.is_empty() {
            return Ok(pass);
        }
    }
    if let Ok(path) = std::env::var("LIT_PASSPHRASE_FILE") {
        if get_cli_passphrase().is_none()
            && std::env::var("LIT_PASSPHRASE")
                .ok()
                .is_none_or(|p| p.is_empty())
        {
            let pass = read_passphrase_file(Path::new(&path), "LIT_PASSPHRASE_FILE")?;
            if !pass.is_empty() {
                return Ok(pass);
            }
        }
    }
    if let Some(pass) = get_passphrase_non_interactive(repo_path, config) {
        return Ok(pass);
    }

    // Fall back to interactive prompt
    rpassword::prompt_password(prompt_text)
        .map(Zeroizing::new)
        .map_err(|e| format!("Failed to read passphrase: {}", e))
}

/// Minimum passphrase length (NIST SP 800-63B recommendation for high security)
const MIN_PASSPHRASE_LENGTH: usize = 16;

/// Validate passphrase strength
///
/// Requirements:
/// - Minimum 16 characters (NIST SP 800-63B)
/// - At least 3 of: uppercase, lowercase, digits, special characters
pub(crate) fn validate_passphrase_strength(passphrase: &str) -> Result<(), String> {
    if passphrase.len() < MIN_PASSPHRASE_LENGTH {
        return Err(format!(
            "Passphrase must be at least {} characters (recommended: 20+)",
            MIN_PASSPHRASE_LENGTH
        ));
    }

    // Check complexity
    let has_upper = passphrase.chars().any(|c| c.is_uppercase());
    let has_lower = passphrase.chars().any(|c| c.is_lowercase());
    let has_digit = passphrase.chars().any(|c| c.is_numeric());
    let has_special = passphrase.chars().any(|c| !c.is_alphanumeric());

    let complexity_count = [has_upper, has_lower, has_digit, has_special]
        .iter()
        .filter(|&&x| x)
        .count();

    if complexity_count < 3 {
        return Err(
            "Passphrase must include at least 3 of: uppercase, lowercase, digits, special characters"
                .to_string(),
        );
    }

    Ok(())
}

/// Prompt for passphrase confirmation (for new passphrases)
///
/// Priority: LIT_PASSPHRASE env > LIT_PASSPHRASE_FILE > interactive prompt (with confirmation).
pub fn prompt_for_passphrase_confirmation(prompt_text: &str) -> Result<Zeroizing<String>, String> {
    // Check in-process CLI --passphrase override
    if let Some(pass) = get_cli_passphrase() {
        if !pass.is_empty() {
            validate_passphrase_strength(&pass)?;
            return Ok(pass);
        }
    }

    // Check LIT_PASSPHRASE env var (wrap immediately so rejected values are zeroized on drop)
    if let Ok(raw) = std::env::var("LIT_PASSPHRASE") {
        let pass = Zeroizing::new(raw);
        if !pass.is_empty() {
            validate_passphrase_strength(&pass)?;
            return Ok(pass);
        }
    }

    // Check in-process CLI --passphrase-file override
    if let Some(path) = get_cli_passphrase_file() {
        let pass = read_passphrase_file(Path::new(&path), "passphrase file")?;
        if !pass.is_empty() {
            validate_passphrase_strength(&pass)?;
            return Ok(pass);
        }
    }

    // Check LIT_PASSPHRASE_FILE env var
    if let Ok(path) = std::env::var("LIT_PASSPHRASE_FILE") {
        let pass = read_passphrase_file(Path::new(&path), "LIT_PASSPHRASE_FILE")?;
        if !pass.is_empty() {
            validate_passphrase_strength(&pass)?;
            return Ok(pass);
        }
    }

    // Interactive prompt with confirmation
    let pass1 = Zeroizing::new(
        rpassword::prompt_password(prompt_text)
            .map_err(|e| format!("Failed to read passphrase: {}", e))?,
    );

    let pass2 = Zeroizing::new(
        rpassword::prompt_password("Confirm passphrase: ")
            .map_err(|e| format!("Failed to read passphrase confirmation: {}", e))?,
    );

    if *pass1 != *pass2 {
        return Err("Passphrases do not match".to_string());
    }

    validate_passphrase_strength(&pass1)?;

    Ok(pass1)
}

pub(crate) fn prompt_for_new_passphrase() -> Result<Zeroizing<String>, String> {
    if let Some(path) = std::env::var_os("LIT_NEW_PASSPHRASE_FILE") {
        let passphrase = read_passphrase_file(Path::new(&path), "new passphrase file")?;
        validate_passphrase_strength(&passphrase)?;
        return Ok(passphrase);
    }
    let first = Zeroizing::new(
        rpassword::prompt_password("Enter new passphrase: ")
            .map_err(|e| format!("Failed to read new passphrase: {e}"))?,
    );
    let confirmation = Zeroizing::new(
        rpassword::prompt_password("Confirm new passphrase: ")
            .map_err(|e| format!("Failed to read passphrase confirmation: {e}"))?,
    );
    if *first != *confirmation {
        return Err("Passphrases do not match".into());
    }
    validate_passphrase_strength(&first)?;
    Ok(first)
}

pub(crate) const ROTATION_DIR: &str = ".lit/key-rotation";

pub(crate) fn require_rotation_complete(repo: &Path) -> Result<(), String> {
    match repo.join(ROTATION_DIR).symlink_metadata() {
        Ok(_) => Err(
            "Key rotation is in progress. Run 'lit rotate-key' with the new passphrase to resume."
                .into(),
        ),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(e) => Err(format!("Cannot inspect key rotation state: {e}")),
    }
}

/// Serialize rotation against object writes that originate outside the CLI
/// write guard, such as objects arriving through a transport.
pub(crate) fn lock_key_writes(repo: &Path, exclusive: bool) -> std::io::Result<fs::File> {
    let lit_dir = repo.join(".lit");
    if lit_dir.symlink_metadata()?.file_type().is_symlink() {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "Refusing symlink at .lit metadata directory",
        ));
    }
    let guard_path = lit_dir.join("encryption.guard");
    if let Ok(meta) = guard_path.symlink_metadata() {
        if !meta.is_file() {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "Encryption guard path must be a regular file",
            ));
        }
    }
    let mut opts = fs::OpenOptions::new();
    opts.read(true).write(true).create(true).truncate(false);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.custom_flags(libc::O_NOFOLLOW);
        opts.mode(0o600);
    }
    let file = opts.open(&guard_path)?;
    if exclusive {
        file.lock()?;
    } else {
        file.lock_shared()?;
    }
    Ok(file)
}

pub(crate) fn repository_is_pristine(repo: &Path) -> Result<bool, String> {
    let metadata = repo.join(".lit");
    for directory in ["objects", "refs", "packs"] {
        let directory = metadata.join(directory);
        if !directory.try_exists().map_err(|e| e.to_string())? {
            continue;
        }
        for entry in walkdir::WalkDir::new(directory) {
            if entry.map_err(|e| e.to_string())?.file_type().is_file() {
                return Ok(false);
            }
        }
    }
    match fs::read(metadata.join("index")) {
        Ok(index) => Ok(index == b"{\n  \"entries\": {}\n}"),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(true),
        Err(e) => Err(format!("Cannot inspect initial index: {e}")),
    }
}

/// Encryption manager for repository
pub struct EncryptionManager {
    config: EncryptionConfig,
    engine: Option<EncryptionEngine>,
    repo_path: Option<String>,
}

impl EncryptionManager {
    #[cfg(any(target_os = "linux", target_os = "macos"))]
    pub(crate) fn has_legacy_key(&self) -> bool {
        self.engine
            .as_ref()
            .is_some_and(|engine| engine.budget.is_none())
    }

    /// Create new encryption manager
    pub fn new(config: EncryptionConfig) -> Self {
        EncryptionManager {
            config,
            engine: None,
            repo_path: None,
        }
    }

    pub(crate) fn for_repository(
        repo: &Path,
        passphrase: Option<&str>,
        create_key: bool,
    ) -> Result<Self, String> {
        require_rotation_complete(repo)?;
        let config = EncryptionConfig::load(repo)?;
        if !config.enabled {
            return Ok(Self::new(config));
        }
        let passphrase = passphrase
            .map(|pass| Zeroizing::new(pass.to_owned()))
            .or_else(|| get_passphrase_non_interactive(repo.to_str()?, &config))
            .ok_or("Passphrase required for this repository (use --passphrase-file)")?;
        let expanded = shellexpand::tilde(&config.key_file);
        let key_exists = Path::new(expanded.as_ref())
            .try_exists()
            .map_err(|e| e.to_string())?;
        if create_key && !key_exists {
            if !repository_is_pristine(repo)? {
                return Err("Encryption key file is missing for an existing repository. Restore it from backup.".into());
            }
            let mut manager = Self::new(config);
            manager.initialize(&passphrase)?;
            Ok(manager)
        } else {
            Self::open_existing(config, &passphrase)
        }
    }

    pub(crate) fn open_existing(
        config: EncryptionConfig,
        passphrase: &str,
    ) -> Result<Self, String> {
        let path = shellexpand::tilde(&config.key_file);
        let ttl = Duration::from_secs(config.cache_timeout_secs);
        let key = EncryptionKey::load_with_ttl(Path::new(path.as_ref()), passphrase, ttl)?;
        Self::from_key(config, &key)
    }

    pub(crate) fn from_key(config: EncryptionConfig, key: &EncryptionKey) -> Result<Self, String> {
        let mut manager = Self::new(config);
        manager.engine = Some(EncryptionEngine::new(key)?);
        Ok(manager)
    }

    pub(crate) fn matches_config(&self, config: &EncryptionConfig) -> bool {
        self.config.enabled == config.enabled
            && (!config.enabled || self.config.key_file == config.key_file)
    }

    /// Initialize encryption with passphrase
    pub fn initialize(&mut self, passphrase: &str) -> Result<(), String> {
        if !self.config.enabled {
            return Ok(());
        }

        let expanded = shellexpand::tilde(&self.config.key_file);
        let key_file = Path::new(expanded.as_ref());

        // Load or create encryption key
        let ttl = Duration::from_secs(self.config.cache_timeout_secs);
        let key = if key_file.exists() {
            EncryptionKey::load_with_ttl(key_file, passphrase, ttl)?
        } else {
            let key = EncryptionKey::from_passphrase(passphrase, &EncryptionKey::generate_salt())?;
            if key.write_verifier(key_file, false)? {
                key
            } else {
                // Another repository sharing this key path initialized it first.
                EncryptionKey::load_with_ttl(key_file, passphrase, ttl)?
            }
        };

        // Create encryption engine
        self.engine = Some(EncryptionEngine::new(&key)?);

        Ok(())
    }

    /// Initialize encryption with passphrase caching support
    pub fn initialize_with_cache(
        &mut self,
        repo_path: &str,
        passphrase: Option<&str>,
    ) -> Result<(), String> {
        if !self.config.enabled {
            return Ok(());
        }

        self.repo_path = Some(repo_path.to_string());

        // Try to get cached passphrase first
        let actual_passphrase: Zeroizing<String> = if let Some(pass) = passphrase {
            Zeroizing::new(pass.to_string())
        } else if let Some(cached) = get_cached_passphrase(repo_path) {
            cached
        } else {
            return Err("No passphrase provided and no valid cached passphrase found".to_string());
        };

        // Initialize encryption
        self.initialize(&actual_passphrase)?;

        // Cache the passphrase if caching is enabled
        if self.config.cache_timeout_secs > 0 {
            let timeout = Duration::from_secs(self.config.cache_timeout_secs);
            cache_passphrase(repo_path, (*actual_passphrase).clone(), Some(timeout));
        }

        Ok(())
    }

    /// Encrypt data if encryption is enabled
    pub fn encrypt(&self, plaintext: &[u8]) -> Result<Vec<u8>, String> {
        if !self.config.enabled {
            return Ok(plaintext.to_vec());
        }

        match &self.engine {
            Some(engine) => engine.encrypt(plaintext),
            None => Err(
                "Encryption not initialized. Call initialize() with passphrase first.".to_string(),
            ),
        }
    }

    /// Decrypt data if encryption is enabled
    pub fn decrypt(&self, encrypted: &[u8]) -> Result<Vec<u8>, String> {
        if !self.config.enabled {
            return Ok(encrypted.to_vec());
        }

        match &self.engine {
            Some(engine) => engine.decrypt(encrypted),
            None => Err(
                "Encryption not initialized. Call initialize() with passphrase first.".to_string(),
            ),
        }
    }

    /// Encrypt data with domain-separated AAD (v2 format) if encryption is enabled.
    pub fn encrypt_with_aad(&self, plaintext: &[u8], aad: &[u8]) -> Result<Vec<u8>, String> {
        if !self.config.enabled {
            return Ok(plaintext.to_vec());
        }

        match &self.engine {
            Some(engine) => engine.encrypt_with_aad(plaintext, aad),
            None => Err(
                "Encryption not initialized. Call initialize() with passphrase first.".to_string(),
            ),
        }
    }

    /// Decrypt data with domain-separated AAD (accepting v1 without AAD and v2 with `aad`).
    pub fn decrypt_with_aad(&self, encrypted: &[u8], aad: &[u8]) -> Result<Vec<u8>, String> {
        if !self.config.enabled {
            return Ok(encrypted.to_vec());
        }

        match &self.engine {
            Some(engine) => engine.decrypt_with_aad(encrypted, aad),
            None => Err(
                "Encryption not initialized. Call initialize() with passphrase first.".to_string(),
            ),
        }
    }

    /// Check if encryption is enabled
    pub fn is_enabled(&self) -> bool {
        self.config.enabled
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_key_derivation() {
        let passphrase = "test-passphrase-12345-A1!";
        let salt = EncryptionKey::generate_salt();

        let key1 = EncryptionKey::from_passphrase(passphrase, &salt).unwrap();
        let key2 = EncryptionKey::from_passphrase(passphrase, &salt).unwrap();

        // Same passphrase and salt should produce same key
        assert_eq!(key1.as_bytes(), key2.as_bytes());
    }

    #[test]
    fn test_encryption_decryption() {
        let passphrase = "test-secure-passphrase-A1!";
        let salt = EncryptionKey::generate_salt();
        let key = EncryptionKey::from_passphrase(passphrase, &salt).unwrap();

        let engine = EncryptionEngine::new(&key).unwrap();

        let plaintext = b"Hello, this is secret data!";

        // Encrypt
        let encrypted = engine.encrypt(plaintext).unwrap();

        // Verify encrypted data is different
        assert_ne!(encrypted.as_slice(), plaintext);

        // Decrypt
        let decrypted = engine.decrypt(&encrypted).unwrap();

        // Verify original data restored
        assert_eq!(decrypted.as_slice(), plaintext);
    }

    #[test]
    fn test_encryption_nonce_randomness() {
        let passphrase = "test-passphrase-A1!";
        let salt = EncryptionKey::generate_salt();
        let key = EncryptionKey::from_passphrase(passphrase, &salt).unwrap();

        let engine = EncryptionEngine::new(&key).unwrap();

        let plaintext = b"Same data";

        // Encrypt same data twice
        let encrypted1 = engine.encrypt(plaintext).unwrap();
        let encrypted2 = engine.encrypt(plaintext).unwrap();

        // Should produce different ciphertexts (different nonces)
        assert_ne!(encrypted1, encrypted2);

        // But both should decrypt to same plaintext
        assert_eq!(engine.decrypt(&encrypted1).unwrap(), plaintext);
        assert_eq!(engine.decrypt(&encrypted2).unwrap(), plaintext);
    }

    #[test]
    fn test_tampering_detection() {
        let passphrase = "test-passphrase-A1!";
        let salt = EncryptionKey::generate_salt();
        let key = EncryptionKey::from_passphrase(passphrase, &salt).unwrap();

        let engine = EncryptionEngine::new(&key).unwrap();

        let plaintext = b"Secret data";
        let mut encrypted = engine.encrypt(plaintext).unwrap();

        // Tamper with ciphertext
        let len = encrypted.len();
        encrypted[len - 1] ^= 0x01;

        // Decryption should fail due to authentication tag mismatch
        assert!(engine.decrypt(&encrypted).is_err());
    }

    #[test]
    fn test_encryption_manager_disabled() {
        let config = EncryptionConfig {
            enabled: false,
            ..Default::default()
        };

        let manager = EncryptionManager::new(config);

        let data = b"Some data";

        // When disabled, should return data as-is
        assert_eq!(manager.encrypt(data).unwrap(), data);
        assert_eq!(manager.decrypt(data).unwrap(), data);
    }

    #[test]
    fn test_passphrase_caching() {
        let repo_path = "/tmp/test-repo";
        let passphrase = "cache-test-passphrase".to_string();

        // Clear cache first
        clear_passphrase_cache();

        // Should return None when not cached
        assert!(get_cached_passphrase(repo_path).is_none());

        // Cache passphrase with 5 second timeout
        cache_passphrase(repo_path, passphrase.clone(), Some(Duration::from_secs(5)));

        // Should retrieve cached passphrase
        assert_eq!(&*get_cached_passphrase(repo_path).unwrap(), &passphrase);

        // Clear specific entry
        clear_cached_passphrase(repo_path);
        assert!(get_cached_passphrase(repo_path).is_none());
    }

    #[test]
    fn test_passphrase_cache_expiration() {
        let repo_path = "/tmp/test-repo-expire";
        let passphrase = "expire-test".to_string();

        clear_passphrase_cache();

        // Cache with short timeout
        cache_passphrase(
            repo_path,
            passphrase.clone(),
            Some(Duration::from_millis(500)),
        );

        // Immediately should be available
        assert_eq!(&*get_cached_passphrase(repo_path).unwrap(), &passphrase);

        // Wait for expiration
        std::thread::sleep(Duration::from_millis(1000));

        // Should be expired and removed
        assert!(get_cached_passphrase(repo_path).is_none());
    }

    #[test]
    fn test_passphrase_cache_multiple_repos() {
        let repo1 = "/tmp/multi-cache-repo1";
        let repo2 = "/tmp/multi-cache-repo2";
        let pass1 = "password1".to_string();
        let pass2 = "password2".to_string();

        clear_passphrase_cache();

        // Cache different passphrases for different repos
        cache_passphrase(repo1, pass1.clone(), Some(Duration::from_secs(60)));
        cache_passphrase(repo2, pass2.clone(), Some(Duration::from_secs(60)));

        // Should retrieve correct passphrase for each repo
        assert_eq!(&*get_cached_passphrase(repo1).unwrap(), &pass1);
        assert_eq!(&*get_cached_passphrase(repo2).unwrap(), &pass2);
    }

    #[test]
    fn test_encryption_manager_with_cache() {
        let repo = tempfile::tempdir().unwrap();
        let repo_str = repo.path().to_str().unwrap();
        let config = EncryptionConfig {
            enabled: true,
            key_file: repo.path().join("key").to_str().unwrap().to_owned(),
            cache_timeout_secs: 300,
            ..Default::default()
        };

        let mut manager = EncryptionManager::new(config);
        let passphrase = "test-cache-manager-pass-A1!";

        // Initialize with cache
        manager
            .initialize_with_cache(repo_str, Some(passphrase))
            .unwrap();

        // Passphrase should be cached
        assert_eq!(&*get_cached_passphrase(repo_str).unwrap(), passphrase);

        // Should be able to initialize again without providing passphrase
        let mut manager2 = EncryptionManager::new(manager.config.clone());
        manager2.initialize_with_cache(repo_str, None).unwrap();

        // Clear cache for cleanup
        PASSPHRASE_CACHE.lock().unwrap().remove(repo_str);
    }

    #[cfg(unix)]
    fn worker(home: &Path, action: &str, test: &str) -> std::process::Command {
        let mut command = std::process::Command::new(std::env::current_exe().unwrap());
        command
            .args(["--exact", test, "--nocapture"])
            .current_dir(home)
            .env("HOME", home)
            .env("LIT_CRYPTO_TEST_ACTION", action);
        command
    }

    #[cfg(unix)]
    #[test]
    fn test_rate_limiting() {
        use serde_json::json;
        const TEST: &str = "crypto::encryption::tests::test_rate_limiting";
        const PASS: &str = "Fixture-password-A1!";

        if let Ok(action) = std::env::var("LIT_CRYPTO_TEST_ACTION") {
            let key = Path::new("key");
            match action.as_str() {
                "prepare" => {
                    EncryptionKey::from_passphrase(PASS, &EncryptionKey::generate_salt())
                        .unwrap()
                        .save("key", PASS)
                        .unwrap();
                    fs::copy(key, "alias").unwrap();
                }
                "fail" => {
                    assert_eq!(
                        EncryptionKey::load(key, "short").err().unwrap(),
                        "Invalid passphrase"
                    );
                }
                "blocked" => {
                    let error = EncryptionKey::load(Path::new("alias"), "test-bypass")
                        .err()
                        .unwrap();
                    assert!(error.contains("Passphrase rate limit:"), "{error}");
                }
                "recover" => {
                    EncryptionKey::load(Path::new("alias"), PASS).unwrap();
                }
                _ => panic!("unexpected passphrase test worker"),
            }
            return;
        }

        let home = tempfile::tempdir().unwrap();
        let run = |action| {
            assert!(worker(home.path(), action, TEST)
                .status()
                .unwrap()
                .success())
        };
        run("prepare");
        run("fail");
        let key = fs::read(home.path().join("key")).unwrap();
        let identity = hex::encode(&key[SALT_SIZE + 1..]);
        let attempts = home
            .path()
            .join(".lit/key-state")
            .join(format!("{identity}.attempts"));
        let snapshot =
            || serde_json::from_slice::<serde_json::Value>(&fs::read(&attempts).unwrap()).unwrap();
        let initial = snapshot();
        assert_eq!(initial["pending"], false);
        assert_eq!(initial["failures"], 1);
        assert!(initial["retry_at"].as_u64().unwrap() > 0);
        // Widen the deadline in this disposable fixture to avoid depending on
        // process scheduling. The policy unit test checks the exact durations.
        let mut extended = initial;
        extended["retry_at"] = json!(u64::MAX - 1);
        fs::write(&attempts, serde_json::to_vec(&extended).unwrap()).unwrap();
        run("blocked");
        assert_eq!(snapshot(), extended);

        // A killed verifier left its reserved attempt pending.
        fs::write(&attempts, br#"{"failures":1,"retry_at":0,"pending":true}"#).unwrap();
        run("blocked");
        assert_eq!(snapshot()["pending"], false);
        assert!(snapshot()["retry_at"].as_u64().unwrap() > 0);

        fs::write(&attempts, br#"{"failures":1,"retry_at":0,"pending":false}"#).unwrap();
        run("recover");
        assert_eq!(
            snapshot(),
            json!({"failures":0,"retry_at":0,"pending":false})
        );
    }

    #[cfg(unix)]
    #[test]
    fn test_encryption_budget_across_processes() {
        use super::super::key_state::MAX_ENCRYPTIONS_PER_KEY;
        use serde_json::json;
        const TEST: &str = "crypto::encryption::tests::test_encryption_budget_across_processes";
        // A fixed test-only AES key avoids repeatedly deriving the same key in
        // children. Each worker still goes through the actual encrypt method.
        let mut key = EncryptionKey {
            key_bytes: [0x5a; KEY_SIZE],
            salt: [0x7b; SALT_SIZE],
            origin: KeyOrigin::Managed,
        };
        if let Ok(action) = std::env::var("LIT_CRYPTO_TEST_ACTION") {
            if action == "legacy" {
                key.origin = KeyOrigin::Legacy(None);
            }
            let engine = EncryptionEngine::new(&key).unwrap();
            match action.as_str() {
                "compete" => match engine.encrypt(b"reserved encryption") {
                    Ok(content) => fs::write("ciphertext", content).unwrap(),
                    Err(error) => {
                        assert!(error.contains("Encryption limit reached"), "{error}");
                        std::process::exit(2);
                    }
                },
                "crash" => {
                    fs::write(
                        "ciphertext",
                        engine.encrypt(b"reserved encryption").unwrap(),
                    )
                    .unwrap();
                    fs::write("ready", "").unwrap();
                    loop {
                        std::thread::park();
                    }
                }
                "missing" | "legacy" => {
                    let previous = fs::read("ciphertext").unwrap();
                    assert_eq!(engine.decrypt(&previous).unwrap(), b"reserved encryption");
                    let error = engine.encrypt(b"must not write").unwrap_err();
                    assert!(error.contains("ledger"), "{error}");
                }
                _ => panic!("unexpected budget test worker"),
            }
            return;
        }

        let home = tempfile::tempdir().unwrap();
        let state = home.path().join(".lit/key-state");
        fs::create_dir_all(&state).unwrap();
        let usage = state.join(format!("{}.usage", hex::encode(key.verifier())));
        let seed = |reserved| {
            fs::write(
                &usage,
                serde_json::to_vec(&json!({
                    "version": 1, "reserved": reserved
                }))
                .unwrap(),
            )
            .unwrap()
        };
        seed(MAX_ENCRYPTIONS_PER_KEY - 1);
        let mut first = worker(home.path(), "compete", TEST).spawn().unwrap();
        let mut second = worker(home.path(), "compete", TEST).spawn().unwrap();
        let (first, second) = (first.wait().unwrap(), second.wait().unwrap());
        assert_ne!(
            first.success(),
            second.success(),
            "only one process may use the last encryption"
        );
        assert_eq!(first.code().unwrap() + second.code().unwrap(), 2);
        assert!(worker(home.path(), "legacy", TEST)
            .status()
            .unwrap()
            .success());

        // An interrupted process must not refund its unused reservation.
        seed(MAX_ENCRYPTIONS_PER_KEY - 2);
        let mut crash = worker(home.path(), "crash", TEST).spawn().unwrap();
        let deadline = std::time::Instant::now() + Duration::from_secs(10);
        while !home.path().join("ready").is_file() && std::time::Instant::now() < deadline {
            if crash.try_wait().unwrap().is_some() {
                break;
            }
            std::thread::sleep(Duration::from_millis(10));
        }
        let reached = home.path().join("ready").is_file();
        let _ = crash.kill();
        assert!(!crash.wait().unwrap().success());
        assert!(reached, "process never reserved budget");
        assert_eq!(
            worker(home.path(), "compete", TEST)
                .status()
                .unwrap()
                .code(),
            Some(2)
        );
        fs::remove_file(&usage).unwrap();
        assert!(worker(home.path(), "missing", TEST)
            .status()
            .unwrap()
            .success());
    }
}
