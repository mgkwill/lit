//! Post-quantum digital signatures using NIST ML-DSA-87 (FIPS 204),
//! encrypted local signing key management, and operator-controlled trust store.
//!
//! Backend note: `Cargo.toml` retains the portable `pqcrypto-mldsa` backend with
//! default AVX2 SIMD features disabled to avoid `RUSTSEC-2026-0586` until a
//! maintained replacement is qualified offline. All signing operations flow
//! through [`SigningBackend`] so the backend can be swapped cleanly.

use aes_gcm::{
    aead::{Aead, KeyInit, OsRng, Payload},
    Aes256Gcm, Nonce,
};
use pbkdf2::pbkdf2_hmac;
use pqcrypto_mldsa::mldsa87;
use pqcrypto_traits::sign::{DetachedSignature as _, PublicKey as _, SecretKey as _};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256, Sha512};
use std::collections::BTreeMap;
use std::fs;
use std::io::{self, Write};
use std::path::{Component, Path, PathBuf};
use subtle::ConstantTimeEq;
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

/// Canonical algorithm identifier for ML-DSA-87 (FIPS 204).
pub const MLDSA87_ALGORITHM: &str = "ML-DSA-87";

/// PBKDF2 iterations used to encrypt local signing keys at rest.
const SIGNING_KEY_PBKDF2_ITERATIONS: u32 = 600_000;
const SIGNING_KEY_SALT_SIZE: usize = 16;
const SIGNING_KEY_NONCE_SIZE: usize = 12;
const SIGNING_KEY_FILE_VERSION: u32 = 1;
const ALLOWED_SIGNERS_VERSION: u32 = 1;
const MAX_KEY_NAME_LEN: usize = 64;
const MAX_TRUST_FILE_BYTES: u64 = 16 * 1024 * 1024;
const MAX_KEY_FILE_BYTES: u64 = 1024 * 1024;

/// Abstract signing backend so algorithm providers can be replaced cleanly.
pub trait SigningBackend: Send + Sync {
    /// Canonical algorithm identifier (e.g., `"ML-DSA-87"`).
    fn algorithm(&self) -> &'static str;
    /// Encoded public key bytes.
    fn public_key_bytes(&self) -> &[u8];
    /// Domain-separated SHA-256 fingerprint of the public key.
    fn fingerprint(&self) -> String;
    /// Sign a message payload.
    fn sign(&self, message: &[u8]) -> Result<PQSignature, String>;
    /// Verify a detached signature against this backend's algorithm.
    fn verify(&self, message: &[u8], signature: &PQSignature) -> Result<(), String>;
}

/// Post-quantum signature using ML-DSA-87 (FIPS 204).
/// ML-DSA-87 provides NIST security level 5 (highest).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PQSignature {
    /// The signature bytes
    pub signature: Vec<u8>,
    /// Public key for verification
    pub public_key: Vec<u8>,
    /// Algorithm identifier (must be `"ML-DSA-87"`)
    pub algorithm: String,
}

/// Post-quantum keypair backed by portable `pqcrypto-mldsa`.
/// Secret key bytes are stored in a zeroizing buffer and cleared on drop.
///
/// Note: `pqcrypto-mldsa::mldsa87::SecretKey` does not expose `Zeroize`; the
/// transient value returned by `mldsa87::keypair()` / `from_bytes()` is copied
/// into/from `secret_key_bytes` and dropped immediately.
#[derive(ZeroizeOnDrop)]
pub struct PQKeyPair {
    #[zeroize(skip)]
    public_key_bytes: Vec<u8>,
    secret_key_bytes: Vec<u8>,
}

impl PQKeyPair {
    /// Generate a new quantum-resistant ML-DSA-87 keypair.
    pub fn generate() -> Self {
        let (pk, sk) = mldsa87::keypair();
        PQKeyPair {
            public_key_bytes: pk.as_bytes().to_vec(),
            secret_key_bytes: sk.as_bytes().to_vec(),
        }
    }

    /// Reconstruct a keypair from raw encoded public and secret key bytes,
    /// validating lengths and keypair consistency.
    pub fn from_bytes(public_key: &[u8], secret_key: &[u8]) -> Result<Self, String> {
        if public_key.len() != mldsa87::public_key_bytes() {
            return Err(format!(
                "Invalid ML-DSA-87 public key length: expected {}, got {}",
                mldsa87::public_key_bytes(),
                public_key.len()
            ));
        }
        if secret_key.len() != mldsa87::secret_key_bytes() {
            return Err(format!(
                "Invalid ML-DSA-87 secret key length: expected {}, got {}",
                mldsa87::secret_key_bytes(),
                secret_key.len()
            ));
        }
        let pk = mldsa87::PublicKey::from_bytes(public_key)
            .map_err(|_| "Invalid ML-DSA-87 public key bytes".to_string())?;
        let sk = mldsa87::SecretKey::from_bytes(secret_key)
            .map_err(|_| "Invalid ML-DSA-87 secret key bytes".to_string())?;
        // Pairwise consistency check: confirm the secret key matches the public key.
        let probe = b"lit-keypair-consistency-v1";
        let sig = mldsa87::detached_sign(probe, &sk);
        mldsa87::verify_detached_signature(&sig, probe, &pk)
            .map_err(|_| "Signing secret key does not match public key".to_string())?;
        Ok(PQKeyPair {
            public_key_bytes: public_key.to_vec(),
            secret_key_bytes: secret_key.to_vec(),
        })
    }

    /// Raw public key bytes.
    pub fn public_key_bytes(&self) -> &[u8] {
        &self.public_key_bytes
    }

    /// Raw secret key bytes (for encrypted persistence only).
    pub fn secret_key_bytes(&self) -> &[u8] {
        &self.secret_key_bytes
    }

    /// Domain-separated SHA-256 fingerprint of this keypair's public key.
    pub fn fingerprint(&self) -> String {
        public_key_fingerprint(MLDSA87_ALGORITHM, &self.public_key_bytes)
    }

    /// Sign a message with ML-DSA-87.
    pub fn sign(&self, message: &[u8]) -> PQSignature {
        let sk = mldsa87::SecretKey::from_bytes(&self.secret_key_bytes)
            .expect("PQKeyPair secret key bytes validated on construction");
        let sig = mldsa87::detached_sign(message, &sk);

        PQSignature {
            signature: sig.as_bytes().to_vec(),
            public_key: self.public_key_bytes.clone(),
            algorithm: MLDSA87_ALGORITHM.to_string(),
        }
    }
}

impl SigningBackend for PQKeyPair {
    fn algorithm(&self) -> &'static str {
        MLDSA87_ALGORITHM
    }

    fn public_key_bytes(&self) -> &[u8] {
        &self.public_key_bytes
    }

    fn fingerprint(&self) -> String {
        PQKeyPair::fingerprint(self)
    }

    fn sign(&self, message: &[u8]) -> Result<PQSignature, String> {
        let sk = mldsa87::SecretKey::from_bytes(&self.secret_key_bytes)
            .map_err(|_| "Invalid secret key material".to_string())?;
        let sig = mldsa87::detached_sign(message, &sk);
        Ok(PQSignature {
            signature: sig.as_bytes().to_vec(),
            public_key: self.public_key_bytes.clone(),
            algorithm: MLDSA87_ALGORITHM.to_string(),
        })
    }

    fn verify(&self, message: &[u8], signature: &PQSignature) -> Result<(), String> {
        signature.verify(message)
    }
}

impl PQSignature {
    /// Compute the domain-separated SHA-256 fingerprint of the embedded public key.
    pub fn fingerprint(&self) -> String {
        public_key_fingerprint(&self.algorithm, &self.public_key)
    }

    /// Verify a post-quantum signature strictly checking `algorithm == "ML-DSA-87"`.
    pub fn verify(&self, message: &[u8]) -> Result<(), String> {
        if self.algorithm != MLDSA87_ALGORITHM {
            return Err(format!(
                "Unsupported signature algorithm '{}': expected '{}'",
                self.algorithm, MLDSA87_ALGORITHM
            ));
        }

        if self.public_key.len() != mldsa87::public_key_bytes() {
            return Err("Invalid public key length".to_string());
        }

        if self.signature.len() != mldsa87::signature_bytes() {
            return Err("Invalid signature length".to_string());
        }

        let pk =
            mldsa87::PublicKey::from_bytes(&self.public_key).map_err(|_| "Invalid public key")?;
        let sig = mldsa87::DetachedSignature::from_bytes(&self.signature)
            .map_err(|_| "Invalid signature")?;

        mldsa87::verify_detached_signature(&sig, message, &pk)
            .map_err(|_| "Signature verification failed".to_string())
    }
}

/// Compute a domain-separated SHA-256 fingerprint for a signing public key.
pub fn public_key_fingerprint(algorithm: &str, public_key: &[u8]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(b"lit-signing-pk-v1\0");
    hasher.update((algorithm.len() as u64).to_be_bytes());
    hasher.update(algorithm.as_bytes());
    hasher.update((public_key.len() as u64).to_be_bytes());
    hasher.update(public_key);
    hex::encode(hasher.finalize())
}

/// Classification of an object signature against cryptographic verification
/// and the operator-controlled `allowed_signers` trust store.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "status", rename_all = "snake_case")]
pub enum SignatureStatus {
    ValidTrusted {
        fingerprint: String,
        algorithm: String,
        identity: Option<String>,
        scheme: String,
    },
    ValidUntrusted {
        fingerprint: String,
        algorithm: String,
        scheme: String,
    },
    Revoked {
        fingerprint: String,
        algorithm: String,
        identity: Option<String>,
        reason: Option<String>,
    },
    Unsigned,
    Invalid {
        reason: String,
    },
}

impl SignatureStatus {
    /// Canonical status tag string.
    pub fn status_str(&self) -> &'static str {
        match self {
            SignatureStatus::ValidTrusted { .. } => "valid_trusted",
            SignatureStatus::ValidUntrusted { .. } => "valid_untrusted",
            SignatureStatus::Revoked { .. } => "revoked",
            SignatureStatus::Unsigned => "unsigned",
            SignatureStatus::Invalid { .. } => "invalid",
        }
    }

    /// True if the signature is cryptographically valid AND trusted (and not revoked).
    pub fn is_trusted(&self) -> bool {
        matches!(self, SignatureStatus::ValidTrusted { .. })
    }

    /// True if the signature is cryptographically valid (trusted or untrusted, not revoked).
    pub fn is_crypto_valid(&self) -> bool {
        matches!(
            self,
            SignatureStatus::ValidTrusted { .. } | SignatureStatus::ValidUntrusted { .. }
        )
    }
}

/// Validate a signing key name or recipient ID (safe single-segment identifier).
pub fn validate_key_name(name: &str) -> Result<(), String> {
    if name.is_empty() || name.len() > MAX_KEY_NAME_LEN {
        return Err(format!(
            "Invalid key name '{}': must be 1..={} characters",
            name, MAX_KEY_NAME_LEN
        ));
    }
    if name == "." || name == ".." || name.starts_with('.') {
        return Err(format!(
            "Invalid key name '{}': cannot start with '.'",
            name
        ));
    }
    if !name
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_' || b == b'.')
    {
        return Err(format!(
            "Invalid key name '{}': only [A-Za-z0-9._-] allowed",
            name
        ));
    }
    Ok(())
}

/// Resolve the user home directory, honoring an absolute `HOME` override on Unix
/// so isolated tests work reliably.
pub fn resolve_home_dir() -> Result<PathBuf, String> {
    std::env::var_os("HOME")
        .map(PathBuf::from)
        .filter(|p| p.is_absolute())
        .or_else(dirs::home_dir)
        .ok_or_else(|| "Cannot determine home directory".to_string())
}

/// Ensure a security-sensitive target (and any `.lit` directory or descendant
/// component) is not a symlink. System ancestor symlinks such as `/var` -> `/private/var`
/// on macOS are permitted.
fn reject_symlinks_on_path(path: &Path) -> Result<(), String> {
    let mut current = PathBuf::new();
    let mut under_lit = false;
    let total = path.components().count();
    for (idx, part) in path.components().enumerate() {
        current.push(part);
        if matches!(part, Component::Normal(seg) if seg == ".lit") {
            under_lit = true;
        }
        let is_leaf = idx + 1 == total;
        if (under_lit || is_leaf) && matches!(part, Component::Normal(_)) {
            match fs::symlink_metadata(&current) {
                Ok(meta) if meta.file_type().is_symlink() => {
                    return Err(format!(
                        "Refusing symlink in security-sensitive path: {}",
                        current.display()
                    ));
                }
                Ok(_) => {}
                Err(e) if e.kind() == io::ErrorKind::NotFound => {}
                Err(e) => return Err(format!("Cannot inspect {}: {e}", current.display())),
            }
        }
    }
    Ok(())
}

/// Ensure a directory exists with private (`0o700`) permissions on Unix.
fn ensure_private_dir(dir: &Path) -> Result<(), String> {
    reject_symlinks_on_path(dir)?;
    let mut builder = fs::DirBuilder::new();
    builder.recursive(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;
        builder.mode(0o700);
    }
    builder
        .create(dir)
        .map_err(|e| format!("Failed to create directory {}: {e}", dir.display()))?;
    let meta = fs::symlink_metadata(dir)
        .map_err(|e| format!("Failed to stat directory {}: {e}", dir.display()))?;
    if !meta.is_dir() || meta.file_type().is_symlink() {
        return Err(format!(
            "Expected real directory at {}, found non-directory or symlink",
            dir.display()
        ));
    }
    Ok(())
}

fn write_private_file_noclobber(path: &Path, bytes: &[u8]) -> Result<(), String> {
    let parent = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    ensure_private_dir(parent)?;
    reject_symlinks_on_path(path)?;
    let mut temp = tempfile::NamedTempFile::new_in(parent)
        .map_err(|e| format!("Failed to create temporary file: {e}"))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        temp.as_file()
            .set_permissions(fs::Permissions::from_mode(0o600))
            .map_err(|e| format!("Failed to set 0600 permissions: {e}"))?;
    }
    temp.write_all(bytes)
        .map_err(|e| format!("Failed to write file: {e}"))?;
    temp.as_file()
        .sync_all()
        .map_err(|e| format!("Failed to sync file: {e}"))?;
    if let Err(err) = temp.persist_noclobber(path) {
        if err.error.kind() == io::ErrorKind::AlreadyExists {
            return Err("ALREADY_EXISTS".to_string());
        }
        return Err(format!(
            "Failed to publish {}: {}",
            path.display(),
            err.error
        ));
    }
    #[cfg(unix)]
    {
        let _ = fs::File::open(parent).and_then(|d| d.sync_all());
    }
    Ok(())
}

/// Write bytes atomically with `0o600` permissions on Unix.
fn write_private_file_atomic(path: &Path, bytes: &[u8]) -> Result<(), String> {
    let parent = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    ensure_private_dir(parent)?;
    reject_symlinks_on_path(path)?;
    if let Ok(meta) = fs::symlink_metadata(path) {
        if !meta.is_file() {
            return Err(format!("Expected regular file at {}", path.display()));
        }
    }
    let mut temp = tempfile::NamedTempFile::new_in(parent)
        .map_err(|e| format!("Failed to create temporary file: {e}"))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        temp.as_file()
            .set_permissions(fs::Permissions::from_mode(0o600))
            .map_err(|e| format!("Failed to set 0600 permissions: {e}"))?;
    }
    temp.write_all(bytes)
        .map_err(|e| format!("Failed to write file: {e}"))?;
    temp.as_file()
        .sync_all()
        .map_err(|e| format!("Failed to sync file: {e}"))?;
    temp.persist(path)
        .map_err(|e| format!("Failed to publish {}: {}", path.display(), e.error))?;
    #[cfg(unix)]
    {
        let _ = fs::File::open(parent).and_then(|d| d.sync_all());
    }
    Ok(())
}

fn read_regular_bounded(path: &Path, max_bytes: u64) -> Result<Vec<u8>, String> {
    reject_symlinks_on_path(path)?;
    let meta = fs::symlink_metadata(path)
        .map_err(|e| format!("Failed to inspect {}: {e}", path.display()))?;
    if !meta.is_file() {
        return Err(format!("Expected regular file at {}", path.display()));
    }
    if meta.len() > max_bytes {
        return Err(format!(
            "File {} exceeds maximum allowed size ({} bytes)",
            path.display(),
            max_bytes
        ));
    }
    fs::read(path).map_err(|e| format!("Failed to read {}: {e}", path.display()))
}

// ---------------------------------------------------------------------------
// Encrypted local signing key store
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StoredSigningKey {
    pub version: u32,
    pub name: String,
    pub algorithm: String,
    pub fingerprint: String,
    pub public_key_hex: String,
    pub salt_hex: String,
    pub nonce_hex: String,
    pub ciphertext_hex: String,
    pub created_at: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PublicSigningKeyInfo {
    pub name: String,
    pub algorithm: String,
    pub fingerprint: String,
    pub public_key_hex: String,
    pub created_at: String,
    pub is_default: bool,
}

fn signing_key_aad(name: &str, algorithm: &str, fingerprint: &str) -> Vec<u8> {
    let mut aad = Vec::new();
    aad.extend_from_slice(b"lit-signing-key-v1\0");
    aad.extend_from_slice(&(name.len() as u64).to_be_bytes());
    aad.extend_from_slice(name.as_bytes());
    aad.extend_from_slice(&(algorithm.len() as u64).to_be_bytes());
    aad.extend_from_slice(algorithm.as_bytes());
    aad.extend_from_slice(&(fingerprint.len() as u64).to_be_bytes());
    aad.extend_from_slice(fingerprint.as_bytes());
    aad
}

fn derive_signing_wrapping_key(
    passphrase: &str,
    salt: &[u8; SIGNING_KEY_SALT_SIZE],
) -> Zeroizing<[u8; 32]> {
    let mut key = Zeroizing::new([0u8; 32]);
    pbkdf2_hmac::<Sha512>(
        passphrase.as_bytes(),
        salt,
        SIGNING_KEY_PBKDF2_ITERATIONS,
        &mut *key,
    );
    key
}

/// Manages encrypted local signing keys under `~/.lit/signing-keys/` (never inside a repo).
pub struct SigningKeyStore {
    dir: PathBuf,
}

impl SigningKeyStore {
    /// Open the default operator signing key store (`~/.lit/signing-keys`).
    pub fn default_store() -> Result<Self, String> {
        let dir = resolve_home_dir()?.join(".lit").join("signing-keys");
        Ok(Self { dir })
    }

    /// Open a signing key store at an explicit directory path.
    pub fn at(dir: PathBuf) -> Self {
        Self { dir }
    }

    pub fn dir(&self) -> &Path {
        &self.dir
    }

    fn key_path(&self, name: &str) -> Result<PathBuf, String> {
        validate_key_name(name)?;
        Ok(self.dir.join(format!("{name}.key")))
    }

    fn default_pointer_path(&self) -> PathBuf {
        self.dir.join("default")
    }

    /// Generate and store a new encrypted ML-DSA-87 signing key (`0o600` on Unix).
    pub fn generate(
        &self,
        name: &str,
        passphrase: &str,
        make_default: bool,
    ) -> Result<PublicSigningKeyInfo, String> {
        validate_key_name(name)?;
        crate::crypto::encryption::validate_passphrase_strength(passphrase)?;
        ensure_private_dir(&self.dir)?;

        let path = self.key_path(name)?;
        if path.symlink_metadata().is_ok() {
            return Err(format!("Signing key '{}' already exists", name));
        }

        let keypair = PQKeyPair::generate();
        let fingerprint = keypair.fingerprint();
        let public_key_hex = hex::encode(keypair.public_key_bytes());

        use aes_gcm::aead::rand_core::RngCore;
        let mut salt = [0u8; SIGNING_KEY_SALT_SIZE];
        OsRng
            .try_fill_bytes(&mut salt)
            .map_err(|e| format!("Failed to generate salt: {e}"))?;
        let mut nonce_bytes = [0u8; SIGNING_KEY_NONCE_SIZE];
        OsRng
            .try_fill_bytes(&mut nonce_bytes)
            .map_err(|e| format!("Failed to generate nonce: {e}"))?;

        let wrapping_key = derive_signing_wrapping_key(passphrase, &salt);
        let cipher = Aes256Gcm::new_from_slice(&*wrapping_key)
            .map_err(|e| format!("Failed to initialize signing key cipher: {e}"))?;
        let aad = signing_key_aad(name, MLDSA87_ALGORITHM, &fingerprint);
        #[allow(deprecated)]
        let nonce = Nonce::from_slice(&nonce_bytes);
        let ciphertext = cipher
            .encrypt(
                nonce,
                Payload {
                    msg: keypair.secret_key_bytes(),
                    aad: &aad,
                },
            )
            .map_err(|e| format!("Failed to encrypt signing key: {e}"))?;

        let created_at = chrono::Utc::now().to_rfc3339();
        let stored = StoredSigningKey {
            version: SIGNING_KEY_FILE_VERSION,
            name: name.to_string(),
            algorithm: MLDSA87_ALGORITHM.to_string(),
            fingerprint: fingerprint.clone(),
            public_key_hex: public_key_hex.clone(),
            salt_hex: hex::encode(salt),
            nonce_hex: hex::encode(nonce_bytes),
            ciphertext_hex: hex::encode(ciphertext),
            created_at: created_at.clone(),
        };
        let encoded = serde_json::to_vec_pretty(&stored)
            .map_err(|e| format!("Failed to serialize signing key: {e}"))?;
        // Publish atomically with no-clobber so concurrent generators cannot overwrite an existing key.
        write_private_file_noclobber(&path, &encoded).map_err(|e| {
            if e == "ALREADY_EXISTS" {
                format!("Signing key '{}' already exists", name)
            } else {
                e
            }
        })?;

        // Serialize default-key selection across concurrent key generators.
        let lock_path = self.dir.join(".default.lock");
        reject_symlinks_on_path(&lock_path)?;
        let lock_file = fs::OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .open(&lock_path)
            .map_err(|e| format!("Failed to open default key lock: {e}"))?;
        lock_file
            .lock()
            .map_err(|e| format!("Failed to lock default key selection: {e}"))?;
        let set_default = make_default || self.default_name()?.is_none();
        if set_default {
            write_private_file_atomic(&self.default_pointer_path(), name.as_bytes())?;
        }

        Ok(PublicSigningKeyInfo {
            name: name.to_string(),
            algorithm: MLDSA87_ALGORITHM.to_string(),
            fingerprint,
            public_key_hex,
            created_at,
            is_default: set_default,
        })
    }

    /// Return the configured default signing key name, if any.
    pub fn default_name(&self) -> Result<Option<String>, String> {
        let path = self.default_pointer_path();
        match fs::symlink_metadata(&path) {
            Ok(_) => {
                let bytes = read_regular_bounded(&path, 256)?;
                let name = String::from_utf8(bytes)
                    .map_err(|_| "Invalid UTF-8 in default signing key pointer".to_string())?;
                let name = name.trim().to_string();
                validate_key_name(&name)?;
                Ok(Some(name))
            }
            Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(None),
            Err(e) => Err(format!("Cannot inspect default signing key pointer: {e}")),
        }
    }

    /// Read stored signing key envelope (metadata + encrypted secret bytes).
    pub fn read_envelope(&self, name: &str) -> Result<StoredSigningKey, String> {
        let path = self.key_path(name)?;
        let bytes = read_regular_bounded(&path, MAX_KEY_FILE_BYTES)?;
        let stored: StoredSigningKey = serde_json::from_slice(&bytes)
            .map_err(|e| format!("Failed to parse signing key '{}': {e}", name))?;
        if stored.version != SIGNING_KEY_FILE_VERSION {
            return Err(format!(
                "Unsupported signing key version {} for '{}'",
                stored.version, name
            ));
        }
        if stored.algorithm != MLDSA87_ALGORITHM {
            return Err(format!(
                "Unsupported signing key algorithm '{}' for '{}'",
                stored.algorithm, name
            ));
        }
        if stored.name != name {
            return Err(format!(
                "Signing key name mismatch: expected '{}', file declares '{}'",
                name, stored.name
            ));
        }
        let pk_bytes = hex::decode(&stored.public_key_hex)
            .map_err(|_| "Invalid public_key_hex in key file")?;
        if pk_bytes.len() != mldsa87::public_key_bytes() {
            return Err("Invalid ML-DSA-87 public key length in key file".to_string());
        }
        let computed_fp = public_key_fingerprint(&stored.algorithm, &pk_bytes);
        if !bool::from(computed_fp.as_bytes().ct_eq(stored.fingerprint.as_bytes())) {
            return Err("Signing key fingerprint does not match public key bytes".to_string());
        }
        Ok(stored)
    }

    /// List public metadata for all signing keys in this store.
    pub fn list(&self) -> Result<Vec<PublicSigningKeyInfo>, String> {
        match fs::symlink_metadata(&self.dir) {
            Ok(meta) if meta.is_dir() => {}
            Ok(_) => return Err("Signing keys store path is not a real directory".to_string()),
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(Vec::new()),
            Err(e) => return Err(format!("Cannot inspect signing keys directory: {e}")),
        }
        reject_symlinks_on_path(&self.dir)?;
        let default = self.default_name()?;
        let mut keys = Vec::new();
        for entry in fs::read_dir(&self.dir).map_err(|e| format!("Failed to list keys: {e}"))? {
            let entry = entry.map_err(|e| format!("Failed to read key entry: {e}"))?;
            let path = entry.path();
            if path.extension().and_then(|e| e.to_str()) != Some("key") {
                continue;
            }
            let Some(stem) = path.file_stem().and_then(|s| s.to_str()) else {
                continue;
            };
            let stored = self.read_envelope(stem)?;
            keys.push(PublicSigningKeyInfo {
                is_default: default.as_deref() == Some(stem),
                name: stored.name,
                algorithm: stored.algorithm,
                fingerprint: stored.fingerprint,
                public_key_hex: stored.public_key_hex,
                created_at: stored.created_at,
            });
        }
        keys.sort_by(|a, b| a.name.cmp(&b.name));
        Ok(keys)
    }

    /// Export public metadata only for the requested (or default) signing key.
    pub fn export_public(&self, name: Option<&str>) -> Result<PublicSigningKeyInfo, String> {
        let resolved = self.resolve_name(name)?;
        let stored = self.read_envelope(&resolved)?;
        let default = self.default_name()?;
        Ok(PublicSigningKeyInfo {
            is_default: default.as_deref() == Some(resolved.as_str()),
            name: stored.name,
            algorithm: stored.algorithm,
            fingerprint: stored.fingerprint,
            public_key_hex: stored.public_key_hex,
            created_at: stored.created_at,
        })
    }

    /// Resolve a key name from an explicit arg, `LIT_SIGNING_KEY`, or default pointer.
    pub fn resolve_name(&self, explicit: Option<&str>) -> Result<String, String> {
        if let Some(name) = explicit {
            validate_key_name(name)?;
            return Ok(name.to_string());
        }
        if let Ok(env_name) = std::env::var("LIT_SIGNING_KEY") {
            let trimmed = env_name.trim();
            if !trimmed.is_empty() {
                validate_key_name(trimmed)?;
                return Ok(trimmed.to_string());
            }
        }
        if let Some(default) = self.default_name()? {
            return Ok(default);
        }
        Err("No persistent signing key configured. Run 'lit key generate' first.".to_string())
    }

    /// Load and decrypt a persistent signing keypair.
    pub fn load_keypair(
        &self,
        name: Option<&str>,
        passphrase: &str,
    ) -> Result<(String, PQKeyPair), String> {
        let resolved = self.resolve_name(name)?;
        let stored = self.read_envelope(&resolved)?;

        let salt_vec = hex::decode(&stored.salt_hex).map_err(|_| "Invalid salt_hex in key file")?;
        let salt: [u8; SIGNING_KEY_SALT_SIZE] = salt_vec
            .try_into()
            .map_err(|_| "Invalid salt length in key file".to_string())?;
        let nonce_vec =
            hex::decode(&stored.nonce_hex).map_err(|_| "Invalid nonce_hex in key file")?;
        let nonce_bytes: [u8; SIGNING_KEY_NONCE_SIZE] = nonce_vec
            .try_into()
            .map_err(|_| "Invalid nonce length in key file".to_string())?;
        let ciphertext = hex::decode(&stored.ciphertext_hex)
            .map_err(|_| "Invalid ciphertext_hex in key file")?;
        let public_key = hex::decode(&stored.public_key_hex)
            .map_err(|_| "Invalid public_key_hex in key file")?;

        let wrapping_key = derive_signing_wrapping_key(passphrase, &salt);
        let cipher = Aes256Gcm::new_from_slice(&*wrapping_key)
            .map_err(|e| format!("Failed to initialize signing key cipher: {e}"))?;
        let aad = signing_key_aad(&stored.name, &stored.algorithm, &stored.fingerprint);
        #[allow(deprecated)]
        let nonce = Nonce::from_slice(&nonce_bytes);
        let mut plaintext = cipher
            .decrypt(
                nonce,
                Payload {
                    msg: &ciphertext,
                    aad: &aad,
                },
            )
            .map_err(|_| {
                "Failed to unlock signing key (invalid passphrase or tampered key file)".to_string()
            })?;

        let result = PQKeyPair::from_bytes(&public_key, &plaintext);
        plaintext.zeroize();
        let keypair = result?;
        Ok((resolved, keypair))
    }
}

// ---------------------------------------------------------------------------
// Operator-controlled allowed_signers trust store
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TrustedSignerEntry {
    pub identity: String,
    pub algorithm: String,
    pub public_key_hex: String,
    pub trusted: bool,
    pub revoked: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub revoked_reason: Option<String>,
    pub added_at: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct AllowedSignersFile {
    version: u32,
    signers: BTreeMap<String, TrustedSignerEntry>,
}

/// Operator-controlled signing trust store (`~/.lit/allowed_signers` or explicit
/// operator path). Repository configuration MUST NOT supply or override this path.
#[derive(Debug, Clone)]
pub struct AllowedSigners {
    path: PathBuf,
    signers: BTreeMap<String, TrustedSignerEntry>,
}

impl AllowedSigners {
    /// Resolve the default operator `allowed_signers` path:
    /// `explicit` > `LIT_ALLOWED_SIGNERS` env > `~/.lit/allowed_signers`.
    /// Never consults repository config. Relative paths from `LIT_ALLOWED_SIGNERS`
    /// are rejected to avoid cwd-dependent trust redirection.
    pub fn resolve_path(explicit: Option<&Path>) -> Result<PathBuf, String> {
        let path = if let Some(p) = explicit {
            p.to_path_buf()
        } else if let Some(env_p) = std::env::var_os("LIT_ALLOWED_SIGNERS") {
            let p = PathBuf::from(env_p);
            if p.as_os_str().is_empty() {
                resolve_home_dir()?.join(".lit").join("allowed_signers")
            } else if !p.is_absolute() {
                return Err(
                    "LIT_ALLOWED_SIGNERS must be an absolute operator-controlled path".to_string(),
                );
            } else {
                p
            }
        } else {
            resolve_home_dir()?.join(".lit").join("allowed_signers")
        };
        Ok(path)
    }

    /// Reject any trust store path that lives anywhere inside the canonical
    /// repository root (not only `.lit/`). Ensures a cloned repository cannot
    /// supply its own trust roots through checkout files or symlinks.
    pub fn reject_repo_local_path(path: &Path, repo_root: Option<&Path>) -> Result<(), String> {
        let Some(root) = repo_root else {
            return Ok(());
        };
        let norm_root = fs::canonicalize(root).unwrap_or_else(|_| root.to_path_buf());
        // Walk up to the nearest existing ancestor to handle not-yet-created files safely.
        let abs_path = if path.is_absolute() {
            path.to_path_buf()
        } else {
            std::env::current_dir()
                .map_err(|e| format!("Cannot resolve current directory: {e}"))?
                .join(path)
        };
        let mut probe = abs_path.as_path();
        let resolved_candidate = loop {
            if let Ok(canon) = fs::canonicalize(probe) {
                let tail = abs_path.strip_prefix(probe).unwrap_or(Path::new(""));
                if tail
                    .components()
                    .any(|c| matches!(c, std::path::Component::ParentDir))
                {
                    return Err(
                        "Refusing allowed_signers path containing '..' in a non-existent directory"
                            .to_string(),
                    );
                }
                break canon.join(tail);
            }
            match probe.parent() {
                Some(parent) if parent != probe => probe = parent,
                _ => break abs_path.clone(),
            }
        };
        if resolved_candidate.starts_with(&norm_root) {
            return Err(
                "Refusing to load or write allowed_signers inside the repository checkout"
                    .to_string(),
            );
        }
        Ok(())
    }

    /// Acquire an exclusive advisory lock guarding concurrent read-modify-write
    /// updates (e.g., `trust` vs `revoke`) against the operator trust store.
    pub fn with_locked_update<T>(
        explicit: Option<&Path>,
        repo_root: Option<&Path>,
        f: impl FnOnce(&mut AllowedSigners) -> Result<T, String>,
    ) -> Result<(T, PathBuf), String> {
        let path = Self::resolve_path(explicit)?;
        Self::reject_repo_local_path(&path, repo_root)?;
        let parent = path
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .unwrap_or_else(|| Path::new("."));
        ensure_private_dir(parent)?;
        let lock_name = format!(
            ".{}.lock",
            path.file_name()
                .and_then(|n| n.to_str())
                .unwrap_or("allowed_signers")
        );
        let lock_path = parent.join(lock_name);
        reject_symlinks_on_path(&lock_path)?;
        let lock_file = fs::OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .open(&lock_path)
            .map_err(|e| format!("Failed to open allowed_signers lock: {e}"))?;
        lock_file
            .lock()
            .map_err(|e| format!("Failed to lock allowed_signers: {e}"))?;
        let mut store = Self::load_from_path(&path)?;
        let out = f(&mut store)?;
        store.save()?;
        Ok((out, path))
    }

    /// Load the operator trust store. A missing file produces an empty store
    /// (every valid signature is classified `valid_untrusted`). Symlinks or
    /// malformed contents fail closed with an error.
    pub fn load(explicit: Option<&Path>, repo_root: Option<&Path>) -> Result<Self, String> {
        let path = Self::resolve_path(explicit)?;
        Self::reject_repo_local_path(&path, repo_root)?;
        Self::load_from_path(&path)
    }

    /// Load from an already-validated path.
    pub fn load_from_path(path: &Path) -> Result<Self, String> {
        reject_symlinks_on_path(path)?;
        let raw = match fs::symlink_metadata(path) {
            Ok(_) => read_regular_bounded(path, MAX_TRUST_FILE_BYTES)?,
            Err(e) if e.kind() == io::ErrorKind::NotFound => {
                return Ok(Self {
                    path: path.to_path_buf(),
                    signers: BTreeMap::new(),
                });
            }
            Err(e) => return Err(format!("Cannot inspect allowed_signers: {e}")),
        };
        let parsed: AllowedSignersFile = serde_json::from_slice(&raw)
            .map_err(|e| format!("Malformed allowed_signers file {}: {e}", path.display()))?;
        if parsed.version != ALLOWED_SIGNERS_VERSION {
            return Err(format!(
                "Unsupported allowed_signers version {} (expected {})",
                parsed.version, ALLOWED_SIGNERS_VERSION
            ));
        }
        for (fp, entry) in &parsed.signers {
            if entry.algorithm != MLDSA87_ALGORITHM {
                return Err(format!(
                    "Unsupported signer algorithm '{}' in allowed_signers for {}",
                    entry.algorithm, fp
                ));
            }
            let pk = hex::decode(&entry.public_key_hex)
                .map_err(|_| format!("Invalid public_key_hex in allowed_signers for {}", fp))?;
            if pk.len() != mldsa87::public_key_bytes() {
                return Err(format!(
                    "Invalid public key length in allowed_signers for {}",
                    fp
                ));
            }
            let computed = public_key_fingerprint(&entry.algorithm, &pk);
            if !bool::from(computed.as_bytes().ct_eq(fp.as_bytes())) {
                return Err(format!(
                    "Fingerprint mismatch in allowed_signers entry {}",
                    fp
                ));
            }
        }
        Ok(Self {
            path: path.to_path_buf(),
            signers: parsed.signers,
        })
    }

    /// Persist the trust store atomically (`0o600` on Unix).
    pub fn save(&self) -> Result<(), String> {
        let payload = AllowedSignersFile {
            version: ALLOWED_SIGNERS_VERSION,
            signers: self.signers.clone(),
        };
        let encoded = serde_json::to_vec_pretty(&payload)
            .map_err(|e| format!("Failed to serialize allowed_signers: {e}"))?;
        write_private_file_atomic(&self.path, &encoded)
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    pub fn entries(&self) -> &BTreeMap<String, TrustedSignerEntry> {
        &self.signers
    }

    /// Add a public key to the operator trust store. Refuses to re-trust a revoked key.
    pub fn trust(
        &mut self,
        identity: &str,
        algorithm: &str,
        public_key_bytes: &[u8],
    ) -> Result<String, String> {
        if identity.trim().is_empty() {
            return Err("Signer identity cannot be empty".to_string());
        }
        if algorithm != MLDSA87_ALGORITHM {
            return Err(format!(
                "Unsupported signer algorithm '{}': expected '{}'",
                algorithm, MLDSA87_ALGORITHM
            ));
        }
        if public_key_bytes.len() != mldsa87::public_key_bytes() {
            return Err("Invalid ML-DSA-87 public key length".to_string());
        }
        mldsa87::PublicKey::from_bytes(public_key_bytes)
            .map_err(|_| "Invalid ML-DSA-87 public key bytes".to_string())?;

        let fp = public_key_fingerprint(algorithm, public_key_bytes);
        if let Some(existing) = self.signers.get(&fp) {
            if existing.revoked {
                return Err(format!(
                    "Signer '{}' ({}) is revoked and cannot be re-trusted; generate a new key",
                    existing.identity,
                    &fp[..16]
                ));
            }
        }
        self.signers.insert(
            fp.clone(),
            TrustedSignerEntry {
                identity: identity.to_string(),
                algorithm: algorithm.to_string(),
                public_key_hex: hex::encode(public_key_bytes),
                trusted: true,
                revoked: false,
                revoked_reason: None,
                added_at: chrono::Utc::now().to_rfc3339(),
            },
        );
        Ok(fp)
    }

    /// Revoke a signer by full fingerprint (or unique >= 16-char prefix) or identity.
    /// Revocation takes precedence over trust.
    pub fn revoke(&mut self, selector: &str, reason: Option<String>) -> Result<String, String> {
        let target_fp = if self.signers.contains_key(selector) {
            selector.to_string()
        } else {
            let matches: Vec<String> = self
                .signers
                .iter()
                .filter(|(fp, entry)| {
                    entry.identity == selector || (selector.len() >= 16 && fp.starts_with(selector))
                })
                .map(|(fp, _)| fp.clone())
                .collect();
            match matches.len() {
                0 => {
                    return Err(format!(
                        "No signer matching '{}' found in allowed_signers",
                        selector
                    ))
                }
                1 => matches[0].clone(),
                _ => {
                    return Err(format!(
                        "Ambiguous signer selector '{}'; specify full fingerprint",
                        selector
                    ))
                }
            }
        };
        let entry = self
            .signers
            .get_mut(&target_fp)
            .expect("target fingerprint exists");
        entry.trusted = false;
        entry.revoked = true;
        entry.revoked_reason = reason;
        Ok(target_fp)
    }

    /// Look up the trust status for a fingerprint (ignoring invalid/unverified sigs).
    pub fn status_for_fingerprint(&self, fingerprint: &str) -> &'static str {
        match self.signers.get(fingerprint) {
            Some(entry) if entry.revoked => "revoked",
            Some(entry) if entry.trusted => "valid_trusted",
            _ => "valid_untrusted",
        }
    }

    /// Classify a signature whose cryptographic validity has already been verified.
    pub fn classify_verified(&self, sig: &PQSignature, scheme: &str) -> SignatureStatus {
        let fp = sig.fingerprint();
        match self.signers.get(&fp) {
            Some(entry) => {
                let Ok(stored_pk) = hex::decode(&entry.public_key_hex) else {
                    return SignatureStatus::Invalid {
                        reason: "Corrupt public key in allowed_signers".to_string(),
                    };
                };
                if stored_pk.len() != sig.public_key.len()
                    || !bool::from(stored_pk.ct_eq(&sig.public_key))
                {
                    return SignatureStatus::Invalid {
                        reason: "Public key does not match allowed_signers fingerprint".to_string(),
                    };
                }
                if entry.revoked {
                    SignatureStatus::Revoked {
                        fingerprint: fp,
                        algorithm: sig.algorithm.clone(),
                        identity: Some(entry.identity.clone()),
                        reason: entry.revoked_reason.clone(),
                    }
                } else if entry.trusted {
                    SignatureStatus::ValidTrusted {
                        fingerprint: fp,
                        algorithm: sig.algorithm.clone(),
                        identity: Some(entry.identity.clone()),
                        scheme: scheme.to_string(),
                    }
                } else {
                    SignatureStatus::ValidUntrusted {
                        fingerprint: fp,
                        algorithm: sig.algorithm.clone(),
                        scheme: scheme.to_string(),
                    }
                }
            }
            None => SignatureStatus::ValidUntrusted {
                fingerprint: fp,
                algorithm: sig.algorithm.clone(),
                scheme: scheme.to_string(),
            },
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_pq_signature_and_algorithm_check() {
        let keypair = PQKeyPair::generate();
        let message = b"Test commit message";

        let signature = keypair.sign(message);
        assert_eq!(signature.algorithm, MLDSA87_ALGORITHM);
        assert!(signature.verify(message).is_ok());

        // Wrong message fails
        assert!(signature.verify(b"Wrong message").is_err());

        // Wrong algorithm string fails even with valid bytes
        let mut bad_alg = signature.clone();
        bad_alg.algorithm = "none".to_string();
        assert!(bad_alg.verify(message).is_err());

        // Truncated signature fails
        let mut bad_sig = signature.clone();
        bad_sig.signature.pop();
        assert!(bad_sig.verify(message).is_err());
    }

    #[test]
    fn test_signing_key_store_and_trust_classification() {
        let tmp = tempfile::tempdir().unwrap();
        let store = SigningKeyStore::at(tmp.path().join("signing-keys"));
        let pass = "Strong-Signing-Pass-2026!";

        let info = store.generate("alice", pass, true).unwrap();
        assert!(info.is_default);
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = fs::metadata(store.dir().join("alice.key"))
                .unwrap()
                .permissions()
                .mode()
                & 0o777;
            assert_eq!(mode, 0o600);
        }

        // Wrong passphrase rejected
        assert!(store
            .load_keypair(Some("alice"), "Wrong-Pass-Phrase-1234!")
            .is_err());

        // Correct passphrase unlocks matching keypair
        let (name, kp) = store.load_keypair(None, pass).unwrap();
        assert_eq!(name, "alice");
        assert_eq!(kp.fingerprint(), info.fingerprint);

        let sig = kp.sign(b"release payload");
        sig.verify(b"release payload").unwrap();

        let trust_path = tmp.path().join("allowed_signers");
        let mut trust = AllowedSigners::load_from_path(&trust_path).unwrap();
        assert_eq!(
            trust.classify_verified(&sig, "v2").status_str(),
            "valid_untrusted"
        );

        trust
            .trust("alice", MLDSA87_ALGORITHM, kp.public_key_bytes())
            .unwrap();
        trust.save().unwrap();

        let reloaded = AllowedSigners::load_from_path(&trust_path).unwrap();
        assert_eq!(
            reloaded.classify_verified(&sig, "v2").status_str(),
            "valid_trusted"
        );

        let mut mutable = reloaded;
        mutable
            .revoke("alice", Some("key rotated".to_string()))
            .unwrap();
        mutable.save().unwrap();

        let after_revoke = AllowedSigners::load_from_path(&trust_path).unwrap();
        assert_eq!(
            after_revoke.classify_verified(&sig, "v2").status_str(),
            "revoked"
        );

        // Cannot re-trust a revoked key
        let mut retry = after_revoke;
        assert!(retry
            .trust("alice", MLDSA87_ALGORITHM, kp.public_key_bytes())
            .is_err());
    }

    #[test]
    fn test_trust_store_rejects_repo_local_path() {
        let tmp = tempfile::tempdir().unwrap();
        let repo = tmp.path().join("repo");
        let repo_lit = repo.join(".lit");
        fs::create_dir_all(&repo_lit).unwrap();
        // Both .lit/ and anywhere inside the checkout must be rejected.
        assert!(AllowedSigners::reject_repo_local_path(
            &repo_lit.join("allowed_signers"),
            Some(&repo)
        )
        .is_err());
        assert!(
            AllowedSigners::reject_repo_local_path(&repo.join("allowed_signers"), Some(&repo))
                .is_err()
        );
        let outside = tmp.path().join("operator_allowed_signers");
        assert!(AllowedSigners::reject_repo_local_path(&outside, Some(&repo)).is_ok());
    }
}
