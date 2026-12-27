//! Cryptographic identity, operator signing trust store, and repository
//! encryption lifecycle management (`lit key ...`).

use crate::core::refs::{
    find_repo_root, read_head_state, set_head_detached, write_ref_cas_locked, ExpectedRef,
    HeadState,
};
use crate::core::{Object, ObjectHash};
use crate::crypto::encryption::{
    clear_dek_cache, get_passphrase_non_interactive, invalidate_dek_cache_for_key, lock_key_writes,
    prompt_for_new_passphrase, prompt_for_passphrase, prompt_for_passphrase_confirmation,
    EncryptionConfig, EncryptionKey,
};
use crate::crypto::signatures::{AllowedSigners, PQKeyPair, SigningKeyStore, MLDSA87_ALGORITHM};
use crate::errors::LitError;
use crate::response::{KeyInfoEntry, KeyResponse};
use crate::storage::ObjectStore;
use std::fs;
use std::path::{Path, PathBuf};
use zeroize::Zeroizing;

/// Signing options passed from CLI commands (`commit`, `snapshot`, `merge`, `tag`).
#[derive(Debug, Clone, Default)]
pub struct SigningOptions {
    pub sign: bool,
    pub key: Option<String>,
    pub ephemeral: bool,
}

fn read_signing_passphrase(confirm: bool, prompt: &str) -> Result<Zeroizing<String>, String> {
    if confirm {
        if let Ok(pass) = std::env::var("LIT_SIGNING_PASSPHRASE") {
            if !pass.is_empty() {
                return Ok(Zeroizing::new(pass));
            }
        }
        if let Ok(path) = std::env::var("LIT_SIGNING_PASSPHRASE_FILE") {
            if let Ok(pass) = fs::read_to_string(&path) {
                let pass = pass.trim_end_matches(['\r', '\n']).to_string();
                if !pass.is_empty() {
                    return Ok(Zeroizing::new(pass));
                }
            }
        }
        return prompt_for_passphrase_confirmation(prompt);
    }

    if let Ok(pass) = std::env::var("LIT_SIGNING_PASSPHRASE") {
        if !pass.is_empty() {
            return Ok(Zeroizing::new(pass));
        }
    }
    if let Ok(path) = std::env::var("LIT_SIGNING_PASSPHRASE_FILE") {
        if let Ok(pass) = fs::read_to_string(&path) {
            let pass = pass.trim_end_matches(['\r', '\n']).to_string();
            if !pass.is_empty() {
                return Ok(Zeroizing::new(pass));
            }
        }
    }
    if let Ok(pass) = std::env::var("LIT_PASSPHRASE") {
        if !pass.is_empty() {
            return Ok(Zeroizing::new(pass));
        }
    }
    if let Ok(path) = std::env::var("LIT_PASSPHRASE_FILE") {
        if let Ok(pass) = fs::read_to_string(&path) {
            let pass = pass.trim_end_matches(['\r', '\n']).to_string();
            if !pass.is_empty() {
                return Ok(Zeroizing::new(pass));
            }
        }
    }
    rpassword::prompt_password(prompt)
        .map(Zeroizing::new)
        .map_err(|e| format!("Failed to read signing key passphrase: {e}"))
}

fn read_recipient_passphrase() -> Result<Zeroizing<String>, String> {
    if let Ok(pass) = std::env::var("LIT_RECIPIENT_PASSPHRASE") {
        if !pass.is_empty() {
            return Ok(Zeroizing::new(pass));
        }
    }
    if let Ok(path) = std::env::var("LIT_RECIPIENT_PASSPHRASE_FILE") {
        if let Ok(pass) = fs::read_to_string(&path) {
            let pass = pass.trim_end_matches(['\r', '\n']).to_string();
            if !pass.is_empty() {
                return Ok(Zeroizing::new(pass));
            }
        }
    }
    prompt_for_new_passphrase()
}

/// Resolve a signing keypair for `tag`, `commit`, `snapshot`, or `merge`.
/// Never falls back silently to an ephemeral key: `ephemeral` must be explicitly opted into.
pub fn resolve_signing_keypair(
    key_name: Option<&str>,
    ephemeral: bool,
) -> Result<(String, PQKeyPair, bool), LitError> {
    if ephemeral {
        let kp = PQKeyPair::generate();
        let fp = kp.fingerprint();
        return Ok((format!("ephemeral:{}", &fp[..16]), kp, true));
    }
    let store = SigningKeyStore::default_store()?;
    let resolved_name = store.resolve_name(key_name)?;
    let passphrase = read_signing_passphrase(false, "Enter signing key passphrase: ")?;
    let (name, kp) = store.load_keypair(Some(&resolved_name), &passphrase)?;
    Ok((name, kp, false))
}

/// Pre-flight check ensuring signing credentials exist before creating a commit/snapshot/merge.
pub fn ensure_signing_key_available(opts: &SigningOptions) -> Result<(), LitError> {
    if opts.ephemeral {
        return Ok(());
    }
    let store = SigningKeyStore::default_store()?;
    let name = store.resolve_name(opts.key.as_deref())?;
    let _ = store.read_envelope(&name)?;
    Ok(())
}

/// Re-sign an existing commit object at `expected_hash` with canonical v2 signature
/// and atomically advance the current branch ref (or detached HEAD) via CAS.
pub fn sign_commit_at_head(
    repo_root: &Path,
    expected_hash: &str,
    opts: &SigningOptions,
) -> Result<ObjectHash, LitError> {
    let (_name, keypair, _ephemeral) =
        resolve_signing_keypair(opts.key.as_deref(), opts.ephemeral)?;
    let _guard = super::transaction::lock_writes(repo_root)?;
    let store = ObjectStore::new(repo_root);
    let obj_hash = ObjectHash::from_hex(expected_hash.to_string());
    let obj = store.read_verified(&obj_hash)?;
    let Object::Commit(mut commit) = obj else {
        return Err(format!("Object {} is not a commit", obj_hash.short()).into());
    };
    commit.sign(&keypair);
    let message = commit.message.clone();
    let signed_hash = store.write(&Object::Commit(commit))?;

    let head_state = read_head_state(repo_root)?;
    let branch_opt = match &head_state {
        HeadState::Attached { branch, target } if target == expected_hash => {
            write_ref_cas_locked(
                repo_root,
                &format!("heads/{branch}"),
                ExpectedRef::Exact(target.clone()),
                signed_hash.as_str(),
            )?;
            Some(branch.clone())
        }
        HeadState::Detached { target } if target == expected_hash => {
            set_head_detached(repo_root, signed_hash.as_str())?;
            None
        }
        _ => {
            return Err("HEAD moved while signing commit; refusing to overwrite ref".into());
        }
    };
    let _ = super::reflog::record_head_move(
        repo_root,
        branch_opt.as_deref(),
        expected_hash,
        signed_hash.as_str(),
        "sign",
        &message,
    );
    Ok(signed_hash)
}

pub fn execute_generate(name: String, set_default: bool) -> Result<KeyResponse, LitError> {
    let store = SigningKeyStore::default_store()?;
    let passphrase = read_signing_passphrase(true, "Enter passphrase for new signing key: ")?;
    let info = store.generate(&name, &passphrase, set_default)?;
    let trust = AllowedSigners::load(None, find_repo_root().ok().as_deref()).ok();
    let trust_status = trust.map(|t| t.status_for_fingerprint(&info.fingerprint).to_string());
    Ok(KeyResponse::Generate {
        message: format!(
            "Generated ML-DSA-87 signing key '{}' (fingerprint: {})",
            info.name,
            &info.fingerprint[..16]
        ),
        key: KeyInfoEntry {
            name: info.name,
            algorithm: info.algorithm,
            fingerprint: info.fingerprint,
            public_key_hex: info.public_key_hex,
            created_at: info.created_at,
            is_default: info.is_default,
            trust_status,
        },
    })
}

pub fn execute_list(allowed_signers: Option<PathBuf>) -> Result<KeyResponse, LitError> {
    let store = SigningKeyStore::default_store()?;
    let repo_root = find_repo_root().ok();
    let trust = AllowedSigners::load(allowed_signers.as_deref(), repo_root.as_deref())?;
    let keys = store
        .list()?
        .into_iter()
        .map(|k| {
            let status = trust.status_for_fingerprint(&k.fingerprint).to_string();
            KeyInfoEntry {
                name: k.name,
                algorithm: k.algorithm,
                fingerprint: k.fingerprint,
                public_key_hex: k.public_key_hex,
                created_at: k.created_at,
                is_default: k.is_default,
                trust_status: Some(status),
            }
        })
        .collect();
    Ok(KeyResponse::List { keys })
}

pub fn execute_export(name: Option<String>) -> Result<KeyResponse, LitError> {
    let store = SigningKeyStore::default_store()?;
    let info = store.export_public(name.as_deref())?;
    Ok(KeyResponse::Export {
        key: KeyInfoEntry {
            name: info.name,
            algorithm: info.algorithm,
            fingerprint: info.fingerprint,
            public_key_hex: info.public_key_hex,
            created_at: info.created_at,
            is_default: info.is_default,
            trust_status: None,
        },
    })
}

/// Add a signer public key to the operator-controlled `allowed_signers` trust store.
/// Accepts either a local signing key name (`--local-key`) or an exported public key hex/file.
pub fn execute_trust(
    identity: String,
    local_key: Option<String>,
    public_key_hex: Option<String>,
    public_key_file: Option<PathBuf>,
    allowed_signers: Option<PathBuf>,
) -> Result<KeyResponse, LitError> {
    let repo_root = find_repo_root().ok();
    let (algorithm, pk_bytes) = if let Some(key_name) = local_key {
        let store = SigningKeyStore::default_store()?;
        let info = store.export_public(Some(&key_name))?;
        let bytes = hex::decode(&info.public_key_hex)
            .map_err(|_| "Corrupt public key hex in local keystore")?;
        (info.algorithm, bytes)
    } else if let Some(path) = public_key_file {
        let raw = fs::read_to_string(&path)
            .map_err(|e| format!("Failed to read public key file {}: {e}", path.display()))?;
        let trimmed = raw.trim();
        if let Ok(json) = serde_json::from_str::<serde_json::Value>(trimmed) {
            let entry = json.get("key").unwrap_or(&json);
            let alg = entry
                .get("algorithm")
                .and_then(|v| v.as_str())
                .unwrap_or(MLDSA87_ALGORITHM)
                .to_string();
            let pk_hex = entry
                .get("public_key_hex")
                .and_then(|v| v.as_str())
                .ok_or("Public key JSON missing 'public_key_hex'")?;
            let bytes = hex::decode(pk_hex).map_err(|_| "Invalid public_key_hex in file")?;
            (alg, bytes)
        } else {
            let bytes = hex::decode(trimmed).map_err(|_| "Invalid hex public key in file")?;
            (MLDSA87_ALGORITHM.to_string(), bytes)
        }
    } else if let Some(pk_hex) = public_key_hex {
        let bytes = hex::decode(pk_hex.trim()).map_err(|_| "Invalid --public-key hex")?;
        (MLDSA87_ALGORITHM.to_string(), bytes)
    } else {
        // Fall back to default local signing key when no explicit source provided
        let store = SigningKeyStore::default_store()?;
        let info = store.export_public(None)?;
        let bytes = hex::decode(&info.public_key_hex)
            .map_err(|_| "Corrupt public key hex in local keystore")?;
        (info.algorithm, bytes)
    };

    let mut trust = AllowedSigners::load(allowed_signers.as_deref(), repo_root.as_deref())?;
    let fp = trust.trust(&identity, &algorithm, &pk_bytes)?;
    trust.save()?;
    Ok(KeyResponse::Trust {
        identity: identity.clone(),
        fingerprint: fp.clone(),
        algorithm,
        allowed_signers: trust.path().display().to_string(),
        message: format!("Trusted signer '{}' ({})", identity, &fp[..16]),
    })
}

/// Revoke a signer in the operator-controlled `allowed_signers` trust store.
pub fn execute_revoke(
    selector: String,
    reason: Option<String>,
    allowed_signers: Option<PathBuf>,
) -> Result<KeyResponse, LitError> {
    let repo_root = find_repo_root().ok();
    let mut trust = AllowedSigners::load(allowed_signers.as_deref(), repo_root.as_deref())?;
    let fp = trust.revoke(&selector, reason.clone())?;
    trust.save()?;
    Ok(KeyResponse::Revoke {
        fingerprint: fp.clone(),
        allowed_signers: trust.path().display().to_string(),
        reason,
        message: format!("Revoked signer '{}'", &fp[..16]),
    })
}

/// Enable encryption on an existing repository (encrypting all objects, packs,
/// index, refs, HEAD, and LFS objects using the two-phase crash-safe pipeline).
pub fn execute_enable_encryption() -> Result<KeyResponse, LitError> {
    let repo_root = find_repo_root()?;
    let passphrase =
        prompt_for_passphrase_confirmation("Enter repository encryption passphrase: ")?;
    let result = super::rotate_key::enable_encryption_at(&repo_root, &passphrase)?;
    clear_dek_cache();
    let config = EncryptionConfig::load(&repo_root)?;
    Ok(KeyResponse::EnableEncryption {
        key_file: config.key_file,
        objects_encrypted: result.objects_rotated,
        refs_encrypted: result.refs_rotated,
        lfs_objects_encrypted: result.lfs_objects_rotated,
        message: format!(
            "Repository encryption enabled ({} objects, {} refs, {} LFS objects encrypted)",
            result.objects_rotated, result.refs_rotated, result.lfs_objects_rotated
        ),
    })
}

/// Add a wrapped-DEK recipient to the current repository's key file.
pub fn execute_add_recipient(recipient: String) -> Result<KeyResponse, LitError> {
    let repo_root = find_repo_root()?;
    let _guard = super::transaction::lock_repository(&repo_root)?;
    let _key_guard = lock_key_writes(&repo_root, true)?;
    let config = EncryptionConfig::load(&repo_root)?;
    if !config.enabled {
        return Err("Encryption is not enabled for this repository".into());
    }
    let repo_str = repo_root.to_str().ok_or("Repository path is not UTF-8")?;
    let current_pass = get_passphrase_non_interactive(repo_str, &config)
        .map(Ok)
        .unwrap_or_else(|| {
            prompt_for_passphrase(repo_str, &config, "Enter current passphrase: ")
        })?;
    let recipient_pass = read_recipient_passphrase()?;
    let expanded = shellexpand::tilde(&config.key_file);
    let key_path = Path::new(expanded.as_ref());
    let recipients =
        EncryptionKey::add_recipient(key_path, &current_pass, &recipient, &recipient_pass)?;
    invalidate_dek_cache_for_key(key_path);
    Ok(KeyResponse::AddRecipient {
        message: format!(
            "Added recipient '{}' ({} total recipients)",
            recipient,
            recipients.len()
        ),
        recipient,
        recipients,
    })
}

/// Remove a wrapped-DEK recipient from the current repository's key file.
pub fn execute_remove_recipient(recipient: String) -> Result<KeyResponse, LitError> {
    let repo_root = find_repo_root()?;
    let _guard = super::transaction::lock_repository(&repo_root)?;
    let _key_guard = lock_key_writes(&repo_root, true)?;
    let config = EncryptionConfig::load(&repo_root)?;
    if !config.enabled {
        return Err("Encryption is not enabled for this repository".into());
    }
    let repo_str = repo_root.to_str().ok_or("Repository path is not UTF-8")?;
    let current_pass = get_passphrase_non_interactive(repo_str, &config)
        .map(Ok)
        .unwrap_or_else(|| {
            prompt_for_passphrase(repo_str, &config, "Enter current passphrase: ")
        })?;
    let expanded = shellexpand::tilde(&config.key_file);
    let key_path = Path::new(expanded.as_ref());
    let recipients = EncryptionKey::remove_recipient(key_path, &current_pass, &recipient)?;
    invalidate_dek_cache_for_key(key_path);
    Ok(KeyResponse::RemoveRecipient {
        message: format!(
            "Removed recipient '{}'. Run 'lit rotate-key' to replace the underlying DEK and invalidate any prior copies.",
            recipient
        ),
        recipient,
        recipients,
    })
}

/// List recipient IDs configured in the current repository's encryption key file.
pub fn execute_list_recipients() -> Result<KeyResponse, LitError> {
    let repo_root = find_repo_root()?;
    let config = EncryptionConfig::load(&repo_root)?;
    if !config.enabled {
        return Err("Encryption is not enabled for this repository".into());
    }
    let expanded = shellexpand::tilde(&config.key_file);
    let recipients = EncryptionKey::list_recipients(Path::new(expanded.as_ref()))?;
    Ok(KeyResponse::ListRecipients { recipients })
}
