//! Cryptographic identity, operator signing trust store, and repository
//! encryption lifecycle management (`lit key ...`).

use crate::core::ignore::IgnoreMatcher;
use crate::core::refs::{
    find_repo_root, read_head_state, set_head_detached, write_ref_cas_locked, ExpectedRef,
    HeadState,
};
use crate::core::trees::build_tree_from_index;
use crate::core::{Blob, Commit, Object, ObjectHash};
use crate::crypto::encryption::{
    clear_dek_cache, get_passphrase_non_interactive, invalidate_dek_cache_for_key, lock_key_writes,
    prompt_for_new_passphrase, prompt_for_passphrase, prompt_for_passphrase_confirmation,
    require_rotation_complete, EncryptionConfig, EncryptionKey,
};
use crate::crypto::signatures::{
    resolve_home_dir, AllowedSigners, PQKeyPair, SigningKeyStore, MLDSA87_ALGORITHM,
};
use crate::errors::LitError;
use crate::response::{CommitResponse, KeyInfoEntry, KeyResponse, SnapshotResponse};
use crate::storage::{Index, ObjectStore};
use std::fs;
use std::path::{Path, PathBuf};
use walkdir::WalkDir;
use zeroize::Zeroizing;

/// Signing options passed from CLI commands (`commit`, `snapshot`, `merge`, `tag`).
#[derive(Debug, Clone, Default)]
pub struct SigningOptions {
    pub sign: bool,
    pub key: Option<String>,
    pub ephemeral: bool,
}

/// Check ONLY operator-controlled sources for automatic signing (`LIT_AUTO_SIGN`
/// env var or global `~/.litconfig.toml`). Repository-local `.lit/config.toml`
/// MUST NOT be able to authorize signing with the operator's persistent key.
pub fn operator_auto_sign() -> bool {
    if let Ok(val) = std::env::var("LIT_AUTO_SIGN") {
        let v = val.trim();
        return v == "1" || v.eq_ignore_ascii_case("true");
    }
    if let Ok(home) = resolve_home_dir() {
        let global_cfg = home.join(".litconfig.toml");
        if let Ok(content) = fs::read_to_string(global_cfg) {
            if let Ok(value) = toml::from_str::<toml::Value>(&content) {
                return value
                    .get("agent")
                    .and_then(|a| a.get("auto_sign"))
                    .and_then(|v| v.as_bool())
                    .unwrap_or(false);
            }
        }
    }
    false
}

fn read_secret_env_file(var: &str) -> Option<Zeroizing<String>> {
    let path = std::env::var(var).ok()?;
    let raw = fs::read_to_string(&path).ok()?;
    let mut secret = Zeroizing::new(raw);
    let len = secret.trim_end_matches(['\r', '\n']).len();
    secret.truncate(len);
    if secret.is_empty() {
        None
    } else {
        Some(secret)
    }
}

fn read_signing_passphrase(confirm: bool, prompt: &str) -> Result<Zeroizing<String>, String> {
    if let Ok(pass) = std::env::var("LIT_SIGNING_PASSPHRASE") {
        if !pass.is_empty() {
            return Ok(Zeroizing::new(pass));
        }
    }
    if let Some(pass) = read_secret_env_file("LIT_SIGNING_PASSPHRASE_FILE") {
        return Ok(pass);
    }
    if confirm {
        return prompt_for_passphrase_confirmation(prompt);
    }
    if let Ok(pass) = std::env::var("LIT_PASSPHRASE") {
        if !pass.is_empty() {
            return Ok(Zeroizing::new(pass));
        }
    }
    if let Some(pass) = read_secret_env_file("LIT_PASSPHRASE_FILE") {
        return Ok(pass);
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
    if let Some(pass) = read_secret_env_file("LIT_RECIPIENT_PASSPHRASE_FILE") {
        return Ok(pass);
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

/// Create a signed commit atomically: unlocks the signing key BEFORE mutating
/// repository state, signs the in-memory commit object with canonical v2 payload,
/// writes exactly ONE commit object, and performs exactly ONE CAS ref update.
pub fn create_signed_commit(
    message: String,
    author: Option<String>,
    opts: &SigningOptions,
) -> Result<CommitResponse, LitError> {
    let (_key_label, keypair, _ephemeral) =
        resolve_signing_keypair(opts.key.as_deref(), opts.ephemeral)?;
    let ctx = crate::context::RepoContext::discover()?;
    if ctx.principal.as_ref().is_some_and(|p| p.read_only) {
        return Err(LitError::with_code(
            crate::errors::ErrorCode::AuthFailed,
            "Read-only principal cannot modify repository state",
        ));
    }
    let repo_root = &ctx.root;
    let _guard = super::transaction::lock_writes(repo_root)?;
    super::merge::require_inactive(repo_root)?;
    super::rebase::require_inactive(repo_root)?;

    let store = ObjectStore::new(repo_root);
    let index = Index::load(repo_root)?;
    let head_state = read_head_state(repo_root)?;
    if matches!(head_state, HeadState::Detached { .. }) {
        super::transaction::require_inactive(repo_root, "committing on a detached HEAD")?;
    }
    if index.entries.is_empty() {
        if matches!(head_state, HeadState::Unborn { .. }) {
            return Err("Nothing to commit (staging area is empty)".into());
        }
        if !repo_root.join(".lit").join("index").exists() {
            return Err(
                "Staging index (.lit/index) is missing; refusing to commit an empty tree".into(),
            );
        }
    }

    let author_name = author.unwrap_or_else(|| {
        std::env::var("USER")
            .or_else(|_| std::env::var("USERNAME"))
            .unwrap_or_else(|_| "Unknown".to_string())
    });

    let tree_hash = build_tree_from_index(
        &store,
        index
            .sorted_entries()
            .into_iter()
            .map(|e| (e.path.clone(), e.hash.clone(), e.mode.clone())),
    )?;

    let (parents, old_hash, branch_opt) = match &head_state {
        HeadState::Unborn { branch } => (vec![], super::reflog::ZERO_HASH, Some(branch.as_str())),
        HeadState::Attached { branch, target } => (
            vec![ObjectHash::from_hex(target.clone())],
            target.as_str(),
            Some(branch.as_str()),
        ),
        HeadState::Detached { target } => (
            vec![ObjectHash::from_hex(target.clone())],
            target.as_str(),
            None,
        ),
    };
    for parent in &parents {
        match store.read_verified(parent)? {
            Object::Commit(_) => {}
            _ => return Err(format!("HEAD parent '{}' is not a commit object", parent).into()),
        }
    }
    super::reflog::validate_head_reflog(repo_root, branch_opt)?;

    let parent_str = parents.first().map(|p| p.to_string());
    let mut commit = Commit::new(
        tree_hash.clone(),
        parents,
        author_name.clone(),
        message.clone(),
    );
    commit.sign(&keypair);
    let timestamp = commit.timestamp;
    let commit_hash = store.write(&Object::Commit(commit))?;

    match &head_state {
        HeadState::Unborn { branch } => {
            write_ref_cas_locked(
                repo_root,
                &format!("heads/{branch}"),
                ExpectedRef::Absent,
                commit_hash.as_str(),
            )?;
        }
        HeadState::Attached { branch, target } => {
            write_ref_cas_locked(
                repo_root,
                &format!("heads/{branch}"),
                ExpectedRef::Exact(target.clone()),
                commit_hash.as_str(),
            )?;
        }
        HeadState::Detached { .. } => {
            set_head_detached(repo_root, commit_hash.as_str())?;
        }
    }
    super::reflog::record_head_move(
        repo_root,
        branch_opt,
        old_hash,
        commit_hash.as_str(),
        "commit",
        &message,
    )?;

    Ok(CommitResponse {
        hash: commit_hash.to_string(),
        short_hash: commit_hash.short(),
        tree: tree_hash.to_string(),
        parent: parent_str,
        author: author_name,
        message,
        timestamp,
    })
}

/// Create a signed snapshot atomically: unlocks the signing key BEFORE mutating
/// index or repository state, signs the in-memory commit object, writes exactly
/// ONE commit object, and performs exactly ONE CAS ref update.
pub fn create_signed_snapshot(
    message: String,
    author: Option<String>,
    metadata: Option<serde_json::Value>,
    opts: &SigningOptions,
) -> Result<SnapshotResponse, LitError> {
    let (_key_label, keypair, _ephemeral) =
        resolve_signing_keypair(opts.key.as_deref(), opts.ephemeral)?;
    let repo_root = find_repo_root()?;
    let _guard = super::transaction::lock_writes(&repo_root)?;
    super::merge::require_inactive(&repo_root)?;
    super::rebase::require_inactive(&repo_root)?;

    let store = ObjectStore::new(&repo_root);
    let mut index = Index::load(&repo_root)?;
    let head_state = read_head_state(&repo_root)?;
    if matches!(head_state, HeadState::Detached { .. }) {
        super::transaction::require_inactive(&repo_root, "snapshotting on a detached HEAD")?;
    }

    let ignore = IgnoreMatcher::load(&repo_root).with_default_content_dirs();
    let mut files_added = 0usize;
    for entry in WalkDir::new(&repo_root).into_iter().filter_entry(|e| {
        if e.depth() == 0 {
            return true;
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
    }) {
        let entry = entry.map_err(|e| format!("Failed to read directory: {e}"))?;
        if entry.file_type().is_file() {
            let path = entry.path();
            if path.starts_with(repo_root.join(".lit")) {
                continue;
            }
            let rel_path = path
                .strip_prefix(&repo_root)
                .map_err(|e| format!("Path error: {e}"))?
                .to_string_lossy()
                .replace('\\', "/");
            if ignore.is_ignored(&rel_path, false) {
                continue;
            }
            let content =
                fs::read(path).map_err(|e| format!("Failed to read {}: {e}", path.display()))?;
            let hash = store.write(&Object::Blob(Blob::new(content)))?;
            let meta = fs::metadata(path).map_err(|e| e.to_string())?;
            let mode = super::status::regular_file_mode(&meta);
            index.add(rel_path, hash.to_string(), mode.to_string());
            files_added += 1;
        }
    }
    index.save(&repo_root)?;

    if index.entries.is_empty() && matches!(head_state, HeadState::Unborn { .. }) {
        return Err("Nothing to snapshot (no files in working directory)".into());
    }

    let author_name = author.unwrap_or_else(|| {
        std::env::var("USER")
            .or_else(|_| std::env::var("USERNAME"))
            .unwrap_or_else(|_| "Unknown".to_string())
    });

    let tree_hash = build_tree_from_index(
        &store,
        index
            .sorted_entries()
            .into_iter()
            .map(|e| (e.path.clone(), e.hash.clone(), e.mode.clone())),
    )?;

    let (parents, old_hash, branch_opt) = match &head_state {
        HeadState::Unborn { branch } => (vec![], super::reflog::ZERO_HASH, Some(branch.as_str())),
        HeadState::Attached { branch, target } => (
            vec![ObjectHash::from_hex(target.clone())],
            target.as_str(),
            Some(branch.as_str()),
        ),
        HeadState::Detached { target } => (
            vec![ObjectHash::from_hex(target.clone())],
            target.as_str(),
            None,
        ),
    };
    for parent in &parents {
        match store.read_verified(parent)? {
            Object::Commit(_) => {}
            _ => return Err(format!("HEAD parent '{}' is not a commit object", parent).into()),
        }
    }
    super::reflog::validate_head_reflog(&repo_root, branch_opt)?;

    let parent_str = parents.first().map(|p| p.to_string());
    let mut commit = Commit::new(
        tree_hash.clone(),
        parents,
        author_name.clone(),
        message.clone(),
    );
    commit.metadata = metadata;
    commit.sign(&keypair);
    let timestamp = commit.timestamp;
    let commit_hash = store.write(&Object::Commit(commit))?;

    match &head_state {
        HeadState::Unborn { branch } => {
            write_ref_cas_locked(
                &repo_root,
                &format!("heads/{branch}"),
                ExpectedRef::Absent,
                commit_hash.as_str(),
            )?;
        }
        HeadState::Attached { branch, target } => {
            write_ref_cas_locked(
                &repo_root,
                &format!("heads/{branch}"),
                ExpectedRef::Exact(target.clone()),
                commit_hash.as_str(),
            )?;
        }
        HeadState::Detached { .. } => {
            set_head_detached(&repo_root, commit_hash.as_str())?;
        }
    }
    super::reflog::record_head_move(
        &repo_root,
        branch_opt,
        old_hash,
        commit_hash.as_str(),
        "snapshot",
        &message,
    )?;

    Ok(SnapshotResponse {
        hash: commit_hash.to_string(),
        short_hash: commit_hash.short(),
        tree: tree_hash.to_string(),
        parent: parent_str,
        author: author_name,
        message,
        timestamp,
        files_added,
    })
}

/// Sign an existing commit object at `expected_hash` using an already-unlocked
/// keypair and atomically advance HEAD via CAS.
pub fn sign_commit_at_head_with_keypair(
    repo_root: &Path,
    expected_hash: &str,
    keypair: &PQKeyPair,
) -> Result<ObjectHash, LitError> {
    let _guard = super::transaction::lock_writes(repo_root)?;
    let store = ObjectStore::new(repo_root);
    let obj_hash = ObjectHash::from_hex(expected_hash.to_string());
    let obj = store.read_verified(&obj_hash)?;
    let Object::Commit(mut commit) = obj else {
        return Err(format!("Object {} is not a commit", obj_hash.short()).into());
    };
    commit.sign(keypair);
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

/// Add a signer public key to the operator-controlled `allowed_signers` trust store
/// under an exclusive advisory lock so concurrent revocations cannot be lost.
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
        let store = SigningKeyStore::default_store()?;
        let info = store.export_public(None)?;
        let bytes = hex::decode(&info.public_key_hex)
            .map_err(|_| "Corrupt public key hex in local keystore")?;
        (info.algorithm, bytes)
    };

    let (fp, store_path) = AllowedSigners::with_locked_update(
        allowed_signers.as_deref(),
        repo_root.as_deref(),
        |trust| trust.trust(&identity, &algorithm, &pk_bytes),
    )?;
    Ok(KeyResponse::Trust {
        identity: identity.clone(),
        fingerprint: fp.clone(),
        algorithm,
        allowed_signers: store_path.display().to_string(),
        message: format!("Trusted signer '{}' ({})", identity, &fp[..16]),
    })
}

/// Revoke a signer in the operator-controlled `allowed_signers` trust store
/// under an exclusive advisory lock.
pub fn execute_revoke(
    selector: String,
    reason: Option<String>,
    allowed_signers: Option<PathBuf>,
) -> Result<KeyResponse, LitError> {
    let repo_root = find_repo_root().ok();
    let reason_for_update = reason.clone();
    let (fp, store_path) = AllowedSigners::with_locked_update(
        allowed_signers.as_deref(),
        repo_root.as_deref(),
        |trust| trust.revoke(&selector, reason_for_update),
    )?;
    Ok(KeyResponse::Revoke {
        fingerprint: fp.clone(),
        allowed_signers: store_path.display().to_string(),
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
/// Refused while a key rotation journal is present.
pub fn execute_add_recipient(recipient: String) -> Result<KeyResponse, LitError> {
    let repo_root = find_repo_root()?;
    require_rotation_complete(&repo_root)?;
    let _guard = super::transaction::lock_repository(&repo_root)?;
    require_rotation_complete(&repo_root)?;
    let _key_guard = lock_key_writes(&repo_root, true)?;
    require_rotation_complete(&repo_root)?;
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
/// Refused while a key rotation journal is present.
pub fn execute_remove_recipient(recipient: String) -> Result<KeyResponse, LitError> {
    let repo_root = find_repo_root()?;
    require_rotation_complete(&repo_root)?;
    let _guard = super::transaction::lock_repository(&repo_root)?;
    require_rotation_complete(&repo_root)?;
    let _key_guard = lock_key_writes(&repo_root, true)?;
    require_rotation_complete(&repo_root)?;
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
