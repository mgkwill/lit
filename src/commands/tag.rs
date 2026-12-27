use crate::core::{find_repo_root, read_head, read_ref, write_ref, Object, ObjectHash, Tag};
use crate::crypto::signatures::{AllowedSigners, SignatureStatus};
use crate::response::TagResponse;
use crate::storage::ObjectStore;
use std::path::PathBuf;

#[allow(clippy::too_many_arguments)]
pub fn execute(
    name: Option<String>,
    message: Option<String>,
    annotate: bool,
    delete: bool,
    sign: bool,
    verify: bool,
    list: bool,
    commit: Option<String>,
) -> Result<TagResponse, crate::errors::LitError> {
    // Non-CLI entrypoints (including MCP) MUST NOT silently invoke the operator's
    // persistent signing key unless explicitly authorized.
    execute_with_options(
        name, message, annotate, delete, sign, verify, list, commit, false, None, None, false,
    )
}

#[allow(clippy::too_many_arguments)]
pub fn execute_with_options(
    name: Option<String>,
    message: Option<String>,
    annotate: bool,
    delete: bool,
    sign: bool,
    verify: bool,
    list: bool,
    commit: Option<String>,
    ephemeral: bool,
    key: Option<String>,
    allowed_signers: Option<PathBuf>,
    allow_persistent_signing: bool,
) -> Result<TagResponse, crate::errors::LitError> {
    let repo_root = find_repo_root()?;

    // List tags: `lit tag` with no args, or `lit tag --list`
    if list || (name.is_none() && !delete && !verify) {
        return list_tags(&repo_root);
    }

    let tag_name = name.ok_or("Tag name is required")?;
    if tag_name.starts_with('-')
        || crate::core::refs::validate_ref_name(&format!("tags/{tag_name}")).is_err()
    {
        return Err(crate::errors::LitError::with_code(
            crate::errors::ErrorCode::InvalidInput,
            format!("Invalid tag name: '{tag_name}'"),
        ));
    }

    if verify && !delete {
        return verify_tag(&repo_root, &tag_name, allowed_signers.as_deref());
    }
    let _guard = super::transaction::lock_writes(&repo_root)?;
    if delete {
        return delete_tag(&repo_root, &tag_name);
    }

    // Create tag
    let target_hash = resolve_target(&repo_root, commit)?;

    if annotate || sign || message.is_some() {
        create_annotated_tag(
            &repo_root,
            &tag_name,
            &target_hash,
            message,
            sign,
            ephemeral,
            key.as_deref(),
            allow_persistent_signing,
        )
    } else {
        create_lightweight_tag(&repo_root, &tag_name, &target_hash)
    }
}

fn resolve_target(
    repo_root: &std::path::Path,
    commit: Option<String>,
) -> Result<String, crate::errors::LitError> {
    match commit {
        Some(rev) => read_ref(repo_root, &format!("heads/{}", rev))
            .or_else(|_| read_ref(repo_root, &format!("tags/{}", rev)))
            .or_else(|_| {
                if ObjectHash::is_full_hex(&rev) {
                    let hash = ObjectHash::from_hex(rev.clone());
                    let store = ObjectStore::new(repo_root);
                    match store.read_verified(&hash) {
                        Ok(Object::Commit(_)) => Ok(rev),
                        Ok(_) => Err(format!("Object '{}' is not a commit", rev).into()),
                        Err(e) => Err(format!("Cannot resolve commit '{}': {}", rev, e).into()),
                    }
                } else {
                    Err(format!("Cannot resolve '{}' to a commit", rev).into())
                }
            }),
        None => Ok(read_head(repo_root)?),
    }
}

fn create_lightweight_tag(
    repo_root: &std::path::Path,
    tag_name: &str,
    target_hash: &str,
) -> Result<TagResponse, crate::errors::LitError> {
    if crate::core::refs::read_ref(repo_root, &format!("tags/{}", tag_name)).is_ok() {
        return Err(format!("tag '{}' already exists", tag_name).into());
    }

    write_ref(repo_root, &format!("tags/{}", tag_name), target_hash)?;

    Ok(TagResponse::Create {
        name: tag_name.to_string(),
        hash: target_hash.to_string(),
        annotated: false,
        signed: false,
        message: format!("Created lightweight tag '{}'", tag_name),
    })
}

#[allow(clippy::too_many_arguments)]
fn create_annotated_tag(
    repo_root: &std::path::Path,
    tag_name: &str,
    target_hash: &str,
    message: Option<String>,
    sign: bool,
    ephemeral: bool,
    key_name: Option<&str>,
    allow_persistent_signing: bool,
) -> Result<TagResponse, crate::errors::LitError> {
    if crate::core::refs::read_ref(repo_root, &format!("tags/{}", tag_name)).is_ok() {
        return Err(format!("tag '{}' already exists", tag_name).into());
    }

    let tagger = std::env::var("USER")
        .or_else(|_| std::env::var("USERNAME"))
        .unwrap_or_else(|_| "Unknown".to_string());

    let msg = message.unwrap_or_default();
    let store = ObjectStore::new(repo_root);

    let mut tag = Tag::new(
        ObjectHash::from_hex(target_hash.to_string()),
        "commit".to_string(),
        tag_name.to_string(),
        tagger,
        msg,
    );

    let signed_label = if sign {
        if !ephemeral && !allow_persistent_signing {
            return Err(
                "Persistent signing is disabled on this entrypoint; run 'lit tag --sign' from the CLI"
                    .into(),
            );
        }
        let (label, keypair, is_ephemeral) =
            super::key::resolve_signing_keypair(key_name, ephemeral)?;
        tag.sign(&keypair);
        if is_ephemeral {
            Some(format!("ephemeral key {}", label))
        } else {
            Some(format!("key '{}'", label))
        }
    } else {
        None
    };

    let tag_obj = Object::Tag(tag);
    let tag_hash = store.write(&tag_obj)?;

    write_ref(repo_root, &format!("tags/{}", tag_name), tag_hash.as_str())?;

    Ok(TagResponse::Create {
        name: tag_name.to_string(),
        hash: tag_hash.as_str().to_string(),
        annotated: true,
        signed: sign,
        message: match signed_label {
            Some(label) => format!("Created signed tag '{}' (ML-DSA-87, {})", tag_name, label),
            None => format!("Created annotated tag '{}'", tag_name),
        },
    })
}

fn list_tags(repo_root: &std::path::Path) -> Result<TagResponse, crate::errors::LitError> {
    let refs = crate::core::refs::list_refs(repo_root, "tags")?;
    let tags: Vec<String> = refs.into_iter().map(|r| r.name).collect();
    Ok(TagResponse::List { tags })
}

fn delete_tag(
    repo_root: &std::path::Path,
    tag_name: &str,
) -> Result<TagResponse, crate::errors::LitError> {
    crate::core::refs::delete_ref(repo_root, &format!("tags/{}", tag_name))?;
    Ok(TagResponse::Delete {
        name: tag_name.to_string(),
        message: format!("Deleted tag '{}'", tag_name),
    })
}

fn verify_tag(
    repo_root: &std::path::Path,
    tag_name: &str,
    allowed_signers: Option<&std::path::Path>,
) -> Result<TagResponse, crate::errors::LitError> {
    let hash_str = crate::core::refs::read_ref(repo_root, &format!("tags/{}", tag_name))?;
    let hash = ObjectHash::from_hex(hash_str);
    let store = ObjectStore::new(repo_root);
    let obj = store.read_verified(&hash)?;

    match obj {
        Object::Tag(tag) => {
            if tag.pq_signature.is_none() {
                return Ok(TagResponse::Verify {
                    name: tag_name.to_string(),
                    valid: false,
                    algorithm: String::new(),
                    message: format!("Tag '{}' is unsigned", tag_name),
                    signature_status: Some("unsigned".to_string()),
                    fingerprint: None,
                    identity: None,
                    scheme: None,
                });
            }
            let trust = AllowedSigners::load(allowed_signers, Some(repo_root))?;
            let status = if tag.tag_name != tag_name {
                SignatureStatus::Invalid {
                    reason: format!(
                        "Signed tag name '{}' does not match ref 'tags/{}'",
                        tag.tag_name, tag_name
                    ),
                }
            } else {
                match tag.verify_signature_with_scheme() {
                    Ok(scheme) => {
                        let sig = tag.pq_signature.as_ref().expect("checked is_some");
                        trust.classify_verified(sig, scheme)
                    }
                    Err(reason) => SignatureStatus::Invalid { reason },
                }
            };
            let (valid, algorithm, fingerprint, identity, scheme, message) = match &status {
                SignatureStatus::ValidTrusted {
                    fingerprint,
                    algorithm,
                    identity,
                    scheme,
                } => (
                    true,
                    algorithm.clone(),
                    Some(fingerprint.clone()),
                    identity.clone(),
                    Some(scheme.clone()),
                    format!(
                        "Good trusted signature on tag '{}' ({}, {})",
                        tag_name,
                        algorithm,
                        identity.as_deref().unwrap_or(&fingerprint[..16])
                    ),
                ),
                SignatureStatus::ValidUntrusted {
                    fingerprint,
                    algorithm,
                    scheme,
                } => (
                    true,
                    algorithm.clone(),
                    Some(fingerprint.clone()),
                    None,
                    Some(scheme.clone()),
                    format!(
                        "Valid but untrusted signature on tag '{}' ({}, {})",
                        tag_name,
                        algorithm,
                        &fingerprint[..16]
                    ),
                ),
                SignatureStatus::Revoked {
                    fingerprint,
                    algorithm,
                    identity,
                    reason,
                } => (
                    false,
                    algorithm.clone(),
                    Some(fingerprint.clone()),
                    identity.clone(),
                    None,
                    format!(
                        "REVOKED signer on tag '{}' ({}{})",
                        tag_name,
                        identity.as_deref().unwrap_or(&fingerprint[..16]),
                        reason
                            .as_deref()
                            .map(|r| format!(": {r}"))
                            .unwrap_or_default()
                    ),
                ),
                SignatureStatus::Unsigned => (
                    false,
                    String::new(),
                    None,
                    None,
                    None,
                    format!("Tag '{}' is unsigned", tag_name),
                ),
                SignatureStatus::Invalid { reason } => (
                    false,
                    tag.pq_signature
                        .as_ref()
                        .map(|s| s.algorithm.clone())
                        .unwrap_or_default(),
                    None,
                    None,
                    None,
                    format!("Bad signature on tag '{}': {}", tag_name, reason),
                ),
            };
            Ok(TagResponse::Verify {
                name: tag_name.to_string(),
                valid,
                algorithm,
                message,
                signature_status: Some(status.status_str().to_string()),
                fingerprint,
                identity,
                scheme,
            })
        }
        _ => Ok(TagResponse::Verify {
            name: tag_name.to_string(),
            valid: false,
            algorithm: String::new(),
            message: format!("Tag '{}' is a lightweight tag (unsigned)", tag_name),
            signature_status: Some("unsigned".to_string()),
            fingerprint: None,
            identity: None,
            scheme: None,
        }),
    }
}
