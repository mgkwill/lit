//! Versioned offline airgap bundles (`lit bundle create|verify|unbundle`).
//!
//! Binary framing (version 1):
//!   - Magic:            `LITBNDL\0` (8 bytes)
//!   - Format version:   `1u32` big-endian (4 bytes)
//!   - Manifest length:  `u64` big-endian (8 bytes)
//!   - Manifest JSON:    UTF-8 `BundleManifest` bytes
//!   - Pack payload:     concatenated zlib-compressed `Object::to_bytes()` entries
//!   - Envelope SHA-256: 32-byte SHA-256 over all preceding bytes
//!
//! Every object carries its strict 192-hex `ObjectHash`, type, pack offset,
//! compressed length, and SHA-256 checksum. An optional `envelope` metadata
//! field reserves a hook point for future detached signatures or encryption
//! without changing v1 object hashes.

use crate::core::refs::{write_ref_cas_locked, ExpectedRef};
use crate::core::{find_repo_root, list_refs, read_head, read_ref, revparse, Object, ObjectHash};
use crate::errors::LitError;
use crate::response::BundleResponse;
use crate::storage::ObjectStore;
use flate2::read::ZlibDecoder;
use flate2::write::ZlibEncoder;
use flate2::Compression;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::{HashMap, HashSet};
use std::fs::{self, File};
use std::io::{BufReader, Read, Seek, SeekFrom, Write};
use std::path::Path;

const BUNDLE_MAGIC: &[u8; 8] = b"LITBNDL\0";
const BUNDLE_VERSION: u32 = 1;
const HEADER_LEN: u64 = 8 + 4 + 8;
const FOOTER_LEN: u64 = 32;
const MAX_MANIFEST_BYTES: u64 = 16 * 1024 * 1024;
const MAX_OBJECT_BYTES: u64 = 64 * 1024 * 1024;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BundleEnvelope {
    /// Envelope mode (`"none"` for plain v1; reserved hook for `"signed"` / `"encrypted"`).
    pub mode: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub key_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub signature: Option<String>,
}

impl Default for BundleEnvelope {
    fn default() -> Self {
        Self {
            mode: "none".to_string(),
            key_id: None,
            signature: None,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BundleRef {
    /// Full ref path relative to `.lit/refs/`, e.g. `heads/main` or `tags/v1`.
    pub name: String,
    /// Strict 192-hex lowercase `ObjectHash`.
    pub hash: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BundleObjectEntry {
    pub hash: String,
    pub object_type: String,
    pub offset: u64,
    pub compressed_len: u64,
    pub sha256: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BundleManifest {
    pub version: u32,
    pub created_at: String,
    pub refs: Vec<BundleRef>,
    pub prerequisites: Vec<String>,
    pub objects: Vec<BundleObjectEntry>,
    pub pack_len: u64,
    pub pack_sha256: String,
    #[serde(default)]
    pub envelope: BundleEnvelope,
}

fn is_strict_hash(s: &str) -> bool {
    ObjectHash::is_full_hex(s) && s.bytes().all(|b| !b.is_ascii_uppercase())
}

fn validate_bundle_ref_name(name: &str) -> Result<(&'static str, &str), LitError> {
    let (kind, rest) = if let Some(n) = name.strip_prefix("heads/") {
        ("heads", n)
    } else if let Some(n) = name.strip_prefix("tags/") {
        ("tags", n)
    } else {
        return Err(format!("Unsupported bundle ref namespace: '{name}'").into());
    };
    super::remote::validate_ref(rest)?;
    if rest.contains("..") || rest.contains('\\') || rest.starts_with('/') || rest.ends_with('/') {
        return Err(format!("Invalid bundle ref name: '{name}'").into());
    }
    Ok((kind, rest))
}

fn expand_ancestor_closure(
    store: &ObjectStore,
    seeds: &[String],
) -> Result<HashSet<String>, LitError> {
    let mut visited = HashSet::new();
    let mut stack: Vec<ObjectHash> = seeds
        .iter()
        .map(|s| ObjectHash::from_hex(s.clone()))
        .collect();
    while let Some(hash) = stack.pop() {
        if !visited.insert(hash.as_str().to_string()) {
            continue;
        }
        let obj = store.read_verified(&hash)?;
        match obj {
            Object::Commit(c) => {
                stack.push(c.tree);
                stack.extend(c.parents);
            }
            Object::Tree(t) => {
                for entry in t.entries {
                    if entry.mode != "160000" {
                        stack.push(entry.hash);
                    }
                }
            }
            Object::Tag(tag) => stack.push(tag.target),
            Object::Blob(_) => {}
        }
    }
    Ok(visited)
}

/// Create a versioned airgap bundle at `output_path`.
///
/// `range` supports:
/// - `None`: all local `heads/*` and `tags/*` (full bundle)
/// - `Some("base..tip")`: incremental bundle containing objects reachable from `tip`
///   and not reachable from `base`, recording `base` as a prerequisite
/// - `Some("ref")`: full bundle for a single ref/commit
pub fn execute_create(
    output_path: String,
    range: Option<String>,
) -> Result<BundleResponse, LitError> {
    let repo_root = find_repo_root()?;
    execute_create_at(&repo_root, Path::new(&output_path), range.as_deref())
}

pub fn execute_create_at(
    repo_root: &Path,
    output_path: &Path,
    range: Option<&str>,
) -> Result<BundleResponse, LitError> {
    if output_path.is_dir() {
        return Err(format!("Bundle path '{}' is a directory", output_path.display()).into());
    }
    let store = ObjectStore::new(repo_root);
    let mut refs: Vec<BundleRef> = Vec::new();
    let mut prerequisites: Vec<String> = Vec::new();

    match range {
        None => {
            for kind in ["heads", "tags"] {
                for r in list_refs(repo_root, kind)? {
                    if !is_strict_hash(&r.hash) {
                        return Err(format!("Ref '{kind}/{}' has invalid hash", r.name).into());
                    }
                    refs.push(BundleRef {
                        name: format!("{kind}/{}", r.name),
                        hash: r.hash,
                    });
                }
            }
            if refs.is_empty() {
                if let Ok(head) = read_head(repo_root) {
                    if is_strict_hash(&head) {
                        refs.push(BundleRef {
                            name: "heads/main".to_string(),
                            hash: head,
                        });
                    }
                }
            }
            refs.sort_by(|a, b| a.name.cmp(&b.name));
        }
        Some(spec) => {
            if let Some((base_spec, tip_spec)) = spec.split_once("..") {
                if base_spec.is_empty() || tip_spec.is_empty() || tip_spec.contains("..") {
                    return Err(format!("Invalid bundle range '{spec}'").into());
                }
                let base_hash = revparse::resolve_rev(repo_root, base_spec)?.to_string();
                let tip_hash = revparse::resolve_rev(repo_root, tip_spec)?.to_string();
                if !is_strict_hash(&base_hash) || !is_strict_hash(&tip_hash) {
                    return Err("Bundle range resolved to an invalid object hash".into());
                }
                prerequisites.push(base_hash);
                let ref_name = resolve_export_ref_name(repo_root, tip_spec)?;
                refs.push(BundleRef {
                    name: ref_name,
                    hash: tip_hash,
                });
            } else {
                let tip_hash = revparse::resolve_rev(repo_root, spec)?.to_string();
                if !is_strict_hash(&tip_hash) {
                    return Err("Bundle ref resolved to an invalid object hash".into());
                }
                let ref_name = resolve_export_ref_name(repo_root, spec)?;
                refs.push(BundleRef {
                    name: ref_name,
                    hash: tip_hash,
                });
            }
        }
    }

    if refs.is_empty() {
        return Err("No refs or commits found to bundle".into());
    }

    let known = expand_ancestor_closure(&store, &prerequisites)?;
    let mut seen = HashSet::new();
    let mut ordered_hashes = Vec::new();
    for r in &refs {
        let needed = crate::network::transport::walk_commit_graph(
            &store,
            &ObjectHash::from_hex(r.hash.clone()),
            &known,
        )?;
        for h in needed {
            if seen.insert(h.as_str().to_string()) {
                ordered_hashes.push(h);
            }
        }
    }

    let mut pack_bytes = Vec::new();
    let mut pack_hasher = Sha256::new();
    let mut object_entries = Vec::with_capacity(ordered_hashes.len());

    for hash in &ordered_hashes {
        let obj = store.read_verified(hash)?;
        let raw = obj.to_bytes();
        if raw.len() as u64 > MAX_OBJECT_BYTES {
            return Err(format!(
            "Object '{hash}' ({} bytes) exceeds maximum bundle object size ({MAX_OBJECT_BYTES} bytes)",
            raw.len()
        )
        .into());
        }
        let mut encoder = ZlibEncoder::new(Vec::new(), Compression::default());
        encoder
            .write_all(&raw)
            .map_err(|e| format!("Compress bundle object: {e}"))?;
        let compressed = encoder
            .finish()
            .map_err(|e| format!("Finish bundle object compression: {e}"))?;
        let obj_sha256 = hex::encode(Sha256::digest(&compressed));
        let offset = pack_bytes.len() as u64;
        let compressed_len = compressed.len() as u64;
        pack_hasher.update(&compressed);
        pack_bytes.extend_from_slice(&compressed);
        object_entries.push(BundleObjectEntry {
            hash: hash.as_str().to_string(),
            object_type: obj.type_name().to_string(),
            offset,
            compressed_len,
            sha256: obj_sha256,
        });
    }

    let manifest = BundleManifest {
        version: BUNDLE_VERSION,
        created_at: chrono::Utc::now().to_rfc3339(),
        refs: refs.clone(),
        prerequisites: prerequisites.clone(),
        objects: object_entries,
        pack_len: pack_bytes.len() as u64,
        pack_sha256: hex::encode(pack_hasher.finalize()),
        envelope: BundleEnvelope::default(),
    };

    let manifest_bytes =
        serde_json::to_vec(&manifest).map_err(|e| format!("Serialize bundle manifest: {e}"))?;
    if manifest_bytes.len() as u64 > MAX_MANIFEST_BYTES {
        return Err("Bundle manifest exceeds maximum allowed size".into());
    }

    let parent = output_path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    fs::create_dir_all(parent).map_err(|e| format!("Create bundle parent directory: {e}"))?;
    let mut tmp =
        tempfile::NamedTempFile::new_in(parent).map_err(|e| format!("Stage bundle file: {e}"))?;

    let mut total_hasher = Sha256::new();
    let mut write_hashed = |data: &[u8]| -> Result<(), LitError> {
        total_hasher.update(data);
        tmp.write_all(data)
            .map_err(|e| format!("Write bundle file: {e}").into())
    };
    write_hashed(BUNDLE_MAGIC)?;
    write_hashed(&BUNDLE_VERSION.to_be_bytes())?;
    write_hashed(&(manifest_bytes.len() as u64).to_be_bytes())?;
    write_hashed(&manifest_bytes)?;
    write_hashed(&pack_bytes)?;
    let footer = total_hasher.finalize();
    tmp.write_all(&footer)
        .map_err(|e| format!("Write bundle checksum footer: {e}"))?;
    tmp.as_file()
        .sync_all()
        .map_err(|e| format!("Sync bundle file: {e}"))?;
    tmp.persist(output_path)
        .map_err(|e| format!("Persist bundle '{}': {}", output_path.display(), e.error))?;

    let object_count = manifest.objects.len();
    let ref_names: Vec<String> = refs.into_iter().map(|r| r.name).collect();
    Ok(BundleResponse::Create {
        path: output_path.display().to_string(),
        version: BUNDLE_VERSION,
        refs: ref_names,
        prerequisites,
        object_count,
        message: format!(
            "Created bundle '{}' (v{BUNDLE_VERSION}, {object_count} objects)",
            output_path.display()
        ),
    })
}

fn resolve_export_ref_name(repo_root: &Path, spec: &str) -> Result<String, LitError> {
    if let Some(branch) = spec.strip_prefix("refs/heads/") {
        super::remote::validate_ref(branch)?;
        return Ok(format!("heads/{branch}"));
    }
    if let Some(tag) = spec.strip_prefix("refs/tags/") {
        super::remote::validate_ref(tag)?;
        return Ok(format!("tags/{tag}"));
    }
    if read_ref(repo_root, &format!("heads/{spec}")).is_ok() {
        super::remote::validate_ref(spec)?;
        return Ok(format!("heads/{spec}"));
    }
    if read_ref(repo_root, &format!("tags/{spec}")).is_ok() {
        super::remote::validate_ref(spec)?;
        return Ok(format!("tags/{spec}"));
    }
    if spec == "HEAD" {
        if let Ok(branch) = crate::core::get_current_branch(repo_root) {
            super::remote::validate_ref(&branch)?;
            return Ok(format!("heads/{branch}"));
        }
    }
    Ok("heads/bundle".to_string())
}

struct VerifiedBundle {
    manifest: BundleManifest,
    objects: HashMap<String, Object>,
}

fn read_and_verify_bundle(bundle_path: &Path) -> Result<VerifiedBundle, LitError> {
    let meta = fs::symlink_metadata(bundle_path)
        .map_err(|e| format!("Cannot inspect bundle '{}': {e}", bundle_path.display()))?;
    if !meta.is_file() {
        return Err(format!(
            "Bundle path '{}' is not a regular file",
            bundle_path.display()
        )
        .into());
    }
    let total_len = meta.len();
    if total_len < HEADER_LEN + FOOTER_LEN {
        return Err("Bundle file is truncated or invalid".into());
    }

    let file = File::open(bundle_path)
        .map_err(|e| format!("Cannot open bundle '{}': {e}", bundle_path.display()))?;
    let mut reader = BufReader::new(file);

    // 1. Verify envelope SHA-256 footer over the entire file content before the footer.
    let body_len = total_len - FOOTER_LEN;
    let mut file_hasher = Sha256::new();
    let mut remaining = body_len;
    let mut buf = [0u8; 64 * 1024];
    while remaining > 0 {
        let to_read = (remaining as usize).min(buf.len());
        let n = reader
            .read(&mut buf[..to_read])
            .map_err(|e| format!("Read bundle: {e}"))?;
        if n == 0 {
            return Err("Bundle file ended unexpectedly".into());
        }
        file_hasher.update(&buf[..n]);
        remaining -= n as u64;
    }
    let mut stored_footer = [0u8; 32];
    reader
        .read_exact(&mut stored_footer)
        .map_err(|e| format!("Read bundle checksum footer: {e}"))?;
    let computed_footer = file_hasher.finalize();
    if !bool::from(subtle::ConstantTimeEq::ct_eq(
        computed_footer.as_slice(),
        &stored_footer,
    )) {
        return Err("Bundle integrity check failed: SHA-256 footer mismatch".into());
    }

    // 2. Rewind the SAME open file handle (prevents TOCTOU substitution after checksum check).
    reader
        .seek(SeekFrom::Start(0))
        .map_err(|e| format!("Rewind bundle '{}': {e}", bundle_path.display()))?;

    let mut magic = [0u8; 8];
    reader
        .read_exact(&mut magic)
        .map_err(|e| format!("Read bundle magic: {e}"))?;
    if &magic != BUNDLE_MAGIC {
        return Err("Invalid bundle magic header".into());
    }

    let mut version_bytes = [0u8; 4];
    reader
        .read_exact(&mut version_bytes)
        .map_err(|e| format!("Read bundle version: {e}"))?;
    let version = u32::from_be_bytes(version_bytes);
    if version != BUNDLE_VERSION {
        return Err(format!("Unsupported bundle format version: {version}").into());
    }

    let mut manifest_len_bytes = [0u8; 8];
    reader
        .read_exact(&mut manifest_len_bytes)
        .map_err(|e| format!("Read bundle manifest length: {e}"))?;
    let manifest_len = u64::from_be_bytes(manifest_len_bytes);
    if manifest_len == 0 || manifest_len > MAX_MANIFEST_BYTES {
        return Err("Invalid bundle manifest length".into());
    }
    let expected_pack_len = body_len
        .checked_sub(HEADER_LEN + manifest_len)
        .ok_or("Bundle manifest exceeds file size")?;

    let mut manifest_bytes = vec![0u8; manifest_len as usize];
    reader
        .read_exact(&mut manifest_bytes)
        .map_err(|e| format!("Read bundle manifest: {e}"))?;
    let manifest: BundleManifest = serde_json::from_slice(&manifest_bytes)
        .map_err(|e| format!("Invalid bundle manifest JSON: {e}"))?;
    if manifest.version != BUNDLE_VERSION {
        return Err(format!("Bundle manifest version mismatch: {}", manifest.version).into());
    }
    if manifest.pack_len != expected_pack_len {
        return Err("Bundle pack length does not match manifest".into());
    }

    // 3. Validate refs (syntax, duplicates, file/dir prefix conflicts) & prerequisites.
    let mut seen_refs = HashSet::new();
    for r in &manifest.refs {
        validate_bundle_ref_name(&r.name)?;
        if !is_strict_hash(&r.hash) {
            return Err(format!("Bundle ref '{}' has invalid 192-hex hash", r.name).into());
        }
        if !seen_refs.insert(r.name.clone()) {
            return Err(format!("Duplicate ref '{}' in bundle", r.name).into());
        }
    }
    for name in &seen_refs {
        let prefix = format!("{name}/");
        if seen_refs.iter().any(|other| other.starts_with(&prefix)) {
            return Err(format!("Conflicting ref file/directory prefix at '{name}'").into());
        }
    }
    for prereq in &manifest.prerequisites {
        if !is_strict_hash(prereq) {
            return Err("Bundle prerequisite has invalid 192-hex hash".into());
        }
    }

    // 4. Read pack payload and verify pack SHA-256.
    let mut pack = vec![0u8; expected_pack_len as usize];
    reader
        .read_exact(&mut pack)
        .map_err(|e| format!("Read bundle pack payload: {e}"))?;
    let actual_pack_sha = hex::encode(Sha256::digest(&pack));
    if !bool::from(subtle::ConstantTimeEq::ct_eq(
        actual_pack_sha.as_bytes(),
        manifest.pack_sha256.as_bytes(),
    )) {
        return Err("Bundle pack SHA-256 checksum mismatch".into());
    }

    // 5. Verify every object entry (bounds, no overlap, SHA-256, bounded zlib, ObjectHash).
    const MAX_BUNDLE_UNCOMPRESSED_BYTES: u64 = 256 * 1024 * 1024;
    let mut total_uncompressed: u64 = 0;
    let mut objects = HashMap::with_capacity(manifest.objects.len());
    let mut cursor = 0u64;
    for entry in &manifest.objects {
        if !is_strict_hash(&entry.hash) {
            return Err("Bundle object entry has invalid 192-hex hash".into());
        }
        if entry.offset != cursor {
            return Err("Bundle object entry offsets are non-contiguous or overlapping".into());
        }
        let end = entry
            .offset
            .checked_add(entry.compressed_len)
            .ok_or("Bundle object offset overflow")?;
        if end > manifest.pack_len {
            return Err("Bundle object entry exceeds pack boundary".into());
        }
        let slice = &pack[entry.offset as usize..end as usize];
        let actual_sha = hex::encode(Sha256::digest(slice));
        if actual_sha != entry.sha256 {
            return Err(format!("Bundle object '{}' checksum mismatch", entry.hash).into());
        }
        let decoder = ZlibDecoder::new(slice);
        let mut raw = Vec::new();
        decoder
            .take(MAX_OBJECT_BYTES + 1)
            .read_to_end(&mut raw)
            .map_err(|e| format!("Decompress bundle object '{}': {e}", entry.hash))?;
        if raw.len() as u64 > MAX_OBJECT_BYTES {
            return Err("Bundle object exceeds maximum allowed size".into());
        }
        total_uncompressed = total_uncompressed
            .checked_add(raw.len() as u64)
            .ok_or("Bundle uncompressed size overflow")?;
        if total_uncompressed > MAX_BUNDLE_UNCOMPRESSED_BYTES {
            return Err("Bundle uncompressed payload exceeds maximum memory limit".into());
        }
        let obj = Object::from_bytes(&raw)?;
        if obj.type_name() != entry.object_type {
            return Err(format!("Bundle object '{}' type mismatch", entry.hash).into());
        }
        if obj.hash().as_str() != entry.hash {
            return Err(format!(
                "Bundle object hash verification failed: expected {}, got {}",
                entry.hash,
                obj.hash()
            )
            .into());
        }
        if objects.insert(entry.hash.clone(), obj).is_some() {
            return Err(format!("Duplicate object '{}' in bundle", entry.hash).into());
        }
        cursor = end;
    }
    if cursor != manifest.pack_len {
        return Err("Bundle pack contains trailing unindexed bytes".into());
    }

    Ok(VerifiedBundle { manifest, objects })
}

fn check_prerequisites(repo_root: &Path, prerequisites: &[String]) -> Vec<String> {
    let store = ObjectStore::new(repo_root);
    prerequisites
        .iter()
        .filter(|h| {
            store
                .read_verified(&ObjectHash::from_hex((*h).clone()))
                .is_err()
        })
        .cloned()
        .collect()
}

fn verify_closure(verified: &VerifiedBundle, store: Option<&ObjectStore>) -> Result<(), LitError> {
    let prereqs: HashSet<&str> = verified
        .manifest
        .prerequisites
        .iter()
        .map(String::as_str)
        .collect();
    let check_obj = |hash: &str, expected_kind: Option<&str>| -> Result<(), LitError> {
        if let Some(obj) = verified.objects.get(hash) {
            if let Some(want) = expected_kind {
                if obj.type_name() != want {
                    return Err(format!(
                        "Bundle object '{hash}' has wrong type: expected {want}, got {}",
                        obj.type_name()
                    )
                    .into());
                }
            }
            return Ok(());
        }
        if prereqs.contains(hash) {
            if let Some(s) = store {
                if let Ok(obj) = s.read_verified(&ObjectHash::from_hex(hash.to_string())) {
                    if let Some(want) = expected_kind {
                        if obj.type_name() != want {
                            return Err(format!(
                                "Prerequisite '{hash}' has wrong type: expected {want}, got {}",
                                obj.type_name()
                            )
                            .into());
                        }
                    }
                }
            }
            return Ok(());
        }
        match store {
            Some(s) => {
                let obj = s
                    .read_verified(&ObjectHash::from_hex(hash.to_string()))
                    .map_err(|_| {
                        format!("Object '{hash}' is missing or corrupt in bundle and repository")
                    })?;
                if let Some(want) = expected_kind {
                    if obj.type_name() != want {
                        return Err(format!(
                            "Repository object '{hash}' has wrong type: expected {want}, got {}",
                            obj.type_name()
                        )
                        .into());
                    }
                }
                Ok(())
            }
            None => Err(format!("Object '{hash}' is missing from bundle").into()),
        }
    };

    for r in &verified.manifest.refs {
        let (kind, _) = validate_bundle_ref_name(&r.name)?;
        check_obj(&r.hash, None)?;
        if let Some(obj) = verified.objects.get(&r.hash) {
            match kind {
                "heads" if !matches!(obj, Object::Commit(_)) => {
                    return Err(
                        format!("Bundle branch '{}' does not point to a commit", r.name).into(),
                    );
                }
                "tags" if !matches!(obj, Object::Commit(_) | Object::Tag(_)) => {
                    return Err(format!(
                        "Bundle tag '{}' does not point to a commit or tag",
                        r.name
                    )
                    .into());
                }
                _ => {}
            }
        }
    }

    for (hash, obj) in &verified.objects {
        match obj {
            Object::Commit(c) => {
                check_obj(c.tree.as_str(), Some("tree"))?;
                for p in &c.parents {
                    check_obj(p.as_str(), Some("commit"))?;
                }
            }
            Object::Tree(t) => {
                for e in &t.entries {
                    crate::network::transport::validate_tree_entry(e)?;
                    if e.mode == "160000" {
                        continue;
                    }
                    let want = if matches!(e.mode.as_str(), "040000" | "40000") {
                        "tree"
                    } else {
                        "blob"
                    };
                    check_obj(e.hash.as_str(), Some(want))?;
                }
            }
            Object::Tag(tag) => {
                let want = match tag.target_type.as_str() {
                    "commit" => "commit",
                    "tree" => "tree",
                    "blob" => "blob",
                    "tag" => "tag",
                    other => {
                        return Err(
                            format!("Tag '{hash}' has invalid target_type '{other}'").into()
                        );
                    }
                };
                check_obj(tag.target.as_str(), Some(want))?;
            }
            Object::Blob(_) => {}
        }
    }
    Ok(())
}

/// Verify a bundle's integrity, checksums, object hashes, and (if inside a repo) prerequisites.
pub fn execute_verify(bundle_path: String) -> Result<BundleResponse, LitError> {
    let repo_root = find_repo_root().ok();
    execute_verify_at(Path::new(&bundle_path), repo_root.as_deref())
}

pub fn execute_verify_at(
    bundle_path: &Path,
    repo_root: Option<&Path>,
) -> Result<BundleResponse, LitError> {
    let verified = read_and_verify_bundle(bundle_path)?;
    let missing_prerequisites = match repo_root {
        Some(root) => check_prerequisites(root, &verified.manifest.prerequisites),
        None => verified.manifest.prerequisites.clone(),
    };
    if missing_prerequisites.is_empty() {
        let store = repo_root.map(ObjectStore::new);
        verify_closure(&verified, store.as_ref())?;
    }
    if let Some(root) = repo_root {
        if missing_prerequisites.is_empty() && !verified.manifest.prerequisites.is_empty() {
            let prereq_hashes: Vec<ObjectHash> = verified
                .manifest
                .prerequisites
                .iter()
                .map(|h| ObjectHash::from_hex(h.clone()))
                .collect();
            crate::network::transport::verify_object_closure(
                &ObjectStore::new(root),
                &prereq_hashes,
            )
            .map_err(|e| format!("Prerequisite graph verification failed: {e}"))?;
        }
    }
    let valid = missing_prerequisites.is_empty();
    let ref_names: Vec<String> = verified
        .manifest
        .refs
        .iter()
        .map(|r| r.name.clone())
        .collect();
    let object_count = verified.manifest.objects.len();
    let message = if valid {
        format!(
            "Bundle '{}' is valid (v{}, {object_count} objects, {} refs)",
            bundle_path.display(),
            verified.manifest.version,
            ref_names.len()
        )
    } else {
        format!(
            "Bundle '{}' integrity OK, but {} prerequisite(s) missing",
            bundle_path.display(),
            missing_prerequisites.len()
        )
    };
    Ok(BundleResponse::Verify {
        path: bundle_path.display().to_string(),
        valid,
        version: verified.manifest.version,
        refs: ref_names,
        prerequisites: verified.manifest.prerequisites,
        missing_prerequisites,
        object_count,
        message,
    })
}

/// Verify and apply a bundle offline into the current repository.
pub fn execute_unbundle(bundle_path: String, force: bool) -> Result<BundleResponse, LitError> {
    let repo_root = find_repo_root()?;
    execute_unbundle_at(&repo_root, Path::new(&bundle_path), force)
}

pub fn execute_unbundle_at(
    repo_root: &Path,
    bundle_path: &Path,
    force: bool,
) -> Result<BundleResponse, LitError> {
    let verified = read_and_verify_bundle(bundle_path)?;
    let missing = check_prerequisites(repo_root, &verified.manifest.prerequisites);
    if !missing.is_empty() {
        return Err(format!(
            "Cannot unbundle: missing {} prerequisite commit(s): {}",
            missing.len(),
            missing
                .iter()
                .map(|h| &h[..16.min(h.len())])
                .collect::<Vec<_>>()
                .join(", ")
        )
        .into());
    }
    let _lock = super::transaction::lock_writes(repo_root)?;
    let store = ObjectStore::new(repo_root);
    verify_closure(&verified, Some(&store))?;
    // HIGH-01: Verify full transitive graph closure of every prerequisite before publishing refs.
    if !verified.manifest.prerequisites.is_empty() {
        let prereq_hashes: Vec<ObjectHash> = verified
            .manifest
            .prerequisites
            .iter()
            .map(|h| ObjectHash::from_hex(h.clone()))
            .collect();
        crate::network::transport::verify_object_closure(&store, &prereq_hashes).map_err(|e| {
            format!("Cannot unbundle: prerequisite graph is corrupt or incomplete: {e}")
        })?;
    }

    // Persist verified objects before publishing any refs.
    // Also verify any pre-existing local copies so corrupt store entries cannot pass unbundle.
    let mut imported = 0usize;
    for obj in verified.objects.values() {
        let hash = obj.hash();
        if store.exists(&hash) {
            store.read_verified(&hash).map_err(|e| {
                format!("Existing repository object '{hash}' failed integrity check: {e}")
            })?;
        } else {
            store.write(obj)?;
            imported += 1;
        }
    }

    // Validate ref targets and fast-forward constraints before mutating refs.
    let mut planned = Vec::with_capacity(verified.manifest.refs.len());
    for r in &verified.manifest.refs {
        let (kind, _name) = validate_bundle_ref_name(&r.name)?;
        let next = ObjectHash::from_hex(r.hash.clone());
        let obj = store.read_verified(&next)?;
        match kind {
            "heads" if !matches!(obj, Object::Commit(_)) => {
                return Err(
                    format!("Bundle branch '{}' does not point to a commit", r.name).into(),
                );
            }
            "tags" if !matches!(obj, Object::Commit(_) | Object::Tag(_)) => {
                return Err(
                    format!("Bundle tag '{}' does not point to a commit or tag", r.name).into(),
                );
            }
            _ => {}
        }
        let current = read_ref(repo_root, &r.name).ok();
        let expected = match (&current, force, kind) {
            (None, _, _) => ExpectedRef::Absent,
            (Some(old), _, _) if old == &r.hash => continue,
            (Some(old), false, "heads") => {
                let is_ff = crate::core::merge::is_ancestor(
                    &store,
                    &ObjectHash::from_hex(old.clone()),
                    &next,
                )?;
                if !is_ff {
                    return Err(format!(
                        "Refusing non-fast-forward update on '{}' (use --force)",
                        r.name
                    )
                    .into());
                }
                ExpectedRef::Exact(old.clone())
            }
            (Some(_), false, "tags") => {
                return Err(
                    format!("Tag '{}' already exists (use --force to overwrite)", r.name).into(),
                );
            }
            (Some(old), true, _) => ExpectedRef::Exact(old.clone()),
            (Some(_), false, other) => {
                return Err(format!("Unsupported bundle ref namespace '{other}'").into());
            }
        };
        planned.push((r.name.clone(), r.hash.clone(), expected));
    }

    let mut refs_updated = Vec::with_capacity(planned.len());
    for (name, hash, expected) in planned {
        write_ref_cas_locked(repo_root, &name, expected, &hash)?;
        refs_updated.push(name);
    }

    Ok(BundleResponse::Unbundle {
        path: bundle_path.display().to_string(),
        refs_updated: refs_updated.clone(),
        objects_imported: imported,
        message: format!(
            "Unbundled '{}': {imported} new objects, {} refs updated",
            bundle_path.display(),
            refs_updated.len()
        ),
    })
}
