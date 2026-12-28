//! Isolated native Lit transport endpoints (`/api/v1/transport/*` and `/api/v2/transport/*`).
//!
//! Kept strictly separate from the REST command router in `serve.rs` so that
//! `--daemon` and `--stdio` modes can NEVER expose arbitrary repository commands.

use crate::core::refs::ExpectedRef;
use crate::core::{Object, ObjectHash};
use crate::errors::{ErrorCode, LitError};
use crate::response::ServeResponse;
use crate::storage::ObjectStore;
use sha2::Digest;
use std::collections::{HashMap, HashSet};
use std::fs::{self, OpenOptions};
use std::io::{BufRead, BufReader, BufWriter, Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::{Component, Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime};
use tiny_http::Method;

/// Maximum decompressed object payload accepted by the server (64 MiB).
const MAX_DECOMPRESSED_BYTES: u64 = 64 * 1024 * 1024;
/// Maximum total compressed object size accepted so every uploaded object is
/// guaranteed downloadable within `MAX_BATCH_DOWNLOAD_BYTES` / `MAX_DAEMON_LINE_BYTES` (11 MiB -> ~14.7 MiB base64).
const MAX_COMPRESSED_OBJECT_BYTES: u64 = 11 * 1024 * 1024;
/// Maximum decoded bytes allowed in a single upload chunk (512 KiB).
const MAX_CHUNK_BYTES: usize = 512 * 1024;
/// Default response budget for batched object downloads (8 MiB JSON data).
const DEFAULT_BATCH_DOWNLOAD_BYTES: usize = 8 * 1024 * 1024;
/// Hard cap for batched object downloads (16 MiB).
const MAX_BATCH_DOWNLOAD_BYTES: usize = 16 * 1024 * 1024;
/// Maximum line frame accepted by the `lit://` TCP daemon (16 MiB).
pub const MAX_DAEMON_LINE_BYTES: usize = 16 * 1024 * 1024;
/// Maximum upload identifier length.
const MAX_UPLOAD_ID_LEN: usize = 64;
/// TTL for abandoned partial upload files.
const UPLOAD_TTL_SECS: u64 = 3600;
/// Maximum simultaneous staged upload sessions per staging directory.
const MAX_ACTIVE_UPLOADS: usize = 64;
/// Maximum aggregate staged bytes allowed per staging directory (256 MiB).
const MAX_TOTAL_STAGED_BYTES: u64 = 256 * 1024 * 1024;
/// Process-wide lock table serializing concurrent chunks for the same upload_id.
static UPLOAD_LOCKS: std::sync::LazyLock<Mutex<HashMap<String, Arc<Mutex<()>>>>> =
    std::sync::LazyLock::new(|| Mutex::new(HashMap::new()));

fn acquire_upload_lock(upload_id: &str) -> Arc<Mutex<()>> {
    let mut table = UPLOAD_LOCKS.lock().unwrap_or_else(|e| e.into_inner());
    table
        .entry(upload_id.to_owned())
        .or_insert_with(|| Arc::new(Mutex::new(())))
        .clone()
}

fn check_staging_quota(
    staging_dir: &Path,
    new_part_path: &Path,
    total_size: u64,
) -> Result<(), (u16, &'static str)> {
    if new_part_path.symlink_metadata().is_ok() {
        return Ok(());
    }
    let Ok(entries) = fs::read_dir(staging_dir) else {
        return Ok(());
    };
    let mut active = 0usize;
    let mut total_bytes = 0u64;
    for entry in entries.flatten() {
        let p = entry.path();
        if p.extension().and_then(|e| e.to_str()) != Some("part") {
            continue;
        }
        active += 1;
        if let Ok(meta) = entry.metadata() {
            total_bytes = total_bytes.saturating_add(meta.len());
        }
    }
    if active >= MAX_ACTIVE_UPLOADS {
        return Err((429, "Too many active chunked upload sessions"));
    }
    if total_bytes.saturating_add(total_size) > MAX_TOTAL_STAGED_BYTES {
        return Err((507, "Upload staging quota exceeded"));
    }
    Ok(())
}

fn check_or_bind_upload_meta(
    staging_dir: &Path,
    upload_id: &str,
    target_hash: &str,
    total_size: u64,
) -> Result<(), (u16, &'static str, &'static str)> {
    let meta_path = staging_dir.join(format!("{upload_id}.meta"));
    let expected = format!("{target_hash} {total_size}\n");
    match fs::read_to_string(&meta_path) {
        Ok(existing) => {
            if existing != expected {
                return Err((
                    409,
                    "UPLOAD_MISMATCH",
                    "Upload session parameters do not match existing stage",
                ));
            }
            Ok(())
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            let mut opts = fs::OpenOptions::new();
            opts.write(true).create_new(true);
            #[cfg(unix)]
            {
                use std::os::unix::fs::OpenOptionsExt;
                opts.mode(0o600).custom_flags(libc::O_NOFOLLOW);
            }
            let mut f = opts
                .open(&meta_path)
                .map_err(|_| (409, "UPLOAD_MISMATCH", "Upload session metadata conflict"))?;
            f.write_all(expected.as_bytes())
                .map_err(|_| (500, "IO_ERROR", "Failed to write upload metadata"))?;
            Ok(())
        }
        Err(_) => Err((500, "IO_ERROR", "Failed to read upload metadata")),
    }
}

fn remove_upload_stage(staging_dir: &Path, upload_id: &str) {
    let _ = fs::remove_file(staging_dir.join(format!("{upload_id}.part")));
    let _ = fs::remove_file(staging_dir.join(format!("{upload_id}.meta")));
}
/// Daemon socket read/write timeout.
const DAEMON_IO_TIMEOUT: Duration = Duration::from_secs(60);

/// Maximum number of objects returned in a single missing-check batch.
const MAX_MISSING_CHECK_HASHES: usize = 2048;
/// Maximum number of hashes accepted in a single batch download request.
const MAX_BATCH_HASHES: usize = 2048;
/// Maximum number of LFS objects accepted in a single batch request.
const MAX_LFS_BATCH_OBJECTS: usize = 512;
/// Magic header for encrypted LFS chunked staging files (`[magic: 4][received_plain: u64 BE][frame_count: u32 BE]`).
const ENCRYPTED_STAGE_MAGIC: &[u8; 4] = b"LLFS";
/// Fixed size of the encrypted LFS staging header.
const ENCRYPTED_STAGE_HEADER_LEN: u64 = 16;
/// Maximum number of encrypted frames permitted in a single LFS staging file.
const MAX_LFS_STAGE_FRAMES: u32 = 4096;
/// Hard ceiling on total physical bytes of an encrypted LFS staging file.
const MAX_ENCRYPTED_STAGE_BYTES: u64 = MAX_DECOMPRESSED_BYTES
    + (MAX_LFS_STAGE_FRAMES as u64) * (8 + crate::crypto::encryption::ENCRYPTION_OVERHEAD as u64)
    + ENCRYPTED_STAGE_HEADER_LEN;

/// Route a native transport request. Returns `Some(result)` when `path` belongs
/// to `/api/v1/transport/*` or `/api/v2/transport/*`, or `None` otherwise.
pub fn route_transport_request(
    method: Method,
    url: &str,
    body: &str,
    repo_root: &Path,
) -> Option<Result<(u16, String), LitError>> {
    let path = url.split('?').next().unwrap_or(url);
    if path.starts_with("/api/v2/transport/") {
        Some(handle_v2(method, url, path, body, repo_root))
    } else if path.starts_with("/api/v1/transport/") {
        Some(handle_v1(method, url, path, body, repo_root))
    } else {
        None
    }
}

fn error_json(status: u16, code: &str, message: &str) -> (u16, String) {
    (
        status,
        serde_json::json!({
            "status": "error",
            "error": {"code": code, "message": message}
        })
        .to_string(),
    )
}

fn list_refs_json(repo_root: &Path, kind: &str) -> Result<serde_json::Value, LitError> {
    let mut refs = Vec::new();
    if kind == "all" || kind == "heads" {
        let head_refs = crate::core::refs::list_refs(repo_root, "heads")?;
        for r in head_refs {
            refs.push(serde_json::json!({"kind": "heads", "name": r.name, "hash": r.hash}));
        }
    }
    if kind == "all" || kind == "tags" {
        let tag_refs = crate::core::refs::list_refs(repo_root, "tags")?;
        for r in tag_refs {
            refs.push(serde_json::json!({"kind": "tags", "name": r.name, "hash": r.hash}));
        }
    }
    Ok(serde_json::json!({"refs": refs}))
}

fn handle_v1(
    method: Method,
    url: &str,
    path: &str,
    body: &str,
    repo_root: &Path,
) -> Result<(u16, String), LitError> {
    match (method, path) {
        (Method::Get, "/api/v1/transport/refs") => {
            let kind = parse_query_param(url, "kind").unwrap_or_else(|| "all".to_string());
            Ok((200, list_refs_json(repo_root, &kind)?.to_string()))
        }

        (Method::Get, "/api/v1/transport/head") => {
            let head = crate::network::transport::read_remote_head(repo_root)?;
            Ok((200, serde_json::json!({"head": head.trim()}).to_string()))
        }

        (Method::Get, p) if p.starts_with("/api/v1/transport/refs/heads/") => {
            let branch = &p["/api/v1/transport/refs/heads/".len()..];
            if !is_valid_ref(branch) {
                return Ok(error_json(400, "INVALID_INPUT", "Invalid branch name"));
            }
            let hash = crate::core::refs::read_ref(repo_root, &format!("heads/{}", branch))?;
            Ok((
                200,
                serde_json::json!({"branch": branch, "hash": hash}).to_string(),
            ))
        }

        (Method::Get, p)
            if p.starts_with("/api/v1/transport/objects/") && p.ends_with("/exists") =>
        {
            let Some(hash_str) = p
                .strip_prefix("/api/v1/transport/objects/")
                .and_then(|rest| rest.strip_suffix("/exists"))
            else {
                return Ok(error_json(400, "INVALID_INPUT", "Invalid object hash"));
            };
            if !is_valid_hex_hash(hash_str) {
                return Ok(error_json(400, "INVALID_INPUT", "Invalid object hash"));
            }
            let store = ObjectStore::new(repo_root);
            let exists = store.exists(&ObjectHash::from_hex(hash_str.to_string()));
            Ok((
                200,
                serde_json::json!({"hash": hash_str, "exists": exists}).to_string(),
            ))
        }

        (Method::Get, p) if p.starts_with("/api/v1/transport/objects/") => {
            let hash_str = &p["/api/v1/transport/objects/".len()..];
            if !is_valid_hex_hash(hash_str) {
                return Ok(error_json(400, "INVALID_INPUT", "Invalid object hash"));
            }
            let store = ObjectStore::new(repo_root);
            let hash = ObjectHash::from_hex(hash_str.to_string());
            let obj = store.read_verified(&hash)?;
            let b64 = encode_object_b64(&obj)?;
            Ok((
                200,
                serde_json::json!({"hash": hash_str, "data": b64}).to_string(),
            ))
        }

        (Method::Post, "/api/v1/transport/objects") => handle_upload_objects(body, repo_root),

        (Method::Put, p) if p.starts_with("/api/v1/transport/refs/heads/") => {
            let branch = &p["/api/v1/transport/refs/heads/".len()..];
            if !is_valid_ref(branch) {
                return Ok(error_json(400, "INVALID_INPUT", "Invalid branch name"));
            }
            let payload: serde_json::Value =
                serde_json::from_str(body).map_err(|e| format!("Invalid JSON: {}", e))?;
            let hash = payload
                .get("hash")
                .and_then(|v| v.as_str())
                .ok_or("Missing 'hash' field")?;
            if !is_valid_hex_hash(hash) {
                return Ok(error_json(400, "INVALID_INPUT", "Invalid object hash"));
            }
            let force = payload
                .get("force")
                .and_then(|v| v.as_bool())
                .unwrap_or(false);

            match update_remote_ref_cas(repo_root, "heads", branch, hash, None, force) {
                Ok(()) => Ok((
                    200,
                    serde_json::json!({"branch": branch, "hash": hash, "updated": true})
                        .to_string(),
                )),
                Err((status, msg)) => Ok(error_json(
                    status,
                    if status == 409 {
                        "REF_CONFLICT"
                    } else {
                        "INVALID_INPUT"
                    },
                    &msg,
                )),
            }
        }

        (Method::Post, "/api/v1/transport/negotiate") => handle_negotiate(body, repo_root, false),

        _ => Ok(error_json(404, "NOT_FOUND", "Transport endpoint not found")),
    }
}

fn handle_v2(
    method: Method,
    url: &str,
    path: &str,
    body: &str,
    repo_root: &Path,
) -> Result<(u16, String), LitError> {
    match (method, path) {
        (Method::Get, "/api/v2/transport/capabilities") => Ok((
            200,
            serde_json::json!({
                "protocol_version": 2,
                "features": [
                    "batch_download",
                    "batch_upload",
                    "chunked_upload",
                    "frontier_negotiate",
                    "missing_check",
                    "cas_refs",
                    "ref_delete",
                    "tags",
                    "lfs_batch",
                ],
                "max_chunk_bytes": MAX_CHUNK_BYTES,
                "max_object_bytes": MAX_DECOMPRESSED_BYTES,
                "max_batch_download_bytes": MAX_BATCH_DOWNLOAD_BYTES,
            })
            .to_string(),
        )),

        (Method::Get, "/api/v2/transport/refs") => {
            let kind = parse_query_param(url, "kind").unwrap_or_else(|| "all".to_string());
            if !matches!(kind.as_str(), "all" | "heads" | "tags") {
                return Ok(error_json(400, "INVALID_INPUT", "Invalid ref kind"));
            }
            Ok((200, list_refs_json(repo_root, &kind)?.to_string()))
        }

        (Method::Get, "/api/v2/transport/head") => {
            let head = crate::network::transport::read_remote_head(repo_root)?;
            Ok((200, serde_json::json!({"head": head.trim()}).to_string()))
        }

        (Method::Get, p) if p.starts_with("/api/v2/transport/refs/") => {
            let Some((kind, name)) = split_ref_path(&p["/api/v2/transport/refs/".len()..]) else {
                return Ok(error_json(400, "INVALID_INPUT", "Invalid ref path"));
            };
            let hash = crate::core::refs::read_ref(repo_root, &format!("{kind}/{name}"))?;
            Ok((
                200,
                serde_json::json!({"kind": kind, "name": name, "hash": hash}).to_string(),
            ))
        }

        (Method::Put, p) if p.starts_with("/api/v2/transport/refs/") => {
            let Some((kind, name)) = split_ref_path(&p["/api/v2/transport/refs/".len()..]) else {
                return Ok(error_json(400, "INVALID_INPUT", "Invalid ref path"));
            };
            let payload: serde_json::Value =
                serde_json::from_str(body).map_err(|e| format!("Invalid JSON: {}", e))?;
            let hash = match payload.get("hash").and_then(|v| v.as_str()) {
                Some(h) if is_valid_hex_hash(h) => h,
                _ => {
                    return Ok(error_json(
                        400,
                        "INVALID_INPUT",
                        "Missing or invalid 192-hex 'hash' field",
                    ))
                }
            };
            let force = payload
                .get("force")
                .and_then(|v| v.as_bool())
                .unwrap_or(false);
            let expected = match parse_expected_ref(&payload) {
                Ok(exp) => exp,
                Err(msg) => return Ok(error_json(400, "INVALID_INPUT", &msg)),
            };
            match update_remote_ref_cas(repo_root, kind, name, hash, expected, force) {
                Ok(()) => Ok((
                    200,
                    serde_json::json!({"kind": kind, "name": name, "hash": hash, "updated": true})
                        .to_string(),
                )),
                Err((status, msg)) => Ok(error_json(
                    status,
                    if status == 409 {
                        "REF_CONFLICT"
                    } else {
                        "INVALID_INPUT"
                    },
                    &msg,
                )),
            }
        }

        (Method::Delete, p) if p.starts_with("/api/v2/transport/refs/") => {
            let Some((kind, name)) = split_ref_path(&p["/api/v2/transport/refs/".len()..]) else {
                return Ok(error_json(400, "INVALID_INPUT", "Invalid ref path"));
            };
            // MED-07: Preserve query-string lease unless body explicitly supplies one; reject conflicts.
            let query_expected = match parse_query_param(url, "expected") {
                Some(raw) if raw == "any" => Some(ExpectedRef::Any),
                Some(raw) if is_valid_hex_hash(&raw) => Some(ExpectedRef::Exact(raw)),
                Some(_) => {
                    return Ok(error_json(
                        400,
                        "INVALID_INPUT",
                        "Invalid 'expected' hash query parameter",
                    ));
                }
                None => None,
            };
            let body_expected = if !body.trim().is_empty() {
                let payload: serde_json::Value =
                    serde_json::from_str(body).map_err(|e| format!("Invalid JSON: {}", e))?;
                match parse_expected_ref(&payload) {
                    Ok(exp) => exp,
                    Err(msg) => return Ok(error_json(400, "INVALID_INPUT", &msg)),
                }
            } else {
                None
            };
            let expected = match (body_expected, query_expected) {
                (Some(b), Some(q)) if b != q => {
                    return Ok(error_json(
                        400,
                        "INVALID_INPUT",
                        "Conflicting 'expected' values in body and query",
                    ));
                }
                (Some(b), _) => Some(b),
                (None, Some(q)) => Some(q),
                (None, None) => None,
            };

            match delete_remote_ref_cas(repo_root, kind, name, expected) {
                Ok(()) => Ok((
                    200,
                    serde_json::json!({"kind": kind, "name": name, "deleted": true}).to_string(),
                )),
                Err((status, msg)) => Ok(error_json(
                    status,
                    if status == 409 {
                        "REF_CONFLICT"
                    } else if status == 404 {
                        "NOT_FOUND"
                    } else {
                        "INVALID_INPUT"
                    },
                    &msg,
                )),
            }
        }

        (Method::Post, "/api/v2/transport/negotiate") => handle_negotiate(body, repo_root, true),

        (Method::Post, "/api/v2/transport/objects/missing") => {
            let payload: serde_json::Value =
                serde_json::from_str(body).map_err(|e| format!("Invalid JSON: {}", e))?;
            let Some(hashes) = payload.get("hashes").and_then(|v| v.as_array()) else {
                return Ok(error_json(400, "INVALID_INPUT", "Missing 'hashes' array"));
            };
            if hashes.len() > MAX_MISSING_CHECK_HASHES {
                return Ok(error_json(
                    413,
                    "INVALID_INPUT",
                    "Too many hashes in missing check request",
                ));
            }
            let store = ObjectStore::new(repo_root);
            let mut missing = Vec::new();
            for entry in hashes {
                let Some(h) = entry.as_str().filter(|s| is_valid_hex_hash(s)) else {
                    return Ok(error_json(400, "INVALID_INPUT", "Invalid object hash"));
                };
                if !store.exists(&ObjectHash::from_hex(h.to_string())) {
                    missing.push(h.to_string());
                }
            }
            Ok((200, serde_json::json!({"missing": missing}).to_string()))
        }

        (Method::Post, "/api/v2/transport/objects/batch") => {
            let payload: serde_json::Value =
                serde_json::from_str(body).map_err(|e| format!("Invalid JSON: {}", e))?;
            let Some(hashes) = payload.get("hashes").and_then(|v| v.as_array()) else {
                return Ok(error_json(400, "INVALID_INPUT", "Missing 'hashes' array"));
            };
            if hashes.len() > MAX_BATCH_HASHES {
                return Ok(error_json(
                    413,
                    "INVALID_INPUT",
                    "Too many hashes in batch download request",
                ));
            }
            let max_bytes = payload
                .get("max_bytes")
                .and_then(|v| v.as_u64())
                .map(|v| (v as usize).clamp(4096, MAX_BATCH_DOWNLOAD_BYTES))
                .unwrap_or(DEFAULT_BATCH_DOWNLOAD_BYTES);

            let store = ObjectStore::new(repo_root);
            let mut objects_out = Vec::new();
            let mut remaining = Vec::new();
            let mut encoded_bytes = 0usize;
            let mut overflowed = false;

            for entry in hashes {
                let Some(h) = entry.as_str().filter(|s| is_valid_hex_hash(s)) else {
                    return Ok(error_json(400, "INVALID_INPUT", "Invalid object hash"));
                };
                if overflowed {
                    remaining.push(h.to_string());
                    continue;
                }
                let obj_hash = ObjectHash::from_hex(h.to_string());
                let obj = store.read_verified(&obj_hash)?;
                let b64 = encode_object_b64(&obj)?;
                let entry_size = b64.len() + h.len() + 32;
                if entry_size > MAX_BATCH_DOWNLOAD_BYTES {
                    return Ok(error_json(
                        413,
                        "PAYLOAD_TOO_LARGE",
                        "Object exceeds maximum batch download frame size",
                    ));
                }
                // Always return at least one object per batch to guarantee progress.
                if !objects_out.is_empty() && encoded_bytes.saturating_add(entry_size) > max_bytes {
                    overflowed = true;
                    remaining.push(h.to_string());
                    continue;
                }
                encoded_bytes = encoded_bytes.saturating_add(entry_size);
                objects_out.push(serde_json::json!({"hash": h, "data": b64}));
            }

            Ok((
                200,
                serde_json::json!({"objects": objects_out, "remaining": remaining}).to_string(),
            ))
        }

        (Method::Post, "/api/v2/transport/objects") => handle_upload_objects(body, repo_root),

        (Method::Post, "/api/v2/transport/objects/chunk") => {
            handle_upload_object_chunk(body, repo_root)
        }

        // Single object GET also available in v2 for convenience/interop
        (Method::Get, p) if p.starts_with("/api/v2/transport/objects/") => {
            let hash_str = &p["/api/v2/transport/objects/".len()..];
            if !is_valid_hex_hash(hash_str) {
                return Ok(error_json(400, "INVALID_INPUT", "Invalid object hash"));
            }
            let store = ObjectStore::new(repo_root);
            let obj = store.read_verified(&ObjectHash::from_hex(hash_str.to_string()))?;
            let b64 = encode_object_b64(&obj)?;
            Ok((
                200,
                serde_json::json!({"hash": hash_str, "data": b64}).to_string(),
            ))
        }

        // LFS v2 endpoints
        (Method::Post, "/api/v2/transport/lfs/batch") => handle_lfs_batch(body, repo_root),
        (Method::Post, "/api/v2/transport/lfs/chunk") => handle_lfs_chunk(body, repo_root),
        (Method::Get, p) if p.starts_with("/api/v2/transport/lfs/objects/") => {
            let oid = &p["/api/v2/transport/lfs/objects/".len()..];
            handle_lfs_download(url, oid, repo_root)
        }

        _ => Ok(error_json(
            404,
            "NOT_FOUND",
            "Transport v2 endpoint not found",
        )),
    }
}

fn handle_negotiate(
    body: &str,
    repo_root: &Path,
    expand_frontier: bool,
) -> Result<(u16, String), LitError> {
    let store = ObjectStore::new(repo_root);
    let payload: serde_json::Value =
        serde_json::from_str(body).map_err(|e| format!("Invalid JSON: {}", e))?;
    let wants: Vec<String> = payload
        .get("wants")
        .and_then(|v| serde_json::from_value(v.clone()).ok())
        .unwrap_or_default();
    let haves: Vec<String> = payload
        .get("haves")
        .and_then(|v| serde_json::from_value(v.clone()).ok())
        .unwrap_or_default();

    for h in wants.iter().chain(haves.iter()) {
        if !is_valid_hex_hash(h) {
            return Ok(error_json(
                400,
                "INVALID_INPUT",
                "All want/have hashes must be exact 192-character lowercase hex IDs",
            ));
        }
    }

    let mut known = HashSet::new();
    let mut common = Vec::new();
    if expand_frontier {
        let mut to_expand = Vec::new();
        for have in &haves {
            let hash = ObjectHash::from_hex(have.clone());
            if store.exists(&hash) {
                common.push(have.clone());
                to_expand.push(hash);
            }
        }
        // Expand ancestor/tree closure of known commits/tags so clients only send a frontier.
        while let Some(hash) = to_expand.pop() {
            if !known.insert(hash.as_str().to_string()) {
                continue;
            }
            let Ok(obj) = store.read(&hash) else {
                continue;
            };
            match obj {
                Object::Commit(commit) => {
                    to_expand.push(commit.tree);
                    for parent in commit.parents {
                        to_expand.push(parent);
                    }
                }
                Object::Tree(tree) => {
                    for entry in tree.entries {
                        if entry.mode != "160000" {
                            to_expand.push(entry.hash);
                        }
                    }
                }
                Object::Tag(tag) => {
                    to_expand.push(tag.target);
                }
                Object::Blob(_) => {}
            }
        }
    } else {
        known.extend(haves);
    }

    let mut seen_needed = HashSet::new();
    let mut all_needed = Vec::new();
    for want in &wants {
        let hash = ObjectHash::from_hex(want.clone());
        let needed = crate::network::transport::walk_commit_graph(&store, &hash, &known)?;
        for h in needed {
            let s = h.as_str().to_string();
            if seen_needed.insert(s.clone()) {
                all_needed.push(s);
            }
        }
    }
    if expand_frontier {
        Ok((
            200,
            serde_json::json!({"needed": all_needed, "common": common}).to_string(),
        ))
    } else {
        Ok((200, serde_json::json!({"needed": all_needed}).to_string()))
    }
}

fn handle_upload_objects(body: &str, repo_root: &Path) -> Result<(u16, String), LitError> {
    let store = ObjectStore::new(repo_root);
    let payload: serde_json::Value =
        serde_json::from_str(body).map_err(|e| format!("Invalid JSON: {}", e))?;
    let Some(objects) = payload.get("objects").and_then(|v| v.as_array()) else {
        return Ok(error_json(400, "INVALID_INPUT", "Missing 'objects' array"));
    };

    // Verify every object in the batch before persisting any of them.
    let mut verified = Vec::with_capacity(objects.len());
    for entry in objects {
        let declared = match entry.get("hash").and_then(|v| v.as_str()) {
            Some(h) if is_valid_hex_hash(h) => h,
            _ => {
                return Ok(error_json(
                    400,
                    "INVALID_INPUT",
                    "Missing or invalid 192-hex object hash",
                ));
            }
        };
        let b64_data = entry
            .get("data")
            .and_then(|v| v.as_str())
            .ok_or("Missing 'data' field in object entry")?;
        let compressed = base64_decode(b64_data)?;
        if compressed.len() as u64 > MAX_COMPRESSED_OBJECT_BYTES {
            return Ok(error_json(
                413,
                "INVALID_INPUT",
                "Compressed object exceeds size limit",
            ));
        }
        let raw = match decompress_bounded(&compressed, MAX_DECOMPRESSED_BYTES) {
            Ok(raw) => raw,
            Err(DecompressError::TooLarge) => {
                return Ok(error_json(
                    413,
                    "INVALID_INPUT",
                    "Decompressed object exceeds size limit",
                ));
            }
            Err(DecompressError::Corrupt(msg)) => {
                return Ok(error_json(400, "INVALID_INPUT", &msg))
            }
        };
        let obj = Object::from_bytes(&raw)?;
        if obj.hash().as_str() != declared {
            return Ok(error_json(
                400,
                "HASH_MISMATCH",
                "Uploaded object hash mismatch",
            ));
        }
        verified.push(obj);
    }

    let mut written = 0usize;
    for obj in &verified {
        store.write(obj)?;
        written += 1;
    }
    Ok((200, serde_json::json!({"written": written}).to_string()))
}

fn handle_upload_object_chunk(body: &str, repo_root: &Path) -> Result<(u16, String), LitError> {
    let payload: serde_json::Value =
        serde_json::from_str(body).map_err(|e| format!("Invalid JSON: {}", e))?;
    let Some(upload_id) = payload
        .get("upload_id")
        .and_then(|v| v.as_str())
        .filter(|s| is_valid_upload_id(s))
    else {
        return Ok(error_json(400, "INVALID_INPUT", "Invalid 'upload_id'"));
    };
    let Some(declared) = payload
        .get("hash")
        .and_then(|v| v.as_str())
        .filter(|s| is_valid_hex_hash(s))
    else {
        return Ok(error_json(
            400,
            "INVALID_INPUT",
            "Missing or invalid 192-hex object hash",
        ));
    };
    let Some(offset) = payload.get("offset").and_then(|v| v.as_u64()) else {
        return Ok(error_json(400, "INVALID_INPUT", "Missing 'offset'"));
    };
    let Some(total_size) = payload.get("total_size").and_then(|v| v.as_u64()) else {
        return Ok(error_json(400, "INVALID_INPUT", "Missing 'total_size'"));
    };
    if total_size > MAX_COMPRESSED_OBJECT_BYTES {
        return Ok(error_json(
            413,
            "INVALID_INPUT",
            "Uploaded object exceeds size limit",
        ));
    }
    let finish = payload
        .get("finish")
        .and_then(|v| v.as_bool())
        .unwrap_or(false);
    let b64_data = payload
        .get("data")
        .and_then(|v| v.as_str())
        .ok_or("Missing 'data' field")?;
    let chunk = base64_decode(b64_data)?;
    if chunk.len() > MAX_CHUNK_BYTES {
        return Ok(error_json(
            413,
            "INVALID_INPUT",
            "Upload chunk exceeds size limit",
        ));
    }
    if chunk.is_empty() && (!finish || total_size > 0) {
        return Ok(error_json(
            400,
            "INVALID_INPUT",
            "Empty upload chunk is not allowed",
        ));
    }

    let staging_dir = match confined_staging_dir(repo_root, "uploads") {
        Ok(dir) => dir,
        Err((status, msg)) => return Ok(error_json(status, "INVALID_INPUT", msg)),
    };
    let upload_lock = acquire_upload_lock(upload_id);
    let _upload_guard = upload_lock.lock().unwrap_or_else(|e| e.into_inner());
    cleanup_stale_uploads(&staging_dir);

    let part_path = staging_dir.join(format!("{upload_id}.part"));
    if let Err((status, msg)) = check_staging_quota(&staging_dir, &part_path, total_size) {
        return Ok(error_json(status, "INVALID_INPUT", msg));
    }
    if let Err((status, code, msg)) =
        check_or_bind_upload_meta(&staging_dir, upload_id, declared, total_size)
    {
        return Ok(error_json(status, code, msg));
    }
    let current_len = match fs::symlink_metadata(&part_path) {
        Ok(meta) if meta.is_file() => meta.len(),
        Ok(_) => return Ok(error_json(400, "INVALID_INPUT", "Invalid upload stage")),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => 0,
        Err(e) => return Err(format!("Inspect upload stage: {e}").into()),
    };
    if offset != current_len {
        return Ok(error_json(
            409,
            "OFFSET_MISMATCH",
            "Chunk offset does not match received bytes",
        ));
    }
    let new_len = match current_len.checked_add(chunk.len() as u64) {
        Some(len) if len <= total_size => len,
        _ => {
            let _ = fs::remove_file(&part_path);
            return Ok(error_json(
                400,
                "INVALID_INPUT",
                "Chunk exceeds declared total_size",
            ));
        }
    };

    {
        let mut file = match open_staging_part_append(&part_path) {
            Ok(f) => f,
            Err((status, msg)) => return Ok(error_json(status, "INVALID_INPUT", msg)),
        };
        file.write_all(&chunk)
            .map_err(|e| format!("Write upload chunk: {e}"))?;
    }

    if !finish {
        return Ok((
            200,
            serde_json::json!({
                "upload_id": upload_id,
                "received": new_len,
                "complete": false,
            })
            .to_string(),
        ));
    }

    let result = (|| -> Result<(u16, String), LitError> {
        if new_len != total_size {
            return Ok(error_json(
                400,
                "INVALID_INPUT",
                "Incomplete chunked upload",
            ));
        }
        let compressed = fs::read(&part_path).map_err(|e| format!("Read upload stage: {e}"))?;
        let raw = match decompress_bounded(&compressed, MAX_DECOMPRESSED_BYTES) {
            Ok(raw) => raw,
            Err(DecompressError::TooLarge) => {
                return Ok(error_json(
                    413,
                    "INVALID_INPUT",
                    "Decompressed object exceeds size limit",
                ));
            }
            Err(DecompressError::Corrupt(msg)) => {
                return Ok(error_json(400, "INVALID_INPUT", &msg));
            }
        };
        let obj = Object::from_bytes(&raw)?;
        if obj.hash().as_str() != declared {
            return Ok(error_json(
                400,
                "HASH_MISMATCH",
                "Uploaded object hash mismatch",
            ));
        }
        let store = ObjectStore::new(repo_root);
        store.write(&obj)?;
        Ok((
            200,
            serde_json::json!({
                "hash": declared,
                "written": 1,
                "complete": true,
            })
            .to_string(),
        ))
    })();
    remove_upload_stage(&staging_dir, upload_id);
    result
}

fn handle_lfs_batch(body: &str, repo_root: &Path) -> Result<(u16, String), LitError> {
    let payload: serde_json::Value =
        serde_json::from_str(body).map_err(|e| format!("Invalid JSON: {}", e))?;
    let operation = payload
        .get("operation")
        .and_then(|v| v.as_str())
        .unwrap_or("download");
    if !matches!(operation, "download" | "upload") {
        return Ok(error_json(400, "INVALID_INPUT", "Invalid LFS operation"));
    }
    let Some(objects) = payload.get("objects").and_then(|v| v.as_array()) else {
        return Ok(error_json(400, "INVALID_INPUT", "Missing 'objects' array"));
    };
    if objects.len() > MAX_LFS_BATCH_OBJECTS {
        return Ok(error_json(413, "INVALID_INPUT", "Too many LFS objects"));
    }

    let mut results = Vec::with_capacity(objects.len());
    let mut size_cache: HashMap<String, Option<u64>> = HashMap::new();
    for entry in objects {
        let Some(oid) = entry
            .get("oid")
            .and_then(|v| v.as_str())
            .filter(|s| is_valid_hex_hash(s))
        else {
            return Ok(error_json(400, "INVALID_INPUT", "Invalid LFS object ID"));
        };
        let declared_size = entry.get("size").and_then(|v| v.as_u64()).unwrap_or(0);
        let existing_size = if let Some(cached) = size_cache.get(oid) {
            *cached
        } else {
            let size = match super::lfs::lfs_object_plaintext_size(repo_root, oid) {
                Ok(size) => size,
                Err(e) => {
                    let msg = e.internal_message();
                    if msg.contains("integrity check") {
                        return Ok(error_json(
                            500,
                            "HASH_MISMATCH",
                            "Stored LFS object failed integrity check",
                        ));
                    }
                    if msg.contains("Invalid LFS")
                        || msg.contains("symlink")
                        || msg.contains("regular file")
                    {
                        return Ok(error_json(
                            400,
                            "INVALID_INPUT",
                            "Invalid LFS storage entry",
                        ));
                    }
                    return Err(e);
                }
            };
            size_cache.insert(oid.to_string(), size);
            size
        };
        if operation == "download" {
            if let Some(size) = existing_size {
                results.push(serde_json::json!({
                    "oid": oid,
                    "size": size,
                    "exists": true,
                    "href": format!("/api/v2/transport/lfs/objects/{oid}"),
                }));
            } else {
                results.push(serde_json::json!({
                    "oid": oid,
                    "size": declared_size,
                    "exists": false,
                }));
            }
        } else {
            results.push(serde_json::json!({
                "oid": oid,
                "size": declared_size,
                "exists": existing_size.is_some(),
                "href": "/api/v2/transport/lfs/chunk",
                "max_chunk_bytes": MAX_CHUNK_BYTES,
            }));
        }
    }
    Ok((
        200,
        serde_json::json!({"operation": operation, "objects": results}).to_string(),
    ))
}

fn handle_lfs_download(url: &str, oid: &str, repo_root: &Path) -> Result<(u16, String), LitError> {
    if !is_valid_hex_hash(oid) {
        return Ok(error_json(
            400,
            "INVALID_INPUT",
            "Invalid 192-hex LFS object ID",
        ));
    }
    let data = match super::lfs::read_lfs_object_by_oid(repo_root, oid) {
        Ok(Some(bytes)) => bytes,
        Ok(None) => return Ok(error_json(404, "NOT_FOUND", "LFS object not found")),
        Err(e) => {
            let msg = e.internal_message();
            if msg.contains("integrity check") {
                return Ok(error_json(
                    500,
                    "HASH_MISMATCH",
                    "Stored LFS object failed integrity check",
                ));
            }
            if msg.contains("Invalid LFS")
                || msg.contains("symlink")
                || msg.contains("regular file")
            {
                return Ok(error_json(
                    400,
                    "INVALID_INPUT",
                    "Invalid LFS storage entry",
                ));
            }
            return Err(e);
        }
    };
    let total_size = data.len() as u64;
    let offset = parse_query_param(url, "offset")
        .and_then(|s| s.parse::<usize>().ok())
        .unwrap_or(0);
    let len = parse_query_param(url, "len")
        .and_then(|s| s.parse::<usize>().ok())
        .unwrap_or(data.len().saturating_sub(offset))
        .min(MAX_BATCH_DOWNLOAD_BYTES);
    let end = offset.saturating_add(len).min(data.len());
    let slice = if offset >= data.len() {
        &[][..]
    } else {
        &data[offset..end]
    };
    Ok((
        200,
        serde_json::json!({
            "oid": oid,
            "size": total_size,
            "offset": offset,
            "data": base64_encode(slice),
        })
        .to_string(),
    ))
}

fn handle_lfs_chunk(body: &str, repo_root: &Path) -> Result<(u16, String), LitError> {
    let payload: serde_json::Value =
        serde_json::from_str(body).map_err(|e| format!("Invalid JSON: {}", e))?;
    let Some(upload_id) = payload
        .get("upload_id")
        .and_then(|v| v.as_str())
        .filter(|s| is_valid_upload_id(s))
    else {
        return Ok(error_json(400, "INVALID_INPUT", "Invalid 'upload_id'"));
    };
    let Some(oid) = payload
        .get("oid")
        .and_then(|v| v.as_str())
        .filter(|s| is_valid_hex_hash(s))
    else {
        return Ok(error_json(400, "INVALID_INPUT", "Invalid LFS object ID"));
    };
    let Some(offset) = payload.get("offset").and_then(|v| v.as_u64()) else {
        return Ok(error_json(400, "INVALID_INPUT", "Missing 'offset'"));
    };
    let Some(total_size) = payload.get("total_size").and_then(|v| v.as_u64()) else {
        return Ok(error_json(400, "INVALID_INPUT", "Missing 'total_size'"));
    };
    if total_size > MAX_DECOMPRESSED_BYTES {
        return Ok(error_json(
            413,
            "INVALID_INPUT",
            "LFS object exceeds size limit",
        ));
    }
    let finish = payload
        .get("finish")
        .and_then(|v| v.as_bool())
        .unwrap_or(false);
    let b64_data = payload
        .get("data")
        .and_then(|v| v.as_str())
        .ok_or("Missing 'data' field")?;
    let chunk = base64_decode(b64_data)?;
    if chunk.len() > MAX_CHUNK_BYTES {
        return Ok(error_json(
            413,
            "INVALID_INPUT",
            "LFS chunk exceeds size limit",
        ));
    }
    if chunk.is_empty() && (!finish || total_size > 0) {
        return Ok(error_json(
            400,
            "INVALID_INPUT",
            "Empty upload chunk is not allowed",
        ));
    }

    if super::lfs::lfs_object_path(repo_root, oid).is_err() {
        return Ok(error_json(
            400,
            "INVALID_INPUT",
            "Invalid LFS storage entry",
        ));
    }
    let _key_guard = crate::crypto::encryption::lock_key_writes(repo_root, false)
        .map_err(|e| format!("Lock encryption key: {e}"))?;
    crate::crypto::encryption::require_rotation_complete(repo_root)?;
    let enc_enabled = crate::crypto::encryption::EncryptionConfig::load(repo_root)?.enabled;
    let enc_manager = if enc_enabled {
        Some(crate::crypto::encryption::EncryptionManager::for_repository(repo_root, None, true)?)
    } else {
        None
    };

    let staging_dir = match confined_staging_dir(repo_root, "lfs-uploads") {
        Ok(dir) => dir,
        Err((status, msg)) => return Ok(error_json(status, "INVALID_INPUT", msg)),
    };
    let upload_lock = acquire_upload_lock(upload_id);
    let _upload_guard = upload_lock.lock().unwrap_or_else(|e| e.into_inner());
    cleanup_stale_uploads(&staging_dir);

    let part_path = staging_dir.join(format!("{upload_id}.part"));
    if let Err((status, msg)) = check_staging_quota(&staging_dir, &part_path, total_size) {
        return Ok(error_json(status, "INVALID_INPUT", msg));
    }
    if let Err((status, code, msg)) =
        check_or_bind_upload_meta(&staging_dir, upload_id, oid, total_size)
    {
        return Ok(error_json(status, code, msg));
    }

    if let Some(ref manager) = enc_manager {
        use std::io::Seek;
        use std::io::SeekFrom;
        let mut file = match open_staging_part_rw(&part_path) {
            Ok(f) => f,
            Err((status, msg)) => return Ok(error_json(status, "INVALID_INPUT", msg)),
        };
        let file_len = file
            .metadata()
            .map_err(|e| format!("Inspect LFS stage: {e}"))?
            .len();
        // O(1) header check (no full-stage rescan per chunk).
        let (current_len, frame_count) = if file_len == 0 {
            (0u64, 0u32)
        } else {
            if !(ENCRYPTED_STAGE_HEADER_LEN..=MAX_ENCRYPTED_STAGE_BYTES).contains(&file_len) {
                drop(file);
                let _ = fs::remove_file(&part_path);
                return Ok(error_json(400, "INVALID_INPUT", "Invalid LFS stage"));
            }
            let mut hdr = [0u8; ENCRYPTED_STAGE_HEADER_LEN as usize];
            if file.read_exact(&mut hdr).is_err() || &hdr[..4] != ENCRYPTED_STAGE_MAGIC {
                drop(file);
                let _ = fs::remove_file(&part_path);
                return Ok(error_json(400, "INVALID_INPUT", "Invalid LFS stage"));
            }
            let received = u64::from_be_bytes([
                hdr[4], hdr[5], hdr[6], hdr[7], hdr[8], hdr[9], hdr[10], hdr[11],
            ]);
            let frames = u32::from_be_bytes([hdr[12], hdr[13], hdr[14], hdr[15]]);
            if frames > MAX_LFS_STAGE_FRAMES || received > total_size {
                drop(file);
                let _ = fs::remove_file(&part_path);
                return Ok(error_json(400, "INVALID_INPUT", "Invalid LFS stage"));
            }
            (received, frames)
        };
        if offset != current_len {
            if file_len == 0 {
                drop(file);
                let _ = fs::remove_file(&part_path);
            }
            return Ok(error_json(
                409,
                "OFFSET_MISMATCH",
                "Chunk offset does not match received bytes",
            ));
        }
        let new_len = match current_len.checked_add(chunk.len() as u64) {
            Some(len) if len <= total_size => len,
            _ => {
                drop(file);
                let _ = fs::remove_file(&part_path);
                return Ok(error_json(
                    400,
                    "INVALID_INPUT",
                    "Chunk exceeds declared total_size",
                ));
            }
        };
        let mut next_frames = frame_count;
        if !chunk.is_empty() {
            next_frames = match frame_count.checked_add(1) {
                Some(n) if n <= MAX_LFS_STAGE_FRAMES => n,
                _ => {
                    drop(file);
                    let _ = fs::remove_file(&part_path);
                    return Ok(error_json(413, "INVALID_INPUT", "Too many upload chunks"));
                }
            };
            let ciphertext = manager.encrypt(&chunk)?;
            let expected_ct_len = chunk
                .len()
                .checked_add(crate::crypto::encryption::ENCRYPTION_OVERHEAD)
                .ok_or("Encrypted LFS chunk length overflow")?;
            if ciphertext.len() != expected_ct_len {
                drop(file);
                let _ = fs::remove_file(&part_path);
                return Err("Unexpected encrypted LFS chunk framing size".into());
            }
            let base_len = if file_len == 0 {
                ENCRYPTED_STAGE_HEADER_LEN
            } else {
                file_len
            };
            let next_file_len = base_len
                .checked_add(8)
                .and_then(|n| n.checked_add(ciphertext.len() as u64));
            if !matches!(next_file_len, Some(n) if n <= MAX_ENCRYPTED_STAGE_BYTES) {
                drop(file);
                let _ = fs::remove_file(&part_path);
                return Ok(error_json(
                    413,
                    "INVALID_INPUT",
                    "Encrypted LFS stage exceeds size limit",
                ));
            }
            let plain_len = u32::try_from(chunk.len()).map_err(|_| "LFS chunk length overflow")?;
            let ct_len = u32::try_from(ciphertext.len())
                .map_err(|_| "Encrypted LFS chunk length overflow")?;
            let mut stage_hdr = [0u8; ENCRYPTED_STAGE_HEADER_LEN as usize];
            stage_hdr[..4].copy_from_slice(ENCRYPTED_STAGE_MAGIC);
            stage_hdr[4..12].copy_from_slice(&new_len.to_be_bytes());
            stage_hdr[12..16].copy_from_slice(&next_frames.to_be_bytes());
            if file_len == 0 {
                file.seek(SeekFrom::Start(0))
                    .and_then(|_| file.write_all(&stage_hdr))
                    .and_then(|_| file.write_all(&plain_len.to_be_bytes()))
                    .and_then(|_| file.write_all(&ct_len.to_be_bytes()))
                    .and_then(|_| file.write_all(&ciphertext))
                    .map_err(|e| format!("Write LFS stage chunk: {e}"))?;
            } else {
                file.seek(SeekFrom::End(0))
                    .and_then(|_| file.write_all(&plain_len.to_be_bytes()))
                    .and_then(|_| file.write_all(&ct_len.to_be_bytes()))
                    .and_then(|_| file.write_all(&ciphertext))
                    .and_then(|_| file.seek(SeekFrom::Start(0)))
                    .and_then(|_| file.write_all(&stage_hdr))
                    .map_err(|e| format!("Write LFS stage chunk: {e}"))?;
            }
        }
        if !finish {
            return Ok((
                200,
                serde_json::json!({
                    "upload_id": upload_id,
                    "received": new_len,
                    "complete": false,
                })
                .to_string(),
            ));
        }
        let result = (|| -> Result<(u16, String), LitError> {
            if new_len != total_size {
                return Ok(error_json(
                    400,
                    "INVALID_INPUT",
                    "Incomplete LFS chunked upload",
                ));
            }
            let data = if total_size == 0 && next_frames == 0 {
                Vec::new()
            } else {
                read_encrypted_stage_bytes(&mut file, manager, total_size, next_frames)?
            };
            if data.len() as u64 != total_size {
                return Ok(error_json(
                    400,
                    "INVALID_INPUT",
                    "Incomplete LFS chunked upload",
                ));
            }
            if ObjectHash::from_bytes(&data).as_str() != oid {
                return Ok(error_json(
                    400,
                    "HASH_MISMATCH",
                    "Uploaded LFS object hash mismatch",
                ));
            }
            super::lfs::store_lfs_object_locked(repo_root, &data)?;
            Ok((
                200,
                serde_json::json!({
                    "oid": oid,
                    "size": total_size,
                    "complete": true,
                })
                .to_string(),
            ))
        })();
        drop(file);
        remove_upload_stage(&staging_dir, upload_id);
        return result;
    }

    let current_len = match fs::symlink_metadata(&part_path) {
        Ok(meta) if meta.is_file() => meta.len(),
        Ok(_) => return Ok(error_json(400, "INVALID_INPUT", "Invalid LFS stage")),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => 0,
        Err(e) => return Err(format!("Inspect LFS stage: {e}").into()),
    };
    if offset != current_len {
        return Ok(error_json(
            409,
            "OFFSET_MISMATCH",
            "Chunk offset does not match received bytes",
        ));
    }
    let new_len = match current_len.checked_add(chunk.len() as u64) {
        Some(len) if len <= total_size => len,
        _ => {
            let _ = fs::remove_file(&part_path);
            return Ok(error_json(
                400,
                "INVALID_INPUT",
                "Chunk exceeds declared total_size",
            ));
        }
    };
    {
        let mut file = match open_staging_part_append(&part_path) {
            Ok(f) => f,
            Err((status, msg)) => return Ok(error_json(status, "INVALID_INPUT", msg)),
        };
        file.write_all(&chunk)
            .map_err(|e| format!("Write LFS chunk: {e}"))?;
    }

    if !finish {
        return Ok((
            200,
            serde_json::json!({
                "upload_id": upload_id,
                "received": new_len,
                "complete": false,
            })
            .to_string(),
        ));
    }

    let result = (|| -> Result<(u16, String), LitError> {
        if new_len != total_size {
            return Ok(error_json(
                400,
                "INVALID_INPUT",
                "Incomplete LFS chunked upload",
            ));
        }
        let data = fs::read(&part_path).map_err(|e| format!("Read LFS stage: {e}"))?;
        if data.len() as u64 != total_size {
            return Ok(error_json(
                400,
                "INVALID_INPUT",
                "Incomplete LFS chunked upload",
            ));
        }
        if ObjectHash::from_bytes(&data).as_str() != oid {
            return Ok(error_json(
                400,
                "HASH_MISMATCH",
                "Uploaded LFS object hash mismatch",
            ));
        }
        super::lfs::store_lfs_object_locked(repo_root, &data)?;
        Ok((
            200,
            serde_json::json!({
                "oid": oid,
                "size": total_size,
                "complete": true,
            })
            .to_string(),
        ))
    })();
    remove_upload_stage(&staging_dir, upload_id);
    result
}

/// Resolve and create `<repo_root>/.lit/tmp/<leaf>` without following symlinks at any step.
fn confined_staging_dir(repo_root: &Path, leaf: &str) -> Result<PathBuf, (u16, &'static str)> {
    let mut cur = repo_root.to_path_buf();
    let mut lit_canon: Option<PathBuf> = None;
    for part in [".lit", "tmp", leaf] {
        cur.push(part);
        match fs::symlink_metadata(&cur) {
            Ok(meta) if meta.file_type().is_symlink() => {
                return Err((400, "Staging path must not contain symlinks"));
            }
            Ok(meta) if !meta.is_dir() => {
                return Err((400, "Staging path is not a directory"));
            }
            Ok(_) => {}
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                fs::create_dir(&cur).map_err(|_| (500, "Failed to create staging directory"))?;
            }
            Err(_) => return Err((500, "Failed to inspect staging directory")),
        }
        let canon = fs::canonicalize(&cur)
            .map_err(|_| (500, "Failed to canonicalize staging directory"))?;
        if let Some(ref lit) = lit_canon {
            if !canon.starts_with(lit) {
                return Err((400, "Staging directory escapes repository metadata"));
            }
        } else {
            lit_canon = Some(canon);
        }
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        // Re-verify non-symlink immediately before chmodding the leaf staging dir.
        let meta =
            fs::symlink_metadata(&cur).map_err(|_| (500, "Failed to inspect staging directory"))?;
        if meta.file_type().is_symlink() || !meta.is_dir() {
            return Err((400, "Staging path must be a regular directory"));
        }
        fs::set_permissions(&cur, fs::Permissions::from_mode(0o700))
            .map_err(|_| (500, "Failed to protect staging directory"))?;
    }
    Ok(cur)
}

/// Open a staging `.part` file for append without following symlinks and enforcing mode `0o600`.
fn open_staging_part_append(part_path: &Path) -> Result<std::fs::File, (u16, &'static str)> {
    match fs::symlink_metadata(part_path) {
        Ok(meta) if !meta.file_type().is_file() => {
            return Err((400, "Invalid upload stage"));
        }
        Ok(_) => {}
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        Err(_) => return Err((500, "Failed to inspect upload stage")),
    }
    let mut opts = OpenOptions::new();
    opts.create(true).append(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600).custom_flags(libc::O_NOFOLLOW);
    }
    let file = opts
        .open(part_path)
        .map_err(|_| (400, "Invalid upload stage"))?;
    let meta = file
        .metadata()
        .map_err(|_| (500, "Failed to inspect upload stage"))?;
    if !meta.file_type().is_file() {
        return Err((400, "Invalid upload stage"));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        file.set_permissions(fs::Permissions::from_mode(0o600))
            .map_err(|_| (500, "Failed to protect upload stage"))?;
    }
    Ok(file)
}

/// Open an encrypted staging `.part` file read/write without following symlinks and mode `0o600`.
fn open_staging_part_rw(part_path: &Path) -> Result<std::fs::File, (u16, &'static str)> {
    match fs::symlink_metadata(part_path) {
        Ok(meta) if !meta.file_type().is_file() => {
            return Err((400, "Invalid upload stage"));
        }
        Ok(_) => {}
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        Err(_) => return Err((500, "Failed to inspect upload stage")),
    }
    let mut opts = OpenOptions::new();
    opts.read(true).write(true).create(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600).custom_flags(libc::O_NOFOLLOW);
    }
    let file = opts
        .open(part_path)
        .map_err(|_| (400, "Invalid upload stage"))?;
    let meta = file
        .metadata()
        .map_err(|_| (500, "Failed to inspect upload stage"))?;
    if !meta.file_type().is_file() {
        return Err((400, "Invalid upload stage"));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        file.set_permissions(fs::Permissions::from_mode(0o600))
            .map_err(|_| (500, "Failed to protect upload stage"))?;
    }
    Ok(file)
}

fn read_encrypted_stage_bytes(
    file: &mut std::fs::File,
    manager: &crate::crypto::encryption::EncryptionManager,
    expected_total: u64,
    expected_frames: u32,
) -> Result<Vec<u8>, LitError> {
    use std::io::{Seek, SeekFrom};
    let file_len = file
        .metadata()
        .map_err(|e| format!("Inspect LFS stage: {e}"))?
        .len();
    if !(ENCRYPTED_STAGE_HEADER_LEN..=MAX_ENCRYPTED_STAGE_BYTES).contains(&file_len)
        || expected_frames > MAX_LFS_STAGE_FRAMES
    {
        return Err("Invalid encrypted LFS stage framing".into());
    }
    file.seek(SeekFrom::Start(ENCRYPTED_STAGE_HEADER_LEN))
        .map_err(|e| format!("Seek LFS stage: {e}"))?;
    let mut pos = ENCRYPTED_STAGE_HEADER_LEN;
    let mut frames_seen = 0u32;
    let mut out = Vec::with_capacity(usize::try_from(expected_total).unwrap_or(0));
    while pos < file_len {
        if frames_seen >= expected_frames || frames_seen >= MAX_LFS_STAGE_FRAMES {
            return Err("Encrypted LFS stage frame count exceeded".into());
        }
        let mut hdr = [0u8; 8];
        file.read_exact(&mut hdr)
            .map_err(|e| format!("Read LFS stage header: {e}"))?;
        let plain_len = u32::from_be_bytes([hdr[0], hdr[1], hdr[2], hdr[3]]) as usize;
        let ct_len = u32::from_be_bytes([hdr[4], hdr[5], hdr[6], hdr[7]]) as usize;
        let expected_ct_len = plain_len
            .checked_add(crate::crypto::encryption::ENCRYPTION_OVERHEAD)
            .ok_or("Invalid encrypted LFS stage framing")?;
        // Enforce exact framing overhead before allocating any buffer.
        if plain_len == 0 || plain_len > MAX_CHUNK_BYTES || ct_len != expected_ct_len {
            return Err("Invalid encrypted LFS stage framing".into());
        }
        pos = pos
            .checked_add(8)
            .and_then(|p| p.checked_add(ct_len as u64))
            .ok_or("Invalid encrypted LFS stage framing")?;
        if pos > file_len {
            return Err("Truncated encrypted LFS stage".into());
        }
        let mut ct = vec![0u8; ct_len];
        file.read_exact(&mut ct)
            .map_err(|e| format!("Read LFS stage payload: {e}"))?;
        let plain = manager.decrypt(&ct)?;
        if plain.len() != plain_len {
            return Err("Encrypted LFS stage length mismatch".into());
        }
        out.extend_from_slice(&plain);
        frames_seen += 1;
    }
    if frames_seen != expected_frames || pos != file_len {
        return Err("Encrypted LFS stage frame count mismatch".into());
    }
    Ok(out)
}

fn cleanup_stale_uploads(dir: &Path) {
    let Ok(entries) = fs::read_dir(dir) else {
        return;
    };
    let now = SystemTime::now();
    for entry in entries.flatten() {
        let path = entry.path();
        if path.extension().and_then(|e| e.to_str()) != Some("part") {
            continue;
        }
        let expired = entry
            .metadata()
            .and_then(|m| m.modified())
            .ok()
            .and_then(|m| now.duration_since(m).ok())
            .is_some_and(|age| age.as_secs() > UPLOAD_TTL_SECS);
        if expired {
            let _ = fs::remove_file(&path);
            let _ = fs::remove_file(path.with_extension("meta"));
        }
    }
}

fn split_ref_path(rest: &str) -> Option<(&'static str, &str)> {
    let (kind, name) = if let Some(n) = rest.strip_prefix("heads/") {
        ("heads", n)
    } else {
        ("tags", rest.strip_prefix("tags/")?)
    };
    is_valid_ref(name).then_some((kind, name))
}

fn parse_expected_ref(payload: &serde_json::Value) -> Result<Option<ExpectedRef>, String> {
    let Some(obj) = payload.as_object() else {
        return Err("Expected JSON object".to_string());
    };
    let Some(val) = obj.get("expected") else {
        return Ok(None);
    };
    match val {
        serde_json::Value::Null => Ok(Some(ExpectedRef::Absent)),
        serde_json::Value::String(s) if s == "absent" => Ok(Some(ExpectedRef::Absent)),
        serde_json::Value::String(s) if s == "any" => Ok(Some(ExpectedRef::Any)),
        serde_json::Value::String(s) if is_valid_hex_hash(s) => {
            Ok(Some(ExpectedRef::Exact(s.clone())))
        }
        _ => Err("Invalid 'expected' ref value; use null, 'absent', 'any', or 192-hex".to_string()),
    }
}

fn update_remote_ref_cas(
    repo_root: &Path,
    kind: &str,
    name: &str,
    hash: &str,
    expected: Option<ExpectedRef>,
    force: bool,
) -> Result<(), (u16, String)> {
    if !matches!(kind, "heads" | "tags") || !is_valid_ref(name) || !is_valid_hex_hash(hash) {
        return Err((400, "Invalid ref update parameters".to_string()));
    }
    let _lock = crate::commands::transaction::lock_writes(repo_root)
        .map_err(|e| (500, e.user_message().to_string()))?;
    let store = ObjectStore::new(repo_root);
    let next = ObjectHash::from_hex(hash.to_owned());
    let target_obj = store.read_verified(&next).map_err(|_| {
        (
            400,
            "Push rejected: target object missing or corrupt".into(),
        )
    })?;
    match kind {
        "heads" => {
            if !matches!(target_obj, Object::Commit(_)) {
                return Err((
                    400,
                    "Push rejected: branch tip must name an existing commit".into(),
                ));
            }
        }
        "tags" => {
            if !matches!(target_obj, Object::Commit(_) | Object::Tag(_)) {
                return Err((
                    400,
                    "Push rejected: tag target must name an existing commit or tag".into(),
                ));
            }
        }
        _ => unreachable!(),
    }
    crate::network::transport::verify_object_closure(&store, std::slice::from_ref(&next)).map_err(
        |e| {
            (
                400,
                format!("Push rejected: incomplete or invalid object graph: {e}"),
            )
        },
    )?;

    let reference = format!("{kind}/{name}");
    let current = crate::core::refs::read_ref(repo_root, &reference).ok();

    let cas_expectation = match expected {
        Some(exp) => {
            // Check fast-forward on non-force branch updates even when CAS lease is supplied.
            if kind == "heads" && !force {
                if let Some(ref old) = current {
                    if !crate::network::transport::is_fast_forward_push(
                        &store,
                        &next,
                        &ObjectHash::from_hex(old.clone()),
                    )
                    .map_err(|e| (500, e))?
                    {
                        return Err((409, "Push rejected: non-fast-forward update".into()));
                    }
                }
            }
            // Never allow non-force overwrite of an existing tag with a different hash,
            // even when an explicit CAS expectation is supplied.
            if kind == "tags" && !force {
                if let Some(ref old) = current {
                    if old != hash {
                        return Err((409, "Push rejected: tag already exists".into()));
                    }
                }
            }
            exp
        }
        None => {
            if !force {
                if kind == "heads" {
                    if let Some(ref old) = current {
                        if !crate::network::transport::is_fast_forward_push(
                            &store,
                            &next,
                            &ObjectHash::from_hex(old.clone()),
                        )
                        .map_err(|e| (500, e))?
                        {
                            return Err((409, "Push rejected: non-fast-forward update".into()));
                        }
                        ExpectedRef::Exact(old.clone())
                    } else {
                        ExpectedRef::Absent
                    }
                } else if let Some(ref old) = current {
                    if old != hash {
                        return Err((409, "Push rejected: tag already exists".into()));
                    }
                    ExpectedRef::Exact(old.clone())
                } else {
                    ExpectedRef::Absent
                }
            } else {
                ExpectedRef::Any
            }
        }
    };

    let initialize_head = if kind == "heads" && !repo_root.join(".lit/HEAD").exists() {
        let branches =
            crate::network::transport::list_remote_branches(repo_root).map_err(|e| (500, e))?;
        if branches.is_empty() {
            Some(format!("ref: refs/heads/{name}"))
        } else {
            crate::network::transport::read_remote_head(repo_root).ok()
        }
    } else {
        None
    };

    crate::core::refs::write_ref_cas_locked(repo_root, &reference, cas_expectation, hash).map_err(
        |e| {
            if e.contains("Ref conflict") {
                (409, e)
            } else {
                (400, e)
            }
        },
    )?;

    if let Some(head) = initialize_head {
        let _key_guard = crate::crypto::encryption::lock_key_writes(repo_root, false)
            .map_err(|e| (500, format!("Lock encryption key: {e}")))?;
        crate::crypto::encryption::require_rotation_complete(repo_root).map_err(|e| (500, e))?;
        let enc =
            crate::crypto::encryption::EncryptionConfig::load(repo_root).map_err(|e| (500, e))?;
        let content = format!("{head}\n");
        let bytes = if enc.enabled {
            let manager =
                crate::crypto::encryption::EncryptionManager::for_repository(repo_root, None, true)
                    .map_err(|e| (500, e))?;
            manager.encrypt(content.as_bytes()).map_err(|e| (500, e))?
        } else {
            content.into_bytes()
        };
        let dir = repo_root.join(".lit");
        let mut prepared =
            tempfile::NamedTempFile::new_in(&dir).map_err(|e| (500, e.to_string()))?;
        #[cfg(unix)]
        if enc.enabled {
            use std::os::unix::fs::PermissionsExt;
            prepared
                .as_file()
                .set_permissions(fs::Permissions::from_mode(0o600))
                .map_err(|e| (500, e.to_string()))?;
        }
        prepared
            .write_all(&bytes)
            .map_err(|e| (500, e.to_string()))?;
        prepared
            .as_file()
            .sync_all()
            .map_err(|e| (500, e.to_string()))?;
        if let Err(error) = prepared.persist_noclobber(dir.join("HEAD")) {
            if error.error.kind() != std::io::ErrorKind::AlreadyExists {
                return Err((500, format!("Initialize remote HEAD: {}", error.error)));
            }
        }
    }
    Ok(())
}

fn delete_remote_ref_cas(
    repo_root: &Path,
    kind: &str,
    name: &str,
    expected: Option<ExpectedRef>,
) -> Result<(), (u16, String)> {
    if !matches!(kind, "heads" | "tags") || !is_valid_ref(name) {
        return Err((400, "Invalid ref name".to_string()));
    }
    let _lock = crate::commands::transaction::lock_writes(repo_root)
        .map_err(|e| (500, e.user_message().to_string()))?;
    if kind == "heads" {
        if let Ok(current_branch) = crate::core::refs::get_current_branch(repo_root) {
            if current_branch == name {
                return Err((
                    409,
                    format!("Refusing to delete checked-out branch '{name}'"),
                ));
            }
        }
    }
    let reference = format!("{kind}/{name}");
    let current = crate::core::refs::read_ref(repo_root, &reference).ok();
    match expected {
        Some(ExpectedRef::Exact(want)) => match current {
            Some(existing) if existing == want => {}
            Some(existing) => {
                return Err((
                    409,
                    format!("Ref conflict on '{reference}': expected {want}, found {existing}"),
                ));
            }
            None => {
                return Err((404, format!("Reference '{reference}' not found")));
            }
        },
        Some(ExpectedRef::Absent) => {
            return Err((400, "Cannot delete ref expecting it absent".to_string()));
        }
        Some(ExpectedRef::Any) | None => {
            if current.is_none() {
                return Err((404, format!("Reference '{reference}' not found")));
            }
        }
    }
    crate::core::refs::delete_ref(repo_root, &reference).map_err(|e| (500, e))
}

fn encode_object_b64(obj: &Object) -> Result<String, LitError> {
    let data = obj.to_bytes();
    let mut encoder = flate2::write::ZlibEncoder::new(Vec::new(), flate2::Compression::fast());
    encoder
        .write_all(&data)
        .map_err(|e| format!("Compress error: {}", e))?;
    let compressed = encoder
        .finish()
        .map_err(|e| format!("Compress error: {}", e))?;
    Ok(base64_encode(&compressed))
}

enum DecompressError {
    TooLarge,
    Corrupt(String),
}

fn decompress_bounded(compressed: &[u8], limit: u64) -> Result<Vec<u8>, DecompressError> {
    let decoder = flate2::read::ZlibDecoder::new(compressed);
    let mut raw = Vec::new();
    decoder
        .take(limit + 1)
        .read_to_end(&mut raw)
        .map_err(|e| DecompressError::Corrupt(format!("Decompress error: {e}")))?;
    if raw.len() as u64 > limit {
        return Err(DecompressError::TooLarge);
    }
    Ok(raw)
}

// ── Hardened `lit://` TCP daemon ──

const DAEMON_WORKER_COUNT: usize = 8;
const DAEMON_QUEUE_CAPACITY: usize = 32;

/// Start the hardened `lit://` protocol daemon using the current repository (or multi-repo root).
pub fn execute_daemon(port: u16, token: Option<String>) -> Result<ServeResponse, LitError> {
    let cwd = std::env::current_dir().map_err(|e| LitError::io(e.to_string()))?;
    let root = crate::core::find_repo_root().unwrap_or(cwd);
    execute_daemon_at(port, token, root)
}

/// Start the hardened `lit://` TCP daemon rooted at `root`.
pub fn execute_daemon_at(
    port: u16,
    token: Option<String>,
    root: PathBuf,
) -> Result<ServeResponse, LitError> {
    if let Some(ref t) = token {
        if t.trim().is_empty() {
            return Err(LitError::with_code(
                ErrorCode::InvalidInput,
                "Daemon bearer token must not be empty or whitespace",
            ));
        }
    }
    let canonical_root = fs::canonicalize(&root)
        .map_err(|e| LitError::io(format!("Invalid daemon root '{}': {e}", root.display())))?;
    let bind_addr = format!("127.0.0.1:{port}");
    let listener = TcpListener::bind(&bind_addr)
        .map_err(|e| format!("Failed to bind lit:// daemon on {bind_addr}: {e}"))?;

    eprintln!("Lit daemon listening on lit://127.0.0.1:{port}");
    eprintln!("Root: {}", canonical_root.display());
    if token.is_some() {
        eprintln!("Authentication: Bearer token required");
    }
    eprintln!("Press Ctrl+C to stop");

    let rate_limiter = Arc::new(Mutex::new(super::serve::RateLimiter::new()));
    let token = Arc::new(token);
    let repo_root_shared = Arc::new(canonical_root);
    let pool = super::serve::BoundedPool::new(
        "lit-daemon",
        DAEMON_WORKER_COUNT,
        DAEMON_QUEUE_CAPACITY,
        move |stream: TcpStream| {
            handle_daemon_connection(stream, &repo_root_shared, token.as_deref());
        },
    );

    for stream in listener.incoming() {
        let stream = match stream {
            Ok(s) => s,
            Err(e) => {
                eprintln!("Daemon accept error: {e}");
                continue;
            }
        };
        if let Ok(addr) = stream.peer_addr() {
            if let Ok(mut rl) = rate_limiter.lock() {
                if !rl.check(addr.ip()) {
                    continue;
                }
            }
        }
        if let Err(
            std::sync::mpsc::TrySendError::Full(mut rejected)
            | std::sync::mpsc::TrySendError::Disconnected(mut rejected),
        ) = pool.try_send(stream)
        {
            let err_body = error_json(503, "SERVICE_UNAVAILABLE", "Daemon busy").1;
            let resp = serde_json::json!({"status": 503, "body": err_body});
            let _ = writeln!(rejected, "{resp}");
            let _ = rejected.flush();
        }
    }

    Ok(ServeResponse {
        message: "Daemon stopped".to_string(),
    })
}

fn handle_daemon_connection(stream: TcpStream, root: &Path, expected_token: Option<&str>) {
    let _ = stream.set_read_timeout(Some(DAEMON_IO_TIMEOUT));
    let _ = stream.set_write_timeout(Some(DAEMON_IO_TIMEOUT));
    let Ok(reader_stream) = stream.try_clone() else {
        return;
    };
    let mut reader = BufReader::new(reader_stream);
    let mut writer = BufWriter::new(stream);

    loop {
        let line = match read_bounded_line(&mut reader, MAX_DAEMON_LINE_BYTES) {
            Ok(Some(l)) => l,
            Ok(None) => break,
            Err(e) if e.kind() == std::io::ErrorKind::InvalidData => {
                let err_body = error_json(413, "PAYLOAD_TOO_LARGE", "Request frame too large").1;
                let resp = serde_json::json!({"status": 413, "body": err_body});
                let _ = writeln!(writer, "{resp}");
                let _ = writer.flush();
                break;
            }
            Err(_) => break,
        };
        let line = line.trim();
        if line.is_empty() {
            continue;
        }

        let req: serde_json::Value = match serde_json::from_str(line) {
            Ok(v) => v,
            Err(_) => {
                let err_body = error_json(400, "INVALID_INPUT", "Invalid JSON request").1;
                let resp = serde_json::json!({"status": 400, "body": err_body});
                if writeln!(writer, "{resp}").is_err() || writer.flush().is_err() {
                    break;
                }
                continue;
            }
        };

        if let Some(expected) = expected_token {
            let supplied = req.get("token").and_then(|v| v.as_str()).or_else(|| {
                req.get("headers")
                    .and_then(|h| h.get("Authorization").or_else(|| h.get("authorization")))
                    .and_then(|v| v.as_str())
                    .and_then(|s| s.strip_prefix("Bearer "))
            });
            let authorized = !expected.trim().is_empty()
                && supplied.is_some_and(|s| {
                    let a = sha2::Sha256::digest(s.as_bytes());
                    let b = sha2::Sha256::digest(expected.as_bytes());
                    bool::from(subtle::ConstantTimeEq::ct_eq(a.as_slice(), b.as_slice()))
                });
            if !authorized {
                let err_body = error_json(401, "AUTH_FAILED", "Unauthorized").1;
                let resp = serde_json::json!({"status": 401, "body": err_body});
                if writeln!(writer, "{resp}").is_err() || writer.flush().is_err() {
                    break;
                }
                continue;
            }
        }

        let repo_param = req.get("repo").and_then(|v| v.as_str());
        let repo_path = match resolve_daemon_repo(root, repo_param) {
            Ok(p) => p,
            Err((status, msg)) => {
                let err_body = error_json(status, "INVALID_REPO", &msg).1;
                let resp = serde_json::json!({"status": status, "body": err_body});
                if writeln!(writer, "{resp}").is_err() || writer.flush().is_err() {
                    break;
                }
                continue;
            }
        };

        let method_str = req.get("method").and_then(|v| v.as_str()).unwrap_or("GET");
        let path = req.get("path").and_then(|v| v.as_str()).unwrap_or("/");
        let body = req.get("body").and_then(|v| v.as_str()).unwrap_or("");
        let method = match method_str.to_ascii_uppercase().as_str() {
            "GET" => Method::Get,
            "POST" => Method::Post,
            "PUT" => Method::Put,
            "DELETE" => Method::Delete,
            _ => {
                let err_body = error_json(405, "INVALID_INPUT", "Unsupported method").1;
                let resp = serde_json::json!({"status": 405, "body": err_body});
                if writeln!(writer, "{resp}").is_err() || writer.flush().is_err() {
                    break;
                }
                continue;
            }
        };

        crate::crypto::encryption::clear_dek_cache();
        let (status, response_body) = match route_transport_request(method, path, body, &repo_path)
        {
            Some(Ok((s, b))) => (s, b),
            Some(Err(e)) => {
                eprintln!("Daemon transport error: {}", e.internal_message());
                let code = e.error_code();
                let err_body = serde_json::json!({
                    "status": "error",
                    "error": {"code": code, "message": e.user_message()}
                })
                .to_string();
                let http_status = match code {
                    "AUTH_FAILED" => 401,
                    "REF_CONFLICT" => 409,
                    _ => 500,
                };
                (http_status, err_body)
            }
            None => error_json(404, "NOT_FOUND", "Transport endpoint not found"),
        };

        let resp = serde_json::json!({"status": status, "body": response_body});
        if writeln!(writer, "{resp}").is_err() || writer.flush().is_err() {
            break;
        }
    }
}

/// Resolve an optional repository path from a `lit://` request strictly inside `root`.
fn resolve_daemon_repo(root: &Path, req_repo: Option<&str>) -> Result<PathBuf, (u16, String)> {
    let root_is_repo = crate::core::refs::is_lit_repo(root);
    let Some(raw) = req_repo.map(str::trim) else {
        return if root_is_repo {
            Ok(root.to_path_buf())
        } else {
            Err((400, "Repository path is required".to_string()))
        };
    };
    let trimmed = raw.trim_start_matches('/').trim_end_matches('/');
    if trimmed.is_empty() {
        return if root_is_repo {
            Ok(root.to_path_buf())
        } else {
            Err((400, "Repository path is required".to_string()))
        };
    }
    if trimmed.contains('\0')
        || trimmed.contains('\\')
        || trimmed.contains("//")
        || trimmed.chars().any(char::is_control)
    {
        return Err((400, "Invalid repository path".to_string()));
    }
    let mut candidate = root.to_path_buf();
    for component in Path::new(trimmed).components() {
        match component {
            Component::Normal(part) => candidate.push(part),
            _ => return Err((400, "Invalid repository path".to_string())),
        }
    }

    if candidate.exists() {
        let canonical =
            fs::canonicalize(&candidate).map_err(|_| (404, "Repository not found".to_string()))?;
        if !canonical.starts_with(root) {
            return Err((403, "Repository path escapes configured root".to_string()));
        }
        let canonical_lit = fs::canonicalize(canonical.join(".lit"))
            .map_err(|_| (403, "Invalid repository metadata directory".to_string()))?;
        if !canonical_lit.starts_with(root) {
            return Err((
                403,
                "Repository metadata escapes configured root".to_string(),
            ));
        }
        if crate::core::refs::is_lit_repo(&canonical) {
            return Ok(canonical);
        }
        return Err((404, "Repository not found".to_string()));
    }

    // Backwards compatibility for single-repo daemon mode (e.g., `lit://host:port/<repo_name>`).
    if root_is_repo {
        let root_name = root.file_name().and_then(|n| n.to_str()).unwrap_or("");
        let stripped_name = trimmed.strip_suffix(".lit").unwrap_or(trimmed);
        if trimmed == root_name || stripped_name == root_name {
            return Ok(root.to_path_buf());
        }
    }
    Err((404, "Repository not found".to_string()))
}

/// Read a single UTF-8 line from `reader`, failing with `InvalidData` if it exceeds `max_bytes`.
pub(crate) fn read_bounded_line(
    reader: &mut impl BufRead,
    max_bytes: usize,
) -> std::io::Result<Option<String>> {
    let mut buf = Vec::new();
    let n = reader
        .take((max_bytes + 1) as u64)
        .read_until(b'\n', &mut buf)?;
    if n == 0 {
        return Ok(None);
    }
    if buf.len() > max_bytes {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            "Line exceeds maximum frame size",
        ));
    }
    String::from_utf8(buf)
        .map(Some)
        .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidData, e))
}

pub(super) fn url_decode(s: &str) -> String {
    let mut result = Vec::new();
    let bytes = s.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' && i + 2 < bytes.len() {
            if let Ok(byte) =
                u8::from_str_radix(std::str::from_utf8(&bytes[i + 1..i + 3]).unwrap_or(""), 16)
            {
                result.push(byte);
                i += 3;
                continue;
            }
        }
        if bytes[i] == b'+' {
            result.push(b' ');
        } else {
            result.push(bytes[i]);
        }
        i += 1;
    }
    String::from_utf8(result).unwrap_or_default()
}

pub(super) fn parse_query_param(url: &str, key: &str) -> Option<String> {
    let query = url.split('?').nth(1)?;
    for pair in query.split('&') {
        let mut parts = pair.splitn(2, '=');
        if let (Some(k), Some(v)) = (parts.next(), parts.next()) {
            if k == key {
                return Some(url_decode(v));
            }
        }
    }
    None
}

/// Validate a ref name (branch, tag).
pub(crate) fn is_valid_ref(name: &str) -> bool {
    if name.is_empty() || name.len() > 256 {
        return false;
    }
    if name.contains("..")
        || name.contains("//")
        || name.starts_with('/')
        || name.ends_with('/')
        || name.ends_with('.')
        || name.contains("@{")
    {
        return false;
    }
    if name
        .split('/')
        .any(|part| part.is_empty() || part.starts_with('.') || part.ends_with(".lock"))
    {
        return false;
    }
    name.chars()
        .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_' || c == '.' || c == '/')
}

/// Validate a strict 192-character lowercase hex object hash (SHA3-512 + BLAKE3 composite).
pub(super) fn is_valid_hex_hash(s: &str) -> bool {
    ObjectHash::is_full_hex(s) && s.bytes().all(|b| !b.is_ascii_uppercase())
}

fn is_valid_upload_id(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= MAX_UPLOAD_ID_LEN
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
}

/// Base64 encode bytes (standard alphabet with padding).
pub(super) fn base64_encode(data: &[u8]) -> String {
    const CHARS: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(data.len().div_ceil(3) * 4);
    for chunk in data.chunks(3) {
        let b0 = chunk[0] as u32;
        let b1 = if chunk.len() > 1 { chunk[1] as u32 } else { 0 };
        let b2 = if chunk.len() > 2 { chunk[2] as u32 } else { 0 };
        let triple = (b0 << 16) | (b1 << 8) | b2;
        out.push(CHARS[((triple >> 18) & 0x3F) as usize] as char);
        out.push(CHARS[((triple >> 12) & 0x3F) as usize] as char);
        if chunk.len() > 1 {
            out.push(CHARS[((triple >> 6) & 0x3F) as usize] as char);
        } else {
            out.push('=');
        }
        if chunk.len() > 2 {
            out.push(CHARS[(triple & 0x3F) as usize] as char);
        } else {
            out.push('=');
        }
    }
    out
}

/// Base64 decode string to bytes.
pub(super) fn base64_decode(input: &str) -> Result<Vec<u8>, LitError> {
    fn val(c: u8) -> Result<u32, LitError> {
        match c {
            b'A'..=b'Z' => Ok((c - b'A') as u32),
            b'a'..=b'z' => Ok((c - b'a' + 26) as u32),
            b'0'..=b'9' => Ok((c - b'0' + 52) as u32),
            b'+' => Ok(62),
            b'/' => Ok(63),
            b'=' => Ok(0),
            _ => Err(format!("Invalid base64 character: {}", c as char).into()),
        }
    }
    let bytes: Vec<u8> = input.bytes().filter(|b| !b.is_ascii_whitespace()).collect();
    let mut out = Vec::with_capacity(bytes.len() * 3 / 4);
    for chunk in bytes.chunks(4) {
        if chunk.len() < 4 {
            return Err("Invalid base64 length".into());
        }
        let a = val(chunk[0])?;
        let b = val(chunk[1])?;
        let c = val(chunk[2])?;
        let d = val(chunk[3])?;
        let triple = (a << 18) | (b << 12) | (c << 6) | d;
        out.push(((triple >> 16) & 0xFF) as u8);
        if chunk[2] != b'=' {
            out.push(((triple >> 8) & 0xFF) as u8);
        }
        if chunk[3] != b'=' {
            out.push((triple & 0xFF) as u8);
        }
    }
    Ok(out)
}
