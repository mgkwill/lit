//! Isolated native Lit transport endpoints (`/api/v1/transport/*`).
//!
//! Kept strictly separate from the REST command router in `serve.rs` so that
//! `--daemon` and `--stdio` modes can NEVER expose arbitrary repository commands.

use crate::core::{Object, ObjectHash};
use crate::errors::LitError;
use crate::storage::ObjectStore;
use std::collections::HashSet;
use std::path::Path;
use tiny_http::Method;

/// Route a native transport request. Returns `Some(result)` when `path` belongs
/// to `/api/v1/transport/*`, or `None` if it is not a transport endpoint.
pub fn route_transport_request(
    method: Method,
    url: &str,
    body: &str,
    repo_root: &Path,
) -> Option<Result<(u16, String), LitError>> {
    let path = url.split('?').next().unwrap_or(url);
    if !path.starts_with("/api/v1/transport/") {
        return None;
    }

    Some(handle(method, url, path, body, repo_root))
}

fn handle(
    method: Method,
    url: &str,
    path: &str,
    body: &str,
    repo_root: &Path,
) -> Result<(u16, String), LitError> {
    match (method, path) {
        // List refs (branches + tags)
        (Method::Get, "/api/v1/transport/refs") => {
            let kind = parse_query_param(url, "kind").unwrap_or_else(|| "all".to_string());
            let mut refs = Vec::new();
            if kind == "all" || kind == "heads" {
                if let Ok(head_refs) = crate::core::refs::list_refs(repo_root, "heads") {
                    for r in head_refs {
                        refs.push(
                            serde_json::json!({"kind": "heads", "name": r.name, "hash": r.hash}),
                        );
                    }
                }
            }
            if kind == "all" || kind == "tags" {
                if let Ok(tag_refs) = crate::core::refs::list_refs(repo_root, "tags") {
                    for r in tag_refs {
                        refs.push(
                            serde_json::json!({"kind": "tags", "name": r.name, "hash": r.hash}),
                        );
                    }
                }
            }
            Ok((200, serde_json::json!({"refs": refs}).to_string()))
        }

        // Read HEAD
        (Method::Get, "/api/v1/transport/head") => {
            let head = crate::network::transport::read_remote_head(repo_root)?;
            Ok((200, serde_json::json!({"head": head.trim()}).to_string()))
        }

        // Read a specific ref
        (Method::Get, p) if p.starts_with("/api/v1/transport/refs/heads/") => {
            let branch = &p["/api/v1/transport/refs/heads/".len()..];
            if !is_valid_ref(branch) {
                return Ok((
                    400,
                    r#"{"status":"error","error":{"message":"Invalid branch name"}}"#.to_string(),
                ));
            }
            let hash = crate::core::refs::read_ref(repo_root, &format!("heads/{}", branch))?;
            Ok((
                200,
                serde_json::json!({"branch": branch, "hash": hash}).to_string(),
            ))
        }

        // Check if object exists
        (Method::Get, p)
            if p.starts_with("/api/v1/transport/objects/") && p.ends_with("/exists") =>
        {
            let Some(hash_str) = p
                .strip_prefix("/api/v1/transport/objects/")
                .and_then(|rest| rest.strip_suffix("/exists"))
            else {
                return Ok((
                    400,
                    r#"{"status":"error","error":{"message":"Invalid object hash"}}"#.to_string(),
                ));
            };
            if !is_valid_hex_hash(hash_str) {
                return Ok((
                    400,
                    r#"{"status":"error","error":{"message":"Invalid object hash"}}"#.to_string(),
                ));
            }
            let store = ObjectStore::new(repo_root);
            let exists = store.exists(&ObjectHash::from_hex(hash_str.to_string()));
            Ok((
                200,
                serde_json::json!({"hash": hash_str, "exists": exists}).to_string(),
            ))
        }

        // Download a single object (serialized bytes, base64 encoded)
        (Method::Get, p) if p.starts_with("/api/v1/transport/objects/") => {
            let hash_str = &p["/api/v1/transport/objects/".len()..];
            if !is_valid_hex_hash(hash_str) {
                return Ok((
                    400,
                    r#"{"status":"error","error":{"message":"Invalid object hash"}}"#.to_string(),
                ));
            }
            let store = ObjectStore::new(repo_root);
            let hash = ObjectHash::from_hex(hash_str.to_string());
            let obj = store.read(&hash)?;
            let data = obj.to_bytes();
            use std::io::Write as _;
            let mut encoder =
                flate2::write::ZlibEncoder::new(Vec::new(), flate2::Compression::fast());
            encoder
                .write_all(&data)
                .map_err(|e| format!("Compress error: {}", e))?;
            let compressed = encoder
                .finish()
                .map_err(|e| format!("Compress error: {}", e))?;
            let b64 = base64_encode(&compressed);
            Ok((
                200,
                serde_json::json!({"hash": hash_str, "data": b64}).to_string(),
            ))
        }

        // Batch upload objects
        (Method::Post, "/api/v1/transport/objects") => {
            const MAX_DECOMPRESSED_BYTES: u64 = 16 * 1024 * 1024;
            let store = ObjectStore::new(repo_root);
            let payload: serde_json::Value =
                serde_json::from_str(body).map_err(|e| format!("Invalid JSON: {}", e))?;
            let objects = payload
                .get("objects")
                .and_then(|v| v.as_array())
                .ok_or("Missing 'objects' array")?;
            let mut written = 0;
            for entry in objects {
                let declared = match entry.get("hash").and_then(|v| v.as_str()) {
                    Some(h) if is_valid_hex_hash(h) => h,
                    _ => {
                        return Ok((
                            400,
                            r#"{"status":"error","error":{"message":"Missing or invalid object hash"}}"#.to_string(),
                        ));
                    }
                };
                let b64_data = entry
                    .get("data")
                    .and_then(|v| v.as_str())
                    .ok_or("Missing 'data' field in object entry")?;
                let compressed = base64_decode(b64_data)?;
                use std::io::Read as _;
                let decoder = flate2::read::ZlibDecoder::new(&compressed[..]);
                let mut raw = Vec::new();
                decoder
                    .take(MAX_DECOMPRESSED_BYTES + 1)
                    .read_to_end(&mut raw)
                    .map_err(|e| format!("Decompress error: {}", e))?;
                if raw.len() as u64 > MAX_DECOMPRESSED_BYTES {
                    return Ok((
                        413,
                        r#"{"status":"error","error":{"message":"Decompressed object exceeds size limit"}}"#.to_string(),
                    ));
                }
                let obj = Object::from_bytes(&raw)?;
                if obj.hash().as_str() != declared {
                    return Ok((
                        400,
                        r#"{"status":"error","error":{"message":"Uploaded object hash mismatch"}}"#
                            .to_string(),
                    ));
                }
                store.write(&obj)?;
                written += 1;
            }
            Ok((200, serde_json::json!({"written": written}).to_string()))
        }

        // Update a branch ref
        (Method::Put, p) if p.starts_with("/api/v1/transport/refs/heads/") => {
            let branch = &p["/api/v1/transport/refs/heads/".len()..];
            if !is_valid_ref(branch) {
                return Ok((
                    400,
                    r#"{"status":"error","error":{"message":"Invalid branch name"}}"#.to_string(),
                ));
            }
            let payload: serde_json::Value =
                serde_json::from_str(body).map_err(|e| format!("Invalid JSON: {}", e))?;
            let hash = payload
                .get("hash")
                .and_then(|v| v.as_str())
                .ok_or("Missing 'hash' field")?;
            let force = payload
                .get("force")
                .and_then(|v| v.as_bool())
                .unwrap_or(false);

            if let Err(error) =
                crate::network::transport::update_remote_branch_ref(repo_root, branch, hash, force)
            {
                if error.contains("non-fast-forward") {
                    return Ok((
                        409,
                        serde_json::json!({
                            "status": "error",
                            "error": {"message": error}
                        })
                        .to_string(),
                    ));
                }
                return Err(error.into());
            }
            Ok((
                200,
                serde_json::json!({"branch": branch, "hash": hash, "updated": true}).to_string(),
            ))
        }

        // Server-side graph walk (negotiate)
        (Method::Post, "/api/v1/transport/negotiate") => {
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
            let known: HashSet<String> = haves.into_iter().collect();
            let mut all_needed = Vec::new();
            for want in &wants {
                let hash = ObjectHash::from_hex(want.clone());
                let needed = crate::network::transport::walk_commit_graph(&store, &hash, &known)?;
                for h in needed {
                    let s = h.as_str().to_string();
                    if !all_needed.contains(&s) {
                        all_needed.push(s);
                    }
                }
            }
            Ok((200, serde_json::json!({"needed": all_needed}).to_string()))
        }

        _ => Ok((
            404,
            r#"{"status":"error","error":{"message":"Transport endpoint not found"}}"#.to_string(),
        )),
    }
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

/// Validate a ref name (branch, tag) — alphanumeric, hyphens, underscores, dots, slashes.
/// Rejects empty strings, leading/trailing slashes, double dots, and path traversal.
pub(super) fn is_valid_ref(name: &str) -> bool {
    if name.is_empty() || name.len() > 256 {
        return false;
    }
    if name.contains("..") || name.contains("//") || name.starts_with('/') || name.ends_with('/') {
        return false;
    }
    name.chars()
        .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_' || c == '.' || c == '/')
}

/// Validate a hex-encoded object hash (up to 192 hex characters for SHA3-512+BLAKE3 composite).
pub(super) fn is_valid_hex_hash(s: &str) -> bool {
    !s.is_empty() && s.len() <= 192 && s.chars().all(|c| c.is_ascii_hexdigit())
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
