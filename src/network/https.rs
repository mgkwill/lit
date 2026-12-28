//! HTTPS/HTTP transport v2 (with v1 fallback) for remote Lit repositories.
//!
//! Communicates with a remote `lit serve` instance over HTTP/HTTPS using a
//! pooled `ureq::Agent` with explicit connect/read/write timeouts and optional
//! `LIT_CA_BUNDLE` custom trust anchor support.

use crate::core::refs::ExpectedRef;
use crate::core::{Object, ObjectHash};
use crate::network::transport::RemoteRef;
use crate::storage::ObjectStore;
use std::io::{Read, Write};
use std::sync::{Arc, Mutex};
use std::time::Duration;

/// Maximum decompressed object size accepted from remote servers (64 MiB).
const MAX_DECOMPRESSED_BYTES: u64 = 64 * 1024 * 1024;
/// Target max JSON body size for batched object uploads (kept well below 1 MiB server limit).
const MAX_UPLOAD_BATCH_BYTES: usize = 600 * 1024;
/// Raw compressed slice size for chunked uploads (384 KiB -> ~512 KiB base64 JSON).
const UPLOAD_CHUNK_BYTES: usize = 384 * 1024;
/// Max hashes per batch download request.
const DOWNLOAD_BATCH_HASHES: usize = 512;
/// Max hashes per missing-check request.
const MISSING_CHECK_BATCH: usize = 512;

const CONNECT_TIMEOUT: Duration = Duration::from_secs(10);
const IO_TIMEOUT: Duration = Duration::from_secs(60);

static SHARED_AGENT: Mutex<Option<(Option<String>, ureq::Agent)>> = Mutex::new(None);

/// Check whether a URL uses the HTTP/HTTPS transport.
pub fn is_https_url(url: &str) -> bool {
    url.starts_with("https://") || url.starts_with("http://")
}

/// Parse one or more PEM-encoded X.509 certificates from a file.
fn load_pem_certs(
    path: &str,
) -> Result<Vec<ureq::rustls::pki_types::CertificateDer<'static>>, String> {
    let pem = std::fs::read_to_string(path)
        .map_err(|e| format!("Failed to read LIT_CA_BUNDLE '{path}': {e}"))?;
    let mut certs = Vec::new();
    let mut in_cert = false;
    let mut b64 = String::new();
    for line in pem.lines() {
        let trimmed = line.trim();
        if trimmed == "-----BEGIN CERTIFICATE-----" {
            in_cert = true;
            b64.clear();
        } else if trimmed == "-----END CERTIFICATE-----" && in_cert {
            in_cert = false;
            let der = base64_decode(&b64)
                .map_err(|e| format!("Invalid certificate in LIT_CA_BUNDLE '{path}': {e}"))?;
            certs.push(ureq::rustls::pki_types::CertificateDer::from(der));
        } else if in_cert {
            b64.push_str(trimmed);
        }
    }
    if certs.is_empty() {
        return Err(format!(
            "LIT_CA_BUNDLE '{path}' contains no PEM certificates"
        ));
    }
    Ok(certs)
}

/// Build a pooled `ureq::Agent` honoring an optional CA bundle path and explicit timeouts.
pub(crate) fn build_agent_with_ca(
    ca_bundle: Option<&str>,
    connect_timeout: Duration,
    io_timeout: Duration,
) -> Result<ureq::Agent, String> {
    let mut builder = ureq::AgentBuilder::new()
        .redirects(0)
        .timeout_connect(connect_timeout)
        .timeout_read(io_timeout)
        .timeout_write(io_timeout)
        .max_idle_connections(16)
        .max_idle_connections_per_host(8);

    if let Some(path) = ca_bundle.filter(|s| !s.trim().is_empty()) {
        let certs = load_pem_certs(path)?;
        let mut roots = ureq::rustls::RootCertStore::empty();
        let (added, _ignored) = roots.add_parsable_certificates(certs);
        if added == 0 {
            return Err(format!(
                "LIT_CA_BUNDLE '{path}' contained no valid X.509 certificates"
            ));
        }
        let tls_config = ureq::rustls::ClientConfig::builder()
            .with_root_certificates(roots)
            .with_no_client_auth();
        builder = builder.tls_config(Arc::new(tls_config));
    }

    Ok(builder.build())
}

/// Get or create the process-wide pooled `ureq::Agent` (rebuilt if `LIT_CA_BUNDLE` changes).
pub(crate) fn shared_agent() -> Result<ureq::Agent, String> {
    let ca_bundle = std::env::var("LIT_CA_BUNDLE")
        .ok()
        .filter(|s| !s.trim().is_empty());
    let mut guard = SHARED_AGENT
        .lock()
        .map_err(|_| "HTTP client pool lock poisoned".to_string())?;
    if let Some((ref cached_ca, ref agent)) = *guard {
        if cached_ca == &ca_bundle {
            return Ok(agent.clone());
        }
    }
    let agent = build_agent_with_ca(ca_bundle.as_deref(), CONNECT_TIMEOUT, IO_TIMEOUT)?;
    *guard = Some((ca_bundle, agent.clone()));
    Ok(agent)
}

fn apply_auth(req: ureq::Request, token: Option<&str>) -> ureq::Request {
    if let Some(t) = token {
        req.set("Authorization", &format!("Bearer {t}"))
    } else {
        req
    }
}

fn get(url: &str, token: Option<&str>) -> Result<ureq::Request, String> {
    Ok(apply_auth(shared_agent()?.get(url), token))
}

fn post(url: &str, token: Option<&str>) -> Result<ureq::Request, String> {
    Ok(apply_auth(shared_agent()?.post(url), token))
}

fn put(url: &str, token: Option<&str>) -> Result<ureq::Request, String> {
    Ok(apply_auth(shared_agent()?.put(url), token))
}

fn delete(url: &str, token: Option<&str>) -> Result<ureq::Request, String> {
    Ok(apply_auth(shared_agent()?.delete(url), token))
}

const MAX_JSON_RESPONSE_BYTES: u64 = 24 * 1024 * 1024;

fn read_json(resp: ureq::Response) -> Result<serde_json::Value, String> {
    let mut reader = resp.into_reader().take(MAX_JSON_RESPONSE_BYTES + 1);
    let mut buf = Vec::new();
    reader
        .read_to_end(&mut buf)
        .map_err(|e| format!("Failed to read response: {e}"))?;
    if buf.len() as u64 > MAX_JSON_RESPONSE_BYTES {
        return Err("HTTP JSON response exceeded maximum allowed size".to_string());
    }
    serde_json::from_slice(&buf).map_err(|e| format!("Failed to parse response: {e}"))
}

enum HttpError {
    Status(u16, String),
    Other(String),
}

impl HttpError {
    fn is_not_found(&self) -> bool {
        matches!(self, HttpError::Status(404, _))
    }

    fn into_string(self) -> String {
        match self {
            HttpError::Status(code, msg) => format!("HTTP {code}: {msg}"),
            HttpError::Other(msg) => msg,
        }
    }
}

fn check_response_typed(
    resp: Result<ureq::Response, ureq::Error>,
) -> Result<ureq::Response, HttpError> {
    match resp {
        Ok(r) => Ok(r),
        Err(ureq::Error::Status(code, resp)) => {
            let body = resp.into_string().unwrap_or_default();
            if let Ok(v) = serde_json::from_str::<serde_json::Value>(&body) {
                if let Some(msg) = v
                    .get("error")
                    .and_then(|e| e.get("message"))
                    .and_then(|m| m.as_str())
                {
                    return Err(HttpError::Status(code, msg.to_string()));
                }
            }
            Err(HttpError::Status(code, body))
        }
        Err(ureq::Error::Transport(t)) => Err(HttpError::Other(format!("Connection error: {t}"))),
    }
}

fn is_strict_hash(s: &str) -> bool {
    ObjectHash::is_full_hex(s) && s.bytes().all(|b| !b.is_ascii_uppercase())
}

fn encode_object_b64(obj: &Object) -> Result<Vec<u8>, String> {
    let data = obj.to_bytes();
    let mut encoder = flate2::write::ZlibEncoder::new(Vec::new(), flate2::Compression::fast());
    encoder
        .write_all(&data)
        .map_err(|e| format!("Compress error: {e}"))?;
    encoder.finish().map_err(|e| format!("Compress error: {e}"))
}

fn decode_and_verify_object(expected_hash: &str, b64_data: &str) -> Result<Object, String> {
    if !is_strict_hash(expected_hash) {
        return Err(format!("Invalid 192-hex object hash: {expected_hash}"));
    }
    let compressed = base64_decode(b64_data)?;
    let decoder = flate2::read::ZlibDecoder::new(&compressed[..]);
    let mut raw = Vec::new();
    decoder
        .take(MAX_DECOMPRESSED_BYTES + 1)
        .read_to_end(&mut raw)
        .map_err(|e| format!("Decompress error: {e}"))?;
    if raw.len() as u64 > MAX_DECOMPRESSED_BYTES {
        return Err("Downloaded object exceeds maximum allowed size".to_string());
    }
    let obj = Object::from_bytes(&raw)?;
    if obj.hash().as_str() != expected_hash {
        return Err(format!(
            "Downloaded object integrity check failed: expected {expected_hash}, got {}",
            obj.hash()
        ));
    }
    Ok(obj)
}

fn parse_refs_json(json: &serde_json::Value) -> Result<Vec<RemoteRef>, String> {
    let refs = json
        .get("refs")
        .and_then(|v| v.as_array())
        .ok_or("Invalid refs response")?;
    let mut result = Vec::with_capacity(refs.len());
    for r in refs {
        let kind = r.get("kind").and_then(|v| v.as_str()).unwrap_or("heads");
        let name = r
            .get("name")
            .and_then(|v| v.as_str())
            .ok_or("Missing ref name")?;
        let hash = r
            .get("hash")
            .and_then(|v| v.as_str())
            .ok_or("Missing ref hash")?;
        if !is_strict_hash(hash) {
            return Err(format!("Remote returned invalid hash for {kind}/{name}"));
        }
        result.push(RemoteRef {
            kind: kind.to_string(),
            name: name.to_string(),
            hash: hash.to_string(),
        });
    }
    Ok(result)
}

/// List refs from a remote server (tries v2, falls back to v1 on 404).
pub fn list_refs_http(
    base_url: &str,
    kind: &str,
    token: Option<&str>,
) -> Result<Vec<RemoteRef>, String> {
    let v2 = format!("{base_url}/api/v2/transport/refs?kind={kind}");
    match check_response_typed(get(&v2, token)?.call()) {
        Ok(resp) => parse_refs_json(&read_json(resp)?),
        Err(err) if err.is_not_found() => {
            let v1 = format!("{base_url}/api/v1/transport/refs?kind={kind}");
            let resp =
                check_response_typed(get(&v1, token)?.call()).map_err(HttpError::into_string)?;
            parse_refs_json(&read_json(resp)?)
        }
        Err(err) => Err(err.into_string()),
    }
}

fn validate_http_ref(kind: &str, name: &str) -> Result<(), String> {
    if !matches!(kind, "heads" | "tags") {
        return Err(format!("Invalid ref kind: {kind}"));
    }
    if !crate::commands::transport_server::is_valid_ref(name) {
        return Err(format!("Invalid ref name for HTTP transport: {name}"));
    }
    Ok(())
}

/// Read a ref (`heads` or `tags`) from a remote server.
pub fn read_typed_ref_http(
    base_url: &str,
    kind: &str,
    name: &str,
    token: Option<&str>,
) -> Result<String, String> {
    validate_http_ref(kind, name)?;
    let v2 = format!("{base_url}/api/v2/transport/refs/{kind}/{name}");
    let json = match check_response_typed(get(&v2, token)?.call()) {
        Ok(resp) => read_json(resp)?,
        Err(err) if err.is_not_found() && kind == "heads" => {
            let v1 = format!("{base_url}/api/v1/transport/refs/heads/{name}");
            let resp =
                check_response_typed(get(&v1, token)?.call()).map_err(HttpError::into_string)?;
            read_json(resp)?
        }
        Err(err) => return Err(err.into_string()),
    };
    let hash = json
        .get("hash")
        .and_then(|v| v.as_str())
        .ok_or("Missing hash in response")?;
    if !is_strict_hash(hash) {
        return Err(format!("Remote returned invalid hash for {kind}/{name}"));
    }
    Ok(hash.to_string())
}

/// Read a branch ref from a remote server.
pub fn read_ref_http(base_url: &str, branch: &str, token: Option<&str>) -> Result<String, String> {
    read_typed_ref_http(base_url, "heads", branch, token)
}

/// Read HEAD from a remote server.
pub fn read_head_http(base_url: &str, token: Option<&str>) -> Result<String, String> {
    let v2 = format!("{base_url}/api/v2/transport/head");
    let json = match check_response_typed(get(&v2, token)?.call()) {
        Ok(resp) => read_json(resp)?,
        Err(err) if err.is_not_found() => {
            let v1 = format!("{base_url}/api/v1/transport/head");
            let resp =
                check_response_typed(get(&v1, token)?.call()).map_err(HttpError::into_string)?;
            read_json(resp)?
        }
        Err(err) => return Err(err.into_string()),
    };
    json.get("head")
        .and_then(|v| v.as_str())
        .map(str::to_string)
        .ok_or_else(|| "Missing head in response".to_string())
}

/// Update a branch or tag ref on a remote server using compare-and-swap (falls back to v1).
pub fn update_ref_cas_http(
    base_url: &str,
    kind: &str,
    name: &str,
    hash: &str,
    expected: Option<&ExpectedRef>,
    force: bool,
    token: Option<&str>,
) -> Result<(), String> {
    validate_http_ref(kind, name)?;
    if !is_strict_hash(hash) {
        return Err(format!("Refusing to push invalid 192-hex hash: {hash}"));
    }
    let mut body = serde_json::json!({"hash": hash, "force": force});
    if let Some(exp) = expected {
        body["expected"] = match exp {
            ExpectedRef::Absent => serde_json::Value::Null,
            ExpectedRef::Exact(old) => serde_json::Value::String(old.clone()),
            ExpectedRef::Any => serde_json::Value::String("any".to_string()),
        };
    }
    let v2 = format!("{base_url}/api/v2/transport/refs/{kind}/{name}");
    match check_response_typed(put(&v2, token)?.send_json(body.clone())) {
        Ok(_) => Ok(()),
        Err(err) if err.is_not_found() && kind == "heads" => {
            if matches!(expected, Some(ExpectedRef::Exact(_) | ExpectedRef::Absent)) {
                return Err(
                    "Remote does not support Transport v2 CAS ref updates; refusing unsafe v1 downgrade"
                        .to_string(),
                );
            }
            let v1 = format!("{base_url}/api/v1/transport/refs/heads/{name}");
            let v1_body = serde_json::json!({"hash": hash, "force": force});
            check_response_typed(put(&v1, token)?.send_json(v1_body))
                .map_err(HttpError::into_string)?;
            Ok(())
        }
        Err(err) => Err(err.into_string()),
    }
}

/// Update a branch ref on a remote server (legacy signature preserved).
pub fn update_ref_http(
    base_url: &str,
    branch: &str,
    hash: &str,
    force: bool,
    token: Option<&str>,
) -> Result<(), String> {
    update_ref_cas_http(base_url, "heads", branch, hash, None, force, token)
}

/// Delete a branch or tag ref on a remote server (Transport v2).
pub fn delete_ref_http(
    base_url: &str,
    kind: &str,
    name: &str,
    expected: Option<&ExpectedRef>,
    token: Option<&str>,
) -> Result<(), String> {
    validate_http_ref(kind, name)?;
    let mut url = format!("{base_url}/api/v2/transport/refs/{kind}/{name}");
    if let Some(exp) = expected {
        match exp {
            ExpectedRef::Exact(old) => url.push_str(&format!("?expected={old}")),
            ExpectedRef::Any => url.push_str("?expected=any"),
            ExpectedRef::Absent => return Err("Cannot delete ref expecting absent".to_string()),
        }
    }
    check_response_typed(delete(&url, token)?.call()).map_err(HttpError::into_string)?;
    Ok(())
}

/// Negotiate which objects are needed (server-side commit-frontier walk on v2, v1 fallback).
pub fn negotiate_http(
    base_url: &str,
    wants: &[String],
    haves: &[String],
    token: Option<&str>,
) -> Result<Vec<ObjectHash>, String> {
    for h in wants.iter().chain(haves.iter()) {
        if !is_strict_hash(h) {
            return Err(format!("Invalid 192-hex hash in negotiation: {h}"));
        }
    }
    let body = serde_json::json!({"wants": wants, "haves": haves});
    let v2 = format!("{base_url}/api/v2/transport/negotiate");
    let json = match check_response_typed(post(&v2, token)?.send_json(body.clone())) {
        Ok(resp) => read_json(resp)?,
        Err(err) if err.is_not_found() => {
            let v1 = format!("{base_url}/api/v1/transport/negotiate");
            let resp = check_response_typed(post(&v1, token)?.send_json(body))
                .map_err(HttpError::into_string)?;
            read_json(resp)?
        }
        Err(err) => return Err(err.into_string()),
    };

    let needed = json
        .get("needed")
        .and_then(|v| v.as_array())
        .ok_or("Invalid negotiate response")?;

    let mut result = Vec::with_capacity(needed.len());
    for v in needed {
        let Some(s) = v.as_str().filter(|s| is_strict_hash(s)) else {
            return Err("Remote returned invalid 192-hex hash during negotiation".to_string());
        };
        result.push(ObjectHash::from_hex(s.to_string()));
    }
    Ok(result)
}

/// Ask a v2 server which hashes from `candidates` it does not yet have.
/// Strictly requires each returned hash to be a unique subset of its offered batch.
pub fn filter_missing_http(
    base_url: &str,
    candidates: &[ObjectHash],
    token: Option<&str>,
) -> Result<Option<Vec<ObjectHash>>, String> {
    let url = format!("{base_url}/api/v2/transport/objects/missing");
    let mut missing = Vec::new();
    for chunk in candidates.chunks(MISSING_CHECK_BATCH) {
        let hashes: Vec<&str> = chunk.iter().map(ObjectHash::as_str).collect();
        let allowed: std::collections::HashSet<&str> = hashes.iter().copied().collect();
        let mut seen: std::collections::HashSet<String> = std::collections::HashSet::new();
        let body = serde_json::json!({"hashes": hashes});
        match check_response_typed(post(&url, token)?.send_json(body)) {
            Ok(resp) => {
                let json = read_json(resp)?;
                let arr = json
                    .get("missing")
                    .and_then(|v| v.as_array())
                    .ok_or("Invalid missing-objects response")?;
                for v in arr {
                    let Some(s) = v.as_str().filter(|s| is_strict_hash(s)) else {
                        return Err("Remote returned invalid hash in missing response".to_string());
                    };
                    if !allowed.contains(s) {
                        return Err(format!(
                            "Remote requested unoffered object '{s}' during missing check"
                        ));
                    }
                    if !seen.insert(s.to_string()) {
                        return Err(format!(
                            "Remote returned duplicate object '{s}' during missing check"
                        ));
                    }
                    missing.push(ObjectHash::from_hex(s.to_string()));
                }
            }
            Err(err) if err.is_not_found() => return Ok(None),
            Err(err) => return Err(err.into_string()),
        }
    }
    Ok(Some(missing))
}

/// Download objects from a remote server using v2 batched downloads (v1 fallback on 404).
pub fn download_objects_http(
    base_url: &str,
    local_store: &ObjectStore,
    hashes: &[ObjectHash],
    token: Option<&str>,
) -> Result<usize, String> {
    let mut pending: Vec<String> = Vec::new();
    for h in hashes {
        if !is_strict_hash(h.as_str()) {
            return Err(format!("Refusing to download invalid hash: {}", h.as_str()));
        }
        if !local_store.exists(h) {
            pending.push(h.as_str().to_string());
        }
    }
    if pending.is_empty() {
        return Ok(0);
    }

    let batch_url = format!("{base_url}/api/v2/transport/objects/batch");
    let mut count = 0usize;
    let mut use_v1_fallback = false;

    let mut queue = pending;
    while !queue.is_empty() && !use_v1_fallback {
        let take = queue.len().min(DOWNLOAD_BATCH_HASHES);
        let batch: Vec<String> = queue.drain(..take).collect();
        let body = serde_json::json!({"hashes": batch});
        match check_response_typed(post(&batch_url, token)?.send_json(body)) {
            Ok(resp) => {
                let json = read_json(resp)?;
                let objects = json
                    .get("objects")
                    .and_then(|v| v.as_array())
                    .ok_or("Invalid batch download response")?;
                let remaining_arr = json
                    .get("remaining")
                    .and_then(|v| v.as_array())
                    .ok_or("Invalid batch download response: missing 'remaining'")?;
                if objects.is_empty() && !batch.is_empty() {
                    return Err("Remote returned empty batch without progress".to_string());
                }
                let requested: std::collections::HashSet<&str> =
                    batch.iter().map(String::as_str).collect();
                let mut returned_ids: std::collections::HashSet<String> =
                    std::collections::HashSet::new();
                let mut remaining_ids: std::collections::HashSet<String> =
                    std::collections::HashSet::new();
                let mut next_remaining: Vec<String> = Vec::with_capacity(remaining_arr.len());

                for rem in remaining_arr {
                    let Some(s) = rem.as_str().filter(|s| is_strict_hash(s)) else {
                        return Err("Remote returned invalid hash in 'remaining'".to_string());
                    };
                    if !requested.contains(s) {
                        return Err(format!(
                            "Remote returned unrequested hash '{s}' in 'remaining'"
                        ));
                    }
                    if !remaining_ids.insert(s.to_string()) {
                        return Err(format!(
                            "Remote returned duplicate hash '{s}' in 'remaining'"
                        ));
                    }
                    next_remaining.push(s.to_string());
                }

                // Verify all objects strictly match the requested batch before writing any.
                let mut verified_objs = Vec::with_capacity(objects.len());
                for entry in objects {
                    let hash = entry
                        .get("hash")
                        .and_then(|v| v.as_str())
                        .ok_or("Missing hash in downloaded object")?;
                    if !requested.contains(hash) {
                        return Err(format!("Remote returned unrequested object '{hash}'"));
                    }
                    if !returned_ids.insert(hash.to_string()) {
                        return Err(format!("Remote returned duplicate object '{hash}'"));
                    }
                    if remaining_ids.contains(hash) {
                        return Err(format!(
                            "Remote listed object '{hash}' in both 'objects' and 'remaining'"
                        ));
                    }
                    let b64_data = entry
                        .get("data")
                        .and_then(|v| v.as_str())
                        .ok_or("Missing data in downloaded object")?;
                    let obj = decode_and_verify_object(hash, b64_data)?;
                    verified_objs.push(obj);
                }
                if returned_ids.len() + remaining_ids.len() != requested.len() {
                    return Err("Remote omitted one or more requested objects in batch".to_string());
                }
                for obj in verified_objs {
                    local_store.write(&obj)?;
                    count += 1;
                }
                for s in next_remaining.into_iter().rev() {
                    queue.insert(0, s);
                }
            }
            Err(err) if err.is_not_found() => {
                // Re-prepend unsent batch and fall back to v1 single GETs.
                for s in batch.into_iter().rev() {
                    queue.insert(0, s);
                }
                use_v1_fallback = true;
            }
            Err(err) => return Err(err.into_string()),
        }
    }

    if use_v1_fallback {
        for hash_str in queue {
            let url = format!("{base_url}/api/v1/transport/objects/{hash_str}");
            let resp =
                check_response_typed(get(&url, token)?.call()).map_err(HttpError::into_string)?;
            let json = read_json(resp)?;
            let b64_data = json
                .get("data")
                .and_then(|v| v.as_str())
                .ok_or("Missing object data")?;
            let obj = decode_and_verify_object(&hash_str, b64_data)?;
            local_store.write(&obj)?;
            count += 1;
        }
    }

    Ok(count)
}

/// Upload objects to a remote server using size-bounded v2 batches and chunked upload
/// for large objects so request bodies always stay below the 1 MiB server limit.
pub fn upload_objects_http(
    base_url: &str,
    local_store: &ObjectStore,
    hashes: &[ObjectHash],
    token: Option<&str>,
) -> Result<usize, String> {
    if hashes.is_empty() {
        return Ok(0);
    }

    // Try v2 missing filter so we skip objects the server already possesses.
    // Strictly propagate any protocol/security errors instead of falling back.
    let to_upload: Vec<ObjectHash> = match filter_missing_http(base_url, hashes, token)? {
        Some(missing) => missing,
        None => hashes.to_vec(),
    };
    if to_upload.is_empty() {
        return Ok(0);
    }

    let v2_batch_url = format!("{base_url}/api/v2/transport/objects");
    let v1_batch_url = format!("{base_url}/api/v1/transport/objects");
    let chunk_url = format!("{base_url}/api/v2/transport/objects/chunk");
    let mut use_v1 = false;
    let mut total = 0usize;
    let mut batch: Vec<serde_json::Value> = Vec::new();
    let mut batch_bytes = 32usize;

    let flush_batch = |batch: &mut Vec<serde_json::Value>,
                       batch_bytes: &mut usize,
                       use_v1: &mut bool|
     -> Result<usize, String> {
        if batch.is_empty() {
            return Ok(0);
        }
        let body = serde_json::json!({"objects": std::mem::take(batch)});
        *batch_bytes = 32;
        if !*use_v1 {
            match check_response_typed(post(&v2_batch_url, token)?.send_json(body.clone())) {
                Ok(resp) => {
                    let json = read_json(resp)?;
                    return Ok(json.get("written").and_then(|v| v.as_u64()).unwrap_or(0) as usize);
                }
                Err(err) if err.is_not_found() => {
                    *use_v1 = true;
                }
                Err(err) => return Err(err.into_string()),
            }
        }
        let resp = check_response_typed(post(&v1_batch_url, token)?.send_json(body))
            .map_err(HttpError::into_string)?;
        let json = read_json(resp)?;
        Ok(json.get("written").and_then(|v| v.as_u64()).unwrap_or(0) as usize)
    };

    for hash in &to_upload {
        if !is_strict_hash(hash.as_str()) {
            return Err(format!(
                "Refusing to upload invalid hash: {}",
                hash.as_str()
            ));
        }
        let obj = local_store.read_verified(hash)?;
        let compressed = encode_object_b64(&obj)?;

        if compressed.len() > UPLOAD_CHUNK_BYTES {
            // Flush pending small objects first, then upload the large object in chunks.
            total += flush_batch(&mut batch, &mut batch_bytes, &mut use_v1)?;
            let upload_id = uuid::Uuid::new_v4().to_string();
            let total_size = compressed.len() as u64;
            let mut offset = 0usize;
            while offset < compressed.len() {
                let end = (offset + UPLOAD_CHUNK_BYTES).min(compressed.len());
                let finish = end == compressed.len();
                let payload = serde_json::json!({
                    "upload_id": upload_id,
                    "hash": hash.as_str(),
                    "offset": offset as u64,
                    "total_size": total_size,
                    "data": base64_encode(&compressed[offset..end]),
                    "finish": finish,
                });
                let resp = check_response_typed(post(&chunk_url, token)?.send_json(payload))
                    .map_err(HttpError::into_string)?;
                let json = read_json(resp)?;
                if finish {
                    total += json.get("written").and_then(|v| v.as_u64()).unwrap_or(1) as usize;
                }
                offset = end;
            }
            continue;
        }

        let b64 = base64_encode(&compressed);
        let entry_bytes = b64.len() + hash.as_str().len() + 32;
        if !batch.is_empty() && batch_bytes + entry_bytes > MAX_UPLOAD_BATCH_BYTES {
            total += flush_batch(&mut batch, &mut batch_bytes, &mut use_v1)?;
        }
        batch_bytes += entry_bytes;
        batch.push(serde_json::json!({"hash": hash.as_str(), "data": b64}));
    }

    total += flush_batch(&mut batch, &mut batch_bytes, &mut use_v1)?;
    Ok(total)
}

/// Download a verified LFS object from a v2 server using ranged chunks when large.
pub fn lfs_download_http(
    base_url: &str,
    oid: &str,
    token: Option<&str>,
) -> Result<Vec<u8>, String> {
    if !is_strict_hash(oid) {
        return Err(format!("Invalid 192-hex LFS object ID: {oid}"));
    }
    const MAX_LFS_BYTES: u64 = 64 * 1024 * 1024;
    let chunk_len = 4 * 1024 * 1024usize;
    let mut offset = 0usize;
    let mut total_size: Option<u64> = None;
    let mut full = Vec::new();

    loop {
        let url = format!(
            "{base_url}/api/v2/transport/lfs/objects/{oid}?offset={offset}&len={chunk_len}"
        );
        let resp =
            check_response_typed(get(&url, token)?.call()).map_err(HttpError::into_string)?;
        let json = read_json(resp)?;
        let size = json
            .get("size")
            .and_then(|v| v.as_u64())
            .ok_or("Missing LFS object size")?;
        if size > MAX_LFS_BYTES {
            return Err("LFS object exceeds maximum allowed size".to_string());
        }
        match total_size {
            None => total_size = Some(size),
            Some(prev) if prev != size => {
                return Err("LFS object size changed during download".to_string());
            }
            Some(_) => {}
        }
        let b64 = json
            .get("data")
            .and_then(|v| v.as_str())
            .ok_or("Missing LFS object data")?;
        let chunk = base64_decode(b64)?;
        if chunk.is_empty() && (offset as u64) < size {
            return Err("LFS download stalled before reaching expected size".to_string());
        }
        if (full.len() as u64)
            .checked_add(chunk.len() as u64)
            .is_none_or(|n| n > size || n > MAX_LFS_BYTES)
        {
            return Err("LFS download exceeded declared size".to_string());
        }
        full.extend_from_slice(&chunk);
        offset += chunk.len();
        if (offset as u64) >= size {
            break;
        }
    }
    if full.len() as u64 != total_size.unwrap_or(0) {
        return Err("LFS download length mismatch".to_string());
    }
    if ObjectHash::from_bytes(&full).as_str() != oid {
        return Err("Downloaded LFS object integrity check failed".to_string());
    }
    Ok(full)
}

/// Upload a verified LFS object to a v2 server in bounded chunks.
pub fn lfs_upload_http(
    base_url: &str,
    oid: &str,
    data: &[u8],
    token: Option<&str>,
) -> Result<(), String> {
    if !is_strict_hash(oid) || ObjectHash::from_bytes(data).as_str() != oid {
        return Err("LFS object hash does not match declared ID".to_string());
    }
    let url = format!("{base_url}/api/v2/transport/lfs/chunk");
    let upload_id = uuid::Uuid::new_v4().to_string();
    let total_size = data.len() as u64;
    let mut offset = 0usize;
    loop {
        let end = (offset + UPLOAD_CHUNK_BYTES).min(data.len());
        let finish = end == data.len();
        let payload = serde_json::json!({
            "upload_id": upload_id,
            "oid": oid,
            "offset": offset as u64,
            "total_size": total_size,
            "data": base64_encode(&data[offset..end]),
            "finish": finish,
        });
        check_response_typed(post(&url, token)?.send_json(payload))
            .map_err(HttpError::into_string)?;
        offset = end;
        if finish {
            break;
        }
    }
    Ok(())
}

// ── Base64 helpers ──

fn base64_encode(data: &[u8]) -> String {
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

fn base64_decode(input: &str) -> Result<Vec<u8>, String> {
    fn val(c: u8) -> Result<u32, String> {
        match c {
            b'A'..=b'Z' => Ok((c - b'A') as u32),
            b'a'..=b'z' => Ok((c - b'a' + 26) as u32),
            b'0'..=b'9' => Ok((c - b'0' + 52) as u32),
            b'+' => Ok(62),
            b'/' => Ok(63),
            b'=' => Ok(0),
            _ => Err(format!("Invalid base64 character: {}", c as char)),
        }
    }
    let bytes: Vec<u8> = input.bytes().filter(|b| !b.is_ascii_whitespace()).collect();
    let mut out = Vec::with_capacity(bytes.len() * 3 / 4);
    for chunk in bytes.chunks(4) {
        if chunk.len() < 4 {
            return Err("Invalid base64 length".to_string());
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
