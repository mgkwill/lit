//! Native Lit protocol transport (`lit://`) v2 (with v1 fallback).
//!
//! Connects to `lit serve --daemon` over TCP with bounded newline-delimited
//! JSON framing, optional bearer token authentication, and multi-repo routing.

use crate::commands::transport_server::{read_bounded_line, MAX_DAEMON_LINE_BYTES};
use crate::core::refs::ExpectedRef;
use crate::core::{Object, ObjectHash};
use crate::network::transport::RemoteRef;
use crate::storage::ObjectStore;
use std::io::{BufReader, BufWriter, Read, Write};
use std::net::TcpStream;
use std::time::Duration;

/// Default port for the `lit://` protocol.
pub const DEFAULT_PORT: u16 = 9418;

const MAX_DECOMPRESSED_BYTES: u64 = 64 * 1024 * 1024;
const IO_TIMEOUT: Duration = Duration::from_secs(60);

/// Check whether a URL uses the `lit://` transport.
pub fn is_lit_url(url: &str) -> bool {
    url.starts_with("lit://")
}

/// Parsed `lit://` URL components.
#[derive(Debug, Clone)]
pub struct LitUrl {
    pub host: String,
    pub port: u16,
    pub path: String,
}

/// Parse a `lit://host[:port]/path` URL into its components.
pub fn parse_lit_url(url: &str) -> Result<LitUrl, String> {
    let rest = url
        .strip_prefix("lit://")
        .ok_or_else(|| format!("Not a lit:// URL: {url}"))?;

    let (hostport, path) = rest
        .split_once('/')
        .ok_or_else(|| format!("Invalid lit:// URL (missing path): {url}"))?;

    let (host, port) = if let Some(after_bracket) = hostport.strip_prefix('[') {
        let (h, tail) = after_bracket
            .split_once(']')
            .ok_or_else(|| format!("Invalid IPv6 host in lit:// URL: {hostport}"))?;
        if h.parse::<std::net::Ipv6Addr>().is_err() {
            return Err(format!("Invalid IPv6 address in lit:// URL: {h}"));
        }
        if tail.is_empty() {
            (h.to_string(), DEFAULT_PORT)
        } else if let Some(p) = tail.strip_prefix(':') {
            let port_num = p
                .parse::<u16>()
                .map_err(|_| format!("Invalid port in lit:// URL: {p}"))?;
            (h.to_string(), port_num)
        } else {
            return Err(format!("Invalid IPv6 authority in lit:// URL: {hostport}"));
        }
    } else if let Some((h, p)) = hostport.split_once(':') {
        let port_num = p
            .parse::<u16>()
            .map_err(|_| format!("Invalid port in lit:// URL: {p}"))?;
        (h.to_string(), port_num)
    } else {
        (hostport.to_string(), DEFAULT_PORT)
    };

    if host.is_empty() {
        return Err(format!("Empty host in lit:// URL: {url}"));
    }

    Ok(LitUrl {
        host,
        port,
        path: format!("/{path}"),
    })
}

/// A TCP connection to a remote `lit serve --daemon` instance.
pub struct LitConnection {
    reader: BufReader<TcpStream>,
    writer: BufWriter<TcpStream>,
    repo: Option<String>,
    token: Option<String>,
}

impl LitConnection {
    /// Connect to a remote `lit://` daemon.
    /// Automatically attaches `LIT_TOKEN` only for loopback hosts unless
    /// `LIT_ALLOW_PLAINTEXT_TOKEN=1` is explicitly set.
    pub fn open(parsed: &LitUrl) -> Result<Self, String> {
        let is_loopback = matches!(
            parsed.host.as_str(),
            "127.0.0.1" | "localhost" | "::1" | "[::1]"
        );
        let allow_plaintext = std::env::var("LIT_ALLOW_PLAINTEXT_TOKEN")
            .ok()
            .is_some_and(|v| v == "1" || v.eq_ignore_ascii_case("true"));
        let token = std::env::var("LIT_TOKEN").ok().filter(|s| !s.is_empty());
        let token = match token {
            Some(t) if is_loopback || allow_plaintext => Some(t),
            Some(_) => {
                return Err(
                    "Refusing to send LIT_TOKEN over plaintext lit:// to non-loopback host (set LIT_ALLOW_PLAINTEXT_TOKEN=1 to override)"
                        .to_string(),
                );
            }
            None => None,
        };
        Self::open_with_token(parsed, token)
    }

    /// Connect to a remote `lit://` daemon with an explicit optional bearer token.
    pub fn open_with_token(parsed: &LitUrl, token: Option<String>) -> Result<Self, String> {
        let addr = if parsed.host.contains(':') && !parsed.host.starts_with('[') {
            format!("[{}]:{}", parsed.host, parsed.port)
        } else {
            format!("{}:{}", parsed.host, parsed.port)
        };
        let stream = TcpStream::connect(&addr)
            .map_err(|e| format!("Failed to connect to lit://{addr}: {e}"))?;
        Self::from_stream(stream, Some(parsed.path.clone()), token)
    }

    /// Connect to a local daemon (for testing).
    pub fn open_local(port: u16) -> Result<Self, String> {
        Self::open_local_with_options(port, None, None)
    }

    /// Connect to a local daemon with explicit optional repo path and bearer token.
    pub fn open_local_with_options(
        port: u16,
        repo: Option<String>,
        token: Option<String>,
    ) -> Result<Self, String> {
        let addr = format!("127.0.0.1:{port}");
        let stream = TcpStream::connect(&addr)
            .map_err(|e| format!("Failed to connect to lit daemon at {addr}: {e}"))?;
        Self::from_stream(stream, repo, token)
    }

    fn from_stream(
        stream: TcpStream,
        repo: Option<String>,
        token: Option<String>,
    ) -> Result<Self, String> {
        let _ = stream.set_read_timeout(Some(IO_TIMEOUT));
        let _ = stream.set_write_timeout(Some(IO_TIMEOUT));
        let reader_stream = stream
            .try_clone()
            .map_err(|e| format!("Failed to clone TCP stream: {e}"))?;
        Ok(LitConnection {
            reader: BufReader::new(reader_stream),
            writer: BufWriter::new(stream),
            repo,
            token,
        })
    }

    fn request(
        &mut self,
        method: &str,
        path: &str,
        body: &str,
    ) -> Result<(u16, serde_json::Value), String> {
        let mut req = serde_json::json!({
            "method": method,
            "path": path,
            "body": body,
        });
        if let Some(ref repo) = self.repo {
            req["repo"] = serde_json::Value::String(repo.clone());
        }
        if let Some(ref token) = self.token {
            req["token"] = serde_json::Value::String(token.clone());
        }
        writeln!(self.writer, "{req}")
            .map_err(|e| format!("Failed to write to lit:// connection: {e}"))?;
        self.writer
            .flush()
            .map_err(|e| format!("Failed to flush lit:// connection: {e}"))?;

        let line = read_bounded_line(&mut self.reader, MAX_DAEMON_LINE_BYTES)
            .map_err(|e| format!("Failed to read from lit:// connection: {e}"))?
            .ok_or_else(|| "lit:// connection closed unexpectedly".to_string())?;

        let resp: serde_json::Value = serde_json::from_str(line.trim())
            .map_err(|e| format!("Invalid JSON from lit:// connection: {e}"))?;

        let status = resp.get("status").and_then(|v| v.as_u64()).unwrap_or(500) as u16;
        let body_str = resp.get("body").and_then(|v| v.as_str()).unwrap_or("{}");
        let body_json: serde_json::Value =
            serde_json::from_str(body_str).unwrap_or_else(|_| serde_json::json!({"raw": body_str}));

        Ok((status, body_json))
    }
}

fn is_strict_hash(s: &str) -> bool {
    ObjectHash::is_full_hex(s) && s.bytes().all(|b| !b.is_ascii_uppercase())
}

fn check_status(status: u16, body: &serde_json::Value) -> Result<(), String> {
    if status >= 400 {
        let msg = body
            .get("error")
            .and_then(|e| e.get("message"))
            .and_then(|m| m.as_str())
            .or_else(|| body.get("raw").and_then(|v| v.as_str()))
            .unwrap_or("Unknown error");
        Err(format!("lit:// transport error ({status}): {msg}"))
    } else {
        Ok(())
    }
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
        return Err("Downloaded object exceeds size limit".to_string());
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

/// List refs from a remote server via `lit://` connection.
pub fn list_refs_lit(conn: &mut LitConnection, kind: &str) -> Result<Vec<RemoteRef>, String> {
    let v2 = format!("/api/v2/transport/refs?kind={kind}");
    let (mut status, mut body) = conn.request("GET", &v2, "")?;
    if status == 404 {
        let v1 = format!("/api/v1/transport/refs?kind={kind}");
        (status, body) = conn.request("GET", &v1, "")?;
    }
    check_status(status, &body)?;

    let refs = body
        .get("refs")
        .and_then(|v| v.as_array())
        .ok_or("Invalid refs response from lit://")?;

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

/// Read a branch ref from a remote server via `lit://` connection.
pub fn read_ref_lit(conn: &mut LitConnection, branch: &str) -> Result<String, String> {
    let v2 = format!("/api/v2/transport/refs/heads/{branch}");
    let (mut status, mut body) = conn.request("GET", &v2, "")?;
    if status == 404 {
        let v1 = format!("/api/v1/transport/refs/heads/{branch}");
        (status, body) = conn.request("GET", &v1, "")?;
    }
    check_status(status, &body)?;
    let hash = body
        .get("hash")
        .and_then(|v| v.as_str())
        .ok_or("Missing hash in lit:// response")?;
    if !is_strict_hash(hash) {
        return Err(format!("Remote returned invalid hash for heads/{branch}"));
    }
    Ok(hash.to_string())
}

/// Read HEAD from a remote server via `lit://` connection.
pub fn read_head_lit(conn: &mut LitConnection) -> Result<String, String> {
    let (mut status, mut body) = conn.request("GET", "/api/v2/transport/head", "")?;
    if status == 404 {
        (status, body) = conn.request("GET", "/api/v1/transport/head", "")?;
    }
    check_status(status, &body)?;
    body.get("head")
        .and_then(|v| v.as_str())
        .map(str::to_string)
        .ok_or_else(|| "Missing head in lit:// response".to_string())
}

/// Update a branch or tag ref on a remote server via `lit://` with optional CAS.
pub fn update_ref_cas_lit(
    conn: &mut LitConnection,
    kind: &str,
    name: &str,
    hash: &str,
    expected: Option<&ExpectedRef>,
    force: bool,
) -> Result<(), String> {
    if !is_strict_hash(hash) {
        return Err(format!("Refusing to push invalid hash: {hash}"));
    }
    let mut payload = serde_json::json!({"hash": hash, "force": force});
    if let Some(exp) = expected {
        payload["expected"] = match exp {
            ExpectedRef::Absent => serde_json::Value::Null,
            ExpectedRef::Exact(old) => serde_json::Value::String(old.clone()),
            ExpectedRef::Any => serde_json::Value::String("any".to_string()),
        };
    }
    let v2 = format!("/api/v2/transport/refs/{kind}/{name}");
    let (mut status, mut resp) = conn.request("PUT", &v2, &payload.to_string())?;
    if status == 404 && kind == "heads" {
        if matches!(expected, Some(ExpectedRef::Exact(_) | ExpectedRef::Absent)) {
            return Err(
                "Remote does not support Transport v2 CAS ref updates; refusing unsafe v1 downgrade"
                    .to_string(),
            );
        }
        let v1 = format!("/api/v1/transport/refs/heads/{name}");
        let v1_body = serde_json::json!({"hash": hash, "force": force}).to_string();
        (status, resp) = conn.request("PUT", &v1, &v1_body)?;
    }
    check_status(status, &resp)
}

/// Update a branch ref on a remote server via `lit://` connection.
pub fn update_ref_lit(
    conn: &mut LitConnection,
    branch: &str,
    hash: &str,
    force: bool,
) -> Result<(), String> {
    update_ref_cas_lit(conn, "heads", branch, hash, None, force)
}

/// Delete a branch or tag ref on a remote server via `lit://`.
pub fn delete_ref_lit(
    conn: &mut LitConnection,
    kind: &str,
    name: &str,
    expected: Option<&ExpectedRef>,
) -> Result<(), String> {
    let mut path = format!("/api/v2/transport/refs/{kind}/{name}");
    if let Some(exp) = expected {
        match exp {
            ExpectedRef::Exact(old) => path.push_str(&format!("?expected={old}")),
            ExpectedRef::Any => path.push_str("?expected=any"),
            ExpectedRef::Absent => return Err("Cannot delete ref expecting absent".to_string()),
        }
    }
    let (status, resp) = conn.request("DELETE", &path, "")?;
    check_status(status, &resp)
}

/// Negotiate which objects are needed via `lit://` connection.
pub fn negotiate_lit(
    conn: &mut LitConnection,
    wants: &[String],
    haves: &[String],
) -> Result<Vec<ObjectHash>, String> {
    for h in wants.iter().chain(haves.iter()) {
        if !is_strict_hash(h) {
            return Err(format!("Invalid 192-hex hash in negotiation: {h}"));
        }
    }
    let body = serde_json::json!({"wants": wants, "haves": haves}).to_string();
    let (mut status, mut resp) = conn.request("POST", "/api/v2/transport/negotiate", &body)?;
    if status == 404 {
        (status, resp) = conn.request("POST", "/api/v1/transport/negotiate", &body)?;
    }
    check_status(status, &resp)?;

    let needed = resp
        .get("needed")
        .and_then(|v| v.as_array())
        .ok_or("Invalid negotiate response from lit://")?;

    let mut result = Vec::with_capacity(needed.len());
    for v in needed {
        let Some(s) = v.as_str().filter(|s| is_strict_hash(s)) else {
            return Err("Remote returned invalid hash during negotiation".to_string());
        };
        result.push(ObjectHash::from_hex(s.to_string()));
    }
    Ok(result)
}

/// Download objects from a remote server via `lit://` connection (v2 batched, v1 fallback).
pub fn download_objects_lit(
    conn: &mut LitConnection,
    local_store: &ObjectStore,
    hashes: &[ObjectHash],
) -> Result<usize, String> {
    let mut queue: Vec<String> = Vec::new();
    for hash in hashes {
        if !is_strict_hash(hash.as_str()) {
            return Err(format!("Invalid hash: {}", hash.as_str()));
        }
        if !local_store.exists(hash) {
            queue.push(hash.as_str().to_string());
        }
    }
    if queue.is_empty() {
        return Ok(0);
    }

    let mut count = 0usize;
    let mut use_v1 = false;
    while !queue.is_empty() && !use_v1 {
        let take = queue.len().min(256);
        let batch: Vec<String> = queue.drain(..take).collect();
        let body = serde_json::json!({"hashes": batch}).to_string();
        let (status, resp) = conn.request("POST", "/api/v2/transport/objects/batch", &body)?;
        if status == 404 {
            for s in batch.into_iter().rev() {
                queue.insert(0, s);
            }
            use_v1 = true;
            break;
        }
        check_status(status, &resp)?;
        let objects = resp
            .get("objects")
            .and_then(|v| v.as_array())
            .ok_or("Invalid batch response from lit://")?;
        let remaining_arr = resp
            .get("remaining")
            .and_then(|v| v.as_array())
            .ok_or("Invalid batch response from lit://: missing 'remaining'")?;
        if objects.is_empty() && !batch.is_empty() {
            return Err("lit:// remote returned empty batch without progress".to_string());
        }
        let requested: std::collections::HashSet<&str> = batch.iter().map(String::as_str).collect();
        let mut returned_ids = std::collections::HashSet::new();
        let mut remaining_ids = std::collections::HashSet::new();
        let mut next_remaining = Vec::with_capacity(remaining_arr.len());
        for rem in remaining_arr {
            let Some(s) = rem.as_str().filter(|s| is_strict_hash(s)) else {
                return Err("Remote returned invalid hash in 'remaining'".to_string());
            };
            if !requested.contains(s) || !remaining_ids.insert(s.to_string()) {
                return Err(format!(
                    "Remote returned invalid/duplicate remaining hash '{s}'"
                ));
            }
            next_remaining.push(s.to_string());
        }
        let mut verified_objs = Vec::with_capacity(objects.len());
        for entry in objects {
            let h = entry
                .get("hash")
                .and_then(|v| v.as_str())
                .ok_or("Missing object hash in lit:// batch")?;
            if !requested.contains(h)
                || !returned_ids.insert(h.to_string())
                || remaining_ids.contains(h)
            {
                return Err(format!(
                    "Remote returned unrequested or duplicate object '{h}'"
                ));
            }
            let b64 = entry
                .get("data")
                .and_then(|v| v.as_str())
                .ok_or("Missing object data in lit:// batch")?;
            let obj = decode_and_verify_object(h, b64)?;
            verified_objs.push(obj);
        }
        if returned_ids.len() + remaining_ids.len() != requested.len() {
            return Err("lit:// remote omitted requested objects in batch".to_string());
        }
        for obj in verified_objs {
            local_store.write(&obj)?;
            count += 1;
        }
        for s in next_remaining.into_iter().rev() {
            queue.insert(0, s);
        }
    }

    if use_v1 {
        for hash_str in queue {
            let path = format!("/api/v1/transport/objects/{hash_str}");
            let (status, body) = conn.request("GET", &path, "")?;
            check_status(status, &body)?;
            let b64_data = body
                .get("data")
                .and_then(|v| v.as_str())
                .ok_or("Missing object data in lit:// response")?;
            let obj = decode_and_verify_object(&hash_str, b64_data)?;
            local_store.write(&obj)?;
            count += 1;
        }
    }
    Ok(count)
}

/// Upload objects from a local store to a remote server via `lit://` connection
/// using size-bounded batches to stay within the daemon frame limit.
pub fn upload_objects_lit(
    conn: &mut LitConnection,
    local_store: &ObjectStore,
    hashes: &[ObjectHash],
) -> Result<usize, String> {
    const MAX_FRAME_BATCH_BYTES: usize = 4 * 1024 * 1024;
    let mut total = 0usize;
    let mut use_v1 = false;
    let mut batch: Vec<serde_json::Value> = Vec::new();
    let mut batch_bytes = 32usize;

    let flush = |conn: &mut LitConnection,
                 batch: &mut Vec<serde_json::Value>,
                 batch_bytes: &mut usize,
                 use_v1: &mut bool|
     -> Result<usize, String> {
        if batch.is_empty() {
            return Ok(0);
        }
        let body = serde_json::json!({"objects": std::mem::take(batch)}).to_string();
        *batch_bytes = 32;
        let path = if *use_v1 {
            "/api/v1/transport/objects"
        } else {
            "/api/v2/transport/objects"
        };
        let (mut status, mut resp) = conn.request("POST", path, &body)?;
        if status == 404 && !*use_v1 {
            *use_v1 = true;
            (status, resp) = conn.request("POST", "/api/v1/transport/objects", &body)?;
        }
        check_status(status, &resp)?;
        Ok(resp.get("written").and_then(|v| v.as_u64()).unwrap_or(0) as usize)
    };

    for hash in hashes {
        if !is_strict_hash(hash.as_str()) {
            return Err(format!("Invalid hash: {}", hash.as_str()));
        }
        let obj = local_store.read_verified(hash)?;
        let data = obj.to_bytes();
        let mut encoder = flate2::write::ZlibEncoder::new(Vec::new(), flate2::Compression::fast());
        encoder
            .write_all(&data)
            .map_err(|e| format!("Compress error: {e}"))?;
        let compressed = encoder
            .finish()
            .map_err(|e| format!("Compress error: {e}"))?;
        let b64 = base64_encode(&compressed);
        let entry_bytes = b64.len() + hash.as_str().len() + 32;
        if !batch.is_empty() && batch_bytes + entry_bytes > MAX_FRAME_BATCH_BYTES {
            total += flush(conn, &mut batch, &mut batch_bytes, &mut use_v1)?;
        }
        batch_bytes += entry_bytes;
        batch.push(serde_json::json!({"hash": hash.as_str(), "data": b64}));
    }
    total += flush(conn, &mut batch, &mut batch_bytes, &mut use_v1)?;
    Ok(total)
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
