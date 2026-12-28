//! SSH transport v2 (with v1 fallback) for remote Lit repositories.
//!
//! Communicates with a remote `lit serve --stdio` instance over SSH.
//! Hardened against SSH option injection, host-key downgrade, forwarding,
//! unbounded frame reads, and unclean `SIGKILL` shutdowns.

use crate::commands::transport_server::{read_bounded_line, MAX_DAEMON_LINE_BYTES};
use crate::core::refs::ExpectedRef;
use crate::core::{Object, ObjectHash};
use crate::network::transport::RemoteRef;
use crate::storage::ObjectStore;
use std::io::{BufReader, BufWriter, Read, Write};
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

const MAX_DECOMPRESSED_BYTES: u64 = 64 * 1024 * 1024;
const CLOSE_GRACE_PERIOD: Duration = Duration::from_secs(2);

/// Check whether a URL uses the SSH transport.
pub fn is_ssh_url(url: &str) -> bool {
    url.starts_with("ssh://") || (url.contains('@') && url.contains(':') && !url.contains("://"))
}

/// Parsed SSH URL components.
#[derive(Debug, Clone)]
pub struct SshUrl {
    pub user: Option<String>,
    pub host: String,
    pub port: Option<u16>,
    pub path: String,
}

fn validate_ssh_token(label: &str, value: &str) -> Result<(), String> {
    if value.is_empty() {
        return Err(format!("Empty {label} in SSH URL"));
    }
    if value.starts_with('-') {
        return Err(format!(
            "Invalid {label} in SSH URL: must not start with '-'"
        ));
    }
    if value
        .chars()
        .any(|c| c.is_control() || c.is_whitespace() || c == '%' || c == '\\')
    {
        return Err(format!("Invalid characters in SSH {label}"));
    }
    Ok(())
}

/// Parse an SSH URL into its components.
///
/// Supports two formats:
/// - `ssh://[user@]host[:port]/path`
/// - `user@host:path` (SCP-style)
pub fn parse_ssh_url(url: &str) -> Result<SshUrl, String> {
    if url.chars().any(char::is_control) {
        return Err("Invalid control characters in SSH URL".to_string());
    }
    if let Some(rest) = url.strip_prefix("ssh://") {
        let (userhost, path) = rest
            .split_once('/')
            .ok_or_else(|| format!("Invalid SSH URL (missing path): {url}"))?;

        let (user, hostport) = if let Some((u, hp)) = userhost.rsplit_once('@') {
            if u.contains(':') {
                return Err("Passwords in SSH URLs are not supported".to_string());
            }
            validate_ssh_token("username", u)?;
            (Some(u.to_string()), hp)
        } else {
            (None, userhost)
        };

        let (host, port) = if let Some(after_bracket) = hostport.strip_prefix('[') {
            let (h, tail) = after_bracket
                .split_once(']')
                .ok_or_else(|| format!("Invalid IPv6 host in SSH URL: {hostport}"))?;
            if h.parse::<std::net::Ipv6Addr>().is_err() {
                return Err(format!("Invalid IPv6 address in SSH URL: {h}"));
            }
            if tail.is_empty() {
                (h.to_string(), None)
            } else if let Some(p) = tail.strip_prefix(':') {
                let port_num = p
                    .parse::<u16>()
                    .map_err(|_| format!("Invalid port in SSH URL: {p}"))?;
                (h.to_string(), Some(port_num))
            } else {
                return Err(format!("Invalid IPv6 authority in SSH URL: {hostport}"));
            }
        } else if let Some((h, p)) = hostport.split_once(':') {
            let port_num = p
                .parse::<u16>()
                .map_err(|_| format!("Invalid port in SSH URL: {p}"))?;
            (h.to_string(), Some(port_num))
        } else {
            (hostport.to_string(), None)
        };

        validate_ssh_token("host", &host)?;
        if path.is_empty() {
            return Err(format!("Empty path in SSH URL: {url}"));
        }

        Ok(SshUrl {
            user,
            host,
            port,
            path: format!("/{path}"),
        })
    } else if url.contains('@') && url.contains(':') && !url.contains("://") {
        let (user_host, path) = url
            .split_once(':')
            .ok_or_else(|| format!("Invalid SCP-style SSH URL: {url}"))?;
        let (user, host) = user_host
            .split_once('@')
            .ok_or_else(|| format!("Invalid SCP-style SSH URL: {url}"))?;

        validate_ssh_token("username", user)?;
        validate_ssh_token("host", host)?;
        if path.is_empty() {
            return Err(format!("Invalid SCP-style SSH URL: {url}"));
        }

        Ok(SshUrl {
            user: Some(user.to_string()),
            host: host.to_string(),
            port: None,
            path: path.to_string(),
        })
    } else {
        Err(format!(
            "Not an SSH URL: {url}. Use ssh://[user@]host[:port]/path or user@host:path"
        ))
    }
}

/// An SSH pipe connection to a remote `lit serve --stdio` instance.
pub struct SshPipe {
    child: Child,
    reader: BufReader<std::process::ChildStdout>,
    writer: Option<BufWriter<std::process::ChildStdin>>,
}

impl SshPipe {
    /// Open a hardened SSH pipe to a remote repository.
    pub fn open(parsed: &SshUrl) -> Result<Self, String> {
        validate_ssh_token("host", &parsed.host)?;
        if let Some(ref user) = parsed.user {
            validate_ssh_token("username", user)?;
        }
        if parsed.path.is_empty() || parsed.path.chars().any(char::is_control) {
            return Err("Invalid repository path in SSH URL".to_string());
        }

        let mut cmd = Command::new("ssh");
        cmd.args([
            "-o",
            "BatchMode=yes",
            "-o",
            "StrictHostKeyChecking=yes",
            "-o",
            "UpdateHostKeys=no",
            "-o",
            "ClearAllForwardings=yes",
        ]);

        if let Ok(known_hosts) = std::env::var("LIT_SSH_KNOWN_HOSTS") {
            let p = std::path::Path::new(&known_hosts);
            if !p.is_absolute() || known_hosts.chars().any(char::is_control) {
                return Err("LIT_SSH_KNOWN_HOSTS must be an absolute path".to_string());
            }
            let escaped = known_hosts
                .replace('\\', "\\\\")
                .replace('"', "\\\"")
                .replace('%', "%%");
            cmd.arg("-o").arg("GlobalKnownHostsFile=none");
            cmd.arg("-o")
                .arg(format!("UserKnownHostsFile=\"{escaped}\""));
        }

        if let Ok(identity) = std::env::var("LIT_SSH_IDENTITY") {
            let p = std::path::Path::new(&identity);
            if !p.is_absolute() || identity.chars().any(char::is_control) {
                return Err("LIT_SSH_IDENTITY must be an absolute path".to_string());
            }
            cmd.arg("-o").arg("IdentitiesOnly=yes");
            cmd.arg("-i").arg(identity.replace('%', "%%"));
        }

        if let Some(port) = parsed.port {
            cmd.arg("-p").arg(port.to_string());
        }

        let target = if let Some(ref user) = parsed.user {
            format!("{user}@{}", parsed.host)
        } else {
            parsed.host.clone()
        };
        if target.starts_with('-') {
            return Err("Invalid SSH target".to_string());
        }

        // Terminate SSH option parsing before passing target/command.
        cmd.arg("--").arg(&target);
        let remote_cmd = format!("cd -- {} && lit serve --stdio", shell_escape(&parsed.path));
        cmd.arg(remote_cmd);

        cmd.stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        crate::config::scrub_secret_env(&mut cmd);

        let mut child = cmd
            .spawn()
            .map_err(|e| format!("Failed to spawn ssh: {e}"))?;
        let stdout = child.stdout.take().ok_or("Failed to capture ssh stdout")?;
        let stdin = child.stdin.take().ok_or("Failed to capture ssh stdin")?;

        Ok(SshPipe {
            child,
            reader: BufReader::new(stdout),
            writer: Some(BufWriter::new(stdin)),
        })
    }

    /// Open a pipe directly to a `lit serve --stdio` process (for testing without SSH).
    pub fn open_local(repo_path: &std::path::Path) -> Result<Self, String> {
        let current_exe =
            std::env::current_exe().map_err(|e| format!("Cannot find current executable: {e}"))?;
        let exe_dir = current_exe
            .parent()
            .ok_or("Cannot determine executable directory")?;
        let lit_exe = if exe_dir.ends_with("deps") {
            exe_dir
                .parent()
                .unwrap()
                .join("lit")
                .with_extension(std::env::consts::EXE_EXTENSION)
        } else {
            exe_dir
                .join("lit")
                .with_extension(std::env::consts::EXE_EXTENSION)
        };
        Self::open_local_with_binary(repo_path, &lit_exe)
    }

    /// Open a local protocol pipe using an explicitly selected executable.
    pub fn open_local_with_binary(
        repo_path: &std::path::Path,
        lit_exe: &std::path::Path,
    ) -> Result<Self, String> {
        if !lit_exe.exists() {
            return Err(format!(
                "lit binary not found at {}. Run `cargo build` first.",
                lit_exe.display()
            ));
        }

        let mut child = Command::new(lit_exe)
            .arg("serve")
            .arg("--stdio")
            .current_dir(repo_path)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .map_err(|e| format!("Failed to spawn lit serve --stdio: {e}"))?;

        let stdout = child.stdout.take().ok_or("Failed to capture stdout")?;
        let stdin = child.stdin.take().ok_or("Failed to capture stdin")?;

        Ok(SshPipe {
            child,
            reader: BufReader::new(stdout),
            writer: Some(BufWriter::new(stdin)),
        })
    }

    fn request(
        &mut self,
        method: &str,
        path: &str,
        body: &str,
    ) -> Result<(u16, serde_json::Value), String> {
        let writer = self
            .writer
            .as_mut()
            .ok_or_else(|| "SSH pipe is already closed".to_string())?;
        let req = serde_json::json!({
            "method": method,
            "path": path,
            "body": body,
        });
        writeln!(writer, "{req}").map_err(|e| format!("Failed to write to SSH pipe: {e}"))?;
        writer
            .flush()
            .map_err(|e| format!("Failed to flush SSH pipe: {e}"))?;

        let line = read_bounded_line(&mut self.reader, MAX_DAEMON_LINE_BYTES)
            .map_err(|e| format!("Failed to read from SSH pipe: {e}"))?
            .ok_or_else(|| "SSH pipe closed unexpectedly".to_string())?;

        let resp: serde_json::Value = serde_json::from_str(line.trim())
            .map_err(|e| format!("Invalid JSON from SSH pipe: {e}"))?;

        let status = resp.get("status").and_then(|v| v.as_u64()).unwrap_or(500) as u16;
        let body_str = resp.get("body").and_then(|v| v.as_str()).unwrap_or("{}");
        let body_json: serde_json::Value =
            serde_json::from_str(body_str).unwrap_or_else(|_| serde_json::json!({"raw": body_str}));

        Ok((status, body_json))
    }

    /// Close stdin cleanly to signal EOF, wait briefly for graceful exit, then kill if needed.
    pub fn close(&mut self) {
        if let Some(mut writer) = self.writer.take() {
            let _ = writer.flush();
            drop(writer);
        }
        let deadline = Instant::now() + CLOSE_GRACE_PERIOD;
        loop {
            match self.child.try_wait() {
                Ok(Some(_)) => return,
                Ok(None) if Instant::now() < deadline => {
                    std::thread::sleep(Duration::from_millis(15));
                }
                _ => {
                    let _ = self.child.kill();
                    let _ = self.child.wait();
                    return;
                }
            }
        }
    }
}

impl Drop for SshPipe {
    fn drop(&mut self) {
        self.close();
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
        Err(format!("SSH transport error ({status}): {msg}"))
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

/// List refs from a remote server via SSH pipe.
pub fn list_refs_ssh(pipe: &mut SshPipe, kind: &str) -> Result<Vec<RemoteRef>, String> {
    let v2 = format!("/api/v2/transport/refs?kind={kind}");
    let (mut status, mut body) = pipe.request("GET", &v2, "")?;
    if status == 404 {
        let v1 = format!("/api/v1/transport/refs?kind={kind}");
        (status, body) = pipe.request("GET", &v1, "")?;
    }
    check_status(status, &body)?;

    let refs = body
        .get("refs")
        .and_then(|v| v.as_array())
        .ok_or("Invalid refs response from SSH")?;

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

/// Read a branch ref from a remote server via SSH pipe.
pub fn read_ref_ssh(pipe: &mut SshPipe, branch: &str) -> Result<String, String> {
    let v2 = format!("/api/v2/transport/refs/heads/{branch}");
    let (mut status, mut body) = pipe.request("GET", &v2, "")?;
    if status == 404 {
        let v1 = format!("/api/v1/transport/refs/heads/{branch}");
        (status, body) = pipe.request("GET", &v1, "")?;
    }
    check_status(status, &body)?;
    let hash = body
        .get("hash")
        .and_then(|v| v.as_str())
        .ok_or("Missing hash in SSH response")?;
    if !is_strict_hash(hash) {
        return Err(format!("Remote returned invalid hash for heads/{branch}"));
    }
    Ok(hash.to_string())
}

/// Read HEAD from a remote server via SSH pipe.
pub fn read_head_ssh(pipe: &mut SshPipe) -> Result<String, String> {
    let (mut status, mut body) = pipe.request("GET", "/api/v2/transport/head", "")?;
    if status == 404 {
        (status, body) = pipe.request("GET", "/api/v1/transport/head", "")?;
    }
    check_status(status, &body)?;
    body.get("head")
        .and_then(|v| v.as_str())
        .map(str::to_string)
        .ok_or_else(|| "Missing head in SSH response".to_string())
}

/// Update a branch or tag ref on a remote server via SSH pipe with optional CAS.
pub fn update_ref_cas_ssh(
    pipe: &mut SshPipe,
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
    let (mut status, mut resp) = pipe.request("PUT", &v2, &payload.to_string())?;
    if status == 404 && kind == "heads" {
        if matches!(expected, Some(ExpectedRef::Exact(_) | ExpectedRef::Absent)) {
            return Err(
                "Remote does not support Transport v2 CAS ref updates; refusing unsafe v1 downgrade"
                    .to_string(),
            );
        }
        let v1 = format!("/api/v1/transport/refs/heads/{name}");
        let v1_body = serde_json::json!({"hash": hash, "force": force}).to_string();
        (status, resp) = pipe.request("PUT", &v1, &v1_body)?;
    }
    check_status(status, &resp)
}

/// Update a branch ref on a remote server via SSH pipe.
pub fn update_ref_ssh(
    pipe: &mut SshPipe,
    branch: &str,
    hash: &str,
    force: bool,
) -> Result<(), String> {
    update_ref_cas_ssh(pipe, "heads", branch, hash, None, force)
}

/// Delete a branch or tag ref on a remote server via SSH pipe.
pub fn delete_ref_ssh(
    pipe: &mut SshPipe,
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
    let (status, resp) = pipe.request("DELETE", &path, "")?;
    check_status(status, &resp)
}

/// Negotiate which objects are needed via SSH pipe.
pub fn negotiate_ssh(
    pipe: &mut SshPipe,
    wants: &[String],
    haves: &[String],
) -> Result<Vec<ObjectHash>, String> {
    for h in wants.iter().chain(haves.iter()) {
        if !is_strict_hash(h) {
            return Err(format!("Invalid 192-hex hash in negotiation: {h}"));
        }
    }
    let body = serde_json::json!({"wants": wants, "haves": haves}).to_string();
    let (mut status, mut resp) = pipe.request("POST", "/api/v2/transport/negotiate", &body)?;
    if status == 404 {
        (status, resp) = pipe.request("POST", "/api/v1/transport/negotiate", &body)?;
    }
    check_status(status, &resp)?;

    let needed = resp
        .get("needed")
        .and_then(|v| v.as_array())
        .ok_or("Invalid negotiate response from SSH")?;

    let mut result = Vec::with_capacity(needed.len());
    for v in needed {
        let Some(s) = v.as_str().filter(|s| is_strict_hash(s)) else {
            return Err("Remote returned invalid hash during negotiation".to_string());
        };
        result.push(ObjectHash::from_hex(s.to_string()));
    }
    Ok(result)
}

/// Download objects from a remote server via SSH pipe (v2 batched, v1 fallback).
pub fn download_objects_ssh(
    pipe: &mut SshPipe,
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
        let (status, resp) = pipe.request("POST", "/api/v2/transport/objects/batch", &body)?;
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
            .ok_or("Invalid batch response from SSH")?;
        let remaining_arr = resp
            .get("remaining")
            .and_then(|v| v.as_array())
            .ok_or("Invalid batch response from SSH: missing 'remaining'")?;
        if objects.is_empty() && !batch.is_empty() {
            return Err("SSH remote returned empty batch without progress".to_string());
        }
        let requested: std::collections::HashSet<&str> = batch.iter().map(String::as_str).collect();
        let mut returned_ids = std::collections::HashSet::new();
        let mut remaining_ids = std::collections::HashSet::new();
        let mut next_remaining = Vec::with_capacity(remaining_arr.len());
        for rem in remaining_arr {
            let Some(s) = rem.as_str().filter(|s| is_strict_hash(s)) else {
                return Err("SSH remote returned invalid hash in 'remaining'".to_string());
            };
            if !requested.contains(s) || !remaining_ids.insert(s.to_string()) {
                return Err(format!(
                    "SSH remote returned invalid/duplicate remaining hash '{s}'"
                ));
            }
            next_remaining.push(s.to_string());
        }
        let mut verified_objs = Vec::with_capacity(objects.len());
        for entry in objects {
            let h = entry
                .get("hash")
                .and_then(|v| v.as_str())
                .ok_or("Missing object hash in SSH batch")?;
            if !requested.contains(h)
                || !returned_ids.insert(h.to_string())
                || remaining_ids.contains(h)
            {
                return Err(format!(
                    "SSH remote returned unrequested or duplicate object '{h}'"
                ));
            }
            let b64 = entry
                .get("data")
                .and_then(|v| v.as_str())
                .ok_or("Missing object data in SSH batch")?;
            let obj = decode_and_verify_object(h, b64)?;
            verified_objs.push(obj);
        }
        if returned_ids.len() + remaining_ids.len() != requested.len() {
            return Err("SSH remote omitted requested objects in batch".to_string());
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
            let (status, body) = pipe.request("GET", &path, "")?;
            check_status(status, &body)?;
            let b64_data = body
                .get("data")
                .and_then(|v| v.as_str())
                .ok_or("Missing object data in SSH response")?;
            let obj = decode_and_verify_object(&hash_str, b64_data)?;
            local_store.write(&obj)?;
            count += 1;
        }
    }
    Ok(count)
}

/// Upload objects from a local store to a remote server via SSH pipe
/// using size-bounded batches.
pub fn upload_objects_ssh(
    pipe: &mut SshPipe,
    local_store: &ObjectStore,
    hashes: &[ObjectHash],
) -> Result<usize, String> {
    const MAX_FRAME_BATCH_BYTES: usize = 4 * 1024 * 1024;
    let mut total = 0usize;
    let mut use_v1 = false;
    let mut batch: Vec<serde_json::Value> = Vec::new();
    let mut batch_bytes = 32usize;

    let flush = |pipe: &mut SshPipe,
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
        let (mut status, mut resp) = pipe.request("POST", path, &body)?;
        if status == 404 && !*use_v1 {
            *use_v1 = true;
            (status, resp) = pipe.request("POST", "/api/v1/transport/objects", &body)?;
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
            total += flush(pipe, &mut batch, &mut batch_bytes, &mut use_v1)?;
        }
        batch_bytes += entry_bytes;
        batch.push(serde_json::json!({"hash": hash.as_str(), "data": b64}));
    }
    total += flush(pipe, &mut batch, &mut batch_bytes, &mut use_v1)?;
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

/// Escape a path for use in a shell command.
fn shell_escape(s: &str) -> String {
    format!("'{}'", s.replace('\'', "'\\''"))
}
