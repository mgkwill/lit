/// Command tests for `lit mcp-serve` (legacy 2024-11-05 & Streamable HTTP 2025-03-26)
use serde_json::{json, Value};
use std::fs;
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};
use tempfile::TempDir;

fn lit_binary() -> std::path::PathBuf {
    std::path::PathBuf::from(env!("CARGO_BIN_EXE_lit"))
}

fn free_port() -> u16 {
    TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port()
}

fn init_test_repo() -> TempDir {
    let temp = TempDir::new().unwrap();
    let repo_path = temp.path().to_str().unwrap().to_string();
    lit::commands::init::execute(false, Some(repo_path)).unwrap();
    temp
}

struct ServerGuard(Child);

impl Drop for ServerGuard {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

fn wait_ready(port: u16, child: &mut Child) {
    let deadline = Instant::now() + Duration::from_secs(5);
    while Instant::now() < deadline {
        if let Some(status) = child.try_wait().unwrap() {
            panic!("mcp-serve exited early with {status}");
        }
        if TcpStream::connect(("127.0.0.1", port)).is_ok() {
            return;
        }
        std::thread::sleep(Duration::from_millis(25));
    }
    panic!("timed out waiting for mcp-serve on port {port}");
}

fn decode_chunked(body: &str) -> String {
    let mut out = Vec::new();
    let mut rest = body.as_bytes();
    while !rest.is_empty() {
        let Some(pos) = rest.windows(2).position(|w| w == b"\r\n") else {
            break;
        };
        let size_str = std::str::from_utf8(&rest[..pos]).unwrap_or("0").trim();
        let size_hex = size_str.split(';').next().unwrap_or("0").trim();
        let Ok(size) = usize::from_str_radix(size_hex, 16) else {
            break;
        };
        rest = &rest[pos + 2..];
        if size == 0 {
            break;
        }
        let end = size.min(rest.len());
        out.extend_from_slice(&rest[..end]);
        rest = rest.get(end + 2..).unwrap_or(&[]);
    }
    String::from_utf8(out).unwrap_or_else(|_| body.to_string())
}

fn http_request(
    port: u16,
    method: &str,
    path: &str,
    body: &str,
    headers: &[(&str, &str)],
) -> (u16, Vec<(String, String)>, String) {
    let mut stream = TcpStream::connect(("127.0.0.1", port)).unwrap();
    stream
        .set_read_timeout(Some(Duration::from_secs(10)))
        .unwrap();
    let mut req = format!("{method} {path} HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\n");
    if !body.is_empty() {
        req.push_str(&format!(
            "Content-Type: application/json\r\nContent-Length: {}\r\n",
            body.len()
        ));
    }
    for (k, v) in headers {
        req.push_str(&format!("{k}: {v}\r\n"));
    }
    req.push_str("Connection: close\r\n\r\n");
    req.push_str(body);
    stream.write_all(req.as_bytes()).unwrap();
    stream.flush().unwrap();

    let mut raw = String::new();
    stream.read_to_string(&mut raw).unwrap();
    let (head, resp_body) = raw.split_once("\r\n\r\n").unwrap_or((&raw, ""));
    let mut lines = head.lines();
    let status = lines
        .next()
        .unwrap_or("")
        .split_whitespace()
        .nth(1)
        .and_then(|s| s.parse().ok())
        .unwrap_or(0);
    let resp_headers: Vec<(String, String)> = lines
        .filter_map(|l| {
            l.split_once(':')
                .map(|(k, v)| (k.trim().to_ascii_lowercase(), v.trim().to_string()))
        })
        .collect();
    let is_chunked = resp_headers
        .iter()
        .any(|(k, v)| k == "transfer-encoding" && v.to_ascii_lowercase().contains("chunked"));
    let final_body = if is_chunked {
        decode_chunked(resp_body)
    } else {
        resp_body.to_string()
    };
    (status, resp_headers, final_body)
}

fn http_post_chunked(
    port: u16,
    path: &str,
    body: &[u8],
    finish: bool,
    headers: &[(&str, &str)],
) -> (u16, String) {
    let mut stream = TcpStream::connect(("127.0.0.1", port)).unwrap();
    stream
        .set_read_timeout(Some(Duration::from_secs(10)))
        .unwrap();
    let mut req = format!(
        "POST {path} HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nContent-Type: application/json\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n"
    );
    for (k, v) in headers {
        req.push_str(&format!("{k}: {v}\r\n"));
    }
    req.push_str("\r\n");
    stream
        .set_write_timeout(Some(Duration::from_secs(10)))
        .unwrap();
    stream.write_all(req.as_bytes()).unwrap();
    for chunk in body.chunks(65536) {
        write!(stream, "{:x}\r\n", chunk.len()).unwrap();
        stream.write_all(chunk).unwrap();
        stream.write_all(b"\r\n").unwrap();
    }
    if finish {
        stream.write_all(b"0\r\n\r\n").unwrap();
    }
    stream.flush().unwrap();

    let mut raw = String::new();
    stream.read_to_string(&mut raw).unwrap();
    let (head, resp_body) = raw.split_once("\r\n\r\n").unwrap_or((&raw, ""));
    let status = head
        .lines()
        .next()
        .unwrap_or("")
        .split_whitespace()
        .nth(1)
        .and_then(|s| s.parse().ok())
        .unwrap_or(0);
    (status, resp_body.to_string())
}

#[test]
fn test_mcp_serve_http_starts() {
    let temp = init_test_repo();
    let _cwd = super::test_helpers::CwdGuard::new(temp.path());
    let port = free_port();
    let handle = std::thread::spawn(move || lit::commands::mcp_serve::execute_http(port));
    std::thread::sleep(Duration::from_millis(200));
    assert!(
        !handle.is_finished(),
        "MCP HTTP server should still be running"
    );
}

#[test]
fn test_mcp_2024_legacy_contract_preserved() {
    let temp = init_test_repo();
    let port = free_port();
    let mut child = Command::new(lit_binary())
        .args(["mcp-serve", "--port", &port.to_string()])
        .current_dir(temp.path())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .unwrap();
    wait_ready(port, &mut child);
    let _guard = ServerGuard(child);

    // Unauthenticated loopback works and stays at 2024-11-05
    let init = json!({
        "jsonrpc": "2.0", "id": 1, "method": "initialize",
        "params": {"protocolVersion": "2024-11-05", "capabilities": {}, "clientInfo": {"name": "legacy", "version": "1"}}
    });
    let (status, _, body) = http_request(port, "POST", "/", &init.to_string(), &[]);
    assert_eq!(status, 200);
    let parsed: Value = serde_json::from_str(&body).unwrap();
    assert_eq!(parsed["result"]["protocolVersion"], "2024-11-05");

    // Notification returns 204 empty
    let notif = r#"{"jsonrpc":"2.0","method":"notifications/initialized"}"#;
    let (status, _, body) = http_request(port, "POST", "/", notif, &[]);
    assert_eq!(status, 204);
    assert!(body.is_empty());

    // Exactly 30 tools with no annotations field
    let list = r#"{"jsonrpc":"2.0","id":2,"method":"tools/list"}"#;
    let (status, _, body) = http_request(port, "POST", "/", list, &[]);
    assert_eq!(status, 200);
    let parsed: Value = serde_json::from_str(&body).unwrap();
    let tools = parsed["result"]["tools"].as_array().unwrap();
    assert_eq!(tools.len(), 30);
    assert!(tools.iter().all(|t| t.get("annotations").is_none()));

    // lit://schema returns application/schema+json
    let schema_read =
        r#"{"jsonrpc":"2.0","id":3,"method":"resources/read","params":{"uri":"lit://schema"}}"#;
    let (status, _, body) = http_request(port, "POST", "/", schema_read, &[]);
    assert_eq!(status, 200);
    let parsed: Value = serde_json::from_str(&body).unwrap();
    assert_eq!(
        parsed["result"]["contents"][0]["mimeType"],
        "application/schema+json"
    );

    // v2-only tool rejected on legacy 2024-11-05
    let v2_only = r#"{"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"lit_batch","arguments":{"operations":[]}}}"#;
    let (status, _, body) = http_request(port, "POST", "/", v2_only, &[]);
    assert_eq!(status, 200);
    let parsed: Value = serde_json::from_str(&body).unwrap();
    assert_eq!(parsed["result"]["isError"], true);
    assert!(parsed["result"].get("structuredContent").is_none());
}

#[test]
fn test_mcp_2025_streamable_security_annotations_413_and_session_lifecycle() {
    let repo_a = init_test_repo();
    let repo_b = init_test_repo();
    let neutral_cwd = TempDir::new().unwrap();
    fs::write(repo_a.path().join("alpha.txt"), "alpha-secret").unwrap();
    fs::write(repo_b.path().join("beta.txt"), "beta-secret").unwrap();

    let port = free_port();
    let token = "mcp-secret-token-2025";
    let mut child = Command::new(lit_binary())
        .args([
            "mcp-serve",
            "--port",
            &port.to_string(),
            "--token",
            token,
            "--repo",
            &format!("alpha={}", repo_a.path().display()),
            "--repo",
            &format!("beta={}", repo_b.path().display()),
            "--allowed-origin",
            "https://trusted.example",
        ])
        .current_dir(neutral_cwd.path())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .unwrap();
    wait_ready(port, &mut child);
    let _guard = ServerGuard(child);

    let auth_header = format!("Bearer {token}");

    // 1. Missing and invalid bearer token -> 401
    let init = json!({
        "jsonrpc": "2.0", "id": 1, "method": "initialize",
        "params": {"protocolVersion": "2025-03-26", "capabilities": {}, "clientInfo": {"name": "v2", "version": "1"}}
    })
    .to_string();
    let (status, _, _) = http_request(port, "POST", "/mcp/v2", &init, &[]);
    assert_eq!(status, 401);
    let (status, _, _) = http_request(
        port,
        "POST",
        "/mcp/v2",
        &init,
        &[("Authorization", "Bearer wrong")],
    );
    assert_eq!(status, 401);

    // 2. Origin enforcement -> 403 for untrusted or null origins
    for bad_origin in [
        "https://evil.example",
        "null",
        "http://127.0.0.1.evil.example",
    ] {
        let (status, _, _) = http_request(
            port,
            "POST",
            "/mcp/v2",
            &init,
            &[("Authorization", &auth_header), ("Origin", bad_origin)],
        );
        assert_eq!(status, 403, "expected 403 for Origin={bad_origin}");
    }

    // 3. Trusted origin negotiates 2025-03-26 session with Mcp-Session-Id
    let (status, headers, body) = http_request(
        port,
        "POST",
        "/mcp/v2",
        &init,
        &[
            ("Authorization", &auth_header),
            ("Origin", "https://trusted.example"),
        ],
    );
    assert_eq!(status, 200, "{body}");
    let parsed: Value = serde_json::from_str(&body).unwrap();
    assert_eq!(parsed["result"]["protocolVersion"], "2025-03-26");
    let sid = headers
        .iter()
        .find(|(k, _)| k == "mcp-session-id")
        .map(|(_, v)| v.clone())
        .expect("Mcp-Session-Id header");

    // 4. Missing/invalid session id rejected
    let ping = r#"{"jsonrpc":"2.0","id":2,"method":"ping"}"#;
    let (status, _, _) = http_request(
        port,
        "POST",
        "/mcp/v2",
        ping,
        &[("Authorization", &auth_header)],
    );
    assert_eq!(status, 400);
    let (status, _, _) = http_request(
        port,
        "POST",
        "/mcp/v2",
        ping,
        &[
            ("Authorization", &auth_header),
            ("Mcp-Session-Id", "no-such-session"),
        ],
    );
    assert_eq!(status, 404);

    // 5. Notification requires valid session in Streamable HTTP mode (M-R1) and returns 202 when valid
    let notif = r#"{"jsonrpc":"2.0","method":"notifications/initialized"}"#;
    let (status, _, _) = http_request(
        port,
        "POST",
        "/mcp/v2",
        notif,
        &[("Authorization", &auth_header)],
    );
    assert_eq!(status, 400);
    let (status, _, _) = http_request(
        port,
        "POST",
        "/mcp/v2",
        notif,
        &[
            ("Authorization", &auth_header),
            ("Mcp-Session-Id", "no-such-session"),
        ],
    );
    assert_eq!(status, 404);
    let (status, _, _) = http_request(
        port,
        "POST",
        "/mcp/v2",
        notif,
        &[("Authorization", &auth_header), ("Mcp-Session-Id", &sid)],
    );
    assert_eq!(status, 202);

    // 6. A valid ping padded to exactly 1 MiB must still be accepted.
    let headers = [
        ("Authorization", auth_header.as_str()),
        ("Mcp-Session-Id", sid.as_str()),
    ];
    let mut padded = ping.as_bytes().to_vec();
    padded.resize(1_048_576, b' ');
    let (status, body) = http_post_chunked(port, "/mcp/v2", &padded, true, &headers);
    assert_eq!(status, 200, "expected success at the body limit: {body}");

    // Pause the upload at the first excess byte. The server must reject it
    // before the zero chunk. Further writes can race a closing socket on Windows.
    padded.push(b' ');
    let (status, body) = http_post_chunked(port, "/mcp/v2", &padded, false, &headers);
    assert_eq!(
        status, 413,
        "expected 413 on oversized chunked body: {body}"
    );
    assert!(body.contains("Request body too large"), "{body}");

    // 7. Extended tool set (35 tools on Linux/macOS v2, 34 without lit_workspace elsewhere; lit_init and lit_clone omitted) with annotations
    let list = r#"{"jsonrpc":"2.0","id":3,"method":"tools/list"}"#;
    let (status, _, body) = http_request(
        port,
        "POST",
        "/mcp/v2",
        list,
        &[("Authorization", &auth_header), ("Mcp-Session-Id", &sid)],
    );
    assert_eq!(status, 200);
    let parsed: Value = serde_json::from_str(&body).unwrap();
    let tools = parsed["result"]["tools"].as_array().unwrap();
    #[cfg(any(target_os = "linux", target_os = "macos"))]
    let expected_count = 35;
    #[cfg(not(any(target_os = "linux", target_os = "macos")))]
    let expected_count = 34;
    assert_eq!(tools.len(), expected_count);
    assert!(!tools.iter().any(|t| t["name"] == "lit_init"));
    assert!(!tools.iter().any(|t| t["name"] == "lit_clone"));
    #[cfg(any(target_os = "linux", target_os = "macos"))]
    assert!(
        tools.iter().any(|t| t["name"] == "lit_workspace"),
        "missing extended tool lit_workspace"
    );
    #[cfg(not(any(target_os = "linux", target_os = "macos")))]
    assert!(
        !tools.iter().any(|t| t["name"] == "lit_workspace"),
        "unexpected lit_workspace on unsupported platform"
    );
    for expected in [
        "lit_sandbox",
        "lit_swarm",
        "lit_tx",
        "lit_batch",
        "lit_remote",
        "lit_audit_verify",
    ] {
        assert!(
            tools.iter().any(|t| t["name"] == expected),
            "missing extended tool {expected}"
        );
    }
    let status_tool = tools.iter().find(|t| t["name"] == "lit_status").unwrap();
    assert_eq!(status_tool["annotations"]["readOnlyHint"], true);
    assert_eq!(status_tool["annotations"]["destructiveHint"], false);
    assert_eq!(status_tool["annotations"]["idempotentHint"], true);

    let commit_tool = tools.iter().find(|t| t["name"] == "lit_commit").unwrap();
    assert_eq!(commit_tool["annotations"]["readOnlyHint"], false);
    assert_eq!(commit_tool["annotations"]["destructiveHint"], true);

    // 8. Repo isolation + structuredContent + ErrorCode + forbidden filesystem ops
    let status_a = json!({
        "jsonrpc": "2.0", "id": 4, "method": "tools/call",
        "params": {"name": "lit_status", "arguments": {"repo": "alpha"}}
    });
    let (code, _, body) = http_request(
        port,
        "POST",
        "/mcp/v2",
        &status_a.to_string(),
        &[("Authorization", &auth_header), ("Mcp-Session-Id", &sid)],
    );
    assert_eq!(code, 200);
    let parsed: Value = serde_json::from_str(&body).unwrap();
    assert_eq!(
        parsed["result"]["structuredContent"]["untracked"],
        json!(["alpha.txt"])
    );

    let bad_repo = json!({
        "jsonrpc": "2.0", "id": 5, "method": "tools/call",
        "params": {"name": "lit_status", "arguments": {"repo": repo_b.path().to_str().unwrap()}}
    });
    let (_, _, body) = http_request(
        port,
        "POST",
        "/mcp/v2",
        &bad_repo.to_string(),
        &[("Authorization", &auth_header), ("Mcp-Session-Id", &sid)],
    );
    let parsed: Value = serde_json::from_str(&body).unwrap();
    assert_eq!(parsed["result"]["isError"], true);
    assert_eq!(
        parsed["result"]["structuredContent"]["error"]["code"],
        "INVALID_INPUT"
    );
    assert!(!body.contains(repo_b.path().to_str().unwrap()));

    let ws_req = json!({
        "jsonrpc": "2.0", "id": 9, "method": "tools/call",
        "params": {"name": "lit_workspace", "arguments": {"action": "create", "repo": "alpha"}}
    });
    let (_, _, body) = http_request(
        port,
        "POST",
        "/mcp/v2",
        &ws_req.to_string(),
        &[("Authorization", &auth_header), ("Mcp-Session-Id", &sid)],
    );
    let parsed: Value = serde_json::from_str(&body).unwrap();
    #[cfg(any(target_os = "linux", target_os = "macos"))]
    {
        assert_eq!(
            parsed["result"]["isError"], true,
            "lit_workspace create should fail"
        );
        assert_eq!(
            parsed["result"]["structuredContent"]["error"]["code"],
            "INVALID_INPUT"
        );
    }
    #[cfg(not(any(target_os = "linux", target_os = "macos")))]
    {
        assert!(
            parsed["result"].is_null(),
            "expected JSON-RPC error on unsupported platform: {body}"
        );
        assert_eq!(parsed["error"]["code"], -32602);
    }

    for forbidden in [
        json!({"name": "lit_sandbox", "arguments": {"action": "run", "repo": "alpha"}}),
        json!({"name": "lit_remote", "arguments": {"action": "add", "name": "evil", "url": "file:///etc/passwd", "repo": "alpha"}}),
        json!({"name": "lit_remote", "arguments": {"action": "add", "name": "rel", "url": "../other-repo", "repo": "alpha"}}),
        json!({"name": "lit_clone", "arguments": {"url": "../other-repo", "repo": "alpha"}}),
        json!({"name": "lit_clone", "arguments": {"url": "https://example.com/repo.git", "directory": "/tmp/escape", "repo": "alpha"}}),
        json!({"name": "lit_audit_verify", "arguments": {"log": "/etc/passwd", "repo": "alpha"}}),
        json!({"name": "lit_init", "arguments": {"path": "/tmp/evil", "repo": "alpha"}}),
    ] {
        let req = json!({"jsonrpc": "2.0", "id": 9, "method": "tools/call", "params": forbidden});
        let (_, _, body) = http_request(
            port,
            "POST",
            "/mcp/v2",
            &req.to_string(),
            &[("Authorization", &auth_header), ("Mcp-Session-Id", &sid)],
        );
        let parsed: Value = serde_json::from_str(&body).unwrap();
        assert_eq!(parsed["result"]["isError"], true, "{forbidden} should fail");
        assert_eq!(
            parsed["result"]["structuredContent"]["error"]["code"],
            "INVALID_INPUT"
        );
    }

    // Global/security config mutation disabled over MCP (H2)
    let cfg_req = json!({
        "jsonrpc": "2.0", "id": 10, "method": "tools/call",
        "params": {"name": "lit_config", "arguments": {"action": "set", "key": "airgap.enabled", "value": "false", "repo": "alpha"}}
    });
    let (_, _, body) = http_request(
        port,
        "POST",
        "/mcp/v2",
        &cfg_req.to_string(),
        &[("Authorization", &auth_header), ("Mcp-Session-Id", &sid)],
    );
    let parsed: Value = serde_json::from_str(&body).unwrap();
    assert_eq!(parsed["result"]["isError"], true);
    assert_eq!(
        parsed["result"]["structuredContent"]["error"]["code"],
        "AUTH_FAILED"
    );

    // Allowed repo-local preference key succeeds (M-R5)
    let ok_cfg = json!({
        "jsonrpc": "2.0", "id": 11, "method": "tools/call",
        "params": {"name": "lit_config", "arguments": {"action": "set", "key": "core.default_branch", "value": "main", "repo": "alpha"}}
    });
    let (_, _, body) = http_request(
        port,
        "POST",
        "/mcp/v2",
        &ok_cfg.to_string(),
        &[("Authorization", &auth_header), ("Mcp-Session-Id", &sid)],
    );
    let parsed: Value = serde_json::from_str(&body).unwrap();
    assert!(parsed["result"].get("isError").is_none(), "{body}");

    // Named lit_reflog passes --ref-name correctly (M-R4)
    let reflog_req = json!({
        "jsonrpc": "2.0", "id": 12, "method": "tools/call",
        "params": {"name": "lit_reflog", "arguments": {"ref_name": "HEAD", "count": 5, "repo": "alpha"}}
    });
    let (_, _, body) = http_request(
        port,
        "POST",
        "/mcp/v2",
        &reflog_req.to_string(),
        &[("Authorization", &auth_header), ("Mcp-Session-Id", &sid)],
    );
    let parsed: Value = serde_json::from_str(&body).unwrap();
    assert!(parsed["result"].get("isError").is_none(), "{body}");

    // Conflicting repo selectors rejected on resources/read (H-R2)
    let conflict_res = json!({
        "jsonrpc": "2.0", "id": 13, "method": "resources/read",
        "params": {"uri": "lit://status", "repo": "alpha"}
    });
    let (_, _, body) = http_request(
        port,
        "POST",
        "/mcp/v2",
        &conflict_res.to_string(),
        &[
            ("Authorization", &auth_header),
            ("Mcp-Session-Id", &sid),
            ("X-Lit-Repo", "beta"),
        ],
    );
    let parsed: Value = serde_json::from_str(&body).unwrap();
    assert_eq!(parsed["error"]["data"]["code"], "INVALID_INPUT");

    // Explicit JSON null repo rejected (H-R2)
    let null_repo = json!({
        "jsonrpc": "2.0", "id": 14, "method": "tools/call",
        "params": {"name": "lit_status", "arguments": {"repo": null}}
    });
    let (_, _, body) = http_request(
        port,
        "POST",
        "/mcp/v2",
        &null_repo.to_string(),
        &[("Authorization", &auth_header), ("Mcp-Session-Id", &sid)],
    );
    let parsed: Value = serde_json::from_str(&body).unwrap();
    assert_eq!(
        parsed["result"]["structuredContent"]["error"]["code"],
        "INVALID_INPUT"
    );

    // Conflicting ?repo= query and X-Lit-Repo header rejected on MCP (H-R2)
    let (status, _, _) = http_request(
        port,
        "POST",
        "/mcp/v2?repo=alpha",
        ping,
        &[
            ("Authorization", &auth_header),
            ("Mcp-Session-Id", &sid),
            ("X-Lit-Repo", "beta"),
        ],
    );
    assert_eq!(status, 400);

    // Pre-existing file:// remote fails closed on lit_fetch (H-R3)
    fs::write(
        repo_a.path().join(".lit/remotes"),
        r#"{"remotes":{"local":{"url":"file:///etc/passwd"}}}"#,
    )
    .unwrap();
    let bad_fetch = json!({
        "jsonrpc": "2.0", "id": 15, "method": "tools/call",
        "params": {"name": "lit_fetch", "arguments": {"remote": "local", "repo": "alpha"}}
    });
    let (_, _, body) = http_request(
        port,
        "POST",
        "/mcp/v2",
        &bad_fetch.to_string(),
        &[("Authorization", &auth_header), ("Mcp-Session-Id", &sid)],
    );
    let parsed: Value = serde_json::from_str(&body).unwrap();
    assert_eq!(parsed["result"]["isError"], true);
    assert_eq!(
        parsed["result"]["structuredContent"]["error"]["code"],
        "INVALID_INPUT"
    );

    // Unconfigured remote fails closed on lit_push (H-R3)
    let missing_push = json!({
        "jsonrpc": "2.0", "id": 16, "method": "tools/call",
        "params": {"name": "lit_push", "arguments": {"remote": "ghost", "branch": "main", "repo": "alpha"}}
    });
    let (_, _, body) = http_request(
        port,
        "POST",
        "/mcp/v2",
        &missing_push.to_string(),
        &[("Authorization", &auth_header), ("Mcp-Session-Id", &sid)],
    );
    let parsed: Value = serde_json::from_str(&body).unwrap();
    assert_eq!(parsed["result"]["isError"], true);
    assert_eq!(
        parsed["result"]["structuredContent"]["error"]["code"],
        "REF_NOT_FOUND"
    );

    // 9. DELETE session teardown invalidates session
    let (status, _, _) = http_request(
        port,
        "DELETE",
        "/mcp/v2",
        "",
        &[("Authorization", &auth_header), ("Mcp-Session-Id", &sid)],
    );
    assert_eq!(status, 204);
    let (status, _, _) = http_request(
        port,
        "POST",
        "/mcp/v2",
        ping,
        &[("Authorization", &auth_header), ("Mcp-Session-Id", &sid)],
    );
    assert_eq!(status, 404);
}

#[test]
fn test_mcp_stdio_starts_and_initializes_outside_repo() {
    let empty_dir = TempDir::new().unwrap();
    let input = concat!(
        r#"{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2024-11-05","capabilities":{},"clientInfo":{"name":"t","version":"1"}}}"#,
        "\n",
        r#"{"jsonrpc":"2.0","id":2,"method":"tools/list"}"#,
        "\n",
        r#"{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"lit_status","arguments":{}}}"#,
        "\n",
    );
    let mut child = Command::new(lit_binary())
        .args(["mcp-serve", "--stdio"])
        .current_dir(empty_dir.path())
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    child
        .stdin
        .take()
        .unwrap()
        .write_all(input.as_bytes())
        .unwrap();
    let output = child.wait_with_output().unwrap();
    assert!(
        output.status.success(),
        "stderr={}",
        String::from_utf8_lossy(&output.stderr)
    );
    let lines: Vec<Value> = String::from_utf8(output.stdout)
        .unwrap()
        .lines()
        .map(|l| serde_json::from_str(l).unwrap())
        .collect();
    assert_eq!(lines.len(), 3);
    assert_eq!(lines[0]["result"]["protocolVersion"], "2024-11-05");
    assert_eq!(lines[1]["result"]["tools"].as_array().unwrap().len(), 30);
    assert_eq!(lines[2]["result"]["isError"], true);
}

#[test]
fn test_mcp_tag_traversal_and_add_fifo_rejected() {
    let repo = init_test_repo();
    fs::write(repo.path().join("init.txt"), "hello\n").unwrap();
    let sentinel = repo.path().join(".lit/sentinel.txt");
    fs::write(&sentinel, "keep-me").unwrap();

    let mut init_cmd = Command::new(lit_binary());
    init_cmd
        .args(["add", "init.txt"])
        .current_dir(repo.path())
        .status()
        .unwrap();
    Command::new(lit_binary())
        .args(["commit", "-m", "initial"])
        .current_dir(repo.path())
        .status()
        .unwrap();

    #[cfg(unix)]
    {
        let status = Command::new("mkfifo")
            .arg(repo.path().join("pipe"))
            .status()
            .unwrap();
        assert!(status.success(), "mkfifo failed");
        let status_ign = Command::new("mkfifo")
            .arg(repo.path().join(".litignore"))
            .status()
            .unwrap();
        assert!(status_ign.success(), "mkfifo .litignore failed");
    }

    let requests = [
        json!({"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2024-11-05","capabilities":{},"clientInfo":{"name":"t","version":"1"}}}),
        json!({"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"lit_tag","arguments":{"name":"../../sentinel.txt","delete":true}}}),
        json!({"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"lit_tag","arguments":{"name":"../escape"}}}),
        json!({"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"lit_add","arguments":{"files":["pipe"]}}}),
        json!({"jsonrpc":"2.0","id":5,"method":"tools/call","params":{"name":"lit_add","arguments":{"files":["."]}}}),
    ];
    let mut input = String::new();
    for req in &requests {
        input.push_str(&req.to_string());
        input.push('\n');
    }

    let mut child = Command::new(lit_binary())
        .args(["mcp-serve", "--stdio"])
        .current_dir(repo.path())
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    child
        .stdin
        .take()
        .unwrap()
        .write_all(input.as_bytes())
        .unwrap();
    let deadline = Instant::now() + Duration::from_secs(10);
    while child.try_wait().unwrap().is_none() {
        assert!(
            Instant::now() < deadline,
            "mcp-serve blocked (likely on FIFO)"
        );
        std::thread::sleep(Duration::from_millis(25));
    }
    let output = child.wait_with_output().unwrap();
    let lines: Vec<Value> = String::from_utf8(output.stdout)
        .unwrap()
        .lines()
        .map(|l| serde_json::from_str(l).unwrap())
        .collect();
    assert_eq!(lines.len(), 5);
    assert_eq!(lines[1]["result"]["isError"], true, "tag delete traversal");
    assert_eq!(lines[2]["result"]["isError"], true, "tag create traversal");
    #[cfg(unix)]
    {
        assert_eq!(lines[3]["result"]["isError"], true, "add FIFO rejected");
        assert_eq!(
            lines[4]["result"]["isError"], true,
            "add '.' with FIFO .litignore rejected"
        );
    }
    assert_eq!(fs::read_to_string(&sentinel).unwrap(), "keep-me");
}
