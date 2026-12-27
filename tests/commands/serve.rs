/// Command tests for `lit serve` (multi-repo isolation, auth, chunked 413, CWD-free routing)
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
            panic!("serve exited early with {status}");
        }
        if TcpStream::connect(("127.0.0.1", port)).is_ok() {
            return;
        }
        std::thread::sleep(Duration::from_millis(25));
    }
    panic!("timed out waiting for serve on port {port}");
}

fn http_request(
    port: u16,
    method: &str,
    path: &str,
    body: &str,
    headers: &[(&str, &str)],
) -> (u16, String) {
    let mut stream = TcpStream::connect(("127.0.0.1", port)).unwrap();
    stream
        .set_read_timeout(Some(Duration::from_secs(15)))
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
fn test_serve_starts_on_available_port() {
    let temp = init_test_repo();
    let repo = temp.path().to_path_buf();
    let port = free_port();
    let handle = std::thread::spawn(move || {
        lit::commands::serve::execute_at(port, Some("test-token".to_string()), repo)
    });
    std::thread::sleep(Duration::from_millis(200));
    assert!(!handle.is_finished(), "Server should still be running");
}

#[test]
fn test_serve_concurrent_multi_repo_isolation_and_cwd_free_routes() {
    let repo_a = init_test_repo();
    let repo_b = init_test_repo();
    let neutral_cwd = TempDir::new().unwrap();
    fs::write(repo_a.path().join("only_a.txt"), "alpha-data\n").unwrap();
    fs::write(repo_b.path().join("only_b.txt"), "beta-data\n").unwrap();

    let port = free_port();
    let token = "rest-secret-token";
    let mut child = Command::new(lit_binary())
        .args([
            "serve",
            "--host",
            "127.0.0.1",
            "--port",
            &port.to_string(),
            "--token",
            token,
            "--repo",
            &format!("alpha={}", repo_a.path().display()),
            "--repo",
            &format!("beta={}", repo_b.path().display()),
        ])
        .current_dir(neutral_cwd.path())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .unwrap();
    wait_ready(port, &mut child);
    let _guard = ServerGuard(child);

    let auth = format!("Bearer {token}");

    // /api/v1/repos returns only logical IDs, never filesystem paths.
    let (status, body) = http_request(
        port,
        "GET",
        "/api/v1/repos",
        "",
        &[("Authorization", &auth)],
    );
    assert_eq!(status, 200, "{body}");
    let parsed: Value = serde_json::from_str(&body).unwrap();
    assert_eq!(parsed["repos"], json!(["alpha", "beta"]));
    assert!(!body.contains(repo_a.path().to_str().unwrap()));
    assert!(!body.contains(repo_b.path().to_str().unwrap()));

    // Missing repo when multiple configured -> 400
    let (status, _) = http_request(
        port,
        "GET",
        "/api/v1/status",
        "",
        &[("Authorization", &auth)],
    );
    assert_eq!(status, 400);

    // Unauthorized logical repo -> 403
    let (status, body) = http_request(
        port,
        "GET",
        "/api/v1/status",
        "",
        &[("Authorization", &auth), ("X-Lit-Repo", "gamma")],
    );
    assert_eq!(status, 403, "{body}");

    // Duplicate ?repo= query parameter rejected -> 400 (H-R2)
    let (status, _) = http_request(
        port,
        "GET",
        "/api/v1/status?repo=alpha&repo=beta",
        "",
        &[("Authorization", &auth)],
    );
    assert_eq!(status, 400);

    // Raw filesystem path rejected -> 400
    let (status, body) = http_request(
        port,
        "GET",
        "/api/v1/status",
        "",
        &[
            ("Authorization", &auth),
            ("X-Lit-Repo", repo_a.path().to_str().unwrap()),
        ],
    );
    assert_eq!(status, 400, "{body}");
    assert!(!body.contains(repo_a.path().to_str().unwrap()));

    // Concurrent add/commit/log/branches across both repos from neutral CWD
    let auth_a = auth.clone();
    let auth_b = auth.clone();
    let t_a = std::thread::spawn(move || {
        let (s, b) = http_request(
            port,
            "POST",
            "/api/v1/add",
            r#"{"files":["only_a.txt"]}"#,
            &[("Authorization", &auth_a), ("X-Lit-Repo", "alpha")],
        );
        assert_eq!(s, 200, "alpha add: {b}");
        let (s, b) = http_request(
            port,
            "POST",
            "/api/v1/commit",
            r#"{"message":"alpha commit"}"#,
            &[("Authorization", &auth_a), ("X-Lit-Repo", "alpha")],
        );
        assert_eq!(s, 200, "alpha commit: {b}");
        let (s, b) = http_request(
            port,
            "GET",
            "/api/v1/log?count=5",
            "",
            &[("Authorization", &auth_a), ("X-Lit-Repo", "alpha")],
        );
        assert_eq!(s, 200, "alpha log: {b}");
        assert!(b.contains("alpha commit") && !b.contains("beta commit"));
        assert!(!b.contains(&auth_a[7..]));
    });
    let t_b = std::thread::spawn(move || {
        let (s, b) = http_request(
            port,
            "POST",
            "/api/v1/add",
            r#"{"files":["only_b.txt"]}"#,
            &[("Authorization", &auth_b), ("X-Lit-Repo", "beta")],
        );
        assert_eq!(s, 200, "beta add: {b}");
        let (s, b) = http_request(
            port,
            "POST",
            "/api/v1/commit",
            r#"{"message":"beta commit"}"#,
            &[("Authorization", &auth_b), ("X-Lit-Repo", "beta")],
        );
        assert_eq!(s, 200, "beta commit: {b}");
        let (s, b) = http_request(
            port,
            "GET",
            "/api/v1/branches?repo=beta",
            "",
            &[("Authorization", &auth_b)],
        );
        assert_eq!(s, 200, "beta branches: {b}");
        let (s, b) = http_request(
            port,
            "GET",
            "/api/v1/log?count=5&repo=beta",
            "",
            &[("Authorization", &auth_b)],
        );
        assert_eq!(s, 200, "beta log: {b}");
        assert!(b.contains("beta commit") && !b.contains("alpha commit"));
    });
    t_a.join().unwrap();
    t_b.join().unwrap();

    // Chunked oversized body -> 413 (read concurrently so Windows TCP RST after 413 never drops headers)
    let mut stream = TcpStream::connect(("127.0.0.1", port)).unwrap();
    stream
        .set_read_timeout(Some(Duration::from_secs(5)))
        .unwrap();
    let mut reader_stream = stream.try_clone().unwrap();
    let reader = std::thread::spawn(move || {
        let mut out = Vec::new();
        let mut buf = [0u8; 4096];
        loop {
            match reader_stream.read(&mut buf) {
                Ok(0) => break,
                Ok(n) => out.extend_from_slice(&buf[..n]),
                Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
                Err(_) => break,
            }
        }
        String::from_utf8_lossy(&out).to_string()
    });
    let header = format!(
        "POST /api/v1/commit HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nAuthorization: {auth}\r\nX-Lit-Repo: alpha\r\nContent-Type: application/json\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n"
    );
    let _ = stream.write_all(header.as_bytes());
    let chunk = vec![b'x'; 65536];
    let mut write_failed = false;
    for _ in 0..18 {
        let ch = format!("{:x}\r\n", chunk.len());
        if stream.write_all(ch.as_bytes()).is_err()
            || stream.write_all(&chunk).is_err()
            || stream.write_all(b"\r\n").is_err()
        {
            write_failed = true;
            break;
        }
    }
    if !write_failed {
        let _ = stream.write_all(b"0\r\n\r\n");
    }
    let _ = stream.flush();
    drop(stream);
    let raw = reader.join().unwrap();
    assert!(
        raw.starts_with("HTTP/1.1 413"),
        "expected 413 on oversized chunked REST body, got: {}",
        raw.lines().next().unwrap_or("")
    );
}

#[test]
fn test_serve_rejects_unsupported_flags_on_stdio_and_daemon() {
    let repo = init_test_repo();
    for args in [
        vec!["serve", "--stdio", "--token", "secret"],
        vec!["serve", "--daemon", "--host", "0.0.0.0"],
        vec!["serve", "--stdio", "--repo", "a=/tmp"],
        vec!["serve", "--daemon", "--repo", "a=/tmp"],
    ] {
        let output = Command::new(lit_binary())
            .args(&args)
            .current_dir(repo.path())
            .output()
            .unwrap();
        assert!(!output.status.success(), "{args:?} must be rejected");
    }
}

#[cfg(unix)]
#[test]
fn test_serve_add_rejects_fifo_without_blocking() {
    let repo = init_test_repo();
    let mk = Command::new("mkfifo")
        .arg(repo.path().join("hang.fifo"))
        .status()
        .unwrap();
    assert!(mk.success(), "mkfifo failed");

    let port = free_port();
    let token = "fifo-test-token";
    let mut child = Command::new(lit_binary())
        .args([
            "serve",
            "--host",
            "127.0.0.1",
            "--port",
            &port.to_string(),
            "--token",
            token,
        ])
        .current_dir(repo.path())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .unwrap();
    wait_ready(port, &mut child);
    let _guard = ServerGuard(child);

    let auth = format!("Bearer {token}");
    let body = json!({"files": ["hang.fifo"]}).to_string();
    let (status, resp) = http_request(
        port,
        "POST",
        "/api/v1/add",
        &body,
        &[("Authorization", &auth)],
    );
    assert_eq!(status, 400, "FIFO add must fail immediately: {resp}");
    assert!(
        resp.contains("INVALID_INPUT") || resp.contains("special file"),
        "unexpected response: {resp}"
    );

    // H6: .litignore as a FIFO must NOT block directory staging `POST /api/v1/add {"files": ["."]}`.
    let mk_ign = Command::new("mkfifo")
        .arg(repo.path().join(".litignore"))
        .status()
        .unwrap();
    assert!(mk_ign.success(), "mkfifo .litignore failed");
    let dot_body = json!({"files": ["."]}).to_string();
    let (status2, resp2) = http_request(
        port,
        "POST",
        "/api/v1/add",
        &dot_body,
        &[("Authorization", &auth)],
    );
    assert_eq!(
        status2, 400,
        "FIFO .litignore must fail immediately: {resp2}"
    );
    assert!(
        resp2.contains("INVALID_INPUT") || resp2.contains("non-regular"),
        "unexpected response: {resp2}"
    );
}
