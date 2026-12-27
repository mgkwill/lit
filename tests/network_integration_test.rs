/// Network integration tests for Lit VCS
///
/// Tests push/pull transport validation, remote configuration, airgap rules,
/// and file-based transport operations using local file paths as remotes.
use std::fs;
use tempfile::TempDir;

mod cwd_guard {
    use std::cell::Cell;
    use std::path::Path;
    use std::sync::{Mutex, MutexGuard};

    static CWD_MUTEX: Mutex<()> = Mutex::new(());
    thread_local! { static CWD_LOCKED: Cell<bool> = const { Cell::new(false) }; }

    pub struct CwdGuard {
        original: std::path::PathBuf,
        _lock: Option<MutexGuard<'static, ()>>,
    }
    impl CwdGuard {
        pub fn new(path: &Path) -> Self {
            let already_held = CWD_LOCKED.with(|c| c.get());
            if already_held {
                std::env::set_current_dir(path).unwrap();
                return CwdGuard {
                    original: std::path::PathBuf::new(),
                    _lock: None,
                };
            }
            let lock = CWD_MUTEX.lock().unwrap_or_else(|e| e.into_inner());
            CWD_LOCKED.with(|c| c.set(true));
            let original = std::env::current_dir().unwrap();
            std::env::set_current_dir(path).unwrap();
            CwdGuard {
                original,
                _lock: Some(lock),
            }
        }
    }
    impl Drop for CwdGuard {
        fn drop(&mut self) {
            if self._lock.is_some() {
                let _ = std::env::set_current_dir(&self.original);
                CWD_LOCKED.with(|c| c.set(false));
            }
        }
    }
}

/// Helper: create a minimal .lit repo skeleton.
fn init_repo(dir: &std::path::Path) {
    fs::create_dir_all(dir.join(".lit/objects")).unwrap();
    fs::create_dir_all(dir.join(".lit/refs/heads")).unwrap();
    fs::write(dir.join(".lit/HEAD"), "ref: refs/heads/main\n").unwrap();
}

/// Helper: stage a file in the index.
#[allow(dead_code)]
fn stage_file(repo: &std::path::Path, name: &str, content: &str) {
    fs::write(repo.join(name), content).unwrap();
    let blob = lit::core::Blob::new(content.as_bytes().to_vec());
    let obj = lit::core::Object::Blob(blob);
    let store = lit::storage::ObjectStore::new(repo);
    let hash = store.write(&obj).unwrap();

    let mut index = lit::storage::Index::load(repo).unwrap();
    index.add(
        name.to_string(),
        hash.as_str().to_string(),
        "100644".to_string(),
    );
    index.save(repo).unwrap();
}

// ---------------------------------------------------------------------------
// Push / Pull transport validation
// ---------------------------------------------------------------------------

#[test]
fn remote_branch_tip_must_name_an_existing_commit() {
    let remote = TempDir::new().unwrap();
    init_repo(remote.path());
    fs::remove_file(remote.path().join(".lit/HEAD")).unwrap();
    let store = lit::storage::ObjectStore::new(remote.path());
    let blob = lit::core::Object::Blob(lit::core::Blob::new(b"not a commit".to_vec()));
    let blob_id = store.write(&blob).unwrap();

    for hash in ["invalid", &"a".repeat(192), blob_id.as_str()] {
        for force in [false, true] {
            let result = lit::network::transport::update_remote_branch_ref(
                remote.path(),
                "main",
                hash,
                force,
            );
            assert!(result.unwrap_err().contains("existing commit"));
            assert!(!remote.path().join(".lit/refs/heads/main").exists());
            assert!(!remote.path().join(".lit/HEAD").exists());
        }
    }
}

#[test]
fn test_push_requires_remote_configured() {
    let tmp = TempDir::new().unwrap();
    init_repo(tmp.path());

    let _cwd = cwd_guard::CwdGuard::new(tmp.path());

    let result = lit::commands::push::execute("origin".to_string(), "main".to_string(), false);

    // Should fail because no remote is configured
    assert!(result.is_err());
    let err = result.unwrap_err();
    let err = err.internal_message();
    assert!(
        err.contains("No remotes configured") || err.contains("remote"),
        "Error should mention missing remote config, got: {}",
        err
    );
}

#[test]
fn test_pull_requires_remote_configured() {
    let tmp = TempDir::new().unwrap();
    init_repo(tmp.path());

    let _cwd = cwd_guard::CwdGuard::new(tmp.path());

    let result = lit::commands::pull::execute("origin".to_string(), "main".to_string());

    assert!(result.is_err());
    let err = result.unwrap_err();
    let err = err.internal_message();
    assert!(
        err.contains("No remotes configured") || err.contains("remote"),
        "Error should mention missing remote config, got: {}",
        err
    );
}

#[test]
fn test_push_with_file_remote() {
    let tmp = TempDir::new().unwrap();
    init_repo(tmp.path());

    let _cwd = cwd_guard::CwdGuard::new(tmp.path());

    // Add a file:// remote (not a valid lit repo)
    let remote_dir = TempDir::new().unwrap();
    let remote_url = format!(
        "file:///{}",
        remote_dir.path().to_string_lossy().replace('\\', "/")
    );

    lit::commands::remote::execute(Some(lit::RemoteCommands::Add {
        name: "origin".to_string(),
        url: remote_url,
    }))
    .unwrap();

    // Push should fail because remote is not a lit repo
    let result = lit::commands::push::execute("origin".to_string(), "main".to_string(), false);
    assert!(result.is_err());
    let err = result.unwrap_err();
    let err = err.internal_message();
    assert!(
        err.contains("not appear to be a Lit repository")
            || err.contains("Cannot resolve")
            || err.contains("Branch"),
        "Should fail with path resolution error. Got: {}",
        err
    );
}

#[test]
fn test_pull_with_file_remote() {
    let tmp = TempDir::new().unwrap();
    init_repo(tmp.path());

    let _cwd = cwd_guard::CwdGuard::new(tmp.path());

    let remote_dir = TempDir::new().unwrap();
    let remote_url = format!(
        "file:///{}",
        remote_dir.path().to_string_lossy().replace('\\', "/")
    );

    lit::commands::remote::execute(Some(lit::RemoteCommands::Add {
        name: "origin".to_string(),
        url: remote_url,
    }))
    .unwrap();

    let result = lit::commands::pull::execute("origin".to_string(), "main".to_string());
    assert!(result.is_err());
    let err = result.unwrap_err();
    let err = err.internal_message();
    assert!(
        err.contains("not appear to be a Lit repository")
            || err.contains("Cannot resolve")
            || err.contains("Branch"),
        "Should fail with path resolution error. Got: {}",
        err
    );
}

// ---------------------------------------------------------------------------
// Network share remote
// ---------------------------------------------------------------------------

#[test]
fn test_push_with_network_share_remote() {
    let tmp = TempDir::new().unwrap();
    init_repo(tmp.path());

    let home = TempDir::new().unwrap();
    let run = |arguments: &[&str]| {
        std::process::Command::new(env!("CARGO_BIN_EXE_lit"))
            .args(arguments)
            .current_dir(tmp.path())
            .env("HOME", home.path())
            .env("USERPROFILE", home.path())
            .env("LIT_OUTPUT", "json")
            .output()
            .unwrap()
    };
    let remote = run(&["remote", "add", "share", "//server/share/repo.lit"]);
    assert!(remote.status.success(), "{:?}", remote.stderr);

    let push = run(&["push", "share", "main"]);
    assert!(!push.status.success());
    let response: serde_json::Value = serde_json::from_slice(&push.stderr).unwrap();
    let message = response["error"]["message"].as_str().unwrap();
    assert!(
        message.contains("Cannot resolve remote path")
            || message.contains("transport")
            || message.contains("network")
            || message.contains("not yet fully implemented")
            || message.contains("Branch"),
        "Expected a path, transport or missing branch error, got: {message}",
    );
}

// ---------------------------------------------------------------------------
// Airgap transport validation
// ---------------------------------------------------------------------------

#[test]
fn test_airgap_blocks_http_remote_on_push() {
    let tmp = TempDir::new().unwrap();
    init_repo(tmp.path());

    let _cwd = cwd_guard::CwdGuard::new(tmp.path());

    // Write a remote config manually with an http URL
    let remotes_json = r#"{"remotes":{"bad":{"url":"http://evil.com/repo"}}}"#;
    fs::write(tmp.path().join(".lit/remotes"), remotes_json).unwrap();

    // Enable airgap mode
    lit::network::AirgapConfig::enable_airgap_mode();

    let result = lit::commands::push::execute("bad".to_string(), "main".to_string(), false);
    assert!(result.is_err());
    let err = result.unwrap_err();
    let err = err.internal_message();
    assert!(
        err.to_lowercase().contains("http")
            || err.to_lowercase().contains("blocked")
            || err.to_lowercase().contains("not allowed")
            || err.to_lowercase().contains("airgap")
            || err.to_lowercase().contains("transport"),
        "Airgap mode should block HTTP transport, got: {}",
        err
    );

    // Clean up global state
    lit::network::AirgapConfig::disable_airgap_mode();
}

#[test]
fn test_airgap_blocks_http_remote_on_pull() {
    let tmp = TempDir::new().unwrap();
    init_repo(tmp.path());

    let _cwd = cwd_guard::CwdGuard::new(tmp.path());

    let remotes_json = r#"{"remotes":{"bad":{"url":"https://evil.com/repo"}}}"#;
    fs::write(tmp.path().join(".lit/remotes"), remotes_json).unwrap();

    lit::network::AirgapConfig::enable_airgap_mode();

    let result = lit::commands::pull::execute("bad".to_string(), "main".to_string());
    assert!(result.is_err());
    let err = result.unwrap_err();
    let err = err.internal_message();
    assert!(
        err.to_lowercase().contains("https")
            || err.to_lowercase().contains("blocked")
            || err.to_lowercase().contains("not allowed")
            || err.to_lowercase().contains("airgap")
            || err.to_lowercase().contains("transport"),
        "Airgap mode should block HTTPS transport, got: {}",
        err
    );

    lit::network::AirgapConfig::disable_airgap_mode();
}

#[test]
fn test_airgap_allows_file_remote_on_push() {
    let tmp = TempDir::new().unwrap();
    init_repo(tmp.path());

    let _cwd = cwd_guard::CwdGuard::new(tmp.path());

    let remote_dir = TempDir::new().unwrap();
    let remote_url = format!(
        "file:///{}",
        remote_dir.path().to_string_lossy().replace('\\', "/")
    );

    let remotes_json = format!(r#"{{"remotes":{{"usb":{{"url":"{}"}}}}}}"#, remote_url);
    fs::write(tmp.path().join(".lit/remotes"), remotes_json).unwrap();

    lit::network::AirgapConfig::enable_airgap_mode();

    let result = lit::commands::push::execute("usb".to_string(), "main".to_string(), false);
    // Should NOT fail with a transport error — only with repo/branch resolution
    assert!(result.is_err());
    let err = result.unwrap_err();
    let err = err.internal_message();
    assert!(
        err.contains("not appear to be a Lit repository")
            || err.contains("Cannot resolve")
            || err.contains("Branch"),
        "file:// transport should be allowed in airgap mode, got: {}",
        err
    );

    lit::network::AirgapConfig::disable_airgap_mode();
}

// ---------------------------------------------------------------------------
// Remote configuration persistence
// ---------------------------------------------------------------------------

#[test]
fn test_remote_config_roundtrip() {
    let tmp = TempDir::new().unwrap();
    init_repo(tmp.path());

    let _cwd = cwd_guard::CwdGuard::new(tmp.path());

    // Add several remotes
    for i in 0..5 {
        lit::commands::remote::execute(Some(lit::RemoteCommands::Add {
            name: format!("remote-{}", i),
            url: format!("file:///mnt/usb{}/repo", i),
        }))
        .unwrap();
    }

    // Verify the .lit/remotes file is valid JSON
    let content = fs::read_to_string(tmp.path().join(".lit/remotes")).unwrap();
    let parsed: serde_json::Value = serde_json::from_str(&content).unwrap();
    let remotes = parsed["remotes"].as_object().unwrap();
    assert_eq!(remotes.len(), 5);

    // Remove one and verify
    lit::commands::remote::execute(Some(lit::RemoteCommands::Remove {
        name: "remote-2".to_string(),
    }))
    .unwrap();

    let content = fs::read_to_string(tmp.path().join(".lit/remotes")).unwrap();
    let parsed: serde_json::Value = serde_json::from_str(&content).unwrap();
    let remotes = parsed["remotes"].as_object().unwrap();
    assert_eq!(remotes.len(), 4);
    assert!(!remotes.contains_key("remote-2"));
}

#[test]
fn test_remote_add_duplicate_fails() {
    let tmp = TempDir::new().unwrap();
    init_repo(tmp.path());

    let _cwd = cwd_guard::CwdGuard::new(tmp.path());

    lit::commands::remote::execute(Some(lit::RemoteCommands::Add {
        name: "origin".to_string(),
        url: "file:///repo".to_string(),
    }))
    .unwrap();

    let result = lit::commands::remote::execute(Some(lit::RemoteCommands::Add {
        name: "origin".to_string(),
        url: "file:///other".to_string(),
    }));
    assert!(result.is_err());
    let err = result.unwrap_err();
    let err = err.internal_message();
    assert!(
        err.contains("already exists"),
        "Should reject duplicate remote name, got: {}",
        err
    );
}

// ---------------------------------------------------------------------------
// Network validator (LAN-only rules)
// ---------------------------------------------------------------------------

#[test]
fn test_network_validator_allows_private_ips() {
    let validator = lit::network::NetworkValidator::new().unwrap();
    // 10.x.x.x, 172.16-31.x.x, 192.168.x.x should be allowed
    assert!(validator.validate_url("lit://10.0.0.1/repo").is_ok());
    assert!(validator.validate_url("lit://192.168.1.100/repo").is_ok());
    assert!(validator.validate_url("lit://172.16.0.1/repo").is_ok());
}

#[test]
fn test_network_validator_blocks_public_ips() {
    let validator = lit::network::NetworkValidator::new().unwrap();
    // Public IPs should be blocked
    let result = validator.validate_url("lit://8.8.8.8/repo");
    assert!(result.is_err(), "Public IP 8.8.8.8 should be blocked");
}

#[test]
fn test_network_validator_blocks_non_lit_protocol() {
    let validator = lit::network::NetworkValidator::new().unwrap();
    let result = validator.validate_url("git://192.168.1.1/repo");
    assert!(result.is_err(), "git:// protocol should be rejected");

    let result = validator.validate_url("https://192.168.1.1/repo");
    assert!(result.is_err(), "https:// protocol should be rejected");
}

#[test]
fn test_network_validator_accepts_only_lit_protocol() {
    let validator = lit::network::NetworkValidator::new().unwrap();
    let result = validator.validate_url("lit://192.168.1.1/repo");
    assert!(result.is_ok(), "lit:// with private IP should be accepted");
}

#[test]
fn test_network_validator_port_ipv6_and_loopback() {
    let cfg = lit::network::NetworkConfig {
        allowed_networks: vec!["192.168.0.0/16".to_string(), "fd00::/8".to_string()],
        allowed_hosts: vec![],
        allow_loopback: true,
        audit_log: false,
        audit_log_path: None,
    };
    let validator = lit::network::NetworkValidator::from_config(cfg);
    assert!(validator
        .validate_url("lit://192.168.1.10:9418/repo.lit")
        .is_ok());
    assert!(validator.validate_url("lit://[::1]:9418/repo.lit").is_ok());
    assert!(validator
        .validate_url("lit://[fd00::1234]:9418/repo.lit")
        .is_ok());
    assert!(validator
        .validate_url("lit://[::ffff:8.8.8.8]/repo.lit")
        .is_err());

    let no_loopback = lit::network::NetworkValidator::from_config(lit::network::NetworkConfig {
        allowed_networks: vec!["192.168.0.0/16".to_string()],
        allowed_hosts: vec![],
        allow_loopback: false,
        audit_log: false,
        audit_log_path: None,
    });
    assert!(no_loopback
        .validate_url("lit://127.0.0.1:9418/repo.lit")
        .is_err());
    assert!(no_loopback
        .validate_url("lit://[::1]:9418/repo.lit")
        .is_err());
}

#[test]
fn test_scp_and_persisted_airgap_blocked_with_zero_network_or_subprocess() {
    use std::net::TcpListener;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::Arc;

    // Spin up a local listener to prove zero TCP connections happen when blocked.
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    listener.set_nonblocking(true).unwrap();
    let hits = Arc::new(AtomicUsize::new(0));
    let hits_bg = Arc::clone(&hits);
    let stop = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let stop_bg = Arc::clone(&stop);
    let handle = std::thread::spawn(move || {
        while !stop_bg.load(Ordering::SeqCst) {
            match listener.accept() {
                Ok(_) => {
                    hits_bg.fetch_add(1, Ordering::SeqCst);
                }
                Err(_) => std::thread::sleep(std::time::Duration::from_millis(5)),
            }
        }
    });

    let repo = TempDir::new().unwrap();
    init_repo(repo.path());
    let home = TempDir::new().unwrap();
    fs::create_dir_all(home.path().join(".lit")).unwrap();
    // Persist airgap.enabled = true in ~/.lit/airgap.toml (NO --airgapped CLI flag).
    fs::write(
        home.path().join(".lit/airgap.toml"),
        "enabled = true\naudit_log = false\n",
    )
    .unwrap();

    // Also install trap binaries for `ssh` and `git` that record any invocation.
    let trap_dir = TempDir::new().unwrap();
    let trap_log = trap_dir.path().join("invoked.log");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        for bin in ["ssh", "git"] {
            let script = trap_dir.path().join(bin);
            fs::write(
                &script,
                format!(
                    "#!/bin/sh\necho {bin} >> '{}'\nexit 99\n",
                    trap_log.display()
                ),
            )
            .unwrap();
            let mut perms = fs::metadata(&script).unwrap().permissions();
            perms.set_mode(0o755);
            fs::set_permissions(&script, perms).unwrap();
        }
    }

    let http_url = format!("http://127.0.0.1:{port}/repo.lit");
    let scp_url = "git@github.com:org/repo.git".to_string();
    let scp_at_url = "user@host:a@b/repo.git".to_string();

    // Pre-populate remotes for fetch/pull/push checks.
    let remotes_json = format!(
        r#"{{"remotes":{{"http":{{"url":"{http_url}"}},"scp":{{"url":"{scp_url}"}},"scp_at":{{"url":"{scp_at_url}"}}}}}}"#
    );
    fs::write(repo.path().join(".lit/remotes"), remotes_json).unwrap();

    let run = |cwd: &std::path::Path, args: &[&str]| {
        std::process::Command::new(env!("CARGO_BIN_EXE_lit"))
            .args(args)
            .current_dir(cwd)
            .env("HOME", home.path())
            .env("USERPROFILE", home.path())
            .env("PATH", trap_dir.path())
            .env("LIT_OUTPUT", "json")
            .output()
            .unwrap()
    };

    let clone_dir = TempDir::new().unwrap();
    for (cwd, args) in [
        (
            repo.path(),
            vec!["remote", "add", "blocked-http", &http_url],
        ),
        (repo.path(), vec!["remote", "add", "blocked-scp", &scp_url]),
        (
            repo.path(),
            vec!["remote", "add", "blocked-scp-at", &scp_at_url],
        ),
        (clone_dir.path(), vec!["clone", &http_url, "c1"]),
        (clone_dir.path(), vec!["clone", &scp_url, "c2"]),
        (clone_dir.path(), vec!["clone", &scp_at_url, "c3"]),
        (repo.path(), vec!["fetch", "http"]),
        (repo.path(), vec!["fetch", "scp"]),
        (repo.path(), vec!["fetch", "scp_at"]),
        (repo.path(), vec!["push", "http", "main"]),
        (repo.path(), vec!["push", "scp", "main"]),
        (repo.path(), vec!["push", "scp_at", "main"]),
    ] {
        let out = run(cwd, &args);
        assert!(
            !out.status.success(),
            "Expected failure for {:?}, stdout={}, stderr={}",
            args,
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert!(
            stderr.contains("AIRGAP"),
            "Expected AIRGAP denial for {:?}, got: {}",
            args,
            stderr
        );
    }

    stop.store(true, Ordering::SeqCst);
    handle.join().unwrap();

    assert_eq!(hits.load(Ordering::SeqCst), 0, "Zero TCP hits expected");
    assert!(!trap_log.exists(), "Zero ssh/git subprocesses expected");
}

#[test]
fn test_cli_audit_verify_detects_tamper_delete_reorder_and_legacy() {
    let home = TempDir::new().unwrap();
    let repo = TempDir::new().unwrap();
    init_repo(repo.path());
    fs::create_dir_all(home.path().join(".lit")).unwrap();

    let run = |args: &[&str]| {
        std::process::Command::new(env!("CARGO_BIN_EXE_lit"))
            .args(args)
            .current_dir(repo.path())
            .env("HOME", home.path())
            .env("USERPROFILE", home.path())
            .env("LIT_OUTPUT", "json")
            .output()
            .unwrap()
    };

    // 1. Missing log is distinctly reported and valid.
    let missing = run(&["audit", "verify"]);
    assert!(missing.status.success(), "{:?}", missing.stderr);
    let missing_json: serde_json::Value = serde_json::from_slice(&missing.stdout).unwrap();
    assert_eq!(missing_json["log_state"], "missing");
    assert_eq!(missing_json["valid"], true);

    // 2. Write a legacy unsigned airgap_audit.log and confirm boundary reporting.
    fs::write(
        home.path().join(".lit/airgap_audit.log"),
        "2026-01-01T00:00:00Z | AIRGAP TRANSPORT | FileProtocol | /tmp/old\n",
    )
    .unwrap();
    let with_legacy = run(&["audit", "verify"]);
    assert!(with_legacy.status.success());
    let legacy_json: serde_json::Value = serde_json::from_slice(&with_legacy.stdout).unwrap();
    assert_eq!(legacy_json["legacy_unsigned"]["entries"], 1);

    // 3. Empty log is distinctly reported.
    let log_path = home.path().join(".lit/audit.log");
    let key_path = home.path().join(".lit/audit.key");
    fs::write(&log_path, "").unwrap();
    let empty = run(&["audit", "verify"]);
    assert!(empty.status.success());
    let empty_json: serde_json::Value = serde_json::from_slice(&empty.stdout).unwrap();
    assert_eq!(empty_json["log_state"], "empty");

    // 4. Populate 3 chained entries and verify.
    let audit = lit::network::audit::AuditLog::with_key_path(&log_path, &key_path).unwrap();
    audit
        .log_structured("TEST", "first", Some("lit://192.168.1.1/a"))
        .unwrap();
    audit
        .log_structured("TEST", "second", Some("lit://192.168.1.1/b"))
        .unwrap();
    audit
        .log_structured("TEST", "third", Some("lit://192.168.1.1/c"))
        .unwrap();

    let ok = run(&["audit", "verify"]);
    assert!(
        ok.status.success(),
        "{}",
        String::from_utf8_lossy(&ok.stdout)
    );
    let ok_json: serde_json::Value = serde_json::from_slice(&ok.stdout).unwrap();
    assert_eq!(ok_json["log_state"], "present");
    assert_eq!(ok_json["valid"], true);
    assert_eq!(ok_json["valid_entries"], 3);

    // `lit verify --audit` succeeds and includes the audit_log check.
    let verify_ok = run(&["verify", "--audit"]);
    assert!(verify_ok.status.success());
    let verify_json: serde_json::Value = serde_json::from_slice(&verify_ok.stdout).unwrap();
    assert!(verify_json["checks"]
        .as_array()
        .unwrap()
        .iter()
        .any(|c| c["check"] == "audit_log" && c["status"] == "ok"));

    let orig = fs::read_to_string(&log_path).unwrap();
    let lines: Vec<&str> = orig.lines().collect();

    // 5. Tamper.
    fs::write(&log_path, orig.replace("second", "tampered")).unwrap();
    let tamper = run(&["audit", "verify"]);
    assert!(!tamper.status.success());
    let tamper_json: serde_json::Value = serde_json::from_slice(&tamper.stdout).unwrap();
    assert_eq!(tamper_json["valid"], false);

    // 6. Deletion (middle line).
    fs::write(&log_path, format!("{}\n{}\n", lines[0], lines[2])).unwrap();
    let del = run(&["audit", "verify"]);
    assert!(!del.status.success());
    let del_json: serde_json::Value = serde_json::from_slice(&del.stdout).unwrap();
    assert_eq!(del_json["valid"], false);

    // 7. Reordering.
    fs::write(
        &log_path,
        format!("{}\n{}\n{}\n", lines[0], lines[2], lines[1]),
    )
    .unwrap();
    let reorder = run(&["audit", "verify"]);
    assert!(!reorder.status.success());
    let reorder_json: serde_json::Value = serde_json::from_slice(&reorder.stdout).unwrap();
    assert_eq!(reorder_json["valid"], false);

    // `lit verify --audit` reports audit failure.
    let verify_bad = run(&["verify", "--audit"]);
    let verify_bad_json: serde_json::Value = serde_json::from_slice(&verify_bad.stdout).unwrap();
    assert_eq!(verify_bad_json["valid"], false);
    assert!(verify_bad_json["checks"]
        .as_array()
        .unwrap()
        .iter()
        .any(|c| c["check"] == "audit_log" && c["status"] == "error"));

    // 8. Inaccessible path must fail (never report missing/valid).
    let file_blocker = home.path().join("blocker_file");
    fs::write(&file_blocker, "x").unwrap();
    let impossible_log = file_blocker.join("audit.log");
    let inaccessible = run(&["audit", "verify", "--log", impossible_log.to_str().unwrap()]);
    assert!(
        !inaccessible.status.success(),
        "Inaccessible audit path must fail"
    );

    // 9. Custom airgap audit_log_path must be verified by default `lit audit verify`.
    let custom_home = TempDir::new().unwrap();
    fs::create_dir_all(custom_home.path().join(".lit")).unwrap();
    let custom_log = custom_home.path().join("custom-airgap.log");
    let custom_key = custom_home.path().join(".lit/audit.key");
    let custom_audit =
        lit::network::audit::AuditLog::with_key_path(&custom_log, &custom_key).unwrap();
    custom_audit.log("TEST", "custom ok").unwrap();
    let escaped_path = toml::Value::String(custom_log.display().to_string()).to_string();
    fs::write(
        custom_home.path().join(".lit/airgap.toml"),
        format!("enabled = false\naudit_log = true\naudit_log_path = {escaped_path}\n"),
    )
    .unwrap();
    // Confirm valid verification points at the custom log BEFORE tampering.
    let custom_ok = std::process::Command::new(env!("CARGO_BIN_EXE_lit"))
        .args(["audit", "verify"])
        .current_dir(repo.path())
        .env("HOME", custom_home.path())
        .env("USERPROFILE", custom_home.path())
        .env("LIT_OUTPUT", "json")
        .output()
        .unwrap();
    assert!(
        custom_ok.status.success(),
        "Expected valid custom audit verify: {}",
        String::from_utf8_lossy(&custom_ok.stderr)
    );
    let custom_ok_json: serde_json::Value = serde_json::from_slice(&custom_ok.stdout).unwrap();
    assert_eq!(custom_ok_json["valid"], true);
    assert_eq!(
        custom_ok_json["log_path"].as_str().unwrap(),
        custom_log.display().to_string()
    );
    // Tamper with custom log; default `lit audit verify` must inspect it and fail.
    fs::write(
        &custom_log,
        fs::read_to_string(&custom_log)
            .unwrap()
            .replace("custom ok", "custom tampered"),
    )
    .unwrap();
    let custom_verify = std::process::Command::new(env!("CARGO_BIN_EXE_lit"))
        .args(["audit", "verify"])
        .current_dir(repo.path())
        .env("HOME", custom_home.path())
        .env("USERPROFILE", custom_home.path())
        .env("LIT_OUTPUT", "json")
        .output()
        .unwrap();
    assert!(
        !custom_verify.status.success(),
        "Default audit verify must catch tampering in custom configured airgap audit_log_path"
    );
    let custom_bad_json: serde_json::Value = serde_json::from_slice(&custom_verify.stdout).unwrap();
    assert_eq!(custom_bad_json["valid"], false);
    assert_eq!(
        custom_bad_json["log_path"].as_str().unwrap(),
        custom_log.display().to_string()
    );

    // 10. Existing default history alongside a custom airgap path must fail closed (H-B).
    let default_log_in_custom_home = custom_home.path().join(".lit/audit.log");
    let def_audit =
        lit::network::audit::AuditLog::with_key_path(&default_log_in_custom_home, &custom_key)
            .unwrap();
    def_audit.log("TEST", "pre-fix history").unwrap();
    let ambiguous = std::process::Command::new(env!("CARGO_BIN_EXE_lit"))
        .args(["audit", "verify"])
        .current_dir(repo.path())
        .env("HOME", custom_home.path())
        .env("USERPROFILE", custom_home.path())
        .env("LIT_OUTPUT", "json")
        .output()
        .unwrap();
    assert!(
        !ambiguous.status.success(),
        "Ambiguous default + custom audit history must fail closed"
    );
    assert!(
        String::from_utf8_lossy(&ambiguous.stderr).contains("Ambiguous audit history"),
        "Expected ambiguous history error, got: {}",
        String::from_utf8_lossy(&ambiguous.stderr)
    );
}
