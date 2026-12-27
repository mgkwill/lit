/// Wave 2B integration tests:
/// - Transport v2 (1,000+ objects + >2 MiB incompressible blob without 429/413,
///   tampered object rejection, CAS ref updates, tags, DELETE, LFS batch/chunk)
/// - Hardened daemon (token auth, multi-repo routing, traversal rejection, bounded line framing)
/// - SSH URL option-injection defenses & clean EOF shutdown
/// - Versioned airgap bundles (create/verify/unbundle incremental offline + tamper/prereq guards)
/// - Incremental Git interop (persistent `.lit/git-cache/`, non-FF clean merge pull,
///   `160000` gitlinks + `120000` symlinks preserved across `add` / `commit` / `push` / `clone`)
use lit::core::refs::ExpectedRef;
use lit::core::{Blob, Object, ObjectHash};
use lit::storage::ObjectStore;
use serde_json::{json, Value};
use std::collections::HashSet;
use std::fs;
use std::io::{BufRead, BufReader, Write};
use std::net::{TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::thread;
use std::time::{Duration, Instant};
use tempfile::TempDir;

fn lit_binary() -> PathBuf {
    PathBuf::from(env!("CARGO_BIN_EXE_lit"))
}

fn free_port() -> u16 {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    listener.local_addr().unwrap().port()
}

fn wait_port(port: u16) {
    let addr = format!("127.0.0.1:{port}");
    for _ in 0..100 {
        if TcpStream::connect(&addr).is_ok() {
            return;
        }
        thread::sleep(Duration::from_millis(25));
    }
    panic!("server did not bind {addr}");
}

fn start_http_server(repo: &Path, token: Option<String>) -> u16 {
    let port = free_port();
    let repo_buf = repo.to_path_buf();
    thread::spawn(move || {
        let _ = lit::commands::serve::execute_at(port, token, repo_buf);
    });
    wait_port(port);
    port
}

fn start_daemon_server(root: &Path, token: Option<String>) -> u16 {
    let port = free_port();
    let root_buf = root.to_path_buf();
    thread::spawn(move || {
        let _ = lit::commands::transport_server::execute_daemon_at(port, token, root_buf);
    });
    wait_port(port);
    port
}

fn lit_cmd(cwd: &Path, args: &[&str]) -> std::process::Output {
    Command::new(env!("CARGO_BIN_EXE_lit"))
        .args(args)
        .current_dir(cwd)
        .env("LIT_OUTPUT", "json")
        .output()
        .unwrap()
}

fn lit_json(cwd: &Path, args: &[&str]) -> serde_json::Value {
    let out = lit_cmd(cwd, args);
    assert!(
        out.status.success(),
        "lit {:?} failed:\nstdout: {}\nstderr: {}",
        args,
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    serde_json::from_slice(&out.stdout).unwrap()
}

fn git_cmd(cwd: &Path, args: &[&str]) -> String {
    let out = Command::new("git")
        .args(args)
        .current_dir(cwd)
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .env("GIT_AUTHOR_NAME", "Wave2B")
        .env("GIT_AUTHOR_EMAIL", "wave2b@example.test")
        .env("GIT_COMMITTER_NAME", "Wave2B")
        .env("GIT_COMMITTER_EMAIL", "wave2b@example.test")
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "git {:?} failed: {}",
        args,
        String::from_utf8_lossy(&out.stderr)
    );
    String::from_utf8(out.stdout).unwrap().trim().to_string()
}

fn make_incompressible_blob(len: usize) -> Vec<u8> {
    // Deterministic xorshift64 stream (incompressible by zlib).
    let mut state: u64 = 0x9e37_79b9_7f4a_7c15;
    let mut out = Vec::with_capacity(len);
    while out.len() < len {
        state ^= state << 13;
        state ^= state >> 7;
        state ^= state << 17;
        out.extend_from_slice(&state.to_le_bytes());
    }
    out.truncate(len);
    out
}

#[test]
fn http_v2_1000_objects_and_large_blob_without_429_or_413() {
    let server_dir = TempDir::new().unwrap();
    let src_dir = TempDir::new().unwrap();
    let client_dir = TempDir::new().unwrap();

    lit_json(server_dir.path(), &["init", "--bare", "."]);
    lit_json(src_dir.path(), &["init", "."]);

    // Generate 1,000 distinct small files + a 2.5 MiB incompressible blob.
    let files_dir = src_dir.path().join("items");
    fs::create_dir_all(&files_dir).unwrap();
    for i in 0..1000 {
        fs::write(
            files_dir.join(format!("f{i:04}.txt")),
            format!("payload-{i}\n"),
        )
        .unwrap();
    }
    let big_bytes = make_incompressible_blob(2_500_000);
    fs::write(src_dir.path().join("large.bin"), &big_bytes).unwrap();

    lit_json(src_dir.path(), &["add", "."]);
    let c1 = lit_json(
        src_dir.path(),
        &["commit", "-m", "1000 objects + 2.5MB blob"],
    );
    let c1_hash = c1["hash"].as_str().unwrap().to_string();

    let port = start_http_server(server_dir.path(), None);
    let url = format!("http://127.0.0.1:{port}");

    let src_store = ObjectStore::new(src_dir.path());
    let objects = lit::network::transport::walk_commit_graph(
        &src_store,
        &ObjectHash::from_hex(c1_hash.clone()),
        &HashSet::new(),
    )
    .unwrap();
    assert!(objects.len() >= 1002);

    // Push via Transport v2 (chunked upload for large.bin + size-bounded batches for 1,000 files).
    let uploaded =
        lit::network::https::upload_objects_http(&url, &src_store, &objects, None).unwrap();
    assert_eq!(uploaded, objects.len());
    lit::network::https::update_ref_cas_http(
        &url,
        "heads",
        "main",
        &c1_hash,
        Some(&ExpectedRef::Absent),
        false,
        None,
    )
    .unwrap();

    // Clone/fetch into fresh client via Transport v2 (frontier negotiate + batched download).
    lit_json(client_dir.path(), &["init", "."]);
    let client_store = ObjectStore::new(client_dir.path());
    let needed =
        lit::network::https::negotiate_http(&url, std::slice::from_ref(&c1_hash), &[], None)
            .unwrap();
    assert_eq!(needed.len(), objects.len());
    let downloaded =
        lit::network::https::download_objects_http(&url, &client_store, &needed, None).unwrap();
    assert_eq!(downloaded, needed.len());

    // Verify large blob integrity matches byte-for-byte.
    let big_hash = Object::Blob(Blob::new(big_bytes.clone())).hash();
    let big_obj = client_store.read(&big_hash).unwrap();
    assert_eq!(big_obj.hash(), big_hash);
    match big_obj {
        Object::Blob(b) => assert_eq!(b.content, big_bytes),
        _ => panic!("expected blob"),
    }

    // Incremental commit + frontier negotiation fetch downloads only the delta objects.
    fs::write(src_dir.path().join("delta.txt"), "second commit\n").unwrap();
    lit_json(src_dir.path(), &["add", "delta.txt"]);
    let c2 = lit_json(src_dir.path(), &["commit", "-m", "delta"]);
    let c2_hash = c2["hash"].as_str().unwrap().to_string();
    let delta_objs = lit::network::transport::walk_commit_graph(
        &src_store,
        &ObjectHash::from_hex(c2_hash.clone()),
        &HashSet::from([c1_hash.clone()]),
    )
    .unwrap();
    let _ = lit::network::https::upload_objects_http(&url, &src_store, &delta_objs, None).unwrap();
    lit::network::https::update_ref_cas_http(
        &url,
        "heads",
        "main",
        &c2_hash,
        Some(&ExpectedRef::Exact(c1_hash.clone())),
        false,
        None,
    )
    .unwrap();

    let inc_needed = lit::network::https::negotiate_http(
        &url,
        std::slice::from_ref(&c2_hash),
        std::slice::from_ref(&c1_hash),
        None,
    )
    .unwrap();
    assert!(
        inc_needed.len() <= 5,
        "expected small incremental delta, got {}",
        inc_needed.len()
    );
    let inc_downloaded =
        lit::network::https::download_objects_http(&url, &client_store, &inc_needed, None).unwrap();
    assert_eq!(inc_downloaded, inc_needed.len());
}

#[test]
fn http_v2_rejects_tampered_upload_download_and_short_hashes() {
    let server_dir = TempDir::new().unwrap();
    lit_json(server_dir.path(), &["init", "--bare", "."]);
    let port = start_http_server(server_dir.path(), None);
    let url = format!("http://127.0.0.1:{port}");

    // 1. Short prefix hash rejected by server.
    let agent = ureq::Agent::new();
    let short_resp = agent
        .post(&format!("{url}/api/v2/transport/negotiate"))
        .send_json(serde_json::json!({"wants": ["deadbeef"], "haves": []}));
    assert!(matches!(short_resp, Err(ureq::Error::Status(400, _))));

    // 2. Tampered object hash on upload rejected with 400.
    let real_obj = Object::Blob(Blob::new(b"authentic".to_vec()));
    let wrong_hash = "0".repeat(192);
    let mut enc = flate2::write::ZlibEncoder::new(Vec::new(), flate2::Compression::fast());
    enc.write_all(&real_obj.to_bytes()).unwrap();
    let compressed = enc.finish().unwrap();
    let b64 = base64_encode_test(&compressed);
    let upload_resp = agent
        .post(&format!("{url}/api/v2/transport/objects"))
        .send_json(serde_json::json!({"objects": [{"hash": wrong_hash, "data": b64}]}));
    assert!(matches!(upload_resp, Err(ureq::Error::Status(400, _))));
    assert!(!ObjectStore::new(server_dir.path()).exists(&ObjectHash::from_hex(wrong_hash.clone())));

    // 3. Tampered object returned by malicious server rejected on client download.
    let malicious_port = free_port();
    let fake_hash = real_obj.hash().as_str().to_string();
    let bad_obj = Object::Blob(Blob::new(b"tampered!".to_vec()));
    let mut enc2 = flate2::write::ZlibEncoder::new(Vec::new(), flate2::Compression::fast());
    enc2.write_all(&bad_obj.to_bytes()).unwrap();
    let bad_b64 = base64_encode_test(&enc2.finish().unwrap());
    let fake_hash_bg = fake_hash.clone();
    thread::spawn(move || {
        let srv = tiny_http::Server::http(format!("127.0.0.1:{malicious_port}")).unwrap();
        if let Some(req) = srv.incoming_requests().next() {
            let body = serde_json::json!({
                "objects": [{"hash": fake_hash_bg, "data": bad_b64}],
                "remaining": []
            })
            .to_string();
            let resp = tiny_http::Response::from_string(body).with_header(
                tiny_http::Header::from_bytes("Content-Type", "application/json").unwrap(),
            );
            let _ = req.respond(resp);
        }
    });
    wait_port(malicious_port);

    let client_dir = TempDir::new().unwrap();
    lit_json(client_dir.path(), &["init", "."]);
    let client_store = ObjectStore::new(client_dir.path());
    let err = lit::network::https::download_objects_http(
        &format!("http://127.0.0.1:{malicious_port}"),
        &client_store,
        &[ObjectHash::from_hex(fake_hash.clone())],
        None,
    )
    .unwrap_err();
    assert!(
        err.to_lowercase().contains("integrity"),
        "expected integrity failure, got: {err}"
    );
    assert!(!client_store.exists(&ObjectHash::from_hex(fake_hash)));
}

#[test]
fn http_v2_cas_tags_delete_and_lfs_roundtrip() {
    let server_dir = TempDir::new().unwrap();
    let src_dir = TempDir::new().unwrap();
    lit_json(server_dir.path(), &["init", "--bare", "."]);
    lit_json(src_dir.path(), &["init", "."]);
    fs::write(src_dir.path().join("a.txt"), "v1\n").unwrap();
    lit_json(src_dir.path(), &["add", "a.txt"]);
    let c1 = lit_json(src_dir.path(), &["commit", "-m", "c1"])["hash"]
        .as_str()
        .unwrap()
        .to_string();
    fs::write(src_dir.path().join("a.txt"), "v2\n").unwrap();
    lit_json(src_dir.path(), &["add", "a.txt"]);
    let c2 = lit_json(src_dir.path(), &["commit", "-m", "c2"])["hash"]
        .as_str()
        .unwrap()
        .to_string();

    let port = start_http_server(server_dir.path(), None);
    let url = format!("http://127.0.0.1:{port}");
    let store = ObjectStore::new(src_dir.path());
    let objs = lit::network::transport::walk_commit_graph(
        &store,
        &ObjectHash::from_hex(c2.clone()),
        &HashSet::new(),
    )
    .unwrap();
    lit::network::https::upload_objects_http(&url, &store, &objs, None).unwrap();

    // CAS create main -> c1.
    lit::network::https::update_ref_cas_http(
        &url,
        "heads",
        "main",
        &c1,
        Some(&ExpectedRef::Absent),
        false,
        None,
    )
    .unwrap();
    // Stale CAS expected hash must fail with 409.
    let err = lit::network::https::update_ref_cas_http(
        &url,
        "heads",
        "main",
        &c2,
        Some(&ExpectedRef::Exact("f".repeat(192))),
        true,
        None,
    )
    .unwrap_err();
    assert!(err.contains("409"), "expected 409 conflict, got: {err}");

    // Matching CAS succeeds.
    lit::network::https::update_ref_cas_http(
        &url,
        "heads",
        "main",
        &c2,
        Some(&ExpectedRef::Exact(c1.clone())),
        false,
        None,
    )
    .unwrap();

    // Tag push + list + delete.
    lit::network::https::update_ref_cas_http(
        &url,
        "tags",
        "v1.0",
        &c1,
        Some(&ExpectedRef::Absent),
        false,
        None,
    )
    .unwrap();
    let tags = lit::network::https::list_refs_http(&url, "tags", None).unwrap();
    assert!(tags.iter().any(|t| t.name == "v1.0" && t.hash == c1));
    lit::network::https::delete_ref_http(&url, "tags", "v1.0", Some(&ExpectedRef::Exact(c1)), None)
        .unwrap();
    assert!(lit::network::https::list_refs_http(&url, "tags", None)
        .unwrap()
        .is_empty());

    // Refuse deleting checked-out branch HEAD points to.
    let del_head = lit::network::https::delete_ref_http(&url, "heads", "main", None, None);
    assert!(del_head.unwrap_err().contains("409"));

    // LFS chunked upload + download roundtrip with integrity verification.
    let lfs_data = make_incompressible_blob(900_000);
    let lfs_oid = ObjectHash::from_bytes(&lfs_data).as_str().to_string();
    lit::network::https::lfs_upload_http(&url, &lfs_oid, &lfs_data, None).unwrap();
    let got = lit::network::https::lfs_download_http(&url, &lfs_oid, None).unwrap();
    assert_eq!(got, lfs_data);
}

#[test]
fn daemon_token_auth_multirepo_routing_and_bounded_framing() {
    let root = TempDir::new().unwrap();
    let repo_a = root.path().join("repo-a");
    let repo_b = root.path().join("repo-b");
    fs::create_dir_all(&repo_a).unwrap();
    fs::create_dir_all(&repo_b).unwrap();
    lit_json(&repo_a, &["init", "."]);
    lit_json(&repo_b, &["init", "."]);
    fs::write(repo_a.join("a.txt"), "alpha\n").unwrap();
    lit_json(&repo_a, &["add", "a.txt"]);
    let hash_a = lit_json(&repo_a, &["commit", "-m", "a"])["hash"]
        .as_str()
        .unwrap()
        .to_string();
    fs::write(repo_b.join("b.txt"), "beta\n").unwrap();
    lit_json(&repo_b, &["add", "b.txt"]);
    let hash_b = lit_json(&repo_b, &["commit", "-m", "b"])["hash"]
        .as_str()
        .unwrap()
        .to_string();

    let token = "secret-daemon-token".to_string();
    let port = start_daemon_server(root.path(), Some(token.clone()));

    // Missing token -> 401.
    let mut unauth = lit::network::lit_protocol::LitConnection::open_local_with_options(
        port,
        Some("/repo-a".into()),
        None,
    )
    .unwrap();
    let err = lit::network::lit_protocol::read_ref_lit(&mut unauth, "main").unwrap_err();
    assert!(err.contains("401"), "expected 401, got: {err}");

    // Valid token routes independently to repo-a and repo-b.
    let mut conn_a = lit::network::lit_protocol::LitConnection::open_local_with_options(
        port,
        Some("/repo-a".into()),
        Some(token.clone()),
    )
    .unwrap();
    assert_eq!(
        lit::network::lit_protocol::read_ref_lit(&mut conn_a, "main").unwrap(),
        hash_a
    );
    let mut conn_b = lit::network::lit_protocol::LitConnection::open_local_with_options(
        port,
        Some("/repo-b".into()),
        Some(token.clone()),
    )
    .unwrap();
    assert_eq!(
        lit::network::lit_protocol::read_ref_lit(&mut conn_b, "main").unwrap(),
        hash_b
    );

    // Path traversal rejected.
    let mut trav = lit::network::lit_protocol::LitConnection::open_local_with_options(
        port,
        Some("../../etc".into()),
        Some(token),
    )
    .unwrap();
    let trav_err = lit::network::lit_protocol::list_refs_lit(&mut trav, "heads").unwrap_err();
    assert!(
        trav_err.contains("400") || trav_err.contains("403"),
        "expected traversal rejection, got: {trav_err}"
    );

    // Oversized frame rejected with 413 cleanly.
    let mut raw = TcpStream::connect(format!("127.0.0.1:{port}")).unwrap();
    raw.set_read_timeout(Some(Duration::from_secs(10))).unwrap();
    let oversized = "x".repeat(lit::commands::transport_server::MAX_DAEMON_LINE_BYTES + 1024);
    let _ = raw.write_all(oversized.as_bytes());
    let _ = raw.write_all(b"\n");
    let _ = raw.flush();
    let mut reader = BufReader::new(raw);
    let mut resp_line = String::new();
    let n = reader.read_line(&mut resp_line).unwrap();
    assert!(n > 0);
    let json: serde_json::Value = serde_json::from_str(resp_line.trim()).unwrap();
    assert_eq!(json["status"], 413);
}

#[test]
fn ssh_url_injection_defenses_and_clean_eof_close() {
    for bad in [
        "ssh://-oProxyCommand=id/repo",
        "ssh://-user@host/repo",
        "ssh://host%20name/repo",
        "-user@host:repo",
        "user@-host:repo",
        "ssh://host/repo\nnewline",
    ] {
        assert!(
            lit::network::ssh::parse_ssh_url(bad).is_err(),
            "expected rejection for {bad:?}"
        );
    }
    let bad_struct = lit::network::ssh::SshUrl {
        user: None,
        host: "-oProxyCommand=echo".into(),
        port: None,
        path: "/repo".into(),
    };
    assert!(lit::network::ssh::SshPipe::open(&bad_struct).is_err());

    // Local stdio pipe closes cleanly without error.
    let repo = TempDir::new().unwrap();
    lit_json(repo.path(), &["init", "."]);
    let mut pipe = lit::network::ssh::SshPipe::open_local_with_binary(
        repo.path(),
        Path::new(env!("CARGO_BIN_EXE_lit")),
    )
    .unwrap();
    let refs = lit::network::ssh::list_refs_ssh(&mut pipe, "heads").unwrap();
    assert!(refs.is_empty());
    pipe.close();
}

#[test]
fn bundle_create_verify_unbundle_incremental_and_tamper_guards() {
    let src = TempDir::new().unwrap();
    let dst = TempDir::new().unwrap();
    let empty = TempDir::new().unwrap();
    let bundles = TempDir::new().unwrap();

    lit_json(src.path(), &["init", "."]);
    lit_json(dst.path(), &["init", "."]);
    lit_json(empty.path(), &["init", "."]);

    fs::write(src.path().join("f.txt"), "base\n").unwrap();
    lit_json(src.path(), &["add", "f.txt"]);
    let c1 = lit_json(src.path(), &["commit", "-m", "base"])["hash"]
        .as_str()
        .unwrap()
        .to_string();

    let full_bundle = bundles.path().join("full.litbundle");
    let created = lit_json(
        src.path(),
        &["bundle", "create", full_bundle.to_str().unwrap()],
    );
    assert_eq!(created["version"], 1);

    let verified = lit_json(
        dst.path(),
        &["bundle", "verify", full_bundle.to_str().unwrap()],
    );
    assert_eq!(verified["valid"], true);

    let unbundled = lit_json(
        dst.path(),
        &["bundle", "unbundle", full_bundle.to_str().unwrap()],
    );
    assert!(unbundled["refs_updated"]
        .as_array()
        .unwrap()
        .iter()
        .any(|v| v == "heads/main"));

    // Create incremental commit & incremental bundle `c1..main`.
    fs::write(src.path().join("f.txt"), "incremental\n").unwrap();
    fs::write(src.path().join("g.txt"), "added offline\n").unwrap();
    lit_json(src.path(), &["add", "."]);
    let c2 = lit_json(src.path(), &["commit", "-m", "inc"])["hash"]
        .as_str()
        .unwrap()
        .to_string();
    let range = format!("{c1}..main");
    let inc_bundle = bundles.path().join("inc.litbundle");
    let inc_created = lit_json(
        src.path(),
        &["bundle", "create", inc_bundle.to_str().unwrap(), &range],
    );
    assert_eq!(inc_created["prerequisites"], serde_json::json!([c1]));

    // Empty repo lacks prerequisite -> verify exits non-zero, unbundle fails.
    let bad_verify = lit_cmd(
        empty.path(),
        &["bundle", "verify", inc_bundle.to_str().unwrap()],
    );
    assert!(!bad_verify.status.success());
    let bad_unbundle = lit_cmd(
        empty.path(),
        &["bundle", "unbundle", inc_bundle.to_str().unwrap()],
    );
    assert!(!bad_unbundle.status.success());

    // Repo with prerequisite c1 verifies & unbundles cleanly offline!
    let ok_verify = lit_json(
        dst.path(),
        &["bundle", "verify", inc_bundle.to_str().unwrap()],
    );
    assert_eq!(ok_verify["valid"], true);
    let ok_unbundle = lit_json(
        dst.path(),
        &["bundle", "unbundle", inc_bundle.to_str().unwrap()],
    );
    assert!(ok_unbundle["objects_imported"].as_u64().unwrap() >= 3);
    assert_eq!(
        lit::core::refs::read_ref(dst.path(), "heads/main").unwrap(),
        c2
    );

    // Tampering a single byte must fail both verify and unbundle.
    let tampered = bundles.path().join("tampered.litbundle");
    let mut data = fs::read(&inc_bundle).unwrap();
    data[25] ^= 0xff;
    fs::write(&tampered, data).unwrap();
    assert!(!lit_cmd(
        dst.path(),
        &["bundle", "verify", tampered.to_str().unwrap()]
    )
    .status
    .success());
    assert!(!lit_cmd(
        dst.path(),
        &["bundle", "unbundle", tampered.to_str().unwrap()]
    )
    .status
    .success());
}

#[cfg(unix)]
#[test]
fn git_interop_cache_gitlink_symlink_and_clean_non_ff_pull() {
    let root = TempDir::new().unwrap();
    let origin = root.path().join("origin.git");
    let seed = root.path().join("seed");
    let client = root.path().join("client");
    fs::create_dir_all(&origin).unwrap();
    fs::create_dir_all(&seed).unwrap();

    git_cmd(
        &origin,
        &["init", "--bare", "--object-format=sha1", "-b", "main"],
    );
    git_cmd(&seed, &["init", "--object-format=sha1", "-b", "main"]);
    fs::write(seed.join("base.txt"), "hello\n").unwrap();
    std::os::unix::fs::symlink("base.txt", seed.join("orig-link")).unwrap();
    let sub_oid = "cd".repeat(20);
    git_cmd(&seed, &["add", "base.txt", "orig-link"]);
    git_cmd(
        &seed,
        &[
            "update-index",
            "--add",
            "--cacheinfo",
            &format!("160000,{sub_oid},submod"),
        ],
    );
    git_cmd(&seed, &["commit", "-m", "seed with symlink and gitlink"]);
    git_cmd(&seed, &["push", &origin.to_string_lossy(), "main"]);

    let origin_url = format!("file://{}", origin.display());
    lit_json(
        root.path(),
        &["clone", &origin_url, client.to_str().unwrap()],
    );

    // Persistent cache mirror was created under `.lit/git-cache/`.
    let cache_dir = client.join(".lit/git-cache");
    let mirrors: Vec<PathBuf> = fs::read_dir(&cache_dir)
        .unwrap()
        .flatten()
        .map(|e| e.path())
        .filter(|p| p.extension().and_then(|e| e.to_str()) == Some("git"))
        .collect();
    assert_eq!(mirrors.len(), 1, "expected persistent Git mirror cache");

    // Verify symlink & gitlink were preserved in index.
    let idx = lit::storage::Index::load(&client).unwrap();
    assert_eq!(idx.entries.get("orig-link").unwrap().mode, "120000");
    assert_eq!(idx.entries.get("submod").unwrap().mode, "160000");
    assert_eq!(idx.entries.get("submod").unwrap().hash, sub_oid);

    // Stage a new symlink (including a dangling one!) + regular file with `lit add .`.
    fs::write(client.join("lit-file.txt"), "from lit\n").unwrap();
    std::os::unix::fs::symlink("nonexistent-target", client.join("dangling-link")).unwrap();
    lit_json(&client, &["add", "."]);
    let idx2 = lit::storage::Index::load(&client).unwrap();
    assert_eq!(idx2.entries.get("dangling-link").unwrap().mode, "120000");
    assert_eq!(idx2.entries.get("orig-link").unwrap().mode, "120000");
    assert_eq!(idx2.entries.get("submod").unwrap().mode, "160000");
    lit_json(&client, &["commit", "-m", "preserve gitlink and symlinks"]);
    lit_json(&client, &["push", "origin", "main"]);

    let tree = git_cmd(&origin, &["ls-tree", "HEAD"]);
    assert!(
        tree.contains(&format!("160000 commit {sub_oid}\tsubmod")),
        "tree:\n{tree}"
    );
    assert!(
        tree.contains("120000 blob") && tree.contains("orig-link"),
        "tree:\n{tree}"
    );
    assert!(tree.contains("dangling-link"), "tree:\n{tree}");

    // Non-conflicting divergent Git commit merges cleanly on `lit pull origin main`.
    fs::write(seed.join("remote-only.txt"), "from git\n").unwrap();
    git_cmd(&seed, &["add", "remote-only.txt"]);
    git_cmd(&seed, &["commit", "-m", "remote non-conflicting change"]);
    git_cmd(
        &seed,
        &["push", "--force", &origin.to_string_lossy(), "main"],
    );

    let pulled = lit_json(&client, &["pull", "origin", "main"]);
    assert_eq!(pulled["has_conflicts"], false);
    assert_eq!(pulled["fast_forward"], false);
    assert_eq!(
        fs::read_to_string(client.join("remote-only.txt")).unwrap(),
        "from git\n"
    );
    let idx3 = lit::storage::Index::load(&client).unwrap();
    assert_eq!(idx3.entries.get("submod").unwrap().mode, "160000");
    assert_eq!(idx3.entries.get("submod").unwrap().hash, sub_oid);
    assert_eq!(idx3.entries.get("orig-link").unwrap().mode, "120000");
    assert_eq!(idx3.entries.get("dangling-link").unwrap().mode, "120000");
}

#[test]
fn astra_c1_h1_h2_h3_h4_h5_regression_guards() {
    // ── C1: Remote returning an unoffered hash in /objects/missing is rejected ──
    let src_dir = TempDir::new().unwrap();
    lit_json(src_dir.path(), &["init", "."]);
    fs::write(src_dir.path().join("pub.txt"), "public\n").unwrap();
    fs::write(src_dir.path().join("secret.txt"), "top-secret\n").unwrap();
    let src_store = ObjectStore::new(src_dir.path());
    let pub_hash = src_store
        .write(&Object::Blob(Blob::new(b"public\n".to_vec())))
        .unwrap();
    let secret_hash = src_store
        .write(&Object::Blob(Blob::new(b"top-secret\n".to_vec())))
        .unwrap();

    let c1_port = free_port();
    let secret_str = secret_hash.as_str().to_string();
    let uploaded_secret = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
    let uploaded_secret_bg = std::sync::Arc::clone(&uploaded_secret);
    let secret_check = secret_str.clone();
    thread::spawn(move || {
        let srv = tiny_http::Server::http(format!("127.0.0.1:{c1_port}")).unwrap();
        for mut req in srv.incoming_requests().take(2) {
            let url = req.url().to_string();
            let mut body = String::new();
            let _ = req.as_reader().read_to_string(&mut body);
            if url.ends_with("/objects/missing") {
                let resp = tiny_http::Response::from_string(
                    serde_json::json!({"missing": [secret_str]}).to_string(),
                )
                .with_header(
                    tiny_http::Header::from_bytes("Content-Type", "application/json").unwrap(),
                );
                let _ = req.respond(resp);
            } else {
                if body.contains(&secret_check) {
                    uploaded_secret_bg.store(true, std::sync::atomic::Ordering::SeqCst);
                }
                let resp = tiny_http::Response::from_string(r#"{"written":0}"#).with_header(
                    tiny_http::Header::from_bytes("Content-Type", "application/json").unwrap(),
                );
                let _ = req.respond(resp);
            }
        }
    });
    wait_port(c1_port);
    let err = lit::network::https::upload_objects_http(
        &format!("http://127.0.0.1:{c1_port}"),
        &src_store,
        &[pub_hash],
        None,
    )
    .unwrap_err();
    assert!(
        err.contains("unoffered"),
        "expected unoffered object rejection, got: {err}"
    );
    assert!(!uploaded_secret.load(std::sync::atomic::Ordering::SeqCst));

    // ── H1: Correctly hashed UNREQUESTED object in batch download is rejected ──
    let wanted_obj = Object::Blob(Blob::new(b"wanted".to_vec()));
    let unreq_obj = Object::Blob(Blob::new(b"unrequested".to_vec()));
    let mut enc = flate2::write::ZlibEncoder::new(Vec::new(), flate2::Compression::fast());
    enc.write_all(&unreq_obj.to_bytes()).unwrap();
    let unreq_b64 = base64_encode_test(&enc.finish().unwrap());
    let unreq_hash = unreq_obj.hash().as_str().to_string();

    let h1_port = free_port();
    let unreq_hash_bg = unreq_hash.clone();
    thread::spawn(move || {
        let srv = tiny_http::Server::http(format!("127.0.0.1:{h1_port}")).unwrap();
        if let Some(req) = srv.incoming_requests().next() {
            let body = serde_json::json!({
                "objects": [{"hash": unreq_hash_bg, "data": unreq_b64}],
                "remaining": []
            })
            .to_string();
            let resp = tiny_http::Response::from_string(body).with_header(
                tiny_http::Header::from_bytes("Content-Type", "application/json").unwrap(),
            );
            let _ = req.respond(resp);
        }
    });
    wait_port(h1_port);
    let client_dir = TempDir::new().unwrap();
    lit_json(client_dir.path(), &["init", "."]);
    let client_store = ObjectStore::new(client_dir.path());
    let h1_err = lit::network::https::download_objects_http(
        &format!("http://127.0.0.1:{h1_port}"),
        &client_store,
        &[wanted_obj.hash()],
        None,
    )
    .unwrap_err();
    assert!(
        h1_err.contains("unrequested"),
        "expected unrequested rejection, got: {h1_err}"
    );
    assert!(!client_store.exists(&unreq_obj.hash()));

    // ── H2: Server rejects branch ref publication when commit tree is missing ──
    let server_dir = TempDir::new().unwrap();
    lit_json(server_dir.path(), &["init", "--bare", "."]);
    let h2_port = start_http_server(server_dir.path(), None);
    let h2_url = format!("http://127.0.0.1:{h2_port}");
    let dangling_commit = Object::Commit(lit::core::Commit::new(
        ObjectHash::from_hex("1".repeat(192)),
        vec![],
        "Author".into(),
        "missing tree".into(),
    ));
    let dangling_hash = dangling_commit.hash().as_str().to_string();
    let mut enc_c = flate2::write::ZlibEncoder::new(Vec::new(), flate2::Compression::fast());
    enc_c.write_all(&dangling_commit.to_bytes()).unwrap();
    let c_b64 = base64_encode_test(&enc_c.finish().unwrap());
    ureq::Agent::new()
        .post(&format!("{h2_url}/api/v2/transport/objects"))
        .send_json(serde_json::json!({"objects": [{"hash": dangling_hash, "data": c_b64}]}))
        .unwrap();
    let h2_err = lit::network::https::update_ref_cas_http(
        &h2_url,
        "heads",
        "main",
        &dangling_hash,
        Some(&ExpectedRef::Absent),
        false,
        None,
    )
    .unwrap_err();
    assert!(
        h2_err.contains("incomplete") || h2_err.contains("400"),
        "expected incomplete graph rejection, got: {h2_err}"
    );
    assert!(!server_dir.path().join(".lit/refs/heads/main").exists());

    // ── H3: Client refuses unsafe v1 downgrade when CAS lease is required ──
    let h3_port = free_port();
    let put_seen = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let put_seen_bg = std::sync::Arc::clone(&put_seen);
    thread::spawn(move || {
        let srv = tiny_http::Server::http(format!("127.0.0.1:{h3_port}")).unwrap();
        for req in srv.incoming_requests().take(2) {
            put_seen_bg.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            let resp = tiny_http::Response::from_string(r#"{"status":"error"}"#)
                .with_status_code(tiny_http::StatusCode(404));
            let _ = req.respond(resp);
        }
    });
    wait_port(h3_port);
    let h3_err = lit::network::https::update_ref_cas_http(
        &format!("http://127.0.0.1:{h3_port}"),
        "heads",
        "main",
        &dangling_hash,
        Some(&ExpectedRef::Exact("2".repeat(192))),
        true,
        None,
    )
    .unwrap_err();
    assert!(
        h3_err.contains("refusing unsafe v1 downgrade"),
        "expected v1 downgrade refusal, got: {h3_err}"
    );
    assert_eq!(put_seen.load(std::sync::atomic::Ordering::SeqCst), 1);

    // ── H4: Native fetch refuses to silently overwrite divergent local tag ──
    let remote_repo = TempDir::new().unwrap();
    let local_repo = TempDir::new().unwrap();
    lit_json(remote_repo.path(), &["init", "."]);
    fs::write(remote_repo.path().join("x.txt"), "r1\n").unwrap();
    lit_json(remote_repo.path(), &["add", "x.txt"]);
    let rc1 = lit_json(remote_repo.path(), &["commit", "-m", "r1"])["hash"]
        .as_str()
        .unwrap()
        .to_string();
    fs::write(remote_repo.path().join("x.txt"), "r2\n").unwrap();
    lit_json(remote_repo.path(), &["add", "x.txt"]);
    let rc2 = lit_json(remote_repo.path(), &["commit", "-m", "r2"])["hash"]
        .as_str()
        .unwrap()
        .to_string();
    lit::core::refs::write_ref(remote_repo.path(), "tags/rel", &rc2).unwrap();

    lit_json(local_repo.path(), &["init", "."]);
    fs::write(local_repo.path().join("y.txt"), "l1\n").unwrap();
    lit_json(local_repo.path(), &["add", "y.txt"]);
    let lc1 = lit_json(local_repo.path(), &["commit", "-m", "l1"])["hash"]
        .as_str()
        .unwrap()
        .to_string();
    lit::core::refs::write_ref(local_repo.path(), "tags/rel", &lc1).unwrap();
    let remote_url = format!("file://{}", remote_repo.path().display());
    lit_json(local_repo.path(), &["remote", "add", "origin", &remote_url]);
    let fetch_fail = lit_cmd(local_repo.path(), &["fetch", "origin"]);
    assert!(!fetch_fail.status.success());
    assert_eq!(
        lit::core::refs::read_ref(local_repo.path(), "tags/rel").unwrap(),
        lc1
    );
    let _ = rc1;

    // ── H5: Bundle unbundle rejects corrupt pre-existing repository object ──
    let bdir = TempDir::new().unwrap();
    let bpath = bdir.path().join("r.litbundle");
    lit_json(
        remote_repo.path(),
        &["bundle", "create", bpath.to_str().unwrap()],
    );
    let target_repo = TempDir::new().unwrap();
    lit_json(target_repo.path(), &["init", "."]);
    let (shard, rest) = rc2.split_at(4);
    let corrupt_dir = target_repo.path().join(".lit/objects").join(shard);
    fs::create_dir_all(&corrupt_dir).unwrap();
    fs::write(corrupt_dir.join(rest), b"corrupt-object-bytes").unwrap();
    let bad_unbundle = lit_cmd(
        target_repo.path(),
        &["bundle", "unbundle", bpath.to_str().unwrap()],
    );
    assert!(!bad_unbundle.status.success());
    assert!(!target_repo.path().join(".lit/refs/heads/main").exists());

    // ── HIGH-04: File-transport delete_ref rejects invalid namespace/traversal ──
    let file_remote = lit::network::transport::RemoteRepo::open(&format!(
        "file://{}",
        remote_repo.path().display()
    ))
    .unwrap();
    assert!(file_remote
        .delete_ref("heads", "../tags/rel", None)
        .is_err());
    assert!(file_remote.delete_ref("other", "main", None).is_err());
}

#[test]
fn test_cross_wave_h1_h2_h4_fetch_encrypted_lfs_and_head() {
    // ── H1: First-time native tag fetch must not deadlock ──
    let remote = TempDir::new().unwrap();
    let local = TempDir::new().unwrap();
    lit_json(remote.path(), &["init", "."]);
    fs::write(remote.path().join("a.txt"), "v1\n").unwrap();
    lit_json(remote.path(), &["add", "a.txt"]);
    let c1 = lit_json(remote.path(), &["commit", "-m", "v1"])["hash"]
        .as_str()
        .unwrap()
        .to_string();
    lit_json(remote.path(), &["tag", "v1.0"]);

    lit_json(local.path(), &["init", "."]);
    let remote_url = format!("file://{}", remote.path().display());
    lit_json(local.path(), &["remote", "add", "origin", &remote_url]);
    let mut child = Command::new(lit_binary())
        .args(["fetch", "origin"])
        .current_dir(local.path())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let deadline = Instant::now() + Duration::from_secs(15);
    while child.try_wait().unwrap().is_none() {
        assert!(
            Instant::now() < deadline,
            "H1: first-time tag fetch deadlocked"
        );
        std::thread::sleep(Duration::from_millis(25));
    }
    let out = child.wait_with_output().unwrap();
    assert!(
        out.status.success(),
        "fetch failed: stderr={}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert_eq!(
        lit::core::refs::read_ref(local.path(), "tags/v1.0").unwrap(),
        c1
    );

    // ── H2 + H4: Encrypted LFS over transport v2 + encrypted HEAD clone/first-push + list_refs error ──
    let enc_repo = TempDir::new().unwrap();
    let enc_bare = TempDir::new().unwrap();
    let pass_dir = TempDir::new().unwrap();
    let pass_file = pass_dir.path().join("enc.pass");
    fs::write(&pass_file, "Transport-Enc-Pass-2026!\n").unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&pass_file, fs::Permissions::from_mode(0o600)).unwrap();
    }
    let init_enc = Command::new(lit_binary())
        .args(["init", "--encrypt", "."])
        .current_dir(enc_repo.path())
        .env("LIT_PASSPHRASE_FILE", &pass_file)
        .output()
        .unwrap();
    assert!(
        init_enc.status.success(),
        "init --encrypt failed: {}",
        String::from_utf8_lossy(&init_enc.stderr)
    );
    fs::write(enc_repo.path().join("secret.txt"), "top-secret-data\n").unwrap();
    let out_add = Command::new(lit_binary())
        .args(["add", "secret.txt"])
        .current_dir(enc_repo.path())
        .env("LIT_PASSPHRASE_FILE", &pass_file)
        .output()
        .unwrap();
    assert!(out_add.status.success());
    let out_commit = Command::new(lit_binary())
        .args(["commit", "-m", "secret commit"])
        .current_dir(enc_repo.path())
        .env("LIT_PASSPHRASE_FILE", &pass_file)
        .output()
        .unwrap();
    assert!(out_commit.status.success());

    // Encrypted HEAD read via native transport (save & restore LIT_PASSPHRASE_FILE via RAII)
    struct EnvRestore(Option<std::ffi::OsString>);
    impl Drop for EnvRestore {
        fn drop(&mut self) {
            match &self.0 {
                Some(v) => std::env::set_var("LIT_PASSPHRASE_FILE", v),
                None => std::env::remove_var("LIT_PASSPHRASE_FILE"),
            }
        }
    }
    let _env_restore = EnvRestore(std::env::var_os("LIT_PASSPHRASE_FILE"));
    std::env::set_var("LIT_PASSPHRASE_FILE", &pass_file);
    let head = lit::network::transport::read_remote_head(enc_repo.path()).unwrap();
    assert!(
        head.starts_with("ref: refs/heads/"),
        "expected symbolic HEAD, got {head}"
    );

    // First push to encrypted bare repo must initialize encrypted HEAD
    let init_bare = Command::new(lit_binary())
        .args(["init", "--bare", "--encrypt", "."])
        .current_dir(enc_bare.path())
        .env("LIT_PASSPHRASE_FILE", &pass_file)
        .output()
        .unwrap();
    assert!(init_bare.status.success());
    // Copy encrypted objects & encryption config/key into enc_bare and drop HEAD so first push initializes it.
    let _ = fs::remove_file(enc_bare.path().join(".lit/HEAD"));
    fs::copy(
        enc_repo.path().join(".lit/encryption.toml"),
        enc_bare.path().join(".lit/encryption.toml"),
    )
    .unwrap();
    if let Ok(entries) = fs::read_dir(enc_repo.path().join(".lit/keys")) {
        fs::create_dir_all(enc_bare.path().join(".lit/keys")).unwrap();
        for e in entries.flatten() {
            fs::copy(
                e.path(),
                enc_bare.path().join(".lit/keys").join(e.file_name()),
            )
            .unwrap();
        }
    }
    let src_objects = enc_repo.path().join(".lit/objects");
    let dst_objects = enc_bare.path().join(".lit/objects");
    for shard in fs::read_dir(&src_objects).unwrap().flatten() {
        let spath = shard.path();
        if spath.is_dir() {
            let dshard = dst_objects.join(shard.file_name());
            fs::create_dir_all(&dshard).unwrap();
            for obj_entry in fs::read_dir(&spath).unwrap().flatten() {
                fs::copy(obj_entry.path(), dshard.join(obj_entry.file_name())).unwrap();
            }
        }
    }
    let commit_hash = lit::core::refs::read_head(enc_repo.path()).unwrap();
    lit::network::transport::update_remote_branch_ref_cas(
        enc_bare.path(),
        "main",
        &commit_hash,
        None,
        true,
    )
    .unwrap();
    let raw_bare_head = fs::read(enc_bare.path().join(".lit/HEAD")).unwrap();
    assert!(
        !raw_bare_head.starts_with(b"ref: "),
        "H4: bare encrypted HEAD leaked plaintext"
    );
    assert_eq!(
        lit::network::transport::read_remote_head(enc_bare.path()).unwrap(),
        "ref: refs/heads/main"
    );

    // H2: Transport v2 LFS chunk upload encrypts on disk, batch reports plaintext size, download decrypts
    let secret_lfs = b"super-secret-lfs-transport-v2-payload-9876543210";
    let oid = lit::core::ObjectHash::from_bytes(secret_lfs)
        .as_str()
        .to_string();
    let chunk_body = json!({
        "upload_id": "enc-lfs-1",
        "oid": oid,
        "offset": 0,
        "total_size": secret_lfs.len(),
        "finish": true,
        "data": base64_encode_test(secret_lfs),
    })
    .to_string();
    let (status, resp) = lit::commands::transport_server::route_transport_request(
        tiny_http::Method::Post,
        "/api/v2/transport/lfs/chunk",
        &chunk_body,
        enc_repo.path(),
    )
    .unwrap()
    .unwrap();
    assert_eq!(status, 200, "LFS chunk upload failed: {resp}");
    let lfs_disk = fs::read(
        enc_repo
            .path()
            .join(".lit/lfs/objects")
            .join(&oid[..4])
            .join(&oid[4..]),
    )
    .unwrap();
    assert!(
        !lfs_disk.windows(secret_lfs.len()).any(|w| w == secret_lfs),
        "H2: LFS payload stored in plaintext in encrypted repo"
    );

    // H2 (new): Interrupted encrypted multi-chunk LFS upload leaves ZERO plaintext on disk
    let partial_secret = b"never-persist-this-plaintext-chunk-in-tmp-uploads-123456";
    let partial_oid = lit::core::ObjectHash::from_bytes(partial_secret)
        .as_str()
        .to_string();
    let partial_body = json!({
        "upload_id": "enc-lfs-partial",
        "oid": partial_oid,
        "offset": 0,
        "total_size": partial_secret.len() + 10,
        "finish": false,
        "data": base64_encode_test(partial_secret),
    })
    .to_string();
    let (pstatus, presp) = lit::commands::transport_server::route_transport_request(
        tiny_http::Method::Post,
        "/api/v2/transport/lfs/chunk",
        &partial_body,
        enc_repo.path(),
    )
    .unwrap()
    .unwrap();
    assert_eq!(pstatus, 200, "partial LFS chunk failed: {presp}");
    let part_bytes = fs::read(
        enc_repo
            .path()
            .join(".lit/tmp/lfs-uploads/enc-lfs-partial.part"),
    )
    .unwrap();
    assert!(
        !part_bytes
            .windows(partial_secret.len())
            .any(|w| w == partial_secret),
        "H2: partial encrypted LFS upload leaked plaintext in staging file"
    );

    // H2 (frame amplification): Zero-length non-final chunk must be rejected with 400
    let empty_chunk = json!({
        "upload_id": "enc-lfs-empty",
        "oid": partial_oid,
        "offset": 0,
        "total_size": partial_secret.len(),
        "finish": false,
        "data": "",
    })
    .to_string();
    let (estatus, _) = lit::commands::transport_server::route_transport_request(
        tiny_http::Method::Post,
        "/api/v2/transport/lfs/chunk",
        &empty_chunk,
        enc_repo.path(),
    )
    .unwrap()
    .unwrap();
    assert_eq!(estatus, 400, "zero-length non-final chunk must return 400");
    assert!(!enc_repo
        .path()
        .join(".lit/tmp/lfs-uploads/enc-lfs-empty.part")
        .exists());

    // H2 (O(1) header): Multi-chunk encrypted upload completes and decrypts cleanly
    let multi_payload = b"first-half-of-encrypted-lfs|second-half-of-encrypted-lfs!";
    let multi_oid = lit::core::ObjectHash::from_bytes(multi_payload)
        .as_str()
        .to_string();
    let split = 28usize;
    let c1_body = json!({
        "upload_id": "enc-lfs-multi",
        "oid": multi_oid,
        "offset": 0,
        "total_size": multi_payload.len(),
        "finish": false,
        "data": base64_encode_test(&multi_payload[..split]),
    })
    .to_string();
    let (m1s, m1r) = lit::commands::transport_server::route_transport_request(
        tiny_http::Method::Post,
        "/api/v2/transport/lfs/chunk",
        &c1_body,
        enc_repo.path(),
    )
    .unwrap()
    .unwrap();
    assert_eq!(m1s, 200, "multi chunk 1 failed: {m1r}");
    let c2_body = json!({
        "upload_id": "enc-lfs-multi",
        "oid": multi_oid,
        "offset": split,
        "total_size": multi_payload.len(),
        "finish": true,
        "data": base64_encode_test(&multi_payload[split..]),
    })
    .to_string();
    let (m2s, m2r) = lit::commands::transport_server::route_transport_request(
        tiny_http::Method::Post,
        "/api/v2/transport/lfs/chunk",
        &c2_body,
        enc_repo.path(),
    )
    .unwrap()
    .unwrap();
    assert_eq!(m2s, 200, "multi chunk 2 failed: {m2r}");
    let (md_s, md_r) = lit::commands::transport_server::route_transport_request(
        tiny_http::Method::Get,
        &format!("/api/v2/transport/lfs/objects/{multi_oid}"),
        "",
        enc_repo.path(),
    )
    .unwrap()
    .unwrap();
    assert_eq!(md_s, 200, "multi download failed: {md_r}");
    let md_json: Value = serde_json::from_str(&md_r).unwrap();
    assert_eq!(
        md_json["data"].as_str().unwrap(),
        base64_encode_test(multi_payload)
    );

    // H2 (frame cap): Crafted staging header at MAX_LFS_STAGE_FRAMES (4096) returns 413
    let cap_part = enc_repo
        .path()
        .join(".lit/tmp/lfs-uploads/enc-lfs-cap.part");
    let mut cap_hdr = Vec::new();
    cap_hdr.extend_from_slice(b"LLFS");
    cap_hdr.extend_from_slice(&4u64.to_be_bytes());
    cap_hdr.extend_from_slice(&4096u32.to_be_bytes());
    fs::write(&cap_part, &cap_hdr).unwrap();
    let cap_body = json!({
        "upload_id": "enc-lfs-cap",
        "oid": multi_oid,
        "offset": 4,
        "total_size": 100,
        "finish": false,
        "data": base64_encode_test(b"more"),
    })
    .to_string();
    let (cs, _) = lit::commands::transport_server::route_transport_request(
        tiny_http::Method::Post,
        "/api/v2/transport/lfs/chunk",
        &cap_body,
        enc_repo.path(),
    )
    .unwrap()
    .unwrap();
    assert_eq!(cs, 413, "frame count cap must reject with 413");
    assert!(!cap_part.exists(), "capped stage must be cleaned up");

    // H2 (exact framing overhead): Bogus ct_len != plain_len + 29 rejected before allocation
    let bad_part = enc_repo
        .path()
        .join(".lit/tmp/lfs-uploads/enc-lfs-bad.part");
    let mut bad_buf = Vec::new();
    bad_buf.extend_from_slice(b"LLFS");
    bad_buf.extend_from_slice(&4u64.to_be_bytes());
    bad_buf.extend_from_slice(&1u32.to_be_bytes());
    bad_buf.extend_from_slice(&4u32.to_be_bytes()); // plain_len = 4
    bad_buf.extend_from_slice(&500_000u32.to_be_bytes()); // bogus ct_len != 33
    fs::write(&bad_part, &bad_buf).unwrap();
    let bad_body = json!({
        "upload_id": "enc-lfs-bad",
        "oid": multi_oid,
        "offset": 4,
        "total_size": 8,
        "finish": true,
        "data": base64_encode_test(b"1234"),
    })
    .to_string();
    let bad_res = lit::commands::transport_server::route_transport_request(
        tiny_http::Method::Post,
        "/api/v2/transport/lfs/chunk",
        &bad_body,
        enc_repo.path(),
    )
    .unwrap();
    assert!(
        bad_res.is_err() || bad_res.as_ref().is_ok_and(|(s, _)| *s >= 400),
        "bogus ct_len frame must be rejected: {bad_res:?}"
    );
    assert!(!bad_part.exists(), "tampered stage must be cleaned up");

    // H2 (new): Batch with duplicate OIDs returns exact plaintext size (O(1) framing check)
    let batch_body = json!({
        "operation": "download",
        "objects": [
            {"oid": oid, "size": 0},
            {"oid": oid, "size": 0},
        ],
    })
    .to_string();
    let (bstatus, bresp) = lit::commands::transport_server::route_transport_request(
        tiny_http::Method::Post,
        "/api/v2/transport/lfs/batch",
        &batch_body,
        enc_repo.path(),
    )
    .unwrap()
    .unwrap();
    assert_eq!(bstatus, 200, "LFS batch failed: {bresp}");
    let bjson: Value = serde_json::from_str(&bresp).unwrap();
    assert_eq!(
        bjson["objects"][0]["size"].as_u64().unwrap(),
        secret_lfs.len() as u64,
        "H2: batch must report plaintext size"
    );
    assert_eq!(
        bjson["objects"][1]["size"].as_u64().unwrap(),
        secret_lfs.len() as u64,
        "H2: deduplicated batch entry must report plaintext size"
    );

    let (dstatus, dresp) = lit::commands::transport_server::route_transport_request(
        tiny_http::Method::Get,
        &format!("/api/v2/transport/lfs/objects/{oid}"),
        "",
        enc_repo.path(),
    )
    .unwrap()
    .unwrap();
    assert_eq!(dstatus, 200, "LFS download failed: {dresp}");
    let djson: Value = serde_json::from_str(&dresp).unwrap();
    assert_eq!(djson["size"].as_u64().unwrap(), secret_lfs.len() as u64);
    assert_eq!(
        djson["data"].as_str().unwrap(),
        base64_encode_test(secret_lfs)
    );

    // H4: list_refs must propagate decryption errors on BOTH server and native file transport
    fs::write(
        enc_repo.path().join(".lit/refs/heads/corrupt"),
        [1u8, 2, 3, 4],
    )
    .unwrap();
    let refs_res = lit::commands::transport_server::route_transport_request(
        tiny_http::Method::Get,
        "/api/v2/transport/refs?kind=heads",
        "",
        enc_repo.path(),
    )
    .unwrap();
    assert!(
        refs_res.is_err(),
        "H4: corrupt encrypted ref must propagate error instead of silent omission"
    );
    let file_enc_remote =
        lit::network::transport::RemoteRepo::open(&format!("file://{}", enc_repo.path().display()))
            .unwrap();
    assert!(
        file_enc_remote.list_refs("heads").is_err(),
        "H4: RemoteRepo::list_refs must propagate ref errors instead of omitting refs"
    );

    // C1 + New-H1 (Unix): Symlinked refs namespace and symlinked LFS staging dir must be rejected
    #[cfg(unix)]
    {
        let outside = TempDir::new().unwrap();
        let sym_repo = TempDir::new().unwrap();
        lit_json(sym_repo.path(), &["init", "."]);
        let _ = fs::remove_dir_all(sym_repo.path().join(".lit/refs/tags"));
        std::os::unix::fs::symlink(outside.path(), sym_repo.path().join(".lit/refs/tags")).unwrap();
        assert!(
            lit::core::refs::list_refs(sym_repo.path(), "tags").is_err(),
            "C1: list_refs must reject symlinked refs namespace"
        );
        let outside_dir = outside.path().join("lfs-stage");
        fs::create_dir_all(&outside_dir).unwrap();
        fs::create_dir_all(sym_repo.path().join(".lit/tmp")).unwrap();
        std::os::unix::fs::symlink(&outside_dir, sym_repo.path().join(".lit/tmp/lfs-uploads"))
            .unwrap();
        let sym_chunk = json!({
            "upload_id": "sym-test",
            "oid": oid,
            "offset": 0,
            "total_size": 4,
            "finish": false,
            "data": base64_encode_test(b"test"),
        })
        .to_string();
        let (sstatus, _) = lit::commands::transport_server::route_transport_request(
            tiny_http::Method::Post,
            "/api/v2/transport/lfs/chunk",
            &sym_chunk,
            sym_repo.path(),
        )
        .unwrap()
        .unwrap();
        assert_eq!(
            sstatus, 400,
            "New-H1: symlinked lfs-uploads must be rejected"
        );
    }
}

fn base64_encode_test(data: &[u8]) -> String {
    const CHARS: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::new();
    for chunk in data.chunks(3) {
        let b0 = chunk[0] as u32;
        let b1 = if chunk.len() > 1 { chunk[1] as u32 } else { 0 };
        let b2 = if chunk.len() > 2 { chunk[2] as u32 } else { 0 };
        let t = (b0 << 16) | (b1 << 8) | b2;
        out.push(CHARS[((t >> 18) & 0x3F) as usize] as char);
        out.push(CHARS[((t >> 12) & 0x3F) as usize] as char);
        out.push(if chunk.len() > 1 {
            CHARS[((t >> 6) & 0x3F) as usize] as char
        } else {
            '='
        });
        out.push(if chunk.len() > 2 {
            CHARS[(t & 0x3F) as usize] as char
        } else {
            '='
        });
    }
    out
}
