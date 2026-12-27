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
use std::collections::HashSet;
use std::fs;
use std::io::{BufRead, BufReader, Write};
use std::net::{TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::thread;
use std::time::Duration;
use tempfile::TempDir;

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
