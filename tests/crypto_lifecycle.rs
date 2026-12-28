//! End-to-end tests for Wave 2C: persistent signing identity, operator trust
//! store, canonical v2 signing payloads, complete encryption lifecycle,
//! LFS encryption & validation, multi-recipient envelopes, and key rotation.

use lit::commands::lfs::{read_lfs_object, LfsPointer};
use lit::core::{Commit, Object, ObjectHash, Tag};
use lit::crypto::encryption::{
    clear_dek_cache, clear_passphrase_cache, dek_cache_len, invalidate_dek_cache_for_key,
    DekMemoScope, EncryptionConfig, EncryptionEngine, EncryptionKey,
};
use lit::crypto::signatures::{PQKeyPair, MLDSA87_ALGORITHM};
use serde_json::Value;
use std::fs;
use std::path::Path;
use std::process::Command;
use tempfile::TempDir;
use walkdir::WalkDir;

fn lit_bin() -> &'static str {
    env!("CARGO_BIN_EXE_lit")
}

fn write_secret_file(path: &Path, content: &str) {
    fs::write(path, content).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(path, fs::Permissions::from_mode(0o600)).unwrap();
    }
}

fn run_lit(home: &Path, cwd: &Path, args: &[&str], envs: &[(&str, &str)]) -> (bool, Value, String) {
    let mut cmd = Command::new(lit_bin());
    cmd.arg("--json")
        .args(args)
        .current_dir(cwd)
        .env("HOME", home);
    for (key, _) in std::env::vars() {
        if key.starts_with("LIT_") {
            cmd.env_remove(&key);
        }
    }
    for (k, v) in envs {
        cmd.env(k, v);
    }
    let output = cmd.output().expect("run lit binary");
    let stdout = String::from_utf8_lossy(&output.stdout).to_string();
    let stderr = String::from_utf8_lossy(&output.stderr).to_string();
    let json = serde_json::from_str::<Value>(&stdout).unwrap_or(Value::Null);
    (output.status.success(), json, stderr)
}

fn scan_dir_for_needle(dir: &Path, needle: &[u8]) -> Vec<String> {
    let mut hits = Vec::new();
    if !dir.exists() {
        return hits;
    }
    for entry in WalkDir::new(dir).into_iter().filter_map(Result::ok) {
        if entry.file_type().is_file() {
            let bytes = fs::read(entry.path()).unwrap();
            if bytes.windows(needle.len()).any(|w| w == needle) {
                hits.push(entry.path().display().to_string());
            }
        }
    }
    hits
}

#[test]
fn signing_lifecycle_and_trust_boundaries() {
    let tmp = TempDir::new().unwrap();
    let home = tmp.path().join("home");
    let repo = tmp.path().join("repo");
    fs::create_dir_all(&home).unwrap();
    fs::create_dir_all(&repo).unwrap();

    let key_pass = "Signing-Identity-Pass-2026!";
    let key_pass_file = tmp.path().join("sig.pass");
    write_secret_file(&key_pass_file, key_pass);
    let sig_env = [(
        "LIT_SIGNING_PASSPHRASE_FILE",
        key_pass_file.to_str().unwrap(),
    )];

    let (ok, _, err) = run_lit(&home, &repo, &["init"], &[]);
    assert!(ok, "init failed: {err}");

    fs::write(repo.join("hello.txt"), "signed release payload\n").unwrap();
    let (ok, _, err) = run_lit(&home, &repo, &["add", "hello.txt"], &[]);
    assert!(ok, "add failed: {err}");
    let (ok, commit_json, err) = run_lit(&home, &repo, &["commit", "-m", "initial"], &[]);
    assert!(ok, "commit failed: {err}");
    let initial_hash = commit_json["hash"].as_str().unwrap().to_string();

    // `lit tag --sign` without a persistent key MUST fail closed (no silent ephemeral keygen).
    let (ok, _, err) = run_lit(
        &home,
        &repo,
        &["tag", "--sign", "-m", "must fail", "v0-nokey"],
        &sig_env,
    );
    assert!(!ok, "tag --sign should fail without persistent key");
    assert!(
        err.contains("No persistent signing key"),
        "unexpected error: {err}"
    );

    // Explicit `--ephemeral` opt-in still succeeds when requested.
    let (ok, _, err) = run_lit(
        &home,
        &repo,
        &["tag", "--sign", "--ephemeral", "-m", "one-shot", "v0-eph"],
        &[],
    );
    assert!(ok, "tag --sign --ephemeral failed: {err}");

    // Generate persistent encrypted signing key with 0600 permissions.
    let (ok, gen_json, err) = run_lit(
        &home,
        &repo,
        &["key", "generate", "--name", "alice", "--default"],
        &sig_env,
    );
    assert!(ok, "key generate failed: {err}");
    let fingerprint = gen_json["key"]["fingerprint"].as_str().unwrap().to_string();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let key_path = home.join(".lit/signing-keys/alice.key");
        let mode = fs::metadata(&key_path).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600, "signing key must be 0600");
        let raw_key = fs::read_to_string(&key_path).unwrap();
        assert!(
            !raw_key.contains("secret_key"),
            "secret key must be encrypted"
        );
    }

    // Export public key must not contain secret material.
    let (ok, export_json, err) = run_lit(&home, &repo, &["key", "export", "alice"], &[]);
    assert!(ok, "key export failed: {err}");
    assert_eq!(
        export_json["key"]["fingerprint"].as_str().unwrap(),
        fingerprint
    );
    assert!(export_json["key"].get("secret_key").is_none());

    // Refuse putting allowed_signers inside `.lit` OR anywhere inside the repo checkout.
    for repo_trust in [
        repo.join(".lit/allowed_signers"),
        repo.join("allowed_signers"),
    ] {
        let (ok, _, err) = run_lit(
            &home,
            &repo,
            &[
                "key",
                "trust",
                "--identity",
                "evil",
                "--local-key",
                "alice",
                "--allowed-signers",
                repo_trust.to_str().unwrap(),
            ],
            &[],
        );
        assert!(!ok, "repo checkout allowed_signers must be refused");
        assert!(
            err.contains("repository checkout") || err.contains(".lit"),
            "unexpected error: {err}"
        );
    }

    // Relative LIT_ALLOWED_SIGNERS must be rejected.
    let (ok, _, err) = run_lit(
        &home,
        &repo,
        &["key", "list"],
        &[("LIT_ALLOWED_SIGNERS", "relative_allowed_signers")],
    );
    assert!(!ok && err.contains("absolute"), "unexpected error: {err}");

    // H1: Repo-local `agent.auto_sign = true` MUST NOT authorize signing with operator's key.
    fs::write(repo.join(".lit/config.toml"), "[agent]\nauto_sign = true\n").unwrap();
    fs::write(repo.join("nosign.txt"), "repo must not force sign\n").unwrap();
    assert!(run_lit(&home, &repo, &["add", "nosign.txt"], &[]).0);
    let (ok, nosign_commit, err) = run_lit(
        &home,
        &repo,
        &["commit", "-m", "unsigned despite repo auto_sign"],
        &sig_env,
    );
    assert!(ok, "commit should succeed unsigned: {err}");
    let nosign_hash = nosign_commit["hash"].as_str().unwrap().to_string();
    let nosign_obj = lit::storage::ObjectStore::new(&repo)
        .read(&ObjectHash::from_hex(nosign_hash.clone()))
        .unwrap();
    match nosign_obj {
        Object::Commit(c) => assert!(
            c.pq_signature.is_none(),
            "repo config must never authorize operator signing"
        ),
        _ => panic!("expected commit"),
    }
    fs::remove_file(repo.join(".lit/config.toml")).unwrap();

    // H3: Wrong passphrase on `commit --sign` MUST fail without advancing HEAD.
    let wrong_sig_pass = tmp.path().join("wrong.pass");
    write_secret_file(&wrong_sig_pass, "Wrong-Signing-Pass-2026!");
    fs::write(repo.join("signed.txt"), "commit sig test\n").unwrap();
    let (ok, _, err) = run_lit(&home, &repo, &["add", "signed.txt"], &[]);
    assert!(ok, "add failed: {err}");
    let (ok, _, _) = run_lit(
        &home,
        &repo,
        &["commit", "--sign", "-m", "must fail signing"],
        &[(
            "LIT_SIGNING_PASSPHRASE_FILE",
            wrong_sig_pass.to_str().unwrap(),
        )],
    );
    assert!(!ok, "commit --sign with wrong passphrase must fail");
    assert_eq!(
        lit::core::refs::read_head(&repo).unwrap(),
        nosign_hash,
        "HEAD must not advance on failed signed commit"
    );

    // Signed commit with persistent key creates exactly ONE signed commit (parent == nosign_hash).
    let (ok, signed_commit, err) = run_lit(
        &home,
        &repo,
        &["commit", "--sign", "-m", "signed commit"],
        &sig_env,
    );
    assert!(ok, "signed commit failed: {err}");
    let signed_hash = signed_commit["hash"].as_str().unwrap().to_string();
    assert_ne!(signed_hash, initial_hash);
    assert_eq!(
        signed_commit["parent"].as_str().unwrap(),
        nosign_hash,
        "signed commit must link directly to prior HEAD (no unsigned intermediate)"
    );

    // Lightweight and annotated unsigned tags -> status = unsigned.
    let (ok, _, err) = run_lit(&home, &repo, &["tag", "v-light"], &[]);
    assert!(ok, "lightweight tag failed: {err}");
    let (ok, v_light, err) = run_lit(&home, &repo, &["tag", "--verify", "v-light"], &[]);
    assert!(ok, "verify lightweight tag failed: {err}");
    assert_eq!(v_light["signature_status"].as_str().unwrap(), "unsigned");
    assert!(!v_light["valid"].as_bool().unwrap());

    let (ok, _, err) = run_lit(&home, &repo, &["tag", "-a", "-m", "plain", "v-annot"], &[]);
    assert!(ok, "annotated tag failed: {err}");
    let (ok, v_annot, err) = run_lit(&home, &repo, &["tag", "--verify", "v-annot"], &[]);
    assert!(ok, "verify annotated tag failed: {err}");
    assert_eq!(v_annot["signature_status"].as_str().unwrap(), "unsigned");

    // Signed tag -> valid_untrusted before trust.
    let (ok, _, err) = run_lit(
        &home,
        &repo,
        &["tag", "--sign", "-m", "release v1", "v1.0"],
        &sig_env,
    );
    assert!(ok, "signed tag failed: {err}");
    let (ok, v_untrusted, err) = run_lit(&home, &repo, &["tag", "--verify", "v1.0"], &[]);
    assert!(ok, "verify v1.0 failed: {err}");
    assert_eq!(
        v_untrusted["signature_status"].as_str().unwrap(),
        "valid_untrusted"
    );
    assert!(v_untrusted["valid"].as_bool().unwrap());
    assert_eq!(v_untrusted["scheme"].as_str().unwrap(), "v2");
    assert_eq!(v_untrusted["fingerprint"].as_str().unwrap(), fingerprint);

    // Repository verify should pass with untrusted signatures counted.
    let (ok, ver_untrusted, err) = run_lit(&home, &repo, &["verify"], &[]);
    assert!(ok, "verify failed: {err}");
    assert!(ver_untrusted["valid"].as_bool().unwrap());
    assert!(
        ver_untrusted["signatures"]["valid_untrusted"]
            .as_u64()
            .unwrap()
            >= 2
    );

    // Trust signer in operator trust store -> valid_trusted.
    let (ok, _, err) = run_lit(
        &home,
        &repo,
        &[
            "key",
            "trust",
            "--identity",
            "alice",
            "--local-key",
            "alice",
        ],
        &[],
    );
    assert!(ok, "key trust failed: {err}");
    let (ok, v_trusted, err) = run_lit(&home, &repo, &["tag", "--verify", "v1.0"], &[]);
    assert!(ok, "verify trusted failed: {err}");
    assert_eq!(
        v_trusted["signature_status"].as_str().unwrap(),
        "valid_trusted"
    );
    assert_eq!(v_trusted["identity"].as_str().unwrap(), "alice");

    // H4: Ref-name spoofing: pointing `tags/v-spoofed` to `v1.0`'s signed tag object
    // MUST be rejected as `invalid` by both `tag --verify` and `verify` (with exit status 1).
    let v1_hash = lit::core::refs::read_ref(&repo, "tags/v1.0").unwrap();
    lit::core::refs::write_ref(&repo, "tags/v-spoofed", &v1_hash).unwrap();
    let (ok, v_spoofed, err) = run_lit(&home, &repo, &["tag", "--verify", "v-spoofed"], &[]);
    assert!(!ok, "verify spoofed tag should exit non-zero: {err}");
    assert_eq!(v_spoofed["signature_status"].as_str().unwrap(), "invalid");
    assert!(!v_spoofed["valid"].as_bool().unwrap());
    let (ok, ver_spoof, err) = run_lit(&home, &repo, &["verify"], &[]);
    assert!(
        !ok,
        "verify should exit non-zero on invalid signature: {err}"
    );
    assert!(!ver_spoof["valid"].as_bool().unwrap());
    assert!(ver_spoof["signatures"]["invalid"].as_u64().unwrap() >= 1);
    lit::core::refs::delete_ref(&repo, "tags/v-spoofed").unwrap();

    // Revoke signer -> revoked.
    let (ok, _, err) = run_lit(
        &home,
        &repo,
        &["key", "revoke", "alice", "--reason", "compromised"],
        &[],
    );
    assert!(ok, "key revoke failed: {err}");
    let (ok, v_revoked, err) = run_lit(&home, &repo, &["tag", "--verify", "v1.0"], &[]);
    assert!(!ok, "verify revoked tag should exit non-zero: {err}");
    assert_eq!(v_revoked["signature_status"].as_str().unwrap(), "revoked");
    assert!(!v_revoked["valid"].as_bool().unwrap());

    // Repository verify MUST flag revoked signer as error (and exit non-zero).
    let (ok, ver_revoked, err) = run_lit(&home, &repo, &["verify"], &[]);
    assert!(!ok, "verify should exit non-zero on revoked signer: {err}");
    assert!(!ver_revoked["valid"].as_bool().unwrap());
    assert!(ver_revoked["signatures"]["revoked"].as_u64().unwrap() >= 1);

    // Tampered signature inside a valid content-addressed tag object -> invalid.
    let kp = PQKeyPair::generate();
    let mut bad_tag = Tag::new(
        ObjectHash::from_hex(initial_hash),
        "commit".to_string(),
        "v-tampered".to_string(),
        "attacker".to_string(),
        "tampered".to_string(),
    );
    bad_tag.sign(&kp);
    bad_tag.pq_signature.as_mut().unwrap().signature[0] ^= 0xff;
    let store = lit::storage::ObjectStore::new(&repo);
    let bad_hash = store.write(&Object::Tag(bad_tag)).unwrap();
    lit::core::refs::write_ref(&repo, "tags/v-tampered", bad_hash.as_str()).unwrap();
    let (ok, v_invalid, err) = run_lit(&home, &repo, &["tag", "--verify", "v-tampered"], &[]);
    assert!(!ok, "verify tampered tag should exit non-zero: {err}");
    assert_eq!(v_invalid["signature_status"].as_str().unwrap(), "invalid");
    assert!(!v_invalid["valid"].as_bool().unwrap());
}

#[test]
fn init_encrypt_full_lifecycle_no_plaintext_leaks() {
    let tmp = TempDir::new().unwrap();
    let home = tmp.path().join("home");
    let repo = tmp.path().join("enc-repo");
    fs::create_dir_all(&home).unwrap();
    fs::create_dir_all(&repo).unwrap();

    let pass1 = "Master-Encrypt-Pass-2026!";
    let pass2 = "Rotated-Encrypt-Pass-2027!";
    let pass1_file = tmp.path().join("p1.pass");
    let pass2_file = tmp.path().join("p2.pass");
    write_secret_file(&pass1_file, pass1);
    write_secret_file(&pass2_file, pass2);

    let env1 = [("LIT_PASSPHRASE_FILE", pass1_file.to_str().unwrap())];
    let env2 = [("LIT_PASSPHRASE_FILE", pass2_file.to_str().unwrap())];
    let rot_env = [
        ("LIT_PASSPHRASE_FILE", pass1_file.to_str().unwrap()),
        ("LIT_NEW_PASSPHRASE_FILE", pass2_file.to_str().unwrap()),
    ];

    let (ok, _, err) = run_lit(&home, &repo, &["init", "--encrypt"], &env1);
    assert!(ok, "init --encrypt failed: {err}");
    assert!(repo.join(".lit/encryption.toml").is_file());
    assert!(repo.join(".lit/keys/master.key").is_file());
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = fs::metadata(repo.join(".lit/keys/master.key"))
            .unwrap()
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(mode, 0o600);
    }

    let secret_file = "ULTRA_SECRET_BLOB_TOKEN_987654321";
    let secret_msg = "SUPER_SECRET_COMMIT_MSG_123456";
    let secret_lfs = "ULTRA_SECRET_LFS_PAYLOAD_555666777";
    let secret_branch = "secret-feature";

    fs::write(repo.join("classified.txt"), format!("{secret_file}\n")).unwrap();
    let (ok, _, err) = run_lit(&home, &repo, &["add", "classified.txt"], &env1);
    assert!(ok, "add failed: {err}");
    let (ok, commit_json, err) = run_lit(&home, &repo, &["commit", "-m", secret_msg], &env1);
    assert!(ok, "commit failed: {err}");
    let tip = commit_json["hash"].as_str().unwrap().to_string();

    // Create new branch (must be encrypted on disk!).
    let (ok, _, err) = run_lit(&home, &repo, &["branch", secret_branch], &env1);
    assert!(ok, "branch failed: {err}");

    // Store LFS object inside encrypted repo.
    let (ok, _, err) = run_lit(&home, &repo, &["lfs", "track", "*.secret"], &env1);
    assert!(ok, "lfs track failed: {err}");
    let lfs_bytes = format!("{secret_lfs}\n{}", "Z".repeat(2048)).into_bytes();
    fs::write(repo.join("vault.secret"), &lfs_bytes).unwrap();
    let (ok, lfs_json, err) = run_lit(
        &home,
        &repo,
        &["lfs", "migrate", "--threshold", "1000000"],
        &env1,
    );
    assert!(ok, "lfs migrate failed: {err}");
    assert_eq!(lfs_json["files_migrated"].as_u64().unwrap(), 1);
    let ptr_text = fs::read_to_string(repo.join("vault.secret")).unwrap();
    let ptr = LfsPointer::from_pointer_text(&ptr_text).expect("valid LFS pointer");

    // Byte-level leak scan before key rotation.
    for dir in [
        repo.join(".lit/objects"),
        repo.join(".lit/refs"),
        repo.join(".lit/lfs/objects"),
    ] {
        assert!(
            scan_dir_for_needle(&dir, secret_file.as_bytes()).is_empty(),
            "blob secret leaked in {}",
            dir.display()
        );
        assert!(
            scan_dir_for_needle(&dir, secret_msg.as_bytes()).is_empty(),
            "commit message leaked in {}",
            dir.display()
        );
        assert!(
            scan_dir_for_needle(&dir, secret_lfs.as_bytes()).is_empty(),
            "LFS secret leaked in {}",
            dir.display()
        );
        assert!(
            scan_dir_for_needle(&dir, tip.as_bytes()).is_empty(),
            "plaintext commit hash leaked in {}",
            dir.display()
        );
    }
    let raw_index = fs::read(repo.join(".lit/index")).unwrap();
    assert!(
        !raw_index
            .windows(b"classified.txt".len())
            .any(|w| w == b"classified.txt"),
        "index leaked filename"
    );
    let raw_head = fs::read(repo.join(".lit/HEAD")).unwrap();
    assert!(
        !raw_head
            .windows(b"refs/heads".len())
            .any(|w| w == b"refs/heads"),
        "HEAD leaked branch name"
    );
    assert_eq!(
        fs::read(repo.join(".lit/refs/heads").join(secret_branch)).unwrap()[0],
        1
    );

    // Active bisect must block key rotation.
    fs::write(repo.join(".lit/bisect.json"), "{}").unwrap();
    let (ok, _, err) = run_lit(&home, &repo, &["rotate-key"], &rot_env);
    assert!(
        !ok && err.contains("bisect"),
        "expected bisect guard: {err}"
    );
    fs::remove_file(repo.join(".lit/bisect.json")).unwrap();

    // H17: Unindexed orphan pack file AND unresolved GC staging dir must block key rotation.
    fs::create_dir_all(repo.join(".lit/packs")).unwrap();
    fs::write(repo.join(".lit/packs/orphan.pack"), b"LITP\0\0\0\x01").unwrap();
    let (ok, _, err) = run_lit(&home, &repo, &["rotate-key"], &rot_env);
    assert!(
        !ok && err.contains("Unindexed pack"),
        "expected unindexed pack guard: {err}"
    );
    fs::remove_file(repo.join(".lit/packs/orphan.pack")).unwrap();
    fs::create_dir_all(repo.join(".lit/packs/.gc-staging")).unwrap();
    let (ok, _, err) = run_lit(&home, &repo, &["rotate-key"], &rot_env);
    assert!(
        !ok && err.contains("staging directory"),
        "expected GC staging dir guard: {err}"
    );
    fs::remove_dir_all(repo.join(".lit/packs/.gc-staging")).unwrap();

    // Rotate key including encrypted LFS object + encrypted refs + HEAD.
    let (ok, rot_json, err) = run_lit(&home, &repo, &["rotate-key"], &rot_env);
    assert!(ok, "rotate-key failed: {err}");
    assert_eq!(rot_json["lfs_objects_rotated"].as_u64().unwrap(), 1);
    assert!(rot_json["refs_rotated"].as_u64().unwrap() >= 3);

    // Old passphrase rejected; new passphrase works (wait out rate-limit backoff).
    let (ok, _, _) = run_lit(&home, &repo, &["log"], &env1);
    assert!(!ok, "old passphrase must fail after rotation");
    std::thread::sleep(std::time::Duration::from_millis(2200));
    let (ok, ver_json, err) = run_lit(&home, &repo, &["verify"], &env2);
    assert!(ok, "verify with new passphrase failed: {err}");
    assert!(
        ver_json["valid"].as_bool().unwrap(),
        "verify reported invalid: {ver_json}"
    );

    // Decrypt and verify LFS payload under rotated key.
    std::env::set_var("HOME", &home);
    std::env::set_var("LIT_PASSPHRASE_FILE", &pass2_file);
    let recovered = read_lfs_object(&repo, &ptr).expect("read rotated LFS object");
    std::env::remove_var("LIT_PASSPHRASE_FILE");
    assert_eq!(recovered, lfs_bytes);

    // Post-rotation byte-level scan confirms zero plaintext secrets.
    for (dir, needle) in [
        (repo.join(".lit/objects"), secret_file.as_bytes()),
        (repo.join(".lit/lfs/objects"), secret_lfs.as_bytes()),
        (repo.join(".lit/refs"), tip.as_bytes()),
    ] {
        assert!(scan_dir_for_needle(&dir, needle).is_empty());
    }
}

#[test]
fn multi_recipient_envelope_and_enable_encryption() {
    let tmp = TempDir::new().unwrap();
    let home = tmp.path().join("home");
    let repo = tmp.path().join("plain-to-enc");
    fs::create_dir_all(&home).unwrap();
    fs::create_dir_all(&repo).unwrap();

    let alice_pass = "Alice-Primary-Pass-2026!";
    let bob_pass = "Bob-Recipient-Pass-2026!";
    let alice_file = tmp.path().join("alice.pass");
    let bob_file = tmp.path().join("bob.pass");
    write_secret_file(&alice_file, alice_pass);
    write_secret_file(&bob_file, bob_pass);

    let alice_env = [("LIT_PASSPHRASE_FILE", alice_file.to_str().unwrap())];
    let bob_env = [("LIT_PASSPHRASE_FILE", bob_file.to_str().unwrap())];
    let add_bob_env = [
        ("LIT_PASSPHRASE_FILE", alice_file.to_str().unwrap()),
        ("LIT_RECIPIENT_PASSPHRASE_FILE", bob_file.to_str().unwrap()),
    ];

    // Initialize plaintext repo with a commit and LFS object, then enable encryption.
    let (ok, _, err) = run_lit(&home, &repo, &["init"], &[]);
    assert!(ok, "init failed: {err}");
    fs::write(repo.join("doc.txt"), "PLAIN_BEFORE_ENCRYPT_MARKER").unwrap();
    assert!(run_lit(&home, &repo, &["add", "doc.txt"], &[]).0);
    assert!(run_lit(&home, &repo, &["commit", "-m", "before encrypt"], &[]).0);

    let (ok, en_json, err) = run_lit(&home, &repo, &["encrypt", "enable"], &alice_env);
    assert!(ok, "encrypt enable failed: {err}");
    assert!(en_json["objects_encrypted"].as_u64().unwrap() >= 3);
    assert!(
        scan_dir_for_needle(&repo.join(".lit/objects"), b"PLAIN_BEFORE_ENCRYPT_MARKER").is_empty()
    );

    // Add recipient bob (upgrades v2 -> v3 envelope without re-encrypting objects).
    let (ok, add_json, err) = run_lit(&home, &repo, &["key", "add-recipient", "bob"], &add_bob_env);
    assert!(ok, "add-recipient failed: {err}");
    assert_eq!(add_json["recipients"].as_array().unwrap().len(), 2);

    // Both primary and bob can verify repository validly (assert `valid == true`).
    let (ok, bob_ver, err) = run_lit(&home, &repo, &["verify"], &bob_env);
    assert!(
        ok && bob_ver["valid"].as_bool().unwrap(),
        "bob should verify repo: {err} {bob_ver}"
    );
    let (ok, alice_ver, err) = run_lit(&home, &repo, &["verify"], &alice_env);
    assert!(
        ok && alice_ver["valid"].as_bool().unwrap(),
        "alice should verify repo: {err} {alice_ver}"
    );

    // H7: Recipient mutations MUST be refused while a key-rotation journal exists.
    fs::create_dir_all(repo.join(".lit/key-rotation")).unwrap();
    let (ok, _, err) = run_lit(
        &home,
        &repo,
        &["key", "add-recipient", "charlie"],
        &add_bob_env,
    );
    assert!(
        !ok && err.contains("rotation is in progress"),
        "expected rotation guard on add-recipient: {err}"
    );
    let (ok, _, err) = run_lit(
        &home,
        &repo,
        &["key", "remove-recipient", "bob"],
        &alice_env,
    );
    assert!(
        !ok && err.contains("rotation is in progress"),
        "expected rotation guard on remove-recipient: {err}"
    );
    fs::remove_dir_all(repo.join(".lit/key-rotation")).unwrap();

    // Remove bob.
    let (ok, rem_json, err) = run_lit(
        &home,
        &repo,
        &["key", "remove-recipient", "bob"],
        &alice_env,
    );
    assert!(ok, "remove-recipient failed: {err}");
    assert_eq!(rem_json["recipients"].as_array().unwrap().len(), 1);
    assert!(rem_json["message"].as_str().unwrap().contains("rotate-key"));

    // Cannot remove the last remaining recipient.
    let (ok, _, err) = run_lit(
        &home,
        &repo,
        &["key", "remove-recipient", "primary"],
        &alice_env,
    );
    assert!(
        !ok && err.contains("last remaining"),
        "unexpected error: {err}"
    );

    // Bob can no longer unlock; wait out shared rate-limit backoff and confirm alice still can.
    let (ok, _, _) = run_lit(&home, &repo, &["log"], &bob_env);
    assert!(!ok, "removed recipient must not unlock");
    std::thread::sleep(std::time::Duration::from_millis(2200));
    let (ok, _, err) = run_lit(&home, &repo, &["log"], &alice_env);
    assert!(ok, "primary must still unlock: {err}");

    // H5: Legacy baseline encrypted repository with a plaintext LFS object
    // fails closed on read until `lit rotate-key` verifies and encrypts it.
    let legacy_content = format!("BASELINE_PLAINTEXT_LFS_SECRET_{}", "L".repeat(256)).into_bytes();
    let legacy_ptr = LfsPointer::from_content(&legacy_content);
    let legacy_lfs_path = repo
        .join(".lit/lfs/objects")
        .join(&legacy_ptr.oid[..4])
        .join(&legacy_ptr.oid[4..]);
    fs::create_dir_all(legacy_lfs_path.parent().unwrap()).unwrap();
    fs::write(&legacy_lfs_path, &legacy_content).unwrap();
    std::env::set_var("HOME", &home);
    std::env::set_var("LIT_PASSPHRASE_FILE", &alice_file);
    let read_err = read_lfs_object(&repo, &legacy_ptr)
        .unwrap_err()
        .internal_message()
        .to_string();
    assert!(
        read_err.contains("rotate-key"),
        "expected legacy LFS migration error: {read_err}"
    );
    let charlie_file = tmp.path().join("charlie.pass");
    write_secret_file(&charlie_file, "Charlie-Rotated-Pass-2028!");
    let (ok, rot_json, err) = run_lit(
        &home,
        &repo,
        &["rotate-key"],
        &[
            ("LIT_PASSPHRASE_FILE", alice_file.to_str().unwrap()),
            ("LIT_NEW_PASSPHRASE_FILE", charlie_file.to_str().unwrap()),
        ],
    );
    assert!(ok, "rotate-key on legacy plaintext LFS failed: {err}");
    assert_eq!(rot_json["lfs_objects_rotated"].as_u64().unwrap(), 1);
    assert!(scan_dir_for_needle(
        &repo.join(".lit/lfs/objects"),
        b"BASELINE_PLAINTEXT_LFS_SECRET_"
    )
    .is_empty());
    std::env::set_var("LIT_PASSPHRASE_FILE", &charlie_file);
    assert_eq!(read_lfs_object(&repo, &legacy_ptr).unwrap(), legacy_content);
    std::env::remove_var("LIT_PASSPHRASE_FILE");
}

#[test]
fn canonical_v2_domain_separation_and_legacy_v1_compat() {
    let kp = PQKeyPair::generate();
    let tree = ObjectHash::from_hex("a".repeat(192));
    let unsigned = Commit::new(tree.clone(), vec![], "alice".into(), "msg".into());
    // Unsigned objects carry no lit_signature_version marker.
    assert!(unsigned.metadata.is_none());

    let mut signed = unsigned.clone();
    signed.sign(&kp);
    assert_eq!(signed.verify_signature_with_scheme().unwrap(), "v2");

    // Cross-domain attack: copying a Commit signature onto a Tag must fail.
    let mut forged_tag = Tag::new(
        tree.clone(),
        "commit".into(),
        "v1".into(),
        "alice".into(),
        "msg".into(),
    );
    forged_tag.timestamp = signed.timestamp;
    forged_tag.metadata = signed.metadata.clone();
    forged_tag.pq_signature = signed.pq_signature.clone();
    assert!(forged_tag.verify_signature().is_err());

    // Downgrade attack: stripping lit_signature_version from a v2-signed commit must fail.
    let mut downgraded = signed.clone();
    downgraded
        .metadata
        .as_mut()
        .unwrap()
        .as_object_mut()
        .unwrap()
        .remove("lit_signature_version");
    assert!(downgraded.verify_signature().is_err());

    // Unknown signature version must fail closed.
    let mut unknown = signed.clone();
    unknown
        .metadata
        .as_mut()
        .unwrap()
        .as_object_mut()
        .unwrap()
        .insert("lit_signature_version".into(), serde_json::json!(99));
    assert!(unknown.verify_signature().is_err());

    // Algorithm mismatch must fail closed.
    let mut bad_alg = signed.clone();
    bad_alg.pq_signature.as_mut().unwrap().algorithm = "ED25519".into();
    assert!(bad_alg.verify_signature().is_err());
    assert_eq!(
        signed.pq_signature.as_ref().unwrap().algorithm,
        MLDSA87_ALGORITHM
    );

    // Legacy v1 JSON-signed commit still verifies as "v1-legacy".
    let mut legacy = unsigned.clone();
    let legacy_bytes = serde_json::to_vec(&legacy).unwrap();
    legacy.pq_signature = Some(kp.sign(&legacy_bytes));
    assert_eq!(legacy.verify_signature_with_scheme().unwrap(), "v1-legacy");

    // M13: Explicit JSON `null` metadata normalizes cleanly and verifies after reload.
    let mut null_meta = unsigned;
    null_meta.metadata = Some(serde_json::Value::Null);
    null_meta.sign(&kp);
    let encoded = Object::Commit(null_meta).to_bytes();
    let Object::Commit(reloaded) = Object::from_bytes(&encoded).unwrap() else {
        panic!("expected commit");
    };
    assert_eq!(reloaded.verify_signature_with_scheme().unwrap(), "v2");
}

#[test]
fn dek_memoization_invalidates_on_key_change_and_scope_drop() {
    let tmp = TempDir::new().unwrap();
    let home = tmp.path().join("home");
    fs::create_dir_all(&home).unwrap();
    std::env::set_var("HOME", &home);

    let key_path = tmp.path().join("repo.key");
    let pass1 = "Memo-Test-Pass-First-2026!";
    let pass2 = "Memo-Test-Pass-Second-2026!";

    {
        clear_dek_cache();
        assert_eq!(dek_cache_len(), 0);
        let _scope = DekMemoScope::new();
        let k1 = EncryptionKey::from_passphrase(pass1, &EncryptionKey::generate_salt()).unwrap();
        k1.save(key_path.to_str().unwrap(), pass1).unwrap();

        let loaded_a = EncryptionKey::load(&key_path, pass1).unwrap();
        assert_eq!(dek_cache_len(), 1);
        let loaded_b = EncryptionKey::load(&key_path, pass1).unwrap();
        assert_eq!(dek_cache_len(), 1);
        let eng_a = EncryptionEngine::new(&loaded_a).unwrap();
        let eng_b = EncryptionEngine::new(&loaded_b).unwrap();
        let ct = eng_a.encrypt(b"memo payload").unwrap();
        assert_eq!(eng_b.decrypt(&ct).unwrap(), b"memo payload");

        // Replace key file on disk: memoized entry MUST be invalidated immediately.
        let k2 = EncryptionKey::from_passphrase(pass2, &EncryptionKey::generate_salt()).unwrap();
        k2.save(key_path.to_str().unwrap(), pass2).unwrap();
        assert_eq!(dek_cache_len(), 0);
        let err = EncryptionKey::load(&key_path, pass1).err().unwrap();
        assert!(
            err.contains("Invalid passphrase"),
            "unexpected error: {err}"
        );
        // Wait out the 2s backoff triggered by the failed passphrase attempt above.
        std::thread::sleep(std::time::Duration::from_millis(2200));
        assert!(EncryptionKey::load(&key_path, pass2).is_ok());
        assert_eq!(dek_cache_len(), 1);

        invalidate_dek_cache_for_key(&key_path);
        assert_eq!(dek_cache_len(), 0);
        assert!(EncryptionKey::load(&key_path, pass2).is_ok());
        assert_eq!(dek_cache_len(), 1);

        let _ = EncryptionConfig::default();
    }

    // Dropping DekMemoScope must immediately evict cached DEKs.
    assert_eq!(dek_cache_len(), 0);
    clear_passphrase_cache();
    clear_dek_cache();
}

#[test]
fn secret_env_vars_and_non_cli_signing_policy() {
    for var in [
        "LIT_SIGNING_PASSPHRASE",
        "LIT_SIGNING_PASSPHRASE_FILE",
        "LIT_RECIPIENT_PASSPHRASE",
        "LIT_RECIPIENT_PASSPHRASE_FILE",
    ] {
        assert!(
            lit::config::SECRET_ENV_VARS.contains(&var),
            "{var} must be in SECRET_ENV_VARS"
        );
    }

    let tmp = TempDir::new().unwrap();
    let repo = tmp.path().join("mcp-repo");
    fs::create_dir_all(&repo).unwrap();
    lit::commands::init::execute(false, Some(repo.to_str().unwrap().into())).unwrap();
    fs::write(repo.join("f.txt"), "hello").unwrap();
    let orig = std::env::current_dir().unwrap();
    std::env::set_current_dir(&repo).unwrap();
    lit::commands::add::execute(vec!["f.txt".into()]).unwrap();
    lit::commands::commit::execute("init".into(), None).unwrap();
    let res = lit::commands::tag::execute(
        Some("v-mcp".into()),
        Some("should be refused".into()),
        true,
        false,
        true,
        false,
        false,
        None,
    );
    std::env::set_current_dir(orig).unwrap();
    let err = res.unwrap_err().internal_message().to_string();
    assert!(
        err.contains("disabled on this entrypoint"),
        "expected H8 persistent signing denial on non-CLI entrypoint: {err}"
    );
}

#[test]
fn test_cross_wave_h3_reflog_caches_gc_and_h5_encrypted_workspace_destroy() {
    let tmp = TempDir::new().unwrap();
    let home = tmp.path().join("home");
    let repo = tmp.path().join("repo");
    fs::create_dir_all(&home).unwrap();
    fs::create_dir_all(&repo).unwrap();
    let pass_file = tmp.path().join("pass.txt");
    fs::write(&pass_file, "CrossWave-H3-H5-Pass-2026!\n").unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&pass_file, fs::Permissions::from_mode(0o600)).unwrap();
    }
    let enc_env = vec![("LIT_PASSPHRASE_FILE", pass_file.to_str().unwrap())];
    let secret_msg = "REFLOG_SECRET_MESSAGE_ALPHA_999";

    let (ok, _, err) = run_lit(&home, &repo, &["init"], &[]);
    assert!(ok, "init failed: {err}");
    fs::write(repo.join(".litignore"), "ignored.local\n").unwrap();
    fs::write(repo.join("a.txt"), "hello\n").unwrap();
    let (ok, _, err) = run_lit(&home, &repo, &["add", "a.txt", ".litignore"], &[]);
    assert!(ok, "add failed: {err}");
    let (ok, c1, err) = run_lit(&home, &repo, &["commit", "-m", secret_msg], &[]);
    assert!(ok, "commit failed: {err}");
    let base_oid = c1["hash"].as_str().unwrap().to_string();

    // Seed disposable plaintext caches before enabling encryption.
    fs::create_dir_all(repo.join(".lit/git-cache/objects")).unwrap();
    fs::write(repo.join(".lit/git-cache/objects/leak"), b"stale-git-cache").unwrap();
    fs::write(repo.join(".lit/index.cache"), b"stale-index-cache").unwrap();

    // Enable encryption: caches MUST be retired and reflogs MUST be encrypted.
    let (ok, _, err) = run_lit(&home, &repo, &["key", "enable-encryption"], &enc_env);
    assert!(ok, "enable-encryption failed: {err}");
    assert!(
        !repo.join(".lit/git-cache").exists(),
        "H3: .lit/git-cache must be removed on enable-encryption"
    );
    assert!(
        !repo.join(".lit/index.cache").exists(),
        "H3: .lit/index.cache must be removed on enable-encryption"
    );
    assert!(
        scan_dir_for_needle(&repo.join(".lit/reflog"), secret_msg.as_bytes()).is_empty(),
        "H3: reflog leaked plaintext commit message"
    );
    assert!(
        scan_dir_for_needle(&repo.join(".lit/reflog"), base_oid.as_bytes()).is_empty(),
        "H3: reflog leaked plaintext commit hash"
    );

    // Subsequent commit on encrypted repo must also write encrypted reflog entries.
    let secret_msg2 = "REFLOG_SECRET_MESSAGE_BETA_888";
    fs::write(repo.join("b.txt"), "world\n").unwrap();
    let (ok, _, err) = run_lit(&home, &repo, &["add", "b.txt"], &enc_env);
    assert!(ok, "add2 failed: {err}");
    let (ok, c2, err) = run_lit(&home, &repo, &["commit", "-m", secret_msg2], &enc_env);
    assert!(ok, "commit2 failed: {err}");
    let tip_oid = c2["hash"].as_str().unwrap().to_string();
    assert!(
        scan_dir_for_needle(&repo.join(".lit/reflog"), secret_msg2.as_bytes()).is_empty(),
        "H3: new commit reflog leaked plaintext message"
    );

    // `lit reflog` and `lit gc --prune` must read encrypted reflogs cleanly.
    let (ok, rlog, err) = run_lit(&home, &repo, &["reflog"], &enc_env);
    assert!(ok, "reflog failed: {err}");
    assert!(
        rlog["entries"].as_array().unwrap().len() >= 2,
        "expected >=2 reflog entries: {rlog}"
    );
    let (ok, _, err) = run_lit(&home, &repo, &["gc", "--prune"], &enc_env);
    assert!(ok, "gc --prune failed on encrypted reflogs: {err}");

    // H5: Encrypted workspace destroy checks (clean, sandbox state, ignored file, --force)
    let _ = &tip_oid;
    #[cfg(unix)]
    {
        let ws = tmp.path().join("ws-enc");
        let (ok, _, err) = run_lit(
            &home,
            &repo,
            &[
                "workspace",
                "create",
                ws.to_str().unwrap(),
                "--base",
                &tip_oid,
            ],
            &enc_env,
        );
        assert!(ok, "workspace create failed: {err}");

        // Sandbox state must block non-forced destroy.
        fs::create_dir_all(ws.join(".lit/sandboxes/sb1")).unwrap();
        let (ok, _, err) = run_lit(
            &home,
            &repo,
            &["workspace", "destroy", ws.to_str().unwrap()],
            &enc_env,
        );
        assert!(
            !ok && err.contains("sandbox"),
            "expected sandbox block: {err}"
        );
        fs::remove_dir_all(ws.join(".lit/sandboxes")).unwrap();

        // Ignored working file must block non-forced destroy.
        fs::write(ws.join("ignored.local"), "precious-local-data").unwrap();
        let (ok, _, err) = run_lit(
            &home,
            &repo,
            &["workspace", "destroy", ws.to_str().unwrap()],
            &enc_env,
        );
        assert!(
            !ok && err.contains("ignored"),
            "expected ignored block: {err}"
        );
        fs::remove_file(ws.join("ignored.local")).unwrap();

        // H5: Literal backslash filename `d\f` must NOT alias tracked `d/f`.
        fs::create_dir_all(repo.join("d")).unwrap();
        fs::write(repo.join("d/f"), "tracked-dir-file\n").unwrap();
        let (ok, _, err) = run_lit(&home, &repo, &["add", "d/f"], &enc_env);
        assert!(ok, "add d/f failed: {err}");
        let (ok, c_df, err) = run_lit(&home, &repo, &["commit", "-m", "add d/f"], &enc_env);
        assert!(ok, "commit d/f failed: {err}");
        let df_tip = c_df["hash"].as_str().unwrap().to_string();
        let ws_bs = tmp.path().join("ws-backslash");
        let (ok, _, err) = run_lit(
            &home,
            &repo,
            &[
                "workspace",
                "create",
                ws_bs.to_str().unwrap(),
                "--base",
                &df_tip,
            ],
            &enc_env,
        );
        assert!(ok, "ws_bs create failed: {err}");
        fs::write(ws_bs.join(r"d\f"), "untracked-backslash-file\n").unwrap();
        let (ok, st, err) = run_lit(&home, &ws_bs, &["status"], &enc_env);
        assert!(ok, "ws_bs status failed: {err}");
        assert!(
            st["untracked"]
                .as_array()
                .unwrap()
                .iter()
                .any(|v| v.as_str() == Some(r"d\f")),
            "H5: literal d\\f must be reported untracked: {st}"
        );
        let (ok, _, err) = run_lit(
            &home,
            &repo,
            &["workspace", "destroy", ws_bs.to_str().unwrap()],
            &enc_env,
        );
        assert!(
            !ok,
            "H5: destroy must refuse when literal d\\f exists: {err}"
        );
        assert!(
            ws_bs.join(r"d\f").is_file(),
            "H5: literal d\\f must be preserved"
        );
        fs::remove_dir_all(&ws_bs).unwrap();

        // Clean encrypted workspace must succeed without --force (H5 residual encrypted ref read).
        let (ok, _, err) = run_lit(
            &home,
            &repo,
            &["workspace", "destroy", ws.to_str().unwrap()],
            &enc_env,
        );
        assert!(ok, "clean encrypted workspace destroy failed: {err}");
        assert!(!ws.exists());

        // Forced destroy still removes workspace with sandbox state.
        let ws2 = tmp.path().join("ws-force");
        let (ok, _, err) = run_lit(
            &home,
            &repo,
            &[
                "workspace",
                "create",
                ws2.to_str().unwrap(),
                "--base",
                &tip_oid,
            ],
            &enc_env,
        );
        assert!(ok, "workspace2 create failed: {err}");
        fs::create_dir_all(ws2.join(".lit/sandboxes/sb2")).unwrap();
        let (ok, _, err) = run_lit(
            &home,
            &repo,
            &["workspace", "destroy", ws2.to_str().unwrap(), "--force"],
            &enc_env,
        );
        assert!(ok, "forced workspace destroy failed: {err}");
        assert!(!ws2.exists());
    }
}
