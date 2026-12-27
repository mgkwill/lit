use lit::core::{Blob, Commit, Object, ObjectHash, Tree};
use lit::storage::{Index, ObjectStore};
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::mpsc;
use tempfile::TempDir;

fn lit_bin() -> &'static str {
    env!("CARGO_BIN_EXE_lit")
}

struct RepoFixture {
    _root: TempDir,
    repo: PathBuf,
}

impl RepoFixture {
    fn new() -> Self {
        let root = TempDir::new().unwrap();
        let repo = root.path().join("repo");
        fs::create_dir_all(&repo).unwrap();
        let fixture = Self { _root: root, repo };
        fixture.run(&["init"]);
        fixture
    }

    fn run(&self, args: &[&str]) -> serde_json::Value {
        let output = Command::new(lit_bin())
            .args(args)
            .current_dir(&self.repo)
            .output()
            .unwrap();
        assert!(
            output.status.success(),
            "lit {:?} failed:\nstdout: {}\nstderr: {}",
            args,
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        );
        serde_json::from_slice(&output.stdout).unwrap()
    }

    fn run_err(&self, args: &[&str]) -> String {
        let output = Command::new(lit_bin())
            .args(args)
            .current_dir(&self.repo)
            .output()
            .unwrap();
        assert!(
            !output.status.success(),
            "lit {:?} unexpectedly succeeded:\n{}",
            args,
            String::from_utf8_lossy(&output.stdout)
        );
        String::from_utf8_lossy(&output.stderr).into_owned()
    }
}

fn count_pack_indexes(repo: &Path) -> usize {
    let packs_dir = repo.join(".lit/packs");
    if !packs_dir.exists() {
        return 0;
    }
    fs::read_dir(packs_dir)
        .unwrap()
        .filter_map(Result::ok)
        .filter(|e| e.path().extension().is_some_and(|ext| ext == "idx"))
        .count()
}

fn write_commit(store: &ObjectStore, content: &[u8], msg: &str) -> (ObjectHash, ObjectHash) {
    let blob_hash = store
        .write(&Object::Blob(Blob::new(content.to_vec())))
        .unwrap();
    let mut tree = Tree::new();
    tree.add_entry(
        "100644".into(),
        "item.txt".into(),
        blob_hash.clone(),
        "blob".into(),
    );
    let tree_hash = store.write(&Object::Tree(tree)).unwrap();
    let commit = Commit::new(tree_hash, vec![], "tester".into(), msg.into());
    let commit_hash = store.write(&Object::Commit(commit)).unwrap();
    (commit_hash, blob_hash)
}

#[test]
fn corrupt_stale_oversized_and_trailing_cache_never_fails_status_or_mutates_index() {
    let f = RepoFixture::new();
    fs::write(f.repo.join("hello.txt"), "hello world\n").unwrap();
    f.run(&["add", "hello.txt"]);
    f.run(&["commit", "-m", "initial"]);

    let index_path = f.repo.join(".lit/index");
    let cache_path = f.repo.join(".lit/index.cache");
    let original_index = fs::read(&index_path).unwrap();

    // First status populates the disposable v3 cache.
    let s1 = f.run(&["status"]);
    assert_eq!(s1["clean"], true);
    assert!(cache_path.exists());
    assert_eq!(fs::read(&index_path).unwrap(), original_index);

    // 1. Corrupt magic bytes
    fs::write(&cache_path, b"NOPEgarbage").unwrap();
    let s2 = f.run(&["status"]);
    assert_eq!(s2["clean"], true);
    assert_eq!(fs::read(&index_path).unwrap(), original_index);

    // 2. Trailing byte appended to valid cache
    let mut with_trailing = fs::read(&cache_path).unwrap();
    with_trailing.push(0xAA);
    fs::write(&cache_path, &with_trailing).unwrap();
    let s3 = f.run(&["status"]);
    assert_eq!(s3["clean"], true);
    assert_eq!(fs::read(&index_path).unwrap(), original_index);

    // 3. Single bit flip inside plaintext cache body -> checksum rejects and rebuilds.
    let mut flipped = fs::read(&cache_path).unwrap();
    let idx = flipped.len() - 40;
    flipped[idx] ^= 0x01;
    fs::write(&cache_path, &flipped).unwrap();
    let s_flip = f.run(&["status"]);
    assert_eq!(s_flip["clean"], true);
    assert_eq!(fs::read(&index_path).unwrap(), original_index);

    // 4. Corrupt huge entry count header (OOM bomb) WITH valid payload checksum
    // so the entry-count guard itself is exercised independently of the checksum check.
    let mut bomb = Vec::new();
    bomb.extend_from_slice(b"LITX");
    bomb.extend_from_slice(&3u32.to_be_bytes());
    let idx_digest = lit::storage::binary_index::StatCache::digest_index_bytes(&original_index);
    bomb.extend_from_slice(&idx_digest);
    bomb.extend_from_slice(&u32::MAX.to_be_bytes());
    let bomb_csum = lit::storage::binary_index::StatCache::digest_index_bytes(&bomb);
    bomb.extend_from_slice(&bomb_csum);
    fs::write(&cache_path, &bomb).unwrap();
    let s4 = f.run(&["status"]);
    assert_eq!(s4["clean"], true);
    assert_eq!(fs::read(&index_path).unwrap(), original_index);

    // 5. Stale cache bound to a different index digest WITH valid payload checksum
    // so the index-digest binding guard itself is verified directly.
    let mut stale = fs::read(&cache_path).unwrap();
    let body_len = stale.len() - 32;
    stale[10] ^= 0xFF;
    let stale_csum = lit::storage::binary_index::StatCache::digest_index_bytes(&stale[..body_len]);
    stale[body_len..].copy_from_slice(&stale_csum);
    fs::write(&cache_path, &stale).unwrap();
    assert!(lit::storage::binary_index::StatCache::load(&f.repo, &idx_digest).is_none());
    fs::write(f.repo.join("hello.txt"), "changed content\n").unwrap();
    let s5 = f.run(&["status"]);
    assert_eq!(s5["clean"], false);
    assert_eq!(s5["modified"], serde_json::json!(["hello.txt"]));
    assert_eq!(fs::read(&index_path).unwrap(), original_index);

    // 6. Cache replaced by a symlink must be ignored safely without mutating target.
    #[cfg(unix)]
    {
        let decoy = f._root.path().join("decoy");
        fs::write(&decoy, b"do not touch").unwrap();
        fs::remove_file(&cache_path).unwrap();
        std::os::unix::fs::symlink(&decoy, &cache_path).unwrap();
        let s6 = f.run(&["status"]);
        assert_eq!(s6["modified"], serde_json::json!(["hello.txt"]));
        assert_eq!(fs::read(&decoy).unwrap(), b"do not touch");
        assert_eq!(fs::read(&index_path).unwrap(), original_index);
    }

    // Diff also handles corrupt cache cleanly.
    fs::write(&cache_path, b"corrupt-cache").unwrap();
    let diff = f.run(&["diff"]);
    assert_eq!(diff["files_changed"], 1);
}

#[test]
fn diff_detects_mode_only_and_symlink_replacement_changes() {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let f = RepoFixture::new();
        let file = f.repo.join("script.sh");
        fs::write(&file, "#!/bin/sh\necho hi\n").unwrap();
        let link = f.repo.join("mylink");
        std::os::unix::fs::symlink("script.sh", &link).unwrap();
        f.run(&["add", "script.sh"]);
        // Stage `mylink` with explicit symlink mode `120000` (matching git/import-git).
        let store = ObjectStore::new(&f.repo);
        let link_blob = store
            .write(&Object::Blob(Blob::new(b"script.sh".to_vec())))
            .unwrap();
        let mut idx = Index::load(&f.repo).unwrap();
        idx.add("mylink".into(), link_blob.to_string(), "120000".into());
        idx.save(&f.repo).unwrap();
        f.run(&["commit", "-m", "init"]);

        // Prime cache cleanly.
        let initial_status = f.run(&["status"]);
        assert_eq!(
            initial_status["clean"], true,
            "unexpected status: {initial_status}"
        );
        assert_eq!(f.run(&["diff"])["files_changed"], 0);

        // Mode-only change (chmod +x) must show up in diff.
        let mut perms = fs::metadata(&file).unwrap().permissions();
        perms.set_mode(0o755);
        fs::set_permissions(&file, perms).unwrap();
        let d_mode = f.run(&["diff"]);
        assert_eq!(d_mode["files_changed"], 1);
        assert_eq!(d_mode["files"][0]["path"], "script.sh");
        assert_eq!(d_mode["files"][0]["status"], "modified");

        // Replace tracked symlink with a regular file -> Modified, NOT Deleted.
        fs::remove_file(&link).unwrap();
        fs::write(&link, "now a regular file\n").unwrap();
        let d_sym = f.run(&["diff"]);
        let link_entry = d_sym["files"]
            .as_array()
            .unwrap()
            .iter()
            .find(|e| e["path"] == "mylink")
            .expect("mylink diff entry present");
        assert_eq!(link_entry["status"], "modified");
    }
}

#[test]
fn gc_dry_run_reports_without_mutating_and_default_gc_preserves_unreferenced_and_multipack() {
    let f = RepoFixture::new();
    fs::write(f.repo.join("tracked.txt"), "v1\n").unwrap();
    f.run(&["add", "tracked.txt"]);
    f.run(&["commit", "-m", "c1"]);

    let store = ObjectStore::new(&f.repo);
    let orphan = store
        .write(&Object::Blob(Blob::new(b"orphan blob data".to_vec())))
        .unwrap();

    let g1 = f.run(&["gc"]);
    assert_eq!(g1["packs_created"], 1);
    assert!(store.exists(&orphan));
    assert_eq!(count_pack_indexes(&f.repo), 1);

    fs::write(f.repo.join("tracked.txt"), "v2\n").unwrap();
    f.run(&["add", "tracked.txt"]);
    f.run(&["commit", "-m", "c2"]);
    let g2 = f.run(&["gc"]);
    assert_eq!(g2["packs_created"], 1);
    assert_eq!(count_pack_indexes(&f.repo), 2);
    assert!(store.exists(&orphan));

    let loose_orphan = store
        .write(&Object::Blob(Blob::new(b"loose orphan blob".to_vec())))
        .unwrap();

    let dry = f.run(&["gc", "--dry-run", "--prune", "--repack"]);
    assert_eq!(dry["dry_run"], true);
    assert_eq!(dry["unreachable_objects"], 2);
    assert_eq!(dry["packs_before"], 2);
    assert_eq!(dry["packs_after"], 1);
    assert!(store.exists(&orphan));
    assert!(store.exists(&loose_orphan));
    assert_eq!(count_pack_indexes(&f.repo), 2);
}

#[test]
fn gc_refuses_symlinked_packs_directory_and_preserves_other_repo() {
    #[cfg(unix)]
    {
        let repo_a = RepoFixture::new();
        let repo_b = RepoFixture::new();

        fs::write(repo_b.repo.join("important.txt"), "keep me safe\n").unwrap();
        repo_b.run(&["add", "important.txt"]);
        repo_b.run(&["commit", "-m", "precious"]);
        repo_b.run(&["gc"]);

        let b_packs_dir = repo_b.repo.join(".lit/packs");
        let b_entries_before: Vec<(String, Vec<u8>)> = {
            let mut items = Vec::new();
            for e in fs::read_dir(&b_packs_dir).unwrap() {
                let p = e.unwrap().path();
                items.push((
                    p.file_name().unwrap().to_string_lossy().into_owned(),
                    fs::read(&p).unwrap(),
                ));
            }
            items.sort();
            items
        };
        assert_eq!(b_entries_before.len(), 2);

        // Symlink repo A's `.lit/packs` to repo B's `.lit/packs`.
        let a_packs_dir = repo_a.repo.join(".lit/packs");
        if a_packs_dir.exists() {
            fs::remove_dir_all(&a_packs_dir).unwrap();
        }
        std::os::unix::fs::symlink(&b_packs_dir, &a_packs_dir).unwrap();

        let err = repo_a.run_err(&["gc", "--prune"]);
        assert!(
            err.contains("symlink") || err.contains("not a real directory"),
            "{err}"
        );

        // Repo B's packs must remain byte-for-byte intact.
        let b_entries_after: Vec<(String, Vec<u8>)> = {
            let mut items = Vec::new();
            for e in fs::read_dir(&b_packs_dir).unwrap() {
                let p = e.unwrap().path();
                items.push((
                    p.file_name().unwrap().to_string_lossy().into_owned(),
                    fs::read(&p).unwrap(),
                ));
            }
            items.sort();
            items
        };
        assert_eq!(b_entries_before, b_entries_after);
    }
}

#[test]
fn gc_prune_preserves_active_bisect_and_detached_orig_commit() {
    let f = RepoFixture::new();
    let store = ObjectStore::new(&f.repo);

    // Build A -> B -> C history where `main` stays at A and HEAD is detached at C.
    fs::write(f.repo.join("f.txt"), "A\n").unwrap();
    f.run(&["add", "f.txt"]);
    let a = f.run(&["commit", "-m", "A"])["hash"]
        .as_str()
        .unwrap()
        .to_string();

    fs::write(f.repo.join("f.txt"), "B\n").unwrap();
    f.run(&["add", "f.txt"]);
    let b = f.run(&["commit", "-m", "B"])["hash"]
        .as_str()
        .unwrap()
        .to_string();

    fs::write(f.repo.join("f.txt"), "C\n").unwrap();
    f.run(&["add", "f.txt"]);
    let c = f.run(&["commit", "-m", "C"])["hash"]
        .as_str()
        .unwrap()
        .to_string();

    // Move `main` back to A and detach HEAD at C, removing reflogs so only bisect holds C.
    fs::write(f.repo.join(".lit/refs/heads/main"), format!("{a}\n")).unwrap();
    fs::write(f.repo.join(".lit/HEAD"), format!("{c}\n")).unwrap();
    let reflog_dir = f.repo.join(".lit/reflog");
    if reflog_dir.exists() {
        fs::remove_dir_all(&reflog_dir).unwrap();
    }

    // Write active bisect state pointing orig_commit at C, bad at C, good at A, current at B.
    let bisect_json = serde_json::json!({
        "good": [a],
        "bad": [c],
        "current": b,
        "remaining": [b],
        "steps": 1,
        "orig_branch": null,
        "orig_commit": c
    });
    fs::write(
        f.repo.join(".lit/bisect.json"),
        serde_json::to_vec_pretty(&bisect_json).unwrap(),
    )
    .unwrap();
    // Properly check out B so index & working tree match HEAD=B and C is ONLY held by bisect.json.
    f.run(&["checkout", &b]);
    if reflog_dir.exists() {
        fs::remove_dir_all(&reflog_dir).unwrap();
    }

    // Unrelated garbage blob should be pruned while C stays alive via bisect.json.
    let garbage = store
        .write(&Object::Blob(Blob::new(b"garbage".to_vec())))
        .unwrap();

    let pruned = f.run(&["gc", "--prune"]);
    assert_eq!(pruned["objects_pruned"], 1);
    assert!(!store.exists(&garbage));
    assert!(store.exists(&ObjectHash::from_hex(c.clone())));

    // `bisect reset` succeeds cleanly because C survived!
    f.run(&["bisect", "reset"]);
    assert_eq!(
        fs::read_to_string(f.repo.join(".lit/HEAD")).unwrap().trim(),
        c
    );
}

#[test]
fn gc_prune_preserves_all_roots_and_sweeps_only_unreachable() {
    let f = RepoFixture::new();
    fs::write(f.repo.join("base.txt"), "base\n").unwrap();
    f.run(&["add", "base.txt"]);
    let base_commit = f.run(&["commit", "-m", "base"])["hash"]
        .as_str()
        .unwrap()
        .to_string();

    let store = ObjectStore::new(&f.repo);

    // Unreachable blob (should be pruned).
    let garbage_blob = store
        .write(&Object::Blob(Blob::new(b"unreachable garbage".to_vec())))
        .unwrap();

    // 1. Staged-only blob in `.lit/index` (not in HEAD).
    let staged_blob = store
        .write(&Object::Blob(Blob::new(b"staged only content".to_vec())))
        .unwrap();
    let mut index = Index::load(&f.repo).unwrap();
    index.add(
        "staged_only.txt".into(),
        staged_blob.to_string(),
        "100644".into(),
    );
    index.add("submodule_ext".into(), "f".repeat(40), "160000".into());
    index.save(&f.repo).unwrap();

    // 2. Ref under `refs/agents/*`.
    let (agent_commit, agent_blob) = write_commit(&store, b"agent ref content", "agent");
    let agent_ref = f.repo.join(".lit/refs/agents/worker-1");
    fs::create_dir_all(agent_ref.parent().unwrap()).unwrap();
    fs::write(&agent_ref, format!("{agent_commit}\n")).unwrap();

    // 3. Ref under `refs/workspace/base` (workspace pin).
    let (ws_commit, ws_blob) = write_commit(&store, b"workspace pin content", "ws");
    let ws_ref = f.repo.join(".lit/refs/workspace/base");
    fs::create_dir_all(ws_ref.parent().unwrap()).unwrap();
    fs::write(&ws_ref, format!("{ws_commit}\n")).unwrap();

    // 4. Stash root object (store tree directly as stash stores trees, not a commit).
    let stash_blob = store
        .write(&Object::Blob(Blob::new(b"stash content".to_vec())))
        .unwrap();
    let mut stash_tree_obj = Tree::new();
    stash_tree_obj.add_entry(
        "100644".into(),
        "stash.txt".into(),
        stash_blob.clone(),
        "blob".into(),
    );
    let stash_tree = store.write(&Object::Tree(stash_tree_obj)).unwrap();
    let stash_json = serde_json::json!({
        "entries": [{
            "head_commit": base_commit,
            "branch": "main",
            "index_tree": stash_tree.to_string(),
            "worktree_tree": stash_tree.to_string(),
            "message": "wip",
            "timestamp": 1700000000
        }]
    });
    fs::write(
        f.repo.join(".lit/stash"),
        serde_json::to_vec_pretty(&stash_json).unwrap(),
    )
    .unwrap();

    // 4b. Active merge state root (.lit/merge/MERGE_HEAD).
    let (merge_commit, merge_blob) = write_commit(&store, b"merge content", "merge");
    let merge_dir = f.repo.join(".lit/merge");
    fs::create_dir_all(&merge_dir).unwrap();
    fs::write(merge_dir.join("MERGE_HEAD"), format!("{merge_commit}\n")).unwrap();

    // 4c. Active rebase state root (all required markers: branch, orig_head, onto, todo.json).
    let (rebase_commit, rebase_blob) = write_commit(&store, b"rebase content", "rebase");
    let rebase_dir = f.repo.join(".lit/rebase");
    fs::create_dir_all(&rebase_dir).unwrap();
    fs::write(rebase_dir.join("branch"), "main\n").unwrap();
    fs::write(rebase_dir.join("orig_head"), format!("{base_commit}\n")).unwrap();
    fs::write(rebase_dir.join("onto"), format!("{base_commit}\n")).unwrap();
    fs::write(
        rebase_dir.join("todo.json"),
        serde_json::to_vec_pretty(&serde_json::json!([{
            "action": "pick",
            "hash": rebase_commit.to_string(),
            "short_hash": rebase_commit.short(),
            "message": "rebase"
        }]))
        .unwrap(),
    )
    .unwrap();

    // 5. Reflog root object.
    let (reflog_commit, reflog_blob) = write_commit(&store, b"reflog content", "reflog");
    let reflog_dir = f.repo.join(".lit/reflog");
    fs::create_dir_all(&reflog_dir).unwrap();
    let reflog_json = serde_json::json!({
        "entries": [{
            "old_hash": reflog_commit.to_string(),
            "new_hash": base_commit,
            "action": "commit",
            "message": "kept by reflog",
            "timestamp": 1700000000
        }]
    });
    fs::write(
        reflog_dir.join("HEAD"),
        serde_json::to_vec_pretty(&reflog_json).unwrap(),
    )
    .unwrap();

    // 6. Active transaction checkpoint blob (valid UUID v4 + permission bits 0o644 matching transaction.rs).
    let tx_blob = store
        .write(&Object::Blob(Blob::new(b"tx checkpoint blob".to_vec())))
        .unwrap();
    #[cfg(unix)]
    let tx_tracked = serde_json::json!({
        "tx.txt": { "blob": tx_blob.to_string(), "mode": 0o644u32 }
    });
    #[cfg(not(unix))]
    let tx_tracked = serde_json::json!({
        "tx.txt": { "blob": tx_blob.to_string(), "readonly": false }
    });
    let tx_json = serde_json::json!({
        "tx_id": uuid::Uuid::new_v4().to_string(),
        "rolling_back": false,
        "checkpoint": {
            "head": b"ref: refs/heads/main\n".to_vec(),
            "index": null,
            "branch": "main",
            "branch_ref": format!("{base_commit}\n").into_bytes(),
            "tracked": tx_tracked
        }
    });
    fs::write(
        f.repo.join(".lit/transaction.json"),
        serde_json::to_vec_pretty(&tx_json).unwrap(),
    )
    .unwrap();

    let pruned = f.run(&["gc", "--prune"]);
    assert_eq!(pruned["pruned"], true);
    assert_eq!(pruned["objects_pruned"], 1);
    assert!(!store.exists(&garbage_blob));
    assert!(store.read(&staged_blob).is_ok());
    assert!(store.read(&agent_blob).is_ok());
    assert!(store.read(&ws_blob).is_ok());
    assert!(store.read(&stash_blob).is_ok());
    assert!(store.read(&merge_blob).is_ok());
    assert!(store.read(&rebase_blob).is_ok());
    assert!(store.read(&reflog_blob).is_ok());
    assert!(store.read(&tx_blob).is_ok());
}

#[test]
fn gc_prune_fails_closed_on_corrupt_or_incomplete_metadata_and_unsupported_format() {
    let f = RepoFixture::new();
    fs::write(f.repo.join("a.txt"), "hello\n").unwrap();
    f.run(&["add", "a.txt"]);
    let base_commit = f.run(&["commit", "-m", "initial"])["hash"]
        .as_str()
        .unwrap()
        .to_string();

    let store = ObjectStore::new(&f.repo);
    let orphan = store
        .write(&Object::Blob(Blob::new(
            b"should survive corrupt metadata".to_vec(),
        )))
        .unwrap();

    // Corrupt reflog -> refuse.
    let reflog_dir = f.repo.join(".lit/reflog");
    fs::create_dir_all(&reflog_dir).unwrap();
    let bad_reflog = reflog_dir.join("main");
    fs::write(&bad_reflog, "{not valid json").unwrap();
    assert!(f.run_err(&["gc", "--prune"]).contains("Refusing to prune"));
    assert!(store.exists(&orphan));
    fs::remove_file(&bad_reflog).unwrap();

    // Syntactically valid but semantically incomplete transaction journal -> refuse.
    let tx_path = f.repo.join(".lit/transaction.json");
    fs::write(&tx_path, r#"{"checkpoint":{"tracked":{}}}"#).unwrap();
    assert!(f.run_err(&["gc", "--prune"]).contains("Refusing to prune"));
    assert!(store.exists(&orphan));
    fs::remove_file(&tx_path).unwrap();

    // Incomplete rebase directory (missing `branch` and `onto`) -> refuse.
    let rebase_dir = f.repo.join(".lit/rebase");
    fs::create_dir_all(&rebase_dir).unwrap();
    fs::write(rebase_dir.join("orig_head"), format!("{base_commit}\n")).unwrap();
    assert!(f.run_err(&["gc", "--prune"]).contains("Refusing to prune"));
    assert!(store.exists(&orphan));
    fs::remove_dir_all(&rebase_dir).unwrap();

    // Versioned merge state missing `worktree.json` -> refuse.
    let merge_dir = f.repo.join(".lit/merge");
    fs::create_dir_all(&merge_dir).unwrap();
    fs::write(merge_dir.join("MERGE_HEAD"), format!("{base_commit}\n")).unwrap();
    fs::write(merge_dir.join("ORIG_HEAD"), format!("{base_commit}\n")).unwrap();
    fs::write(merge_dir.join("FORMAT"), b"2").unwrap();
    fs::write(merge_dir.join("conflicts.json"), b"[]").unwrap();
    assert!(f.run_err(&["gc", "--prune"]).contains("Refusing to prune"));
    assert!(store.exists(&orphan));
    fs::remove_dir_all(&merge_dir).unwrap();

    // Missing HEAD in a non-bare repo -> refuse.
    let head_path = f.repo.join(".lit/HEAD");
    let orig_head = fs::read(&head_path).unwrap();
    fs::remove_file(&head_path).unwrap();
    assert!(f.run_err(&["gc", "--prune"]).contains("Refusing to prune"));
    assert!(store.exists(&orphan));
    fs::write(&head_path, orig_head).unwrap();

    // Corrupt stash -> refuse.
    let stash_path = f.repo.join(".lit/stash");
    fs::write(&stash_path, "not-json").unwrap();
    assert!(f.run_err(&["gc", "--prune"]).contains("Refusing to prune"));
    assert!(store.exists(&orphan));
    fs::remove_file(&stash_path).unwrap();

    // H8: Unsupported repository format (`refs.enc`) rejected even in dry-run via direct API.
    let refs_enc = f.repo.join(".lit/refs.enc");
    fs::write(&refs_enc, b"legacy").unwrap();
    assert!(lit::commands::gc::execute_in_with_options(&f.repo, true, false, true).is_err());
    fs::remove_file(&refs_enc).unwrap();

    // H2: Typed reachability rejects a branch ref pointing to a blob (including `heads/tags/topic`).
    let bad_branch = f.repo.join(".lit/refs/heads/badtype");
    fs::write(&bad_branch, format!("{orphan}\n")).unwrap();
    assert!(f.run_err(&["gc", "--prune"]).contains("expected 'commit'"));
    assert!(store.exists(&orphan));
    fs::remove_file(&bad_branch).unwrap();

    let tricky_branch = f.repo.join(".lit/refs/heads/tags/topic");
    fs::create_dir_all(tricky_branch.parent().unwrap()).unwrap();
    fs::write(&tricky_branch, format!("{orphan}\n")).unwrap();
    assert!(f.run_err(&["gc", "--prune"]).contains("expected 'commit'"));
    assert!(store.exists(&orphan));
    fs::remove_dir_all(f.repo.join(".lit/refs/heads/tags")).unwrap();

    // C1: Non-canonical uppercase loose object directory/name causes maintenance to refuse cleanly.
    let upper_dir = f.repo.join(".lit/objects/FFFF");
    fs::create_dir_all(&upper_dir).unwrap();
    let upper_file = upper_dir.join("A".repeat(188));
    fs::write(&upper_file, b"noncanonical").unwrap();
    assert!(f.run_err(&["gc", "--prune"]).contains("non-canonical"));
    assert!(store.exists(&orphan));
    fs::remove_dir_all(&upper_dir).unwrap();

    // Once corrupt files are removed, prune succeeds.
    let ok = f.run(&["gc", "--prune"]);
    assert_eq!(ok["objects_pruned"], 1);
    assert!(!store.exists(&orphan));
}

#[test]
fn gc_prune_works_across_real_tx_begin_and_rollback() {
    let f = RepoFixture::new();
    fs::write(f.repo.join("doc.txt"), "before tx\n").unwrap();
    f.run(&["add", "doc.txt"]);
    f.run(&["commit", "-m", "before"]);

    let store = ObjectStore::new(&f.repo);
    let orphan = store
        .write(&Object::Blob(Blob::new(b"tx orphan".to_vec())))
        .unwrap();

    // Modify tracked file with uncommitted content before `tx begin` so its blob is ONLY
    // retained by the transaction checkpoint (not by HEAD or index!).
    fs::write(f.repo.join("doc.txt"), "uncommitted pre-tx\n").unwrap();
    let pre_tx_blob = Object::Blob(Blob::new(b"uncommitted pre-tx\n".to_vec())).hash();
    f.run(&["tx", "begin"]);
    assert!(store.exists(&pre_tx_blob));
    fs::write(f.repo.join("doc.txt"), "during tx\n").unwrap();

    let pruned = f.run(&["gc", "--prune"]);
    assert_eq!(pruned["objects_pruned"], 1);
    assert!(!store.exists(&orphan));
    assert!(store.exists(&pre_tx_blob));

    f.run(&["tx", "rollback"]);
    assert_eq!(
        fs::read_to_string(f.repo.join("doc.txt")).unwrap(),
        "uncommitted pre-tx\n"
    );
}

#[test]
fn gc_rejects_symbolic_ref_chain_type_mismatch_and_cycles() {
    let f = RepoFixture::new();
    fs::write(f.repo.join("a.txt"), "hello\n").unwrap();
    f.run(&["add", "a.txt"]);
    f.run(&["commit", "-m", "init"]);

    let store = ObjectStore::new(&f.repo);
    let orphan = store
        .write(&Object::Blob(Blob::new(b"blob target".to_vec())))
        .unwrap();

    // Multi-hop chain: heads/topic -> refs/tags/alias -> refs/tags/end -> blob.
    let tags_dir = f.repo.join(".lit/refs/tags");
    fs::create_dir_all(&tags_dir).unwrap();
    fs::write(tags_dir.join("end"), format!("{orphan}\n")).unwrap();
    fs::write(tags_dir.join("alias"), "ref: refs/tags/end\n").unwrap();
    let topic = f.repo.join(".lit/refs/heads/topic");
    fs::write(&topic, "ref: refs/tags/alias\n").unwrap();

    let err = f.run_err(&["gc", "--prune"]);
    assert!(err.contains("expected 'commit'"), "{err}");
    assert!(store.exists(&orphan));
    fs::remove_file(&topic).unwrap();
    fs::remove_file(tags_dir.join("alias")).unwrap();
    fs::remove_file(tags_dir.join("end")).unwrap();

    // Symbolic cycle: heads/cyc_a -> refs/heads/cyc_b -> refs/heads/cyc_a.
    let cyc_a = f.repo.join(".lit/refs/heads/cyc_a");
    let cyc_b = f.repo.join(".lit/refs/heads/cyc_b");
    fs::write(&cyc_a, "ref: refs/heads/cyc_b\n").unwrap();
    fs::write(&cyc_b, "ref: refs/heads/cyc_a\n").unwrap();
    let cyc_err = f.run_err(&["gc", "--prune"]);
    assert!(cyc_err.contains("cycle"), "{cyc_err}");
    assert!(store.exists(&orphan));
}

#[test]
fn gc_merge_saved_index_allows_external_gitlink_and_retains_native_160000_blob() {
    let f = RepoFixture::new();
    fs::write(f.repo.join("a.txt"), "hello\n").unwrap();
    f.run(&["add", "a.txt"]);
    let base = f.run(&["commit", "-m", "init"])["hash"]
        .as_str()
        .unwrap()
        .to_string();

    let store = ObjectStore::new(&f.repo);
    let native_blob = store
        .write(&Object::Blob(Blob::new(
            b"native blob under 160000".to_vec(),
        )))
        .unwrap();
    let orphan = store
        .write(&Object::Blob(Blob::new(b"removable orphan".to_vec())))
        .unwrap();

    let mut saved_idx = Index::new();
    saved_idx.add("ext_sub".into(), "a".repeat(40), "160000".into());
    saved_idx.add(
        "native_160000".into(),
        native_blob.to_string(),
        "160000".into(),
    );
    let idx_bytes = serde_json::to_vec_pretty(&saved_idx).unwrap();

    let merge_dir = f.repo.join(".lit/merge");
    fs::create_dir_all(&merge_dir).unwrap();
    fs::write(merge_dir.join("MERGE_HEAD"), format!("{base}\n")).unwrap();
    fs::write(merge_dir.join("ORIG_HEAD"), format!("{base}\n")).unwrap();
    fs::write(merge_dir.join("FORMAT"), b"2").unwrap();
    fs::write(merge_dir.join("conflicts.json"), b"[]").unwrap();
    let wt_doc = serde_json::json!({
        "abortable": true,
        "aborting": false,
        "changes": {},
        "created_dirs": [],
        "original_index": idx_bytes
    });
    fs::write(
        merge_dir.join("worktree.json"),
        serde_json::to_vec_pretty(&wt_doc).unwrap(),
    )
    .unwrap();

    let pruned = f.run(&["gc", "--prune"]);
    assert_eq!(pruned["objects_pruned"], 1);
    assert!(!store.exists(&orphan));
    assert!(store.exists(&native_blob));
}

#[test]
fn gc_dry_run_repack_preserves_single_empty_pack_estimate() {
    let f = RepoFixture::new();
    let packs_dir = f.repo.join(".lit/packs");
    fs::create_dir_all(&packs_dir).unwrap();
    let pack_path = packs_dir.join("pack-empty.pack");
    let idx_path = packs_dir.join("pack-empty.idx");
    lit::commands::gc::write_pack(&[], &pack_path).unwrap();
    lit::commands::gc::write_pack_index(&[], &idx_path).unwrap();

    let dry = f.run(&["gc", "--dry-run", "--repack"]);
    assert_eq!(dry["packs_before"], 1);
    assert_eq!(dry["packs_after"], 1);
}

#[test]
fn gc_repack_consolidates_multiple_packs_safely_with_persistent_reader() {
    let f = RepoFixture::new();
    let mut commits = Vec::new();
    for i in 0..3 {
        fs::write(f.repo.join("data.txt"), format!("version {i}\n")).unwrap();
        f.run(&["add", "data.txt"]);
        let c = f.run(&["commit", "-m", &format!("c{i}")])["hash"]
            .as_str()
            .unwrap()
            .to_string();
        commits.push(c);
        f.run(&["gc"]);
    }
    assert_eq!(count_pack_indexes(&f.repo), 3);

    // H3: Prime a SINGLE persistent ObjectStore before repacking and keep reading through it
    // during AND after repack completes.
    let persistent_store = ObjectStore::new(&f.repo);
    for cid in &commits {
        assert!(persistent_store
            .read(&ObjectHash::from_hex(cid.clone()))
            .is_ok());
    }

    let commits_for_reader = commits.clone();
    let (ready_tx, ready_rx) = mpsc::channel();
    let (stop_tx, stop_rx) = mpsc::channel();
    let reader = std::thread::spawn(move || {
        ready_tx.send(()).unwrap();
        let mut reads = 0usize;
        while matches!(stop_rx.try_recv(), Err(mpsc::TryRecvError::Empty)) {
            for cid in &commits_for_reader {
                assert!(persistent_store
                    .read(&ObjectHash::from_hex(cid.clone()))
                    .is_ok());
            }
            reads += 1;
            std::thread::yield_now();
        }
        assert!(reads > 0);
        // Must ALSO succeed after repack has deleted old packs!
        for cid in &commits_for_reader {
            assert!(persistent_store
                .read(&ObjectHash::from_hex(cid.clone()))
                .is_ok());
        }
    });
    ready_rx.recv().unwrap();

    let repacked = f.run(&["gc", "--repack"]);
    std::thread::sleep(std::time::Duration::from_millis(20));
    stop_tx.send(()).unwrap();
    reader.join().unwrap();

    assert_eq!(repacked["repacked"], true);
    assert_eq!(repacked["packs_before"], 3);
    assert_eq!(repacked["packs_after"], 1);
    assert_eq!(count_pack_indexes(&f.repo), 1);
    assert_eq!(f.run(&["verify"])["valid"], true);
}
