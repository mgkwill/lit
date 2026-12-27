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

    // First status populates the disposable cache.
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

    // 3. Corrupt huge entry count header (OOM bomb)
    let mut bomb = Vec::new();
    bomb.extend_from_slice(b"LITX");
    bomb.extend_from_slice(&2u32.to_be_bytes());
    bomb.extend_from_slice(&[0x11u8; 32]);
    bomb.extend_from_slice(&1700000000i64.to_be_bytes());
    bomb.extend_from_slice(&0u32.to_be_bytes());
    bomb.extend_from_slice(&u32::MAX.to_be_bytes());
    fs::write(&cache_path, &bomb).unwrap();
    let s4 = f.run(&["status"]);
    assert_eq!(s4["clean"], true);
    assert_eq!(fs::read(&index_path).unwrap(), original_index);

    // 4. Stale cache bound to a different index digest
    let mut stale = fs::read(&cache_path).unwrap();
    // Flip a byte inside the 32-byte SHA-256 index digest (offset 8..40).
    stale[10] ^= 0xFF;
    fs::write(&cache_path, &stale).unwrap();
    fs::write(f.repo.join("hello.txt"), "changed content\n").unwrap();
    let s5 = f.run(&["status"]);
    assert_eq!(s5["clean"], false);
    assert_eq!(s5["modified"], serde_json::json!(["hello.txt"]));
    assert_eq!(fs::read(&index_path).unwrap(), original_index);

    // 5. Cache replaced by a symlink must be ignored safely without mutating target.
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

    // Also test diff respects disposable cache cleanly when corrupted.
    fs::write(&cache_path, b"corrupt-cache").unwrap();
    let diff = f.run(&["diff"]);
    assert_eq!(diff["files_changed"], 1);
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

    // Default `lit gc` packs loose objects, preserves orphan, allows multiple packs.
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

    // Add a loose orphan too.
    let loose_orphan = store
        .write(&Object::Blob(Blob::new(b"loose orphan blob".to_vec())))
        .unwrap();

    // `--dry-run` reports both unreachable objects without deleting or repacking.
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
    // Also add a gitlink (160000) entry pointing to a nonexistent external hash; must be skipped cleanly!
    index.add("submodule_ext".into(), "f".repeat(192), "160000".into());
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

    // 4c. Active rebase state root (.lit/rebase/todo.json + orig_head).
    let (rebase_commit, rebase_blob) = write_commit(&store, b"rebase content", "rebase");
    let rebase_dir = f.repo.join(".lit/rebase");
    fs::create_dir_all(&rebase_dir).unwrap();
    fs::write(rebase_dir.join("orig_head"), format!("{base_commit}\n")).unwrap();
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

    // 6. Active transaction checkpoint blob.
    let tx_blob = store
        .write(&Object::Blob(Blob::new(b"tx checkpoint blob".to_vec())))
        .unwrap();
    let tx_json = serde_json::json!({
        "tx_id": "tx-1",
        "rolling_back": false,
        "checkpoint": {
            "head": format!("ref: refs/heads/main\n").into_bytes(),
            "index": null,
            "branch": "main",
            "branch_ref": format!("{base_commit}\n").into_bytes(),
            "tracked": {
                "tx.txt": { "blob": tx_blob.to_string(), "mode": 33188u32 }
            }
        }
    });
    fs::write(
        f.repo.join(".lit/transaction.json"),
        serde_json::to_vec_pretty(&tx_json).unwrap(),
    )
    .unwrap();

    // Run `gc --prune`.
    let pruned = f.run(&["gc", "--prune"]);
    assert_eq!(pruned["pruned"], true);
    assert_eq!(pruned["objects_pruned"], 1);
    assert!(!store.exists(&garbage_blob));
    assert!(store.exists(&staged_blob));
    assert!(store.exists(&agent_blob));
    assert!(store.exists(&ws_blob));
    assert!(store.exists(&stash_blob));
    assert!(store.exists(&merge_blob));
    assert!(store.exists(&rebase_blob));
    assert!(store.exists(&reflog_blob));
    assert!(store.exists(&tx_blob));
    // All kept objects read cleanly.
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
fn gc_prune_fails_closed_on_corrupt_reflog_or_journal() {
    let f = RepoFixture::new();
    fs::write(f.repo.join("a.txt"), "hello\n").unwrap();
    f.run(&["add", "a.txt"]);
    f.run(&["commit", "-m", "initial"]);

    let store = ObjectStore::new(&f.repo);
    let orphan = store
        .write(&Object::Blob(Blob::new(
            b"should survive corrupt reflog".to_vec(),
        )))
        .unwrap();

    // Corrupt reflog -> prune must fail and keep orphan!
    let reflog_dir = f.repo.join(".lit/reflog");
    fs::create_dir_all(&reflog_dir).unwrap();
    let bad_reflog = reflog_dir.join("main");
    fs::write(&bad_reflog, "{not valid json").unwrap();
    let err = f.run_err(&["gc", "--prune"]);
    assert!(
        err.contains("reflog") || err.contains("Refusing to prune"),
        "{err}"
    );
    assert!(store.exists(&orphan));
    fs::remove_file(&bad_reflog).unwrap();

    // Corrupt transaction journal -> prune must fail and keep orphan!
    let tx_path = f.repo.join(".lit/transaction.json");
    fs::write(&tx_path, "{broken tx").unwrap();
    let err = f.run_err(&["gc", "--prune"]);
    assert!(
        err.contains("transaction.json") || err.contains("Refusing to prune"),
        "{err}"
    );
    assert!(store.exists(&orphan));
    fs::remove_file(&tx_path).unwrap();

    // Corrupt stash -> prune must fail and keep orphan!
    let stash_path = f.repo.join(".lit/stash");
    fs::write(&stash_path, "not-json").unwrap();
    let err = f.run_err(&["gc", "--prune"]);
    assert!(
        err.contains("stash") || err.contains("Refusing to prune"),
        "{err}"
    );
    assert!(store.exists(&orphan));
    fs::remove_file(&stash_path).unwrap();

    // Once corrupt files are removed, prune succeeds.
    let ok = f.run(&["gc", "--prune"]);
    assert_eq!(ok["objects_pruned"], 1);
    assert!(!store.exists(&orphan));
}

#[test]
fn gc_repack_consolidates_multiple_packs_safely_with_concurrent_readers() {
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

    let repo_for_reader = f.repo.clone();
    let commits_for_reader = commits.clone();
    let (ready_tx, ready_rx) = mpsc::channel();
    let (stop_tx, stop_rx) = mpsc::channel();
    let reader = std::thread::spawn(move || {
        ready_tx.send(()).unwrap();
        let mut reads = 0usize;
        while matches!(stop_rx.try_recv(), Err(mpsc::TryRecvError::Empty)) {
            let store = ObjectStore::new(&repo_for_reader);
            for cid in &commits_for_reader {
                assert!(store.read(&ObjectHash::from_hex(cid.clone())).is_ok());
            }
            reads += 1;
            std::thread::yield_now();
        }
        assert!(reads > 0);
    });
    ready_rx.recv().unwrap();

    let repacked = f.run(&["gc", "--repack"]);
    stop_tx.send(()).unwrap();
    reader.join().unwrap();

    assert_eq!(repacked["repacked"], true);
    assert_eq!(repacked["packs_before"], 3);
    assert_eq!(repacked["packs_after"], 1);
    assert_eq!(count_pack_indexes(&f.repo), 1);
    assert_eq!(f.run(&["verify"])["valid"], true);
    for cid in &commits {
        let store = ObjectStore::new(&f.repo);
        assert!(store.read(&ObjectHash::from_hex(cid.clone())).is_ok());
    }
}
