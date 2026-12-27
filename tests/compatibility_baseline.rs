//! Compatibility baseline freezing OpenLit 0.1.1 serialized object bytes,
//! 192-character composite `ObjectHash` IDs, and repository state snapshots.
//!
//! All repositories are generated dynamically inside `TempDir` (no committed `.gz` fixtures).

use lit::core::{Blob, Commit, Object, ObjectHash, Tag, Tree, TreeEntry};
use lit::storage::{Index, ObjectStore};
use tempfile::TempDir;

#[test]
fn v1_blob_bytes_and_hash_are_frozen() {
    let blob = Object::Blob(Blob::new(b"openlit-v1".to_vec()));
    let bytes = blob.to_bytes();
    assert_eq!(
        bytes,
        br#"{"Blob":{"content":[111,112,101,110,108,105,116,45,118,49]}}"#
    );
    let hash = blob.hash();
    assert_eq!(hash.as_str().len(), 192);
    assert!(hash.as_str().bytes().all(|b| b.is_ascii_hexdigit()));
    let expected = ObjectHash::from_bytes(&bytes);
    assert_eq!(hash, expected);
}

#[test]
fn prewave_h2_h3_h5_h7_regression_guards() {
    use lit::core::{write_ref_cas, ExpectedRef};
    use std::sync::{Arc, Barrier};
    use std::thread;

    let dir = TempDir::new().unwrap();
    let root = std::fs::canonicalize(dir.path()).unwrap();
    std::fs::create_dir_all(root.join(".lit/objects")).unwrap();
    std::fs::create_dir_all(root.join(".lit/refs/heads")).unwrap();

    // H2: Concurrent write_ref_cas(Absent) has exactly one winner.
    let barrier = Arc::new(Barrier::new(4));
    let mut handles = Vec::new();
    for i in 0..4 {
        let r = root.clone();
        let b = Arc::clone(&barrier);
        handles.push(thread::spawn(move || {
            b.wait();
            let h = format!("{:x}", i).repeat(192);
            write_ref_cas(&r, "heads/race", ExpectedRef::Absent, &h).is_ok()
        }));
    }
    let winners: usize = handles
        .into_iter()
        .map(|h| h.join().unwrap())
        .filter(|&ok| ok)
        .count();
    assert_eq!(winners, 1, "exactly one CAS writer must win");

    // H3: No temporary files left inside .lit/refs/.
    let refs = lit::core::list_refs(&root, "heads").unwrap();
    assert_eq!(refs.len(), 1);
    assert_eq!(refs[0].name, "race");

    // H5: Symlink resolving into .lit is rejected by RepoContext::resolve_path.
    #[cfg(unix)]
    {
        std::os::unix::fs::symlink(root.join(".lit"), root.join("sneaky")).unwrap();
        let ctx = lit::context::RepoContext::at(&root).unwrap();
        assert!(ctx.resolve_path("sneaky/HEAD").is_err());
    }

    // H7: Malformed /api/v1/transport/objects//exists returns 400 without panicking.
    let res = lit::commands::transport_server::route_transport_request(
        tiny_http::Method::Get,
        "/api/v1/transport/objects//exists",
        "",
        &root,
    )
    .expect("matched transport route")
    .expect("did not error");
    assert_eq!(res.0, 400);
}

#[test]
fn v1_tree_with_nested_subtree_and_gitlink_roundtrips_verbatim() {
    let dir = TempDir::new().unwrap();
    std::fs::create_dir_all(dir.path().join(".lit/objects")).unwrap();
    let store = ObjectStore::new(dir.path());

    let blob = Object::Blob(Blob::new(b"hello\n".to_vec()));
    let blob_hash = store.write(&blob).unwrap();

    let inner = Object::Tree(Tree {
        entries: vec![TreeEntry {
            mode: "100644".to_string(),
            name: "deep.txt".to_string(),
            hash: blob_hash.clone(),
            object_type: "blob".to_string(),
        }],
    });
    let inner_bytes = inner.to_bytes();
    let inner_hash = store.write(&inner).unwrap();

    let root = Object::Tree(Tree {
        entries: vec![
            TreeEntry {
                mode: "040000".to_string(),
                name: "a".to_string(),
                hash: inner_hash.clone(),
                object_type: "tree".to_string(),
            },
            TreeEntry {
                mode: "160000".to_string(),
                name: "vendor".to_string(),
                hash: ObjectHash::from_hex("0123456789abcdef".repeat(2) + "01234567"),
                object_type: "gitlink".to_string(),
            },
        ],
    });
    let root_bytes = root.to_bytes();
    let root_hash = store.write(&root).unwrap();

    assert_eq!(store.read(&inner_hash).unwrap().to_bytes(), inner_bytes);
    assert_eq!(store.read(&root_hash).unwrap().to_bytes(), root_bytes);
}

#[test]
fn v1_commit_and_tag_serialization_format_is_stable() {
    let tree = ObjectHash::from_hex("a".repeat(192));
    let commit = Object::Commit(Commit {
        tree: tree.clone(),
        parents: vec![],
        author: "Alice <alice@example.invalid>".to_string(),
        committer: "Alice <alice@example.invalid>".to_string(),
        timestamp: 1_700_000_000,
        message: "Initial".to_string(),
        pq_signature: None,
        metadata: None,
        git_source: None,
    });
    let commit_bytes = commit.to_bytes();
    let commit_json: serde_json::Value = serde_json::from_slice(&commit_bytes).unwrap();
    assert!(commit_json["Commit"]["tree"].is_string());
    assert_eq!(commit_json["Commit"]["tree"].as_str().unwrap().len(), 192);
    assert!(commit_json["Commit"].get("pq_signature").is_none());

    let commit_hash = commit.hash();
    let tag = Object::Tag(Tag {
        target: commit_hash,
        target_type: "commit".to_string(),
        tag_name: "v0.1.1".to_string(),
        tagger: "Alice <alice@example.invalid>".to_string(),
        timestamp: 1_700_000_001,
        message: "Release".to_string(),
        pq_signature: None,
        metadata: None,
        git_source: None,
    });
    let tag_json: serde_json::Value = serde_json::from_slice(&tag.to_bytes()).unwrap();
    assert_eq!(tag_json["Tag"]["tag_name"], "v0.1.1");
    assert_eq!(tag_json["Tag"]["target_type"], "commit");
}

#[test]
fn empty_index_exact_bytes_and_detached_head_snapshot() {
    let dir = TempDir::new().unwrap();
    let lit_dir = dir.path().join(".lit");
    std::fs::create_dir_all(lit_dir.join("objects")).unwrap();
    std::fs::create_dir_all(lit_dir.join("refs/heads")).unwrap();

    let empty = Index::new();
    empty.save(dir.path()).unwrap();
    let raw_index = std::fs::read(lit_dir.join("index")).unwrap();
    assert_eq!(raw_index, b"{\n  \"entries\": {}\n}");

    let commit_id = "b".repeat(192);
    lit::core::refs::set_head_detached(dir.path(), &commit_id).unwrap();
    assert_eq!(lit::core::refs::read_head(dir.path()).unwrap(), commit_id);
    assert!(lit::core::refs::get_current_branch(dir.path()).is_err());
}
