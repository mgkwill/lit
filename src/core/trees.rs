use crate::core::{Object, ObjectHash, Tree, TreeEntry};
use crate::errors::LitError;
use crate::storage::ObjectStore;
use std::collections::{BTreeMap, BTreeSet};

/// Build a canonical recursive tree hierarchy from flat repository-relative paths.
///
/// Guarantees:
/// - Deterministic lexicographical entry ordering inside every tree.
/// - Deep nesting is represented as nested `Tree` objects (never slash-joined leaf names).
/// - `160000` gitlinks are preserved without requiring the submodule object locally.
/// - File/directory collisions (e.g. `a` and `a/b`) and invalid path components are rejected.
pub fn build_flat_tree(
    store: &ObjectStore,
    entries: &[(String, TreeEntry)],
) -> Result<ObjectHash, String> {
    let mut root_files: BTreeMap<String, TreeEntry> = BTreeMap::new();
    let mut subdirs: BTreeMap<String, Vec<(String, TreeEntry)>> = BTreeMap::new();
    let mut seen_names: BTreeSet<String> = BTreeSet::new();

    for (path, entry) in entries {
        if path.is_empty() {
            return Err("Tree entry path cannot be empty".to_string());
        }
        if path.starts_with('/') || path.ends_with('/') {
            return Err(format!("Invalid tree entry path: {path}"));
        }
        if let Some((directory, rest)) = path.split_once('/') {
            validate_component(directory, path)?;
            if rest.is_empty() {
                return Err(format!("Invalid tree entry path: {path}"));
            }
            if root_files.contains_key(directory) {
                return Err(format!(
                    "Path conflict between file '{directory}' and directory '{directory}/'"
                ));
            }
            seen_names.insert(directory.to_owned());
            subdirs
                .entry(directory.to_owned())
                .or_default()
                .push((rest.to_owned(), entry.clone()));
        } else {
            validate_component(path, path)?;
            if subdirs.contains_key(path) {
                return Err(format!(
                    "Path conflict between file '{path}' and directory '{path}/'"
                ));
            }
            if root_files.contains_key(path) {
                return Err(format!("Duplicate tree entry path: {path}"));
            }
            seen_names.insert(path.clone());
            let mut normalized = entry.clone();
            normalized.name = path.clone();
            root_files.insert(path.clone(), normalized);
        }
    }

    let mut root_entries = Vec::with_capacity(seen_names.len());
    for name in seen_names {
        if let Some(file_entry) = root_files.remove(&name) {
            root_entries.push(file_entry);
        } else if let Some(children) = subdirs.remove(&name) {
            let hash = build_flat_tree(store, &children)?;
            root_entries.push(TreeEntry {
                mode: "040000".to_owned(),
                name,
                hash,
                object_type: "tree".to_owned(),
            });
        }
    }

    store.write(&Object::Tree(Tree {
        entries: root_entries,
    }))
}

/// Build a canonical recursive tree from index-style `(path, hash, mode)` triples,
/// preserving `160000` gitlinks as `object_type = "gitlink"`.
pub fn build_tree_from_index(
    store: &ObjectStore,
    entries: impl IntoIterator<Item = (String, String, String)>,
) -> Result<ObjectHash, LitError> {
    let typed: Vec<(String, TreeEntry)> = entries
        .into_iter()
        .map(|(path, hash, mode)| {
            let object_type = if mode == "160000" {
                "gitlink".to_owned()
            } else {
                "blob".to_owned()
            };
            (
                path,
                TreeEntry {
                    mode,
                    name: String::new(),
                    hash: ObjectHash::from_hex(hash),
                    object_type,
                },
            )
        })
        .collect();
    build_flat_tree(store, &typed).map_err(LitError::object)
}

/// Recursively collect all leaf tree entries including `160000` gitlinks.
pub fn collect_tree_entries_with_gitlinks(
    tree: &Tree,
    store: &ObjectStore,
    prefix: &str,
) -> Result<Vec<(String, TreeEntry)>, String> {
    let mut files = Vec::new();
    let mut seen_names = BTreeSet::new();
    for entry in &tree.entries {
        if !is_valid_tree_entry_name(&entry.name) {
            return Err(format!(
                "Invalid tree entry name {:?} under '{prefix}'",
                entry.name
            ));
        }
        if !seen_names.insert(entry.name.as_str()) {
            return Err(format!(
                "Duplicate tree entry name {:?} under '{prefix}'",
                entry.name
            ));
        }
        let path = if prefix.is_empty() {
            entry.name.clone()
        } else {
            format!("{prefix}/{}", entry.name)
        };
        match entry.object_type.as_str() {
            "blob" | "gitlink" => files.push((path, entry.clone())),
            "tree" => {
                let Object::Tree(subtree) = store.read(&entry.hash)? else {
                    return Err(format!("Expected tree at {path}"));
                };
                files.extend(collect_tree_entries_with_gitlinks(&subtree, store, &path)?);
            }
            _ => {}
        }
    }
    Ok(files)
}

/// Return `true` if a path component aliases reserved `.lit` or `.git` metadata
/// on Unix, macOS, or Windows (including trailing dots/spaces, NTFS ADS suffixes,
/// and 8.3 short-name aliases).
pub(crate) fn is_reserved_vcs_component(component: &str) -> bool {
    let base = component.split(':').next().unwrap_or(component);
    let trimmed = base.trim_end_matches(['.', ' ']);
    if trimmed.eq_ignore_ascii_case(".lit") || trimmed.eq_ignore_ascii_case(".git") {
        return true;
    }
    if let Some((stem, idx)) = trimmed.rsplit_once('~') {
        if !idx.is_empty() && idx.bytes().all(|b| b.is_ascii_digit()) {
            let s = stem.trim_end_matches(['.', ' ']);
            if s.eq_ignore_ascii_case("LIT")
                || s.eq_ignore_ascii_case("GIT")
                || s.eq_ignore_ascii_case(".LIT")
                || s.eq_ignore_ascii_case(".GIT")
            {
                return true;
            }
        }
    }
    false
}

/// Validate a single tree entry name on read or verify without rejecting legacy
/// POSIX filenames that contain backslashes.
pub(crate) fn is_valid_tree_entry_name(name: &str) -> bool {
    !name.is_empty()
        && name != "."
        && name != ".."
        && !name.contains('/')
        && !name.contains('\0')
        && !is_reserved_vcs_component(name)
}

fn validate_component(component: &str, full_path: &str) -> Result<(), String> {
    if component.is_empty() || component == "." || component == ".." || component.contains('\0') {
        return Err(format!("Invalid tree path component in '{full_path}'"));
    }
    if is_reserved_vcs_component(component) {
        return Err(format!("Reserved metadata path rejected: '{full_path}'"));
    }
    // Reject Windows drive-letter prefixes (e.g. `C:foo`) and backslash traversal on write.
    #[cfg(windows)]
    if component.contains('\\')
        || (component.len() >= 2
            && component.as_bytes()[0].is_ascii_alphabetic()
            && component.as_bytes()[1] == b':')
    {
        return Err(format!("Invalid tree path component in '{full_path}'"));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::core::Blob;
    use tempfile::TempDir;

    #[test]
    fn builds_nested_trees_deterministically_with_gitlinks() {
        let dir = TempDir::new().unwrap();
        std::fs::create_dir_all(dir.path().join(".lit/objects")).unwrap();
        let store = ObjectStore::new(dir.path());
        let blob_hash = store
            .write(&Object::Blob(Blob::new(b"hi".to_vec())))
            .unwrap();

        let entries = vec![
            (
                "a/b/c/file.txt".to_string(),
                TreeEntry {
                    mode: "100644".to_string(),
                    name: "ignored".to_string(),
                    hash: blob_hash.clone(),
                    object_type: "blob".to_string(),
                },
            ),
            (
                "submod".to_string(),
                TreeEntry {
                    mode: "160000".to_string(),
                    name: "submod".to_string(),
                    hash: ObjectHash::from_hex("a".repeat(40)),
                    object_type: "gitlink".to_string(),
                },
            ),
        ];

        let root_hash = build_flat_tree(&store, &entries).unwrap();
        let Object::Tree(root) = store.read(&root_hash).unwrap() else {
            panic!("expected root tree");
        };
        assert_eq!(root.entries.len(), 2);
        assert_eq!(root.entries[0].name, "a");
        assert_eq!(root.entries[0].object_type, "tree");
        assert_eq!(root.entries[1].name, "submod");
        assert_eq!(root.entries[1].object_type, "gitlink");
        assert_eq!(root.entries[1].mode, "160000");

        let Object::Tree(a) = store.read(&root.entries[0].hash).unwrap() else {
            panic!("expected tree a");
        };
        assert_eq!(a.entries[0].name, "b");
        let Object::Tree(b) = store.read(&a.entries[0].hash).unwrap() else {
            panic!("expected tree b");
        };
        assert_eq!(b.entries[0].name, "c");
        let Object::Tree(c) = store.read(&b.entries[0].hash).unwrap() else {
            panic!("expected tree c");
        };
        assert_eq!(c.entries[0].name, "file.txt");
        assert_eq!(c.entries[0].object_type, "blob");
    }

    #[test]
    fn rejects_file_directory_collision() {
        let dir = TempDir::new().unwrap();
        std::fs::create_dir_all(dir.path().join(".lit/objects")).unwrap();
        let store = ObjectStore::new(dir.path());
        let h = store
            .write(&Object::Blob(Blob::new(b"x".to_vec())))
            .unwrap();
        let entry = TreeEntry {
            mode: "100644".into(),
            name: String::new(),
            hash: h,
            object_type: "blob".into(),
        };
        let err = build_flat_tree(
            &store,
            &[("a".into(), entry.clone()), ("a/b".into(), entry)],
        )
        .unwrap_err();
        assert!(err.contains("conflict"), "unexpected error: {err}");
    }

    #[test]
    fn rejects_reserved_vcs_variants_windows_ads_and_83() {
        for name in [
            ".lit",
            ".LIT",
            ".lit.",
            ".lit ",
            ".git",
            ".GIT",
            ".git.",
            ".git ",
            ".lit::$DATA",
            ".git:stream",
            "LIT~1",
            "lit~2",
            "GIT~1",
            "git~9",
        ] {
            assert!(is_reserved_vcs_component(name), "expected reserved: {name}");
        }
        for safe in ["literal.txt", "git_notes.md", "my.lit.file", "src"] {
            assert!(!is_reserved_vcs_component(safe), "expected allowed: {safe}");
        }
    }
}
