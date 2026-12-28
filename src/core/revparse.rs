//! Unified revision parser for OpenLit.
//!
//! Supports:
//! - Full 192-character composite object hashes
//! - Unique abbreviated hex prefixes (>= 4 hex characters)
//! - `HEAD`
//! - `~N` / `~` (first-parent ancestry) and `^N` / `^` (Nth parent) suffixes, including chains
//!   such as `HEAD~2^1` or `main~1`
//! - Branch refs (`refs/heads/<name>`), tag refs (`refs/tags/<name>`), and remote refs
//!   (`refs/remotes/<name>`), as well as explicit `heads/`, `tags/`, `remotes/`, `refs/` forms.

use crate::core::refs::{get_lit_dir, read_head_state, read_ref, HeadState};
use crate::core::{Object, ObjectHash};
use crate::storage::ObjectStore;
use std::path::Path;

/// Minimum length for an abbreviated object hash prefix.
pub const MIN_SHORT_HASH_LEN: usize = 4;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum RevSuffix {
    /// Follow first parent `count` times (`~` / `~N`).
    Tilde(usize),
    /// Follow the 1-indexed `index`th parent (`^` / `^N`). `^0` means the commit itself.
    Caret(usize),
}

/// Resolve a revision specification to an `ObjectHash`.
///
/// Propagates real I/O, corruption, and decryption errors rather than silently
/// treating unreadable refs or HEAD as missing.
pub fn resolve_rev(repo_root: &Path, spec: &str) -> Result<ObjectHash, String> {
    let spec = spec.trim();
    if spec.is_empty() {
        return Err("Revision specification cannot be empty".to_string());
    }

    let (base, suffixes) = split_rev_suffixes(spec)?;
    if base.is_empty() {
        return Err(format!("Invalid revision specification: '{spec}'"));
    }

    let store = ObjectStore::new(repo_root);
    let mut current = resolve_base(repo_root, &store, base)?;

    if !suffixes.is_empty() {
        // Dereference annotated tags before walking commit parents.
        current = peel_to_commit(&store, current, spec)?;
        for suffix in suffixes {
            match suffix {
                RevSuffix::Tilde(count) => {
                    for _ in 0..count {
                        let commit = read_commit(&store, &current, spec)?;
                        current = commit
                            .parents
                            .first()
                            .cloned()
                            .ok_or_else(|| format!("Revision '{spec}' has no parent commit"))?;
                    }
                }
                RevSuffix::Caret(0) => {
                    let _ = read_commit(&store, &current, spec)?;
                }
                RevSuffix::Caret(index) => {
                    let commit = read_commit(&store, &current, spec)?;
                    current = commit.parents.get(index - 1).cloned().ok_or_else(|| {
                        format!("Revision '{spec}' does not have parent #{index}")
                    })?;
                }
            }
        }
    }

    Ok(current)
}

/// Resolve a revision specification and ensure it names a commit object
/// (dereferencing annotated tags when necessary).
pub fn resolve_commit(repo_root: &Path, spec: &str) -> Result<ObjectHash, String> {
    let hash = resolve_rev(repo_root, spec)?;
    let store = ObjectStore::new(repo_root);
    peel_to_commit(&store, hash, spec)
}

fn split_rev_suffixes(spec: &str) -> Result<(&str, Vec<RevSuffix>), String> {
    let first_op = spec.find(['~', '^']);
    let Some(pos) = first_op else {
        return Ok((spec, Vec::new()));
    };

    let base = &spec[..pos];
    let mut rest = &spec[pos..];
    let mut suffixes = Vec::new();

    while !rest.is_empty() {
        let mut chars = rest.chars();
        let op = chars
            .next()
            .ok_or_else(|| format!("Invalid revision specification: '{spec}'"))?;
        rest = chars.as_str();

        let digit_len = rest.bytes().take_while(|b| b.is_ascii_digit()).count();
        let count = if digit_len == 0 {
            1usize
        } else {
            let num_str = &rest[..digit_len];
            rest = &rest[digit_len..];
            num_str
                .parse::<usize>()
                .map_err(|_| format!("Invalid revision count in '{spec}'"))?
        };

        match op {
            '~' => suffixes.push(RevSuffix::Tilde(count)),
            '^' => suffixes.push(RevSuffix::Caret(count)),
            _ => return Err(format!("Invalid revision operator in '{spec}'")),
        }

        if !rest.is_empty() && !rest.starts_with('~') && !rest.starts_with('^') {
            return Err(format!("Invalid revision suffix in '{spec}'"));
        }
    }

    Ok((base, suffixes))
}

fn resolve_base(repo_root: &Path, store: &ObjectStore, base: &str) -> Result<ObjectHash, String> {
    if base == "HEAD" {
        return match read_head_state(repo_root)? {
            HeadState::Attached { target, .. } | HeadState::Detached { target } => {
                Ok(ObjectHash::from_hex(target))
            }
            HeadState::Unborn { branch } => Err(format!(
                "Branch '{branch}' does not have any commits yet (unborn HEAD)"
            )),
        };
    }

    // Full 192-char composite hash.
    if ObjectHash::is_full_hex(base) {
        let normalized = base.to_ascii_lowercase();
        let hash = ObjectHash::from_hex(normalized);
        if store.exists(&hash) {
            return Ok(hash);
        }
        return Err(format!("Object '{base}' not found"));
    }

    // Explicit ref namespace forms.
    if let Some(explicit) = base.strip_prefix("refs/") {
        if let Some(hash) = try_read_ref(repo_root, explicit)? {
            return Ok(ObjectHash::from_hex(hash));
        }
    } else if base.starts_with("heads/")
        || base.starts_with("tags/")
        || base.starts_with("remotes/")
    {
        if let Some(hash) = try_read_ref(repo_root, base)? {
            return Ok(ObjectHash::from_hex(hash));
        }
    }

    // Standard ref lookup order: heads, tags, remotes.
    for prefix in ["heads/", "tags/", "remotes/"] {
        let candidate = format!("{prefix}{base}");
        if let Some(hash) = try_read_ref(repo_root, &candidate)? {
            return Ok(ObjectHash::from_hex(hash));
        }
    }

    // Unique abbreviated hex hash prefix.
    if base.len() >= MIN_SHORT_HASH_LEN && base.bytes().all(|b| b.is_ascii_hexdigit()) {
        return resolve_abbreviated_hash(store, base);
    }

    Err(format!("Cannot resolve revision '{base}'"))
}

/// Read a ref if its file exists on disk, returning `Ok(None)` strictly on `NotFound`
/// and propagating real I/O, corruption, or decryption errors.
fn try_read_ref(repo_root: &Path, ref_name: &str) -> Result<Option<String>, String> {
    if ref_name.is_empty()
        || ref_name.starts_with('/')
        || ref_name.ends_with('/')
        || ref_name.contains("..")
        || ref_name.contains('\\')
    {
        return Ok(None);
    }
    let path =
        crate::core::refs::win_long_path(&get_lit_dir(repo_root).join("refs").join(ref_name));
    match std::fs::symlink_metadata(&path) {
        Ok(meta) if meta.is_file() => read_ref(repo_root, ref_name).map(Some),
        Ok(_) => Ok(None),
        Err(e)
            if matches!(
                e.kind(),
                std::io::ErrorKind::NotFound | std::io::ErrorKind::NotADirectory
            ) =>
        {
            Ok(None)
        }
        #[cfg(unix)]
        Err(e) if e.raw_os_error() == Some(libc::ENOTDIR) => Ok(None),
        Err(e) => Err(format!("Failed to inspect reference '{ref_name}': {e}")),
    }
}

fn resolve_abbreviated_hash(store: &ObjectStore, prefix: &str) -> Result<ObjectHash, String> {
    let prefix_lower = prefix.to_ascii_lowercase();
    let objects = store.list()?;
    let mut matches: Vec<ObjectHash> = objects
        .into_iter()
        .filter(|h| h.as_str().starts_with(&prefix_lower))
        .collect();
    matches.sort_by(|a, b| a.as_str().cmp(b.as_str()));

    match matches.len() {
        0 => Err(format!("Object prefix '{prefix}' not found")),
        1 => Ok(matches.remove(0)),
        n => {
            let sample: Vec<String> = matches.iter().take(5).map(|h| h.short()).collect();
            Err(format!(
                "Ambiguous object prefix '{prefix}' matches {n} objects (e.g., {})",
                sample.join(", ")
            ))
        }
    }
}

fn read_commit(
    store: &ObjectStore,
    hash: &ObjectHash,
    spec: &str,
) -> Result<crate::core::Commit, String> {
    match store.read(hash)? {
        Object::Commit(commit) => Ok(commit),
        other => Err(format!(
            "Revision '{spec}' resolved to a {} object, expected commit",
            other.type_name()
        )),
    }
}

fn peel_to_commit(
    store: &ObjectStore,
    mut hash: ObjectHash,
    spec: &str,
) -> Result<ObjectHash, String> {
    for _ in 0..8 {
        match store.read(&hash)? {
            Object::Commit(_) => return Ok(hash),
            Object::Tag(tag) => hash = tag.target,
            other => {
                return Err(format!(
                    "Revision '{spec}' resolved to a {} object, expected commit",
                    other.type_name()
                ))
            }
        }
    }
    Err(format!("Tag indirection limit exceeded for '{spec}'"))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::core::refs::{set_head_detached, update_head, write_ref};
    use crate::core::{Blob, Commit, Tag, Tree};
    use tempfile::TempDir;

    fn setup_repo() -> (TempDir, ObjectStore, ObjectHash, ObjectHash, ObjectHash) {
        let dir = TempDir::new().unwrap();
        std::fs::create_dir_all(dir.path().join(".lit/objects")).unwrap();
        std::fs::create_dir_all(dir.path().join(".lit/refs/heads")).unwrap();
        std::fs::create_dir_all(dir.path().join(".lit/refs/tags")).unwrap();
        std::fs::create_dir_all(dir.path().join(".lit/refs/remotes/origin")).unwrap();
        let store = ObjectStore::new(dir.path());

        let b1 = store
            .write(&Object::Blob(Blob::new(b"v1".to_vec())))
            .unwrap();
        let mut t1 = Tree::new();
        t1.add_entry("100644".into(), "a.txt".into(), b1, "blob".into());
        let t1h = store.write(&Object::Tree(t1)).unwrap();
        let c1 = store
            .write(&Object::Commit(Commit::new(
                t1h,
                vec![],
                "alice".into(),
                "root".into(),
            )))
            .unwrap();

        let b2 = store
            .write(&Object::Blob(Blob::new(b"v2".to_vec())))
            .unwrap();
        let mut t2 = Tree::new();
        t2.add_entry("100644".into(), "a.txt".into(), b2, "blob".into());
        let t2h = store.write(&Object::Tree(t2)).unwrap();
        let c2 = store
            .write(&Object::Commit(Commit::new(
                t2h.clone(),
                vec![c1.clone()],
                "alice".into(),
                "side".into(),
            )))
            .unwrap();

        let c3 = store
            .write(&Object::Commit(Commit::new(
                t2h,
                vec![c1.clone(), c2.clone()],
                "alice".into(),
                "merge".into(),
            )))
            .unwrap();

        write_ref(dir.path(), "heads/main", c3.as_str()).unwrap();
        write_ref(dir.path(), "heads/side", c2.as_str()).unwrap();
        write_ref(dir.path(), "remotes/origin/main", c1.as_str()).unwrap();
        let tag = store
            .write(&Object::Tag(Tag::new(
                c1.clone(),
                "commit".into(),
                "v1.0".into(),
                "alice".into(),
                "release".into(),
            )))
            .unwrap();
        write_ref(dir.path(), "tags/v1.0", tag.as_str()).unwrap();
        update_head(dir.path(), "main").unwrap();

        (dir, store, c1, c2, c3)
    }

    #[test]
    fn resolves_full_short_refs_and_ancestry() {
        let (dir, _store, c1, c2, c3) = setup_repo();
        let root = dir.path();

        assert_eq!(resolve_rev(root, c3.as_str()).unwrap(), c3);
        assert_eq!(resolve_rev(root, &c3.as_str()[..16]).unwrap(), c3);
        assert_eq!(resolve_rev(root, "HEAD").unwrap(), c3);
        assert_eq!(resolve_rev(root, "HEAD~1").unwrap(), c1);
        assert_eq!(resolve_rev(root, "HEAD~").unwrap(), c1);
        assert_eq!(resolve_rev(root, "HEAD^1").unwrap(), c1);
        assert_eq!(resolve_rev(root, "HEAD^2").unwrap(), c2);
        assert_eq!(resolve_rev(root, "HEAD^2~1").unwrap(), c1);
        assert_eq!(resolve_rev(root, "main").unwrap(), c3);
        assert_eq!(resolve_rev(root, "side").unwrap(), c2);
        assert_eq!(resolve_rev(root, "origin/main").unwrap(), c1);
        assert_eq!(resolve_commit(root, "v1.0").unwrap(), c1);
        assert!(resolve_rev(root, "HEAD~5").is_err());
        assert!(resolve_rev(root, "missing").is_err());

        set_head_detached(root, c2.as_str()).unwrap();
        assert_eq!(resolve_rev(root, "HEAD").unwrap(), c2);
        assert_eq!(resolve_rev(root, "HEAD^").unwrap(), c1);
    }

    #[test]
    fn rejects_unborn_and_corrupt_head() {
        let dir = TempDir::new().unwrap();
        std::fs::create_dir_all(dir.path().join(".lit/objects")).unwrap();
        std::fs::create_dir_all(dir.path().join(".lit/refs/heads")).unwrap();
        update_head(dir.path(), "main").unwrap();
        assert!(resolve_rev(dir.path(), "HEAD")
            .unwrap_err()
            .contains("unborn"));

        std::fs::write(dir.path().join(".lit/HEAD"), "not-a-valid-ref").unwrap();
        assert!(resolve_rev(dir.path(), "HEAD").is_err());
    }
}
