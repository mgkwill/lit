/// File-based and unified transport for local, file://, HTTPS, SSH, and lit:// repositories.
use crate::core::refs::ExpectedRef;
use crate::core::{Object, ObjectHash};
use crate::storage::ObjectStore;
use std::cell::RefCell;
use std::collections::{HashSet, VecDeque};
use std::fs;
use std::path::{Path, PathBuf};

/// Default commit-frontier size sent during Transport v2 negotiation.
pub const DEFAULT_FRONTIER_COMMITS: usize = 128;

/// Transport protocol type.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TransportKind {
    Local,
    Https,
    Ssh,
    Lit,
}

/// Detect the transport protocol from a URL.
pub fn detect_transport(url: &str) -> TransportKind {
    if crate::network::https::is_https_url(url) {
        TransportKind::Https
    } else if crate::network::ssh::is_ssh_url(url) {
        TransportKind::Ssh
    } else if crate::network::lit_protocol::is_lit_url(url) {
        TransportKind::Lit
    } else {
        TransportKind::Local
    }
}

/// Validate and resolve a remote URL, returning a local path for file-based
/// transports. For network transports (HTTPS, SSH, lit://), use
/// `RemoteRepo::open()` instead — this function only resolves local paths.
pub fn resolve_url(url: &str) -> Result<PathBuf, String> {
    match detect_transport(url) {
        TransportKind::Local => resolve_path(url),
        TransportKind::Https => Err(format!(
            "HTTPS URLs cannot be resolved to a local path. \
             Use RemoteRepo::open() for '{url}' instead."
        )),
        TransportKind::Ssh => Err(format!(
            "SSH URLs cannot be resolved to a local path. \
             Use RemoteRepo::open() for '{url}' instead."
        )),
        TransportKind::Lit => Err(format!(
            "lit:// URLs cannot be resolved to a local path. \
             Use RemoteRepo::open() for '{url}' instead."
        )),
    }
}

/// Resolve a remote URL to a local path.
pub fn resolve_path(url: &str) -> Result<PathBuf, String> {
    let path = if let Some(stripped) = url.strip_prefix("file://") {
        let local_stripped = stripped.strip_prefix("localhost").unwrap_or(stripped);
        url::Url::parse(url)
            .ok()
            .filter(|parsed| {
                local_stripped.starts_with('/')
                    && !local_stripped.starts_with("//")
                    && matches!(parsed.host_str(), None | Some("localhost"))
                    && parsed.query().is_none()
                    && parsed.fragment().is_none()
            })
            .and_then(|parsed| {
                if parsed.host_str() == Some("localhost") {
                    Some(PathBuf::from(parsed.path()))
                } else {
                    parsed.to_file_path().ok()
                }
            })
            .unwrap_or_else(|| PathBuf::from(local_stripped))
    } else {
        PathBuf::from(url)
    };

    let canonical = path
        .canonicalize()
        .map_err(|e| format!("Cannot resolve remote path '{url}': {e}"))?;

    if !canonical.join(".lit").exists() {
        return Err(format!(
            "'{}' does not appear to be a Lit repository",
            canonical.display()
        ));
    }

    Ok(canonical)
}

/// Find all objects reachable from `start` (commits, trees, blobs, tags) excluding `known`.
pub fn walk_commit_graph(
    store: &ObjectStore,
    start: &ObjectHash,
    known: &HashSet<String>,
) -> Result<Vec<ObjectHash>, String> {
    let mut to_visit = vec![start.clone()];
    let mut visited: HashSet<String> = known.clone();
    let mut result = Vec::new();

    while let Some(hash) = to_visit.pop() {
        if visited.contains(hash.as_str()) {
            continue;
        }
        visited.insert(hash.as_str().to_string());

        let obj = store.read_verified(&hash)?;
        result.push(hash.clone());

        match &obj {
            Object::Commit(commit) => {
                to_visit.push(commit.tree.clone());
                for parent in &commit.parents {
                    to_visit.push(parent.clone());
                }
            }
            Object::Tree(tree) => {
                for entry in &tree.entries {
                    if entry.mode != "160000" {
                        to_visit.push(entry.hash.clone());
                    }
                }
            }
            Object::Tag(tag) => {
                to_visit.push(tag.target.clone());
            }
            Object::Blob(_) => {}
        }
    }

    Ok(result)
}

/// Collect a compact commit/tag frontier from local refs instead of dumping the full object store.
pub fn collect_commit_frontier(
    repo_path: &Path,
    store: &ObjectStore,
    max_commits: usize,
) -> Vec<String> {
    let mut queue = VecDeque::new();
    let mut seen = HashSet::new();
    let mut frontier = Vec::new();

    let push_seed = |h: String, queue: &mut VecDeque<String>, seen: &mut HashSet<String>| {
        if ObjectHash::is_full_hex(&h)
            && h.bytes().all(|b| !b.is_ascii_uppercase())
            && seen.insert(h.clone())
        {
            queue.push_back(h);
        }
    };

    if let Ok(head) = crate::core::refs::read_head(repo_path) {
        push_seed(head, &mut queue, &mut seen);
    }
    for prefix in ["heads", "tags"] {
        if let Ok(refs) = crate::core::refs::list_refs(repo_path, prefix) {
            for r in refs {
                push_seed(r.hash, &mut queue, &mut seen);
            }
        }
    }
    let remotes_dir = repo_path.join(".lit").join("refs").join("remotes");
    if let Ok(entries) = fs::read_dir(&remotes_dir) {
        for entry in entries.flatten() {
            if entry.file_type().map(|t| t.is_dir()).unwrap_or(false) {
                let name = entry.file_name().to_string_lossy().to_string();
                if let Ok(refs) =
                    crate::core::refs::list_refs(repo_path, &format!("remotes/{name}"))
                {
                    for r in refs {
                        push_seed(r.hash, &mut queue, &mut seen);
                    }
                }
            }
        }
    }

    while let Some(hash_str) = queue.pop_front() {
        if frontier.len() >= max_commits {
            break;
        }
        let hash = ObjectHash::from_hex(hash_str.clone());
        let Ok(obj) = store.read(&hash) else {
            continue;
        };
        frontier.push(hash_str);
        match obj {
            Object::Commit(commit) => {
                for parent in commit.parents {
                    push_seed(parent.as_str().to_string(), &mut queue, &mut seen);
                }
            }
            Object::Tag(tag) => {
                push_seed(tag.target.as_str().to_string(), &mut queue, &mut seen);
            }
            _ => {}
        }
    }

    frontier
}

/// Copy objects from source store to destination store, verifying integrity and skipping existing.
pub fn transfer_objects(
    src_store: &ObjectStore,
    dst_store: &ObjectStore,
    objects: &[ObjectHash],
) -> Result<usize, String> {
    let mut count = 0;
    for hash in objects {
        if !ObjectHash::is_full_hex(hash.as_str()) {
            return Err(format!("Invalid 192-hex object hash: {}", hash.as_str()));
        }
        if !dst_store.exists(hash) {
            let obj = src_store.read_verified(hash)?;
            dst_store.write(&obj)?;
            count += 1;
        }
    }
    Ok(count)
}

/// List all ref hashes that a destination already has (for negotiation).
pub fn collect_known_hashes(repo_path: &Path) -> HashSet<String> {
    let mut known = HashSet::new();
    for prefix in ["heads", "tags"] {
        if let Ok(refs) = crate::core::refs::list_refs(repo_path, prefix) {
            for r in refs {
                known.insert(r.hash);
            }
        }
    }
    let remotes_dir = repo_path.join(".lit").join("refs").join("remotes");
    if remotes_dir.exists() {
        if let Ok(entries) = fs::read_dir(&remotes_dir) {
            for entry in entries.flatten() {
                if entry.file_type().map(|t| t.is_dir()).unwrap_or(false) {
                    let remote_name = entry.file_name().to_string_lossy().to_string();
                    if let Ok(refs) =
                        crate::core::refs::list_refs(repo_path, &format!("remotes/{remote_name}"))
                    {
                        for r in refs {
                            known.insert(r.hash);
                        }
                    }
                }
            }
        }
    }
    known
}

/// Read a remote's ref (branch tip).
pub fn read_remote_ref(remote_path: &Path, branch: &str) -> Result<String, String> {
    crate::core::refs::read_ref(remote_path, &format!("heads/{branch}"))
}

/// List all branches on a remote.
pub fn list_remote_branches(remote_path: &Path) -> Result<Vec<(String, String)>, String> {
    let refs = crate::core::refs::list_refs(remote_path, "heads")?;
    Ok(refs.into_iter().map(|r| (r.name, r.hash)).collect())
}

/// Update a remote-tracking ref.
pub fn update_remote_tracking_ref(
    repo_path: &Path,
    remote_name: &str,
    branch: &str,
    hash: &str,
) -> Result<(), String> {
    crate::core::refs::write_ref(repo_path, &format!("remotes/{remote_name}/{branch}"), hash)
}

/// Update a ref on a local remote repository with CAS and fast-forward enforcement.
pub fn update_remote_branch_ref(
    remote_path: &Path,
    branch: &str,
    hash: &str,
    force: bool,
) -> Result<(), String> {
    update_remote_branch_ref_cas(remote_path, branch, hash, None, force)
}

/// Verify full typed object-graph closure from `roots` using `store.read_verified`.
/// Enforces commit/tree/tag/blob type constraints, safe tree entry names, mode/type
/// consistency, and valid 40-hex SHA-1 gitlink IDs without requiring submodule objects.
pub(crate) fn verify_object_closure(
    store: &ObjectStore,
    roots: &[ObjectHash],
) -> Result<(), String> {
    let mut visited: HashSet<String> = HashSet::new();
    let mut stack: Vec<(ObjectHash, Option<&'static str>)> =
        roots.iter().cloned().map(|h| (h, None)).collect();

    while let Some((hash, expected_kind)) = stack.pop() {
        let hash_str = hash.as_str();
        if !ObjectHash::is_full_hex(hash_str) || hash_str.bytes().any(|b| b.is_ascii_uppercase()) {
            return Err(format!("Invalid 192-hex object hash: {hash_str}"));
        }
        let is_new = visited.insert(hash_str.to_string());
        if !is_new && expected_kind.is_none() {
            continue;
        }
        let obj = store.read_verified(&hash)?;
        if let Some(want) = expected_kind {
            if obj.type_name() != want {
                return Err(format!(
                    "Object type mismatch for {hash_str}: expected {want}, got {}",
                    obj.type_name()
                ));
            }
        }
        if !is_new {
            continue;
        }
        match obj {
            Object::Commit(commit) => {
                stack.push((commit.tree, Some("tree")));
                for parent in commit.parents {
                    stack.push((parent, Some("commit")));
                }
            }
            Object::Tree(tree) => {
                for entry in tree.entries {
                    validate_tree_entry(&entry)?;
                    if entry.mode == "160000" {
                        continue;
                    }
                    let want = if matches!(entry.mode.as_str(), "040000" | "40000") {
                        "tree"
                    } else {
                        "blob"
                    };
                    stack.push((entry.hash, Some(want)));
                }
            }
            Object::Tag(tag) => {
                let want = match tag.target_type.as_str() {
                    "commit" => Some("commit"),
                    "tree" => Some("tree"),
                    "blob" => Some("blob"),
                    "tag" => Some("tag"),
                    other => {
                        return Err(format!(
                            "Invalid tag target type '{other}' in tag {hash_str}"
                        ));
                    }
                };
                stack.push((tag.target, want));
            }
            Object::Blob(_) => {}
        }
    }
    Ok(())
}

/// Validate a single tree entry's name, mode, object type, and hash format.
pub(crate) fn validate_tree_entry(entry: &crate::core::TreeEntry) -> Result<(), String> {
    let name = &entry.name;
    if name.is_empty()
        || name.contains(['/', '\\', '\0'])
        || matches!(name.as_str(), "." | "..")
        || crate::core::trees::is_reserved_vcs_component(name)
    {
        return Err(format!("Invalid tree entry name: '{name}'"));
    }
    match (entry.mode.as_str(), entry.object_type.as_str()) {
        ("160000", "gitlink") => {
            let oid = entry.hash.as_str();
            if oid.len() != 40 || !oid.bytes().all(|b| b.is_ascii_hexdigit()) {
                return Err(format!("Invalid gitlink SHA-1 ID for '{name}': '{oid}'"));
            }
        }
        ("040000" | "40000", "tree") => {
            if !ObjectHash::is_full_hex(entry.hash.as_str()) {
                return Err(format!("Invalid tree hash for '{name}'"));
            }
        }
        ("100644" | "100755" | "120000", "blob") => {
            if !ObjectHash::is_full_hex(entry.hash.as_str()) {
                return Err(format!("Invalid blob hash for '{name}'"));
            }
        }
        (mode, kind) => {
            return Err(format!(
                "Invalid tree entry mode/type ({mode}/{kind}) for '{name}'"
            ));
        }
    }
    Ok(())
}

/// Update a branch ref on a local remote repository with optional CAS expectation.
pub fn update_remote_branch_ref_cas(
    remote_path: &Path,
    branch: &str,
    hash: &str,
    expected: Option<ExpectedRef>,
    force: bool,
) -> Result<(), String> {
    let _lock =
        crate::commands::transaction::lock_writes(remote_path).map_err(|e| e.to_string())?;
    let store = ObjectStore::new(remote_path);
    let next = ObjectHash::from_hex(hash.to_owned());
    if !matches!(store.read_verified(&next), Ok(Object::Commit(_))) {
        return Err("Push rejected: branch tip must name an existing commit".into());
    }
    verify_object_closure(&store, std::slice::from_ref(&next))
        .map_err(|e| format!("Push rejected: incomplete or invalid object graph: {e}"))?;
    let reference = format!("heads/{branch}");
    let current = crate::core::read_ref(remote_path, &reference).ok();
    if !force {
        if let Some(ref old) = current {
            if !is_fast_forward_push(&store, &next, &ObjectHash::from_hex(old.clone()))? {
                return Err("Push rejected: non-fast-forward update".into());
            }
        }
    }
    let cas = expected.unwrap_or_else(|| {
        if force {
            ExpectedRef::Any
        } else {
            current.map_or(ExpectedRef::Absent, ExpectedRef::Exact)
        }
    });
    let initialize_head = if !remote_path.join(".lit/HEAD").exists() {
        let branches = list_remote_branches(remote_path)?;
        if branches.is_empty() {
            Some(format!("ref: refs/heads/{branch}"))
        } else {
            read_remote_head(remote_path).ok()
        }
    } else {
        None
    };
    crate::core::refs::write_ref_cas_locked(remote_path, &reference, cas, hash)?;
    if let Some(head) = initialize_head {
        let head_path = remote_path.join(".lit").join("HEAD");
        if head_path.symlink_metadata().is_err() {
            // Use the shared key-write guard and encrypted-ref format so encrypted bare
            // repositories initialize encrypted HEAD instead of leaking plaintext.
            let _key_guard = crate::crypto::encryption::lock_key_writes(remote_path, false)
                .map_err(|e| format!("Lock encryption key: {e}"))?;
            crate::crypto::encryption::require_rotation_complete(remote_path)?;
            let enc = crate::crypto::encryption::EncryptionConfig::load(remote_path)
                .map_err(|e| e.to_string())?;
            let content = format!("{head}\n");
            let bytes = if enc.enabled {
                let manager = crate::crypto::encryption::EncryptionManager::for_repository(
                    remote_path,
                    None,
                    true,
                )?;
                manager.encrypt(content.as_bytes())?
            } else {
                content.into_bytes()
            };
            use std::io::Write;
            let dir = remote_path.join(".lit");
            let mut prepared = tempfile::NamedTempFile::new_in(&dir).map_err(|e| e.to_string())?;
            #[cfg(unix)]
            if enc.enabled {
                use std::os::unix::fs::PermissionsExt;
                prepared
                    .as_file()
                    .set_permissions(fs::Permissions::from_mode(0o600))
                    .map_err(|e| e.to_string())?;
            }
            prepared.write_all(&bytes).map_err(|e| e.to_string())?;
            prepared.as_file().sync_all().map_err(|e| e.to_string())?;
            if let Err(error) = prepared.persist_noclobber(dir.join("HEAD")) {
                if error.error.kind() != std::io::ErrorKind::AlreadyExists {
                    return Err(format!("Initialize remote HEAD: {}", error.error));
                }
            }
        }
    }
    Ok(())
}

/// Check if a push would be a fast-forward.
pub fn is_fast_forward_push(
    store: &ObjectStore,
    new_hash: &ObjectHash,
    old_hash: &ObjectHash,
) -> Result<bool, String> {
    crate::core::merge::is_ancestor(store, old_hash, new_hash)
}

/// Read HEAD from a remote repo (for clone).
pub fn read_remote_head(remote_path: &Path) -> Result<String, String> {
    let head_path = remote_path.join(".lit").join("HEAD");
    match crate::core::refs::read_ref_file(remote_path, &head_path) {
        Ok(content) => Ok(content.trim().to_string()),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            let branches = list_remote_branches(remote_path)?;
            match branches.as_slice() {
                [] => Ok("ref: refs/heads/main".to_owned()),
                [(branch, _)] => Ok(format!("ref: refs/heads/{branch}")),
                _ if branches.iter().any(|(branch, _)| branch == "main") => {
                    Ok("ref: refs/heads/main".to_owned())
                }
                _ => Err("Remote HEAD is missing and its default branch is ambiguous".to_owned()),
            }
        }
        Err(e) => Err(format!("Failed to read remote HEAD: {e}")),
    }
}

/// Ensure any `160000` gitlink entries from `commit_hash` are recorded in the index
/// (preserving them even when `status::head_entries` skips gitlinks).
pub(crate) fn sync_gitlinks_into_index(repo_root: &Path, commit_hash: &str) -> Result<(), String> {
    let store = ObjectStore::new(repo_root);
    let Ok(Object::Commit(commit)) = store.read(&ObjectHash::from_hex(commit_hash.to_owned()))
    else {
        return Ok(());
    };
    let Ok(Object::Tree(tree)) = store.read(&commit.tree) else {
        return Ok(());
    };
    let entries = crate::core::trees::collect_tree_entries_with_gitlinks(&tree, &store, "")?;
    let mut index = crate::storage::Index::load(repo_root)?;
    let mut changed = false;
    for (path, entry) in entries {
        if entry.mode == "160000" || entry.object_type == "gitlink" {
            index.add(path, entry.hash.to_string(), "160000".to_string());
            changed = true;
        }
    }
    if changed {
        index.save(repo_root)?;
    }
    Ok(())
}

// ── RemoteRepo — unified abstraction for file, HTTP, SSH, and lit:// remotes ──

/// A reference on a remote (kind + name + hash).
#[derive(Debug, Clone)]
pub struct RemoteRef {
    pub kind: String,
    pub name: String,
    pub hash: String,
}

/// A remote repository accessed via filesystem, HTTP, SSH, or `lit://`.
pub enum RemoteRepo {
    File {
        path: PathBuf,
    },
    Http {
        base_url: String,
        token: Option<String>,
    },
    Ssh {
        pipe: RefCell<crate::network::ssh::SshPipe>,
    },
    Lit {
        conn: RefCell<crate::network::lit_protocol::LitConnection>,
    },
}

impl RemoteRepo {
    /// Create a `RemoteRepo` from a URL, auto-detecting transport type.
    pub fn open(url: &str) -> Result<Self, String> {
        match detect_transport(url) {
            TransportKind::Local => {
                let path = resolve_path(url)?;
                crate::core::repository_format::require_supported(&path)?;
                Ok(RemoteRepo::File { path })
            }
            TransportKind::Https => {
                let base = url.trim_end_matches('/').to_string();
                let token = std::env::var("LIT_TOKEN").ok().filter(|s| !s.is_empty());
                if token.is_some() && base.starts_with("http://") {
                    let host = url::Url::parse(&base)
                        .ok()
                        .and_then(|u| u.host_str().map(str::to_ascii_lowercase))
                        .unwrap_or_default();
                    let host_clean = host.trim_start_matches('[').trim_end_matches(']');
                    let is_loopback = matches!(host_clean, "127.0.0.1" | "localhost" | "::1");
                    let allow_plaintext = std::env::var("LIT_ALLOW_PLAINTEXT_TOKEN")
                        .ok()
                        .is_some_and(|v| v == "1" || v.eq_ignore_ascii_case("true"));
                    if !is_loopback && !allow_plaintext {
                        return Err(
                            "Refusing to send LIT_TOKEN over plaintext http:// to non-loopback host (set LIT_ALLOW_PLAINTEXT_TOKEN=1 to override)"
                                .to_string(),
                        );
                    }
                }
                Ok(RemoteRepo::Http {
                    base_url: base,
                    token,
                })
            }
            TransportKind::Ssh => {
                let parsed = crate::network::ssh::parse_ssh_url(url)?;
                let pipe = crate::network::ssh::SshPipe::open(&parsed)?;
                Ok(RemoteRepo::Ssh {
                    pipe: RefCell::new(pipe),
                })
            }
            TransportKind::Lit => {
                let parsed = crate::network::lit_protocol::parse_lit_url(url)?;
                let conn = crate::network::lit_protocol::LitConnection::open(&parsed)?;
                Ok(RemoteRepo::Lit {
                    conn: RefCell::new(conn),
                })
            }
        }
    }

    /// List refs (branches and/or tags) on the remote.
    pub fn list_refs(&self, kind: &str) -> Result<Vec<RemoteRef>, String> {
        match self {
            RemoteRepo::File { path } => {
                let mut result = Vec::new();
                if kind == "all" || kind == "heads" {
                    for r in crate::core::refs::list_refs(path, "heads")? {
                        result.push(RemoteRef {
                            kind: "heads".into(),
                            name: r.name,
                            hash: r.hash,
                        });
                    }
                }
                if kind == "all" || kind == "tags" {
                    for r in crate::core::refs::list_refs(path, "tags")? {
                        result.push(RemoteRef {
                            kind: "tags".into(),
                            name: r.name,
                            hash: r.hash,
                        });
                    }
                }
                Ok(result)
            }
            RemoteRepo::Http { base_url, token } => {
                crate::network::https::list_refs_http(base_url, kind, token.as_deref())
            }
            RemoteRepo::Ssh { pipe } => {
                crate::network::ssh::list_refs_ssh(&mut pipe.borrow_mut(), kind)
            }
            RemoteRepo::Lit { conn } => {
                crate::network::lit_protocol::list_refs_lit(&mut conn.borrow_mut(), kind)
            }
        }
    }

    /// List branches on the remote.
    pub fn list_branches(&self) -> Result<Vec<(String, String)>, String> {
        let refs = self.list_refs("heads")?;
        Ok(refs.into_iter().map(|r| (r.name, r.hash)).collect())
    }

    /// Read a branch ref on the remote.
    pub fn read_branch_ref(&self, branch: &str) -> Result<String, String> {
        match self {
            RemoteRepo::File { path } => read_remote_ref(path, branch),
            RemoteRepo::Http { base_url, token } => {
                crate::network::https::read_ref_http(base_url, branch, token.as_deref())
            }
            RemoteRepo::Ssh { pipe } => {
                crate::network::ssh::read_ref_ssh(&mut pipe.borrow_mut(), branch)
            }
            RemoteRepo::Lit { conn } => {
                crate::network::lit_protocol::read_ref_lit(&mut conn.borrow_mut(), branch)
            }
        }
    }

    /// Read HEAD from the remote.
    pub fn read_head(&self) -> Result<String, String> {
        match self {
            RemoteRepo::File { path } => read_remote_head(path),
            RemoteRepo::Http { base_url, token } => {
                crate::network::https::read_head_http(base_url, token.as_deref())
            }
            RemoteRepo::Ssh { pipe } => crate::network::ssh::read_head_ssh(&mut pipe.borrow_mut()),
            RemoteRepo::Lit { conn } => {
                crate::network::lit_protocol::read_head_lit(&mut conn.borrow_mut())
            }
        }
    }

    /// Update a branch ref on the remote.
    pub fn update_branch_ref(&self, branch: &str, hash: &str, force: bool) -> Result<(), String> {
        self.update_ref_cas("heads", branch, hash, None, force)
    }

    /// Update a branch or tag ref on the remote with compare-and-swap expectation.
    pub fn update_ref_cas(
        &self,
        kind: &str,
        name: &str,
        hash: &str,
        expected: Option<&ExpectedRef>,
        force: bool,
    ) -> Result<(), String> {
        match self {
            RemoteRepo::File { path } => {
                if kind == "heads" {
                    update_remote_branch_ref_cas(path, name, hash, expected.cloned(), force)
                } else if kind == "tags" {
                    let _lock = crate::commands::transaction::lock_writes(path)
                        .map_err(|e| e.to_string())?;
                    let store = ObjectStore::new(path);
                    let next = ObjectHash::from_hex(hash.to_owned());
                    if !matches!(
                        store.read_verified(&next),
                        Ok(Object::Commit(_) | Object::Tag(_))
                    ) {
                        return Err(
                            "Push rejected: tag target must name an existing commit or tag".into(),
                        );
                    }
                    verify_object_closure(&store, std::slice::from_ref(&next)).map_err(|e| {
                        format!("Push rejected: incomplete or invalid tag graph: {e}")
                    })?;
                    let cas = expected.cloned().unwrap_or(if force {
                        ExpectedRef::Any
                    } else {
                        ExpectedRef::Absent
                    });
                    crate::core::refs::write_ref_cas_locked(
                        path,
                        &format!("tags/{name}"),
                        cas,
                        hash,
                    )
                } else {
                    Err(format!("Unsupported ref kind: {kind}"))
                }
            }
            RemoteRepo::Http { base_url, token } => crate::network::https::update_ref_cas_http(
                base_url,
                kind,
                name,
                hash,
                expected,
                force,
                token.as_deref(),
            ),
            RemoteRepo::Ssh { pipe } => crate::network::ssh::update_ref_cas_ssh(
                &mut pipe.borrow_mut(),
                kind,
                name,
                hash,
                expected,
                force,
            ),
            RemoteRepo::Lit { conn } => crate::network::lit_protocol::update_ref_cas_lit(
                &mut conn.borrow_mut(),
                kind,
                name,
                hash,
                expected,
                force,
            ),
        }
    }

    /// Delete a branch or tag ref on the remote with optional CAS.
    pub fn delete_ref(
        &self,
        kind: &str,
        name: &str,
        expected: Option<&ExpectedRef>,
    ) -> Result<(), String> {
        match self {
            RemoteRepo::File { path } => {
                if !matches!(kind, "heads" | "tags")
                    || !crate::commands::transport_server::is_valid_ref(name)
                {
                    return Err(format!("Invalid ref target: {kind}/{name}"));
                }
                let _lock =
                    crate::commands::transaction::lock_writes(path).map_err(|e| e.to_string())?;
                if kind == "heads" {
                    if let Ok(cur) = crate::core::refs::get_current_branch(path) {
                        if cur == name {
                            return Err(format!("Refusing to delete checked-out branch '{name}'"));
                        }
                    }
                }
                let reference = format!("{kind}/{name}");
                let refs_root = path.join(".lit").join("refs").join(kind);
                let ref_file = refs_root.join(name);
                if let (Ok(canon_root), Ok(canon_file)) =
                    (refs_root.canonicalize(), ref_file.canonicalize())
                {
                    if !canon_file.starts_with(&canon_root) {
                        return Err(format!("Ref path escapes repository boundary: {reference}"));
                    }
                }
                match expected {
                    Some(ExpectedRef::Exact(want)) => {
                        let existing = crate::core::refs::read_ref(path, &reference)?;
                        if &existing != want {
                            return Err(format!(
                                "Ref conflict on '{reference}': expected {want}, found {existing}"
                            ));
                        }
                    }
                    Some(ExpectedRef::Absent) => {
                        return Err("Cannot delete ref expecting it absent".to_string());
                    }
                    Some(ExpectedRef::Any) | None => {}
                }
                crate::core::refs::delete_ref(path, &reference)
            }
            RemoteRepo::Http { base_url, token } => crate::network::https::delete_ref_http(
                base_url,
                kind,
                name,
                expected,
                token.as_deref(),
            ),
            RemoteRepo::Ssh { pipe } => {
                crate::network::ssh::delete_ref_ssh(&mut pipe.borrow_mut(), kind, name, expected)
            }
            RemoteRepo::Lit { conn } => crate::network::lit_protocol::delete_ref_lit(
                &mut conn.borrow_mut(),
                kind,
                name,
                expected,
            ),
        }
    }

    /// Negotiate which objects need to be downloaded using a compact commit frontier.
    pub fn negotiate_download_in(
        &self,
        repo_path: &Path,
        local_store: &ObjectStore,
        wants: &[String],
    ) -> Result<Vec<ObjectHash>, String> {
        match self {
            RemoteRepo::File { path } => {
                let remote_store = ObjectStore::new(path);
                let mut known = collect_known_hashes(repo_path);
                for h in collect_commit_frontier(repo_path, local_store, DEFAULT_FRONTIER_COMMITS) {
                    known.insert(h);
                }
                // Expand known commits locally for file remotes to avoid transferring unchanged objects.
                let mut to_expand: Vec<ObjectHash> = known
                    .iter()
                    .filter(|h| ObjectHash::is_full_hex(h))
                    .map(|h| ObjectHash::from_hex(h.clone()))
                    .collect();
                let mut expanded = HashSet::new();
                while let Some(hash) = to_expand.pop() {
                    if !expanded.insert(hash.as_str().to_string()) {
                        continue;
                    }
                    let Ok(obj) = local_store.read(&hash) else {
                        continue;
                    };
                    match obj {
                        Object::Commit(c) => {
                            to_expand.push(c.tree);
                            to_expand.extend(c.parents);
                        }
                        Object::Tree(t) => {
                            for e in t.entries {
                                if e.mode != "160000" {
                                    to_expand.push(e.hash);
                                }
                            }
                        }
                        Object::Tag(tag) => to_expand.push(tag.target),
                        Object::Blob(_) => {}
                    }
                }
                let mut seen = HashSet::new();
                let mut all = Vec::new();
                for want in wants {
                    let hash = ObjectHash::from_hex(want.clone());
                    let needed = walk_commit_graph(&remote_store, &hash, &expanded)?;
                    for h in needed {
                        if seen.insert(h.as_str().to_string()) {
                            all.push(h);
                        }
                    }
                }
                Ok(all)
            }
            RemoteRepo::Http { base_url, token } => {
                let haves =
                    collect_commit_frontier(repo_path, local_store, DEFAULT_FRONTIER_COMMITS);
                crate::network::https::negotiate_http(base_url, wants, &haves, token.as_deref())
            }
            RemoteRepo::Ssh { pipe } => {
                let haves =
                    collect_commit_frontier(repo_path, local_store, DEFAULT_FRONTIER_COMMITS);
                crate::network::ssh::negotiate_ssh(&mut pipe.borrow_mut(), wants, &haves)
            }
            RemoteRepo::Lit { conn } => {
                let haves =
                    collect_commit_frontier(repo_path, local_store, DEFAULT_FRONTIER_COMMITS);
                crate::network::lit_protocol::negotiate_lit(&mut conn.borrow_mut(), wants, &haves)
            }
        }
    }

    /// Negotiate which objects need to be downloaded (uses commit frontier only).
    pub fn negotiate_download(
        &self,
        local_store: &ObjectStore,
        wants: &[String],
    ) -> Result<Vec<ObjectHash>, String> {
        let _ = local_store;
        match self {
            RemoteRepo::File { path } => {
                let remote_store = ObjectStore::new(path);
                let known = HashSet::new();
                let mut seen = HashSet::new();
                let mut all = Vec::new();
                for want in wants {
                    let hash = ObjectHash::from_hex(want.clone());
                    let needed = walk_commit_graph(&remote_store, &hash, &known)?;
                    for h in needed {
                        if seen.insert(h.as_str().to_string()) {
                            all.push(h);
                        }
                    }
                }
                Ok(all)
            }
            RemoteRepo::Http { base_url, token } => {
                crate::network::https::negotiate_http(base_url, wants, &[], token.as_deref())
            }
            RemoteRepo::Ssh { pipe } => {
                crate::network::ssh::negotiate_ssh(&mut pipe.borrow_mut(), wants, &[])
            }
            RemoteRepo::Lit { conn } => {
                crate::network::lit_protocol::negotiate_lit(&mut conn.borrow_mut(), wants, &[])
            }
        }
    }

    /// Download objects from remote into local store.
    pub fn download_objects(
        &self,
        local_store: &ObjectStore,
        hashes: &[ObjectHash],
    ) -> Result<usize, String> {
        match self {
            RemoteRepo::File { path } => {
                let remote_store = ObjectStore::new(path);
                transfer_objects(&remote_store, local_store, hashes)
            }
            RemoteRepo::Http { base_url, token } => crate::network::https::download_objects_http(
                base_url,
                local_store,
                hashes,
                token.as_deref(),
            ),
            RemoteRepo::Ssh { pipe } => crate::network::ssh::download_objects_ssh(
                &mut pipe.borrow_mut(),
                local_store,
                hashes,
            ),
            RemoteRepo::Lit { conn } => crate::network::lit_protocol::download_objects_lit(
                &mut conn.borrow_mut(),
                local_store,
                hashes,
            ),
        }
    }

    /// Upload objects from local store to remote.
    pub fn upload_objects(
        &self,
        local_store: &ObjectStore,
        hashes: &[ObjectHash],
    ) -> Result<usize, String> {
        match self {
            RemoteRepo::File { path } => {
                let remote_store = ObjectStore::new(path);
                transfer_objects(local_store, &remote_store, hashes)
            }
            RemoteRepo::Http { base_url, token } => crate::network::https::upload_objects_http(
                base_url,
                local_store,
                hashes,
                token.as_deref(),
            ),
            RemoteRepo::Ssh { pipe } => {
                crate::network::ssh::upload_objects_ssh(&mut pipe.borrow_mut(), local_store, hashes)
            }
            RemoteRepo::Lit { conn } => crate::network::lit_protocol::upload_objects_lit(
                &mut conn.borrow_mut(),
                local_store,
                hashes,
            ),
        }
    }

    /// Negotiate which objects need to be uploaded (walk local graph, exclude known remote objects).
    pub fn negotiate_upload(
        &self,
        local_store: &ObjectStore,
        wants: &[String],
        remote_has: &HashSet<String>,
    ) -> Result<Vec<ObjectHash>, String> {
        let mut seen = HashSet::new();
        let mut all = Vec::new();
        for want in wants {
            let hash = ObjectHash::from_hex(want.clone());
            let needed = walk_commit_graph(local_store, &hash, remote_has)?;
            for h in needed {
                if seen.insert(h.as_str().to_string()) {
                    all.push(h);
                }
            }
        }
        Ok(all)
    }

    /// Check if a push would be fast-forward.
    pub fn check_fast_forward(
        &self,
        local_store: &ObjectStore,
        new_hash: &ObjectHash,
        old_hash: &ObjectHash,
    ) -> Result<bool, String> {
        is_fast_forward_push(local_store, new_hash, old_hash)
    }
}
