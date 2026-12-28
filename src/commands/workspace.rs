use super::worktree::WORKSPACE_BASE_REF;
use crate::context::RepoContext;
use crate::core::{
    find_repo_root, read_head, read_ref, update_head, write_ref, Object, ObjectHash,
};
use crate::crypto::encryption::EncryptionConfig;
use crate::errors::LitError;
use crate::network::transport::walk_commit_graph;
use crate::response::CommandResponse;
use crate::storage::{Index, ObjectStore};
use serde::Serialize;
use std::collections::HashSet;
use std::fs::{self, File, Permissions};
use std::io::{ErrorKind, Read, Write};
use std::os::unix::fs::PermissionsExt;
use std::path::{Component, Path, PathBuf};
use std::process::{Command, Stdio};
use walkdir::WalkDir;

#[derive(Serialize)]
pub struct WorkspaceResponse {
    path: String,
    base: String,
    head: String,
    branch: Option<String>,
}

impl CommandResponse for WorkspaceResponse {
    fn command_name(&self) -> &'static str {
        "workspace"
    }

    fn human_readable(&self) -> String {
        format!(
            "Workspace {}\nBase {}\nHEAD {}",
            self.path, self.base, self.head
        )
    }
}

pub fn create(destination: &Path, base: &str, branch: &str) -> Result<WorkspaceResponse, LitError> {
    if !ObjectHash::is_full_hex(base) {
        return Err(LitError::repository(
            "Workspace base must be a full Lit commit ID",
        ));
    }
    super::remote::validate_ref(branch)?;
    let source = find_repo_root()?.canonicalize()?;
    let name = destination
        .file_name()
        .ok_or("Missing workspace directory name")?;
    let parent = destination
        .parent()
        .filter(|path| !path.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."))
        .canonicalize()?;
    let target = parent.join(name);
    if parent.starts_with(&source) || parent.ancestors().any(crate::core::refs::is_lit_repo) {
        return Err(LitError::repository(
            "Workspace destination must be outside existing Lit repositories",
        ));
    }
    match target.symlink_metadata() {
        Ok(_) => return Err(LitError::repository("Workspace destination already exists")),
        Err(error) if error.kind() == ErrorKind::NotFound => {}
        Err(error) => return Err(error.into()),
    }

    let staging = tempfile::Builder::new()
        .prefix(".lit-workspace-")
        .permissions(Permissions::from_mode(0o700))
        .tempdir_in(&parent)?;
    let checkout = staging.path();
    super::init::execute(
        false,
        Some(
            checkout
                .to_str()
                .ok_or("Workspace path is not UTF-8")?
                .to_owned(),
        ),
    )?;
    populate(&source, checkout, base)?;

    // Reject symlink targets escaping the workspace or referencing `.lit`/`.git`
    // BEFORE installing any files into the staging checkout.
    validate_commit_symlinks(checkout, base)?;
    super::worktree::install(checkout, None, base, Some(branch))?;
    update_head(checkout, branch)?;
    write_ref(checkout, WORKSPACE_BASE_REF, base)?;
    verify_checkout(checkout)?;
    sync_checkout(checkout)?;

    super::worktree::publish_new_directory(checkout, &target)?;
    super::gc::sync_directory(&parent)?;
    Ok(WorkspaceResponse {
        path: target.display().to_string(),
        base: base.to_owned(),
        head: base.to_owned(),
        branch: Some(branch.to_owned()),
    })
}

fn populate(source: &Path, checkout: &Path, base: &str) -> Result<(), LitError> {
    let _guard = super::transaction::lock_writes(source)?;
    let source_store = ObjectStore::new(source);
    let base = ObjectHash::from_hex(base.to_owned());
    let commit = source_store
        .read_verified(&base)
        .map_err(|error| LitError::repository(format!("Cannot read workspace base: {error}")))?;
    if !matches!(commit, Object::Commit(_)) {
        return Err(LitError::repository(
            "Workspace base must identify a commit",
        ));
    }
    let objects = walk_commit_graph(&source_store, &base, &HashSet::new())?;
    configure_encryption(source, checkout)?;
    let destination_store = ObjectStore::new(checkout);
    for hash in &objects {
        let object = source_store.read_verified(hash)?;
        destination_store.write(&object)?;
    }
    let reachable = objects.iter().map(ObjectHash::as_str).collect();
    copy_git_identities(source, checkout, &reachable)?;
    Ok(())
}

fn copy_git_identities(
    source: &Path,
    checkout: &Path,
    reachable: &HashSet<&str>,
) -> Result<(), LitError> {
    let mappings = source.join(".lit/git-export-map");
    match mappings.symlink_metadata() {
        Ok(meta) if meta.is_dir() => {}
        Ok(_) => {
            return Err(LitError::repository(
                "Expected a Git identity mapping directory",
            ))
        }
        Err(error) if error.kind() == ErrorKind::NotFound => return Ok(()),
        Err(error) => return Err(error.into()),
    }
    let destination = checkout.join(".lit/git-export-map");
    for entry in fs::read_dir(mappings)? {
        let entry = entry?;
        let name = entry.file_name();
        if !name.to_str().is_some_and(super::git_interop::valid_oid)
            || !entry.file_type()?.is_file()
        {
            continue;
        }
        // A native object ID is 192 hex characters plus a line ending.
        let mut mapping = String::new();
        File::open(entry.path())?
            .take(195)
            .read_to_string(&mut mapping)?;
        let lit_id = mapping.trim();
        if mapping.len() <= 194 && reachable.contains(lit_id) {
            fs::create_dir_all(&destination)?;
            fs::write(destination.join(name), format!("{lit_id}\n"))?;
        }
    }
    Ok(())
}

fn configure_encryption(source: &Path, checkout: &Path) -> Result<(), LitError> {
    let mut config = EncryptionConfig::load(source).map_err(LitError::encryption)?;
    if config.enabled {
        let head_path = checkout.join(".lit").join("HEAD");
        let head_text = fs::read_to_string(&head_path)
            .map_err(|e| LitError::io(format!("Failed to read workspace HEAD: {e}")))?;
        // Initialize the new key while the repository still has an empty index.
        config.key_file = ".lit/keys/workspace.key".to_owned();
        config.save(checkout).map_err(LitError::encryption)?;
        Index::new().save(checkout).map_err(LitError::encryption)?;
        let encoded = crate::core::refs::encode_ref_file(checkout, &head_path, &head_text)
            .map_err(LitError::encryption)?;
        crate::core::refs::atomic_write_file(checkout, &head_path, &encoded)
            .map_err(LitError::io)?;
    }
    Ok(())
}

fn verify_checkout(root: &Path) -> Result<(), LitError> {
    let result = super::verify::at(root, None);
    if let Some(failed) = result.checks.iter().find(|check| check.status != "ok") {
        let details = failed.details.as_deref().unwrap_or("Invalid repository");
        return Err(LitError::repository(format!(
            "Workspace verification failed: {details}"
        )));
    }
    Ok(())
}

fn validate_symlink_target(link: &Path, label: &str) -> Result<(), LitError> {
    if link.components().any(|component| match component {
        Component::Normal(name) => {
            crate::core::trees::is_reserved_vcs_component(&name.to_string_lossy())
        }
        Component::CurDir => false,
        _ => true,
    }) {
        return Err(LitError::repository(format!(
            "Workspace symlink must use a relative path without parent or metadata traversal: {label}",
        )));
    }
    Ok(())
}

fn validate_commit_symlinks(root: &Path, commit_hash: &str) -> Result<(), LitError> {
    let store = ObjectStore::new(root);
    let Object::Commit(commit) = store.read(&ObjectHash::from_hex(commit_hash.to_owned()))? else {
        return Err(LitError::repository(
            "Workspace base must identify a commit",
        ));
    };
    let Object::Tree(tree) = store.read(&commit.tree)? else {
        return Err(LitError::repository(
            "Workspace base commit tree is invalid",
        ));
    };
    let entries = crate::core::trees::collect_tree_entries_with_gitlinks(&tree, &store, "")?;
    for (path, entry) in entries {
        if entry.mode == "120000" {
            let Object::Blob(blob) = store.read(&entry.hash)? else {
                return Err(LitError::repository(format!(
                    "Workspace symlink entry {path} is not a blob"
                )));
            };
            #[cfg(unix)]
            let link_path = {
                use std::os::unix::ffi::OsStrExt;
                PathBuf::from(std::ffi::OsStr::from_bytes(&blob.content))
            };
            #[cfg(not(unix))]
            let link_path = {
                let s = std::str::from_utf8(&blob.content)
                    .map_err(|_| LitError::repository("Invalid UTF-8 symlink target"))?;
                PathBuf::from(s)
            };
            validate_symlink_target(&link_path, &path)?;
        }
    }
    Ok(())
}

fn sync_checkout(root: &Path) -> Result<(), LitError> {
    for entry in WalkDir::new(root).contents_first(true) {
        let entry = entry.map_err(|error| LitError::io(error.to_string()))?;
        if entry.file_type().is_symlink() {
            let link = fs::read_link(entry.path())?;
            let rel = entry
                .path()
                .strip_prefix(root)
                .unwrap_or(entry.path())
                .display()
                .to_string();
            validate_symlink_target(&link, &rel)?;
        } else {
            File::open(entry.path())?.sync_all()?;
        }
    }
    Ok(())
}

pub fn info() -> Result<WorkspaceResponse, LitError> {
    let root = find_repo_root()?;
    let base = read_ref(&root, WORKSPACE_BASE_REF)
        .map_err(|_| LitError::repository("Workspace base ref not found"))?;
    if !ObjectHash::is_full_hex(&base) {
        return Err(LitError::repository("Invalid workspace base ref"));
    }
    Ok(WorkspaceResponse {
        path: root.display().to_string(),
        base,
        head: read_head(&root)?,
        branch: crate::core::get_current_branch(&root).ok(),
    })
}

#[derive(Serialize)]
pub struct WorkspaceSummary {
    pub path: String,
    pub base: String,
    pub head: String,
    pub branch: Option<String>,
    pub clean: bool,
}

#[derive(Serialize)]
pub struct WorkspaceListResponse {
    pub root: String,
    pub workspaces: Vec<WorkspaceSummary>,
}

impl CommandResponse for WorkspaceListResponse {
    fn command_name(&self) -> &'static str {
        "workspace"
    }

    fn human_readable(&self) -> String {
        if self.workspaces.is_empty() {
            return format!("No workspaces found under {}\n", self.root);
        }
        let mut out = format!(
            "{} workspace(s) under {}\n",
            self.workspaces.len(),
            self.root
        );
        for ws in &self.workspaces {
            let state = if ws.clean { "clean" } else { "dirty" };
            let branch = ws.branch.as_deref().unwrap_or("(detached)");
            out.push_str(&format!("  {} [{}] {}\n", ws.path, branch, state));
        }
        out
    }
}

#[derive(Serialize)]
pub struct WorkspaceDestroyResponse {
    pub path: String,
    pub destroyed: bool,
    pub forced: bool,
}

impl CommandResponse for WorkspaceDestroyResponse {
    fn command_name(&self) -> &'static str {
        "workspace"
    }

    fn human_readable(&self) -> String {
        format!("Destroyed workspace {}\n", self.path)
    }
}

#[derive(Serialize)]
pub struct WorkspaceProposeResponse {
    pub broker_url: String,
    pub workspace: String,
    pub task: String,
    pub generation: u64,
    pub claim: String,
    pub base: String,
    pub request: String,
    pub response: serde_json::Value,
}

impl CommandResponse for WorkspaceProposeResponse {
    fn command_name(&self) -> &'static str {
        "workspace"
    }

    fn human_readable(&self) -> String {
        format!(
            "Submitted workspace proposal for task '{}' (claim {}) to {}\n",
            self.task, self.claim, self.broker_url
        )
    }
}

pub struct ProposeOptions {
    pub broker_url: String,
    pub standby_url: Option<String>,
    pub cert: PathBuf,
    pub key: PathBuf,
    pub ca: PathBuf,
    pub workspace: Option<PathBuf>,
    pub task: String,
    pub generation: u64,
    pub claim: String,
    pub base: String,
    pub request: String,
    pub capability_file: Option<PathBuf>,
    pub capability_env: Option<String>,
    pub capability_stdin: bool,
    pub no_wait: bool,
}

fn inspect_workspace_dir(path: &Path) -> Result<Option<WorkspaceSummary>, LitError> {
    let meta = match path.symlink_metadata() {
        Ok(meta) => meta,
        Err(_) => return Ok(None),
    };
    if !meta.is_dir() {
        return Ok(None);
    }
    let base = match read_ref(path, WORKSPACE_BASE_REF) {
        Ok(value) if ObjectHash::is_full_hex(&value) => value,
        _ => return Ok(None),
    };
    let head = read_head(path).unwrap_or_default();
    let branch = crate::core::get_current_branch(path).ok();
    let clean = RepoContext::at(path)
        .ok()
        .and_then(|ctx| super::status::execute_in(&ctx).ok())
        .is_some_and(|st| st.clean);
    Ok(Some(WorkspaceSummary {
        path: path.display().to_string(),
        base,
        head,
        branch,
        clean,
    }))
}

pub fn list(root: Option<&Path>) -> Result<WorkspaceListResponse, LitError> {
    let scan_root = match root {
        Some(path) => path.canonicalize()?,
        None => match find_repo_root() {
            Ok(repo) => {
                let canon = repo.canonicalize()?;
                canon.parent().map(Path::to_path_buf).unwrap_or(canon)
            }
            Err(_) => std::env::current_dir()?.canonicalize()?,
        },
    };
    if !scan_root.is_dir() {
        return Err(LitError::repository(
            "Workspace scan root must be a directory",
        ));
    }
    let mut entries: Vec<WorkspaceSummary> = Vec::new();
    for entry in fs::read_dir(&scan_root)? {
        let entry = entry?;
        if let Some(summary) = inspect_workspace_dir(&entry.path())? {
            entries.push(summary);
        }
    }
    entries.sort_by(|a, b| a.path.cmp(&b.path));
    Ok(WorkspaceListResponse {
        root: scan_root.display().to_string(),
        workspaces: entries,
    })
}

pub fn destroy(path: &Path, force: bool) -> Result<WorkspaceDestroyResponse, LitError> {
    let meta = path
        .symlink_metadata()
        .map_err(|e| LitError::repository(format!("Cannot inspect workspace path: {e}")))?;
    if !meta.is_dir() {
        return Err(LitError::repository(
            "Workspace destroy target must be a real directory (not a symlink or file)",
        ));
    }
    let target = path.canonicalize()?;
    if target.parent().is_none() {
        return Err(LitError::repository("Refusing to destroy filesystem root"));
    }
    if let Some(home) = dirs::home_dir().and_then(|h| h.canonicalize().ok()) {
        if target == home {
            return Err(LitError::repository("Refusing to destroy home directory"));
        }
    }
    if let Ok(cwd) = std::env::current_dir().and_then(|d| d.canonicalize()) {
        if cwd.starts_with(&target) {
            return Err(LitError::repository(
                "Refusing to destroy a workspace containing the current working directory",
            ));
        }
    }
    let _guard = if !force {
        Some(super::transaction::lock_writes(&target)?)
    } else {
        None
    };
    let base = read_ref(&target, WORKSPACE_BASE_REF).map_err(|_| {
        LitError::repository("Refusing to destroy directory without a pinned workspace base ref")
    })?;
    if !ObjectHash::is_full_hex(&base) {
        return Err(LitError::repository("Workspace base ref is invalid"));
    }
    let head = read_head(&target)?;
    if !force {
        if target.join(".lit/transaction.json").exists() {
            return Err(LitError::repository(
                "Workspace has an open transaction; re-run with --force to destroy",
            ));
        }
        let ctx = RepoContext::at(&target)?;
        let status = super::status::execute_in(&ctx)?;
        if !status.clean {
            return Err(LitError::repository(
                "Workspace has uncommitted or untracked changes; re-run with --force to destroy",
            ));
        }
        if head != base {
            return Err(LitError::repository(
                "Workspace has commits above its pinned base; re-run with --force to destroy",
            ));
        }
        // Check all refs under .lit/refs/ (heads, tags, remotes, agents, etc.)
        // except the workspace pin itself so unique commits are not silently lost.
        let refs_dir = target.join(".lit/refs");
        if refs_dir.symlink_metadata().is_ok_and(|m| m.is_dir()) {
            let mut stack = vec![refs_dir.clone()];
            while let Some(dir) = stack.pop() {
                for entry in fs::read_dir(&dir)? {
                    let entry = entry?;
                    let path = entry.path();
                    let emeta = path.symlink_metadata()?;
                    if emeta.file_type().is_symlink() {
                        return Err(LitError::repository(
                            "Workspace has unexpected symlink under .lit/refs/; re-run with --force to destroy",
                        ));
                    } else if emeta.is_dir() {
                        stack.push(path);
                    } else if emeta.is_file() {
                        let rel = path
                            .strip_prefix(&refs_dir)
                            .unwrap_or(&path)
                            .to_string_lossy()
                            .replace('\\', "/");
                        if rel == WORKSPACE_BASE_REF {
                            continue;
                        }
                        let ref_oid = crate::core::refs::read_ref_file(&target, &path)?
                            .trim()
                            .to_owned();
                        if ref_oid != base {
                            return Err(LitError::repository(
                                "Workspace has refs pointing away from its pinned base; re-run with --force to destroy",
                            ));
                        }
                    } else {
                        return Err(LitError::repository(
                            "Workspace has unexpected entry under .lit/refs/; re-run with --force to destroy",
                        ));
                    }
                }
            }
        }
        // Refuse removal if saved stashes exist (JSON file `.lit/stash` with `entries`).
        let stash_ref = target.join(".lit/refs/stash");
        if stash_ref.symlink_metadata().is_ok() {
            return Err(LitError::repository(
                "Workspace has saved stashes; re-run with --force to destroy",
            ));
        }
        let stash_path = target.join(".lit/stash");
        if let Ok(smeta) = stash_path.symlink_metadata() {
            if smeta.is_file() {
                let raw_bytes = fs::read(&stash_path)
                    .map_err(|e| LitError::repository(format!("Cannot inspect stash file: {e}")))?;
                let decoded = super::stash::decode_stash_bytes(&target, &raw_bytes)?;
                let parsed: serde_json::Value = serde_json::from_slice(&decoded).map_err(|_| {
                    LitError::repository(
                        "Workspace has malformed stash state; re-run with --force to destroy",
                    )
                })?;
                let non_empty = parsed
                    .get("entries")
                    .and_then(|v| v.as_array())
                    .is_none_or(|entries| !entries.is_empty());
                if non_empty {
                    return Err(LitError::repository(
                        "Workspace has saved stashes; re-run with --force to destroy",
                    ));
                }
            } else {
                return Err(LitError::repository(
                    "Workspace has unexpected stash state; re-run with --force to destroy",
                ));
            }
        }
        // Refuse removal if any ignored/untracked working files exist outside the index
        // (status deliberately omits ignored files, which could hold unique user data).
        let index = Index::load_with_encryption(&target, None)?;
        for entry in WalkDir::new(&target)
            .follow_links(false)
            .into_iter()
            .filter_entry(|e| !(e.depth() == 1 && e.file_name() == std::ffi::OsStr::new(".lit")))
        {
            let entry = entry.map_err(|e| {
                LitError::repository(format!(
                    "Cannot verify workspace preservation: {e}; re-run with --force to destroy"
                ))
            })?;
            if entry.file_type().is_file() || entry.file_type().is_symlink() {
                let rel_os = entry.path().strip_prefix(&target).map_err(|_| {
                    LitError::repository(
                        "Cannot verify workspace preservation; re-run with --force to destroy",
                    )
                })?;
                let rel = rel_os
                    .to_str()
                    .ok_or_else(|| {
                        LitError::repository(
                            "Workspace contains non-UTF-8 path; re-run with --force to destroy",
                        )
                    })?
                    .to_string();
                #[cfg(windows)]
                let rel = rel.replace('\\', "/");
                if !index.entries.contains_key(&rel) {
                    return Err(LitError::repository(
                        "Workspace has ignored or untracked files that would be lost; re-run with --force to destroy",
                    ));
                }
            }
        }
        // Refuse removal if any sandbox state exists under `.lit/sandboxes` or `.lit/sandbox-meta`.
        for sb_dir in [".lit/sandboxes", ".lit/sandbox-meta"] {
            let p = target.join(sb_dir);
            if let Ok(meta) = p.symlink_metadata() {
                if !meta.is_dir() {
                    return Err(LitError::repository(
                        "Workspace has unexpected sandbox metadata; re-run with --force to destroy",
                    ));
                }
                if fs::read_dir(&p)
                    .map_err(|e| LitError::repository(format!("Cannot inspect {sb_dir}: {e}")))?
                    .next()
                    .is_some()
                {
                    return Err(LitError::repository(
                        "Workspace has sandbox state that may contain unapplied work; re-run with --force to destroy",
                    ));
                }
            }
        }
    }
    fs::remove_dir_all(&target)?;
    drop(_guard);
    Ok(WorkspaceDestroyResponse {
        path: target.display().to_string(),
        destroyed: true,
        forced: force,
    })
}

fn validate_https_origin(url: &str, label: &str) -> Result<(), LitError> {
    if url.is_empty() || url.chars().any(char::is_whitespace) {
        return Err(LitError::repository(format!(
            "{label} must be a valid HTTPS origin"
        )));
    }
    let rest = url
        .strip_prefix("https://")
        .ok_or_else(|| LitError::repository(format!("{label} must use https://")))?;
    if rest.is_empty() || rest.contains(['/', '?', '#', '@']) {
        return Err(LitError::repository(format!(
            "{label} must be an HTTPS origin without userinfo, path, query, or fragment"
        )));
    }
    Ok(())
}

fn validate_private_file(path: &Path, label: &str) -> Result<PathBuf, LitError> {
    let meta = path
        .symlink_metadata()
        .map_err(|e| LitError::repository(format!("Cannot inspect {label}: {e}")))?;
    if !meta.is_file() {
        return Err(LitError::repository(format!(
            "{label} must be a regular non-symlink file"
        )));
    }
    if meta.permissions().mode() & 0o077 != 0 {
        return Err(LitError::repository(format!(
            "{label} must not be group- or world-accessible (expected mode 0600 or 0400)"
        )));
    }
    Ok(path.canonicalize()?)
}

fn validate_existing_file(path: &Path, label: &str) -> Result<PathBuf, LitError> {
    let meta = path
        .symlink_metadata()
        .map_err(|e| LitError::repository(format!("Cannot inspect {label}: {e}")))?;
    if !meta.is_file() {
        return Err(LitError::repository(format!(
            "{label} must be a regular non-symlink file"
        )));
    }
    Ok(path.canonicalize()?)
}

fn read_capability(opts: &ProposeOptions) -> Result<String, LitError> {
    let sources = usize::from(opts.capability_file.is_some())
        + usize::from(opts.capability_env.is_some())
        + usize::from(opts.capability_stdin);
    if sources > 1 {
        return Err(LitError::repository(
            "Specify at most one of --capability-file, --capability-env, or --capability-stdin",
        ));
    }
    let raw = if let Some(ref file) = opts.capability_file {
        let safe = validate_private_file(file, "capability file")?;
        let mut buf = String::new();
        File::open(safe)?.take(4097).read_to_string(&mut buf)?;
        buf
    } else if opts.capability_stdin {
        let mut buf = String::new();
        std::io::stdin().take(4097).read_to_string(&mut buf)?;
        buf
    } else {
        let var = opts
            .capability_env
            .as_deref()
            .unwrap_or("LIT_BROKER_CAPABILITY");
        if var.is_empty() || !var.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_') {
            return Err(LitError::repository(
                "Invalid capability environment variable name",
            ));
        }
        std::env::var(var).map_err(|_| {
            LitError::repository(
                "Missing broker capability token (provide --capability-stdin, --capability-file, or --capability-env)",
            )
        })?
    };
    let token = raw.trim_end_matches(['\r', '\n']).to_owned();
    if token.is_empty() || token.len() > 4096 || token.chars().any(char::is_control) {
        return Err(LitError::repository("Invalid broker capability token"));
    }
    Ok(token)
}

fn is_safe_helper_file(path: &Path, label: &str) -> Result<PathBuf, LitError> {
    let meta = path
        .symlink_metadata()
        .map_err(|e| LitError::repository(format!("Cannot inspect {label}: {e}")))?;
    if !meta.is_file() {
        return Err(LitError::repository(format!(
            "{label} must be a regular non-symlink file"
        )));
    }
    if meta.permissions().mode() & 0o022 != 0 {
        return Err(LitError::repository(format!(
            "{label} must not be group- or world-writable"
        )));
    }
    let canon = path.canonicalize()?;
    if let Some(parent) = canon.parent() {
        let pmeta = parent
            .symlink_metadata()
            .map_err(|e| LitError::repository(format!("Cannot inspect {label} directory: {e}")))?;
        if !pmeta.is_dir() || pmeta.permissions().mode() & 0o022 != 0 {
            return Err(LitError::repository(format!(
                "{label} parent directory must not be group- or world-writable"
            )));
        }
    }
    Ok(canon)
}

fn locate_trusted_python() -> Result<PathBuf, LitError> {
    for candidate in [
        "/usr/bin/python3",
        "/opt/homebrew/bin/python3",
        "/usr/local/bin/python3",
    ] {
        let path = Path::new(candidate);
        if path.symlink_metadata().is_ok()
            && path.canonicalize().is_ok_and(|c| {
                c.symlink_metadata()
                    .is_ok_and(|m| m.is_file() && m.permissions().mode() & 0o022 == 0)
            })
        {
            return Ok(path.to_path_buf());
        }
    }
    Err(LitError::repository(
        "Trusted python3 interpreter not found in standard system locations",
    ))
}

fn locate_broker_client_with_override(
    workspace: &Path,
    explicit: Option<&str>,
) -> Result<PathBuf, LitError> {
    let ws_canon = workspace.canonicalize()?;
    if let Some(value) = explicit {
        let path = PathBuf::from(value);
        let safe = is_safe_helper_file(&path, "LIT_BROKER_CLIENT helper")?;
        if safe.starts_with(&ws_canon) {
            return Err(LitError::repository(
                "LIT_BROKER_CLIENT must not reside inside the proposal workspace",
            ));
        }
        return Ok(safe);
    }
    // Never discover helper scripts inside the proposal workspace or cwd.
    let mut candidates = Vec::new();
    if let Ok(exe) = std::env::current_exe().and_then(|p| p.canonicalize()) {
        if let Some(dir) = exe.parent() {
            candidates.push(dir.join("../tools/task_broker_client.py"));
            candidates.push(dir.join("../../tools/task_broker_client.py"));
        }
    }
    for candidate in candidates {
        if let Ok(safe) = is_safe_helper_file(&candidate, "broker client helper") {
            if !safe.starts_with(&ws_canon) {
                return Ok(safe);
            }
        }
    }
    Err(LitError::repository(
        "Installed broker client helper tools/task_broker_client.py not found (set LIT_BROKER_CLIENT)",
    ))
}

fn locate_broker_client(workspace: &Path) -> Result<PathBuf, LitError> {
    let explicit = std::env::var("LIT_BROKER_CLIENT").ok();
    locate_broker_client_with_override(workspace, explicit.as_deref())
}

fn is_lower_hex(value: &str, expected_len: usize) -> bool {
    value.len() == expected_len
        && value
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

pub fn propose(opts: ProposeOptions) -> Result<WorkspaceProposeResponse, LitError> {
    validate_https_origin(&opts.broker_url, "broker URL")?;
    if let Some(ref standby) = opts.standby_url {
        validate_https_origin(standby, "standby broker URL")?;
        if standby == &opts.broker_url {
            return Err(LitError::repository(
                "Standby broker URL must differ from primary URL",
            ));
        }
    }
    if opts.task.is_empty() || opts.task.len() > 256 {
        return Err(LitError::repository("Task name must be 1..=256 bytes"));
    }
    if opts.request.is_empty() || opts.request.len() > 256 {
        return Err(LitError::repository("Request ID must be 1..=256 bytes"));
    }
    if opts.generation == 0 {
        return Err(LitError::repository(
            "Generation must be a positive integer",
        ));
    }
    if !is_lower_hex(&opts.claim, 32) {
        return Err(LitError::repository(
            "Claim ID must be 32 lowercase hex characters",
        ));
    }
    if !is_lower_hex(&opts.base, 40) {
        return Err(LitError::repository(
            "Base must be a full 40-hex Git commit ID",
        ));
    }

    let cert = validate_existing_file(&opts.cert, "client certificate")?;
    let key = validate_private_file(&opts.key, "client private key")?;
    let ca = validate_existing_file(&opts.ca, "CA certificate")?;

    let ws_raw = match opts.workspace {
        Some(ref p) => p.clone(),
        None => find_repo_root()?,
    };
    let ws_meta = ws_raw
        .symlink_metadata()
        .map_err(|e| LitError::repository(format!("Cannot inspect workspace path: {e}")))?;
    if !ws_meta.is_dir() {
        return Err(LitError::repository(
            "Workspace path must be a real non-symlink directory",
        ));
    }
    let ws_path = ws_raw.canonicalize()?;
    let ws_base = read_ref(&ws_path, WORKSPACE_BASE_REF)
        .map_err(|_| LitError::repository("Workspace base ref not found"))?;
    if !ObjectHash::is_full_hex(&ws_base) {
        return Err(LitError::repository("Invalid workspace base ref"));
    }

    // Enforce effective airgap / network endpoint policy before acquiring credentials.
    let endpoint_policy = crate::network::endpoint::EffectivePolicy::load(Some(&ws_path))?;
    crate::network::endpoint::enforce_url_policy(&opts.broker_url, &endpoint_policy)?;
    if let Some(ref standby) = opts.standby_url {
        crate::network::endpoint::enforce_url_policy(standby, &endpoint_policy)?;
    }

    let capability = read_capability(&opts)?;
    let helper = locate_broker_client(&ws_path)?;
    let lit_exe = std::env::current_exe()?.canonicalize()?;

    let payload = serde_json::json!({
        "task": opts.task,
        "generation": opts.generation,
        "claim": opts.claim,
        "base": opts.base,
        "capability": capability,
        "request": opts.request,
    });
    let payload_bytes = serde_json::to_vec(&payload)
        .map_err(|e| LitError::repository(format!("Failed to encode proposal payload: {e}")))?;

    let python_exe = locate_trusted_python()?;
    let helper_dir = helper
        .parent()
        .ok_or_else(|| LitError::repository("Broker client helper has no parent directory"))?;
    let mut cmd = Command::new(&python_exe);
    cmd.env_clear();
    cmd.current_dir(helper_dir);
    for var in [
        "PATH",
        "HOME",
        "TMPDIR",
        "LANG",
        "LC_ALL",
        "SSL_CERT_FILE",
        "SSL_CERT_DIR",
    ] {
        if let Ok(val) = std::env::var(var) {
            cmd.env(var, val);
        }
    }
    cmd.env("PYTHONDONTWRITEBYTECODE", "1")
        .arg("-E")
        .arg("-s")
        .arg("-B")
        .arg(&helper)
        .arg("--url")
        .arg(&opts.broker_url)
        .arg("--cert")
        .arg(&cert)
        .arg("--key")
        .arg(&key)
        .arg("--ca")
        .arg(&ca)
        .arg("--workspace")
        .arg(&ws_path)
        .arg("--lit")
        .arg(&lit_exe);
    if let Some(ref standby) = opts.standby_url {
        cmd.arg("--standby-url").arg(standby);
    }
    if opts.no_wait {
        cmd.arg("--no-wait");
    }
    cmd.arg("propose")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());

    let mut child = cmd
        .spawn()
        .map_err(|e| LitError::repository(format!("Failed to invoke broker client helper: {e}")))?;
    if let Some(mut stdin) = child.stdin.take() {
        stdin
            .write_all(&payload_bytes)
            .map_err(|e| LitError::repository(format!("Failed to send proposal payload: {e}")))?;
    }
    let output = child
        .wait_with_output()
        .map_err(|e| LitError::repository(format!("Broker client helper failed: {e}")))?;

    if !output.status.success() {
        let code = output.status.code().unwrap_or(1);
        let parsed_error = serde_json::from_slice::<serde_json::Value>(&output.stdout)
            .ok()
            .and_then(|v| v.get("error").and_then(|e| e.as_str()).map(str::to_owned));
        let detail = parsed_error.unwrap_or_else(|| "broker_request_failed".to_owned());
        return Err(LitError::repository(format!(
            "Broker proposal failed (exit {code}): {detail}"
        )));
    }
    let response: serde_json::Value = serde_json::from_slice(&output.stdout)
        .map_err(|_| LitError::repository("Broker client returned invalid JSON response"))?;

    Ok(WorkspaceProposeResponse {
        broker_url: opts.broker_url,
        workspace: ws_path.display().to_string(),
        task: opts.task,
        generation: opts.generation,
        claim: opts.claim,
        base: opts.base,
        request: opts.request,
        response,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn validate_https_origin_rejects_downgrade_and_userinfo() {
        assert!(validate_https_origin("https://broker.example.test", "broker URL").is_ok());
        assert!(validate_https_origin("https://127.0.0.1:8443", "broker URL").is_ok());
        for bad in [
            "http://broker.example.test",
            "https://user:pass@broker.example.test",
            "https://broker.example.test/path",
            "https://broker.example.test?a=1",
            "https://broker.example.test#frag",
            "https://broker.example.test/",
            "",
        ] {
            assert!(
                validate_https_origin(bad, "broker URL").is_err(),
                "expected rejection for {bad}"
            );
        }
    }

    #[test]
    fn destroy_refuses_symlink_and_unpinned_directory() {
        let tmp = tempfile::tempdir().unwrap();
        let plain = tmp.path().join("plain");
        fs::create_dir(&plain).unwrap();
        let link = tmp.path().join("link");
        std::os::unix::fs::symlink(&plain, &link).unwrap();
        assert!(destroy(&link, true).is_err());
        assert!(destroy(&plain, true).is_err());
        assert!(plain.exists());
    }

    #[test]
    fn locate_broker_client_refuses_workspace_helper() {
        let tmp = tempfile::tempdir().unwrap();
        let ws = tmp.path().join("ws");
        let tools = ws.join("tools");
        fs::create_dir_all(&tools).unwrap();
        let helper = tools.join("task_broker_client.py");
        fs::write(&helper, "raise SystemExit(0)\n").unwrap();
        let mut perms = fs::metadata(&helper).unwrap().permissions();
        perms.set_mode(0o755);
        fs::set_permissions(&helper, perms).unwrap();
        assert!(locate_broker_client_with_override(&ws, Some(helper.to_str().unwrap())).is_err());
        assert!(
            locate_broker_client_with_override(&ws, None).is_err()
                || !locate_broker_client_with_override(&ws, None)
                    .unwrap()
                    .starts_with(ws.canonicalize().unwrap())
        );
    }
}
