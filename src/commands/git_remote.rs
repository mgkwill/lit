use super::git_interop::{checked_output, git, text, valid_oid};
use crate::core::{delete_ref, get_current_branch, list_refs, read_head, read_ref};
use crate::errors::LitError;
use crate::network::transport::{sync_gitlinks_into_index, update_remote_tracking_ref};
use crate::response::{FetchResponse, PushResponse};
use sha2::{Digest, Sha256};
use std::borrow::Cow;
use std::collections::HashMap;
use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::Duration;
use url::Url;

#[derive(Clone, Copy, PartialEq, Eq)]
enum Transport {
    File,
    Http,
    Https,
    AuthenticatedHttps,
    Ssh,
}

pub(super) struct GitRemote<'a> {
    url: Cow<'a, str>,
    transport: Transport,
}

pub(super) fn explicit(url: &str) -> Result<Option<GitRemote<'_>>, LitError> {
    let Some(raw) = url.strip_prefix("git+") else {
        return Ok(None);
    };
    let transport = if raw.starts_with("https://") {
        Transport::AuthenticatedHttps
    } else if raw.starts_with("ssh://") {
        Transport::Ssh
    } else {
        return Err("Explicit Git remotes use git+https:// or git+ssh://".into());
    };
    let invalid = || {
        LitError::network(
        "Invalid Git remote URL. Use a host and repository path without credentials, query, or fragment (SSH accepts a username).",
    )
    };
    if raw
        .chars()
        .any(|ch| ch.is_control() || ch.is_whitespace() || ch == '\\')
    {
        return Err(invalid());
    }
    let parsed = Url::parse(raw).map_err(|_| invalid())?;
    let host = parsed.host_str().ok_or_else(invalid)?;
    if host.starts_with('-')
        || host.contains('%')
        || parsed.path().trim_matches('/').is_empty()
        || parsed.password().is_some()
        || parsed.query().is_some()
        || parsed.fragment().is_some()
        || (transport == Transport::AuthenticatedHttps && !parsed.username().is_empty())
        || parsed.username().starts_with('-')
        || parsed.username().contains('%')
    {
        return Err(invalid());
    }
    Ok(Some(GitRemote {
        url: Cow::Owned(parsed.into()),
        transport,
    }))
}

fn is_valid_scp_component(value: &str) -> bool {
    !value.is_empty()
        && !value.starts_with('-')
        && !value.contains('%')
        && !value
            .chars()
            .any(|c| c.is_control() || c.is_whitespace() || c == '\\')
}

pub(super) fn discover(url: &str) -> Result<Option<GitRemote<'_>>, LitError> {
    // Defense-in-depth: never initiate HTTP probes or Git subprocesses for network
    // endpoints when airgap mode is active.
    if crate::network::AirgapConfig::is_airgap_mode() {
        let ep = crate::network::TypedEndpoint::parse(url).map_err(LitError::network)?;
        match ep {
            crate::network::TypedEndpoint::LocalPath { .. }
            | crate::network::TypedEndpoint::RemovableMedia { .. }
            | crate::network::TypedEndpoint::NetworkShare { .. }
            | crate::network::TypedEndpoint::FileUrl { host: None, .. } => {}
            _ => {
                return Err(LitError::structured(
                    crate::errors::ErrorCode::TransportDenied,
                    "AIRGAP MODE: Network protocol is blocked during remote discovery.",
                    "AIRGAP MODE: Network protocol is blocked during remote discovery.",
                    false,
                ));
            }
        }
    }
    if let Some(remote) = explicit(url)? {
        return Ok(Some(remote));
    }
    // Standard SCP-style Git URLs (e.g. git@host:org/repo.git).
    if !url.contains("://") && url.contains('@') && url.contains(':') {
        if let Some((user_host, path)) = url.split_once(':') {
            if let Some((user, host)) = user_host.split_once('@') {
                if is_valid_scp_component(user)
                    && is_valid_scp_component(host)
                    && !path.is_empty()
                    && !path.starts_with('-')
                    && !path
                        .chars()
                        .any(|c| c.is_control() || c.is_whitespace() || c == '\\')
                    && (path.ends_with(".git") || user == "git")
                {
                    return Ok(Some(GitRemote {
                        url: Cow::Borrowed(url),
                        transport: Transport::Ssh,
                    }));
                }
            }
        }
    }
    if let Some(path) = url.strip_prefix("file://") {
        let path = path.to_ascii_lowercase();
        if !path.starts_with('/')
            || path.starts_with("//")
            || path.starts_with("/%2f")
            || path.starts_with("/%5c")
            || path.starts_with("/\\")
            || crate::network::transport::resolve_path(url).is_ok()
        {
            return Ok(None);
        }
        let remote = GitRemote {
            url: Cow::Borrowed(url),
            transport: Transport::File,
        };
        let Ok(isolated) = tempfile::tempdir() else {
            return Ok(None);
        };
        let found = transport_output(
            git_transport(isolated.path(), &remote)?.args(["ls-remote", "--", url]),
            "discover",
        )
        .is_ok();
        return Ok(found.then_some(remote));
    }
    let transport = if url.starts_with("https://") {
        Transport::Https
    } else if url.starts_with("http://") {
        Transport::Http
    } else {
        return Ok(None);
    };
    let endpoint = format!(
        "{}/info/refs?service=git-upload-pack",
        url.trim_end_matches('/')
    );
    let ca_bundle = std::env::var("LIT_CA_BUNDLE")
        .ok()
        .filter(|s| !s.trim().is_empty());
    let agent = crate::network::https::build_agent_with_ca(
        ca_bundle.as_deref(),
        Duration::from_secs(10),
        Duration::from_secs(10),
    )
    .map_err(LitError::network)?;
    match agent.get(&endpoint).call() {
        Ok(response) => {
            let found = response
                .header("Content-Type")
                .and_then(|value| value.split(';').next())
                .is_some_and(|value| {
                    value
                        .trim()
                        .eq_ignore_ascii_case("application/x-git-upload-pack-advertisement")
                });
            Ok(found.then_some(GitRemote {
                url: Cow::Borrowed(url),
                transport,
            }))
        }
        Err(ureq::Error::Status(401, response)) => {
            // Recognize authenticated HTTPS Git remotes (e.g. GitHub/GitLab `.git` URLs).
            // Apply the exact same strict URL validation as explicit `git+https://` remotes.
            let has_auth_challenge = response.header("WWW-Authenticate").is_some();
            if transport == Transport::Https
                && has_auth_challenge
                && url.trim_end_matches('/').ends_with(".git")
                && explicit(&format!("git+{url}")).is_ok()
            {
                Ok(Some(GitRemote {
                    url: Cow::Borrowed(url),
                    transport: Transport::AuthenticatedHttps,
                }))
            } else {
                Ok(None)
            }
        }
        Err(_) => Ok(None),
    }
}

/// Return the persistent managed bare Git mirror path under `.lit/git-cache/` for `remote_url`.
pub(super) fn cache_mirror_path(root: &Path, remote_url: &str) -> Result<PathBuf, LitError> {
    let cache_root = root.join(".lit").join("git-cache");
    if let Ok(meta) = fs::symlink_metadata(&cache_root) {
        if meta.file_type().is_symlink() || !meta.is_dir() {
            return Err("Invalid .lit/git-cache directory".into());
        }
    }
    let key = hex::encode(Sha256::digest(remote_url.as_bytes()));
    let mirror = cache_root.join(format!("{key}.git"));
    if let Ok(meta) = fs::symlink_metadata(&mirror) {
        if meta.file_type().is_symlink() {
            return Err("Refusing to use symlinked Git cache mirror".into());
        }
    }
    Ok(mirror)
}

fn ensure_cache_mirror(root: &Path, remote_url: &str) -> Result<PathBuf, LitError> {
    let mirror = cache_mirror_path(root, remote_url)?;
    let parent = mirror.parent().ok_or("Git cache mirror has no parent")?;
    fs::create_dir_all(parent).map_err(|e| format!("Create .lit/git-cache: {e}"))?;
    let valid_existing = mirror.join("HEAD").is_file()
        && mirror.join("objects").is_dir()
        && checked_output(git(&mirror).args(["rev-parse", "--show-object-format"]))
            .is_ok_and(|out| text(&out.stdout).is_ok_and(|s| s.trim() == "sha1"));
    if !valid_existing {
        if mirror.exists() {
            fs::remove_dir_all(&mirror)
                .map_err(|e| format!("Reset corrupt Git cache mirror: {e}"))?;
        }
        fs::create_dir_all(&mirror).map_err(|e| format!("Create Git cache mirror: {e}"))?;
        init_bare(&mirror)?;
    }
    let url_file = parent.join(format!(
        "{}.url",
        hex::encode(Sha256::digest(remote_url.as_bytes()))
    ));
    let safe_url = crate::network::endpoint::sanitize_url_for_audit(remote_url);
    let _ = fs::write(url_file, format!("{safe_url}\n"));
    Ok(mirror)
}

fn git_transport(root: &Path, remote: &GitRemote<'_>) -> Result<Command, LitError> {
    let protocol = match remote.transport {
        Transport::File => "file",
        Transport::Http => "http",
        Transport::Https | Transport::AuthenticatedHttps => "https",
        Transport::Ssh => "ssh",
    };
    let mut command = git(root);
    command
        .args([
            "-c",
            "http.followRedirects=false",
            "-c",
            "http.sslVerify=true",
            "-c",
            "credential.helper=",
        ])
        .env("GIT_ALLOW_PROTOCOL", protocol)
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .env("GIT_CONFIG_GLOBAL", "")
        .env_remove("GIT_CONFIG_COUNT")
        .env_remove("GIT_CONFIG_PARAMETERS")
        .env_remove("GIT_ASKPASS")
        .env_remove("SSH_ASKPASS")
        .env_remove("GIT_SSL_NO_VERIFY")
        .env_remove("GIT_TRACE_CURL")
        .env_remove("GIT_CURL_VERBOSE");
    crate::config::scrub_secret_env(&mut command);
    if matches!(
        remote.transport,
        Transport::Https | Transport::AuthenticatedHttps
    ) {
        if let Some(ca_bundle) = local_path("LIT_CA_BUNDLE")? {
            command.args(["-c", &format!("http.sslCAInfo={ca_bundle}")]);
        }
    }
    match remote.transport {
        Transport::AuthenticatedHttps => {
            command.args(["-c", "credential.useHttpPath=true"]);
            if let Some(path) = local_path("LIT_GIT_ASKPASS")? {
                command.env("GIT_ASKPASS", path);
            }
        }
        Transport::Ssh => {
            command
                .env("GIT_SSH_COMMAND", ssh_command()?)
                .env("GIT_SSH_VARIANT", "ssh");
        }
        _ => {}
    }
    Ok(command)
}

fn local_path(variable: &str) -> Result<Option<String>, LitError> {
    let Some(path) = std::env::var_os(variable) else {
        return Ok(None);
    };
    let path = path
        .into_string()
        .map_err(|_| LitError::config(format!("{variable} must be a UTF-8 path")))?;
    if !Path::new(&path).is_absolute() || path.chars().any(char::is_control) {
        return Err(LitError::config(format!(
            "{variable} must be an absolute path"
        )));
    }
    Ok(Some(path))
}

fn shell_quote(argument: &str) -> String {
    format!("'{}'", argument.replace('\'', "'\\''"))
}

fn ssh_command() -> Result<String, LitError> {
    let mut command = String::from("ssh -F none -oBatchMode=yes -oStrictHostKeyChecking=yes -oUpdateHostKeys=no -oClearAllForwardings=yes");
    if let Some(path) = local_path("LIT_GIT_SSH_KNOWN_HOSTS")? {
        let path = path
            .replace('\\', "\\\\")
            .replace('"', "\\\"")
            .replace('%', "%%");
        command.push_str(" -oGlobalKnownHostsFile=none -o ");
        command.push_str(&shell_quote(&format!("UserKnownHostsFile=\"{path}\"")));
    }
    if let Some(path) = local_path("LIT_GIT_SSH_IDENTITY")? {
        command.push_str(" -oIdentitiesOnly=yes -i ");
        command.push_str(&shell_quote(&path.replace('%', "%%")));
    }
    Ok(command)
}

fn transport_output(
    command: &mut Command,
    operation: &str,
) -> Result<std::process::Output, LitError> {
    command.stdin(std::process::Stdio::null());
    let output = command
        .output()
        .map_err(|error| LitError::io(format!("Could not start Git: {error}")))?;
    if !output.status.success() {
        return Err(format!(
            "Git {operation} failed. Check the remote URL, access permissions, and branch history."
        )
        .into());
    }
    Ok(output)
}

enum MirrorHandle {
    Persistent(PathBuf),
    Ephemeral(tempfile::TempDir),
}

impl MirrorHandle {
    fn path(&self) -> &Path {
        match self {
            MirrorHandle::Persistent(p) => p.as_path(),
            MirrorHandle::Ephemeral(d) => d.path(),
        }
    }
}

fn ensure_mirror_handle(root: &Path, remote_url: &str) -> Result<MirrorHandle, LitError> {
    if crate::storage::ObjectStore::new(root).encryption_enabled()? {
        if root.join(".lit").join("git-cache").exists() {
            return Err(
                "Encrypted repository contains a plaintext .lit/git-cache directory; remove it before running Git remote operations"
                    .into(),
            );
        }
        let temp = tempfile::tempdir().map_err(|e| format!("Create ephemeral Git stage: {e}"))?;
        init_bare(temp.path())?;
        return Ok(MirrorHandle::Ephemeral(temp));
    }
    Ok(MirrorHandle::Persistent(ensure_cache_mirror(
        root, remote_url,
    )?))
}

pub(super) fn clone_into(
    root: &Path,
    endpoint: &GitRemote<'_>,
) -> Result<(Vec<String>, usize), LitError> {
    let encrypted = crate::storage::ObjectStore::new(root).encryption_enabled()?;
    let (mirror_path, _ephemeral) = if encrypted {
        let temp = tempfile::tempdir().map_err(|e| format!("Create ephemeral Git stage: {e}"))?;
        let p = temp.path().join("mirror.git");
        (p, Some(temp))
    } else {
        let mirror = cache_mirror_path(root, endpoint.url.as_ref())?;
        let parent = mirror.parent().ok_or("Git cache mirror has no parent")?;
        fs::create_dir_all(parent).map_err(|e| format!("Create .lit/git-cache: {e}"))?;
        (mirror, None)
    };
    let parent = mirror_path
        .parent()
        .ok_or("Git cache mirror has no parent")?;
    let source = mirror_path.to_str().ok_or("Git cache path is not UTF-8")?;
    transport_output(
        git_transport(parent, endpoint)?.args([
            "clone",
            "--mirror",
            "--no-local",
            "--",
            endpoint.url.as_ref(),
            source,
        ]),
        "clone",
    )?;
    if !encrypted {
        let url_file = parent.join(format!(
            "{}.url",
            hex::encode(Sha256::digest(endpoint.url.as_bytes()))
        ));
        let _ = fs::write(url_file, format!("{}\n", endpoint.url));
    }

    let imported = super::import_git::execute_at(source.to_owned(), Some(root))?;
    let branches = list_refs(root, "heads")?;
    let default_branch = get_current_branch(root).ok();
    for branch in &branches {
        update_remote_tracking_ref(root, "origin", &branch.name, &branch.hash)?;
        if default_branch.as_deref() != Some(&branch.name) {
            delete_ref(root, &format!("heads/{}", branch.name))?;
        }
    }
    if let Ok(head) = read_head(root) {
        super::worktree::install(root, None, &head, None)?;
        sync_gitlinks_into_index(root, &head)?;
    }
    Ok((
        branches.into_iter().map(|branch| branch.name).collect(),
        imported.objects_imported as usize,
    ))
}

pub(super) fn fetch(
    root: &Path,
    remote: String,
    endpoint: &GitRemote<'_>,
    branch: Option<String>,
) -> Result<FetchResponse, LitError> {
    let handle = ensure_mirror_handle(root, endpoint.url.as_ref())?;
    let mirror = handle.path();
    let mut fetch_args = vec!["fetch", "--prune", "--", endpoint.url.as_ref()];
    let refspec = if let Some(branch) = &branch {
        format!("+refs/heads/{branch}:refs/heads/{branch}")
    } else {
        "+refs/heads/*:refs/heads/*".to_owned()
    };
    fetch_args.push(&refspec);
    let tag_spec = "+refs/tags/*:refs/tags/*";
    if branch.is_none() {
        fetch_args.push(tag_spec);
    }
    transport_output(git_transport(mirror, endpoint)?.args(fetch_args), "fetch")?;

    // Only enumerate the requested branch when branch-specific fetch was asked (M7).
    let ref_pattern = match &branch {
        Some(b) => format!("refs/heads/{b}"),
        None => "refs/heads".to_string(),
    };
    let head_output = checked_output(git(mirror).args([
        "for-each-ref",
        "--format=%(objectname)%09%(refname:strip=2)",
        &ref_pattern,
    ]))?;
    let mut head_refs = Vec::new();
    for line in text(&head_output.stdout)?.lines() {
        let (oid, b) = line
            .split_once('\t')
            .ok_or("Invalid Git branch advertisement")?;
        if !valid_oid(oid) {
            return Err("Only SHA-1 Git remotes are supported".into());
        }
        super::remote::validate_ref(b)?;
        head_refs.push((oid.to_owned(), b.to_owned()));
    }

    let mut tag_refs = Vec::new();
    if branch.is_none() {
        let tag_output = checked_output(git(mirror).args([
            "for-each-ref",
            "--format=%(objectname)%09%(refname:strip=2)",
            "refs/tags",
        ]))?;
        for line in text(&tag_output.stdout)?.lines() {
            let (oid, t) = line
                .split_once('\t')
                .ok_or("Invalid Git tag advertisement")?;
            if valid_oid(oid) && super::remote::validate_ref(t).is_ok() {
                tag_refs.push((oid.to_owned(), t.to_owned()));
            }
        }
    }

    let mut roots: Vec<String> = head_refs.iter().map(|(oid, _)| oid.clone()).collect();
    for (oid, _) in &tag_refs {
        if !roots.contains(oid) {
            roots.push(oid.clone());
        }
    }
    let (objects, count) = super::import_git::read_objects(mirror, root, roots, false)?;

    // H4/MED-02: Preflight tag collisions (including unreadable/corrupt tags) BEFORE publishing any refs.
    for (oid, t) in &tag_refs {
        if let Some(hash) = objects.get(oid) {
            let tag_ref = format!("tags/{t}");
            let tag_path = root.join(".lit").join("refs").join(&tag_ref);
            match fs::symlink_metadata(&tag_path) {
                Ok(_) => {
                    let existing = read_ref(root, &tag_ref).map_err(|e| {
                        format!("Fetch refused: existing local tag '{t}' is unreadable ({e})")
                    })?;
                    if existing != hash.as_str() {
                        return Err(format!(
                            "Fetch refused: local tag '{t}' already exists with a different target"
                        )
                        .into());
                    }
                }
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
                Err(e) => {
                    return Err(
                        format!("Fetch refused: cannot inspect local tag '{t}': {e}").into(),
                    );
                }
            }
        }
    }

    let mut branches_updated = Vec::new();
    for (oid, b) in head_refs {
        let hash = objects.get(&oid).ok_or("Missing Git branch object")?;
        let tracking = format!("remotes/{remote}/{b}");
        if read_ref(root, &tracking).ok().as_deref() != Some(hash.as_str()) {
            update_remote_tracking_ref(root, &remote, &b, hash.as_str())?;
            branches_updated.push(format!("{} -> {remote}/{b}", hash.short()));
        }
    }
    for (oid, t) in tag_refs {
        if let Some(hash) = objects.get(&oid) {
            let tag_ref = format!("tags/{t}");
            if fs::symlink_metadata(root.join(".lit").join("refs").join(&tag_ref)).is_err() {
                crate::core::refs::write_ref_cas_locked(
                    root,
                    &tag_ref,
                    crate::core::refs::ExpectedRef::Absent,
                    hash.as_str(),
                )?;
            }
        }
    }

    Ok(FetchResponse {
        message: format!(
            "Fetched from {remote}: {count} new Lit objects, {} branches updated",
            branches_updated.len()
        ),
        remote,
        branches_updated,
        objects_transferred: count,
    })
}

/// Load reverse Lit->Git mappings for objects whose SHA-1 identity AND Lit object hash
/// both verify inside `mirror`. Uses concurrent stdin/stdout threads to prevent pipe deadlocks.
fn load_verified_export_map(root: &Path, mirror: &Path) -> HashMap<String, String> {
    use std::io::{BufRead, BufReader, Read};
    let mapping_dir = root.join(".lit/git-export-map");
    let Ok(entries) = fs::read_dir(&mapping_dir) else {
        return HashMap::new();
    };
    let mut git_to_lit: HashMap<String, String> = HashMap::new();
    for entry in entries.flatten() {
        let git_id = entry.file_name().to_string_lossy().to_string();
        if !valid_oid(&git_id) {
            continue;
        }
        if let Ok(content) = fs::read_to_string(entry.path()) {
            let lit_id = content.trim().to_string();
            if crate::core::ObjectHash::is_full_hex(&lit_id) {
                git_to_lit.insert(git_id, lit_id);
            }
        }
    }
    if git_to_lit.is_empty() {
        return HashMap::new();
    }

    let oids: Vec<String> = git_to_lit.keys().cloned().collect();
    let Ok(mut child) = git(mirror)
        .args(["cat-file", "--batch"])
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::null())
        .spawn()
    else {
        return HashMap::new();
    };
    let Some(mut stdin) = child.stdin.take() else {
        let _ = child.kill();
        let _ = child.wait();
        return HashMap::new();
    };
    let Some(stdout) = child.stdout.take() else {
        let _ = child.kill();
        let _ = child.wait();
        return HashMap::new();
    };

    // H8: Write stdin on a scoped thread while draining stdout concurrently.
    let loaded: HashMap<String, super::git_interop::GitObject> = std::thread::scope(|scope| {
        let writer = scope.spawn(move || {
            for oid in &oids {
                if writeln!(stdin, "{oid}").is_err() {
                    break;
                }
            }
            drop(stdin);
        });
        let mut reader = BufReader::new(stdout);
        let mut objects = HashMap::new();
        loop {
            let mut header = String::new();
            match reader.read_line(&mut header) {
                Ok(0) | Err(_) => break,
                Ok(_) => {}
            }
            let parts: Vec<&str> = header.split_ascii_whitespace().collect();
            let [oid, kind, len_str] = parts.as_slice() else {
                continue;
            };
            if *kind == "missing" || !valid_oid(oid) {
                continue;
            }
            let Ok(length) = len_str.parse::<usize>() else {
                break;
            };
            let mut body = Vec::new();
            if (&mut reader)
                .take(length as u64)
                .read_to_end(&mut body)
                .is_err()
                || body.len() != length
            {
                break;
            }
            let mut nl = [0u8; 1];
            if reader.read_exact(&mut nl).is_err() || nl[0] != b'\n' {
                break;
            }
            if super::git_interop::git_oid(kind, &body) == *oid {
                objects.insert(
                    (*oid).to_string(),
                    super::git_interop::GitObject {
                        kind: (*kind).to_string(),
                        body,
                    },
                );
            }
        }
        let _ = writer.join();
        objects
    });

    let Ok(status) = child.wait() else {
        return HashMap::new();
    };
    if !status.success() {
        return HashMap::new();
    }

    // H7: Verify every mapped Git object actually hashes to its recorded Lit ID (including deps)
    // AND that the local Lit repository still holds that object.
    let store = crate::storage::ObjectStore::new(root);
    let mut verified_git_to_lit: HashMap<String, crate::core::ObjectHash> = HashMap::new();
    let mut remaining: Vec<String> = loaded.keys().cloned().collect();
    loop {
        let mut progressed = false;
        let mut next_remaining = Vec::new();
        for git_id in remaining {
            let Some(obj) = loaded.get(&git_id) else {
                continue;
            };
            let Ok(deps) = obj.dependencies() else {
                continue;
            };
            if deps.iter().all(|d| verified_git_to_lit.contains_key(d)) {
                if let Ok(lit_obj) = obj.to_lit(&verified_git_to_lit) {
                    let computed = lit_obj.hash();
                    if git_to_lit.get(&git_id).map(String::as_str) == Some(computed.as_str())
                        && store.read_verified(&computed).is_ok()
                    {
                        verified_git_to_lit.insert(git_id, computed);
                        progressed = true;
                        continue;
                    }
                }
                continue;
            }
            next_remaining.push(git_id);
        }
        if !progressed || next_remaining.is_empty() {
            break;
        }
        remaining = next_remaining;
    }

    verified_git_to_lit
        .into_iter()
        .map(|(git_id, lit_hash)| (lit_hash.to_string(), git_id))
        .collect()
}

pub(super) fn push(
    root: &Path,
    remote: String,
    endpoint: &GitRemote<'_>,
    branch: String,
    force: bool,
) -> Result<PushResponse, LitError> {
    let _lock = super::transaction::lock_writes(root)?;
    let local_hash = read_ref(root, &format!("heads/{branch}"))?;
    let handle = ensure_mirror_handle(root, endpoint.url.as_ref())?;
    let mirror = handle.path();
    let is_persistent = matches!(handle, MirrorHandle::Persistent(_));
    let (objects, written_count) = if is_persistent {
        let known = load_verified_export_map(root, mirror);
        super::export_git::write_objects_incremental(
            root,
            mirror,
            vec![local_hash.clone()],
            &known,
        )?
    } else {
        super::export_git::write_objects(root, mirror, vec![local_hash.clone()])?
    };
    let tip = objects
        .get(&local_hash)
        .ok_or("Missing converted Git branch tip")?;

    // Stage the push tip under a temporary ref so a failed push never poisons cache heads.
    let staging_ref = format!("refs/lit-push/{branch}");
    checked_output(git(mirror).args(["update-ref", &staging_ref, tip]))?;
    // H7: Restore strict Git integrity check before pushing.
    let fsck = checked_output(git(mirror).args(["fsck", "--full", "--strict", "--no-dangling"]));
    if let Err(err) = fsck {
        let _ = checked_output(git(mirror).args(["update-ref", "-d", &staging_ref]));
        return Err(err);
    }

    // Preserve local identities when a future fetch sees a Git object we exported.
    // Skip writing plaintext mapping files inside encrypted repositories.
    let enc_enabled = crate::crypto::encryption::EncryptionConfig::load(root)
        .map(|c| c.enabled)
        .unwrap_or(true);
    if !enc_enabled {
        let mapping = root.join(".lit/git-export-map");
        fs::create_dir_all(&mapping).map_err(|e| e.to_string())?;
        for (lit_id, git_id) in &objects {
            let path = mapping.join(git_id);
            if !path.exists() || lit_id == &local_hash {
                let mut file =
                    tempfile::NamedTempFile::new_in(&mapping).map_err(|e| e.to_string())?;
                writeln!(file, "{lit_id}").map_err(|e| e.to_string())?;
                file.persist(path).map_err(|e| e.error.to_string())?;
            }
        }
    }

    let refspec = format!(
        "{}{staging_ref}:refs/heads/{branch}",
        if force { "+" } else { "" }
    );
    let push_res = transport_output(
        git_transport(mirror, endpoint)?.args([
            "push",
            "--porcelain",
            "--",
            endpoint.url.as_ref(),
            &refspec,
        ]),
        "push",
    );
    let _ = checked_output(git(mirror).args(["update-ref", "-d", &staging_ref]));
    let result = push_res?;

    if is_persistent {
        let _ =
            checked_output(git(mirror).args(["update-ref", &format!("refs/heads/{branch}"), tip]));
    }
    let stdout = text(&result.stdout)?;
    let updated = stdout.lines().any(|line| line.starts_with([' ', '*', '+']));
    update_remote_tracking_ref(root, &remote, &branch, &local_hash)?;
    let message = if updated {
        if written_count > 0 {
            format!(
                "Git branch updated ({written_count} new objects exported; wire count unavailable)"
            )
        } else {
            "Git branch updated (wire count unavailable)".to_string()
        }
    } else {
        "Everything up to date".to_string()
    };
    Ok(PushResponse {
        remote,
        branch,
        objects_transferred: 0,
        updated,
        message,
    })
}

fn init_bare(root: &Path) -> Result<(), LitError> {
    checked_output(git(root).args([
        "init",
        "--bare",
        "--initial-branch=main",
        "--object-format=sha1",
        "--template=",
    ]))?;
    Ok(())
}
