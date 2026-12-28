use crate::errors::{ErrorCode, LitError};
use crate::response::SandboxResponse;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::fs::{self, OpenOptions};
use std::io::{self, ErrorKind, Read, Write};
use std::path::{Component, Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::mpsc;
use std::time::{Duration, Instant};
use walkdir::WalkDir;

#[cfg(all(
    target_os = "linux",
    any(target_arch = "aarch64", target_arch = "x86_64")
))]
mod linux;
#[cfg(all(
    target_os = "linux",
    any(target_arch = "aarch64", target_arch = "x86_64")
))]
use linux::execute_strict;

#[cfg(windows)]
mod windows;
#[cfg(windows)]
use windows::execute_strict;

#[cfg(any(
    target_os = "macos",
    all(
        target_os = "linux",
        any(target_arch = "aarch64", target_arch = "x86_64")
    )
))]
const STRICT_READY: &[u8] = b"__lit_sandbox_ready__\n";
#[cfg(any(
    target_os = "macos",
    all(
        target_os = "linux",
        any(target_arch = "aarch64", target_arch = "x86_64")
    )
))]
const STRICT_BOOTSTRAP: &str = r#"case "$1" in -*) exit 125;; esac; printf '%s
' '__lit_sandbox_ready__' || exit 125; exec "$@""#;

/// Marker metadata file placed inside every sandbox root (untrusted for diff/apply).
const SANDBOX_META: &str = ".sandbox.toml";

/// Directories skipped when descending into source/sandbox trees (depth > 0 only).
const SKIP_DIRS: &[&str] = &[".lit", ".git", ".hg", "node_modules", "target"];

/// Timeout exit code (matches GNU `timeout`).
const TIMEOUT_EXIT_CODE: i32 = 124;

/// Maximum captured bytes per output stream (prevents supervising OOM).
const MAX_OUTPUT_BYTES: usize = 16 * 1024 * 1024;
const TRUNCATION_NOTICE: &[u8] = b"\n[output truncated at 16 MiB]\n";

/// Maximum symlink indirection hops when validating chained symlinks.
const MAX_SYMLINK_HOPS: usize = 40;

/// Options controlling sandbox execution isolation and resource caps.
#[derive(Debug, Default, Clone, Copy)]
pub struct RunOptions {
    pub strict: bool,
    pub timeout_secs: Option<u64>,
    pub max_memory_mb: Option<u64>,
    pub max_pids: Option<u64>,
}

impl RunOptions {
    fn validate(&self) -> Result<(), LitError> {
        if let Some(secs) = self.timeout_secs {
            if secs == 0 {
                return Err(LitError::with_code(
                    ErrorCode::InvalidInput,
                    "timeout must be at least 1 second",
                ));
            }
            if Instant::now()
                .checked_add(Duration::from_secs(secs))
                .is_none()
            {
                return Err(LitError::with_code(
                    ErrorCode::InvalidInput,
                    "timeout exceeds representable deadline",
                ));
            }
        }
        if self.max_memory_mb == Some(0) {
            return Err(LitError::with_code(
                ErrorCode::InvalidInput,
                "max-memory must be at least 1 MB",
            ));
        }
        if self.max_pids == Some(0) {
            return Err(LitError::with_code(
                ErrorCode::InvalidInput,
                "max-pids must be at least 1",
            ));
        }
        let _ = self.max_memory_bytes()?;
        Ok(())
    }

    pub(super) fn max_memory_bytes(&self) -> Result<Option<u64>, LitError> {
        match self.max_memory_mb {
            Some(mb) => mb.checked_mul(1024 * 1024).map(Some).ok_or_else(|| {
                LitError::with_code(ErrorCode::InvalidInput, "max-memory value overflows u64")
            }),
            None => Ok(None),
        }
    }
}

#[derive(Debug)]
pub(super) struct CommandOutcome {
    pub(super) stdout: Vec<u8>,
    pub(super) stderr: Vec<u8>,
    pub(super) exit_code: i32,
    pub(super) timed_out: bool,
    #[cfg_attr(not(target_os = "linux"), allow(dead_code))]
    pub(super) output_complete: bool,
}

#[derive(Debug)]
pub(super) struct StrictOutcome {
    pub(super) output: CommandOutcome,
    pub(super) controls_enforced: Vec<String>,
    pub(super) controls_unenforced: Vec<String>,
}

#[derive(Debug, Serialize, Deserialize)]
struct SandboxMetadata {
    created: String,
    source: String,
    name: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
enum TreeEntry {
    File {
        sha256: String,
        size: u64,
        exec: bool,
    },
    Symlink {
        target: String,
    },
}

/// SECURITY: Validate sandbox name to prevent path traversal.
/// Only allows alphanumeric characters, hyphens, underscores, and dots.
/// Rejects empty names, names starting with a dot, and any path separators.
fn validate_sandbox_name(name: &str) -> Result<(), LitError> {
    if name.is_empty() || name.len() > 128 {
        return Err(LitError::general(
            "sandbox name must be 1-128 characters".to_string(),
        ));
    }
    if name.starts_with('.') {
        return Err(LitError::general(
            "sandbox name must not start with '.'".to_string(),
        ));
    }
    if !name
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_' || c == '.')
    {
        return Err(LitError::general(
            "sandbox name contains invalid characters (allowed: a-z, A-Z, 0-9, -, _, .)"
                .to_string(),
        ));
    }
    Ok(())
}

/// Default sandbox base directory under the repo's `.lit/` folder.
fn sandbox_base(repo_root: &Path) -> PathBuf {
    repo_root.join(".lit").join("sandboxes")
}

/// Authoritative metadata directory stored OUTSIDE the writable sandbox tree.
fn sandbox_meta_dir(repo_root: &Path) -> PathBuf {
    repo_root.join(".lit").join("sandbox-meta")
}

fn sandbox_auth_meta_path(repo_root: &Path, name: &str) -> PathBuf {
    sandbox_meta_dir(repo_root).join(format!("{name}.toml"))
}

fn sandbox_manifest_path(repo_root: &Path, name: &str) -> PathBuf {
    sandbox_meta_dir(repo_root).join(format!("{name}.manifest.json"))
}

/// Resolve the sandbox root for a given name.
fn sandbox_dir(repo_root: &Path, name: &str) -> PathBuf {
    sandbox_base(repo_root).join(name)
}

fn serialize_sandbox_meta(meta: &SandboxMetadata) -> Result<String, LitError> {
    let body = toml::to_string_pretty(meta)
        .map_err(|e| LitError::io(format!("failed to serialize sandbox metadata: {e}")))?;
    Ok(format!("# Lit sandbox metadata\n{body}"))
}

fn write_exclusive_regular(path: &Path, bytes: &[u8]) -> Result<(), LitError> {
    let mut opts = OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.custom_flags(libc::O_NOFOLLOW);
        opts.mode(0o600);
    }
    let mut file = opts
        .open(path)
        .map_err(|e| LitError::io(format!("failed to write {}: {e}", path.display())))?;
    file.write_all(bytes)
        .and_then(|()| file.sync_all())
        .map_err(|e| LitError::io(format!("failed to sync {}: {e}", path.display())))
}

fn read_regular_file(path: &Path) -> Result<String, LitError> {
    match path.symlink_metadata() {
        Ok(meta) if meta.is_file() => {}
        Ok(_) => {
            return Err(LitError::with_code(
                ErrorCode::InvalidInput,
                format!("expected regular file at '{}'", path.display()),
            ));
        }
        Err(e) => {
            return Err(LitError::io(format!(
                "failed to inspect '{}': {e}",
                path.display()
            )));
        }
    }
    let mut opts = OpenOptions::new();
    opts.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
    }
    let mut file = opts
        .open(path)
        .map_err(|e| LitError::io(format!("failed to open '{}': {e}", path.display())))?;
    let mut content = String::new();
    file.read_to_string(&mut content)
        .map_err(|e| LitError::io(format!("failed to read '{}': {e}", path.display())))?;
    Ok(content)
}

fn read_authoritative_meta(
    repo_root: &Path,
    name: &str,
) -> Result<(SandboxMetadata, BTreeMap<PathBuf, TreeEntry>), LitError> {
    let repo = repo_root
        .canonicalize()
        .map_err(|e| LitError::io(format!("cannot resolve repository path: {e}")))?;
    let meta_dir = sandbox_meta_dir(&repo);
    for dir in [repo.join(".lit"), meta_dir.clone()] {
        match dir.symlink_metadata() {
            Ok(meta) if meta.is_dir() => {}
            _ => {
                return Err(LitError::with_code(
                    ErrorCode::InvalidInput,
                    format!(
                        "authoritative sandbox metadata directory '{}' is missing or invalid",
                        dir.display()
                    ),
                ));
            }
        }
    }
    let meta_raw = read_regular_file(&sandbox_auth_meta_path(&repo, name))?;
    let meta: SandboxMetadata = toml::from_str(&meta_raw)
        .map_err(|e| LitError::config(format!("failed to parse sandbox metadata: {e}")))?;
    if meta.name != name {
        return Err(LitError::with_code(
            ErrorCode::InvalidInput,
            "sandbox metadata name does not match requested sandbox",
        ));
    }
    let manifest_raw = read_regular_file(&sandbox_manifest_path(&repo, name))?;
    let manifest: BTreeMap<PathBuf, TreeEntry> = serde_json::from_str(&manifest_raw)
        .map_err(|e| LitError::config(format!("failed to parse sandbox baseline manifest: {e}")))?;
    Ok((meta, manifest))
}

// ── public entry points ────────────────────────────────────────────

/// Create a new sandbox from the current repo working tree.
pub fn execute_init(name: Option<String>) -> Result<SandboxResponse, LitError> {
    let repo_root = crate::core::find_repo_root()?;

    // Use CWD as the source tree when it is inside repo_root (never inside `.lit`/`.git`).
    let cwd =
        std::env::current_dir().map_err(|e| LitError::io(format!("cannot determine cwd: {e}")))?;
    let source = if cwd.starts_with(&repo_root) && cwd != repo_root {
        resolve_sandbox_source(&repo_root, &cwd.to_string_lossy())?
    } else {
        repo_root.clone()
    };

    let name =
        name.unwrap_or_else(|| format!("sandbox-{}", chrono::Utc::now().format("%Y%m%d-%H%M%S")));
    validate_sandbox_name(&name)?;

    // Reject source trees containing `.sandbox.toml` symlink/file collisions up front.
    let reserved = source.join(SANDBOX_META);
    if reserved.symlink_metadata().is_ok() {
        return Err(LitError::with_code(
            ErrorCode::InvalidInput,
            format!(
                "source directory contains reserved sandbox metadata name '{SANDBOX_META}'; \
                 remove or rename it before creating a sandbox"
            ),
        ));
    }

    let sb_dir = sandbox_dir(&repo_root, &name);
    let sb_base = sandbox_base(&repo_root);
    let meta_dir = sandbox_meta_dir(&repo_root);
    let auth_meta = sandbox_auth_meta_path(&repo_root, &name);
    let auth_manifest = sandbox_manifest_path(&repo_root, &name);

    fs::create_dir_all(&sb_base)
        .map_err(|e| LitError::io(format!("failed to create sandbox base dir: {e}")))?;
    // Reserve the leaf sandbox directory exclusively so concurrent initializers
    // cannot share or delete each other's work.
    if let Err(e) = fs::create_dir(&sb_dir) {
        if e.kind() == ErrorKind::AlreadyExists {
            return Err(LitError::general(format!(
                "sandbox '{}' already exists at {}",
                name,
                sb_dir.display()
            )));
        }
        return Err(LitError::io(format!("failed to create sandbox dir: {e}")));
    }

    let cleanup = |sb: &Path, am: &Path, mf: &Path, rm_am: bool, rm_mf: bool| {
        let _ = fs::remove_dir_all(sb);
        if rm_am {
            let _ = fs::remove_file(am);
        }
        if rm_mf {
            let _ = fs::remove_file(mf);
        }
    };

    if auth_meta.symlink_metadata().is_ok() || auth_manifest.symlink_metadata().is_ok() {
        cleanup(&sb_dir, &auth_meta, &auth_manifest, false, false);
        return Err(LitError::general(format!(
            "metadata for sandbox '{}' already exists",
            name
        )));
    }
    if let Err(err) = fs::create_dir_all(&meta_dir) {
        cleanup(&sb_dir, &auth_meta, &auth_manifest, false, false);
        return Err(LitError::io(format!(
            "failed to create sandbox metadata dir: {err}"
        )));
    }

    // Copy the source tree (skip .lit/, hidden VCS dirs, and reserved metadata filename),
    // preserving symlinks and returning WalkDir errors explicitly.
    if let Err(err) = copy_tree(&source, &sb_dir, &repo_root) {
        cleanup(&sb_dir, &auth_meta, &auth_manifest, false, false);
        return Err(err);
    }

    // Build initial baseline manifest from the copied sandbox so diff/apply are 3-way.
    let (manifest, _) = match collect_sandbox_snapshot(&sb_dir, &repo_root) {
        Ok(snapshot) => snapshot,
        Err(err) => {
            cleanup(&sb_dir, &auth_meta, &auth_manifest, false, false);
            return Err(err);
        }
    };

    let meta = SandboxMetadata {
        created: chrono::Utc::now().to_rfc3339(),
        source: source.display().to_string(),
        name: name.clone(),
    };
    let meta_bytes = match serialize_sandbox_meta(&meta) {
        Ok(s) => s,
        Err(err) => {
            cleanup(&sb_dir, &auth_meta, &auth_manifest, false, false);
            return Err(err);
        }
    };
    let manifest_bytes = match serde_json::to_vec_pretty(&manifest) {
        Ok(b) => b,
        Err(err) => {
            cleanup(&sb_dir, &auth_meta, &auth_manifest, false, false);
            return Err(LitError::io(format!(
                "failed to serialize sandbox manifest: {err}"
            )));
        }
    };

    // Write marker inside sandbox and authoritative metadata + manifest OUTSIDE
    // the writable sandbox directory, both with O_EXCL + O_NOFOLLOW.
    if let Err(err) = write_exclusive_regular(&sb_dir.join(SANDBOX_META), meta_bytes.as_bytes()) {
        cleanup(&sb_dir, &auth_meta, &auth_manifest, false, false);
        return Err(err);
    }
    if let Err(err) = write_exclusive_regular(&auth_meta, meta_bytes.as_bytes()) {
        cleanup(&sb_dir, &auth_meta, &auth_manifest, false, false);
        return Err(err);
    }
    if let Err(err) = write_exclusive_regular(&auth_manifest, &manifest_bytes) {
        cleanup(&sb_dir, &auth_meta, &auth_manifest, true, false);
        return Err(err);
    }

    Ok(SandboxResponse {
        action: "init".into(),
        name: name.clone(),
        path: sb_dir.display().to_string(),
        message: format!("sandbox '{}' created", name),
        output: None,
        exit_code: None,
        controls_enforced: Vec::new(),
        controls_unenforced: Vec::new(),
    })
}

/// Run a command inside an existing sandbox with restricted environment.
pub fn execute_run(name: String, cmd: Vec<String>) -> Result<SandboxResponse, LitError> {
    execute_run_with_limits(name, cmd, RunOptions::default())
}

pub fn execute_run_with_options(
    name: String,
    cmd: Vec<String>,
    strict: bool,
) -> Result<SandboxResponse, LitError> {
    execute_run_with_limits(
        name,
        cmd,
        RunOptions {
            strict,
            ..RunOptions::default()
        },
    )
}

pub fn execute_run_with_limits(
    name: String,
    cmd: Vec<String>,
    options: RunOptions,
) -> Result<SandboxResponse, LitError> {
    options.validate()?;
    let repo_root = crate::core::find_repo_root()?;
    validate_sandbox_name(&name)?;
    let sb_dir = sandbox_dir(&repo_root, &name);

    let has_auth_meta = sandbox_auth_meta_path(&repo_root, &name).exists();
    if !has_auth_meta && !sb_dir.join(SANDBOX_META).exists() {
        return Err(LitError::general(format!(
            "sandbox '{}' not found (expected at {})",
            name,
            sb_dir.display()
        )));
    }

    if cmd.is_empty() {
        return Err(LitError::general(String::from(
            "no command specified - use: lit sandbox run <name> -- <command> [args...]",
        )));
    }

    let sb_dir = if options.strict {
        strict_root(&repo_root, &sb_dir)?
    } else {
        real_sandbox_dir(&repo_root, &name)?
    };
    let env = sandboxed_env(&sb_dir)?;
    let (outcome, controls_enforced, controls_unenforced) = if options.strict {
        let strict_res = execute_strict(&sb_dir, &cmd, &env, &options)?;
        (
            strict_res.output,
            strict_res.controls_enforced,
            strict_res.controls_unenforced,
        )
    } else {
        run_unconfined(&sb_dir, &cmd, &env, &options)?
    };

    let stdout = String::from_utf8_lossy(&outcome.stdout).to_string();
    let stderr = String::from_utf8_lossy(&outcome.stderr).to_string();
    let combined = if stderr.is_empty() {
        stdout
    } else {
        format!("{stdout}\n{stderr}")
    };

    let message = if outcome.timed_out {
        format!(
            "command timed out after {}s",
            options.timeout_secs.unwrap_or(0)
        )
    } else if outcome.exit_code == 0 {
        "command completed successfully".into()
    } else {
        format!("command exited with code {}", outcome.exit_code)
    };

    Ok(SandboxResponse {
        action: "run".into(),
        name,
        path: sb_dir.display().to_string(),
        message,
        output: Some(combined),
        exit_code: Some(outcome.exit_code),
        controls_enforced,
        controls_unenforced,
    })
}

fn run_unconfined(
    sb_dir: &Path,
    cmd: &[String],
    env: &HashMap<String, String>,
    options: &RunOptions,
) -> Result<(CommandOutcome, Vec<String>, Vec<String>), LitError> {
    let mut enforced = vec!["environment-scrub".into()];
    #[cfg(not(windows))]
    let mut unenforced = vec![
        "filesystem-isolation".into(),
        "network-isolation".into(),
        "pid-namespace-teardown".into(),
    ];
    #[cfg(windows)]
    let unenforced = vec!["filesystem-isolation".into(), "network-isolation".into()];

    #[cfg(windows)]
    {
        if options.timeout_secs.is_some()
            || options.max_memory_mb.is_some()
            || options.max_pids.is_some()
        {
            enforced.push("job-kill-on-close".into());
            if options.timeout_secs.is_some() {
                enforced.push("timeout".into());
            }
            if options.max_memory_mb.is_some() {
                enforced.push("memory-limit-job".into());
            }
            if options.max_pids.is_some() {
                enforced.push("pid-limit-job".into());
            }
            let outcome = windows::execute_with_job_object(sb_dir, cmd, env, options)?;
            return Ok((outcome, enforced, unenforced));
        }
        let mut command = Command::new(&cmd[0]);
        command
            .args(&cmd[1..])
            .current_dir(sb_dir)
            .env_clear()
            .envs(env);
        let outcome = run_command_with_timeout(&mut command, None, false)
            .map_err(|e| LitError::io(format!("failed to spawn command: {e}")))?;
        Ok((outcome, enforced, unenforced))
    }

    #[cfg(not(windows))]
    {
        let mut command = Command::new(&cmd[0]);
        command
            .args(&cmd[1..])
            .current_dir(sb_dir)
            .env_clear()
            .envs(env);
        let use_pgrp = cfg!(unix);
        #[cfg(unix)]
        {
            use std::os::unix::process::CommandExt;

            command.process_group(0);
            if options.timeout_secs.is_some() {
                enforced.push("timeout".into());
            }

            let max_memory_bytes = if cfg!(target_os = "linux") {
                options.max_memory_bytes()?
            } else {
                None
            };
            if options.max_memory_mb.is_some() {
                if cfg!(target_os = "linux") {
                    enforced.push("memory-limit-per-process-rlimit-as".into());
                } else {
                    unenforced.push("memory-limit (RLIMIT_AS unsupported on macOS)".into());
                }
            }

            let max_pids = options.max_pids;
            if max_pids.is_some() {
                // SAFETY: geteuid() is always safe and side-effect free.
                let is_root = unsafe { libc::geteuid() } == 0;
                if is_root {
                    unenforced.push("pid-limit (RLIMIT_NPROC exempt for euid 0)".into());
                } else {
                    enforced.push("pid-limit-per-uid-rlimit-nproc".into());
                }
            }

            if max_memory_bytes.is_some() || max_pids.is_some() {
                // SAFETY: Only async-signal-safe setrlimit calls run between fork and exec.
                unsafe {
                    command.pre_exec(move || apply_unix_rlimits(max_memory_bytes, max_pids));
                }
            }
        }

        let outcome = run_command_with_timeout(&mut command, options.timeout_secs, use_pgrp)
            .map_err(|e| LitError::io(format!("failed to spawn command: {e}")))?;
        Ok((outcome, enforced, unenforced))
    }
}

#[cfg(unix)]
pub(super) fn apply_unix_rlimits(
    max_memory_bytes: Option<u64>,
    max_pids: Option<u64>,
) -> io::Result<()> {
    #[cfg(target_os = "linux")]
    if let Some(bytes) = max_memory_bytes {
        let limit = libc::rlimit {
            rlim_cur: bytes as libc::rlim_t,
            rlim_max: bytes as libc::rlim_t,
        };
        // SAFETY: `limit` is initialized and `setrlimit` is async-signal-safe.
        if unsafe { libc::setrlimit(libc::RLIMIT_AS, &limit) } != 0 {
            return Err(io::Error::last_os_error());
        }
    }
    #[cfg(not(target_os = "linux"))]
    let _ = max_memory_bytes;

    if let Some(pids) = max_pids {
        let limit = libc::rlimit {
            rlim_cur: pids as libc::rlim_t,
            rlim_max: pids as libc::rlim_t,
        };
        // SAFETY: `limit` is initialized and `setrlimit` is async-signal-safe.
        if unsafe { libc::setrlimit(libc::RLIMIT_NPROC, &limit) } != 0 {
            return Err(io::Error::last_os_error());
        }
    }
    Ok(())
}

pub(super) fn run_command_with_timeout(
    command: &mut Command,
    timeout_secs: Option<u64>,
    kill_pgid_on_exit: bool,
) -> io::Result<CommandOutcome> {
    let deadline = match timeout_secs {
        Some(s) => Some(
            Instant::now()
                .checked_add(Duration::from_secs(s))
                .ok_or_else(|| {
                    io::Error::new(
                        io::ErrorKind::InvalidInput,
                        "timeout exceeds representable deadline",
                    )
                })?,
        ),
        None => None,
    };

    let mut child = command
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()?;

    struct PgidGuard {
        pid: u32,
        active: bool,
    }
    impl Drop for PgidGuard {
        fn drop(&mut self) {
            if self.active {
                kill_process_group_only(self.pid);
            }
        }
    }
    let mut guard = PgidGuard {
        pid: child.id(),
        active: kill_pgid_on_exit,
    };

    let stdout_buf = std::sync::Arc::new(std::sync::Mutex::new(Vec::<u8>::new()));
    let (stdout_tx, stdout_rx) = mpsc::channel();
    if let Some(stdout) = child.stdout.take() {
        let buf = std::sync::Arc::clone(&stdout_buf);
        std::thread::spawn(move || {
            let res = read_bounded_stream_into(stdout, &buf);
            let _ = stdout_tx.send(res);
        });
    } else {
        let _ = stdout_tx.send(true);
    }

    let stderr_buf = std::sync::Arc::new(std::sync::Mutex::new(Vec::<u8>::new()));
    let (stderr_tx, stderr_rx) = mpsc::channel();
    if let Some(stderr) = child.stderr.take() {
        let buf = std::sync::Arc::clone(&stderr_buf);
        std::thread::spawn(move || {
            let res = read_bounded_stream_into(stderr, &buf);
            let _ = stderr_tx.send(res);
        });
    } else {
        let _ = stderr_tx.send(true);
    }

    let mut timed_out = false;
    let status = loop {
        // On Unix, detect leader exit with WNOWAIT so the zombie retains its
        // PGID while we terminate lingering descendants (avoids PID reuse race).
        if kill_pgid_on_exit && child_exited_without_reap(child.id()) {
            kill_process_group_only(child.id());
            guard.active = false;
            break child.wait()?;
        }
        match child.try_wait()? {
            Some(status) => {
                if kill_pgid_on_exit {
                    kill_process_group_only(child.id());
                    guard.active = false;
                }
                break status;
            }
            None => {
                if deadline.is_some_and(|d| Instant::now() >= d) {
                    timed_out = true;
                    kill_process_tree(&mut child);
                    guard.active = false;
                    break child.wait()?;
                }
                std::thread::sleep(Duration::from_millis(15));
            }
        }
    };

    let wait_budget = Duration::from_millis(500);
    let stdout_eof = stdout_rx.recv_timeout(wait_budget).unwrap_or(false);
    let stderr_eof = stderr_rx.recv_timeout(wait_budget).unwrap_or(false);
    let output_complete = stdout_eof && stderr_eof;
    // Preserve already-received bytes (including STRICT_READY) even if a detached
    // descendant keeps stdout/stderr open past the wait budget.
    let stdout = stdout_buf.lock().map(|b| b.clone()).unwrap_or_default();
    let stderr = stderr_buf.lock().map(|b| b.clone()).unwrap_or_default();

    Ok(CommandOutcome {
        stdout,
        stderr,
        exit_code: if timed_out {
            TIMEOUT_EXIT_CODE
        } else {
            status.code().unwrap_or(-1)
        },
        timed_out,
        output_complete,
    })
}

pub(super) fn read_bounded_stream_into<R: Read>(
    mut reader: R,
    out: &std::sync::Arc<std::sync::Mutex<Vec<u8>>>,
) -> bool {
    let mut chunk = [0u8; 8192];
    let mut total = 0usize;
    let mut truncated = false;
    loop {
        match reader.read(&mut chunk) {
            Ok(0) => {
                if truncated {
                    if let Ok(mut buf) = out.lock() {
                        buf.extend_from_slice(TRUNCATION_NOTICE);
                    }
                }
                return true;
            }
            Ok(n) => {
                if !truncated {
                    let remaining = MAX_OUTPUT_BYTES.saturating_sub(total);
                    if n <= remaining {
                        if let Ok(mut buf) = out.lock() {
                            buf.extend_from_slice(&chunk[..n]);
                        }
                        total += n;
                    } else {
                        if remaining > 0 {
                            if let Ok(mut buf) = out.lock() {
                                buf.extend_from_slice(&chunk[..remaining]);
                            }
                            total += remaining;
                        }
                        truncated = true;
                    }
                }
            }
            Err(e) if e.kind() == ErrorKind::Interrupted => continue,
            Err(_) => {
                if truncated {
                    if let Ok(mut buf) = out.lock() {
                        buf.extend_from_slice(TRUNCATION_NOTICE);
                    }
                }
                return false;
            }
        }
    }
}

fn child_exited_without_reap(pid: u32) -> bool {
    #[cfg(unix)]
    {
        if pid == 0 || pid > i32::MAX as u32 {
            return false;
        }
        // SAFETY: Zeroed siginfo_t is valid for waitid; WNOWAIT leaves zombie unreaped.
        let mut info: libc::siginfo_t = unsafe { std::mem::zeroed() };
        let rc = unsafe {
            libc::waitid(
                libc::P_PID,
                pid as libc::id_t,
                &mut info,
                libc::WEXITED | libc::WNOWAIT | libc::WNOHANG,
            )
        };
        if rc == 0 {
            // POSIX guarantees si_pid == 0 when WNOHANG returns without an exited child.
            let si_pid = unsafe { info.si_pid() };
            return si_pid == pid as libc::pid_t;
        }
        false
    }
    #[cfg(not(unix))]
    {
        let _ = pid;
        false
    }
}

fn kill_process_group_only(pid: u32) {
    #[cfg(unix)]
    if pid > 0 && pid <= i32::MAX as u32 {
        // SAFETY: Killing our dedicated process group (-pgid) terminates all
        // descendants that remained in the group.
        unsafe {
            let _ = libc::kill(-(pid as i32), libc::SIGKILL);
        }
    }
    #[cfg(not(unix))]
    let _ = pid;
}

fn kill_process_tree(child: &mut std::process::Child) {
    kill_process_group_only(child.id());
    let _ = child.kill();
}

/// Show 3-way added/modified/deleted/conflicting/forbidden files and symlinks
/// in a sandbox compared to its authoritative baseline manifest and source repo.
pub fn execute_diff(name: String) -> Result<SandboxResponse, LitError> {
    let repo_root = crate::core::find_repo_root()?;
    validate_sandbox_name(&name)?;
    let sb_dir = real_sandbox_dir(&repo_root, &name)?;
    let (meta, baseline) = read_authoritative_meta(&repo_root, &name)?;
    let source_dir = resolve_sandbox_source(&repo_root, &meta.source)?;

    let plan = compute_three_way_diff(&sb_dir, &source_dir, &repo_root, &baseline)?;
    let mut lines = Vec::new();
    for path in &plan.forbidden_entries {
        lines.push(format!("! {}", path.display()));
    }
    for path in &plan.conflicts {
        lines.push(format!("C {}", path.display()));
    }
    for path in &plan.added {
        lines.push(format!("A {}", path.display()));
    }
    for path in &plan.modified {
        lines.push(format!("M {}", path.display()));
    }
    for path in &plan.deleted {
        lines.push(format!("D {}", path.display()));
    }

    let message = if lines.is_empty() {
        "no changes".into()
    } else {
        let mut summary = format!(
            "{} added, {} modified, {} deleted",
            plan.added.len(),
            plan.modified.len(),
            plan.deleted.len()
        );
        if !plan.conflicts.is_empty() {
            summary.push_str(&format!(", {} conflict", plan.conflicts.len()));
        }
        if !plan.forbidden_entries.is_empty() {
            summary.push_str(&format!(", {} forbidden", plan.forbidden_entries.len()));
        }
        summary
    };

    Ok(SandboxResponse {
        action: "diff".into(),
        name,
        path: sb_dir.display().to_string(),
        message,
        output: Some(lines.join("\n")),
        exit_code: None,
        controls_enforced: Vec::new(),
        controls_unenforced: Vec::new(),
    })
}

/// Safely promote verified sandbox changes back into the source repository directory
/// using the authoritative 3-way baseline. Refuses path traversal, `.lit`/`.git`
/// destinations or entries, indirect symlink escapes, hardlinks, conflicts, and
/// non-clobbering collisions, and rolls back on mid-apply failure.
pub fn execute_apply(name: String) -> Result<SandboxResponse, LitError> {
    let repo_root = crate::core::find_repo_root()?;
    let _write_guard = super::transaction::lock_writes(&repo_root)?;
    validate_sandbox_name(&name)?;
    let sb_dir = real_sandbox_dir(&repo_root, &name)?;
    let (meta, baseline) = read_authoritative_meta(&repo_root, &name)?;
    let source_dir = resolve_sandbox_source(&repo_root, &meta.source)?;

    let plan = compute_three_way_diff(&sb_dir, &source_dir, &repo_root, &baseline)?;
    if !plan.forbidden_entries.is_empty() {
        let list = plan
            .forbidden_entries
            .iter()
            .map(|p| p.display().to_string())
            .collect::<Vec<_>>()
            .join(", ");
        return Err(LitError::with_code(
            ErrorCode::InvalidInput,
            format!("refusing to apply sandbox with forbidden VCS paths: {list}"),
        ));
    }
    if !plan.conflicts.is_empty() {
        let list = plan
            .conflicts
            .iter()
            .map(|p| p.display().to_string())
            .collect::<Vec<_>>()
            .join(", ");
        return Err(LitError::with_code(
            ErrorCode::RefConflict,
            format!("refusing to apply sandbox because source changed concurrently in: {list}"),
        ));
    }

    // Complete read-only preflight validation before touching any file in source_dir.
    for rel in plan
        .added
        .iter()
        .chain(plan.modified.iter())
        .chain(plan.deleted.iter())
    {
        validate_apply_rel_path(rel)?;
        ensure_no_symlink_parents(&source_dir, rel)?;
    }

    // Build the exact post-apply overlay: ONLY planned additions/modifications
    // override `source_dir`, so independent source symlinks are never shadowed.
    let deleted_set: BTreeSet<&PathBuf> = plan.deleted.iter().collect();
    let mut overlay_entries: BTreeMap<PathBuf, TreeEntry> = BTreeMap::new();
    for rel in plan.added.iter().chain(plan.modified.iter()) {
        if let Some(entry) = plan.sb_entries.get(rel) {
            overlay_entries.insert(rel.clone(), entry.clone());
        }
    }
    for rel in &plan.added {
        let sb_path = sb_dir.join(rel);
        let dst_path = source_dir.join(rel);
        validate_sandbox_source_entry(
            &sb_path,
            rel,
            &sb_dir,
            &source_dir,
            &overlay_entries,
            &deleted_set,
        )?;
        match dst_path.symlink_metadata() {
            Ok(_) => {
                return Err(LitError::with_code(
                    ErrorCode::InvalidInput,
                    format!(
                        "refusing to clobber existing destination path '{}'",
                        rel.display()
                    ),
                ));
            }
            Err(e) if e.kind() == ErrorKind::NotFound => {}
            Err(e) => {
                return Err(LitError::io(format!(
                    "failed to inspect destination {}: {e}",
                    dst_path.display()
                )));
            }
        }
    }

    for rel in &plan.modified {
        let sb_path = sb_dir.join(rel);
        let dst_path = source_dir.join(rel);
        validate_sandbox_source_entry(
            &sb_path,
            rel,
            &sb_dir,
            &source_dir,
            &overlay_entries,
            &deleted_set,
        )?;
        match dst_path.symlink_metadata() {
            Ok(meta) if meta.is_dir() => {
                return Err(LitError::with_code(
                    ErrorCode::InvalidInput,
                    format!(
                        "refusing to replace directory '{}' with sandbox file/symlink",
                        rel.display()
                    ),
                ));
            }
            Ok(meta) if meta.is_file() || meta.is_symlink() => {}
            Ok(_) => {
                return Err(LitError::with_code(
                    ErrorCode::InvalidInput,
                    format!("refusing to overwrite special file at '{}'", rel.display()),
                ));
            }
            Err(e) if e.kind() == ErrorKind::NotFound => {}
            Err(e) => {
                return Err(LitError::io(format!(
                    "failed to inspect destination {}: {e}",
                    dst_path.display()
                )));
            }
        }
    }

    for rel in &plan.deleted {
        let dst_path = source_dir.join(rel);
        match dst_path.symlink_metadata() {
            Ok(meta) if meta.is_file() || meta.is_symlink() => {}
            Ok(meta) if meta.is_dir() => {
                return Err(LitError::with_code(
                    ErrorCode::InvalidInput,
                    format!("refusing to delete directory '{}'", rel.display()),
                ));
            }
            Ok(_) => {
                return Err(LitError::with_code(
                    ErrorCode::InvalidInput,
                    format!("refusing to delete special file '{}'", rel.display()),
                ));
            }
            Err(e) if e.kind() == ErrorKind::NotFound => {}
            Err(e) => {
                return Err(LitError::io(format!(
                    "failed to inspect destination {}: {e}",
                    dst_path.display()
                )));
            }
        }
    }

    // Apply verified changes with a rollback backup journal inside .lit/.
    // Stage the updated manifest BEFORE mutating destinations and persist it
    // inside the same rollback boundary so baseline and tree never diverge.
    let new_manifest_bytes = serde_json::to_vec_pretty(&plan.sb_entries)
        .map_err(|e| LitError::io(format!("failed to serialize updated manifest: {e}")))?;
    let canon_repo = repo_root
        .canonicalize()
        .map_err(|e| LitError::io(format!("cannot resolve repository path: {e}")))?;
    let manifest_path = sandbox_manifest_path(&canon_repo, &name);
    let mut manifest_tmp = tempfile::NamedTempFile::new_in(sandbox_meta_dir(&canon_repo))
        .map_err(|e| LitError::io(format!("failed to stage updated manifest: {e}")))?;
    manifest_tmp
        .write_all(&new_manifest_bytes)
        .and_then(|()| manifest_tmp.as_file().sync_all())
        .map_err(|e| LitError::io(format!("failed to write updated manifest: {e}")))?;

    let backup_dir = tempfile::tempdir_in(repo_root.join(".lit"))
        .map_err(|e| LitError::io(format!("failed to create apply backup dir: {e}")))?;
    let mut journal: Vec<ApplyJournalEntry> = Vec::new();
    let mut applied_lines = Vec::new();

    let apply_result = (|| -> Result<(), LitError> {
        for rel in &plan.added {
            let sb_path = sb_dir.join(rel);
            let dst_path = source_dir.join(rel);
            let expected = plan
                .sb_entries
                .get(rel)
                .ok_or_else(|| LitError::io("missing planned added entry"))?;
            let created_dirs = create_real_parents(&source_dir, rel)?;
            let installed_id =
                apply_entry_create_new_verified(&source_dir, rel, &sb_path, &dst_path, expected)?;
            journal.push(ApplyJournalEntry::Added {
                dst: dst_path,
                installed_id,
                created_dirs,
            });
            applied_lines.push(format!("A {}", rel.display()));
        }
        for (idx, rel) in plan.modified.iter().enumerate() {
            let sb_path = sb_dir.join(rel);
            let dst_path = source_dir.join(rel);
            let expected_sb = plan
                .sb_entries
                .get(rel)
                .ok_or_else(|| LitError::io("missing planned modified entry"))?;
            let expected_base = baseline
                .get(rel)
                .ok_or_else(|| LitError::io("missing baseline entry for modification"))?;
            let created_dirs = create_real_parents(&source_dir, rel)?;
            let backup_path = backup_dir.path().join(format!("mod-{idx}"));
            let had_backup = if dst_path.symlink_metadata().is_ok() {
                fs::rename(&dst_path, &backup_path)
                    .map_err(|e| LitError::io(format!("backup {}: {e}", dst_path.display())))?;
                true
            } else {
                false
            };
            // Journal displacement immediately BEFORE verifying/installing so
            // any subsequent error runs through the single rollback path.
            journal.push(ApplyJournalEntry::Replaced {
                dst: dst_path.clone(),
                installed_id: None,
                backup: had_backup.then_some(backup_path.clone()),
                created_dirs,
            });
            // Verify the DISPLACED backup (post-rename) to close the TOCTOU window
            // where a concurrent editor save lands between pre-check and rename.
            if had_backup {
                verify_entry_matches(
                    &backup_path,
                    expected_base,
                    rel,
                    "destination changed concurrently",
                )?;
            } else {
                verify_entry_matches(
                    &dst_path,
                    expected_base,
                    rel,
                    "destination changed concurrently",
                )?;
            }
            let installed_id = apply_entry_create_new_verified(
                &source_dir,
                rel,
                &sb_path,
                &dst_path,
                expected_sb,
            )?;
            if let Some(ApplyJournalEntry::Replaced {
                installed_id: slot, ..
            }) = journal.last_mut()
            {
                *slot = installed_id;
            }
            applied_lines.push(format!("M {}", rel.display()));
        }
        for (idx, rel) in plan.deleted.iter().enumerate() {
            let dst_path = source_dir.join(rel);
            let expected_base = baseline
                .get(rel)
                .ok_or_else(|| LitError::io("missing baseline entry for deletion"))?;
            if dst_path.symlink_metadata().is_ok() {
                let backup_path = backup_dir.path().join(format!("del-{idx}"));
                fs::rename(&dst_path, &backup_path)
                    .map_err(|e| LitError::io(format!("remove {}: {e}", dst_path.display())))?;
                journal.push(ApplyJournalEntry::Deleted {
                    dst: dst_path,
                    backup: backup_path.clone(),
                });
                verify_entry_matches(
                    &backup_path,
                    expected_base,
                    rel,
                    "destination changed concurrently",
                )?;
                applied_lines.push(format!("D {}", rel.display()));
            }
        }
        manifest_tmp.persist(&manifest_path).map_err(|e| {
            LitError::io(format!("failed to persist updated manifest: {}", e.error))
        })?;
        Ok(())
    })();

    if let Err(err) = apply_result {
        let mut rollback_clean = true;
        for entry in journal.into_iter().rev() {
            match entry {
                ApplyJournalEntry::Added {
                    dst,
                    installed_id,
                    created_dirs,
                } => {
                    if matches_installed_id(&dst, installed_id) {
                        rollback_clean &= fs::remove_file(&dst).is_ok();
                    } else if dst.symlink_metadata().is_ok() {
                        rollback_clean = false;
                    }
                    for dir in created_dirs.into_iter().rev() {
                        let _ = fs::remove_dir(dir);
                    }
                }
                ApplyJournalEntry::Replaced {
                    dst,
                    installed_id,
                    backup,
                    created_dirs,
                } => {
                    let removed = if matches_installed_id(&dst, installed_id) {
                        fs::remove_file(&dst).is_ok()
                    } else {
                        dst.symlink_metadata().is_err()
                    };
                    rollback_clean &= removed;
                    if let Some(b) = backup {
                        if removed && dst.symlink_metadata().is_err() {
                            rollback_clean &= fs::rename(&b, &dst).is_ok();
                        } else {
                            rollback_clean = false;
                        }
                    }
                    for dir in created_dirs.into_iter().rev() {
                        let _ = fs::remove_dir(dir);
                    }
                }
                ApplyJournalEntry::Deleted { dst, backup } => {
                    if dst.symlink_metadata().is_err() {
                        rollback_clean &= fs::rename(&backup, &dst).is_ok();
                    } else {
                        rollback_clean = false;
                    }
                }
            }
        }
        if !rollback_clean {
            let recovery = backup_dir.keep();
            return Err(LitError::io(format!(
                "{err}; rollback encountered concurrent edits; backups retained at {}",
                recovery.display()
            )));
        }
        return Err(err);
    }

    let message = if applied_lines.is_empty() {
        "no changes to apply".into()
    } else {
        format!(
            "applied {} added, {} modified, {} deleted",
            plan.added.len(),
            plan.modified.len(),
            plan.deleted.len()
        )
    };

    Ok(SandboxResponse {
        action: "apply".into(),
        name,
        path: source_dir.display().to_string(),
        message,
        output: Some(applied_lines.join("\n")),
        exit_code: None,
        controls_enforced: Vec::new(),
        controls_unenforced: Vec::new(),
    })
}

#[derive(Clone, Copy)]
struct FileIdentity {
    #[cfg(unix)]
    dev: u64,
    #[cfg(unix)]
    ino: u64,
}

fn matches_installed_id(path: &Path, expected: Option<FileIdentity>) -> bool {
    let Some(exp) = expected else {
        return false;
    };
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        path.symlink_metadata()
            .is_ok_and(|m| m.dev() == exp.dev && m.ino() == exp.ino)
    }
    #[cfg(not(unix))]
    {
        let _ = (path, exp);
        false
    }
}

enum ApplyJournalEntry {
    Added {
        dst: PathBuf,
        installed_id: Option<FileIdentity>,
        created_dirs: Vec<PathBuf>,
    },
    Replaced {
        dst: PathBuf,
        installed_id: Option<FileIdentity>,
        backup: Option<PathBuf>,
        created_dirs: Vec<PathBuf>,
    },
    Deleted {
        dst: PathBuf,
        backup: PathBuf,
    },
}

/// List all sandboxes in the current repo.
pub fn execute_list() -> Result<SandboxResponse, LitError> {
    let repo_root = crate::core::find_repo_root()?;
    let base = sandbox_base(&repo_root);
    let meta_dir = sandbox_meta_dir(&repo_root);

    let mut names = BTreeSet::new();
    if meta_dir.exists() {
        for entry in fs::read_dir(&meta_dir)
            .map_err(|e| LitError::io(format!("failed to read sandbox metadata dir: {e}")))?
        {
            let entry = entry.map_err(|e| LitError::io(format!("failed to read entry: {e}")))?;
            let fname = entry.file_name().to_string_lossy().to_string();
            if let Some(name) = fname.strip_suffix(".toml") {
                if base.join(name).symlink_metadata().is_ok() {
                    names.insert(name.to_owned());
                }
            }
        }
    }
    if base.exists() {
        for entry in fs::read_dir(&base)
            .map_err(|e| LitError::io(format!("failed to read sandbox dir: {e}")))?
        {
            let entry = entry.map_err(|e| LitError::io(format!("failed to read entry: {e}")))?;
            if entry.path().join(SANDBOX_META).exists() {
                names.insert(entry.file_name().to_string_lossy().to_string());
            }
        }
    }
    let entries: Vec<String> = names.into_iter().collect();

    let message = if entries.is_empty() {
        "no sandboxes".into()
    } else {
        entries.join("\n")
    };

    Ok(SandboxResponse {
        action: "list".into(),
        name: String::new(),
        path: base.display().to_string(),
        message,
        output: None,
        exit_code: None,
        controls_enforced: Vec::new(),
        controls_unenforced: Vec::new(),
    })
}

/// Destroy a sandbox.
pub fn execute_destroy(name: String) -> Result<SandboxResponse, LitError> {
    let repo_root = crate::core::find_repo_root()?;
    validate_sandbox_name(&name)?;
    let sb_dir = real_sandbox_dir(&repo_root, &name)?;

    fs::remove_dir_all(&sb_dir)
        .map_err(|e| LitError::io(format!("failed to remove sandbox: {e}")))?;
    let _ = fs::remove_file(sandbox_auth_meta_path(&repo_root, &name));
    let _ = fs::remove_file(sandbox_manifest_path(&repo_root, &name));

    Ok(SandboxResponse {
        action: "destroy".into(),
        name: name.clone(),
        path: sb_dir.display().to_string(),
        message: format!("sandbox '{}' destroyed", name),
        output: None,
        exit_code: None,
        controls_enforced: Vec::new(),
        controls_unenforced: Vec::new(),
    })
}

// ── diff & apply helpers ───────────────────────────────────────────

struct DiffPlan {
    added: Vec<PathBuf>,
    modified: Vec<PathBuf>,
    deleted: Vec<PathBuf>,
    conflicts: Vec<PathBuf>,
    forbidden_entries: Vec<PathBuf>,
    sb_entries: BTreeMap<PathBuf, TreeEntry>,
}

fn real_sandbox_dir(repo_root: &Path, name: &str) -> Result<PathBuf, LitError> {
    let repo = repo_root
        .canonicalize()
        .map_err(|e| LitError::io(format!("cannot resolve repository path: {e}")))?;
    let base = sandbox_base(&repo);
    let root = base.join(name);
    for path in [repo.join(".lit"), base, root.clone()] {
        match path.symlink_metadata() {
            Ok(meta) if meta.is_dir() => {}
            Ok(_) => {
                return Err(LitError::with_code(
                    ErrorCode::InvalidInput,
                    format!("sandbox path '{}' must be a real directory", path.display()),
                ));
            }
            Err(e) if e.kind() == ErrorKind::NotFound => {
                return Err(LitError::general(format!(
                    "sandbox '{}' not found (expected at {})",
                    name,
                    root.display()
                )));
            }
            Err(e) => {
                return Err(LitError::io(format!(
                    "failed to inspect sandbox path '{}': {e}",
                    path.display()
                )));
            }
        }
    }
    // Gate existence on authoritative `.lit/sandbox-meta/<name>.toml`, falling back
    // to legacy `.sandbox.toml` when no authoritative record exists.
    if !sandbox_auth_meta_path(repo_root, name).exists() && !root.join(SANDBOX_META).exists() {
        return Err(LitError::general(format!(
            "sandbox '{}' not found (expected at {})",
            name,
            root.display()
        )));
    }
    Ok(root)
}

fn resolve_sandbox_source(repo_root: &Path, recorded_source: &str) -> Result<PathBuf, LitError> {
    let canon_repo = repo_root
        .canonicalize()
        .map_err(|e| LitError::io(format!("cannot resolve repository path: {e}")))?;
    let canon_source = Path::new(recorded_source).canonicalize().map_err(|e| {
        LitError::with_code(
            ErrorCode::InvalidInput,
            format!("sandbox source directory is inaccessible: {e}"),
        )
    })?;
    let rel = canon_source.strip_prefix(&canon_repo).map_err(|_| {
        LitError::with_code(
            ErrorCode::InvalidInput,
            "sandbox source path escapes the repository root",
        )
    })?;
    // Refuse any destination inside protected VCS metadata (`.lit`, `.git`).
    if rel
        .components()
        .any(|c| matches!(c, Component::Normal(n) if is_forbidden_vcs_name(n)))
    {
        return Err(LitError::with_code(
            ErrorCode::InvalidInput,
            "sandbox source path targets protected VCS metadata",
        ));
    }
    Ok(canon_source)
}

fn is_forbidden_vcs_name(name: &std::ffi::OsStr) -> bool {
    let s = name.to_string_lossy();
    crate::core::trees::is_reserved_vcs_component(&s)
}

fn compute_three_way_diff(
    sb_dir: &Path,
    source_dir: &Path,
    repo_root: &Path,
    baseline: &BTreeMap<PathBuf, TreeEntry>,
) -> Result<DiffPlan, LitError> {
    let src_entries = collect_tree_snapshot(source_dir, repo_root)?;
    let (sb_entries, forbidden_entries) = collect_sandbox_snapshot(sb_dir, repo_root)?;

    let all_sb_or_base: BTreeSet<&PathBuf> = baseline.keys().chain(sb_entries.keys()).collect();
    let mut added = Vec::new();
    let mut modified = Vec::new();
    let mut deleted = Vec::new();
    let mut conflicts = Vec::new();

    for rel in all_sb_or_base {
        let b = baseline.get(rel);
        let s = sb_entries.get(rel);
        let r = src_entries.get(rel);
        if s == b {
            // Sandbox did not modify this path; preserve independent source state.
            continue;
        }
        if r != b {
            conflicts.push(rel.clone());
            continue;
        }
        match (b, s) {
            (None, Some(_)) => added.push(rel.clone()),
            (Some(_), Some(_)) => modified.push(rel.clone()),
            (Some(_), None) => deleted.push(rel.clone()),
            (None, None) => {}
        }
    }

    Ok(DiffPlan {
        added,
        modified,
        deleted,
        conflicts,
        forbidden_entries,
        sb_entries,
    })
}

fn collect_sandbox_snapshot(
    sb_dir: &Path,
    repo_root: &Path,
) -> Result<(BTreeMap<PathBuf, TreeEntry>, Vec<PathBuf>), LitError> {
    let skip_non_vcs: HashSet<&str> = [".hg", "node_modules", "target"].iter().copied().collect();
    let mut entries = BTreeMap::new();
    let mut forbidden = Vec::new();

    for entry in WalkDir::new(sb_dir)
        .sort_by_file_name()
        .follow_links(false)
        .into_iter()
        .filter_entry(|e| {
            // Never skip the walk root itself (e.g. a sandbox named `target`).
            if e.depth() == 0 {
                return true;
            }
            let name = e.file_name().to_string_lossy();
            if e.path() == sandbox_base(repo_root) {
                return false;
            }
            if e.file_type().is_dir() && skip_non_vcs.contains(name.as_ref()) {
                return false;
            }
            true
        })
    {
        let entry = entry.map_err(|e| LitError::io(format!("walk sandbox error: {e}")))?;
        let rel = entry
            .path()
            .strip_prefix(sb_dir)
            .map_err(|e| LitError::io(format!("path strip error: {e}")))?;
        if rel.as_os_str().is_empty()
            || rel == Path::new(SANDBOX_META)
            || rel.starts_with(".lit-sandbox-tmp")
        {
            continue;
        }
        if rel
            .components()
            .any(|c| matches!(c, Component::Normal(n) if is_forbidden_vcs_name(n)))
        {
            forbidden.push(rel.to_path_buf());
            continue;
        }

        let ft = entry.file_type();
        if ft.is_file() {
            entries.insert(rel.to_path_buf(), hash_file(entry.path())?);
        } else if ft.is_symlink() {
            let target = fs::read_link(entry.path())
                .map_err(|e| LitError::io(format!("read_link {}: {e}", entry.path().display())))?;
            entries.insert(
                rel.to_path_buf(),
                TreeEntry::Symlink {
                    target: target.to_string_lossy().into_owned(),
                },
            );
        } else if !ft.is_dir() {
            forbidden.push(rel.to_path_buf());
        }
    }

    Ok((entries, forbidden))
}

fn collect_tree_snapshot(
    root: &Path,
    repo_root: &Path,
) -> Result<BTreeMap<PathBuf, TreeEntry>, LitError> {
    let skip_dirs: HashSet<&str> = SKIP_DIRS.iter().copied().collect();
    let mut entries = BTreeMap::new();

    for entry in WalkDir::new(root)
        .sort_by_file_name()
        .follow_links(false)
        .into_iter()
        .filter_entry(|e| {
            if e.depth() == 0 {
                return true;
            }
            let name = e.file_name().to_string_lossy();
            if e.path() == sandbox_base(repo_root) {
                return false;
            }
            if e.file_type().is_dir() && skip_dirs.contains(name.as_ref()) {
                return false;
            }
            true
        })
    {
        let entry = entry.map_err(|e| LitError::io(format!("walk source error: {e}")))?;
        let rel = entry
            .path()
            .strip_prefix(root)
            .map_err(|e| LitError::io(format!("path strip error: {e}")))?;
        if rel.as_os_str().is_empty() {
            continue;
        }
        let ft = entry.file_type();
        if ft.is_file() {
            entries.insert(rel.to_path_buf(), hash_file(entry.path())?);
        } else if ft.is_symlink() {
            let target = fs::read_link(entry.path())
                .map_err(|e| LitError::io(format!("read_link {}: {e}", entry.path().display())))?;
            entries.insert(
                rel.to_path_buf(),
                TreeEntry::Symlink {
                    target: target.to_string_lossy().into_owned(),
                },
            );
        }
    }

    Ok(entries)
}

fn open_regular_nofollow(path: &Path) -> Result<fs::File, LitError> {
    let pre = path
        .symlink_metadata()
        .map_err(|e| LitError::io(format!("stat {}: {e}", path.display())))?;
    if pre.file_type().is_symlink() || !pre.is_file() {
        return Err(LitError::with_code(
            ErrorCode::InvalidInput,
            format!("expected regular file at '{}'", path.display()),
        ));
    }
    let mut opts = OpenOptions::new();
    opts.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
    }
    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt;
        const FILE_FLAG_OPEN_REPARSE_POINT: u32 = 0x0020_0000;
        opts.custom_flags(FILE_FLAG_OPEN_REPARSE_POINT);
    }
    let file = opts
        .open(path)
        .map_err(|e| LitError::io(format!("open {}: {e}", path.display())))?;
    let meta = file
        .metadata()
        .map_err(|e| LitError::io(format!("stat {}: {e}", path.display())))?;
    if !meta.is_file() {
        return Err(LitError::with_code(
            ErrorCode::InvalidInput,
            format!("expected regular file at '{}'", path.display()),
        ));
    }
    Ok(file)
}

fn hash_file(path: &Path) -> Result<TreeEntry, LitError> {
    let mut file = open_regular_nofollow(path)?;
    let meta = file
        .metadata()
        .map_err(|e| LitError::io(format!("stat {}: {e}", path.display())))?;
    let mut hasher = Sha256::new();
    let mut buf = [0u8; 64 * 1024];
    loop {
        let n = file
            .read(&mut buf)
            .map_err(|e| LitError::io(format!("read {}: {e}", path.display())))?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
    }
    #[cfg(unix)]
    let exec = {
        use std::os::unix::fs::PermissionsExt;
        meta.permissions().mode() & 0o111 != 0
    };
    #[cfg(not(unix))]
    let exec = false;

    Ok(TreeEntry::File {
        sha256: hex::encode(hasher.finalize()),
        size: meta.len(),
        exec,
    })
}

fn verify_entry_matches(
    path: &Path,
    expected: &TreeEntry,
    rel: &Path,
    reason: &str,
) -> Result<(), LitError> {
    let actual = match path.symlink_metadata() {
        Ok(meta) if meta.is_file() => hash_file(path)?,
        Ok(meta) if meta.is_symlink() => {
            let target = fs::read_link(path)
                .map_err(|e| LitError::io(format!("read_link {}: {e}", path.display())))?;
            TreeEntry::Symlink {
                target: target.to_string_lossy().into_owned(),
            }
        }
        _ => {
            return Err(LitError::with_code(
                ErrorCode::RefConflict,
                format!("{reason}: '{}'", rel.display()),
            ));
        }
    };
    if &actual != expected {
        return Err(LitError::with_code(
            ErrorCode::RefConflict,
            format!("{reason}: '{}'", rel.display()),
        ));
    }
    Ok(())
}

fn validate_apply_rel_path(rel: &Path) -> Result<(), LitError> {
    let raw = rel.to_string_lossy();
    if raw.is_empty() || raw.contains('\0') || (cfg!(not(windows)) && raw.contains('\\')) {
        return Err(LitError::with_code(
            ErrorCode::InvalidInput,
            format!("invalid sandbox path '{raw}'"),
        ));
    }
    if rel == Path::new(SANDBOX_META) {
        return Err(LitError::with_code(
            ErrorCode::InvalidInput,
            "refusing to apply sandbox metadata file",
        ));
    }
    for component in rel.components() {
        match component {
            Component::Normal(name) => {
                if is_forbidden_vcs_name(name) {
                    return Err(LitError::with_code(
                        ErrorCode::InvalidInput,
                        format!("refusing to apply VCS path '{}'", rel.display()),
                    ));
                }
            }
            _ => {
                return Err(LitError::with_code(
                    ErrorCode::InvalidInput,
                    format!("refusing path traversal '{}'", rel.display()),
                ));
            }
        }
    }
    Ok(())
}

fn ensure_no_symlink_parents(root: &Path, rel: &Path) -> Result<(), LitError> {
    let Some(parent_rel) = rel.parent() else {
        return Ok(());
    };
    let mut cur = root.to_path_buf();
    for component in parent_rel.components() {
        let Component::Normal(name) = component else {
            return Err(LitError::with_code(
                ErrorCode::InvalidInput,
                format!("invalid parent path in '{}'", rel.display()),
            ));
        };
        cur.push(name);
        match cur.symlink_metadata() {
            Ok(meta) if meta.is_dir() => {}
            Ok(_) => {
                return Err(LitError::with_code(
                    ErrorCode::InvalidInput,
                    format!(
                        "refusing to write through non-directory or symlink parent '{}'",
                        cur.display()
                    ),
                ));
            }
            Err(e) if e.kind() == ErrorKind::NotFound => break,
            Err(e) => {
                return Err(LitError::io(format!(
                    "failed to inspect parent '{}': {e}",
                    cur.display()
                )));
            }
        }
    }
    Ok(())
}

fn validate_sandbox_source_entry(
    sb_path: &Path,
    rel: &Path,
    _sb_root: &Path,
    source_root: &Path,
    sb_entries: &BTreeMap<PathBuf, TreeEntry>,
    deleted_set: &BTreeSet<&PathBuf>,
) -> Result<(), LitError> {
    let meta = sb_path
        .symlink_metadata()
        .map_err(|e| LitError::io(format!("failed to inspect sandbox entry: {e}")))?;
    if meta.is_file() {
        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt;
            if meta.nlink() != 1 {
                return Err(LitError::with_code(
                    ErrorCode::InvalidInput,
                    format!(
                        "refusing to apply hard-linked sandbox file '{}'",
                        rel.display()
                    ),
                ));
            }
        }
        return Ok(());
    }
    if meta.is_symlink() {
        let link_target = fs::read_link(sb_path)
            .map_err(|e| LitError::io(format!("read_link {}: {e}", sb_path.display())))?;
        if symlink_chain_escapes_merged(
            rel.parent(),
            &link_target,
            source_root,
            sb_entries,
            deleted_set,
        ) {
            return Err(LitError::with_code(
                ErrorCode::InvalidInput,
                format!(
                    "refusing to apply symlink '{}' pointing outside sandbox source or into VCS metadata",
                    rel.display()
                ),
            ));
        }
        return Ok(());
    }
    Err(LitError::with_code(
        ErrorCode::InvalidInput,
        format!("refusing to apply non-regular entry '{}'", rel.display()),
    ))
}

#[cfg(test)]
fn symlink_escapes_root(rel_parent: Option<&Path>, link_target: &Path) -> bool {
    let mut cur = Vec::new();
    if let Some(p) = rel_parent {
        for c in p.components() {
            if let Component::Normal(n) = c {
                cur.push(n.to_os_string());
            }
        }
    }
    for c in link_target.components() {
        match c {
            Component::Normal(n) => {
                if is_forbidden_vcs_name(n) {
                    return true;
                }
                cur.push(n.to_os_string());
            }
            Component::CurDir => {}
            Component::ParentDir => {
                if cur.pop().is_none() {
                    return true;
                }
            }
            Component::RootDir | Component::Prefix(_) => return true,
        }
    }
    false
}

/// Component-by-component POSIX-ordered symlink chain resolution against the
/// exact post-apply merged tree (`sb_entries` overrides `source_root`, minus
/// `deleted_set`). Fails closed on escapes, VCS metadata, loops, or I/O errors.
fn symlink_chain_escapes_merged(
    rel_parent: Option<&Path>,
    initial_target: &Path,
    source_root: &Path,
    sb_entries: &BTreeMap<PathBuf, TreeEntry>,
    deleted_set: &BTreeSet<&PathBuf>,
) -> bool {
    use std::collections::VecDeque;

    if initial_target.is_absolute() {
        return true;
    }
    let mut cur: Vec<std::ffi::OsString> = Vec::new();
    if let Some(parent) = rel_parent {
        for c in parent.components() {
            match c {
                Component::Normal(n) => {
                    if is_forbidden_vcs_name(n) {
                        return true;
                    }
                    cur.push(n.to_os_string());
                }
                _ => return true,
            }
        }
    }
    let mut pending: VecDeque<std::ffi::OsString> = VecDeque::new();
    for c in initial_target.components() {
        match c {
            Component::Normal(n) => pending.push_back(n.to_os_string()),
            Component::CurDir => pending.push_back(".".into()),
            Component::ParentDir => pending.push_back("..".into()),
            Component::RootDir | Component::Prefix(_) => return true,
        }
    }

    let mut hops = 0usize;
    while let Some(token) = pending.pop_front() {
        if token == "." {
            continue;
        }
        if token == ".." {
            if cur.pop().is_none() {
                return true;
            }
            continue;
        }
        if is_forbidden_vcs_name(&token) {
            return true;
        }
        cur.push(token);
        let rel_cur: PathBuf = cur.iter().collect();

        // Determine symlink target in the exact post-apply merged tree.
        let next_link: Option<PathBuf> = if let Some(entry) = sb_entries.get(&rel_cur) {
            match entry {
                TreeEntry::Symlink { target } => Some(PathBuf::from(target)),
                TreeEntry::File { .. } => None,
            }
        } else if deleted_set.contains(&rel_cur) {
            None
        } else {
            let src_path = source_root.join(&rel_cur);
            match src_path.symlink_metadata() {
                Ok(meta) if meta.is_symlink() => match fs::read_link(&src_path) {
                    Ok(t) => Some(t),
                    Err(_) => return true, // fail closed on inspection error
                },
                Ok(_) => None,
                Err(e) if e.kind() == ErrorKind::NotFound => None,
                Err(_) => return true, // fail closed on inspection error
            }
        };

        if let Some(target) = next_link {
            hops += 1;
            if hops > MAX_SYMLINK_HOPS || target.is_absolute() {
                return true;
            }
            // Pop the symlink itself and prepend its raw target components.
            cur.pop();
            let mut prep: Vec<std::ffi::OsString> = Vec::new();
            for c in target.components() {
                match c {
                    Component::Normal(n) => prep.push(n.to_os_string()),
                    Component::CurDir => prep.push(".".into()),
                    Component::ParentDir => prep.push("..".into()),
                    Component::RootDir | Component::Prefix(_) => return true,
                }
            }
            for item in prep.into_iter().rev() {
                pending.push_front(item);
            }
        }
    }
    false
}

fn create_real_parents(root: &Path, rel: &Path) -> Result<Vec<PathBuf>, LitError> {
    let mut created = Vec::new();
    let Some(parent_rel) = rel.parent() else {
        return Ok(created);
    };
    let mut cur = root.to_path_buf();
    for component in parent_rel.components() {
        let Component::Normal(name) = component else {
            return Err(LitError::with_code(
                ErrorCode::InvalidInput,
                format!("invalid parent path in '{}'", rel.display()),
            ));
        };
        cur.push(name);
        match cur.symlink_metadata() {
            Ok(meta) if meta.is_dir() => {}
            Ok(_) => {
                return Err(LitError::with_code(
                    ErrorCode::InvalidInput,
                    format!(
                        "destination parent '{}' is not a real directory",
                        cur.display()
                    ),
                ));
            }
            Err(e) if e.kind() == ErrorKind::NotFound => {
                fs::create_dir(&cur)
                    .map_err(|err| LitError::io(format!("mkdir {}: {err}", cur.display())))?;
                created.push(cur.clone());
            }
            Err(e) => {
                return Err(LitError::io(format!(
                    "failed to inspect parent '{}': {e}",
                    cur.display()
                )));
            }
        }
    }
    Ok(created)
}

fn apply_entry_create_new_verified(
    source_root: &Path,
    rel: &Path,
    sb_path: &Path,
    dst_path: &Path,
    expected: &TreeEntry,
) -> Result<Option<FileIdentity>, LitError> {
    #[cfg(unix)]
    {
        use std::ffi::CString;
        use std::os::fd::{AsRawFd, FromRawFd};
        use std::os::unix::ffi::OsStrExt;
        use std::os::unix::fs::PermissionsExt;

        let parent_fd = open_parent_dir_nofollow(source_root, rel)?;
        let file_name = rel
            .file_name()
            .ok_or_else(|| LitError::with_code(ErrorCode::InvalidInput, "missing file name"))?;
        let name_c = CString::new(file_name.as_bytes()).map_err(|e| {
            LitError::with_code(ErrorCode::InvalidInput, format!("invalid file name: {e}"))
        })?;

        match expected {
            TreeEntry::Symlink { target } => {
                let actual = fs::read_link(sb_path)
                    .map_err(|e| LitError::io(format!("read_link {}: {e}", sb_path.display())))?;
                if actual.to_string_lossy() != *target {
                    return Err(LitError::with_code(
                        ErrorCode::RefConflict,
                        format!(
                            "sandbox symlink '{}' changed during apply",
                            sb_path.display()
                        ),
                    ));
                }
                let target_c = CString::new(actual.as_os_str().as_bytes()).map_err(|e| {
                    LitError::with_code(
                        ErrorCode::InvalidInput,
                        format!("invalid symlink target: {e}"),
                    )
                })?;
                // SAFETY: parent_fd is a verified O_DIRECTORY|O_NOFOLLOW FD; symlinkat
                // binds creation strictly to that directory without re-resolving parents.
                if unsafe {
                    libc::symlinkat(target_c.as_ptr(), parent_fd.as_raw_fd(), name_c.as_ptr())
                } != 0
                {
                    return Err(LitError::io(format!(
                        "symlink {}: {}",
                        dst_path.display(),
                        io::Error::last_os_error()
                    )));
                }
                Ok(capture_file_id_at(parent_fd.as_raw_fd(), &name_c))
            }
            TreeEntry::File { sha256, size, exec } => {
                let mut src = open_regular_nofollow(sb_path)?;
                let meta = src
                    .metadata()
                    .map_err(|e| LitError::io(format!("stat {}: {e}", sb_path.display())))?;
                {
                    use std::os::unix::fs::MetadataExt;
                    if meta.nlink() != 1 {
                        return Err(LitError::with_code(
                            ErrorCode::InvalidInput,
                            format!("sandbox file '{}' became hard-linked", sb_path.display()),
                        ));
                    }
                }
                let mode: libc::mode_t = if *exec { 0o755 } else { 0o644 };
                // SAFETY: openat creates exclusively relative to verified parent_fd.
                let raw_fd = unsafe {
                    libc::openat(
                        parent_fd.as_raw_fd(),
                        name_c.as_ptr(),
                        libc::O_WRONLY
                            | libc::O_CREAT
                            | libc::O_EXCL
                            | libc::O_NOFOLLOW
                            | libc::O_CLOEXEC,
                        mode as libc::c_uint,
                    )
                };
                if raw_fd < 0 {
                    return Err(LitError::io(format!(
                        "create {}: {}",
                        dst_path.display(),
                        io::Error::last_os_error()
                    )));
                }
                // SAFETY: `raw_fd` is newly created and exclusively owned here.
                let mut dst = unsafe { fs::File::from_raw_fd(raw_fd) };
                let mut hasher = Sha256::new();
                let mut total = 0u64;
                let mut buf = [0u8; 64 * 1024];
                let copy_res = (|| -> io::Result<()> {
                    loop {
                        let n = src.read(&mut buf)?;
                        if n == 0 {
                            break;
                        }
                        total += n as u64;
                        hasher.update(&buf[..n]);
                        dst.write_all(&buf[..n])?;
                    }
                    // Apply exact planned mode rather than live sandbox mode.
                    dst.set_permissions(fs::Permissions::from_mode(mode as u32))?;
                    dst.sync_all()
                })();
                if let Err(e) = copy_res {
                    unsafe {
                        let _ = libc::unlinkat(parent_fd.as_raw_fd(), name_c.as_ptr(), 0);
                    }
                    return Err(LitError::io(format!("copy {}: {e}", dst_path.display())));
                }
                let actual_hex = hex::encode(hasher.finalize());
                if total != *size || actual_hex != *sha256 {
                    unsafe {
                        let _ = libc::unlinkat(parent_fd.as_raw_fd(), name_c.as_ptr(), 0);
                    }
                    return Err(LitError::with_code(
                        ErrorCode::RefConflict,
                        format!("sandbox file '{}' changed during apply", sb_path.display()),
                    ));
                }
                use std::os::unix::fs::MetadataExt;
                let installed_meta = dst.metadata().map_err(|e| {
                    LitError::io(format!("stat installed {}: {e}", dst_path.display()))
                })?;
                Ok(Some(FileIdentity {
                    dev: installed_meta.dev(),
                    ino: installed_meta.ino(),
                }))
            }
        }
    }

    #[cfg(not(unix))]
    {
        let _ = (source_root, rel);
        match expected {
            TreeEntry::Symlink { target } => {
                let actual = fs::read_link(sb_path)
                    .map_err(|e| LitError::io(format!("read_link {}: {e}", sb_path.display())))?;
                if actual.to_string_lossy() != *target {
                    return Err(LitError::with_code(
                        ErrorCode::RefConflict,
                        format!(
                            "sandbox symlink '{}' changed during apply",
                            sb_path.display()
                        ),
                    ));
                }
                create_symlink(&actual, dst_path, sb_path)?;
                Ok(None)
            }
            TreeEntry::File {
                sha256,
                size,
                exec: _,
            } => {
                let mut src = open_regular_nofollow(sb_path)?;
                let mut dst = OpenOptions::new()
                    .write(true)
                    .create_new(true)
                    .open(dst_path)
                    .map_err(|e| LitError::io(format!("create {}: {e}", dst_path.display())))?;
                let mut hasher = Sha256::new();
                let mut total = 0u64;
                let mut buf = [0u8; 64 * 1024];
                let copy_res = (|| -> io::Result<()> {
                    loop {
                        let n = src.read(&mut buf)?;
                        if n == 0 {
                            break;
                        }
                        total += n as u64;
                        hasher.update(&buf[..n]);
                        dst.write_all(&buf[..n])?;
                    }
                    dst.sync_all()
                })();
                if let Err(e) = copy_res {
                    let _ = fs::remove_file(dst_path);
                    return Err(LitError::io(format!("copy {}: {e}", dst_path.display())));
                }
                let actual_hex = hex::encode(hasher.finalize());
                if total != *size || actual_hex != *sha256 {
                    let _ = fs::remove_file(dst_path);
                    return Err(LitError::with_code(
                        ErrorCode::RefConflict,
                        format!("sandbox file '{}' changed during apply", sb_path.display()),
                    ));
                }
                Ok(None)
            }
        }
    }
}

#[cfg(unix)]
fn capture_file_id_at(parent_fd: i32, name: &std::ffi::CStr) -> Option<FileIdentity> {
    // SAFETY: fstatat with AT_SYMLINK_NOFOLLOW inspects the entry strictly inside parent_fd.
    let mut stat: libc::stat = unsafe { std::mem::zeroed() };
    let rc = unsafe {
        libc::fstatat(
            parent_fd,
            name.as_ptr(),
            &mut stat,
            libc::AT_SYMLINK_NOFOLLOW,
        )
    };
    if rc == 0 {
        Some(FileIdentity {
            dev: stat.st_dev as u64,
            ino: stat.st_ino as u64,
        })
    } else {
        None
    }
}

#[cfg(unix)]
fn open_parent_dir_nofollow(root: &Path, rel: &Path) -> Result<std::os::fd::OwnedFd, LitError> {
    use std::ffi::CString;
    use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
    use std::os::unix::ffi::OsStrExt;

    let root_c = CString::new(root.as_os_str().as_bytes())
        .map_err(|e| LitError::with_code(ErrorCode::InvalidInput, format!("invalid root: {e}")))?;
    let mut cur_fd = unsafe {
        let fd = libc::open(
            root_c.as_ptr(),
            libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
        );
        if fd < 0 {
            return Err(LitError::io(format!(
                "open root directory '{}': {}",
                root.display(),
                io::Error::last_os_error()
            )));
        }
        OwnedFd::from_raw_fd(fd)
    };
    if let Some(parent) = rel.parent() {
        for component in parent.components() {
            let Component::Normal(name) = component else {
                return Err(LitError::with_code(
                    ErrorCode::InvalidInput,
                    format!("invalid parent component in '{}'", rel.display()),
                ));
            };
            let name_c = CString::new(name.as_bytes()).map_err(|e| {
                LitError::with_code(ErrorCode::InvalidInput, format!("invalid path name: {e}"))
            })?;
            let next_fd = unsafe {
                let fd = libc::openat(
                    cur_fd.as_raw_fd(),
                    name_c.as_ptr(),
                    libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
                );
                if fd < 0 {
                    return Err(LitError::with_code(
                        ErrorCode::InvalidInput,
                        format!(
                            "parent directory component '{}' changed or is not a real directory: {}",
                            name.to_string_lossy(),
                            io::Error::last_os_error()
                        ),
                    ));
                }
                OwnedFd::from_raw_fd(fd)
            };
            cur_fd = next_fd;
        }
    }
    Ok(cur_fd)
}

// ── strict mode helpers ────────────────────────────────────────────

#[cfg(any(target_os = "linux", target_os = "macos"))]
fn strict_root(repo_root: &Path, sandbox: &Path) -> Result<PathBuf, LitError> {
    use std::os::unix::fs::MetadataExt;

    let repo = repo_root.canonicalize().map_err(|e| {
        LitError::SandboxUnavailable(format!("Cannot resolve repository path: {e}"))
    })?;
    let sandbox_name = sandbox.file_name().expect("validated sandbox name");
    let base = sandbox_base(&repo);
    let root = base.join(sandbox_name);
    for path in [repo.join(".lit"), base, root.clone()] {
        if !path
            .symlink_metadata()
            .is_ok_and(|metadata| metadata.is_dir())
        {
            return Err(LitError::SandboxUnavailable(
                "Strict sandbox roots must be real directories inside the repository".into(),
            ));
        }
    }
    #[cfg(all(
        target_os = "linux",
        any(target_arch = "aarch64", target_arch = "x86_64")
    ))]
    linux::reject_workspace_mounts(&root)?;
    for entry in WalkDir::new(&root) {
        let entry = entry.map_err(|e| {
            LitError::SandboxUnavailable(format!("Inspect sandbox filesystem: {e}"))
        })?;
        if !(entry.file_type().is_file()
            || entry.file_type().is_dir()
            || entry.file_type().is_symlink())
        {
            return Err(LitError::SandboxUnavailable(
                "Strict sandbox contains a special file".into(),
            ));
        }
        if entry.file_type().is_file()
            && entry
                .metadata()
                .map_err(|e| LitError::SandboxUnavailable(format!("Inspect sandbox file: {e}")))?
                .nlink()
                != 1
        {
            return Err(LitError::SandboxUnavailable(
                "Strict sandbox contains a hard-linked file. Recreate the sandbox before running."
                    .into(),
            ));
        }
    }
    Ok(root)
}

#[cfg(not(any(target_os = "linux", target_os = "macos")))]
fn strict_root(_repo_root: &Path, _sandbox: &Path) -> Result<PathBuf, LitError> {
    Err(LitError::SandboxUnavailable(
        "Strict filesystem and network isolation is unavailable on this platform".into(),
    ))
}

#[cfg(target_os = "macos")]
fn execute_strict(
    root: &Path,
    cmd: &[String],
    env: &HashMap<String, String>,
    options: &RunOptions,
) -> Result<StrictOutcome, LitError> {
    use std::ffi::OsString;

    if options.max_memory_mb.is_some() {
        return Err(LitError::SandboxUnavailable(
            "macOS cannot enforce --max-memory via RLIMIT_AS in strict mode; \
             omit --max-memory or run without --strict"
                .into(),
        ));
    }

    // The system launcher installs this profile before executing the trusted
    // bootstrap. No unconfined command path is available from strict mode.
    const PROFILE: &str = r#"
(version 1)
(deny default)
(deny network*)
(allow process-fork)
(allow process-exec file-map-executable
    (subpath (param "LIT_ROOT"))
    (subpath "/bin")
    (subpath "/usr/bin")
    (subpath "/usr/lib")
    (subpath "/System/Library")
    (subpath "/System/Cryptexes/OS/usr/lib"))
(allow sysctl-read)
(allow file-read-data (literal "/"))
(allow file-read*
    (subpath (param "LIT_ROOT"))
    (subpath "/bin")
    (subpath "/usr/bin")
    (subpath "/usr/lib")
    (subpath "/System/Library")
    (subpath "/System/Cryptexes/OS/usr/lib")
    (literal "/dev/null")
    (literal "/dev/urandom"))
(allow file-write* (subpath (param "LIT_ROOT")) (literal "/dev/null"))
"#;
    let mut parameter = OsString::from("LIT_ROOT=");
    parameter.push(root);

    let mut command = Command::new("/usr/bin/sandbox-exec");
    command
        .args(["-p", PROFILE, "-D"])
        .arg(parameter)
        .args([
            "/bin/bash",
            "--noprofile",
            "--norc",
            "-c",
            STRICT_BOOTSTRAP,
            "lit-sandbox",
        ])
        .args(cmd)
        .current_dir(root)
        .env_clear()
        .envs(env);
    {
        use std::os::unix::process::CommandExt;
        command.process_group(0);
    }
    prepare_macos_pre_exec(&mut command, options.max_pids)?;
    let outcome = run_command_with_timeout(&mut command, options.timeout_secs, true)
        .map_err(|e| LitError::SandboxUnavailable(format!("Cannot start macOS Seatbelt: {e}")))?;
    let verified = if outcome.timed_out {
        verified_timeout_outcome(outcome, "macOS Seatbelt")?
    } else {
        strict_output_outcome(outcome, "macOS Seatbelt")?
    };

    let mut enforced = vec![
        "environment-scrub".into(),
        "filesystem-isolation".into(),
        "network-deny".into(),
    ];
    let mut unenforced = vec!["pid-namespace-teardown".into()];
    if options.timeout_secs.is_some() {
        enforced.push("timeout".into());
    }
    if options.max_pids.is_some() {
        // SAFETY: geteuid() is always safe and side-effect free.
        if unsafe { libc::geteuid() } == 0 {
            unenforced.push("pid-limit (RLIMIT_NPROC exempt for euid 0)".into());
        } else {
            enforced.push("pid-limit-per-uid-rlimit-nproc".into());
        }
    }
    Ok(StrictOutcome {
        output: verified,
        controls_enforced: enforced,
        controls_unenforced: unenforced,
    })
}

#[cfg(any(
    target_os = "macos",
    all(
        target_os = "linux",
        any(target_arch = "aarch64", target_arch = "x86_64")
    )
))]
fn verified_timeout_outcome(
    mut result: CommandOutcome,
    backend: &str,
) -> Result<CommandOutcome, LitError> {
    if !result.stdout.starts_with(STRICT_READY) {
        return Err(LitError::SandboxUnavailable(format!(
            "{backend} timed out during sandbox setup before readiness marker"
        )));
    }
    result.stdout.drain(..STRICT_READY.len());
    Ok(result)
}

#[cfg(any(
    target_os = "macos",
    all(
        target_os = "linux",
        any(target_arch = "aarch64", target_arch = "x86_64")
    )
))]
fn strict_output_outcome(
    mut result: CommandOutcome,
    backend: &str,
) -> Result<CommandOutcome, LitError> {
    if !result.stdout.starts_with(STRICT_READY) {
        let detail = String::from_utf8_lossy(&result.stderr);
        return Err(LitError::SandboxUnavailable(format!(
            "{backend} did not start the confined command (launcher exit: {}): {}",
            result.exit_code,
            detail.trim()
        )));
    }
    result.stdout.drain(..STRICT_READY.len());
    Ok(result)
}

#[cfg(target_os = "macos")]
fn prepare_macos_pre_exec(command: &mut Command, max_pids: Option<u64>) -> Result<(), LitError> {
    use std::os::unix::process::CommandExt;

    // The kernel limit also covers descriptors inherited above the caller's
    // current soft limit. Seatbelt can permit I/O through already-open handles.
    let mut limit: libc::c_int = 0;
    let mut size = std::mem::size_of_val(&limit);
    // SAFETY: sysctl writes at most size bytes into the live integer.
    let result = unsafe {
        libc::sysctlbyname(
            c"kern.maxfilesperproc".as_ptr(),
            (&mut limit as *mut libc::c_int).cast(),
            &mut size,
            std::ptr::null_mut(),
            0,
        )
    };
    if result != 0 || size != std::mem::size_of_val(&limit) || limit < 3 {
        return Err(LitError::SandboxUnavailable(
            "Cannot determine the macOS descriptor limit for a strict sandbox".into(),
        ));
    }
    // SAFETY: Only async-signal-safe fcntl/setrlimit calls and errno checks run
    // after fork. Marking descriptors close-on-exec preserves std's exec-error
    // pipe until the trusted launcher has actually been executed.
    unsafe {
        command.pre_exec(move || {
            for fd in 3..limit {
                if libc::fcntl(fd, libc::F_SETFD, libc::FD_CLOEXEC) == -1 {
                    let error = std::io::Error::last_os_error();
                    if error.raw_os_error() != Some(libc::EBADF) {
                        return Err(error);
                    }
                }
            }
            apply_unix_rlimits(None, max_pids)?;
            Ok(())
        });
    }
    Ok(())
}

#[cfg(not(any(
    target_os = "macos",
    target_os = "windows",
    all(
        target_os = "linux",
        any(target_arch = "aarch64", target_arch = "x86_64")
    )
)))]
fn execute_strict(
    _root: &Path,
    _cmd: &[String],
    _env: &HashMap<String, String>,
    _options: &RunOptions,
) -> Result<StrictOutcome, LitError> {
    Err(LitError::SandboxUnavailable(
        "Strict filesystem and network isolation is unavailable on this platform".into(),
    ))
}

// ── helpers ────────────────────────────────────────────────────────

/// Copy the working tree from `src` to `dst`, skipping `.lit/`, hidden VCS dirs,
/// and reserved metadata filename, preserving symlinks and returning WalkDir
/// errors explicitly.
fn copy_tree(src: &Path, dst: &Path, repo_root: &Path) -> Result<(), LitError> {
    let skip_dirs: HashSet<&str> = SKIP_DIRS.iter().copied().collect();

    for entry in WalkDir::new(src)
        .follow_links(false)
        .into_iter()
        .filter_entry(|e| {
            // Never skip the walk root itself (e.g. a directory named `target`).
            if e.depth() == 0 {
                return true;
            }
            let name = e.file_name().to_string_lossy();
            // skip sandbox base and destination itself
            if e.path() == sandbox_base(repo_root) || e.path() == dst {
                return false;
            }
            if e.file_type().is_dir() && skip_dirs.contains(name.as_ref()) {
                return false;
            }
            true
        })
    {
        let entry = entry.map_err(|e| {
            LitError::io(format!(
                "failed to walk source tree '{}': {e}",
                src.display()
            ))
        })?;

        let rel = entry
            .path()
            .strip_prefix(src)
            .map_err(|e| LitError::io(format!("path strip error: {e}")))?;

        if rel.as_os_str().is_empty()
            || rel == Path::new(SANDBOX_META)
            || rel.starts_with(".lit-sandbox-tmp")
        {
            continue;
        }

        let target = dst.join(rel);
        let ft = entry.file_type();

        if ft.is_dir() {
            fs::create_dir_all(&target)
                .map_err(|e| LitError::io(format!("mkdir {}: {e}", target.display())))?;
        } else if ft.is_file() {
            if let Some(parent) = target.parent() {
                fs::create_dir_all(parent)
                    .map_err(|e| LitError::io(format!("mkdir {}: {e}", parent.display())))?;
            }
            fs::copy(entry.path(), &target).map_err(|e| {
                LitError::io(format!(
                    "copy {} -> {}: {e}",
                    entry.path().display(),
                    target.display()
                ))
            })?;
        } else if ft.is_symlink() {
            if let Some(parent) = target.parent() {
                fs::create_dir_all(parent)
                    .map_err(|e| LitError::io(format!("mkdir {}: {e}", parent.display())))?;
            }
            let link_target = fs::read_link(entry.path())
                .map_err(|e| LitError::io(format!("read_link {}: {e}", entry.path().display())))?;
            create_symlink(&link_target, &target, entry.path())?;
        }
    }
    Ok(())
}

fn create_symlink(link_target: &Path, dst: &Path, original_link: &Path) -> Result<(), LitError> {
    #[cfg(unix)]
    {
        let _ = original_link;
        std::os::unix::fs::symlink(link_target, dst).map_err(|e| {
            LitError::io(format!(
                "symlink {} -> {}: {e}",
                dst.display(),
                link_target.display()
            ))
        })
    }
    #[cfg(windows)]
    {
        let is_dir = fs::metadata(original_link).is_ok_and(|m| m.is_dir());
        let res = if is_dir {
            std::os::windows::fs::symlink_dir(link_target, dst)
        } else {
            std::os::windows::fs::symlink_file(link_target, dst)
        };
        res.map_err(|e| {
            LitError::io(format!(
                "symlink {} -> {}: {e}",
                dst.display(),
                link_target.display()
            ))
        })
    }
}

/// Build a minimal environment map for the sandboxed process.
///
/// Only essential system paths and the sandbox HOME are exposed.
/// Secrets, cloud tokens, user shell config, etc. are stripped.
fn sandboxed_env(sandbox_root: &Path) -> Result<HashMap<String, String>, LitError> {
    let mut env = HashMap::new();

    // Minimal PATH — only system directories
    #[cfg(windows)]
    {
        let sys_root = std::env::var("SystemRoot").unwrap_or_else(|_| r"C:\Windows".into());
        env.insert("PATH".into(), format!(r"{sys_root}\System32;{sys_root}"));
        env.insert("SystemRoot".into(), sys_root.clone());
        env.insert("SYSTEMDRIVE".into(), "C:".into());
        env.insert("COMSPEC".into(), format!(r"{sys_root}\System32\cmd.exe"));
    }
    #[cfg(not(windows))]
    {
        env.insert("PATH".into(), "/usr/bin:/bin".into());
    }

    // Redirect home-based configuration discovery into the copied tree.
    let sb = sandbox_root.display().to_string();
    env.insert("HOME".into(), sb.clone());
    #[cfg(windows)]
    env.insert("USERPROFILE".into(), sb.clone());

    // Disable Git's system configuration and interactive prompts.
    env.insert("GIT_CONFIG_NOSYSTEM".into(), "1".into());
    env.insert("GIT_TERMINAL_PROMPT".into(), "0".into());

    // Request JSON output and Lit's airgap policy from Lit subprocesses.
    env.insert("LIT_OUTPUT".into(), "json".into());
    env.insert("LIT_AIRGAPPED".into(), "1".into());

    // Timezone (informational)
    if let Ok(tz) = std::env::var("TZ") {
        env.insert("TZ".into(), tz);
    }

    // TEMP dirs inside sandbox
    let tmp = sandbox_root.join("tmp");
    match tmp.symlink_metadata() {
        Ok(metadata) if metadata.is_dir() => {}
        Err(e) if e.kind() == ErrorKind::NotFound => fs::create_dir(&tmp)
            .map_err(|e| LitError::io(format!("Cannot create sandbox temporary directory: {e}")))?,
        _ => {
            return Err(LitError::io(
                "Sandbox temporary path must be a real directory",
            ))
        }
    }
    let tmp_str = tmp.display().to_string();
    env.insert("TMPDIR".into(), tmp_str.clone());
    env.insert("TEMP".into(), tmp_str.clone());
    env.insert("TMP".into(), tmp_str);

    Ok(env)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn metadata_round_trips_special_characters() {
        let dir = tempfile::tempdir().unwrap();
        let meta = SandboxMetadata {
            created: "2026-12-27T10:00:00Z".into(),
            source: r#"/tmp/repo "quoted" \slash\line\nend"#.into(),
            name: "test-meta_1.0".into(),
        };
        let encoded = serialize_sandbox_meta(&meta).unwrap();
        write_exclusive_regular(&dir.path().join(SANDBOX_META), encoded.as_bytes()).unwrap();
        let loaded: SandboxMetadata =
            toml::from_str(&read_regular_file(&dir.path().join(SANDBOX_META)).unwrap()).unwrap();
        assert_eq!(loaded.created, meta.created);
        assert_eq!(loaded.source, meta.source);
        assert_eq!(loaded.name, meta.name);
    }

    #[test]
    fn symlink_escape_guard_rejects_escapes_vcs_and_indirect_chains() {
        assert!(symlink_escapes_root(None, Path::new("/etc/passwd")));
        assert!(symlink_escapes_root(None, Path::new("../outside")));
        assert!(symlink_escapes_root(
            Some(Path::new("sub")),
            Path::new("../../outside")
        ));
        assert!(symlink_escapes_root(
            Some(Path::new("sub")),
            Path::new("../.lit/config")
        ));
        assert!(symlink_escapes_root(
            Some(Path::new("sub")),
            Path::new("../.git/hooks/pre-commit")
        ));
        assert!(!symlink_escapes_root(
            Some(Path::new("sub")),
            Path::new("../inside.txt")
        ));
        assert!(!symlink_escapes_root(None, Path::new("./local.txt")));

        #[cfg(unix)]
        {
            let tmp = tempfile::tempdir().unwrap();
            let sb = tmp.path().join("sb");
            let src = tmp.path().join("src");
            fs::create_dir_all(&sb).unwrap();
            fs::create_dir_all(&src).unwrap();
            // Indirect chain: sb/a -> b, src/b -> ../outside
            let mut sb_entries = BTreeMap::new();
            sb_entries.insert(
                PathBuf::from("a"),
                TreeEntry::Symlink { target: "b".into() },
            );
            let deleted = BTreeSet::new();
            std::os::unix::fs::symlink("../outside", src.join("b")).unwrap();
            assert!(symlink_chain_escapes_merged(
                None,
                Path::new("b"),
                &src,
                &sb_entries,
                &deleted
            ));
            // Safe chain: sb/ok -> real, src/real is regular file
            fs::write(src.join("real"), "data").unwrap();
            assert!(!symlink_chain_escapes_merged(
                None,
                Path::new("real"),
                &src,
                &sb_entries,
                &deleted
            ));
            // POSIX-order `..` resolution: `dir/up -> ..` then `dir/up/../escape` escapes root!
            sb_entries.insert(
                PathBuf::from("dir/up"),
                TreeEntry::Symlink {
                    target: "..".into(),
                },
            );
            assert!(symlink_chain_escapes_merged(
                None,
                Path::new("dir/up/../escape"),
                &src,
                &sb_entries,
                &deleted
            ));
        }
    }

    #[test]
    fn resolve_source_rejects_lit_and_git_destinations() {
        let tmp = tempfile::tempdir().unwrap();
        let repo = tmp.path().join("repo");
        fs::create_dir_all(repo.join(".lit/objects")).unwrap();
        fs::create_dir_all(repo.join(".git/hooks")).unwrap();
        fs::create_dir_all(repo.join("sub")).unwrap();

        assert!(resolve_sandbox_source(&repo, repo.join(".lit").to_str().unwrap()).is_err());
        assert!(
            resolve_sandbox_source(&repo, repo.join(".lit/objects").to_str().unwrap()).is_err()
        );
        assert!(resolve_sandbox_source(&repo, repo.join(".git").to_str().unwrap()).is_err());
        assert!(resolve_sandbox_source(&repo, repo.join(".git/hooks").to_str().unwrap()).is_err());
        assert!(resolve_sandbox_source(&repo, repo.join("sub").to_str().unwrap()).is_ok());
    }

    #[test]
    fn run_options_reject_zero_and_overflow() {
        assert!(RunOptions {
            timeout_secs: Some(0),
            ..Default::default()
        }
        .validate()
        .is_err());
        assert!(RunOptions {
            timeout_secs: Some(u64::MAX),
            ..Default::default()
        }
        .validate()
        .is_err());
        assert!(RunOptions {
            max_memory_mb: Some(0),
            ..Default::default()
        }
        .validate()
        .is_err());
        assert!(RunOptions {
            max_pids: Some(0),
            ..Default::default()
        }
        .validate()
        .is_err());
        assert!(RunOptions {
            max_memory_mb: Some(u64::MAX),
            ..Default::default()
        }
        .validate()
        .is_err());
    }
}
