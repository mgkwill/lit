use crate::errors::{ErrorCode, LitError};
use crate::response::SandboxResponse;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, HashMap, HashSet};
use std::fs::{self, OpenOptions};
use std::io::{self, ErrorKind, Read};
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

/// Metadata file placed inside every sandbox root.
const SANDBOX_META: &str = ".sandbox.toml";

/// Directories skipped when copying a source tree into a sandbox.
const SKIP_DIRS: &[&str] = &[".lit", ".git", ".hg", "node_modules", "target"];

/// Timeout exit code (matches GNU `timeout`).
const TIMEOUT_EXIT_CODE: i32 = 124;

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
        if self.timeout_secs == Some(0) {
            return Err(LitError::with_code(
                ErrorCode::InvalidInput,
                "timeout must be at least 1 second",
            ));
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

/// Resolve the sandbox root for a given name.
fn sandbox_dir(repo_root: &Path, name: &str) -> PathBuf {
    sandbox_base(repo_root).join(name)
}

fn read_sandbox_meta(sb_dir: &Path) -> Result<SandboxMetadata, LitError> {
    let meta_path = sb_dir.join(SANDBOX_META);
    let content = fs::read_to_string(&meta_path)
        .map_err(|e| LitError::io(format!("failed to read sandbox metadata: {e}")))?;
    toml::from_str(&content)
        .map_err(|e| LitError::config(format!("failed to parse sandbox metadata: {e}")))
}

fn write_sandbox_meta(sb_dir: &Path, meta: &SandboxMetadata) -> Result<(), LitError> {
    let body = toml::to_string_pretty(meta)
        .map_err(|e| LitError::io(format!("failed to serialize sandbox metadata: {e}")))?;
    let serialized = format!("# Lit sandbox metadata\n{body}");
    fs::write(sb_dir.join(SANDBOX_META), serialized)
        .map_err(|e| LitError::io(format!("failed to write sandbox metadata: {e}")))
}

// ── public entry points ────────────────────────────────────────────

/// Create a new sandbox from the current repo working tree.
pub fn execute_init(name: Option<String>) -> Result<SandboxResponse, LitError> {
    let repo_root = crate::core::find_repo_root()?;

    // Use CWD as the source tree when it is inside repo_root.
    // This avoids copying the entire home directory when ~/.lit exists.
    let cwd =
        std::env::current_dir().map_err(|e| LitError::io(format!("cannot determine cwd: {e}")))?;
    let source = if cwd.starts_with(&repo_root) && cwd != repo_root {
        cwd.clone()
    } else {
        repo_root.clone()
    };

    let name =
        name.unwrap_or_else(|| format!("sandbox-{}", chrono::Utc::now().format("%Y%m%d-%H%M%S")));
    validate_sandbox_name(&name)?;

    let sb_dir = sandbox_dir(&repo_root, &name);
    if sb_dir.exists() {
        return Err(LitError::general(format!(
            "sandbox '{}' already exists at {}",
            name,
            sb_dir.display()
        )));
    }
    fs::create_dir_all(&sb_dir)
        .map_err(|e| LitError::io(format!("failed to create sandbox dir: {e}")))?;

    // Copy the source tree (skip .lit/ and sandbox dir itself), preserving symlinks.
    if let Err(err) = copy_tree(&source, &sb_dir, &repo_root) {
        let _ = fs::remove_dir_all(&sb_dir);
        return Err(err);
    }

    // Write escaped TOML sandbox metadata.
    let meta = SandboxMetadata {
        created: chrono::Utc::now().to_rfc3339(),
        source: source.display().to_string(),
        name: name.clone(),
    };
    if let Err(err) = write_sandbox_meta(&sb_dir, &meta) {
        let _ = fs::remove_dir_all(&sb_dir);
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

    if !sb_dir.join(SANDBOX_META).exists() {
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
        sb_dir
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
    let mut command = Command::new(&cmd[0]);
    command
        .args(&cmd[1..])
        .current_dir(sb_dir)
        .env_clear()
        .envs(env);

    let mut enforced = vec!["environment-scrub".into()];
    let mut unenforced = vec!["filesystem-isolation".into(), "network-isolation".into()];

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
                enforced.push("memory-limit".into());
            }
            if options.max_pids.is_some() {
                enforced.push("pid-limit".into());
            }
            let outcome = windows::execute_with_job_object(&mut command, options)?;
            return Ok((outcome, enforced, unenforced));
        }
        let outcome = run_command_with_timeout(&mut command, None)
            .map_err(|e| LitError::io(format!("failed to spawn command: {e}")))?;
        return Ok((outcome, enforced, unenforced));
    }

    #[cfg(not(windows))]
    {
        #[cfg(unix)]
        {
            use std::os::unix::process::CommandExt;

            if options.timeout_secs.is_some() {
                command.process_group(0);
                enforced.push("timeout".into());
            }

            let max_memory_bytes = if cfg!(target_os = "linux") {
                options.max_memory_bytes()?
            } else {
                None
            };
            if options.max_memory_mb.is_some() {
                if cfg!(target_os = "linux") {
                    enforced.push("memory-limit".into());
                } else {
                    unenforced.push("memory-limit (RLIMIT_AS unsupported on macOS)".into());
                }
            }

            let max_pids = options.max_pids;
            if max_pids.is_some() {
                enforced.push("pid-limit".into());
            }

            if max_memory_bytes.is_some() || max_pids.is_some() {
                // SAFETY: Only async-signal-safe setrlimit calls run between fork and exec.
                unsafe {
                    command.pre_exec(move || apply_unix_rlimits(max_memory_bytes, max_pids));
                }
            }
        }

        let outcome = run_command_with_timeout(&mut command, options.timeout_secs)
            .map_err(|e| LitError::io(format!("failed to spawn command: {e}")))?;
        Ok((outcome, enforced, unenforced))
    }
}

#[cfg(unix)]
fn apply_unix_rlimits(max_memory_bytes: Option<u64>, max_pids: Option<u64>) -> io::Result<()> {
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
) -> io::Result<CommandOutcome> {
    let mut child = command
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()?;

    let (stdout_tx, stdout_rx) = mpsc::channel();
    if let Some(mut stdout) = child.stdout.take() {
        std::thread::spawn(move || {
            let mut buf = Vec::new();
            let _ = stdout.read_to_end(&mut buf);
            let _ = stdout_tx.send(buf);
        });
    } else {
        let _ = stdout_tx.send(Vec::new());
    }

    let (stderr_tx, stderr_rx) = mpsc::channel();
    if let Some(mut stderr) = child.stderr.take() {
        std::thread::spawn(move || {
            let mut buf = Vec::new();
            let _ = stderr.read_to_end(&mut buf);
            let _ = stderr_tx.send(buf);
        });
    } else {
        let _ = stderr_tx.send(Vec::new());
    }

    let deadline = timeout_secs.map(|s| Instant::now() + Duration::from_secs(s));
    let mut timed_out = false;
    let status = loop {
        match child.try_wait()? {
            Some(status) => break status,
            None => {
                if deadline.is_some_and(|d| Instant::now() >= d) {
                    timed_out = true;
                    kill_process_tree(&mut child);
                    break child.wait()?;
                }
                std::thread::sleep(Duration::from_millis(15));
            }
        }
    };

    // Bound pipe reader wait so a detached grandchild holding an FD cannot hang Lit.
    let wait_budget = if timed_out {
        Duration::from_millis(500)
    } else {
        Duration::from_secs(5)
    };
    let stdout = stdout_rx.recv_timeout(wait_budget).unwrap_or_default();
    let stderr = stderr_rx.recv_timeout(wait_budget).unwrap_or_default();

    Ok(CommandOutcome {
        stdout,
        stderr,
        exit_code: if timed_out {
            TIMEOUT_EXIT_CODE
        } else {
            status.code().unwrap_or(-1)
        },
        timed_out,
    })
}

fn kill_process_tree(child: &mut std::process::Child) {
    #[cfg(unix)]
    {
        let pid = child.id();
        if pid > 0 && pid <= i32::MAX as u32 {
            // SAFETY: Killing our dedicated process group (-pgid) terminates all
            // descendants that stayed in the group.
            unsafe {
                let _ = libc::kill(-(pid as i32), libc::SIGKILL);
            }
        }
    }
    let _ = child.kill();
}

/// Show added/modified/deleted files and symlinks in a sandbox compared to its source repo.
pub fn execute_diff(name: String) -> Result<SandboxResponse, LitError> {
    let repo_root = crate::core::find_repo_root()?;
    validate_sandbox_name(&name)?;
    let sb_dir = real_sandbox_dir(&repo_root, &name)?;
    let meta = read_sandbox_meta(&sb_dir)?;
    let source_dir = resolve_sandbox_source(&repo_root, &meta.source)?;

    let plan = compute_diff(&sb_dir, &source_dir, &repo_root)?;
    let mut lines = Vec::new();
    for path in &plan.forbidden_entries {
        lines.push(format!("! {}", path.display()));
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

/// Safely promote verified sandbox changes back into the source repository directory.
/// Refuses path traversal, `.lit`/`.git` entries, symlink escapes, hardlinks, and
/// non-clobbering collisions before mutating any destination file.
pub fn execute_apply(name: String) -> Result<SandboxResponse, LitError> {
    let repo_root = crate::core::find_repo_root()?;
    validate_sandbox_name(&name)?;
    let sb_dir = real_sandbox_dir(&repo_root, &name)?;
    let meta = read_sandbox_meta(&sb_dir)?;
    let source_dir = resolve_sandbox_source(&repo_root, &meta.source)?;

    let plan = compute_diff(&sb_dir, &source_dir, &repo_root)?;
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

    for rel in &plan.added {
        let sb_path = sb_dir.join(rel);
        let dst_path = source_dir.join(rel);
        validate_sandbox_source_entry(&sb_path, rel, &source_dir)?;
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
        validate_sandbox_source_entry(&sb_path, rel, &source_dir)?;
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

    // Apply verified changes.
    let mut applied_lines = Vec::new();
    for rel in &plan.added {
        let sb_path = sb_dir.join(rel);
        let dst_path = source_dir.join(rel);
        create_real_parents(&source_dir, rel)?;
        apply_entry_create_new(&sb_path, &dst_path)?;
        applied_lines.push(format!("A {}", rel.display()));
    }
    for rel in &plan.modified {
        let sb_path = sb_dir.join(rel);
        let dst_path = source_dir.join(rel);
        create_real_parents(&source_dir, rel)?;
        apply_entry_replace(&sb_path, &dst_path)?;
        applied_lines.push(format!("M {}", rel.display()));
    }
    for rel in &plan.deleted {
        let dst_path = source_dir.join(rel);
        match dst_path.symlink_metadata() {
            Ok(meta) if meta.is_file() || meta.is_symlink() => {
                fs::remove_file(&dst_path).map_err(|e| {
                    LitError::io(format!("failed to remove {}: {e}", dst_path.display()))
                })?;
                applied_lines.push(format!("D {}", rel.display()));
            }
            Err(e) if e.kind() == ErrorKind::NotFound => {}
            Ok(_) => {
                return Err(LitError::with_code(
                    ErrorCode::InvalidInput,
                    format!("destination '{}' changed type during apply", rel.display()),
                ));
            }
            Err(e) => {
                return Err(LitError::io(format!(
                    "failed to remove {}: {e}",
                    dst_path.display()
                )));
            }
        }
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

/// List all sandboxes in the current repo.
pub fn execute_list() -> Result<SandboxResponse, LitError> {
    let repo_root = crate::core::find_repo_root()?;
    let base = sandbox_base(&repo_root);

    let mut entries = Vec::new();
    if base.exists() {
        for entry in fs::read_dir(&base)
            .map_err(|e| LitError::io(format!("failed to read sandbox dir: {e}")))?
        {
            let entry = entry.map_err(|e| LitError::io(format!("failed to read entry: {e}")))?;
            if entry.path().join(SANDBOX_META).exists() {
                entries.push(entry.file_name().to_string_lossy().to_string());
            }
        }
    }
    entries.sort();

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
    let sb_dir = sandbox_dir(&repo_root, &name);

    if !sb_dir.join(SANDBOX_META).exists() {
        return Err(LitError::general(format!(
            "sandbox '{}' not found (expected at {})",
            name,
            sb_dir.display()
        )));
    }

    fs::remove_dir_all(&sb_dir)
        .map_err(|e| LitError::io(format!("failed to remove sandbox: {e}")))?;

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
    forbidden_entries: Vec<PathBuf>,
}

#[derive(Debug, PartialEq, Eq)]
enum TreeEntry {
    File {
        sha256: [u8; 32],
        size: u64,
        exec: bool,
    },
    Symlink {
        target: PathBuf,
    },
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
    if !root.join(SANDBOX_META).exists() {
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
    if !canon_source.starts_with(&canon_repo) {
        return Err(LitError::with_code(
            ErrorCode::InvalidInput,
            "sandbox source path escapes the repository root",
        ));
    }
    Ok(canon_source)
}

fn is_forbidden_vcs_name(name: &std::ffi::OsStr) -> bool {
    let s = name.to_string_lossy();
    s.eq_ignore_ascii_case(".lit") || s.eq_ignore_ascii_case(".git")
}

fn compute_diff(sb_dir: &Path, source_dir: &Path, repo_root: &Path) -> Result<DiffPlan, LitError> {
    let src_entries = collect_tree_snapshot(source_dir, repo_root)?;
    let (sb_entries, forbidden_entries) = collect_sandbox_snapshot(sb_dir, repo_root)?;

    let mut added = Vec::new();
    let mut modified = Vec::new();
    let mut deleted = Vec::new();

    for (rel, sb_entry) in &sb_entries {
        match src_entries.get(rel) {
            None => added.push(rel.clone()),
            Some(src_entry) if src_entry != sb_entry => modified.push(rel.clone()),
            Some(_) => {}
        }
    }
    for rel in src_entries.keys() {
        if !sb_entries.contains_key(rel) {
            deleted.push(rel.clone());
        }
    }

    Ok(DiffPlan {
        added,
        modified,
        deleted,
        forbidden_entries,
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
        if rel.as_os_str().is_empty() || rel == Path::new(SANDBOX_META) {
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
            entries.insert(rel.to_path_buf(), TreeEntry::Symlink { target });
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
            entries.insert(rel.to_path_buf(), TreeEntry::Symlink { target });
        }
    }

    Ok(entries)
}

fn hash_file(path: &Path) -> Result<TreeEntry, LitError> {
    let mut file =
        fs::File::open(path).map_err(|e| LitError::io(format!("open {}: {e}", path.display())))?;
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
        sha256: hasher.finalize().into(),
        size: meta.len(),
        exec,
    })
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
    _source_dir: &Path,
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
        if symlink_escapes_root(rel.parent(), &link_target) {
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

fn symlink_escapes_root(rel_parent: Option<&Path>, link_target: &Path) -> bool {
    if link_target.is_absolute() {
        return true;
    }
    let mut stack: Vec<std::ffi::OsString> = Vec::new();
    if let Some(parent) = rel_parent {
        for part in parent.components() {
            if let Component::Normal(name) = part {
                stack.push(name.to_os_string());
            }
        }
    }
    for part in link_target.components() {
        match part {
            Component::Normal(name) => {
                if is_forbidden_vcs_name(name) {
                    return true;
                }
                stack.push(name.to_os_string());
            }
            Component::CurDir => {}
            Component::ParentDir => {
                if stack.pop().is_none() {
                    return true;
                }
            }
            Component::RootDir | Component::Prefix(_) => return true,
        }
    }
    false
}

fn create_real_parents(root: &Path, rel: &Path) -> Result<(), LitError> {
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
                        "destination parent '{}' is not a real directory",
                        cur.display()
                    ),
                ));
            }
            Err(e) if e.kind() == ErrorKind::NotFound => {
                fs::create_dir(&cur)
                    .map_err(|err| LitError::io(format!("mkdir {}: {err}", cur.display())))?;
            }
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

fn apply_entry_create_new(sb_path: &Path, dst_path: &Path) -> Result<(), LitError> {
    let meta = sb_path
        .symlink_metadata()
        .map_err(|e| LitError::io(format!("stat {}: {e}", sb_path.display())))?;
    if meta.is_symlink() {
        let target = fs::read_link(sb_path)
            .map_err(|e| LitError::io(format!("read_link {}: {e}", sb_path.display())))?;
        create_symlink(&target, dst_path, sb_path)?;
        return Ok(());
    }
    let mut src = fs::File::open(sb_path)
        .map_err(|e| LitError::io(format!("open {}: {e}", sb_path.display())))?;
    let mut dst = OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(dst_path)
        .map_err(|e| LitError::io(format!("create {}: {e}", dst_path.display())))?;
    io::copy(&mut src, &mut dst)
        .map_err(|e| LitError::io(format!("copy {}: {e}", dst_path.display())))?;
    dst.set_permissions(meta.permissions())
        .map_err(|e| LitError::io(format!("chmod {}: {e}", dst_path.display())))?;
    dst.sync_all()
        .map_err(|e| LitError::io(format!("sync {}: {e}", dst_path.display())))?;
    Ok(())
}

fn apply_entry_replace(sb_path: &Path, dst_path: &Path) -> Result<(), LitError> {
    let parent = dst_path
        .parent()
        .ok_or_else(|| LitError::io("destination path has no parent"))?;
    let meta = sb_path
        .symlink_metadata()
        .map_err(|e| LitError::io(format!("stat {}: {e}", sb_path.display())))?;
    if meta.is_symlink() {
        let target = fs::read_link(sb_path)
            .map_err(|e| LitError::io(format!("read_link {}: {e}", sb_path.display())))?;
        let tmp_link = parent.join(format!(".lit-sb-link-{}", uuid::Uuid::new_v4()));
        create_symlink(&target, &tmp_link, sb_path)?;
        #[cfg(unix)]
        let res = fs::rename(&tmp_link, dst_path);
        #[cfg(windows)]
        let res = {
            if dst_path.symlink_metadata().is_ok() {
                let _ = fs::remove_file(dst_path);
            }
            fs::rename(&tmp_link, dst_path)
        };
        if let Err(e) = res {
            let _ = fs::remove_file(&tmp_link);
            return Err(LitError::io(format!(
                "replace symlink {}: {e}",
                dst_path.display()
            )));
        }
        return Ok(());
    }

    let mut src = fs::File::open(sb_path)
        .map_err(|e| LitError::io(format!("open {}: {e}", sb_path.display())))?;
    let mut tmp = tempfile::NamedTempFile::new_in(parent)
        .map_err(|e| LitError::io(format!("create temp file: {e}")))?;
    io::copy(&mut src, &mut tmp)
        .map_err(|e| LitError::io(format!("copy {}: {e}", dst_path.display())))?;
    tmp.as_file()
        .set_permissions(meta.permissions())
        .map_err(|e| LitError::io(format!("chmod {}: {e}", dst_path.display())))?;
    tmp.as_file()
        .sync_all()
        .map_err(|e| LitError::io(format!("sync {}: {e}", dst_path.display())))?;
    tmp.persist(dst_path)
        .map_err(|e| LitError::io(format!("persist {}: {}", dst_path.display(), e.error)))?;
    Ok(())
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
    let outcome = run_command_with_timeout(&mut command, options.timeout_secs)
        .map_err(|e| LitError::SandboxUnavailable(format!("Cannot start macOS Seatbelt: {e}")))?;
    let verified = if outcome.timed_out {
        let mut out = outcome;
        if out.stdout.starts_with(STRICT_READY) {
            out.stdout.drain(..STRICT_READY.len());
        }
        out
    } else {
        strict_output_outcome(outcome, "macOS Seatbelt")?
    };

    let mut enforced = vec![
        "environment-scrub".into(),
        "filesystem-isolation".into(),
        "network-deny".into(),
    ];
    if options.timeout_secs.is_some() {
        enforced.push("timeout".into());
    }
    if options.max_pids.is_some() {
        enforced.push("pid-limit".into());
    }
    Ok(StrictOutcome {
        output: verified,
        controls_enforced: enforced,
        controls_unenforced: Vec::new(),
    })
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

/// Copy the working tree from `src` to `dst`, skipping `.lit/` and hidden VCS dirs,
/// preserving symlinks and returning WalkDir errors explicitly.
fn copy_tree(src: &Path, dst: &Path, repo_root: &Path) -> Result<(), LitError> {
    let skip_dirs: HashSet<&str> = SKIP_DIRS.iter().copied().collect();

    for entry in WalkDir::new(src)
        .follow_links(false)
        .into_iter()
        .filter_entry(|e| {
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

        if rel.as_os_str().is_empty() {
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
        write_sandbox_meta(dir.path(), &meta).unwrap();
        let loaded = read_sandbox_meta(dir.path()).unwrap();
        assert_eq!(loaded.created, meta.created);
        assert_eq!(loaded.source, meta.source);
        assert_eq!(loaded.name, meta.name);
    }

    #[test]
    fn symlink_escape_guard_rejects_escapes_and_vcs_targets() {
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
