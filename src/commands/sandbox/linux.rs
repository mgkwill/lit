use crate::errors::LitError;
use std::collections::HashMap;
use std::ffi::CString;
use std::io::{self, Seek, Write};
use std::os::fd::{AsRawFd, OwnedFd};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::MetadataExt;
use std::os::unix::process::CommandExt;
use std::path::Path;
use std::process::Command;

const WORKSPACE: &str = "/workspace";
const ERRNO: u32 = libc::SECCOMP_RET_ERRNO | libc::EPERM as u32;

// Linux Landlock ABI constants (generic asm-generic syscall numbers across x86_64 & aarch64).
const SYS_LANDLOCK_CREATE_RULESET: libc::c_long = 444;
const SYS_LANDLOCK_ADD_RULE: libc::c_long = 445;
const SYS_LANDLOCK_RESTRICT_SELF: libc::c_long = 446;

const LANDLOCK_CREATE_RULESET_VERSION: libc::c_uint = 1 << 0;
const LANDLOCK_RULE_PATH_BENEATH: libc::c_uint = 1;

const LANDLOCK_ACCESS_FS_EXECUTE: u64 = 1 << 0;
const LANDLOCK_ACCESS_FS_WRITE_FILE: u64 = 1 << 1;
const LANDLOCK_ACCESS_FS_READ_FILE: u64 = 1 << 2;
const LANDLOCK_ACCESS_FS_READ_DIR: u64 = 1 << 3;
const LANDLOCK_ACCESS_FS_REMOVE_DIR: u64 = 1 << 4;
const LANDLOCK_ACCESS_FS_REMOVE_FILE: u64 = 1 << 5;
const LANDLOCK_ACCESS_FS_MAKE_CHAR: u64 = 1 << 6;
const LANDLOCK_ACCESS_FS_MAKE_DIR: u64 = 1 << 7;
const LANDLOCK_ACCESS_FS_MAKE_REG: u64 = 1 << 8;
const LANDLOCK_ACCESS_FS_MAKE_SOCK: u64 = 1 << 9;
const LANDLOCK_ACCESS_FS_MAKE_FIFO: u64 = 1 << 10;
const LANDLOCK_ACCESS_FS_MAKE_BLOCK: u64 = 1 << 11;
const LANDLOCK_ACCESS_FS_MAKE_SYM: u64 = 1 << 12;
// ABI v2 (Linux 5.19+)
const LANDLOCK_ACCESS_FS_REFER: u64 = 1 << 13;
// ABI v3 (Linux 6.2+)
const LANDLOCK_ACCESS_FS_TRUNCATE: u64 = 1 << 14;

/// Require Landlock ABI >= 3 so `REFER` and `TRUNCATE` are enforced alongside
/// the base v1 filesystem access rights.
const MIN_LANDLOCK_ABI: i64 = 3;

// Generic Linux syscall numbers across x86_64 & aarch64.
const SYS_FCHMODAT2: libc::c_long = 452;
const SYS_SETXATTRAT: libc::c_long = 463;
const SYS_REMOVEXATTRAT: libc::c_long = 466;

const RO_SYSTEM_PATHS: &[&str] = &[
    "/usr/bin",
    "/usr/lib",
    "/usr/libexec",
    "/usr/lib64",
    "/bin",
    "/lib",
    "/lib64",
    "/etc/ld.so.cache",
];

#[repr(C)]
struct LandlockRulesetAttr {
    handled_access_fs: u64,
}

// Linux UAPI `struct landlock_path_beneath_attr` is `__attribute__((packed))` (12 bytes).
#[repr(C, packed)]
struct LandlockPathBeneathAttr {
    allowed_access: u64,
    parent_fd: i32,
}

#[repr(C)]
struct SockFprog {
    len: u16,
    filter: *const [u8; 8],
}

enum BwrapAttempt {
    Ran(super::CommandOutcome),
    UnavailableBeforeLaunch(String),
    Ambiguous(LitError),
}

pub(super) fn execute_strict(
    root: &Path,
    cmd: &[String],
    env: &HashMap<String, String>,
    options: &super::RunOptions,
) -> Result<super::StrictOutcome, LitError> {
    if cmd[0].starts_with('-') {
        return Err("Specify a path for a command whose name starts with '-'".into());
    }

    let bwrap_error = match find_trusted_bwrap() {
        Some(launcher) => match execute_bwrap(launcher, root, cmd, env, options) {
            BwrapAttempt::Ran(outcome) => {
                let mut enforced = vec![
                    "environment-scrub".into(),
                    "filesystem-isolation".into(),
                    "network-deny".into(),
                ];
                let mut unenforced = Vec::new();
                append_limit_controls(options, &mut enforced, &mut unenforced);
                return Ok(super::StrictOutcome {
                    output: outcome,
                    controls_enforced: enforced,
                    controls_unenforced: unenforced,
                });
            }
            BwrapAttempt::Ambiguous(err) => {
                // Never retry the payload on another backend if bwrap may have launched it.
                return Err(err);
            }
            BwrapAttempt::UnavailableBeforeLaunch(msg) => msg,
        },
        None => {
            "Linux strict mode requires a trusted, non-setuid Bubblewrap (bwrap) in /usr/bin or /bin"
                .to_string()
        }
    };

    // Fallback strictly for container environments where bwrap is missing or
    // unambiguously refused namespace setup before printing STRICT_READY.
    match execute_landlock_fallback(root, cmd, env, options) {
        Ok((outcome, abi)) => {
            let mut enforced = vec![
                "environment-scrub".into(),
                "filesystem-isolation".into(),
                "network-deny".into(),
                format!("landlock-abi-{abi}"),
                "seccomp-network-and-metadata-deny".into(),
                "no-new-privs".into(),
            ];
            let mut unenforced = vec![
                "pid-namespace-isolation".into(),
                "cross-process-signal-isolation".into(),
                "ipc-namespace-isolation".into(),
                "mount-namespace-isolation".into(),
            ];
            append_limit_controls(options, &mut enforced, &mut unenforced);
            Ok(super::StrictOutcome {
                output: outcome,
                controls_enforced: enforced,
                controls_unenforced: unenforced,
            })
        }
        Err(landlock_err) => Err(unavailable(&format!(
            "{bwrap_error}; Landlock+seccomp fallback unavailable: {landlock_err}"
        ))),
    }
}

fn append_limit_controls(
    options: &super::RunOptions,
    enforced: &mut Vec<String>,
    unenforced: &mut Vec<String>,
) {
    if options.timeout_secs.is_some() {
        enforced.push("timeout".into());
    }
    if options.max_memory_mb.is_some() {
        enforced.push("memory-limit-per-process-rlimit-as".into());
    }
    if options.max_pids.is_some() {
        // Real or effective UID 0 can be exempt from RLIMIT_NPROC; report
        // conservatively whenever enforcement cannot be guaranteed.
        // SAFETY: getuid() and geteuid() are always safe and side-effect free.
        let is_privileged = unsafe { libc::getuid() == 0 || libc::geteuid() == 0 };
        if is_privileged {
            unenforced.push("pid-limit (RLIMIT_NPROC may be exempt for uid/euid 0)".into());
        } else {
            enforced.push("pid-limit-per-uid-rlimit-nproc".into());
        }
    }
}

fn find_trusted_bwrap() -> Option<&'static str> {
    ["/usr/bin/bwrap", "/bin/bwrap"].into_iter().find(|path| {
        std::fs::metadata(path).is_ok_and(|m| {
            m.is_file() && m.uid() == 0 && m.mode() & 0o6022 == 0 && m.mode() & 0o111 != 0
        })
    })
}

fn execute_bwrap(
    launcher: &str,
    root: &Path,
    cmd: &[String],
    env: &HashMap<String, String>,
    options: &super::RunOptions,
) -> BwrapAttempt {
    let max_memory_bytes = match options.max_memory_bytes() {
        Ok(bytes) => bytes,
        Err(e) => return BwrapAttempt::Ambiguous(e),
    };
    let max_pids = options.max_pids;

    let mut filter = match tempfile::tempfile() {
        Ok(f) => f,
        Err(e) => return BwrapAttempt::UnavailableBeforeLaunch(setup_error(e).to_string()),
    };
    for instruction in network_filter() {
        if let Err(e) = filter.write_all(&instruction) {
            return BwrapAttempt::UnavailableBeforeLaunch(setup_error(e).to_string());
        }
    }
    if let Err(e) = filter.rewind() {
        return BwrapAttempt::UnavailableBeforeLaunch(setup_error(e).to_string());
    }
    let fd = filter.as_raw_fd();

    let mut command = Command::new(launcher);
    command.args([
        "--unshare-user",
        "--unshare-pid",
        "--unshare-ipc",
        "--unshare-net",
        "--disable-userns",
        "--cap-drop",
        "ALL",
        "--new-session",
        "--die-with-parent",
        "--proc",
        "/proc",
        "--dev",
        "/dev",
    ]);
    for path in RO_SYSTEM_PATHS {
        command.args(["--ro-bind-try", path, path]);
    }
    command
        .arg("--bind")
        .arg(root)
        .arg(WORKSPACE)
        .args(["--chdir", WORKSPACE, "--seccomp"])
        .arg(fd.to_string())
        .args([
            "--",
            "/bin/sh",
            "-c",
            super::STRICT_BOOTSTRAP,
            "lit-sandbox",
        ])
        .args(cmd)
        .env_clear()
        .envs(env)
        .env("HOME", WORKSPACE)
        .env("TMPDIR", "/workspace/tmp")
        .env("TEMP", "/workspace/tmp")
        .env("TMP", "/workspace/tmp")
        .process_group(0);

    // SAFETY: Only async-signal-safe syscalls run between fork and exec.
    // Keep the exec-error pipe until exec and pass only bwrap's filter FD.
    unsafe {
        command.pre_exec(move || {
            if libc::syscall(
                libc::SYS_close_range,
                3_u32,
                u32::MAX,
                libc::CLOSE_RANGE_CLOEXEC,
            ) == -1
                || libc::fcntl(fd, libc::F_SETFD, 0) == -1
            {
                return Err(io::Error::last_os_error());
            }
            super::apply_unix_rlimits(max_memory_bytes, max_pids)?;
            Ok(())
        });
    }
    let outcome = match super::run_command_with_timeout(&mut command, options.timeout_secs, true) {
        Ok(outcome) => outcome,
        Err(e)
            if matches!(
                e.kind(),
                io::ErrorKind::NotFound | io::ErrorKind::PermissionDenied
            ) =>
        {
            return BwrapAttempt::UnavailableBeforeLaunch(setup_error(e).to_string());
        }
        Err(e) => return BwrapAttempt::Ambiguous(setup_error(e)),
    };
    if outcome.timed_out {
        return match super::verified_timeout_outcome(outcome, "Linux Bubblewrap") {
            Ok(verified) => BwrapAttempt::Ran(verified),
            Err(err) => BwrapAttempt::Ambiguous(err),
        };
    }
    // Only consider fallback when ALL output streams closed cleanly (no recv timeout)
    // and bwrap exited non-zero without emitting STRICT_READY.
    let complete = outcome.output_complete;
    let exit_code = outcome.exit_code;
    match super::strict_output_outcome(outcome, "Linux Bubblewrap") {
        Ok(verified) => BwrapAttempt::Ran(verified),
        Err(err) => {
            let msg = err.to_string();
            let lower = msg.to_ascii_lowercase();
            // Only consider fallback when ALL output streams verified EOF cleanly
            // and bwrap exited with a positive status code (never signal-killed `-1`).
            let is_setup_refusal = complete
                && exit_code > 0
                && (lower.contains("namespace")
                    || lower.contains("unshare")
                    || lower.contains("operation not permitted")
                    || lower.contains("permission denied")
                    || lower.contains("no permissions"));
            if is_setup_refusal {
                BwrapAttempt::UnavailableBeforeLaunch(msg)
            } else {
                BwrapAttempt::Ambiguous(err)
            }
        }
    }
}

fn execute_landlock_fallback(
    root: &Path,
    cmd: &[String],
    env: &HashMap<String, String>,
    options: &super::RunOptions,
) -> Result<(super::CommandOutcome, i64), LitError> {
    let max_memory_bytes = options.max_memory_bytes()?;
    let max_pids = options.max_pids;

    // 1. Require Landlock ABI >= 3 so REFER and TRUNCATE are fully enforced.
    let abi = probe_landlock_abi()?;
    let ruleset_fd = build_landlock_ruleset(root, abi)?;
    let ruleset_raw_fd = ruleset_fd.as_raw_fd();

    let bpf_filter = fallback_seccomp_filter();
    let filter_len = u16::try_from(bpf_filter.len())
        .map_err(|_| unavailable("seccomp filter exceeds BPF length limit"))?;

    let mut command = Command::new("/bin/sh");
    command
        .args(["-c", super::STRICT_BOOTSTRAP, "lit-sandbox"])
        .args(cmd)
        .current_dir(root)
        .env_clear()
        .envs(env)
        .process_group(0);

    // SAFETY: All allocations and open() calls happen before fork(). Between
    // fork() and exec(), only async-signal-safe syscalls run. `bpf_filter` is
    // moved into the closure so its backing buffer remains valid through exec.
    unsafe {
        command.pre_exec(move || {
            // Close all inherited descriptors above stderr on exec (keeps
            // std's exec-error pipe open until exec succeeds).
            if libc::syscall(
                libc::SYS_close_range,
                3_u32,
                u32::MAX,
                libc::CLOSE_RANGE_CLOEXEC,
            ) == -1
            {
                return Err(io::Error::last_os_error());
            }

            // PR_SET_NO_NEW_PRIVS is mandatory for both Landlock and
            // unprivileged seccomp filters.
            if libc::prctl(libc::PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) != 0 {
                return Err(io::Error::last_os_error());
            }

            // Enforce Landlock filesystem restrictions on self.
            if libc::syscall(SYS_LANDLOCK_RESTRICT_SELF, ruleset_raw_fd, 0_u32) != 0 {
                return Err(io::Error::last_os_error());
            }
            let _ = libc::close(ruleset_raw_fd);

            // Enforce seccomp BPF network & io_uring filter on self.
            let prog = SockFprog {
                len: filter_len,
                filter: bpf_filter.as_ptr(),
            };
            if libc::prctl(
                libc::PR_SET_SECCOMP,
                libc::SECCOMP_MODE_FILTER,
                &prog as *const SockFprog,
                0,
                0,
            ) != 0
            {
                return Err(io::Error::last_os_error());
            }

            // Apply resource limits last so setup syscalls are unaffected.
            super::apply_unix_rlimits(max_memory_bytes, max_pids)?;
            Ok(())
        });
    }

    let outcome = super::run_command_with_timeout(&mut command, options.timeout_secs, true)
        .map_err(|e| unavailable(&format!("Cannot start Linux Landlock sandbox: {e}")))?;
    drop(ruleset_fd);
    if outcome.timed_out {
        let verified = super::verified_timeout_outcome(outcome, "Linux Landlock+seccomp")?;
        return Ok((verified, abi));
    }
    let verified = super::strict_output_outcome(outcome, "Linux Landlock+seccomp")?;
    Ok((verified, abi))
}

fn probe_landlock_abi() -> Result<i64, LitError> {
    // SAFETY: Passing NULL attr and size 0 with LANDLOCK_CREATE_RULESET_VERSION
    // is the documented ABI probe and does not modify process state.
    let abi = unsafe {
        libc::syscall(
            SYS_LANDLOCK_CREATE_RULESET,
            std::ptr::null::<libc::c_void>(),
            0_usize,
            LANDLOCK_CREATE_RULESET_VERSION,
        )
    };
    if abi < 1 {
        let err = io::Error::last_os_error();
        return Err(unavailable(&format!(
            "Landlock ABI >= {MIN_LANDLOCK_ABI} not supported by kernel: {err}"
        )));
    }
    if (abi as i64) < MIN_LANDLOCK_ABI {
        return Err(unavailable(&format!(
            "Landlock ABI {abi} lacks REFER/TRUNCATE enforcement (requires ABI >= {MIN_LANDLOCK_ABI})"
        )));
    }
    Ok(abi as i64)
}

fn build_landlock_ruleset(root: &Path, _abi: i64) -> Result<OwnedFd, LitError> {
    use std::os::fd::FromRawFd;

    let handled_fs = LANDLOCK_ACCESS_FS_EXECUTE
        | LANDLOCK_ACCESS_FS_WRITE_FILE
        | LANDLOCK_ACCESS_FS_READ_FILE
        | LANDLOCK_ACCESS_FS_READ_DIR
        | LANDLOCK_ACCESS_FS_REMOVE_DIR
        | LANDLOCK_ACCESS_FS_REMOVE_FILE
        | LANDLOCK_ACCESS_FS_MAKE_CHAR
        | LANDLOCK_ACCESS_FS_MAKE_DIR
        | LANDLOCK_ACCESS_FS_MAKE_REG
        | LANDLOCK_ACCESS_FS_MAKE_SOCK
        | LANDLOCK_ACCESS_FS_MAKE_FIFO
        | LANDLOCK_ACCESS_FS_MAKE_BLOCK
        | LANDLOCK_ACCESS_FS_MAKE_SYM
        | LANDLOCK_ACCESS_FS_REFER
        | LANDLOCK_ACCESS_FS_TRUNCATE;

    let attr = LandlockRulesetAttr {
        handled_access_fs: handled_fs,
    };
    // SAFETY: `attr` is initialized and matches `struct landlock_ruleset_attr`.
    let raw_fd = unsafe {
        libc::syscall(
            SYS_LANDLOCK_CREATE_RULESET,
            &attr as *const LandlockRulesetAttr,
            std::mem::size_of::<LandlockRulesetAttr>(),
            0_u32,
        )
    };
    if raw_fd < 0 {
        return Err(unavailable(&format!(
            "landlock_create_ruleset failed: {}",
            io::Error::last_os_error()
        )));
    }
    // SAFETY: `raw_fd` is a newly created valid FD owned exclusively here.
    let ruleset_fd = unsafe { OwnedFd::from_raw_fd(raw_fd as i32) };

    // Sandbox workspace root: full normal file/dir/symlink access, no device/socket/fifo creation.
    let workspace_access = LANDLOCK_ACCESS_FS_EXECUTE
        | LANDLOCK_ACCESS_FS_WRITE_FILE
        | LANDLOCK_ACCESS_FS_READ_FILE
        | LANDLOCK_ACCESS_FS_READ_DIR
        | LANDLOCK_ACCESS_FS_REMOVE_DIR
        | LANDLOCK_ACCESS_FS_REMOVE_FILE
        | LANDLOCK_ACCESS_FS_MAKE_DIR
        | LANDLOCK_ACCESS_FS_MAKE_REG
        | LANDLOCK_ACCESS_FS_MAKE_SYM
        | LANDLOCK_ACCESS_FS_REFER
        | LANDLOCK_ACCESS_FS_TRUNCATE;
    add_path_beneath(ruleset_fd.as_raw_fd(), root, workspace_access, false)?;

    // Minimal read-only system executables and shared libraries.
    let ro_dir_access =
        LANDLOCK_ACCESS_FS_EXECUTE | LANDLOCK_ACCESS_FS_READ_FILE | LANDLOCK_ACCESS_FS_READ_DIR;
    let ro_file_access = LANDLOCK_ACCESS_FS_READ_FILE;
    for path in RO_SYSTEM_PATHS {
        let p = Path::new(path);
        match std::fs::metadata(p) {
            Ok(meta) if meta.is_dir() => {
                add_path_beneath(ruleset_fd.as_raw_fd(), p, ro_dir_access, false)?;
            }
            Ok(meta) if meta.is_file() => {
                add_path_beneath(ruleset_fd.as_raw_fd(), p, ro_file_access, true)?;
            }
            Ok(_) => {}
            Err(e) if e.kind() == io::ErrorKind::NotFound => {}
            Err(e) => {
                return Err(unavailable(&format!(
                    "Cannot inspect system path {}: {e}",
                    p.display()
                )));
            }
        }
    }

    // Minimal character devices needed by standard runtimes.
    let dev_null_access =
        LANDLOCK_ACCESS_FS_READ_FILE | LANDLOCK_ACCESS_FS_WRITE_FILE | LANDLOCK_ACCESS_FS_TRUNCATE;
    if Path::new("/dev/null").exists() {
        add_path_beneath(
            ruleset_fd.as_raw_fd(),
            Path::new("/dev/null"),
            dev_null_access,
            true,
        )?;
    }
    if Path::new("/dev/urandom").exists() {
        add_path_beneath(
            ruleset_fd.as_raw_fd(),
            Path::new("/dev/urandom"),
            LANDLOCK_ACCESS_FS_READ_FILE,
            true,
        )?;
    }

    Ok(ruleset_fd)
}

fn add_path_beneath(
    ruleset_fd: i32,
    path: &Path,
    allowed_access: u64,
    is_non_dir: bool,
) -> Result<(), LitError> {
    let c_path = CString::new(path.as_os_str().as_bytes())
        .map_err(|e| unavailable(&format!("Invalid Landlock path {}: {e}", path.display())))?;
    let mut flags = libc::O_PATH | libc::O_CLOEXEC;
    if !is_non_dir {
        flags |= libc::O_DIRECTORY;
    }
    // SAFETY: `c_path` is a valid NUL-terminated string.
    let raw_fd = unsafe { libc::open(c_path.as_ptr(), flags) };
    if raw_fd < 0 {
        return Err(unavailable(&format!(
            "Cannot open Landlock path {}: {}",
            path.display(),
            io::Error::last_os_error()
        )));
    }
    let attr = LandlockPathBeneathAttr {
        allowed_access,
        parent_fd: raw_fd,
    };
    // SAFETY: `ruleset_fd` and `attr.parent_fd` are open FDs; struct layout is packed.
    let rc = unsafe {
        libc::syscall(
            SYS_LANDLOCK_ADD_RULE,
            ruleset_fd,
            LANDLOCK_RULE_PATH_BENEATH,
            &attr as *const LandlockPathBeneathAttr,
            0_u32,
        )
    };
    let saved_err = io::Error::last_os_error();
    unsafe {
        libc::close(raw_fd);
    }
    if rc != 0 {
        return Err(unavailable(&format!(
            "landlock_add_rule failed for {}: {saved_err}",
            path.display()
        )));
    }
    Ok(())
}

pub(super) fn reject_workspace_mounts(root: &Path) -> Result<(), LitError> {
    let mountinfo = std::fs::read("/proc/self/mountinfo").map_err(setup_error)?;
    for line in mountinfo
        .split(|byte| *byte == b'\n')
        .filter(|line| !line.is_empty())
    {
        let raw = line
            .split(|byte| *byte == b' ')
            .nth(4)
            .ok_or_else(|| unavailable("Could not read Linux mount points"))?;
        let mut decoded = Vec::new();
        let mut bytes = raw.iter();
        while let Some(&byte) = bytes.next() {
            if byte == b'\\' {
                let escaped = [bytes.next(), bytes.next(), bytes.next()];
                let value = match escaped {
                    [Some(b'0'), Some(b'4'), Some(b'0')] => b' ',
                    [Some(b'0'), Some(b'1'), Some(b'1')] => b'\t',
                    [Some(b'0'), Some(b'1'), Some(b'2')] => b'\n',
                    [Some(b'1'), Some(b'3'), Some(b'4')] => b'\\',
                    _ => return Err(unavailable("Could not decode a Linux mount point")),
                };
                decoded.push(value);
            } else {
                decoded.push(byte);
            }
        }
        if Path::new(std::ffi::OsStr::from_bytes(&decoded)).starts_with(root) {
            return Err(unavailable(
                "Strict sandbox workspace contains a host mount",
            ));
        }
    }
    Ok(())
}

fn network_filter() -> Vec<[u8; 8]> {
    build_seccomp_filter(false)
}

fn fallback_seccomp_filter() -> Vec<[u8; 8]> {
    build_seccomp_filter(true)
}

fn build_seccomp_filter(deny_path_metadata: bool) -> Vec<[u8; 8]> {
    // seccomp_data begins with syscall number and audit architecture.
    #[cfg(target_arch = "aarch64")]
    const ARCH: u32 = 0xc000_00b7;
    #[cfg(target_arch = "x86_64")]
    const ARCH: u32 = 0xc000_003e;
    let mut filter = vec![
        instruction(libc::BPF_LD | libc::BPF_W | libc::BPF_ABS, 0, 0, 4),
        instruction(libc::BPF_JMP | libc::BPF_JEQ | libc::BPF_K, 1, 0, ARCH),
        instruction(
            libc::BPF_RET | libc::BPF_K,
            0,
            0,
            libc::SECCOMP_RET_KILL_PROCESS,
        ),
        instruction(libc::BPF_LD | libc::BPF_W | libc::BPF_ABS, 0, 0, 0),
    ];
    #[cfg(target_arch = "x86_64")]
    {
        // x32 shares the x86-64 audit architecture but remaps syscall numbers.
        filter.push(instruction(
            libc::BPF_JMP | libc::BPF_JSET | libc::BPF_K,
            0,
            1,
            0x4000_0000,
        ));
        filter.push(instruction(libc::BPF_RET | libc::BPF_K, 0, 0, ERRNO));
    }
    // Network namespaces alone leave some socket families available.
    // io_uring can perform socket operations without a socket syscall.
    for nr in [
        libc::SYS_socket,
        libc::SYS_socketpair,
        libc::SYS_io_uring_setup,
    ] {
        filter.push(instruction(
            libc::BPF_JMP | libc::BPF_JEQ | libc::BPF_K,
            0,
            1,
            nr as u32,
        ));
        filter.push(instruction(libc::BPF_RET | libc::BPF_K, 0, 0, ERRNO));
    }
    // Landlock ABI >= 3 does not restrict path-based metadata mutation syscalls
    // (chmod/chown/utimensat/xattrs/setxattrat/removexattrat) or cross-process
    // inspection/keyring syscalls outside the sandbox root; deny them in the
    // fallback backend. When running as root, also deny descriptor-based metadata
    // mutation calls so read-only system descriptors cannot be altered.
    if deny_path_metadata {
        let mut metadata_nrs = vec![
            libc::SYS_fchmodat,
            SYS_FCHMODAT2,
            libc::SYS_fchownat,
            libc::SYS_utimensat,
            libc::SYS_setxattr,
            libc::SYS_lsetxattr,
            libc::SYS_removexattr,
            libc::SYS_lremovexattr,
            SYS_SETXATTRAT,
            SYS_REMOVEXATTRAT,
            libc::SYS_ptrace,
            libc::SYS_process_vm_readv,
            libc::SYS_process_vm_writev,
            libc::SYS_pidfd_open,
            libc::SYS_pidfd_getfd,
            libc::SYS_pidfd_send_signal,
            libc::SYS_keyctl,
            libc::SYS_add_key,
            libc::SYS_request_key,
        ];
        if unsafe { libc::geteuid() } == 0 {
            metadata_nrs.extend_from_slice(&[
                libc::SYS_fchmod,
                libc::SYS_fchown,
                libc::SYS_fsetxattr,
                libc::SYS_fremovexattr,
            ]);
        }
        #[cfg(target_arch = "x86_64")]
        metadata_nrs.extend_from_slice(&[
            libc::SYS_chmod,
            libc::SYS_chown,
            libc::SYS_lchown,
            libc::SYS_utime,
            libc::SYS_utimes,
            libc::SYS_futimesat,
        ]);
        for nr in metadata_nrs {
            filter.push(instruction(
                libc::BPF_JMP | libc::BPF_JEQ | libc::BPF_K,
                0,
                1,
                nr as u32,
            ));
            filter.push(instruction(libc::BPF_RET | libc::BPF_K, 0, 0, ERRNO));
        }
    }
    filter.push(instruction(
        libc::BPF_RET | libc::BPF_K,
        0,
        0,
        libc::SECCOMP_RET_ALLOW,
    ));
    filter
}

fn instruction(code: u32, jt: u8, jf: u8, value: u32) -> [u8; 8] {
    let [c0, c1] = (code as u16).to_ne_bytes();
    let [v0, v1, v2, v3] = value.to_ne_bytes();
    [c0, c1, jt, jf, v0, v1, v2, v3]
}

fn unavailable(message: &str) -> LitError {
    LitError::SandboxUnavailable(message.into())
}

fn setup_error(error: io::Error) -> LitError {
    unavailable(&format!(
        "Cannot initialize Linux Bubblewrap isolation: {error}"
    ))
}
