//! Windows sandbox backend using Win32 Job Objects for resource limits
//! (kill-on-close, memory limit, active-process limit, wall-clock timeout).
//!
//! Strict mode (`--strict`) additionally requires OS-verified filesystem and
//! network confinement (AppContainer / restricted-token + capability-free
//! networking). Until that isolation can be established and verified in-process,
//! strict mode fails closed with `SANDBOX_UNAVAILABLE`.

use crate::errors::LitError;
use std::collections::HashMap;
use std::io::{self, Read};
use std::os::windows::io::AsRawHandle;
use std::path::Path;
use std::process::{Command, Stdio};
use std::sync::mpsc;
use std::time::{Duration, Instant};

const JOB_OBJECT_EXTENDED_LIMIT_INFORMATION_CLASS: u32 = 9;
const JOB_OBJECT_LIMIT_ACTIVE_PROCESS: u32 = 0x0000_0008;
const JOB_OBJECT_LIMIT_JOB_MEMORY: u32 = 0x0000_0200;
const JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE: u32 = 0x0000_2000;

#[repr(C)]
#[derive(Default)]
struct IoCounters {
    read_operation_count: u64,
    write_operation_count: u64,
    other_operation_count: u64,
    read_transfer_count: u64,
    write_transfer_count: u64,
    other_transfer_count: u64,
}

#[repr(C)]
#[derive(Default)]
struct JobObjectBasicLimitInformation {
    per_process_user_time_limit: i64,
    per_job_user_time_limit: i64,
    limit_flags: u32,
    minimum_working_set_size: usize,
    maximum_working_set_size: usize,
    active_process_limit: u32,
    affinity: usize,
    priority_class: u32,
    scheduling_class: u32,
}

#[repr(C)]
#[derive(Default)]
struct JobObjectExtendedLimitInformation {
    basic_limit_information: JobObjectBasicLimitInformation,
    io_info: IoCounters,
    process_memory_limit: usize,
    job_memory_limit: usize,
    peak_process_memory_used: usize,
    peak_job_memory_used: usize,
}

// Minimal direct bindings to kernel32.dll so we do not add Cargo dependencies or
// expand the `windows` crate feature set in Cargo.toml.
#[link(name = "kernel32")]
extern "system" {
    fn CreateJobObjectW(
        lp_job_attributes: *mut core::ffi::c_void,
        lp_name: *const u16,
    ) -> *mut core::ffi::c_void;
    fn SetInformationJobObject(
        h_job: *mut core::ffi::c_void,
        job_object_information_class: u32,
        lp_job_object_information: *const core::ffi::c_void,
        cb_job_object_information_length: u32,
    ) -> i32;
    fn AssignProcessToJobObject(
        h_job: *mut core::ffi::c_void,
        h_process: *mut core::ffi::c_void,
    ) -> i32;
    fn TerminateJobObject(h_job: *mut core::ffi::c_void, u_exit_code: u32) -> i32;
    fn CloseHandle(h_object: *mut core::ffi::c_void) -> i32;
}

pub(super) struct JobObject {
    handle: *mut core::ffi::c_void,
}

impl JobObject {
    pub(super) fn create(max_memory_bytes: Option<u64>, max_pids: Option<u64>) -> io::Result<Self> {
        // SAFETY: NULL attributes and NULL name create an unnamed private job object.
        let handle = unsafe { CreateJobObjectW(std::ptr::null_mut(), std::ptr::null()) };
        if handle.is_null() {
            return Err(io::Error::last_os_error());
        }
        let job = Self { handle };

        let mut info = JobObjectExtendedLimitInformation::default();
        let mut flags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;

        if let Some(bytes) = max_memory_bytes {
            let limit = usize::try_from(bytes).map_err(|_| {
                io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "memory limit exceeds platform address space",
                )
            })?;
            flags |= JOB_OBJECT_LIMIT_JOB_MEMORY;
            info.job_memory_limit = limit;
        }
        if let Some(pids) = max_pids {
            let limit = u32::try_from(pids).map_err(|_| {
                io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "max-pids exceeds Windows active process limit range",
                )
            })?;
            flags |= JOB_OBJECT_LIMIT_ACTIVE_PROCESS;
            info.basic_limit_information.active_process_limit = limit;
        }
        info.basic_limit_information.limit_flags = flags;

        // SAFETY: `info` matches Win32 `JOBOBJECT_EXTENDED_LIMIT_INFORMATION` layout.
        let ok = unsafe {
            SetInformationJobObject(
                job.handle,
                JOB_OBJECT_EXTENDED_LIMIT_INFORMATION_CLASS,
                &info as *const JobObjectExtendedLimitInformation as *const core::ffi::c_void,
                std::mem::size_of::<JobObjectExtendedLimitInformation>() as u32,
            )
        };
        if ok == 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(job)
    }

    pub(super) fn assign(&self, child: &std::process::Child) -> io::Result<()> {
        let proc_handle = child.as_raw_handle();
        // SAFETY: `self.handle` and `proc_handle` are valid live Win32 handles.
        let ok = unsafe { AssignProcessToJobObject(self.handle, proc_handle.cast()) };
        if ok == 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(())
    }

    pub(super) fn terminate(&self, exit_code: u32) -> io::Result<()> {
        // SAFETY: `self.handle` is a valid live Job Object handle.
        let ok = unsafe { TerminateJobObject(self.handle, exit_code) };
        if ok == 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(())
    }
}

impl Drop for JobObject {
    fn drop(&mut self) {
        if !self.handle.is_null() {
            // SAFETY: Owned handle released once on drop; KILL_ON_JOB_CLOSE
            // ensures any remaining child processes are terminated.
            unsafe {
                let _ = CloseHandle(self.handle);
            }
        }
    }
}

/// Fail closed for Windows strict mode until AppContainer / restricted-token
/// filesystem + network confinement can be verified on this host.
pub(super) fn execute_strict(
    _root: &Path,
    _cmd: &[String],
    _env: &HashMap<String, String>,
    _options: &super::RunOptions,
) -> Result<super::StrictOutcome, LitError> {
    Err(LitError::SandboxUnavailable(
        "Windows strict filesystem and network confinement (AppContainer/restricted-token) \
         is not verified on this host; refusing to launch unconfined process"
            .into(),
    ))
}

/// Execute a non-strict Windows sandbox command inside a Job Object enforcing
/// kill-on-close, optional memory/process limits, and optional wall-clock timeout.
pub(super) fn execute_with_job_object(
    command: &mut Command,
    options: &super::RunOptions,
) -> Result<super::CommandOutcome, LitError> {
    let max_memory_bytes = options.max_memory_bytes()?;
    let job = JobObject::create(max_memory_bytes, options.max_pids)
        .map_err(|e| LitError::io(format!("failed to create Windows Job Object: {e}")))?;

    let mut child = command
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|e| LitError::io(format!("failed to spawn command: {e}")))?;

    if let Err(e) = job.assign(&child) {
        let _ = child.kill();
        let _ = child.wait();
        return Err(LitError::io(format!(
            "failed to assign sandbox process to Windows Job Object: {e}"
        )));
    }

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

    let deadline = options
        .timeout_secs
        .map(|s| Instant::now() + Duration::from_secs(s));
    let mut timed_out = false;
    let status = loop {
        match child
            .try_wait()
            .map_err(|e| LitError::io(format!("failed to poll sandbox process: {e}")))?
        {
            Some(status) => break status,
            None => {
                if deadline.is_some_and(|d| Instant::now() >= d) {
                    timed_out = true;
                    let _ = job.terminate(124);
                    let _ = child.kill();
                    break child.wait().map_err(|e| {
                        LitError::io(format!("failed to reap sandbox process: {e}"))
                    })?;
                }
                std::thread::sleep(Duration::from_millis(15));
            }
        }
    };

    // Wait briefly for pipe readers without hanging on leaked grandchild handles.
    let wait_budget = if timed_out {
        Duration::from_millis(500)
    } else {
        Duration::from_secs(5)
    };
    let stdout = stdout_rx.recv_timeout(wait_budget).unwrap_or_default();
    let stderr = stderr_rx.recv_timeout(wait_budget).unwrap_or_default();
    drop(job);

    Ok(super::CommandOutcome {
        stdout,
        stderr,
        exit_code: if timed_out {
            124
        } else {
            status.code().unwrap_or(-1)
        },
        timed_out,
    })
}
