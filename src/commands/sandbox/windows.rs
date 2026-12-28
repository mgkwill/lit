//! Windows sandbox backend using Win32 Job Objects for resource limits
//! (kill-on-close, job memory limit, active-process limit, wall-clock timeout).
//!
//! Processes are created with `CREATE_SUSPENDED`, assigned to the Job Object
//! before `ResumeThread` runs, and given `NUL` stdin plus bounded stdout/stderr
//! pipes so no instruction executes outside the Job and caller stdin is never
//! inherited.
//!
//! Strict mode (`--strict`) additionally requires OS-verified filesystem and
//! network confinement (AppContainer / restricted-token + capability-free
//! networking). Until that isolation can be established and verified in-process,
//! strict mode fails closed with `SANDBOX_UNAVAILABLE`.

use crate::errors::LitError;
use std::collections::HashMap;
use std::ffi::c_void;
use std::io;
use std::os::windows::ffi::OsStrExt;
use std::path::Path;
use std::sync::mpsc;
use std::time::{Duration, Instant};

const JOB_OBJECT_EXTENDED_LIMIT_INFORMATION_CLASS: u32 = 9;
const JOB_OBJECT_LIMIT_ACTIVE_PROCESS: u32 = 0x0000_0008;
const JOB_OBJECT_LIMIT_JOB_MEMORY: u32 = 0x0000_0200;
const JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE: u32 = 0x0000_2000;

const CREATE_SUSPENDED: u32 = 0x0000_0004;
const CREATE_UNICODE_ENVIRONMENT: u32 = 0x0000_0400;
const CREATE_NO_WINDOW: u32 = 0x0800_0000;
const EXTENDED_STARTUPINFO_PRESENT: u32 = 0x0008_0000;
const PROC_THREAD_ATTRIBUTE_HANDLE_LIST: usize = 0x0002_0002;
const STARTF_USESTDHANDLES: u32 = 0x0000_0100;
const HANDLE_FLAG_INHERIT: u32 = 0x0000_0001;
const GENERIC_READ: u32 = 0x8000_0000;
const FILE_SHARE_READ: u32 = 0x0000_0001;
const FILE_SHARE_WRITE: u32 = 0x0000_0002;
const OPEN_EXISTING: u32 = 3;
const INVALID_HANDLE_VALUE: *mut c_void = !0usize as *mut c_void;
const WAIT_OBJECT_0: u32 = 0;
const WAIT_TIMEOUT: u32 = 0x0000_0102;
const RESUME_FAILED: u32 = u32::MAX;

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

#[repr(C)]
struct SecurityAttributes {
    n_length: u32,
    lp_security_descriptor: *mut c_void,
    b_inherit_handle: i32,
}

#[repr(C)]
struct StartupInfoW {
    cb: u32,
    lp_reserved: *mut u16,
    lp_desktop: *mut u16,
    lp_title: *mut u16,
    dw_x: u32,
    dw_y: u32,
    dw_x_size: u32,
    dw_y_size: u32,
    dw_x_count_chars: u32,
    dw_y_count_chars: u32,
    dw_fill_attribute: u32,
    dw_flags: u32,
    w_show_window: u16,
    cb_reserved2: u16,
    lp_reserved2: *mut u8,
    h_std_input: *mut c_void,
    h_std_output: *mut c_void,
    h_std_error: *mut c_void,
}

#[repr(C)]
struct StartupInfoExW {
    startup_info: StartupInfoW,
    lp_attribute_list: *mut c_void,
}

#[repr(C)]
#[derive(Default)]
struct ProcessInformation {
    h_process: *mut c_void,
    h_thread: *mut c_void,
    dw_process_id: u32,
    dw_thread_id: u32,
}

// Minimal direct bindings to kernel32.dll so we do not add Cargo dependencies or
// expand the `windows` crate feature set in Cargo.toml.
#[link(name = "kernel32")]
extern "system" {
    fn CreateJobObjectW(lp_job_attributes: *mut c_void, lp_name: *const u16) -> *mut c_void;
    fn SetInformationJobObject(
        h_job: *mut c_void,
        job_object_information_class: u32,
        lp_job_object_information: *const c_void,
        cb_job_object_information_length: u32,
    ) -> i32;
    fn AssignProcessToJobObject(h_job: *mut c_void, h_process: *mut c_void) -> i32;
    fn TerminateJobObject(h_job: *mut c_void, u_exit_code: u32) -> i32;
    fn CloseHandle(h_object: *mut c_void) -> i32;
    fn CreatePipe(
        h_read_pipe: *mut *mut c_void,
        h_write_pipe: *mut *mut c_void,
        lp_pipe_attributes: *const SecurityAttributes,
        n_size: u32,
    ) -> i32;
    fn SetHandleInformation(h_object: *mut c_void, dw_mask: u32, dw_flags: u32) -> i32;
    fn CreateFileW(
        lp_file_name: *const u16,
        dw_desired_access: u32,
        dw_share_mode: u32,
        lp_security_attributes: *const SecurityAttributes,
        dw_creation_disposition: u32,
        dw_flags_and_attributes: u32,
        h_template_file: *mut c_void,
    ) -> *mut c_void;
    #[allow(clippy::too_many_arguments)]
    fn CreateProcessW(
        lp_application_name: *const u16,
        lp_command_line: *mut u16,
        lp_process_attributes: *const SecurityAttributes,
        lp_thread_attributes: *const SecurityAttributes,
        b_inherit_handles: i32,
        dw_creation_flags: u32,
        lp_environment: *const c_void,
        lp_current_directory: *const u16,
        lp_startup_info: *const StartupInfoW,
        lp_process_information: *mut ProcessInformation,
    ) -> i32;
    fn ResumeThread(h_thread: *mut c_void) -> u32;
    fn WaitForSingleObject(h_handle: *mut c_void, dw_milliseconds: u32) -> u32;
    fn GetExitCodeProcess(h_process: *mut c_void, lp_exit_code: *mut u32) -> i32;
    fn TerminateProcess(h_process: *mut c_void, u_exit_code: u32) -> i32;
    fn InitializeProcThreadAttributeList(
        lp_attribute_list: *mut c_void,
        dw_attribute_count: u32,
        dw_flags: u32,
        lp_size: *mut usize,
    ) -> i32;
    fn UpdateProcThreadAttribute(
        lp_attribute_list: *mut c_void,
        dw_flags: u32,
        attribute: usize,
        lp_value: *const c_void,
        cb_size: usize,
        lp_previous_value: *mut c_void,
        lp_return_size: *mut usize,
    ) -> i32;
    fn DeleteProcThreadAttributeList(lp_attribute_list: *mut c_void);
    fn ReadFile(
        h_file: *mut c_void,
        lp_buffer: *mut c_void,
        n_number_of_bytes_to_read: u32,
        lp_number_of_bytes_read: *mut u32,
        lp_overlapped: *mut c_void,
    ) -> i32;
}

struct OwnedHandle(*mut c_void);

impl OwnedHandle {
    fn raw(&self) -> *mut c_void {
        self.0
    }
}

impl Drop for OwnedHandle {
    fn drop(&mut self) {
        if !self.0.is_null() && self.0 != INVALID_HANDLE_VALUE {
            // SAFETY: Owned handle released once on drop.
            unsafe {
                let _ = CloseHandle(self.0);
            }
        }
    }
}

struct PipeReader(usize);

impl io::Read for PipeReader {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let len = u32::try_from(buf.len()).unwrap_or(u32::MAX);
        let mut read = 0u32;
        // SAFETY: `self.0` is a live pipe read handle owned by this reader thread.
        let ok = unsafe {
            ReadFile(
                self.0 as *mut c_void,
                buf.as_mut_ptr().cast(),
                len,
                &mut read,
                std::ptr::null_mut(),
            )
        };
        if ok == 0 {
            let err = io::Error::last_os_error();
            // ERROR_BROKEN_PIPE (109) denotes normal EOF when the writer closes.
            if err.raw_os_error() == Some(109) {
                return Ok(0);
            }
            return Err(err);
        }
        Ok(read as usize)
    }
}

impl Drop for PipeReader {
    fn drop(&mut self) {
        if self.0 != 0 {
            // SAFETY: Handle transferred exclusively into PipeReader.
            unsafe {
                let _ = CloseHandle(self.0 as *mut c_void);
            }
        }
    }
}

pub(super) struct JobObject(OwnedHandle);

impl JobObject {
    pub(super) fn create(max_memory_bytes: Option<u64>, max_pids: Option<u64>) -> io::Result<Self> {
        // SAFETY: NULL attributes and NULL name create an unnamed private job object.
        let handle = unsafe { CreateJobObjectW(std::ptr::null_mut(), std::ptr::null()) };
        if handle.is_null() {
            return Err(io::Error::last_os_error());
        }
        let job = Self(OwnedHandle(handle));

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
                job.0.raw(),
                JOB_OBJECT_EXTENDED_LIMIT_INFORMATION_CLASS,
                &info as *const JobObjectExtendedLimitInformation as *const c_void,
                std::mem::size_of::<JobObjectExtendedLimitInformation>() as u32,
            )
        };
        if ok == 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(job)
    }

    fn assign_handle(&self, proc_handle: *mut c_void) -> io::Result<()> {
        // SAFETY: Both handles are live Win32 handles.
        let ok = unsafe { AssignProcessToJobObject(self.0.raw(), proc_handle) };
        if ok == 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(())
    }

    fn terminate(&self, exit_code: u32) -> io::Result<()> {
        // SAFETY: Job handle is valid and live.
        let ok = unsafe { TerminateJobObject(self.0.raw(), exit_code) };
        if ok == 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(())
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

/// Execute a non-strict Windows sandbox command inside a Job Object by spawning
/// suspended, assigning to the Job before resuming, and enforcing kill-on-close,
/// optional memory/process limits, NUL stdin, bounded output, and timeout.
pub(super) fn execute_with_job_object(
    sb_dir: &Path,
    cmd: &[String],
    env: &HashMap<String, String>,
    options: &super::RunOptions,
) -> Result<super::CommandOutcome, LitError> {
    let deadline = options
        .timeout_secs
        .map(|s| {
            Instant::now()
                .checked_add(Duration::from_secs(s))
                .ok_or_else(|| {
                    LitError::with_code(
                        crate::errors::ErrorCode::InvalidInput,
                        "timeout exceeds representable deadline",
                    )
                })
        })
        .transpose()?;
    let max_memory_bytes = options.max_memory_bytes()?;
    let job = JobObject::create(max_memory_bytes, options.max_pids)
        .map_err(|e| LitError::io(format!("failed to create Windows Job Object: {e}")))?;

    let (stdout_read, stdout_write) =
        create_inheritable_pipe().map_err(|e| LitError::io(format!("create stdout pipe: {e}")))?;
    let (stderr_read, stderr_write) =
        create_inheritable_pipe().map_err(|e| LitError::io(format!("create stderr pipe: {e}")))?;
    let nul_in =
        open_nul_stdin().map_err(|e| LitError::io(format!("open NUL stdin handle: {e}")))?;

    let mut command_line = build_command_line(cmd);
    let env_block = build_env_block(env);
    let cwd = to_wide_null(sb_dir.as_os_str());

    let startup_base = StartupInfoW {
        cb: std::mem::size_of::<StartupInfoExW>() as u32,
        lp_reserved: std::ptr::null_mut(),
        lp_desktop: std::ptr::null_mut(),
        lp_title: std::ptr::null_mut(),
        dw_x: 0,
        dw_y: 0,
        dw_x_size: 0,
        dw_y_size: 0,
        dw_x_count_chars: 0,
        dw_y_count_chars: 0,
        dw_fill_attribute: 0,
        dw_flags: STARTF_USESTDHANDLES,
        w_show_window: 0,
        cb_reserved2: 0,
        lp_reserved2: std::ptr::null_mut(),
        h_std_input: nul_in.raw(),
        h_std_output: stdout_write.raw(),
        h_std_error: stderr_write.raw(),
    };

    // Restrict inherited handles strictly to [nul_in, stdout_write, stderr_write]
    // so no stray inheritable handle can cross into the sandbox child.
    let mut handle_list = [nul_in.raw(), stdout_write.raw(), stderr_write.raw()];
    let mut attr_size = 0usize;
    unsafe {
        let _ = InitializeProcThreadAttributeList(std::ptr::null_mut(), 1, 0, &mut attr_size);
    }
    if attr_size == 0 {
        return Err(LitError::io(format!(
            "failed to query ProcThreadAttributeList size: {}",
            io::Error::last_os_error()
        )));
    }
    let mut attr_buf = vec![0u64; attr_size.div_ceil(8)];
    let attr_ptr = attr_buf.as_mut_ptr().cast::<c_void>();
    if unsafe { InitializeProcThreadAttributeList(attr_ptr, 1, 0, &mut attr_size) } == 0 {
        return Err(LitError::io(format!(
            "failed to initialize ProcThreadAttributeList: {}",
            io::Error::last_os_error()
        )));
    }
    struct AttrListGuard(*mut c_void);
    impl Drop for AttrListGuard {
        fn drop(&mut self) {
            unsafe { DeleteProcThreadAttributeList(self.0) };
        }
    }
    let _attr_guard = AttrListGuard(attr_ptr);
    if unsafe {
        UpdateProcThreadAttribute(
            attr_ptr,
            0,
            PROC_THREAD_ATTRIBUTE_HANDLE_LIST,
            handle_list.as_mut_ptr().cast(),
            std::mem::size_of_val(&handle_list),
            std::ptr::null_mut(),
            std::ptr::null_mut(),
        )
    } == 0
    {
        return Err(LitError::io(format!(
            "failed to set PROC_THREAD_ATTRIBUTE_HANDLE_LIST: {}",
            io::Error::last_os_error()
        )));
    }
    let startup = StartupInfoExW {
        startup_info: startup_base,
        lp_attribute_list: attr_ptr,
    };
    let mut pi = ProcessInformation::default();

    // SAFETY: Buffers are NUL-terminated UTF-16 (env block double-NUL terminated),
    // StartupInfoExW carries the explicit handle allowlist, and all pointers stay
    // live for the entire CreateProcessW call.
    let created = unsafe {
        CreateProcessW(
            std::ptr::null(),
            command_line.as_mut_ptr(),
            std::ptr::null(),
            std::ptr::null(),
            1, // constrained by PROC_THREAD_ATTRIBUTE_HANDLE_LIST
            CREATE_SUSPENDED
                | CREATE_UNICODE_ENVIRONMENT
                | CREATE_NO_WINDOW
                | EXTENDED_STARTUPINFO_PRESENT,
            env_block.as_ptr().cast(),
            cwd.as_ptr(),
            &startup.startup_info,
            &mut pi,
        )
    };
    if created == 0 {
        let err = io::Error::last_os_error();
        return Err(LitError::io(format!("failed to spawn command: {err}")));
    }

    let proc_handle = OwnedHandle(pi.h_process);
    let thread_handle = OwnedHandle(pi.h_thread);
    // Close write ends in the parent so readers reach EOF cleanly once the child exits.
    drop(stdout_write);
    drop(stderr_write);
    drop(nul_in);

    // Assign BEFORE ResumeThread so zero child instructions execute outside the Job.
    if let Err(e) = job.assign_handle(proc_handle.raw()) {
        // SAFETY: Process is suspended; terminate before closing handles.
        unsafe {
            let _ = TerminateProcess(proc_handle.raw(), 1);
            let _ = WaitForSingleObject(proc_handle.raw(), 2000);
        }
        return Err(LitError::io(format!(
            "failed to assign sandbox process to Windows Job Object: {e}"
        )));
    }

    // SAFETY: Process is now safely inside the Job Object.
    let resume_rc = unsafe { ResumeThread(thread_handle.raw()) };
    if resume_rc == RESUME_FAILED {
        let err = io::Error::last_os_error();
        let _ = job.terminate(1);
        unsafe {
            let _ = WaitForSingleObject(proc_handle.raw(), 2000);
        }
        return Err(LitError::io(format!(
            "failed to resume sandbox process: {err}"
        )));
    }
    drop(thread_handle);

    let stdout_raw = stdout_read.0 as usize;
    std::mem::forget(stdout_read);
    let stderr_raw = stderr_read.0 as usize;
    std::mem::forget(stderr_read);

    let stdout_buf = std::sync::Arc::new(std::sync::Mutex::new(Vec::<u8>::new()));
    let (stdout_tx, stdout_rx) = mpsc::channel();
    {
        let buf = std::sync::Arc::clone(&stdout_buf);
        std::thread::spawn(move || {
            let reader = PipeReader(stdout_raw);
            let _ = stdout_tx.send(super::read_bounded_stream_into(reader, &buf));
        });
    }

    let stderr_buf = std::sync::Arc::new(std::sync::Mutex::new(Vec::<u8>::new()));
    let (stderr_tx, stderr_rx) = mpsc::channel();
    {
        let buf = std::sync::Arc::clone(&stderr_buf);
        std::thread::spawn(move || {
            let reader = PipeReader(stderr_raw);
            let _ = stderr_tx.send(super::read_bounded_stream_into(reader, &buf));
        });
    }

    let mut timed_out = false;
    loop {
        let wait_ms = match deadline {
            Some(d) => {
                let now = Instant::now();
                if now >= d {
                    timed_out = true;
                    let _ = job.terminate(super::TIMEOUT_EXIT_CODE as u32);
                    unsafe {
                        let _ = WaitForSingleObject(proc_handle.raw(), 2000);
                    }
                    break;
                }
                d.duration_since(now).as_millis().clamp(1, 50) as u32
            }
            None => 50,
        };
        // SAFETY: `proc_handle` is a valid live process handle.
        let rc = unsafe { WaitForSingleObject(proc_handle.raw(), wait_ms) };
        if rc == WAIT_OBJECT_0 {
            break;
        }
        if rc != WAIT_TIMEOUT {
            let err = io::Error::last_os_error();
            let _ = job.terminate(1);
            return Err(LitError::io(format!(
                "failed waiting for sandbox process: {err}"
            )));
        }
    }

    // Terminate any remaining job members after the primary process exits.
    let _ = job.terminate(if timed_out {
        super::TIMEOUT_EXIT_CODE as u32
    } else {
        0
    });

    let mut exit_code_u32 = 0u32;
    let exit_code = if timed_out {
        super::TIMEOUT_EXIT_CODE
    } else if unsafe { GetExitCodeProcess(proc_handle.raw(), &mut exit_code_u32) } != 0 {
        exit_code_u32 as i32
    } else {
        -1
    };

    let stdout_eof = stdout_rx
        .recv_timeout(Duration::from_millis(500))
        .unwrap_or(false);
    let stderr_eof = stderr_rx
        .recv_timeout(Duration::from_millis(500))
        .unwrap_or(false);
    let output_complete = stdout_eof && stderr_eof;
    let stdout = stdout_buf.lock().map(|b| b.clone()).unwrap_or_default();
    let stderr = stderr_buf.lock().map(|b| b.clone()).unwrap_or_default();
    drop(job);

    Ok(super::CommandOutcome {
        stdout,
        stderr,
        exit_code,
        timed_out,
        output_complete,
    })
}

fn create_inheritable_pipe() -> io::Result<(OwnedHandle, OwnedHandle)> {
    let mut read_h = std::ptr::null_mut();
    let mut write_h = std::ptr::null_mut();
    let attrs = SecurityAttributes {
        n_length: std::mem::size_of::<SecurityAttributes>() as u32,
        lp_security_descriptor: std::ptr::null_mut(),
        b_inherit_handle: 1,
    };
    // SAFETY: Valid pointers for CreatePipe.
    if unsafe { CreatePipe(&mut read_h, &mut write_h, &attrs, 0) } == 0 {
        return Err(io::Error::last_os_error());
    }
    let read = OwnedHandle(read_h);
    let write = OwnedHandle(write_h);
    // Keep only the write end inheritable by the child process.
    if unsafe { SetHandleInformation(read.raw(), HANDLE_FLAG_INHERIT, 0) } == 0 {
        return Err(io::Error::last_os_error());
    }
    Ok((read, write))
}

fn open_nul_stdin() -> io::Result<OwnedHandle> {
    let nul = to_wide_null(std::ffi::OsStr::new("NUL"));
    let attrs = SecurityAttributes {
        n_length: std::mem::size_of::<SecurityAttributes>() as u32,
        lp_security_descriptor: std::ptr::null_mut(),
        b_inherit_handle: 1,
    };
    // SAFETY: Valid NUL-terminated path and security attributes.
    let handle = unsafe {
        CreateFileW(
            nul.as_ptr(),
            GENERIC_READ,
            FILE_SHARE_READ | FILE_SHARE_WRITE,
            &attrs,
            OPEN_EXISTING,
            0,
            std::ptr::null_mut(),
        )
    };
    if handle == INVALID_HANDLE_VALUE {
        return Err(io::Error::last_os_error());
    }
    Ok(OwnedHandle(handle))
}

fn to_wide_null(s: &std::ffi::OsStr) -> Vec<u16> {
    s.encode_wide().chain(std::iter::once(0)).collect()
}

fn build_command_line(args: &[String]) -> Vec<u16> {
    let mut out = String::new();
    for (idx, arg) in args.iter().enumerate() {
        if idx > 0 {
            out.push(' ');
        }
        quote_windows_arg(arg, &mut out);
    }
    let mut wide: Vec<u16> = out.encode_utf16().collect();
    wide.push(0);
    wide
}

fn quote_windows_arg(arg: &str, out: &mut String) {
    let needs_quotes = arg.is_empty() || arg.chars().any(|c| c == ' ' || c == '\t' || c == '"');
    if !needs_quotes {
        out.push_str(arg);
        return;
    }
    out.push('"');
    let mut backslashes = 0usize;
    for ch in arg.chars() {
        match ch {
            '\\' => backslashes += 1,
            '"' => {
                for _ in 0..(backslashes * 2 + 1) {
                    out.push('\\');
                }
                out.push('"');
                backslashes = 0;
            }
            _ => {
                for _ in 0..backslashes {
                    out.push('\\');
                }
                backslashes = 0;
                out.push(ch);
            }
        }
    }
    for _ in 0..(backslashes * 2) {
        out.push('\\');
    }
    out.push('"');
}

fn build_env_block(env: &HashMap<String, String>) -> Vec<u16> {
    let mut entries: Vec<(&String, &String)> = env.iter().collect();
    entries.sort_by_key(|a| a.0.to_ascii_uppercase());
    let mut wide = Vec::new();
    for (k, v) in entries {
        wide.extend(k.encode_utf16());
        wide.push(b'=' as u16);
        wide.extend(v.encode_utf16());
        wide.push(0);
    }
    if wide.is_empty() {
        wide.push(0);
    }
    wide.push(0);
    wide
}
