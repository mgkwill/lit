use crate::commands;
use crate::context::RepoContext;
use crate::core::find_repo_root;
use crate::errors::{ErrorCode, LitError};
use crate::response::{CommandResponse, ServeResponse};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, HashMap};
use std::io::{Read, Write};
use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{mpsc, Arc, Mutex};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};
use tiny_http::{Header, Method, Response, Server, StatusCode};

/// Maximum request body size (1 MB)
pub(crate) const MAX_BODY_SIZE: usize = 1_048_576;

/// Maximum requests per IP per window
const RATE_LIMIT_MAX_REQUESTS: u32 = 100;

/// Rate limit window duration in seconds
const RATE_LIMIT_WINDOW_SECS: u64 = 60;

/// Maximum tracked IP entries before sweeping / failing closed
const MAX_RATE_LIMIT_CLIENTS: usize = 4096;

/// Bounded HTTP dispatch pool size for REST server
const SERVE_HTTP_WORKERS: usize = 16;
const SERVE_HTTP_QUEUE: usize = 64;

/// Maximum captured stdout/stderr bytes per subprocess invocation
const MAX_SUBPROCESS_OUTPUT: usize = 4 * 1024 * 1024;

/// Default subprocess command timeout
pub(crate) const DEFAULT_COMMAND_TIMEOUT: Duration = Duration::from_secs(30);

/// Per-IP rate limiter using a bounded sliding window counter with expiry sweeping.
pub(crate) struct RateLimiter {
    clients: HashMap<IpAddr, (Instant, u32)>,
    last_sweep: Instant,
    max_requests: u32,
    window: Duration,
    max_clients: usize,
}

impl RateLimiter {
    pub(crate) fn new() -> Self {
        Self::with_limits(
            RATE_LIMIT_MAX_REQUESTS,
            Duration::from_secs(RATE_LIMIT_WINDOW_SECS),
            MAX_RATE_LIMIT_CLIENTS,
        )
    }

    pub(crate) fn with_limits(max_requests: u32, window: Duration, max_clients: usize) -> Self {
        RateLimiter {
            clients: HashMap::new(),
            last_sweep: Instant::now(),
            max_requests,
            window,
            max_clients,
        }
    }

    /// Evict expired client entries.
    fn sweep(&mut self, now: Instant) {
        let window = self.window;
        self.clients
            .retain(|_, (started, _)| now.duration_since(*started) < window);
        self.last_sweep = now;
    }

    /// Check whether a request from `ip` should be allowed.
    /// Returns `true` if allowed, `false` if rate-limited or table saturated.
    pub(crate) fn check(&mut self, ip: IpAddr) -> bool {
        let now = Instant::now();
        if now.duration_since(self.last_sweep) >= self.window
            || self.clients.len() >= self.max_clients
        {
            self.sweep(now);
        }

        if let Some(entry) = self.clients.get_mut(&ip) {
            if now.duration_since(entry.0) >= self.window {
                *entry = (now, 1);
                true
            } else if entry.1 < self.max_requests {
                entry.1 += 1;
                true
            } else {
                false
            }
        } else if self.clients.len() >= self.max_clients {
            // Active table is full; fail closed to protect memory and keep
            // existing rate-limited entries enforced.
            false
        } else {
            self.clients.insert(ip, (now, 1));
            true
        }
    }

    #[cfg(test)]
    pub(crate) fn len(&self) -> usize {
        self.clients.len()
    }
}

/// Constant-time bearer token verification (hashes both values to fixed 32 bytes
/// so comparison time does not depend on token length). Rejects empty/whitespace expected tokens.
pub(crate) fn verify_bearer_token(header_value: &str, expected_token: &str) -> bool {
    if expected_token.trim().is_empty() {
        return false;
    }
    let Some(presented) = header_value.strip_prefix("Bearer ") else {
        return false;
    };
    let a = Sha256::digest(presented.as_bytes());
    let b = Sha256::digest(expected_token.as_bytes());
    subtle::ConstantTimeEq::ct_eq(a.as_slice(), b.as_slice()).into()
}

/// Validate HTTP `Host` header against the bound host to defend against DNS rebinding.
pub(crate) fn validate_host_request(request: &tiny_http::Request, bind_host: &str) -> bool {
    let mut hosts = request
        .headers()
        .iter()
        .filter(|h| h.field.as_str().as_str().eq_ignore_ascii_case("host"))
        .map(|h| h.value.as_str().trim());
    let Some(raw_host) = hosts.next() else {
        return true;
    };
    if hosts.next().is_some() {
        return false;
    }
    let parsed_host = if let Some(after) = raw_host.strip_prefix('[') {
        let Some((ipv6, tail)) = after.split_once(']') else {
            return false;
        };
        if !tail.is_empty() && !tail.starts_with(':') {
            return false;
        }
        ipv6
    } else if let Some((h, port)) = raw_host.rsplit_once(':') {
        if port.parse::<u16>().is_ok() {
            h
        } else {
            return false;
        }
    } else {
        raw_host
    };
    let bind_clean = bind_host
        .trim()
        .trim_start_matches('[')
        .trim_end_matches(']');
    if is_loopback_host(bind_clean) {
        return is_loopback_host(parsed_host);
    }
    if bind_clean == "0.0.0.0" || bind_clean == "::" {
        return !parsed_host.is_empty();
    }
    parsed_host.eq_ignore_ascii_case(bind_clean)
}

pub(crate) fn is_authorized_request(
    request: &tiny_http::Request,
    expected_token: Option<&str>,
) -> bool {
    let Some(expected) = expected_token else {
        return true;
    };
    let mut matched = None;
    for header in request.headers() {
        if header
            .field
            .as_str()
            .as_str()
            .eq_ignore_ascii_case("authorization")
        {
            if matched.is_some() {
                // Reject duplicate Authorization headers ambiguously presented.
                return false;
            }
            matched = Some(header.value.as_str());
        }
    }
    matched.is_some_and(|val| verify_bearer_token(val, expected))
}

/// Normalize an HTTP Origin string into `<scheme>://<host>[:<port>]`.
/// Rejects malformed origins, credentials, paths, queries, fragments, and non-http(s) schemes.
pub(crate) fn normalize_origin(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.eq_ignore_ascii_case("null") {
        return None;
    }
    let parsed = url::Url::parse(trimmed).ok()?;
    match parsed.scheme() {
        "http" | "https" => {}
        _ => return None,
    }
    if !parsed.username().is_empty()
        || parsed.password().is_some()
        || parsed.query().is_some()
        || parsed.fragment().is_some()
    {
        return None;
    }
    if parsed.path() != "/" && !parsed.path().is_empty() {
        return None;
    }
    let host = parsed.host_str()?.to_ascii_lowercase();
    match parsed.port() {
        Some(port) => Some(format!("{}://{}:{}", parsed.scheme(), host, port)),
        None => Some(format!("{}://{}", parsed.scheme(), host)),
    }
}

/// Validate an HTTP Origin header value against an explicit allowlist or loopback defaults.
/// Returns `true` if allowed (including when no `Origin` header is present).
pub(crate) fn is_origin_allowed(origin_header: Option<&str>, allowed_origins: &[String]) -> bool {
    let Some(raw) = origin_header else {
        return true;
    };
    let Some(normalized) = normalize_origin(raw) else {
        return false;
    };
    if !allowed_origins.is_empty() {
        return allowed_origins.iter().any(|allowed| allowed == &normalized);
    }
    // Default loopback-only policy when no explicit allowlist is configured.
    let Ok(parsed) = url::Url::parse(&normalized) else {
        return false;
    };
    match parsed.host() {
        Some(url::Host::Ipv4(ip)) => ip.is_loopback(),
        Some(url::Host::Ipv6(ip)) => ip.is_loopback(),
        Some(url::Host::Domain("localhost")) => true,
        _ => false,
    }
}

pub(crate) fn validate_origin_request(
    request: &tiny_http::Request,
    allowed_origins: &[String],
) -> bool {
    let mut origin = None;
    for header in request.headers() {
        if header
            .field
            .as_str()
            .as_str()
            .eq_ignore_ascii_case("origin")
        {
            if origin.is_some() {
                // Ambiguous duplicate Origin headers are rejected.
                return false;
            }
            origin = Some(header.value.as_str());
        }
    }
    is_origin_allowed(origin, allowed_origins)
}

pub(crate) fn normalize_allowed_origins(raw: &[String]) -> Result<Vec<String>, LitError> {
    let mut out = Vec::with_capacity(raw.len());
    for entry in raw {
        let normalized = normalize_origin(entry).ok_or_else(|| {
            LitError::with_code(
                ErrorCode::InvalidInput,
                "Invalid --allowed-origin value; expected http(s)://host[:port]",
            )
        })?;
        if !out.contains(&normalized) {
            out.push(normalized);
        }
    }
    Ok(out)
}

#[derive(Debug)]
pub(crate) enum BodyReadError {
    TooLarge,
    Invalid(String),
}

/// Read an HTTP request body strictly bounded to `max_bytes`, handling both
/// Content-Length and Transfer-Encoding: chunked without swallowing read errors.
pub(crate) fn read_bounded_body(
    request: &mut tiny_http::Request,
    max_bytes: usize,
) -> Result<String, BodyReadError> {
    if let Some(len) = request.body_length() {
        if len > max_bytes {
            return Err(BodyReadError::TooLarge);
        }
    }
    let cap = (max_bytes as u64).saturating_add(1);
    let mut buf = Vec::new();
    request
        .as_reader()
        .take(cap)
        .read_to_end(&mut buf)
        .map_err(|e| BodyReadError::Invalid(format!("Failed to read request body: {e}")))?;
    if buf.len() > max_bytes {
        return Err(BodyReadError::TooLarge);
    }
    String::from_utf8(buf)
        .map_err(|_| BodyReadError::Invalid("Request body must be valid UTF-8".to_string()))
}

/// Async-signal-safe shutdown flag driven by SIGINT/SIGTERM on Unix.
static SIGNAL_SHUTDOWN: AtomicBool = AtomicBool::new(false);

#[cfg(unix)]
extern "C" fn handle_shutdown_signal(_sig: libc::c_int) {
    SIGNAL_SHUTDOWN.store(true, Ordering::SeqCst);
}

pub(crate) fn install_shutdown_signal_handlers() {
    #[cfg(unix)]
    unsafe {
        libc::signal(
            libc::SIGTERM,
            handle_shutdown_signal as *const () as libc::sighandler_t,
        );
        libc::signal(
            libc::SIGINT,
            handle_shutdown_signal as *const () as libc::sighandler_t,
        );
    }
}

pub(crate) fn shutdown_signal_received() -> bool {
    SIGNAL_SHUTDOWN.load(Ordering::SeqCst)
}

/// Pinned repository directory and metadata identity to defeat symlink swaps.
#[derive(Debug, Clone)]
pub(crate) struct RepoEntry {
    pub(crate) root: PathBuf,
    pub(crate) meta: PathBuf,
    #[cfg(unix)]
    root_id: (u64, u64),
    #[cfg(unix)]
    meta_id: (u64, u64),
}

impl RepoEntry {
    pub(crate) fn verify_matches(&self) -> Result<(), LitError> {
        let current = inspect_repo_identity(&self.root)?;
        if current.root != self.root || current.meta != self.meta {
            return Err(LitError::with_code(
                ErrorCode::AuthFailed,
                "Authorized repository path changed unexpectedly",
            ));
        }
        #[cfg(unix)]
        if current.root_id != self.root_id || current.meta_id != self.meta_id {
            return Err(LitError::with_code(
                ErrorCode::AuthFailed,
                "Authorized repository directory identity changed unexpectedly",
            ));
        }
        Ok(())
    }
}

fn inspect_repo_identity(raw_path: &Path) -> Result<RepoEntry, LitError> {
    let root = std::fs::canonicalize(raw_path).map_err(|_| {
        LitError::repository_with_code(ErrorCode::RepoNotFound, "Repository path does not exist")
    })?;
    let meta_path = root.join(".lit");
    let meta_info = std::fs::symlink_metadata(&meta_path).map_err(|_| {
        LitError::repository_with_code(ErrorCode::RepoNotFound, "Not a Lit repository")
    })?;
    if meta_info.file_type().is_symlink() || !meta_info.is_dir() {
        return Err(LitError::with_code(
            ErrorCode::AuthFailed,
            "Repository metadata directory must not be a symlink",
        ));
    }
    let meta_canon = std::fs::canonicalize(&meta_path).map_err(|_| {
        LitError::repository_with_code(
            ErrorCode::RepoNotFound,
            "Repository metadata directory is unavailable",
        )
    })?;
    if meta_canon != meta_path {
        return Err(LitError::with_code(
            ErrorCode::AuthFailed,
            "Repository metadata directory resolves outside repository root",
        ));
    }
    #[cfg(unix)]
    let (root_id, meta_id) = {
        use std::os::unix::fs::MetadataExt;
        let root_info = std::fs::symlink_metadata(&root).map_err(|_| {
            LitError::repository_with_code(
                ErrorCode::RepoNotFound,
                "Repository root is unavailable",
            )
        })?;
        (
            (root_info.dev(), root_info.ino()),
            (meta_info.dev(), meta_info.ino()),
        )
    };
    let _ = RepoContext::at(&root)?;
    Ok(RepoEntry {
        root,
        meta: meta_canon,
        #[cfg(unix)]
        root_id,
        #[cfg(unix)]
        meta_id,
    })
}

/// Operator-configured allowlist mapping logical repository IDs to pinned canonical roots.
#[derive(Debug, Clone)]
pub(crate) struct RepoRegistry {
    repos: BTreeMap<String, RepoEntry>,
    default_name: Option<String>,
}

impl RepoRegistry {
    /// Construct a registry from `--repo name=/path` specs.
    /// If `specs` is empty, falls back to `fallback_root` (or CWD discovery).
    pub(crate) fn from_specs(
        specs: &[String],
        fallback_root: Option<PathBuf>,
    ) -> Result<Self, LitError> {
        let mut repos = BTreeMap::new();
        if specs.is_empty() {
            let root = match fallback_root {
                Some(r) => r,
                None => find_repo_root()
                    .map_err(|msg| LitError::repository_with_code(ErrorCode::RepoNotFound, msg))?,
            };
            let entry = inspect_repo_identity(&root)?;
            repos.insert("default".to_string(), entry);
            return Ok(Self {
                repos,
                default_name: Some("default".to_string()),
            });
        }

        for spec in specs {
            let Some((raw_name, raw_path)) = spec.split_once('=') else {
                return Err(LitError::with_code(
                    ErrorCode::InvalidInput,
                    "Invalid --repo specification; expected name=/path",
                ));
            };
            let name = raw_name.trim();
            if !is_valid_repo_id(name) {
                return Err(LitError::with_code(
                    ErrorCode::InvalidInput,
                    "Invalid repository ID in --repo; use ASCII letters, digits, '.', '_', or '-'",
                ));
            }
            if repos.contains_key(name) {
                return Err(LitError::with_code(
                    ErrorCode::InvalidInput,
                    "Duplicate repository ID in --repo allowlist",
                ));
            }
            let path = raw_path.trim();
            if path.is_empty() {
                return Err(LitError::with_code(
                    ErrorCode::InvalidInput,
                    "Repository path in --repo must not be empty",
                ));
            }
            let entry = inspect_repo_identity(Path::new(path))?;
            repos.insert(name.to_string(), entry);
        }

        let default_name = if repos.contains_key("default") {
            Some("default".to_string())
        } else if repos.len() == 1 {
            repos.keys().next().cloned()
        } else {
            None
        };

        Ok(Self {
            repos,
            default_name,
        })
    }

    /// Construct a registry allowing MCP servers to start outside a repository
    /// when `--repo` is not configured. Repo-scoped calls fail lazily with `REPO_NOT_FOUND`.
    pub(crate) fn from_specs_optional(specs: &[String]) -> Result<Self, LitError> {
        if !specs.is_empty() {
            return Self::from_specs(specs, None);
        }
        match find_repo_root() {
            Ok(root) => Self::from_specs(&[], Some(root)),
            Err(_) => Ok(Self {
                repos: BTreeMap::new(),
                default_name: None,
            }),
        }
    }

    pub(crate) fn list_names(&self) -> Vec<String> {
        self.repos.keys().cloned().collect()
    }

    pub(crate) fn all_roots(&self) -> Vec<PathBuf> {
        self.repos.values().map(|e| e.root.clone()).collect()
    }

    /// Resolve a logical repo ID (or default if omitted) into a verified `RepoContext`
    /// and its pinned `RepoEntry` identity.
    pub(crate) fn resolve_pinned(
        &self,
        requested: Option<&str>,
    ) -> Result<(String, RepoEntry, RepoContext), LitError> {
        if self.repos.is_empty() && requested.is_none() {
            return Err(LitError::repository_with_code(
                ErrorCode::RepoNotFound,
                "Not a Lit repository",
            ));
        }
        let name = match requested {
            Some(raw) => {
                let trimmed = raw.trim();
                if !is_valid_repo_id(trimmed) {
                    return Err(LitError::with_code(
                        ErrorCode::InvalidInput,
                        "Invalid repository identifier",
                    ));
                }
                trimmed
            }
            None => self.default_name.as_deref().ok_or_else(|| {
                LitError::with_code(
                    ErrorCode::InvalidInput,
                    "Multiple repositories are configured; specify a logical 'repo' identifier",
                )
            })?,
        };
        let Some(entry) = self.repos.get(name) else {
            return Err(LitError::with_code(
                ErrorCode::AuthFailed,
                "Repository is not authorized",
            ));
        };
        entry.verify_matches()?;
        let ctx = RepoContext::at(&entry.root)?;
        Ok((name.to_string(), entry.clone(), ctx))
    }

    /// Resolve a logical repo ID (or default if omitted) into a verified `RepoContext`.
    /// Rejects arbitrary filesystem paths, unconfigured IDs, and symlinked metadata swaps.
    pub(crate) fn resolve(
        &self,
        requested: Option<&str>,
    ) -> Result<(String, RepoContext), LitError> {
        let (name, _, ctx) = self.resolve_pinned(requested)?;
        Ok((name, ctx))
    }
}

pub(crate) fn is_valid_repo_id(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 64
        && !name.starts_with('.')
        && !name.contains("..")
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
}

/// Maximum time to wait for blocked workers to exit during graceful shutdown.
const SHUTDOWN_JOIN_TIMEOUT: Duration = Duration::from_secs(5);

/// Fixed-size worker pool backed by a bounded `sync_channel`.
/// Returns `Err(TrySendError::Full(item))` immediately when saturated so callers
/// can send HTTP 503 instead of dropping requests or growing memory unboundedly.
pub(crate) struct BoundedPool<T: Send + 'static> {
    sender: Option<mpsc::SyncSender<T>>,
    done_rx: Mutex<mpsc::Receiver<()>>,
    remaining: usize,
    workers: Vec<JoinHandle<()>>,
}

impl<T: Send + 'static> BoundedPool<T> {
    pub(crate) fn new<F>(name: &str, worker_count: usize, queue_capacity: usize, handler: F) -> Self
    where
        F: Fn(T) + Send + Sync + 'static,
    {
        let (tx, rx) = mpsc::sync_channel::<T>(queue_capacity);
        let (done_tx, done_rx) = mpsc::channel::<()>();
        let shared_rx = Arc::new(Mutex::new(rx));
        let handler = Arc::new(handler);
        let mut workers = Vec::with_capacity(worker_count);
        for idx in 0..worker_count {
            let rx = Arc::clone(&shared_rx);
            let handler = Arc::clone(&handler);
            let done = done_tx.clone();
            let thread_name = format!("{name}-{idx}");
            let handle = thread::Builder::new()
                .name(thread_name)
                .stack_size(8 * 1024 * 1024)
                .spawn(move || {
                    loop {
                        let item = {
                            let Ok(guard) = rx.lock() else {
                                break;
                            };
                            guard.recv()
                        };
                        match item {
                            Ok(task) => handler(task),
                            Err(_) => break,
                        }
                    }
                    let _ = done.send(());
                })
                .expect("Failed to spawn bounded pool worker");
            workers.push(handle);
        }
        drop(done_tx);
        Self {
            sender: Some(tx),
            done_rx: Mutex::new(done_rx),
            remaining: worker_count,
            workers,
        }
    }

    pub(crate) fn try_send(&self, item: T) -> Result<(), mpsc::TrySendError<T>> {
        match &self.sender {
            Some(tx) => tx.try_send(item),
            None => Err(mpsc::TrySendError::Disconnected(item)),
        }
    }

    pub(crate) fn shutdown(&mut self) {
        self.sender.take();
        let deadline = Instant::now() + SHUTDOWN_JOIN_TIMEOUT;
        if let Ok(rx) = self.done_rx.lock() {
            while self.remaining > 0 {
                let Some(wait) = deadline.checked_duration_since(Instant::now()) else {
                    break;
                };
                if rx.recv_timeout(wait).is_ok() {
                    self.remaining -= 1;
                } else {
                    break;
                }
            }
        }
        if self.remaining == 0 {
            for worker in self.workers.drain(..) {
                let _ = worker.join();
            }
        } else {
            self.workers.clear();
        }
    }
}

impl<T: Send + 'static> Drop for BoundedPool<T> {
    fn drop(&mut self) {
        self.shutdown();
    }
}

/// Resolve the `lit` executable path without mutating environment or relying on PATH.
fn resolve_lit_binary() -> Result<PathBuf, LitError> {
    if let Ok(current) = std::env::current_exe() {
        let fname = current
            .file_name()
            .and_then(|s| s.to_str())
            .unwrap_or_default();
        if fname == "lit" || fname == "lit.exe" {
            return Ok(current);
        }
        if let Some(dir) = current.parent() {
            let sibling = dir.join(if cfg!(windows) { "lit.exe" } else { "lit" });
            if sibling.is_file() {
                return Ok(sibling);
            }
            if let Some(parent) = dir.parent() {
                let parent_bin = parent.join(if cfg!(windows) { "lit.exe" } else { "lit" });
                if parent_bin.is_file() {
                    return Ok(parent_bin);
                }
            }
        }
        let in_cargo_deps = current
            .parent()
            .and_then(|p| p.file_name())
            .and_then(|s| s.to_str())
            == Some("deps");
        if !in_cargo_deps && current.is_file() {
            return Ok(current);
        }
    }
    if let Some(path) = std::env::var_os("CARGO_BIN_EXE_lit") {
        let candidate = PathBuf::from(path);
        if candidate.is_file() {
            return Ok(candidate);
        }
    }
    Err(LitError::structured(
        ErrorCode::GeneralError,
        "Unable to locate lit executable for isolated command execution",
        "resolve_lit_binary could not locate lit binary",
        false,
    ))
}

fn read_pipe_bounded<R: Read + Send + 'static>(
    pipe: R,
    limit: usize,
) -> JoinHandle<(Vec<u8>, bool)> {
    thread::spawn(move || {
        let mut reader = pipe.take((limit as u64).saturating_add(1));
        let mut buf = Vec::new();
        let _ = reader.read_to_end(&mut buf);
        let truncated = buf.len() > limit;
        if truncated {
            buf.truncate(limit);
        }
        (buf, truncated)
    })
}

/// Sanitize an error message before returning it over HTTP/MCP so configured
/// repository roots, absolute server paths, and secret tokens are never leaked.
pub(crate) fn sanitize_error_message(
    msg: &str,
    repo_root: Option<&Path>,
    secrets: &[&str],
) -> String {
    let mut sanitized = msg.to_string();
    for secret in secrets {
        if !secret.is_empty() {
            sanitized = sanitized.replace(secret, "[REDACTED]");
        }
    }
    if let Some(root) = repo_root {
        let root_str = root.to_string_lossy();
        if !root_str.is_empty() {
            sanitized = sanitized.replace(root_str.as_ref(), "<repo>");
        }
    }
    sanitized
}

fn map_error_code(code: &str) -> ErrorCode {
    match code {
        "REPO_NOT_FOUND" => ErrorCode::RepoNotFound,
        "REPO_CORRUPT" => ErrorCode::RepoCorrupt,
        "REF_NOT_FOUND" => ErrorCode::RefNotFound,
        "REF_CONFLICT" => ErrorCode::RefConflict,
        "MERGE_CONFLICT" => ErrorCode::MergeConflict,
        "INDEX_LOCKED" => ErrorCode::IndexLocked,
        "AUTH_FAILED" => ErrorCode::AuthFailed,
        "TRANSPORT_DENIED" => ErrorCode::TransportDenied,
        "SANDBOX_UNAVAILABLE" => ErrorCode::SandboxUnavailable,
        "CRYPTO_ERROR" => ErrorCode::CryptoError,
        "OBJECT_NOT_FOUND" => ErrorCode::ObjectNotFound,
        "INVALID_INPUT" => ErrorCode::InvalidInput,
        "NOT_IMPLEMENTED" => ErrorCode::NotImplemented,
        "IO_ERROR" => ErrorCode::IoError,
        "CONFIG_ERROR" => ErrorCode::ConfigError,
        _ => ErrorCode::GeneralError,
    }
}

/// Recursively redact configured repo roots, `$HOME`, and secret values from JSON strings.
pub(crate) fn sanitize_json_value(
    value: &mut serde_json::Value,
    roots: &[PathBuf],
    secrets: &[&str],
) {
    let home = dirs::home_dir();
    sanitize_json_inner(value, roots, home.as_deref(), secrets);
}

fn sanitize_json_inner(
    value: &mut serde_json::Value,
    roots: &[PathBuf],
    home: Option<&Path>,
    secrets: &[&str],
) {
    match value {
        serde_json::Value::String(s) => {
            let mut next = s.clone();
            for secret in secrets {
                if !secret.is_empty() {
                    next = next.replace(secret, "[REDACTED]");
                }
            }
            for root in roots {
                let rs = root.to_string_lossy();
                if !rs.is_empty() {
                    next = next.replace(rs.as_ref(), "<repo>");
                }
            }
            if let Some(h) = home {
                let hs = h.to_string_lossy();
                if !hs.is_empty() {
                    next = next.replace(hs.as_ref(), "<home>");
                }
            }
            *s = next;
        }
        serde_json::Value::Array(items) => {
            for item in items {
                sanitize_json_inner(item, roots, home, secrets);
            }
        }
        serde_json::Value::Object(map) => {
            for v in map.values_mut() {
                sanitize_json_inner(v, roots, home, secrets);
            }
        }
        _ => {}
    }
}

/// Safe environment variables propagated to isolated `lit` child processes.
/// Deliberately excludes `LIT_TOKEN`, `LIT_API_TOKEN`, `LIT_MCP_TOKEN`,
/// `LIT_PASSPHRASE`, `LIT_PASSPHRASE_FILE`, `SSH_AUTH_SOCK`, and cloud/git tokens.
const CHILD_ENV_ALLOWLIST: &[&str] = &[
    "PATH",
    "HOME",
    "TMPDIR",
    "TEMP",
    "TMP",
    "USER",
    "LOGNAME",
    "LANG",
    "LC_ALL",
    "LC_CTYPE",
    "XDG_CONFIG_HOME",
    "XDG_DATA_HOME",
    "XDG_CACHE_HOME",
    "CARGO_BIN_EXE_lit",
];

/// Parse a query parameter strictly, rejecting duplicate occurrences.
pub(crate) fn parse_unique_query_param(url: &str, key: &str) -> Result<Option<String>, LitError> {
    let Some(query) = url.split_once('?').map(|(_, q)| q) else {
        return Ok(None);
    };
    let mut found: Option<String> = None;
    for pair in query.split('&') {
        if let Some((k, v)) = pair.split_once('=') {
            if k == key {
                if found.is_some() {
                    return Err(LitError::with_code(
                        ErrorCode::InvalidInput,
                        format!("Duplicate '{key}' query parameter"),
                    ));
                }
                found = Some(v.to_string());
            }
        } else if pair == key {
            if found.is_some() {
                return Err(LitError::with_code(
                    ErrorCode::InvalidInput,
                    format!("Duplicate '{key}' query parameter"),
                ));
            }
            found = Some(String::new());
        }
    }
    Ok(found)
}

/// Centralized repository selector validation rejecting non-string values
/// and conflicting selectors across arguments, headers, and query parameters.
pub(crate) fn resolve_repo_selector(
    arg_value: Option<&serde_json::Value>,
    header_repo: Option<&str>,
    query_repo: Option<&str>,
) -> Result<Option<String>, LitError> {
    let arg_repo = match arg_value {
        None => None,
        Some(serde_json::Value::String(s)) => Some(s.trim()),
        Some(_) => {
            return Err(LitError::with_code(
                ErrorCode::InvalidInput,
                "Repository selector 'repo' must be a string",
            ))
        }
    };
    let mut chosen: Option<&str> = None;
    for candidate in [arg_repo, header_repo, query_repo].into_iter().flatten() {
        if let Some(prev) = chosen {
            if prev != candidate {
                return Err(LitError::with_code(
                    ErrorCode::InvalidInput,
                    "Conflicting repository selectors",
                ));
            }
        } else {
            chosen = Some(candidate);
        }
    }
    Ok(chosen.map(str::to_owned))
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn run_cli_json_in_with_cancel(
    ctx: &RepoContext,
    pinned: &RepoEntry,
    args: &[String],
    stdin_bytes: Option<&[u8]>,
    timeout: Duration,
    secrets: &[&str],
    extra_roots: &[PathBuf],
    cancel: Option<&AtomicBool>,
) -> Result<String, LitError> {
    if cancel.is_some_and(|c| c.load(Ordering::SeqCst)) || shutdown_signal_received() {
        return Err(LitError::with_code(
            ErrorCode::GeneralError,
            "Server shutting down",
        ));
    }
    // Re-verify repository and metadata directory identity against the original pinned RepoEntry.
    pinned.verify_matches()?;
    let binary = resolve_lit_binary()?;
    let mut cmd = Command::new(binary);
    cmd.env_clear();
    for var in CHILD_ENV_ALLOWLIST {
        if let Some(val) = std::env::var_os(var) {
            cmd.env(var, val);
        }
    }
    cmd.env("LIT_AUTO_SIGN", "0");
    if crate::network::airgap::AirgapConfig::is_airgap_mode() || ctx.policy.airgap_enabled {
        cmd.arg("--airgapped");
    }
    cmd.arg("--json")
        .args(args)
        .current_dir(&pinned.root)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());

    if stdin_bytes.is_some() {
        cmd.stdin(Stdio::piped());
    } else {
        cmd.stdin(Stdio::null());
    }

    let mut child = cmd.spawn().map_err(|e| {
        LitError::structured(
            ErrorCode::IoError,
            "Failed to start isolated repository command",
            format!("spawn lit failed: {e}"),
            false,
        )
    })?;

    if let Some(bytes) = stdin_bytes {
        if let Some(mut stdin) = child.stdin.take() {
            let payload = bytes.to_vec();
            thread::spawn(move || {
                let _ = stdin.write_all(&payload);
            });
        }
    }

    let stdout_handle = child
        .stdout
        .take()
        .map(|s| read_pipe_bounded(s, MAX_SUBPROCESS_OUTPUT));
    let stderr_handle = child
        .stderr
        .take()
        .map(|s| read_pipe_bounded(s, MAX_SUBPROCESS_OUTPUT));

    let deadline = Instant::now() + timeout;
    let status = loop {
        match child.try_wait() {
            Ok(Some(status)) => break status,
            Ok(None) => {
                if cancel.is_some_and(|c| c.load(Ordering::SeqCst)) || shutdown_signal_received() {
                    let _ = child.kill();
                    let _ = child.wait();
                    return Err(LitError::structured(
                        ErrorCode::GeneralError,
                        "Command cancelled during server shutdown",
                        "Subprocess killed due to shutdown",
                        true,
                    ));
                }
                if Instant::now() >= deadline {
                    let _ = child.kill();
                    let _ = child.wait();
                    return Err(LitError::structured(
                        ErrorCode::GeneralError,
                        "Command timed out",
                        "Subprocess exceeded configured timeout",
                        true,
                    ));
                }
                thread::sleep(Duration::from_millis(10));
            }
            Err(e) => {
                let _ = child.kill();
                let _ = child.wait();
                return Err(LitError::structured(
                    ErrorCode::IoError,
                    "Failed waiting for command execution",
                    format!("try_wait failed: {e}"),
                    false,
                ));
            }
        }
    };

    let (stdout_bytes, stdout_truncated) = stdout_handle
        .and_then(|h| h.join().ok())
        .unwrap_or_default();
    let (stderr_bytes, _) = stderr_handle
        .and_then(|h| h.join().ok())
        .unwrap_or_default();

    if stdout_truncated {
        return Err(LitError::structured(
            ErrorCode::GeneralError,
            "Command output exceeded maximum allowed size",
            "subprocess stdout exceeded MAX_SUBPROCESS_OUTPUT",
            false,
        ));
    }

    let mut roots = vec![ctx.root.clone()];
    for r in extra_roots {
        if !roots.contains(r) {
            roots.push(r.clone());
        }
    }

    if status.success() {
        let out = String::from_utf8(stdout_bytes).map_err(|_| {
            LitError::structured(
                ErrorCode::GeneralError,
                "Command produced non-UTF-8 output",
                "subprocess stdout was invalid UTF-8",
                false,
            )
        })?;
        let trimmed = out.trim();
        if let Ok(mut parsed) = serde_json::from_str::<serde_json::Value>(trimmed) {
            sanitize_json_value(&mut parsed, &roots, secrets);
            return Ok(serde_json::to_string(&parsed).unwrap_or_else(|_| trimmed.to_string()));
        }
        let mut s = serde_json::Value::String(trimmed.to_string());
        sanitize_json_value(&mut s, &roots, secrets);
        return Ok(s.as_str().unwrap_or_default().to_string());
    }

    // Some commands (e.g. `batch --fail-on-error`, `audit verify`) emit structured JSON on stdout even with exit code 1.
    let stdout_text = String::from_utf8_lossy(&stdout_bytes);
    let stdout_trimmed = stdout_text.trim();
    if stdout_trimmed.starts_with('{') {
        if let Ok(mut parsed) = serde_json::from_str::<serde_json::Value>(stdout_trimmed) {
            sanitize_json_value(&mut parsed, &roots, secrets);
            return Ok(serde_json::to_string(&parsed).unwrap_or_else(|_| "{}".to_string()));
        }
    }

    let stderr_text = String::from_utf8_lossy(&stderr_bytes);
    if let Ok(val) = serde_json::from_str::<serde_json::Value>(stderr_text.trim()) {
        if let Some(err) = val.get("error") {
            let code_str = err
                .get("code")
                .and_then(|v| v.as_str())
                .unwrap_or("GENERAL_ERROR");
            let raw_msg = err
                .get("message")
                .and_then(|v| v.as_str())
                .unwrap_or("Command failed");
            let mut msg_val = serde_json::Value::String(raw_msg.to_string());
            sanitize_json_value(&mut msg_val, &roots, secrets);
            let safe_msg = msg_val.as_str().unwrap_or("Command failed").to_string();
            return Err(LitError::structured(
                map_error_code(code_str),
                safe_msg,
                stderr_text.trim().to_string(),
                false,
            ));
        }
    }

    // Never return arbitrary raw subprocess stderr to clients; log server-side only.
    let fallback = stderr_text.trim();
    if !fallback.is_empty() {
        eprintln!("Isolated command stderr ({status}): {fallback}");
    }
    Err(LitError::structured(
        ErrorCode::GeneralError,
        "Command failed",
        format!("subprocess exited with {status}"),
        false,
    ))
}

/// Run a `lit --json ...` command in `ctx` and unwrap the flattened `CommandOutput`
/// envelope (`status` and `command`) so MCP tools preserve exact response shape.
#[allow(clippy::too_many_arguments)]
pub(crate) fn run_cli_data_in(
    ctx: &RepoContext,
    pinned: &RepoEntry,
    args: &[String],
    stdin_bytes: Option<&[u8]>,
    timeout: Duration,
    secrets: &[&str],
    extra_roots: &[PathBuf],
    cancel: Option<&AtomicBool>,
) -> Result<serde_json::Value, LitError> {
    let raw = run_cli_json_in_with_cancel(
        ctx,
        pinned,
        args,
        stdin_bytes,
        timeout,
        secrets,
        extra_roots,
        cancel,
    )?;
    let mut parsed: serde_json::Value = serde_json::from_str(&raw).map_err(|_| {
        LitError::structured(
            ErrorCode::GeneralError,
            "Command returned invalid JSON output",
            raw.clone(),
            false,
        )
    })?;
    if let Some(obj) = parsed.as_object_mut() {
        if obj.get("status").and_then(|v| v.as_str()) == Some("ok") && obj.contains_key("command") {
            obj.remove("status");
            obj.remove("command");
        }
    }
    Ok(parsed)
}

fn is_loopback_host(host: &str) -> bool {
    let clean = host.trim().trim_start_matches('[').trim_end_matches(']');
    if clean.eq_ignore_ascii_case("localhost") {
        return true;
    }
    clean.parse::<IpAddr>().is_ok_and(|ip| ip.is_loopback())
}

fn validate_bind_host(host: &str, token: Option<&str>) -> Result<String, LitError> {
    let trimmed = host.trim();
    if trimmed.is_empty() {
        return Err(LitError::with_code(
            ErrorCode::InvalidInput,
            "Bind host must not be empty",
        ));
    }
    if let Some(t) = token {
        if t.trim().is_empty() {
            return Err(LitError::with_code(
                ErrorCode::InvalidInput,
                "Bearer token must not be empty or whitespace",
            ));
        }
    }
    if !is_loopback_host(trimmed) && token.is_none() {
        return Err(LitError::with_code(
            ErrorCode::AuthFailed,
            "Refusing to bind non-loopback address without bearer token authentication",
        ));
    }
    Ok(trimmed.to_string())
}

pub fn execute(port: u16, token: Option<String>) -> Result<ServeResponse, LitError> {
    let repo_root = find_repo_root()?;
    execute_at(port, token, repo_root)
}

pub fn execute_with_options(
    port: u16,
    host: &str,
    token: Option<String>,
    repos: Vec<String>,
) -> Result<ServeResponse, LitError> {
    let host = validate_bind_host(host, token.as_deref())?;
    let registry = RepoRegistry::from_specs(&repos, None)?;
    run_http_server(
        port,
        &host,
        token,
        registry,
        Arc::new(AtomicBool::new(false)),
    )
}

/// Like `execute`, but takes an explicit repo root instead of searching
/// from the current directory. Useful for tests that cannot rely on cwd.
pub fn execute_at(
    port: u16,
    token: Option<String>,
    repo_root: PathBuf,
) -> Result<ServeResponse, LitError> {
    let registry = RepoRegistry::from_specs(&[], Some(repo_root))?;
    run_http_server(
        port,
        "127.0.0.1",
        token,
        registry,
        Arc::new(AtomicBool::new(false)),
    )
}

fn run_http_server(
    port: u16,
    host: &str,
    token: Option<String>,
    registry: RepoRegistry,
    shutdown: Arc<AtomicBool>,
) -> Result<ServeResponse, LitError> {
    let bind_addr = if host.contains(':') && !host.starts_with('[') {
        format!("[{host}]:{port}")
    } else {
        format!("{host}:{port}")
    };
    let server = Arc::new(
        Server::http(&bind_addr)
            .map_err(|e| format!("Failed to start server on {}: {}", bind_addr, e))?,
    );

    eprintln!(
        "Lit API server listening on http://{}",
        server.server_addr()
    );
    eprintln!(
        "Authorized repositories: {}",
        registry.list_names().join(", ")
    );
    if token.is_some() {
        eprintln!("Authentication: Bearer token required");
    }
    eprintln!("Press Ctrl+C to stop");

    serve_loop(server, host, token, registry, shutdown)
}

fn serve_loop(
    server: Arc<Server>,
    bind_host: &str,
    token: Option<String>,
    registry: RepoRegistry,
    shutdown: Arc<AtomicBool>,
) -> Result<ServeResponse, LitError> {
    install_shutdown_signal_handlers();
    let rate_limiter = Arc::new(Mutex::new(RateLimiter::new()));
    let token = Arc::new(token);
    let registry = Arc::new(registry);
    let pool = {
        let token = Arc::clone(&token);
        let registry = Arc::clone(&registry);
        BoundedPool::new(
            "lit-rest",
            SERVE_HTTP_WORKERS,
            SERVE_HTTP_QUEUE,
            move |request: tiny_http::Request| {
                handle_http_request(request, token.as_deref(), &registry);
            },
        )
    };

    loop {
        if shutdown.load(Ordering::SeqCst) || shutdown_signal_received() {
            break;
        }
        let request = match server.recv_timeout(Duration::from_millis(200)) {
            Ok(Some(req)) => req,
            Ok(None) => continue,
            Err(_) => break,
        };
        if shutdown.load(Ordering::SeqCst) || shutdown_signal_received() {
            let resp = Response::from_string(
                r#"{"status":"error","error":{"code":"SHUTTING_DOWN","message":"Server shutting down"}}"#,
            )
            .with_status_code(StatusCode(503))
            .with_header(json_content_type());
            let _ = request.respond(resp);
            break;
        }
        // Rate limiting
        if let Some(ip) = request.remote_addr().map(|a| a.ip()) {
            let allowed = rate_limiter.lock().is_ok_and(|mut rl| rl.check(ip));
            if !allowed {
                let body = r#"{"status":"error","error":{"code":"RATE_LIMITED","message":"Rate limit exceeded"}}"#;
                let resp = Response::from_string(body)
                    .with_status_code(StatusCode(429))
                    .with_header(json_content_type());
                let _ = request.respond(resp);
                continue;
            }
        }

        // Reject unexpected Host headers (DNS rebinding protection).
        if !validate_host_request(&request, bind_host) {
            let body = r#"{"status":"error","error":{"code":"AUTH_FAILED","message":"Host header not allowed"}}"#;
            let resp = Response::from_string(body)
                .with_status_code(StatusCode(403))
                .with_header(json_content_type());
            let _ = request.respond(resp);
            continue;
        }

        // Reject cross-site browser requests when an Origin header is present.
        if !validate_origin_request(&request, &[]) {
            let body = r#"{"status":"error","error":{"code":"AUTH_FAILED","message":"Origin not allowed"}}"#;
            let resp = Response::from_string(body)
                .with_status_code(StatusCode(403))
                .with_header(json_content_type());
            let _ = request.respond(resp);
            continue;
        }

        // Authenticate if token is set (constant-time SHA-256 compare)
        if !is_authorized_request(&request, token.as_deref()) {
            let body =
                r#"{"status":"error","error":{"code":"AUTH_FAILED","message":"Unauthorized"}}"#;
            let resp = Response::from_string(body)
                .with_status_code(StatusCode(401))
                .with_header(json_content_type());
            let _ = request.respond(resp);
            continue;
        }

        if let Err(err) = pool.try_send(request) {
            let req = match err {
                mpsc::TrySendError::Full(r) | mpsc::TrySendError::Disconnected(r) => r,
            };
            let body = r#"{"status":"error","error":{"code":"SERVER_BUSY","message":"Server worker pool saturated"}}"#;
            let resp = Response::from_string(body)
                .with_status_code(StatusCode(503))
                .with_header(json_content_type())
                .with_header(Header::from_bytes("Retry-After", "1").unwrap());
            let _ = req.respond(resp);
        }
    }

    drop(pool);
    Ok(ServeResponse {
        message: "Server stopped".to_string(),
    })
}

fn handle_http_request(
    mut request: tiny_http::Request,
    token: Option<&str>,
    registry: &RepoRegistry,
) {
    let method = request.method().clone();
    let url = request.url().to_string();
    let mut repo_headers = request
        .headers()
        .iter()
        .filter(|h| h.field.as_str().as_str().eq_ignore_ascii_case("x-lit-repo"))
        .map(|h| h.value.as_str().trim().to_string());
    let repo_header = repo_headers.next();
    if repo_headers.next().is_some() {
        let resp = Response::from_string(
            r#"{"status":"error","error":{"code":"INVALID_INPUT","message":"Duplicate X-Lit-Repo header"}}"#,
        )
        .with_status_code(StatusCode(400))
        .with_header(json_content_type());
        let _ = request.respond(resp);
        return;
    }

    let query_repo = match parse_unique_query_param(&url, "repo") {
        Ok(q) => q,
        Err(e) => {
            let body = serde_json::json!({
                "status": "error",
                "error": {"code": e.error_code(), "message": e.user_message()}
            })
            .to_string();
            let resp = Response::from_string(body)
                .with_status_code(StatusCode(400))
                .with_header(json_content_type());
            let _ = request.respond(resp);
            return;
        }
    };
    let effective_repo =
        match resolve_repo_selector(None, repo_header.as_deref(), query_repo.as_deref()) {
            Ok(r) => r,
            Err(e) => {
                let body = serde_json::json!({
                    "status": "error",
                    "error": {"code": e.error_code(), "message": e.user_message()}
                })
                .to_string();
                let resp = Response::from_string(body)
                    .with_status_code(StatusCode(400))
                    .with_header(json_content_type());
                let _ = request.respond(resp);
                return;
            }
        };

    let body_str = match read_bounded_body(&mut request, MAX_BODY_SIZE) {
        Ok(body) => body,
        Err(BodyReadError::TooLarge) => {
            let body = r#"{"status":"error","error":{"code":"INVALID_INPUT","message":"Request body too large"}}"#;
            let resp = Response::from_string(body)
                .with_status_code(StatusCode(413))
                .with_header(json_content_type());
            let _ = request.respond(resp);
            return;
        }
        Err(BodyReadError::Invalid(msg)) => {
            let body = serde_json::json!({
                "status": "error",
                "error": {"code": "INVALID_INPUT", "message": msg}
            })
            .to_string();
            let resp = Response::from_string(body)
                .with_status_code(StatusCode(400))
                .with_header(json_content_type());
            let _ = request.respond(resp);
            return;
        }
    };

    let secrets: Vec<&str> = token.into_iter().collect();
    crate::crypto::encryption::clear_dek_cache();
    let result = route_registry_request(
        method,
        &url,
        &body_str,
        effective_repo.as_deref(),
        registry,
        &secrets,
    );

    match result {
        Ok((status, body)) => {
            let resp = Response::from_string(body)
                .with_status_code(StatusCode(status))
                .with_header(json_content_type());
            let _ = request.respond(resp);
        }
        Err(e) => {
            eprintln!("API error: {}", e.internal_message());
            let status = error_http_status(&e);
            let mut safe_msg = sanitize_error_message(&e.user_message(), None, &secrets);
            for root in registry.all_roots() {
                safe_msg = sanitize_error_message(&safe_msg, Some(&root), &[]);
            }
            let body = serde_json::json!({
                "status": "error",
                "error": {
                    "code": e.error_code(),
                    "message": safe_msg,
                    "suggestions": e.suggestions()
                }
            })
            .to_string();
            let resp = Response::from_string(body)
                .with_status_code(StatusCode(status))
                .with_header(json_content_type());
            let _ = request.respond(resp);
        }
    }
}

fn error_http_status(e: &LitError) -> u16 {
    match e.error_code() {
        "AUTH_FAILED" => 403,
        "INVALID_INPUT" => 400,
        "REPO_NOT_FOUND" | "REF_NOT_FOUND" | "OBJECT_NOT_FOUND" => 404,
        "REF_CONFLICT" | "MERGE_CONFLICT" | "INDEX_LOCKED" => 409,
        _ => 500,
    }
}

/// Execute the server in stdio pipe mode.
/// Reads newline-delimited JSON requests from stdin, routes them through
/// `route_transport_only`, and writes JSON responses to stdout. Used by SSH transport.
pub fn execute_stdio() -> Result<ServeResponse, LitError> {
    let repo_root = find_repo_root()?;
    let stdin = std::io::stdin();
    let stdout = std::io::stdout();
    let mut reader = std::io::BufReader::new(stdin.lock());
    let mut writer = stdout.lock();

    loop {
        let line = match super::transport_server::read_bounded_line(
            &mut reader,
            super::transport_server::MAX_DAEMON_LINE_BYTES,
        ) {
            Ok(Some(l)) => l,
            Ok(None) => break,
            Err(e) if e.kind() == std::io::ErrorKind::InvalidData => {
                let err_body = serde_json::json!({
                    "status": "error",
                    "error": {"code": "PAYLOAD_TOO_LARGE", "message": "Request frame too large"}
                })
                .to_string();
                let resp = serde_json::json!({"status": 413, "body": err_body});
                let _ = writeln!(writer, "{resp}");
                let _ = writer.flush();
                break;
            }
            Err(_) => break,
        };
        let line = line.trim();
        if line.is_empty() {
            continue;
        }

        let req: serde_json::Value = match serde_json::from_str(line) {
            Ok(v) => v,
            Err(e) => {
                let resp =
                    serde_json::json!({"status": 400, "body": format!("Invalid JSON: {}", e)});
                let _ = writeln!(writer, "{}", resp);
                let _ = writer.flush();
                continue;
            }
        };

        let method_str = req.get("method").and_then(|v| v.as_str()).unwrap_or("GET");
        let path = req.get("path").and_then(|v| v.as_str()).unwrap_or("/");
        let body = req.get("body").and_then(|v| v.as_str()).unwrap_or("");

        let method = match method_str.to_ascii_uppercase().as_str() {
            "GET" => Method::Get,
            "POST" => Method::Post,
            "PUT" => Method::Put,
            "DELETE" => Method::Delete,
            _ => {
                let err_body = serde_json::json!({
                    "status": "error",
                    "error": {"code": "INVALID_INPUT", "message": "Unsupported method"}
                })
                .to_string();
                let resp = serde_json::json!({"status": 405, "body": err_body});
                let _ = writeln!(writer, "{resp}");
                let _ = writer.flush();
                continue;
            }
        };

        crate::crypto::encryption::clear_dek_cache();
        let (status, response_body) = match route_transport_only(method, path, body, &repo_root) {
            Ok((s, b)) => (s, b),
            Err(e) => {
                eprintln!("Stdio API error: {}", e.internal_message());
                let code = e.error_code();
                let status = error_http_status(&e);
                let err_body = serde_json::json!({
                    "status": "error",
                    "error": {"code": code, "message": e.user_message()}
                })
                .to_string();
                (status, err_body)
            }
        };

        let resp = serde_json::json!({"status": status, "body": response_body});
        if writeln!(writer, "{}", resp).is_err() || writer.flush().is_err() {
            break;
        }
    }

    Ok(ServeResponse {
        message: "Stdio server stopped".to_string(),
    })
}

pub(crate) fn json_content_type() -> Header {
    Header::from_bytes("Content-Type", "application/json").unwrap()
}

fn route_transport_only(
    method: Method,
    url: &str,
    body: &str,
    repo_root: &Path,
) -> Result<(u16, String), LitError> {
    if let Some(res) =
        super::transport_server::route_transport_request(method, url, body, repo_root)
    {
        return res;
    }
    Ok((
        404,
        r#"{"status":"error","error":{"message":"Transport endpoint not found"}}"#.to_string(),
    ))
}

fn parse_json_payload(body: &str) -> Result<serde_json::Value, LitError> {
    serde_json::from_str(body)
        .map_err(|_| LitError::with_code(ErrorCode::InvalidInput, "Invalid JSON request body"))
}

fn route_registry_request(
    method: Method,
    url: &str,
    body: &str,
    requested_repo: Option<&str>,
    registry: &RepoRegistry,
    secrets: &[&str],
) -> Result<(u16, String), LitError> {
    let path = url.split('?').next().unwrap_or(url);

    // Repo-independent discovery endpoints
    match (&method, path) {
        (Method::Get, "/api/v1") | (Method::Get, "/api/v1/") => {
            let info = serde_json::json!({
                "name": "lit",
                "version": env!("CARGO_PKG_VERSION"),
                "api_version": "v1",
                "repos": registry.list_names(),
                "endpoints": [
                    "GET  /api/v1/repos",
                    "GET  /api/v1/status",
                    "GET  /api/v1/log?count=N",
                    "GET  /api/v1/branches",
                    "GET  /api/v1/diff?staged=bool&stat=bool&word_diff=bool",
                    "GET  /api/v1/show/:ref",
                    "GET  /api/v1/tags",
                    "GET  /api/v1/remotes",
                    "GET  /api/v1/config",
                    "GET  /api/v1/search?q=query&messages=bool",
                    "GET  /api/v1/verify",
                    "GET  /api/v1/ontology",
                    "POST /api/v1/add",
                    "POST /api/v1/commit",
                    "POST /api/v1/snapshot",
                    "POST /api/v1/checkout",
                    "POST /api/v1/merge",
                    "POST /api/v1/branch",
                ]
            });
            return Ok((200, serde_json::to_string_pretty(&info).unwrap()));
        }
        (Method::Get, "/api/v1/repos") => {
            return Ok((
                200,
                serde_json::json!({ "repos": registry.list_names() }).to_string(),
            ));
        }
        (Method::Get, "/api/v1/ontology") => {
            let resp = crate::ontology::get_ontology();
            return Ok((200, serde_json::to_string_pretty(&resp).unwrap()));
        }
        _ => {}
    }

    // Resolve authorized repository strictly from RepoRegistry (never from CWD or raw path).
    let (_, pinned, ctx) = registry.resolve_pinned(requested_repo)?;
    let all_roots = registry.all_roots();

    // Native transport endpoints scoped to the resolved authorized repo.
    if let Some(res) =
        super::transport_server::route_transport_request(method.clone(), url, body, &ctx.root)
    {
        return res;
    }

    route_with_context(method, url, path, body, &ctx, &pinned, &all_roots, secrets)
}

#[allow(clippy::too_many_arguments)]
fn route_with_context(
    method: Method,
    url: &str,
    path: &str,
    body: &str,
    ctx: &RepoContext,
    pinned: &RepoEntry,
    all_roots: &[PathBuf],
    secrets: &[&str],
) -> Result<(u16, String), LitError> {
    let run_rest = |args: &[String]| {
        run_cli_json_in_with_cancel(
            ctx,
            pinned,
            args,
            None,
            DEFAULT_COMMAND_TIMEOUT,
            secrets,
            all_roots,
            None,
        )
    };
    match (method, path) {
        // Direct CWD-free in-process fast paths
        (Method::Get, "/api/v1/status") => {
            let resp = commands::status::execute_in(ctx)?;
            Ok((200, resp.to_json_output()))
        }

        (Method::Post, "/api/v1/add") => {
            let payload = parse_json_payload(body)?;
            let files: Vec<String> = payload
                .get("files")
                .and_then(|v| serde_json::from_value(v.clone()).ok())
                .unwrap_or_default();
            if files.is_empty() {
                return Ok((
                    400,
                    r#"{"status":"error","error":{"code":"INVALID_INPUT","message":"Missing 'files' array"}}"#
                        .to_string(),
                ));
            }
            for f in &files {
                ctx.resolve_path(f)?;
            }
            let resp = commands::add::execute_in_regular_only(ctx, files)?;
            Ok((200, resp.to_json_output()))
        }

        (Method::Post, "/api/v1/commit") => {
            let payload = parse_json_payload(body)?;
            let message = payload
                .get("message")
                .and_then(|v| v.as_str())
                .ok_or_else(|| {
                    LitError::with_code(ErrorCode::InvalidInput, "Missing 'message' field")
                })?
                .to_string();
            let author = payload
                .get("author")
                .and_then(|v| v.as_str())
                .map(str::to_owned);
            let resp = commands::commit::execute_in(ctx, message, author)?;
            Ok((200, resp.to_json_output()))
        }

        // CWD-free isolated subprocess paths (zero process-global CWD reliance or races)
        (Method::Get, "/api/v1/log") => {
            let count = parse_query_param(url, "count")
                .and_then(|s| s.parse::<usize>().ok())
                .unwrap_or(10);
            let oneline = parse_query_param(url, "oneline")
                .map(|s| s == "true")
                .unwrap_or(false);
            let mut args = vec!["log".to_string(), "--count".to_string(), count.to_string()];
            if oneline {
                args.push("--oneline".to_string());
            }
            let out = run_rest(&args)?;
            Ok((200, out))
        }

        (Method::Get, "/api/v1/branches") => {
            let args = vec!["branch".to_string(), "--all".to_string()];
            let out = run_rest(&args)?;
            Ok((200, out))
        }

        (Method::Get, "/api/v1/diff") => {
            let staged = parse_query_param(url, "staged")
                .map(|s| s == "true")
                .unwrap_or(false);
            let stat = parse_query_param(url, "stat")
                .map(|s| s == "true")
                .unwrap_or(false);
            let word_diff = parse_query_param(url, "word_diff")
                .map(|s| s == "true")
                .unwrap_or(false);
            let mut args = vec!["diff".to_string()];
            if staged {
                args.push("--staged".to_string());
            }
            if stat {
                args.push("--stat".to_string());
            }
            if word_diff {
                args.push("--word-diff".to_string());
            }
            let out = run_rest(&args)?;
            Ok((200, out))
        }

        (Method::Get, p) if p.starts_with("/api/v1/show/") => {
            let object = &p["/api/v1/show/".len()..];
            if object.is_empty() {
                return Ok((
                    400,
                    r#"{"status":"error","error":{"code":"INVALID_INPUT","message":"Missing object ref"}}"#
                        .to_string(),
                ));
            }
            if !is_valid_ref(object) {
                return Ok((
                    400,
                    r#"{"status":"error","error":{"code":"INVALID_INPUT","message":"Invalid object ref"}}"#
                        .to_string(),
                ));
            }
            let args = vec!["show".to_string(), "--".to_string(), object.to_string()];
            let out = run_rest(&args)?;
            Ok((200, out))
        }

        (Method::Get, "/api/v1/tags") => {
            let args = vec!["tag".to_string(), "--list".to_string()];
            let out = run_rest(&args)?;
            Ok((200, out))
        }

        (Method::Get, "/api/v1/remotes") => {
            let args = vec![
                "remote".to_string(),
                "list".to_string(),
                "--verbose".to_string(),
            ];
            let out = run_rest(&args)?;
            Ok((200, out))
        }

        (Method::Get, "/api/v1/config") => {
            let args = vec!["config".to_string(), "show".to_string()];
            let out = run_rest(&args)?;
            Ok((200, out))
        }

        (Method::Get, "/api/v1/search") => {
            let query = parse_query_param(url, "q").unwrap_or_default();
            if query.is_empty() {
                return Ok((
                    400,
                    r#"{"status":"error","error":{"code":"INVALID_INPUT","message":"Missing query parameter 'q'"}}"#
                        .to_string(),
                ));
            }
            let messages = parse_query_param(url, "messages")
                .map(|s| s == "true")
                .unwrap_or(false);
            let metadata = parse_query_param(url, "metadata");
            let max = parse_query_param(url, "max")
                .and_then(|s| s.parse::<usize>().ok())
                .unwrap_or(100);
            let mut args = vec![
                "search".to_string(),
                format!("--max-results={max}"),
            ];
            if messages {
                args.push("--messages".to_string());
            }
            if let Some(meta) = metadata {
                args.push(format!("--metadata={meta}"));
            }
            args.push("--".to_string());
            args.push(query);
            let out = run_rest(&args)?;
            Ok((200, out))
        }

        (Method::Get, "/api/v1/verify") => {
            let args = vec!["verify".to_string()];
            let out = run_rest(&args)?;
            Ok((200, out))
        }

        (Method::Post, "/api/v1/snapshot") => {
            let payload = parse_json_payload(body)?;
            let message = payload
                .get("message")
                .and_then(|v| v.as_str())
                .ok_or_else(|| {
                    LitError::with_code(ErrorCode::InvalidInput, "Missing 'message' field")
                })?;
            let mut args = vec!["snapshot".to_string(), format!("--message={message}")];
            if let Some(author) = payload.get("author").and_then(|v| v.as_str()) {
                args.push(format!("--author={author}"));
            }
            if let Some(metadata) = payload.get("metadata") {
                if metadata.is_object() {
                    args.push(format!("--metadata={metadata}"));
                } else if !metadata.is_null() {
                    return Err(LitError::with_code(
                        ErrorCode::InvalidInput,
                        "'metadata' must be a JSON object or null",
                    ));
                }
            }
            let out = run_rest(&args)?;
            Ok((200, out))
        }

        (Method::Post, "/api/v1/checkout") => {
            let payload = parse_json_payload(body)?;
            let target = payload
                .get("target")
                .and_then(|v| v.as_str())
                .ok_or_else(|| {
                    LitError::with_code(ErrorCode::InvalidInput, "Missing 'target' field")
                })?;
            if target.is_empty() || target.starts_with('-') {
                return Err(LitError::with_code(
                    ErrorCode::InvalidInput,
                    "Invalid checkout target",
                ));
            }
            let create = payload
                .get("create")
                .and_then(|v| v.as_bool())
                .unwrap_or(false);
            let mut args = vec!["checkout".to_string()];
            if create {
                args.push("-b".to_string());
            }
            args.push(target.to_string());
            let out = run_rest(&args)?;
            Ok((200, out))
        }

        (Method::Post, "/api/v1/merge") => {
            let payload = parse_json_payload(body)?;
            let branch = payload
                .get("branch")
                .and_then(|v| v.as_str())
                .ok_or_else(|| {
                    LitError::with_code(ErrorCode::InvalidInput, "Missing 'branch' field")
                })?;
            let mut args = vec!["merge".to_string()];
            if let Some(strategy) = payload.get("strategy").and_then(|v| v.as_str()) {
                args.push(format!("--strategy={strategy}"));
            }
            args.push("--".to_string());
            args.push(branch.to_string());
            let out = run_rest(&args)?;
            Ok((200, out))
        }

        (Method::Post, "/api/v1/branch") => {
            let payload = parse_json_payload(body)?;
            let name = payload.get("name").and_then(|v| v.as_str());
            let delete = payload
                .get("delete")
                .and_then(|v| v.as_bool())
                .unwrap_or(false);
            let mut args = vec!["branch".to_string()];
            if delete {
                args.push("--delete".to_string());
            }
            if let Some(n) = name {
                args.push("--".to_string());
                args.push(n.to_string());
            }
            let out = run_rest(&args)?;
            Ok((200, out))
        }

        _ => Ok((
            404,
            r#"{"status":"error","error":{"code":"NOT_FOUND","message":"Not found. GET /api/v1 for available endpoints."}}"#
                .to_string(),
        )),
    }
}

use super::transport_server::{is_valid_ref, parse_query_param};

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::Ipv4Addr;

    #[test]
    fn rate_limiter_sweeps_expired_and_caps_active_clients() {
        let mut rl = RateLimiter::with_limits(5, Duration::from_millis(50), 3);
        let ip1 = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1));
        let ip2 = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2));
        let ip3 = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 3));
        let ip4 = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 4));
        assert!(rl.check(ip1));
        assert!(rl.check(ip2));
        assert!(rl.check(ip3));
        assert_eq!(rl.len(), 3);
        // Active table is full -> fails closed for unknown IP
        assert!(!rl.check(ip4));
        assert_eq!(rl.len(), 3);
        // After window expires, old entries are swept and new IP succeeds
        std::thread::sleep(Duration::from_millis(65));
        assert!(rl.check(ip4));
        assert_eq!(rl.len(), 1);
    }

    #[test]
    fn bearer_token_and_origin_validation() {
        assert!(verify_bearer_token("Bearer s3cr3t-token", "s3cr3t-token"));
        assert!(!verify_bearer_token("Bearer wrong", "s3cr3t-token"));
        assert!(!verify_bearer_token("bearer s3cr3t-token", "s3cr3t-token"));
        assert!(!verify_bearer_token("Basic s3cr3t-token", "s3cr3t-token"));

        // Default loopback-only origin policy
        assert!(is_origin_allowed(None, &[]));
        assert!(is_origin_allowed(Some("http://127.0.0.1:3001"), &[]));
        assert!(is_origin_allowed(Some("http://localhost:5173"), &[]));
        assert!(is_origin_allowed(Some("http://[::1]:8080"), &[]));
        assert!(!is_origin_allowed(Some("null"), &[]));
        assert!(!is_origin_allowed(Some("https://evil.example"), &[]));
        assert!(!is_origin_allowed(
            Some("http://127.0.0.1.evil.example"),
            &[]
        ));
        assert!(!is_origin_allowed(
            Some("http://127.0.0.1@evil.example"),
            &[]
        ));
        assert!(!is_origin_allowed(Some("http://localhost/path"), &[]));

        // Explicit allowlist overrides loopback default
        let allowed = normalize_allowed_origins(&["https://app.example/".to_string()]).unwrap();
        assert!(is_origin_allowed(Some("https://app.example"), &allowed));
        assert!(!is_origin_allowed(Some("http://127.0.0.1:3001"), &allowed));
    }

    #[test]
    fn non_loopback_bind_requires_token() {
        assert!(validate_bind_host("0.0.0.0", None).is_err());
        assert!(validate_bind_host("0.0.0.0", Some("tok")).is_ok());
        assert!(validate_bind_host("127.0.0.1", None).is_ok());
    }

    #[test]
    fn sanitize_json_redacts_nested_paths_and_secrets() {
        let root = PathBuf::from("/secret/repo/alpha");
        let mut val = serde_json::json!({
            "results": [
                {"error": "failed at /secret/repo/alpha/.lit/index with tok-123"}
            ],
            "ok": true
        });
        sanitize_json_value(&mut val, &[root], &["tok-123"]);
        let text = val["results"][0]["error"].as_str().unwrap();
        assert!(!text.contains("/secret/repo/alpha"));
        assert!(!text.contains("tok-123"));
        assert!(text.contains("<repo>"));
        assert!(text.contains("[REDACTED]"));
    }

    #[cfg(unix)]
    #[test]
    fn repo_registry_rejects_symlinked_lit_metadata() {
        let real = tempfile::TempDir::new().unwrap();
        let fake = tempfile::TempDir::new().unwrap();
        std::fs::create_dir_all(real.path().join(".lit/objects")).unwrap();
        std::os::unix::fs::symlink(real.path().join(".lit"), fake.path().join(".lit")).unwrap();
        let spec = format!("evil={}", fake.path().display());
        assert!(RepoRegistry::from_specs(&[spec], None).is_err());
    }

    #[test]
    fn child_env_allowlist_excludes_ambient_credentials() {
        for forbidden in [
            "LIT_TOKEN",
            "LIT_API_TOKEN",
            "LIT_MCP_TOKEN",
            "LIT_PASSPHRASE",
            "LIT_PASSPHRASE_FILE",
            "SSH_AUTH_SOCK",
        ] {
            assert!(
                !CHILD_ENV_ALLOWLIST.contains(&forbidden),
                "{forbidden} must never be in CHILD_ENV_ALLOWLIST"
            );
        }
    }
}
