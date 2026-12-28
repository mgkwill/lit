use crate::commands;
use crate::commands::serve::{
    install_shutdown_signal_handlers, is_authorized_request, json_content_type,
    normalize_allowed_origins, parse_unique_query_param, read_bounded_body, resolve_repo_selector,
    run_cli_data_in, sanitize_error_message, shutdown_signal_received, validate_origin_request,
    BodyReadError, BoundedPool, RateLimiter, RepoEntry, RepoRegistry, DEFAULT_COMMAND_TIMEOUT,
    MAX_BODY_SIZE,
};
use crate::context::RepoContext;
use crate::errors::{ErrorCode, LitError};
use crate::ontology;
use crate::response::McpServeResponse;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::{HashMap, VecDeque};
use std::io::{self, Write};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{mpsc, Arc, Condvar, Mutex};
#[cfg(test)]
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};
use tiny_http::{Header, Method, Response, Server, StatusCode};

pub(crate) const PROTOCOL_LEGACY: &str = "2024-11-05";
pub(crate) const PROTOCOL_V2: &str = "2025-03-26";
pub(crate) const MCP_V2_PATH: &str = "/mcp/v2";

/// Bounded concurrency pools (isolated HTTP, tool execution, and SSE streaming).
const MCP_HTTP_WORKERS: usize = 16;
const MCP_HTTP_QUEUE: usize = 64;
const MCP_TOOL_WORKERS: usize = 8;
const MCP_TOOL_QUEUE: usize = 32;
pub(crate) const MCP_SSE_WORKERS: usize = 16;

/// Session & SSE bounds
const MAX_SESSIONS: usize = 128;
const SESSION_IDLE_TIMEOUT: Duration = Duration::from_secs(300);
#[cfg(test)]
const MAX_SSE_QUEUE: usize = 64;
const SSE_IDLE_TIMEOUT: Duration = Duration::from_secs(300);
const SSE_KEEPALIVE_INTERVAL: Duration = Duration::from_secs(15);

/// JSON-RPC 2.0 request
#[derive(Debug, Deserialize)]
struct JsonRpcRequest {
    jsonrpc: String,
    id: Option<Value>,
    method: String,
    #[serde(default)]
    params: Value,
}

/// JSON-RPC 2.0 response
#[derive(Debug, Serialize)]
struct JsonRpcResponse {
    jsonrpc: &'static str,
    id: Option<Value>,
    #[serde(skip_serializing_if = "Option::is_none")]
    result: Option<Value>,
    #[serde(skip_serializing_if = "Option::is_none")]
    error: Option<JsonRpcError>,
}

#[derive(Debug, Serialize)]
struct JsonRpcError {
    code: i64,
    message: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    data: Option<Value>,
}

/// MCP 2025-03-26 tool annotations derived from ontology `CommandDef`.
#[derive(Debug, Clone, Serialize)]
struct McpToolAnnotations {
    #[serde(rename = "readOnlyHint")]
    read_only_hint: bool,
    #[serde(rename = "destructiveHint")]
    destructive_hint: bool,
    #[serde(rename = "idempotentHint")]
    idempotent_hint: bool,
}

/// MCP tool definition
#[derive(Debug, Serialize)]
struct McpTool {
    name: String,
    description: String,
    #[serde(rename = "inputSchema")]
    input_schema: Value,
    #[serde(skip_serializing_if = "Option::is_none")]
    annotations: Option<McpToolAnnotations>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ProtocolMode {
    Legacy2024,
    Streamable2025,
}

/// Per-session bounded SSE event queue (never holds repo or registry locks while writing).
struct SseQueueState {
    events: VecDeque<String>,
    closed: bool,
    evicted: bool,
    last_activity: Instant,
}

#[derive(Clone)]
struct SseQueue {
    inner: Arc<(Mutex<SseQueueState>, Condvar)>,
}

impl SseQueue {
    fn new() -> Self {
        Self {
            inner: Arc::new((
                Mutex::new(SseQueueState {
                    events: VecDeque::new(),
                    closed: false,
                    evicted: false,
                    last_activity: Instant::now(),
                }),
                Condvar::new(),
            )),
        }
    }

    /// Push an event frame. If the bounded queue is full, evict the slow consumer.
    /// Returns `true` if queued, `false` if closed or evicted.
    #[cfg(test)]
    fn push(&self, event: String) -> bool {
        let (lock, cvar) = &*self.inner;
        let Ok(mut state) = lock.lock() else {
            return false;
        };
        if state.closed || state.evicted {
            return false;
        }
        if state.events.len() >= MAX_SSE_QUEUE {
            // Slow-consumer eviction: drop queue and signal stream termination.
            state.events.clear();
            state.evicted = true;
            state.closed = true;
            cvar.notify_all();
            return false;
        }
        state.events.push_back(event);
        state.last_activity = Instant::now();
        cvar.notify_all();
        true
    }

    fn touch_activity(&self) {
        if let Ok(mut state) = self.inner.0.lock() {
            state.last_activity = Instant::now();
        }
    }

    fn close(&self) {
        let (lock, cvar) = &*self.inner;
        if let Ok(mut state) = lock.lock() {
            state.closed = true;
            cvar.notify_all();
        }
    }

    fn notify(&self) {
        let (_, cvar) = &*self.inner;
        cvar.notify_all();
    }

    #[cfg(test)]
    fn is_closed(&self) -> bool {
        self.inner.0.lock().is_ok_and(|s| s.closed || s.evicted)
    }
}

struct Session {
    protocol: ProtocolMode,
    last_active: Instant,
    sse: SseQueue,
}

struct SessionStore {
    sessions: HashMap<String, Session>,
}

impl SessionStore {
    fn new() -> Self {
        Self {
            sessions: HashMap::new(),
        }
    }

    fn sweep_expired(&mut self, now: Instant) {
        let expired: Vec<String> = self
            .sessions
            .iter()
            .filter(|(_, s)| now.duration_since(s.last_active) >= SESSION_IDLE_TIMEOUT)
            .map(|(k, _)| k.clone())
            .collect();
        for id in expired {
            if let Some(s) = self.sessions.remove(&id) {
                s.sse.close();
            }
        }
    }

    fn create(&mut self, protocol: ProtocolMode) -> Result<String, LitError> {
        let now = Instant::now();
        self.sweep_expired(now);
        if self.sessions.len() >= MAX_SESSIONS {
            return Err(LitError::with_code(
                ErrorCode::GeneralError,
                "Maximum concurrent MCP sessions reached",
            ));
        }
        let id = uuid::Uuid::new_v4().to_string();
        self.sessions.insert(
            id.clone(),
            Session {
                protocol,
                last_active: now,
                sse: SseQueue::new(),
            },
        );
        Ok(id)
    }

    fn touch(&mut self, id: &str) -> Option<ProtocolMode> {
        let now = Instant::now();
        self.sweep_expired(now);
        let session = self.sessions.get_mut(id)?;
        session.last_active = now;
        Some(session.protocol)
    }

    fn get_sse_queue(&mut self, id: &str) -> Option<SseQueue> {
        let now = Instant::now();
        self.sweep_expired(now);
        let session = self.sessions.get_mut(id)?;
        session.last_active = now;
        // Refresh queue activity so a reconnecting GET does not immediately time out.
        session.sse.touch_activity();
        Some(session.sse.clone())
    }

    fn remove(&mut self, id: &str) -> bool {
        if let Some(session) = self.sessions.remove(id) {
            session.sse.close();
            true
        } else {
            false
        }
    }

    fn close_all(&mut self) {
        for (_, session) in self.sessions.drain() {
            session.sse.close();
        }
    }

    fn notify_all(&self) {
        for session in self.sessions.values() {
            session.sse.notify();
        }
    }

    #[cfg(test)]
    fn push_event(&mut self, id: &str, event: String) -> bool {
        let now = Instant::now();
        self.sweep_expired(now);
        if let Some(session) = self.sessions.get_mut(id) {
            session.last_active = now;
            session.sse.push(event)
        } else {
            false
        }
    }
}

/// Decrements active SSE stream gauge on drop.
struct SseStreamGuard {
    active: Arc<AtomicUsize>,
}

impl Drop for SseStreamGuard {
    fn drop(&mut self) {
        self.active.fetch_sub(1, Ordering::SeqCst);
    }
}

/// Streaming SSE writer using `request.into_writer()` so HTTP headers and every
/// SSE frame flush immediately without waiting for `chunked_transfer` buffers.
/// Never holds any repo lock or session-registry lock while writing to the socket.
fn run_sse_job(job: SseJob) {
    let mut writer = job.request.into_writer();
    let head = format!(
        "HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nCache-Control: no-cache\r\nConnection: close\r\nMcp-Session-Id: {}\r\n\r\n: connected\n\n",
        job.session_id
    );
    if writer.write_all(head.as_bytes()).is_err() || writer.flush().is_err() {
        return;
    }

    let started_at = Instant::now();
    let (lock, cvar) = &*job.queue.inner;
    loop {
        if job.shutdown.load(Ordering::SeqCst) {
            break;
        }
        let batch: Vec<String> = {
            let Ok(mut state) = lock.lock() else {
                break;
            };
            if state.closed || state.evicted {
                break;
            }
            if !state.events.is_empty() {
                state.events.drain(..).collect()
            } else {
                let idle = Instant::now().duration_since(state.last_activity);
                if idle >= SSE_IDLE_TIMEOUT
                    || Instant::now().duration_since(started_at) >= SSE_IDLE_TIMEOUT * 2
                {
                    // End only this stream on idle timeout; leave the shared session
                    // queue open so the client can reconnect with GET later.
                    break;
                }
                let Ok((mut state, timeout)) = cvar.wait_timeout(state, SSE_KEEPALIVE_INTERVAL)
                else {
                    break;
                };
                if job.shutdown.load(Ordering::SeqCst) || state.closed || state.evicted {
                    break;
                }
                if !state.events.is_empty() {
                    state.events.drain(..).collect()
                } else if timeout.timed_out() {
                    vec![": keepalive\n\n".to_string()]
                } else {
                    continue;
                }
            }
        };
        // All locks are dropped before writing to the client socket.
        let mut failed = false;
        for frame in batch {
            if writer.write_all(frame.as_bytes()).is_err() {
                failed = true;
                break;
            }
        }
        if failed || writer.flush().is_err() {
            break;
        }
    }
    let _ = job.guard;
}

/// Immutable/session state shared with worker threads.
/// Deliberately does NOT own `tool_pool` or `sse_pool` so no worker can hold
/// the last reference to its own pool and attempt a self-join during shutdown.
struct McpShared {
    registry: RepoRegistry,
    token: Option<String>,
    allowed_origins: Vec<String>,
    sessions: Mutex<SessionStore>,
    shutdown: Arc<AtomicBool>,
    active_sse: Arc<AtomicUsize>,
}

struct ToolJob {
    request: tiny_http::Request,
    rpc: JsonRpcRequest,
    mode: ProtocolMode,
    header_repo: Option<String>,
    session_id: Option<String>,
    shared: Arc<McpShared>,
}

struct SseJob {
    request: tiny_http::Request,
    queue: SseQueue,
    session_id: String,
    shutdown: Arc<AtomicBool>,
    guard: SseStreamGuard,
}

#[cfg(test)]
pub(crate) struct McpServerHandle {
    pub(crate) addr: String,
    shared: Arc<McpShared>,
    server: Arc<Server>,
    join: Option<JoinHandle<Result<McpServeResponse, LitError>>>,
}

#[cfg(test)]
impl McpServerHandle {
    pub(crate) fn push_sse_event(&self, session_id: &str, event: String) -> bool {
        self.shared
            .sessions
            .lock()
            .is_ok_and(|mut s| s.push_event(session_id, event))
    }

    pub(crate) fn active_sse_streams(&self) -> usize {
        self.shared.active_sse.load(Ordering::SeqCst)
    }

    pub(crate) fn stop(mut self) {
        self.shared.shutdown.store(true, Ordering::SeqCst);
        if let Ok(mut sessions) = self.shared.sessions.lock() {
            sessions.notify_all();
            sessions.close_all();
        }
        self.server.unblock();
        if let Some(join) = self.join.take() {
            let _ = join.join();
        }
    }
}

/// Run MCP server over stdio (JSON-RPC 2.0)
pub fn execute_stdio() -> Result<McpServeResponse, LitError> {
    execute_stdio_with_options(Vec::new())
}

pub fn execute_stdio_with_options(repos: Vec<String>) -> Result<McpServeResponse, LitError> {
    let registry = RepoRegistry::from_specs_optional(&repos)?;
    let stdin = io::stdin();
    let mut reader = io::BufReader::new(stdin.lock());
    let mut stdout = io::stdout().lock();
    let mut active_mode = ProtocolMode::Legacy2024;

    loop {
        let line = match super::transport_server::read_bounded_line(
            &mut reader,
            super::transport_server::MAX_DAEMON_LINE_BYTES,
        ) {
            Ok(Some(l)) => l,
            Ok(None) => break,
            Err(e) if e.kind() == io::ErrorKind::InvalidData => {
                let err = rpc_error(-32600, "Request frame too large");
                let json = serde_json::to_string(&err).map_err(|e| e.to_string())?;
                writeln!(stdout, "{json}")
                    .and_then(|_| stdout.flush())
                    .map_err(|e| LitError::io(format!("Write MCP response: {e}")))?;
                break;
            }
            Err(e) => return Err(LitError::io(format!("Read MCP request: {e}"))),
        };
        if line.trim().is_empty() {
            continue;
        }
        crate::crypto::encryption::clear_dek_cache();
        let (response, new_mode) =
            process_message_with_context(&line, active_mode, &registry, None, &[]);
        if let Some(mode) = new_mode {
            active_mode = mode;
        }
        if let Some(response) = response {
            let json = serde_json::to_string(&response).map_err(|e| e.to_string())?;
            writeln!(stdout, "{json}")
                .and_then(|_| stdout.flush())
                .map_err(|e| LitError::io(format!("Write MCP response: {e}")))?;
        }
    }

    Ok(McpServeResponse {
        transport: "stdio".to_string(),
        message: "MCP server stopped".to_string(),
    })
}

/// Run MCP server over HTTP (legacy loopback unauthenticated default)
pub fn execute_http(port: u16) -> Result<McpServeResponse, LitError> {
    execute_http_with_options(port, None, Vec::new(), Vec::new())
}

pub fn execute_http_with_options(
    port: u16,
    token: Option<String>,
    repos: Vec<String>,
    allowed_origins: Vec<String>,
) -> Result<McpServeResponse, LitError> {
    if let Some(ref t) = token {
        if t.trim().is_empty() {
            return Err(LitError::with_code(
                ErrorCode::InvalidInput,
                "MCP bearer token must not be empty or whitespace",
            ));
        }
    }
    let registry = RepoRegistry::from_specs_optional(&repos)?;
    let origins = normalize_allowed_origins(&allowed_origins)?;
    let bind_addr = format!("127.0.0.1:{}", port);
    let server = Arc::new(
        Server::http(&bind_addr)
            .map_err(|e| format!("Failed to start MCP HTTP server on {}: {}", bind_addr, e))?,
    );
    eprintln!("Lit MCP server (HTTP) on http://{}", server.server_addr());
    eprintln!("Legacy endpoint: / (2024-11-05) | Streamable HTTP: /mcp/v2 (2025-03-26)");
    eprintln!(
        "Authorized repositories: {}",
        registry.list_names().join(", ")
    );
    if token.is_some() {
        eprintln!("Authentication: Bearer token required");
    }
    eprintln!("Press Ctrl+C to stop");

    let shared = build_shared(registry, token, origins);
    serve_mcp_loop(server, shared)
}

#[cfg(test)]
pub(crate) fn start_http_server(
    port: u16,
    token: Option<String>,
    registry: RepoRegistry,
    allowed_origins: Vec<String>,
) -> Result<McpServerHandle, LitError> {
    let origins = normalize_allowed_origins(&allowed_origins)?;
    let bind_addr = format!("127.0.0.1:{}", port);
    let server = Arc::new(
        Server::http(&bind_addr)
            .map_err(|e| format!("Failed to start MCP HTTP server on {}: {}", bind_addr, e))?,
    );
    let addr = server.server_addr().to_string();
    let shared = build_shared(registry, token, origins);
    let server_clone = Arc::clone(&server);
    let shared_clone = Arc::clone(&shared);
    let join = thread::spawn(move || serve_mcp_loop(server_clone, shared_clone));
    Ok(McpServerHandle {
        addr,
        shared,
        server,
        join: Some(join),
    })
}

fn build_shared(
    registry: RepoRegistry,
    token: Option<String>,
    allowed_origins: Vec<String>,
) -> Arc<McpShared> {
    Arc::new(McpShared {
        registry,
        token,
        allowed_origins,
        sessions: Mutex::new(SessionStore::new()),
        shutdown: Arc::new(AtomicBool::new(false)),
        active_sse: Arc::new(AtomicUsize::new(0)),
    })
}

fn serve_mcp_loop(
    server: Arc<Server>,
    shared: Arc<McpShared>,
) -> Result<McpServeResponse, LitError> {
    install_shutdown_signal_handlers();
    let rate_limiter = Arc::new(Mutex::new(RateLimiter::new()));
    // Supervisor exclusively owns all three worker pools; workers hold only `Arc<McpShared>`.
    let tool_pool = Arc::new(BoundedPool::new(
        "lit-mcp-tool",
        MCP_TOOL_WORKERS,
        MCP_TOOL_QUEUE,
        run_tool_job,
    ));
    let sse_pool = Arc::new(BoundedPool::new(
        "lit-mcp-sse",
        MCP_SSE_WORKERS,
        MCP_SSE_WORKERS,
        run_sse_job,
    ));
    let http_pool = {
        let shared = Arc::clone(&shared);
        let tool_pool = Arc::clone(&tool_pool);
        let sse_pool = Arc::clone(&sse_pool);
        BoundedPool::new(
            "lit-mcp-http",
            MCP_HTTP_WORKERS,
            MCP_HTTP_QUEUE,
            move |request: tiny_http::Request| {
                handle_http_dispatch(request, &shared, &tool_pool, &sse_pool);
            },
        )
    };

    loop {
        if shared.shutdown.load(Ordering::SeqCst) || shutdown_signal_received() {
            break;
        }
        let request = match server.recv_timeout(Duration::from_millis(200)) {
            Ok(Some(req)) => req,
            Ok(None) => continue,
            Err(_) => break,
        };
        if shared.shutdown.load(Ordering::SeqCst) || shutdown_signal_received() {
            respond_json(
                request,
                503,
                r#"{"jsonrpc":"2.0","id":null,"error":{"code":-32000,"message":"Server shutting down"}}"#,
                None,
            );
            break;
        }

        // Bounded per-IP rate limiting
        if let Some(ip) = request.remote_addr().map(|a| a.ip()) {
            let allowed = rate_limiter.lock().is_ok_and(|mut rl| rl.check(ip));
            if !allowed {
                respond_json(
                    request,
                    429,
                    r#"{"jsonrpc":"2.0","id":null,"error":{"code":-32000,"message":"Rate limit exceeded"}}"#,
                    None,
                );
                continue;
            }
        }

        // Host validation (DNS rebinding defense)
        if !super::serve::validate_host_request(&request, "127.0.0.1") {
            respond_json(
                request,
                403,
                r#"{"jsonrpc":"2.0","id":null,"error":{"code":-32000,"message":"Host header not allowed"}}"#,
                None,
            );
            continue;
        }

        // Origin validation (defends against cross-site browser POSTs & DNS rebinding)
        if !validate_origin_request(&request, &shared.allowed_origins) {
            respond_json(
                request,
                403,
                r#"{"jsonrpc":"2.0","id":null,"error":{"code":-32000,"message":"Origin not allowed"}}"#,
                None,
            );
            continue;
        }

        // Optional bearer token authentication (constant-time SHA-256 compare)
        if !is_authorized_request(&request, shared.token.as_deref()) {
            respond_json(
                request,
                401,
                r#"{"jsonrpc":"2.0","id":null,"error":{"code":-32000,"message":"Unauthorized"}}"#,
                None,
            );
            continue;
        }

        if let Err(err) = http_pool.try_send(request) {
            let req = match err {
                mpsc::TrySendError::Full(r) | mpsc::TrySendError::Disconnected(r) => r,
            };
            let resp = Response::from_string(
                r#"{"jsonrpc":"2.0","id":null,"error":{"code":-32000,"message":"HTTP dispatch pool saturated"}}"#,
            )
            .with_status_code(StatusCode(503))
            .with_header(json_content_type())
            .with_header(Header::from_bytes("Retry-After", "1").unwrap());
            let _ = req.respond(resp);
        }
    }

    // Supervisor stops admission, wakes/closes SSE streams, then joins all pools in order.
    shared.shutdown.store(true, Ordering::SeqCst);
    if let Ok(mut sessions) = shared.sessions.lock() {
        sessions.notify_all();
        sessions.close_all();
    }
    drop(http_pool);
    drop(tool_pool);
    drop(sse_pool);

    Ok(McpServeResponse {
        transport: "http".to_string(),
        message: "MCP server stopped".to_string(),
    })
}

fn get_unique_header_value(request: &tiny_http::Request, name: &str) -> Result<Option<String>, ()> {
    let mut matches = request
        .headers()
        .iter()
        .filter(|h| h.field.as_str().as_str().eq_ignore_ascii_case(name))
        .map(|h| h.value.as_str().trim().to_string());
    let first = matches.next();
    if matches.next().is_some() {
        return Err(());
    }
    Ok(first)
}

fn get_header_value(request: &tiny_http::Request, name: &str) -> Option<String> {
    get_unique_header_value(request, name).ok().flatten()
}

fn respond_json(request: tiny_http::Request, status: u16, body: &str, session_id: Option<&str>) {
    let mut resp = Response::from_string(body.to_string())
        .with_status_code(StatusCode(status))
        .with_header(json_content_type());
    if let Some(sid) = session_id {
        if let Ok(header) = Header::from_bytes("Mcp-Session-Id", sid) {
            resp = resp.with_header(header);
        }
    }
    let _ = request.respond(resp);
}

fn handle_http_dispatch(
    mut request: tiny_http::Request,
    shared: &Arc<McpShared>,
    tool_pool: &BoundedPool<ToolJob>,
    sse_pool: &BoundedPool<SseJob>,
) {
    let method = request.method().clone();
    let path = request
        .url()
        .split('?')
        .next()
        .unwrap_or(request.url())
        .to_string();
    let is_v2_path = path == MCP_V2_PATH || path == "/mcp/v2/";
    let Ok(session_header) = get_unique_header_value(&request, "mcp-session-id") else {
        respond_json(
            request,
            400,
            r#"{"jsonrpc":"2.0","id":null,"error":{"code":-32600,"message":"Duplicate Mcp-Session-Id header"}}"#,
            None,
        );
        return;
    };
    let Ok(repo_header) = get_unique_header_value(&request, "x-lit-repo") else {
        respond_json(
            request,
            400,
            r#"{"jsonrpc":"2.0","id":null,"error":{"code":-32600,"message":"Duplicate X-Lit-Repo header"}}"#,
            None,
        );
        return;
    };
    let query_repo = match parse_unique_query_param(request.url(), "repo") {
        Ok(q) => q,
        Err(e) => {
            let err = serde_json::json!({
                "jsonrpc": "2.0", "id": null,
                "error": {"code": -32600, "message": e.user_message()}
            })
            .to_string();
            respond_json(request, 400, &err, None);
            return;
        }
    };
    let combined_header_repo =
        match resolve_repo_selector(None, repo_header.as_deref(), query_repo.as_deref()) {
            Ok(r) => r,
            Err(e) => {
                let err = serde_json::json!({
                    "jsonrpc": "2.0", "id": null,
                    "error": {"code": -32600, "message": e.user_message()}
                })
                .to_string();
                respond_json(request, 400, &err, None);
                return;
            }
        };
    let repo_header = combined_header_repo;

    // Health check endpoint (no session required)
    if method == Method::Get && path == "/health" {
        let body = serde_json::json!({
            "status": "ok",
            "protocolVersions": [PROTOCOL_LEGACY, PROTOCOL_V2],
            "activeSseStreams": shared.active_sse.load(Ordering::SeqCst),
            "repos": shared.registry.list_names(),
        })
        .to_string();
        respond_json(request, 200, &body, None);
        return;
    }

    // DELETE session teardown (MCP 2025-03-26 Streamable HTTP)
    if method == Method::Delete && (is_v2_path || path == "/" || path == "/mcp") {
        let Some(sid) = session_header.as_deref() else {
            respond_json(
                request,
                400,
                r#"{"jsonrpc":"2.0","id":null,"error":{"code":-32600,"message":"Missing Mcp-Session-Id header"}}"#,
                None,
            );
            return;
        };
        let removed = shared.sessions.lock().is_ok_and(|mut s| s.remove(sid));
        if removed {
            let _ = request.respond(Response::empty(204));
        } else {
            respond_json(
                request,
                404,
                r#"{"jsonrpc":"2.0","id":null,"error":{"code":-32000,"message":"Session not found or expired"}}"#,
                None,
            );
        }
        return;
    }

    // GET SSE stream for MCP 2025-03-26 Streamable HTTP (supported on /mcp/v2 and / when session is v2)
    if method == Method::Get && (is_v2_path || (path == "/" && session_header.is_some())) {
        if let Some(accept) = get_header_value(&request, "accept") {
            if !accept.contains("text/event-stream") && !accept.contains("*/*") {
                respond_json(
                    request,
                    406,
                    r#"{"jsonrpc":"2.0","id":null,"error":{"code":-32600,"message":"Accept header must include text/event-stream"}}"#,
                    None,
                );
                return;
            }
        }
        let Some(sid) = session_header else {
            respond_json(
                request,
                400,
                r#"{"jsonrpc":"2.0","id":null,"error":{"code":-32600,"message":"Missing Mcp-Session-Id header"}}"#,
                None,
            );
            return;
        };
        let queue = shared
            .sessions
            .lock()
            .ok()
            .and_then(|mut s| s.get_sse_queue(&sid));
        let Some(queue) = queue else {
            respond_json(
                request,
                404,
                r#"{"jsonrpc":"2.0","id":null,"error":{"code":-32000,"message":"Session not found or expired"}}"#,
                None,
            );
            return;
        };

        if !try_acquire_sse_slot(&shared.active_sse, MCP_SSE_WORKERS) {
            let resp = Response::from_string(
                r#"{"jsonrpc":"2.0","id":null,"error":{"code":-32000,"message":"SSE stream pool saturated"}}"#,
            )
            .with_status_code(StatusCode(503))
            .with_header(json_content_type())
            .with_header(Header::from_bytes("Retry-After", "1").unwrap());
            let _ = request.respond(resp);
            return;
        }
        let guard = SseStreamGuard {
            active: Arc::clone(&shared.active_sse),
        };
        let job = SseJob {
            request,
            queue,
            session_id: sid,
            shutdown: Arc::clone(&shared.shutdown),
            guard,
        };
        if let Err(err) = sse_pool.try_send(job) {
            let rejected = match err {
                mpsc::TrySendError::Full(j) | mpsc::TrySendError::Disconnected(j) => j,
            };
            drop(rejected.guard);
            let resp = Response::from_string(
                r#"{"jsonrpc":"2.0","id":null,"error":{"code":-32000,"message":"SSE stream pool saturated"}}"#,
            )
            .with_status_code(StatusCode(503))
            .with_header(json_content_type())
            .with_header(Header::from_bytes("Retry-After", "1").unwrap());
            let _ = rejected.request.respond(resp);
        }
        return;
    }

    if method != Method::Post {
        respond_json(
            request,
            405,
            r#"{"jsonrpc":"2.0","id":null,"error":{"code":-32600,"message":"Method not allowed"}}"#,
            None,
        );
        return;
    }

    if !matches!(path.as_str(), "/" | "/mcp" | MCP_V2_PATH | "/mcp/v2/") {
        respond_json(
            request,
            404,
            r#"{"jsonrpc":"2.0","id":null,"error":{"code":-32600,"message":"Not found"}}"#,
            None,
        );
        return;
    }

    // Strictly bounded body read (handles chunked encoding + never swallows read errors)
    let body = match read_bounded_body(&mut request, MAX_BODY_SIZE) {
        Ok(b) => b,
        Err(BodyReadError::TooLarge) => {
            respond_json(
                request,
                413,
                r#"{"jsonrpc":"2.0","id":null,"error":{"code":-32600,"message":"Request body too large"}}"#,
                None,
            );
            return;
        }
        Err(BodyReadError::Invalid(msg)) => {
            let err = serde_json::json!({
                "jsonrpc": "2.0",
                "id": null,
                "error": {"code": -32700, "message": msg}
            })
            .to_string();
            respond_json(request, 400, &err, None);
            return;
        }
    };

    let rpc = match parse_json_rpc(&body) {
        Ok(req) => req,
        Err(err_resp) => {
            let json = serde_json::to_string(&err_resp).unwrap_or_default();
            let status = if is_v2_path { 400 } else { 200 };
            respond_json(request, status, &json, None);
            return;
        }
    };

    let is_initialize = rpc.method == "initialize";
    let requested_version = rpc.params.get("protocolVersion").and_then(|v| v.as_str());

    // Validate ID-less notifications before allocating any session.
    if rpc.id.is_none() {
        let mode = if is_initialize && is_v2_path {
            ProtocolMode::Streamable2025
        } else if let Some(sid) = session_header.as_deref() {
            match shared.sessions.lock().ok().and_then(|mut s| s.touch(sid)) {
                Some(m) => m,
                None => {
                    respond_json(
                        request,
                        404,
                        r#"{"jsonrpc":"2.0","id":null,"error":{"code":-32000,"message":"Session not found or expired"}}"#,
                        None,
                    );
                    return;
                }
            }
        } else if is_v2_path {
            respond_json(
                request,
                400,
                r#"{"jsonrpc":"2.0","id":null,"error":{"code":-32600,"message":"Missing Mcp-Session-Id header"}}"#,
                None,
            );
            return;
        } else {
            ProtocolMode::Legacy2024
        };
        let status = match mode {
            ProtocolMode::Legacy2024 => 204,
            ProtocolMode::Streamable2025 => 202,
        };
        let _ = request.respond(Response::empty(status));
        return;
    }

    // Determine protocol mode & manage session lifecycle
    let (mode, effective_session_id) = if is_initialize {
        if is_v2_path {
            if let Some(ver) = requested_version {
                if ver < PROTOCOL_V2 {
                    let err = serde_json::json!({
                        "jsonrpc": "2.0",
                        "id": rpc.id,
                        "error": {"code": -32602, "message": format!("Endpoint {MCP_V2_PATH} requires protocolVersion {PROTOCOL_V2} or newer")}
                    })
                    .to_string();
                    respond_json(request, 400, &err, None);
                    return;
                }
            }
        }
        let wants_v2 = is_v2_path || requested_version == Some(PROTOCOL_V2);
        if wants_v2 {
            let sid = match shared
                .sessions
                .lock()
                .map_err(|_| LitError::general("Session store poisoned"))
                .and_then(|mut s| s.create(ProtocolMode::Streamable2025))
            {
                Ok(id) => id,
                Err(e) => {
                    let err = serde_json::json!({
                        "jsonrpc": "2.0",
                        "id": rpc.id,
                        "error": {"code": -32000, "message": e.user_message()}
                    })
                    .to_string();
                    respond_json(request, 503, &err, None);
                    return;
                }
            };
            (ProtocolMode::Streamable2025, Some(sid))
        } else {
            (ProtocolMode::Legacy2024, None)
        }
    } else if let Some(sid) = session_header.as_deref() {
        let found = shared.sessions.lock().ok().and_then(|mut s| s.touch(sid));
        match found {
            Some(m) => (m, Some(sid.to_string())),
            None => {
                respond_json(
                    request,
                    404,
                    r#"{"jsonrpc":"2.0","id":null,"error":{"code":-32000,"message":"Session not found or expired"}}"#,
                    None,
                );
                return;
            }
        }
    } else if is_v2_path {
        respond_json(
            request,
            400,
            r#"{"jsonrpc":"2.0","id":null,"error":{"code":-32600,"message":"Missing Mcp-Session-Id header"}}"#,
            None,
        );
        return;
    } else {
        (ProtocolMode::Legacy2024, None)
    };

    // Offload potentially long-running `tools/call` and `resources/read` to the dedicated
    // bounded execution pool so ping/initialize/tools/list/DELETE stay responsive.
    if matches!(rpc.method.as_str(), "tools/call" | "resources/read") {
        let job = ToolJob {
            request,
            rpc,
            mode,
            header_repo: repo_header,
            session_id: effective_session_id,
            shared: Arc::clone(shared),
        };
        if let Err(err) = tool_pool.try_send(job) {
            let rejected = match err {
                mpsc::TrySendError::Full(j) | mpsc::TrySendError::Disconnected(j) => j,
            };
            let body = serde_json::json!({
                "jsonrpc": "2.0",
                "id": rejected.rpc.id,
                "error": {"code": -32000, "message": "Execution pool saturated"}
            })
            .to_string();
            let resp = Response::from_string(body)
                .with_status_code(StatusCode(503))
                .with_header(json_content_type())
                .with_header(Header::from_bytes("Retry-After", "1").unwrap());
            let _ = rejected.request.respond(resp);
        }
        return;
    }

    let secrets: Vec<&str> = shared.token.as_deref().into_iter().collect();
    let response = handle_mcp_method(
        &rpc,
        mode,
        &shared.registry,
        repo_header.as_deref(),
        &secrets,
    );
    let json = serde_json::to_string(&response).unwrap_or_default();
    respond_json(request, 200, &json, effective_session_id.as_deref());
}

fn try_acquire_sse_slot(active: &AtomicUsize, limit: usize) -> bool {
    let mut current = active.load(Ordering::SeqCst);
    loop {
        if current >= limit {
            return false;
        }
        match active.compare_exchange_weak(current, current + 1, Ordering::SeqCst, Ordering::SeqCst)
        {
            Ok(_) => return true,
            Err(observed) => current = observed,
        }
    }
}

fn run_tool_job(job: ToolJob) {
    if job.shared.shutdown.load(Ordering::SeqCst) || shutdown_signal_received() {
        let body = serde_json::json!({
            "jsonrpc": "2.0",
            "id": job.rpc.id,
            "error": {"code": -32000, "message": "Server shutting down"}
        })
        .to_string();
        respond_json(job.request, 503, &body, job.session_id.as_deref());
        return;
    }
    crate::crypto::encryption::clear_dek_cache();
    let secrets: Vec<&str> = job.shared.token.as_deref().into_iter().collect();
    let response = handle_mcp_method_with_cancel(
        &job.rpc,
        job.mode,
        &job.shared.registry,
        job.header_repo.as_deref(),
        &secrets,
        Some(&job.shared.shutdown),
    );
    let json = serde_json::to_string(&response).unwrap_or_default();
    respond_json(job.request, 200, &json, job.session_id.as_deref());
}

fn parse_json_rpc(input: &str) -> Result<JsonRpcRequest, Box<JsonRpcResponse>> {
    let value = match serde_json::from_str::<Value>(input) {
        Ok(value) => value,
        Err(_) => return Err(Box::new(rpc_error(-32700, "Parse error"))),
    };
    let valid_id = value
        .get("id")
        .is_none_or(|id| id.is_string() || id.is_i64() || id.is_u64());
    match serde_json::from_value::<JsonRpcRequest>(value) {
        Ok(request) if valid_id && request.jsonrpc == "2.0" => Ok(request),
        _ => Err(Box::new(rpc_error(-32600, "Invalid Request"))),
    }
}

fn process_message_with_context(
    input: &str,
    current_mode: ProtocolMode,
    registry: &RepoRegistry,
    header_repo: Option<&str>,
    secrets: &[&str],
) -> (Option<JsonRpcResponse>, Option<ProtocolMode>) {
    let request = match parse_json_rpc(input) {
        Ok(req) => req,
        Err(err) => return (Some(*err), None),
    };
    if request.id.is_none() {
        return (None, None);
    }
    let next_mode = if request.method == "initialize" {
        let wants_v2 = request
            .params
            .get("protocolVersion")
            .and_then(|v| v.as_str())
            == Some(PROTOCOL_V2);
        Some(if wants_v2 {
            ProtocolMode::Streamable2025
        } else {
            ProtocolMode::Legacy2024
        })
    } else {
        None
    };
    let mode = next_mode.unwrap_or(current_mode);
    let response = handle_mcp_method(&request, mode, registry, header_repo, secrets);
    (Some(response), next_mode)
}

fn rpc_error(code: i64, message: &str) -> JsonRpcResponse {
    JsonRpcResponse {
        jsonrpc: "2.0",
        id: None,
        result: None,
        error: Some(JsonRpcError {
            code,
            message: message.into(),
            data: None,
        }),
    }
}

fn sanitize_mcp_error(e: &LitError, registry: &RepoRegistry, secrets: &[&str]) -> String {
    let mut msg = sanitize_error_message(&e.user_message(), None, secrets);
    for root in registry.all_roots() {
        msg = sanitize_error_message(&msg, Some(&root), &[]);
    }
    msg
}

fn handle_mcp_method(
    req: &JsonRpcRequest,
    mode: ProtocolMode,
    registry: &RepoRegistry,
    header_repo: Option<&str>,
    secrets: &[&str],
) -> JsonRpcResponse {
    handle_mcp_method_with_cancel(req, mode, registry, header_repo, secrets, None)
}

fn handle_mcp_method_with_cancel(
    req: &JsonRpcRequest,
    mode: ProtocolMode,
    registry: &RepoRegistry,
    header_repo: Option<&str>,
    secrets: &[&str],
    cancel: Option<&AtomicBool>,
) -> JsonRpcResponse {
    match req.method.as_str() {
        "initialize" => {
            let negotiated = match mode {
                ProtocolMode::Legacy2024 => PROTOCOL_LEGACY,
                ProtocolMode::Streamable2025 => PROTOCOL_V2,
            };
            JsonRpcResponse {
                jsonrpc: "2.0",
                id: req.id.clone(),
                result: Some(serde_json::json!({
                    "protocolVersion": negotiated,
                    "capabilities": {
                        "tools": { "listChanged": false },
                        "resources": { "subscribe": false, "listChanged": false }
                    },
                    "serverInfo": {
                        "name": "lit-mcp",
                        "version": env!("CARGO_PKG_VERSION")
                    }
                })),
                error: None,
            }
        }

        "ping" => JsonRpcResponse {
            jsonrpc: "2.0",
            id: req.id.clone(),
            result: Some(serde_json::json!({})),
            error: None,
        },

        "tools/list" => {
            let tools = get_mcp_tools(mode);
            JsonRpcResponse {
                jsonrpc: "2.0",
                id: req.id.clone(),
                result: Some(serde_json::json!({ "tools": tools })),
                error: None,
            }
        }

        "tools/call" => {
            let Some(tool_name) = req.params.get("name").and_then(|v| v.as_str()) else {
                if mode == ProtocolMode::Streamable2025 {
                    return JsonRpcResponse {
                        jsonrpc: "2.0",
                        id: req.id.clone(),
                        result: None,
                        error: Some(JsonRpcError {
                            code: -32602,
                            message: "Missing or invalid tool name".into(),
                            data: None,
                        }),
                    };
                }
                return JsonRpcResponse {
                    jsonrpc: "2.0",
                    id: req.id.clone(),
                    result: Some(serde_json::json!({
                        "content": [{"type": "text", "text": "Unknown tool: "}],
                        "isError": true
                    })),
                    error: None,
                };
            };
            let arguments = req
                .params
                .get("arguments")
                .cloned()
                .unwrap_or_else(|| serde_json::json!({}));

            match call_tool(
                tool_name,
                &arguments,
                mode,
                registry,
                header_repo,
                secrets,
                cancel,
            ) {
                Ok(result) => {
                    let mut payload = serde_json::json!({
                        "content": [{
                            "type": "text",
                            "text": serde_json::to_string_pretty(&result).unwrap_or_default()
                        }]
                    });
                    if mode == ProtocolMode::Streamable2025 {
                        payload["structuredContent"] = result;
                    }
                    JsonRpcResponse {
                        jsonrpc: "2.0",
                        id: req.id.clone(),
                        result: Some(payload),
                        error: None,
                    }
                }
                Err(e) => {
                    let safe_msg = sanitize_mcp_error(&e, registry, secrets);
                    if mode == ProtocolMode::Streamable2025
                        && safe_msg.starts_with("Unknown tool: ")
                    {
                        return JsonRpcResponse {
                            jsonrpc: "2.0",
                            id: req.id.clone(),
                            result: None,
                            error: Some(JsonRpcError {
                                code: -32602,
                                message: safe_msg,
                                data: None,
                            }),
                        };
                    }
                    let mut payload = serde_json::json!({
                        "content": [{
                            "type": "text",
                            "text": safe_msg
                        }],
                        "isError": true
                    });
                    if mode == ProtocolMode::Streamable2025 {
                        payload["structuredContent"] = serde_json::json!({
                            "status": "error",
                            "error": {
                                "code": e.error_code(),
                                "message": safe_msg,
                                "suggestions": e.suggestions()
                            }
                        });
                    }
                    JsonRpcResponse {
                        jsonrpc: "2.0",
                        id: req.id.clone(),
                        result: Some(payload),
                        error: None,
                    }
                }
            }
        }

        "resources/list" => JsonRpcResponse {
            jsonrpc: "2.0",
            id: req.id.clone(),
            result: Some(serde_json::json!({
                "resources": [
                    {
                        "uri": "lit://status",
                        "name": "Repository Status",
                        "description": "Current repository status including branch, staged, modified, and untracked files",
                        "mimeType": "application/json"
                    },
                    {
                        "uri": "lit://branches",
                        "name": "Branches",
                        "description": "List of all branches in the repository",
                        "mimeType": "application/json"
                    },
                    {
                        "uri": "lit://log",
                        "name": "Commit History",
                        "description": "Recent commit history",
                        "mimeType": "application/json"
                    },
                    {
                        "uri": "lit://ontology",
                        "name": "Lit Ontology",
                        "description": "Machine-readable ontology for agent discovery",
                        "mimeType": "application/json"
                    },
                    {
                        "uri": "lit://schema",
                        "name": "JSON Schema",
                        "description": "JSON Schema (draft 2020-12) generated from the Lit ontology for input validation",
                        "mimeType": "application/schema+json"
                    }
                ]
            })),
            error: None,
        },

        "resources/read" => {
            let uri = req.params.get("uri").and_then(|v| v.as_str()).unwrap_or("");
            let requested_repo =
                match resolve_repo_selector(req.params.get("repo"), header_repo, None) {
                    Ok(r) => r,
                    Err(e) => {
                        let safe_msg = sanitize_mcp_error(&e, registry, secrets);
                        return JsonRpcResponse {
                            jsonrpc: "2.0",
                            id: req.id.clone(),
                            result: None,
                            error: Some(JsonRpcError {
                                code: -32602,
                                message: safe_msg,
                                data: (mode == ProtocolMode::Streamable2025).then(|| {
                                    serde_json::json!({
                                        "code": e.error_code(),
                                        "suggestions": e.suggestions()
                                    })
                                }),
                            }),
                        };
                    }
                };
            match read_resource(uri, registry, requested_repo.as_deref(), secrets, cancel) {
                Ok((content, mime_type)) => JsonRpcResponse {
                    jsonrpc: "2.0",
                    id: req.id.clone(),
                    result: Some(serde_json::json!({
                        "contents": [{
                            "uri": uri,
                            "mimeType": mime_type,
                            "text": content
                        }]
                    })),
                    error: None,
                },
                Err(e) => {
                    let safe_msg = sanitize_mcp_error(&e, registry, secrets);
                    let data = (mode == ProtocolMode::Streamable2025).then(|| {
                        serde_json::json!({
                            "code": e.error_code(),
                            "suggestions": e.suggestions()
                        })
                    });
                    JsonRpcResponse {
                        jsonrpc: "2.0",
                        id: req.id.clone(),
                        result: None,
                        error: Some(JsonRpcError {
                            code: -32602,
                            message: safe_msg,
                            data,
                        }),
                    }
                }
            }
        }

        _ => JsonRpcResponse {
            jsonrpc: "2.0",
            id: req.id.clone(),
            result: None,
            error: Some(JsonRpcError {
                code: -32601,
                message: format!("Method not found: {}", req.method),
                data: None,
            }),
        },
    }
}

fn annotations_for_command(ont: &ontology::LitOntology, cmd_id: &str) -> McpToolAnnotations {
    if let Some(cmd) = ont.commands.iter().find(|c| c.id == cmd_id) {
        McpToolAnnotations {
            read_only_hint: cmd.side_effects.is_empty(),
            destructive_hint: !cmd.safe,
            idempotent_hint: cmd.idempotent,
        }
    } else {
        // Conservative default for composite tools without a single CommandDef
        McpToolAnnotations {
            read_only_hint: false,
            destructive_hint: true,
            idempotent_hint: false,
        }
    }
}

/// Legacy 30-tool catalog for MCP `2024-11-05` compatibility.
fn legacy_tool_defs() -> &'static [(&'static str, &'static str, &'static str)] {
    &[
        (
            "lit_status",
            "status",
            "Show repository status: current branch, staged/modified/untracked files",
        ),
        (
            "lit_diff",
            "diff",
            "Show changes between working tree, index, and commits",
        ),
        ("lit_log", "log", "Show commit history"),
        (
            "lit_show",
            "show",
            "Show contents of a commit, tree, or blob object",
        ),
        (
            "lit_blame",
            "blame",
            "Show what revision and author last modified each line of a file",
        ),
        (
            "lit_reflog",
            "reflog",
            "Show reference log history (HEAD updates, branch moves)",
        ),
        ("lit_add", "add", "Stage files for the next commit"),
        (
            "lit_commit",
            "commit",
            "Record staged changes as a new commit",
        ),
        (
            "lit_snapshot",
            "snapshot",
            "Atomic add-all + commit in one step (preferred for agents)",
        ),
        ("lit_branch", "branch", "List, create, or delete branches"),
        (
            "lit_checkout",
            "checkout",
            "Switch branches or restore working tree files",
        ),
        (
            "lit_merge",
            "merge",
            "Merge a branch into the current branch",
        ),
        (
            "lit_resolve",
            "resolve",
            "Resolve merge conflicts using a specified strategy",
        ),
        (
            "lit_rebase",
            "rebase",
            "Rebase current branch onto another base",
        ),
        (
            "lit_cherry_pick",
            "cherry-pick",
            "Apply a commit from another branch",
        ),
        (
            "lit_revert",
            "revert",
            "Revert a commit by creating a new inverse commit",
        ),
        (
            "lit_reset",
            "reset",
            "Reset current HEAD to a specified state",
        ),
        ("lit_stash", "stash", "Stash changes temporarily"),
        ("lit_tag", "tag", "Create, list, delete, or verify tags"),
        ("lit_push", "push", "Push commits to a remote repository"),
        (
            "lit_pull",
            "pull",
            "Fetch from and integrate with a remote repository",
        ),
        (
            "lit_fetch",
            "fetch",
            "Download objects and refs from a remote repository",
        ),
        (
            "lit_clone",
            "clone",
            "Disabled over MCP; clone outside MCP and authorize with --repo",
        ),
        (
            "lit_search",
            "search",
            "Search file contents, commit messages, or metadata",
        ),
        (
            "lit_verify",
            "verify",
            "Run full repository integrity check",
        ),
        (
            "lit_gc",
            "gc",
            "Garbage collection — pack loose objects into pack files",
        ),
        (
            "lit_init",
            "init",
            "Disabled over MCP; authorize an existing repository with --repo",
        ),
        (
            "lit_config",
            "config",
            "Show or modify configuration settings",
        ),
        (
            "lit_ontology",
            "ontology",
            "Output the complete Lit ontology for agent discovery",
        ),
        (
            "lit_schema",
            "schema",
            "Generate JSON Schema from the ontology",
        ),
    ]
}

fn get_mcp_tools(mode: ProtocolMode) -> Vec<McpTool> {
    let ont = ontology::get_ontology();
    let mut tools: Vec<McpTool> = legacy_tool_defs()
        .iter()
        .filter(|(tool_name, _, _)| {
            mode == ProtocolMode::Legacy2024
                || !matches!(*tool_name, "lit_init" | "lit_clone")
        })
        .map(|(tool_name, cmd_id, description)| {
            let mut properties = serde_json::Map::new();
            let mut required = Vec::new();
            if let Some(cmd) = ont.commands.iter().find(|cmd| cmd.id == *cmd_id) {
                for param in &cmd.parameters {
                    let mut field = param.clone();
                    // Keep legacy 2024-11-05 parameter schemas exact
                    if mode == ProtocolMode::Legacy2024
                        && matches!(
                            (*cmd_id, param.name.as_str()),
                            ("diff", "word_diff")
                                | ("merge", "markers" | "no_ff" | "ff_only" | "message" | "abort")
                        )
                    {
                        continue;
                    }
                    match (*cmd_id, param.name.as_str()) {
                        ("log", "oneline") | ("branch", "all") => continue,
                        ("checkout", "b") => field.name = "create".into(),
                        ("stash" | "config", "command") => {
                            field.name = "action".into();
                            field.required = false;
                            field.default =
                                Some(if *cmd_id == "stash" { "push" } else { "show" }.into());
                        }
                        ("snapshot", "metadata") => field.type_name = "object".into(),
                        ("merge", "branch") if mode == ProtocolMode::Legacy2024 => {
                            field.required = true;
                        }
                        ("rebase", "base") if mode == ProtocolMode::Streamable2025 => {
                            field.required = false;
                        }
                        _ => {}
                    }
                    let mut schema = ontology::parameter_schema(&field);
                    if *cmd_id == "add" && field.name == "files" {
                        schema["minItems"] = serde_json::json!(1);
                    }
                    if field.required {
                        required.push(field.name.clone());
                    }
                    properties.insert(field.name, schema);
                }
            }
            if *cmd_id == "schema" {
                properties.insert(
                    "command".into(),
                    serde_json::json!({
                        "type": "string",
                        "description": "Command ID to describe. Omit to list all schemas."
                    }),
                );
            }
            if mode == ProtocolMode::Streamable2025
                && !matches!(*cmd_id, "ontology" | "schema")
            {
                properties.insert(
                    "repo".into(),
                    serde_json::json!({
                        "type": "string",
                        "description": "Authorized logical repository ID (optional when a default repo exists)"
                    }),
                );
            }

            let annotations = (mode == ProtocolMode::Streamable2025)
                .then(|| annotations_for_command(&ont, cmd_id));

            McpTool {
                name: (*tool_name).to_string(),
                description: (*description).to_string(),
                input_schema: serde_json::json!({
                    "type": "object",
                    "properties": properties,
                    "required": required
                }),
                annotations,
            }
        })
        .collect();

    if mode == ProtocolMode::Streamable2025 {
        tools.extend(extended_v2_tools(&ont));
    }

    tools
}

fn extended_v2_tools(ont: &ontology::LitOntology) -> Vec<McpTool> {
    let repo_prop = serde_json::json!({
        "type": "string",
        "description": "Authorized logical repository ID"
    });
    vec![
        #[cfg(any(target_os = "linux", target_os = "macos"))]
        McpTool {
            name: "lit_workspace".into(),
            description: "Inspect the pinned base and HEAD of an agent workspace (arbitrary filesystem destination creation is disabled over MCP)".into(),
            input_schema: serde_json::json!({
                "type": "object",
                "properties": {
                    "action": { "type": "string", "enum": ["info"], "default": "info" },
                    "repo": repo_prop.clone()
                },
                "required": []
            }),
            annotations: Some(annotations_for_command(ont, "workspace info")),
        },
        McpTool {
            name: "lit_sandbox".into(),
            description: "List, initialize, or destroy repository sandboxes (arbitrary host command execution is disabled over MCP)".into(),
            input_schema: serde_json::json!({
                "type": "object",
                "properties": {
                    "action": { "type": "string", "enum": ["list", "init", "destroy"], "default": "list" },
                    "name": { "type": "string", "description": "Sandbox name (alphanumeric, '-', '_')" },
                    "repo": repo_prop.clone()
                },
                "required": []
            }),
            annotations: Some(annotations_for_command(ont, "sandbox")),
        },
        McpTool {
            name: "lit_swarm".into(),
            description: "Coordinate multi-agent swarm registration and exclusive file leases".into(),
            input_schema: serde_json::json!({
                "type": "object",
                "properties": {
                    "action": { "type": "string", "enum": ["register", "list", "lease_acquire", "lease_release", "lease_list"] },
                    "agent_id": { "type": "string" },
                    "path": { "type": "string" },
                    "duration": { "type": "integer", "default": 300 },
                    "repo": repo_prop.clone()
                },
                "required": ["action"]
            }),
            annotations: Some(McpToolAnnotations {
                read_only_hint: false,
                destructive_hint: false,
                idempotent_hint: false,
            }),
        },
        McpTool {
            name: "lit_tx".into(),
            description: "Begin, commit, or rollback a repository transaction".into(),
            input_schema: serde_json::json!({
                "type": "object",
                "properties": {
                    "action": { "type": "string", "enum": ["begin", "commit", "rollback"] },
                    "repo": repo_prop.clone()
                },
                "required": ["action"]
            }),
            annotations: Some(annotations_for_command(ont, "tx begin")),
        },
        McpTool {
            name: "lit_batch".into(),
            description: "Execute structured batch operations with optional dry-run, atomic, or rollback-on-error semantics".into(),
            input_schema: serde_json::json!({
                "type": "object",
                "properties": {
                    "operations": { "type": "array", "items": { "type": "object" }, "minItems": 1 },
                    "atomic": { "type": "boolean", "default": false },
                    "dry_run": { "type": "boolean", "default": false },
                    "rollback_on_error": { "type": "boolean", "default": false },
                    "fail_on_error": { "type": "boolean", "default": false },
                    "repo": repo_prop.clone()
                },
                "required": ["operations"]
            }),
            annotations: Some(annotations_for_command(ont, "batch")),
        },
        McpTool {
            name: "lit_remote".into(),
            description: "List or manage configured remote names (arbitrary local file:// paths are disabled over MCP)".into(),
            input_schema: serde_json::json!({
                "type": "object",
                "properties": {
                    "action": { "type": "string", "enum": ["list", "add", "remove"], "default": "list" },
                    "name": { "type": "string" },
                    "url": { "type": "string" },
                    "verbose": { "type": "boolean", "default": false },
                    "repo": repo_prop.clone()
                },
                "required": []
            }),
            annotations: Some(annotations_for_command(ont, "remote")),
        },
        McpTool {
            name: "lit_audit_verify".into(),
            description: "Verify the configured HMAC hash-chained audit log integrity (read-only; custom log paths disabled over MCP)".into(),
            input_schema: serde_json::json!({
                "type": "object",
                "properties": {
                    "repo": repo_prop
                },
                "required": []
            }),
            annotations: Some(annotations_for_command(ont, "audit verify")),
        },
    ]
}

fn validate_safe_name(value: &str, label: &str) -> Result<(), LitError> {
    if value.is_empty()
        || value.len() > 128
        || value.starts_with('.')
        || value.contains("..")
        || value.contains('/')
        || value.contains('\\')
        || !value
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
    {
        return Err(LitError::with_code(
            ErrorCode::InvalidInput,
            format!("Invalid {label}"),
        ));
    }
    Ok(())
}

fn reject_local_filesystem_url(url: &str) -> Result<(), LitError> {
    let trimmed = url.trim();
    if trimmed.is_empty() {
        return Err(LitError::with_code(
            ErrorCode::InvalidInput,
            "Remote URL must not be empty",
        ));
    }
    let Ok(parsed) = url::Url::parse(trimmed) else {
        return Err(LitError::with_code(
            ErrorCode::InvalidInput,
            "Remote URL must use an explicit approved scheme (https, http, ssh, git+https, git+ssh, or lit)",
        ));
    };
    match parsed.scheme() {
        "https" | "http" | "ssh" | "git+https" | "git+ssh" | "lit" => Ok(()),
        _ => Err(LitError::with_code(
            ErrorCode::InvalidInput,
            "Arbitrary local filesystem URLs and unapproved schemes are disabled over MCP",
        )),
    }
}

const ALLOWED_CONFIG_SET_KEYS: &[&str] = &[
    "core.default_branch",
    "core.default_output",
    "merge.default_strategy",
    "merge.auto_resolve",
    "performance.parallel_io",
    "performance.threads",
    "performance.auto_pack_threshold",
    "performance.lfs_threshold",
    "lfs.enabled",
];

fn call_tool(
    name: &str,
    args: &Value,
    mode: ProtocolMode,
    registry: &RepoRegistry,
    header_repo: Option<&str>,
    secrets: &[&str],
    cancel: Option<&AtomicBool>,
) -> Result<Value, LitError> {
    // Reject v2-only extended tools on legacy 2024-11-05 sessions.
    if mode == ProtocolMode::Legacy2024
        && matches!(
            name,
            "lit_workspace"
                | "lit_sandbox"
                | "lit_swarm"
                | "lit_tx"
                | "lit_batch"
                | "lit_remote"
                | "lit_audit_verify"
        )
    {
        return Err(LitError::with_code(
            ErrorCode::InvalidInput,
            format!("Unknown tool: {name}"),
        ));
    }

    // Repo-independent discovery tools
    match name {
        "lit_ontology" => {
            let ont = ontology::get_ontology();
            return serde_json::to_value(&ont).map_err(|e| e.to_string().into());
        }
        "lit_schema" => {
            let command = args.get("command").and_then(|v| v.as_str());
            let schema = if let Some(cmd_id) = command {
                match ontology::generate_command_schema(cmd_id) {
                    Some(s) => s,
                    None => {
                        return Err(LitError::with_code(
                            ErrorCode::InvalidInput,
                            format!("Unknown command: {cmd_id}"),
                        ))
                    }
                }
            } else {
                ontology::generate_schemas()
            };
            return Ok(schema);
        }
        _ => {}
    }

    let requested_repo = resolve_repo_selector(args.get("repo"), header_repo, None)?;
    let (_, pinned, ctx) = registry.resolve_pinned(requested_repo.as_deref())?;
    let all_roots = registry.all_roots();

    dispatch_tool_in_ctx(name, args, mode, &ctx, &pinned, secrets, &all_roots, cancel)
}

fn verify_configured_remote_allowed(pinned: &RepoEntry, remote_name: &str) -> Result<(), LitError> {
    pinned.verify_matches()?;
    let config_path = pinned.meta.join("remotes");
    let content = std::fs::read_to_string(&config_path).map_err(|_| {
        LitError::with_code(
            ErrorCode::RefNotFound,
            "Configured remote could not be verified",
        )
    })?;
    let parsed: Value = serde_json::from_str(&content).map_err(|_| {
        LitError::with_code(ErrorCode::ConfigError, "Remote configuration is malformed")
    })?;
    let url = parsed
        .get("remotes")
        .and_then(|r| r.get(remote_name))
        .and_then(|e| e.get("url"))
        .and_then(|v| v.as_str())
        .ok_or_else(|| LitError::with_code(ErrorCode::RefNotFound, "Remote is not configured"))?;
    reject_local_filesystem_url(url)
}

#[allow(clippy::too_many_arguments)]
fn dispatch_tool_in_ctx(
    name: &str,
    args: &Value,
    mode: ProtocolMode,
    ctx: &RepoContext,
    pinned: &RepoEntry,
    secrets: &[&str],
    all_roots: &[std::path::PathBuf],
    cancel: Option<&AtomicBool>,
) -> Result<Value, LitError> {
    let run = |cmd_args: &[String], stdin: Option<&[u8]>| {
        run_cli_data_in(
            ctx,
            pinned,
            cmd_args,
            stdin,
            DEFAULT_COMMAND_TIMEOUT,
            secrets,
            all_roots,
            cancel,
        )
    };

    match name {
        // Fast CWD-free in-process paths
        "lit_status" => {
            let resp = commands::status::execute_in(ctx)?;
            serde_json::to_value(&resp).map_err(|e| e.to_string().into())
        }
        "lit_add" => {
            let files: Vec<String> = args
                .get("files")
                .and_then(|v| serde_json::from_value(v.clone()).ok())
                .unwrap_or_default();
            if files.is_empty() {
                return Err(LitError::with_code(
                    ErrorCode::InvalidInput,
                    "Missing 'files' array",
                ));
            }
            for f in &files {
                ctx.resolve_path(f)?;
            }
            let resp = commands::add::execute_in_regular_only(ctx, files)?;
            serde_json::to_value(&resp).map_err(|e| e.to_string().into())
        }
        "lit_commit" => {
            let message = args
                .get("message")
                .and_then(|v| v.as_str())
                .ok_or_else(|| LitError::with_code(ErrorCode::InvalidInput, "Missing 'message'"))?
                .to_string();
            let author = args
                .get("author")
                .and_then(|v| v.as_str())
                .map(str::to_owned);
            let resp = commands::commit::execute_in(ctx, message, author)?;
            serde_json::to_value(&resp).map_err(|e| e.to_string().into())
        }

        // Isolated CWD-free subprocess tools
        "lit_diff" => {
            let staged = args
                .get("staged")
                .and_then(|v| v.as_bool())
                .unwrap_or(false);
            let stat = args.get("stat").and_then(|v| v.as_bool()).unwrap_or(false);
            let word_diff = if mode == ProtocolMode::Streamable2025 {
                args.get("word_diff")
                    .and_then(|v| v.as_bool())
                    .unwrap_or(false)
            } else {
                false
            };
            let ref1 = args.get("ref1").and_then(|v| v.as_str());
            let ref2 = args.get("ref2").and_then(|v| v.as_str());
            if ref2.is_some() && ref1.is_none() {
                return Err(LitError::with_code(
                    ErrorCode::InvalidInput,
                    "'ref2' requires 'ref1'",
                ));
            }
            let mut cmd_args = vec!["diff".to_string()];
            if staged {
                cmd_args.push("--staged".into());
            }
            if stat {
                cmd_args.push("--stat".into());
            }
            if word_diff {
                cmd_args.push("--word-diff".into());
            }
            if let Some(r1) = ref1 {
                cmd_args.push("--".into());
                cmd_args.push(r1.into());
                if let Some(r2) = ref2 {
                    cmd_args.push(r2.into());
                }
            }
            run(&cmd_args, None)
        }
        "lit_log" => {
            let count = args.get("count").and_then(|v| v.as_u64()).unwrap_or(10) as usize;
            let cmd_args = vec!["log".into(), "--count".into(), count.to_string()];
            run(&cmd_args, None)
        }
        "lit_branch" => {
            let branch_name = args.get("name").and_then(|v| v.as_str());
            let delete = args
                .get("delete")
                .and_then(|v| v.as_bool())
                .unwrap_or(false);
            let list = branch_name.is_none() && !delete;
            let mut cmd_args = vec!["branch".into()];
            if list {
                cmd_args.push("--all".into());
            }
            if delete {
                cmd_args.push("--delete".into());
            }
            if let Some(n) = branch_name {
                cmd_args.push("--".into());
                cmd_args.push(n.into());
            }
            run(&cmd_args, None)
        }
        "lit_checkout" => {
            let target = args
                .get("target")
                .and_then(|v| v.as_str())
                .ok_or_else(|| LitError::with_code(ErrorCode::InvalidInput, "Missing 'target'"))?;
            if target.is_empty() || target.starts_with('-') {
                return Err(LitError::with_code(
                    ErrorCode::InvalidInput,
                    "Invalid checkout target",
                ));
            }
            let create = args
                .get("create")
                .or_else(|| args.get("b"))
                .and_then(|v| v.as_bool())
                .unwrap_or(false);
            let mut cmd_args = vec!["checkout".into()];
            if create {
                cmd_args.push("-b".into());
            }
            cmd_args.push(target.into());
            run(&cmd_args, None)
        }
        "lit_merge" => {
            let abort = if mode == ProtocolMode::Streamable2025 {
                args.get("abort").and_then(|v| v.as_bool()).unwrap_or(false)
            } else {
                false
            };
            let mut cmd_args = vec!["merge".into()];
            if abort {
                cmd_args.push("--abort".into());
            } else {
                let branch = args.get("branch").and_then(|v| v.as_str()).ok_or_else(|| {
                    LitError::with_code(ErrorCode::InvalidInput, "Missing 'branch'")
                })?;
                if let Some(strategy) = args.get("strategy").and_then(|v| v.as_str()) {
                    cmd_args.push(format!("--strategy={strategy}"));
                }
                if mode == ProtocolMode::Streamable2025 {
                    if args
                        .get("markers")
                        .and_then(|v| v.as_bool())
                        .unwrap_or(false)
                    {
                        cmd_args.push("--markers".into());
                    }
                    if args.get("no_ff").and_then(|v| v.as_bool()).unwrap_or(false) {
                        cmd_args.push("--no-ff".into());
                    }
                    if args
                        .get("ff_only")
                        .and_then(|v| v.as_bool())
                        .unwrap_or(false)
                    {
                        cmd_args.push("--ff-only".into());
                    }
                    if let Some(msg) = args.get("message").and_then(|v| v.as_str()) {
                        cmd_args.push(format!("--message={msg}"));
                    }
                }
                cmd_args.push("--".into());
                cmd_args.push(branch.into());
            }
            run(&cmd_args, None)
        }
        "lit_search" => {
            let query = args
                .get("query")
                .and_then(|v| v.as_str())
                .ok_or_else(|| LitError::with_code(ErrorCode::InvalidInput, "Missing 'query'"))?;
            let messages = args
                .get("messages")
                .and_then(|v| v.as_bool())
                .unwrap_or(false);
            let metadata = args.get("metadata").and_then(|v| v.as_str());
            let max = args
                .get("max_results")
                .and_then(|v| v.as_u64())
                .unwrap_or(100) as usize;
            let mut cmd_args = vec!["search".into(), format!("--max-results={max}")];
            if messages {
                cmd_args.push("--messages".into());
            }
            if let Some(m) = metadata {
                cmd_args.push(format!("--metadata={m}"));
            }
            cmd_args.push("--".into());
            cmd_args.push(query.into());
            run(&cmd_args, None)
        }
        "lit_snapshot" => {
            let message = args
                .get("message")
                .and_then(|v| v.as_str())
                .ok_or_else(|| LitError::with_code(ErrorCode::InvalidInput, "Missing 'message'"))?;
            let mut cmd_args = vec!["snapshot".into(), format!("--message={message}")];
            if let Some(author) = args.get("author").and_then(|v| v.as_str()) {
                cmd_args.push(format!("--author={author}"));
            }
            if let Some(metadata) = args.get("metadata") {
                if metadata.is_object() {
                    cmd_args.push(format!("--metadata={metadata}"));
                } else if !metadata.is_null() {
                    return Err(LitError::with_code(
                        ErrorCode::InvalidInput,
                        "'metadata' must be a JSON object or null",
                    ));
                }
            }
            run(&cmd_args, None)
        }
        "lit_show" => {
            let object = args
                .get("object")
                .and_then(|v| v.as_str())
                .ok_or_else(|| LitError::with_code(ErrorCode::InvalidInput, "Missing 'object'"))?;
            let cmd_args = vec!["show".into(), "--".into(), object.into()];
            run(&cmd_args, None)
        }
        "lit_verify" => run(&["verify".into()], None),
        "lit_init" => Err(LitError::with_code(
            ErrorCode::InvalidInput,
            "lit_init is disabled over MCP; authorize an existing repository with --repo",
        )),
        "lit_tag" => {
            if args.get("sign").and_then(|v| v.as_bool()).unwrap_or(false) {
                return Err(LitError::with_code(
                    ErrorCode::InvalidInput,
                    "Persistent tag signing is disabled over MCP",
                ));
            }
            let mut cmd_args = vec!["tag".into()];
            if args
                .get("annotate")
                .and_then(|v| v.as_bool())
                .unwrap_or(false)
            {
                cmd_args.push("-a".into());
            }
            if args
                .get("delete")
                .and_then(|v| v.as_bool())
                .unwrap_or(false)
            {
                cmd_args.push("-d".into());
            }
            if args
                .get("verify")
                .and_then(|v| v.as_bool())
                .unwrap_or(false)
            {
                cmd_args.push("--verify".into());
            }
            if args.get("list").and_then(|v| v.as_bool()).unwrap_or(false) {
                cmd_args.push("--list".into());
            }
            if let Some(msg) = args.get("message").and_then(|v| v.as_str()) {
                cmd_args.push(format!("--message={msg}"));
            }
            if let Some(commit) = args.get("commit").and_then(|v| v.as_str()) {
                cmd_args.push(format!("--commit={commit}"));
            }
            if let Some(tname) = args.get("name").and_then(|v| v.as_str()) {
                if tname.starts_with('-')
                    || crate::core::refs::validate_ref_name(&format!("tags/{tname}")).is_err()
                {
                    return Err(LitError::with_code(
                        ErrorCode::InvalidInput,
                        format!("Invalid tag name: '{tname}'"),
                    ));
                }
                cmd_args.push("--".into());
                cmd_args.push(tname.into());
            }
            run(&cmd_args, None)
        }
        "lit_push" => {
            let remote = args
                .get("remote")
                .and_then(|v| v.as_str())
                .ok_or_else(|| LitError::with_code(ErrorCode::InvalidInput, "Missing 'remote'"))?;
            let branch = args
                .get("branch")
                .and_then(|v| v.as_str())
                .ok_or_else(|| LitError::with_code(ErrorCode::InvalidInput, "Missing 'branch'"))?;
            verify_configured_remote_allowed(pinned, remote)?;
            let mut cmd_args = vec!["push".into()];
            if args.get("force").and_then(|v| v.as_bool()).unwrap_or(false) {
                cmd_args.push("--force".into());
            }
            cmd_args.push("--".into());
            cmd_args.push(remote.into());
            cmd_args.push(branch.into());
            run(&cmd_args, None)
        }
        "lit_pull" => {
            let remote = args
                .get("remote")
                .and_then(|v| v.as_str())
                .ok_or_else(|| LitError::with_code(ErrorCode::InvalidInput, "Missing 'remote'"))?;
            let branch = args
                .get("branch")
                .and_then(|v| v.as_str())
                .ok_or_else(|| LitError::with_code(ErrorCode::InvalidInput, "Missing 'branch'"))?;
            verify_configured_remote_allowed(pinned, remote)?;
            let cmd_args = vec!["pull".into(), "--".into(), remote.into(), branch.into()];
            run(&cmd_args, None)
        }
        "lit_fetch" => {
            let remote = args
                .get("remote")
                .and_then(|v| v.as_str())
                .ok_or_else(|| LitError::with_code(ErrorCode::InvalidInput, "Missing 'remote'"))?;
            verify_configured_remote_allowed(pinned, remote)?;
            let mut cmd_args = vec!["fetch".into(), "--".into(), remote.into()];
            if let Some(branch) = args.get("branch").and_then(|v| v.as_str()) {
                cmd_args.push(branch.into());
            }
            run(&cmd_args, None)
        }
        "lit_clone" => {
            let url = args
                .get("url")
                .and_then(|v| v.as_str())
                .ok_or_else(|| LitError::with_code(ErrorCode::InvalidInput, "Missing 'url'"))?;
            reject_local_filesystem_url(url)?;
            Err(LitError::with_code(
                ErrorCode::InvalidInput,
                "lit_clone is disabled over MCP; clone outside MCP and authorize with --repo",
            ))
        }
        "lit_stash" => {
            let action = args
                .get("action")
                .or_else(|| args.get("command"))
                .and_then(|v| v.as_str())
                .unwrap_or("push");
            let mut cmd_args = vec!["stash".into()];
            match action {
                "pop" => cmd_args.push("pop".into()),
                "list" => cmd_args.push("list".into()),
                "apply" => {
                    cmd_args.push("apply".into());
                    if let Some(idx) = args.get("index").and_then(|v| v.as_u64()) {
                        cmd_args.push(idx.to_string());
                    }
                }
                "drop" => {
                    cmd_args.push("drop".into());
                    if let Some(idx) = args.get("index").and_then(|v| v.as_u64()) {
                        cmd_args.push(idx.to_string());
                    }
                }
                "push" => {
                    cmd_args.push("push".into());
                    if let Some(msg) = args.get("message").and_then(|v| v.as_str()) {
                        cmd_args.push(format!("--message={msg}"));
                    }
                }
                _ => {
                    return Err(LitError::with_code(
                        ErrorCode::InvalidInput,
                        "Unknown stash action",
                    ))
                }
            }
            run(&cmd_args, None)
        }
        "lit_reset" => {
            let target = args
                .get("target")
                .and_then(|v| v.as_str())
                .ok_or_else(|| LitError::with_code(ErrorCode::InvalidInput, "Missing 'target'"))?;
            let mut cmd_args = vec!["reset".into()];
            if args.get("soft").and_then(|v| v.as_bool()).unwrap_or(false) {
                cmd_args.push("--soft".into());
            }
            if args.get("hard").and_then(|v| v.as_bool()).unwrap_or(false) {
                cmd_args.push("--hard".into());
            }
            cmd_args.push("--".into());
            cmd_args.push(target.into());
            run(&cmd_args, None)
        }
        "lit_revert" => {
            let target = args
                .get("target")
                .and_then(|v| v.as_str())
                .ok_or_else(|| LitError::with_code(ErrorCode::InvalidInput, "Missing 'target'"))?;
            run(&["revert".into(), "--".into(), target.into()], None)
        }
        "lit_cherry_pick" => {
            let target = args
                .get("target")
                .and_then(|v| v.as_str())
                .ok_or_else(|| LitError::with_code(ErrorCode::InvalidInput, "Missing 'target'"))?;
            run(&["cherry-pick".into(), "--".into(), target.into()], None)
        }
        "lit_rebase" => {
            let abort = args.get("abort").and_then(|v| v.as_bool()).unwrap_or(false);
            let cont = args
                .get("continue")
                .and_then(|v| v.as_bool())
                .unwrap_or(false);
            let mut cmd_args = vec!["rebase".into()];
            if abort {
                cmd_args.push("--abort".into());
            } else if cont {
                cmd_args.push("--continue".into());
            } else {
                let base = args.get("base").and_then(|v| v.as_str()).ok_or_else(|| {
                    LitError::with_code(ErrorCode::InvalidInput, "Missing 'base'")
                })?;
                if args
                    .get("interactive")
                    .and_then(|v| v.as_bool())
                    .unwrap_or(false)
                {
                    cmd_args.push("--interactive".into());
                }
                if let Some(onto) = args.get("onto").and_then(|v| v.as_str()) {
                    cmd_args.push(format!("--onto={onto}"));
                }
                cmd_args.push("--".into());
                cmd_args.push(base.into());
            }
            run(&cmd_args, None)
        }
        "lit_blame" => {
            let file = args
                .get("file")
                .and_then(|v| v.as_str())
                .ok_or_else(|| LitError::with_code(ErrorCode::InvalidInput, "Missing 'file'"))?;
            ctx.resolve_path(file)?;
            run(&["blame".into(), "--".into(), file.into()], None)
        }
        "lit_reflog" => {
            let count = args.get("count").and_then(|v| v.as_u64()).unwrap_or(20) as usize;
            let mut cmd_args = vec!["reflog".into(), format!("--count={count}")];
            if let Some(r) = args.get("ref_name").and_then(|v| v.as_str()) {
                cmd_args.push(format!("--ref-name={r}"));
            }
            run(&cmd_args, None)
        }
        "lit_resolve" => {
            let file = args.get("file").and_then(|v| v.as_str());
            let strategy = args.get("strategy").and_then(|v| v.as_str());
            let all = args.get("all").and_then(|v| v.as_bool()).unwrap_or(false);
            let finish = args
                .get("finish")
                .and_then(|v| v.as_bool())
                .unwrap_or(false);
            let abort = args.get("abort").and_then(|v| v.as_bool()).unwrap_or(false);
            let mut cmd_args = vec!["resolve".into()];
            if abort {
                if file.is_some() || strategy.is_some() || all || finish {
                    return Err(LitError::with_code(
                        ErrorCode::InvalidInput,
                        "Merge abort cannot be combined with resolution arguments",
                    ));
                }
                cmd_args.push("--abort".into());
            } else {
                if let Some(s) = strategy {
                    cmd_args.push(format!("--strategy={s}"));
                }
                if all {
                    cmd_args.push("--all".into());
                }
                if finish {
                    cmd_args.push("--continue".into());
                }
                if let Some(f) = file {
                    ctx.resolve_path(f)?;
                    cmd_args.push("--".into());
                    cmd_args.push(f.into());
                }
            }
            run(&cmd_args, None)
        }
        "lit_gc" => run(&["gc".into()], None),
        "lit_config" => {
            let action = args
                .get("action")
                .or_else(|| args.get("command"))
                .and_then(|v| v.as_str())
                .unwrap_or("show");
            let cmd_args = match action {
                "get" => {
                    let key = args.get("key").and_then(|v| v.as_str()).ok_or_else(|| {
                        LitError::with_code(ErrorCode::InvalidInput, "Missing 'key'")
                    })?;
                    vec!["config".into(), "get".into(), "--".into(), key.into()]
                }
                "set" => {
                    let key = args.get("key").and_then(|v| v.as_str()).ok_or_else(|| {
                        LitError::with_code(ErrorCode::InvalidInput, "Missing 'key'")
                    })?;
                    if !ALLOWED_CONFIG_SET_KEYS.contains(&key) {
                        return Err(LitError::with_code(
                            ErrorCode::AuthFailed,
                            "Modifying global or security-sensitive configuration keys is disabled over MCP",
                        ));
                    }
                    let value = args.get("value").and_then(|v| v.as_str()).ok_or_else(|| {
                        LitError::with_code(ErrorCode::InvalidInput, "Missing 'value'")
                    })?;
                    vec![
                        "config".into(),
                        "set".into(),
                        "--".into(),
                        key.into(),
                        value.into(),
                    ]
                }
                "show" => vec!["config".into(), "show".into()],
                _ => {
                    return Err(LitError::with_code(
                        ErrorCode::InvalidInput,
                        "Unknown config action",
                    ))
                }
            };
            run(&cmd_args, None)
        }

        // Extended MCP 2025-03-26 tools
        #[cfg(any(target_os = "linux", target_os = "macos"))]
        "lit_workspace" => {
            let action = args
                .get("action")
                .and_then(|v| v.as_str())
                .unwrap_or("info");
            match action {
                "info" => run(&["workspace".into(), "info".into()], None),
                "create" => Err(LitError::with_code(
                    ErrorCode::InvalidInput,
                    "Workspace creation to arbitrary filesystem paths is disabled over MCP",
                )),
                _ => Err(LitError::with_code(
                    ErrorCode::InvalidInput,
                    "Unknown workspace action",
                )),
            }
        }
        "lit_sandbox" => {
            let action = args
                .get("action")
                .and_then(|v| v.as_str())
                .unwrap_or("list");
            match action {
                "list" => run(&["sandbox".into(), "list".into()], None),
                "init" => {
                    let mut cmd_args = vec!["sandbox".into(), "init".into()];
                    if let Some(sname) = args.get("name").and_then(|v| v.as_str()) {
                        validate_safe_name(sname, "sandbox name")?;
                        cmd_args.push("--".into());
                        cmd_args.push(sname.into());
                    }
                    run(&cmd_args, None)
                }
                "destroy" => {
                    let sname = args.get("name").and_then(|v| v.as_str()).ok_or_else(|| {
                        LitError::with_code(ErrorCode::InvalidInput, "Missing 'name'")
                    })?;
                    validate_safe_name(sname, "sandbox name")?;
                    run(
                        &[
                            "sandbox".into(),
                            "destroy".into(),
                            "--".into(),
                            sname.into(),
                        ],
                        None,
                    )
                }
                "run" => Err(LitError::with_code(
                    ErrorCode::InvalidInput,
                    "Arbitrary host command execution is disabled over MCP",
                )),
                _ => Err(LitError::with_code(
                    ErrorCode::InvalidInput,
                    "Unknown sandbox action",
                )),
            }
        }
        "lit_swarm" => {
            let action = args
                .get("action")
                .and_then(|v| v.as_str())
                .ok_or_else(|| LitError::with_code(ErrorCode::InvalidInput, "Missing 'action'"))?;
            match action {
                "list" => run(&["swarm".into(), "list".into()], None),
                "lease_list" | "lease-list" => run(&["swarm".into(), "lease-list".into()], None),
                "register" => {
                    let agent_id =
                        args.get("agent_id")
                            .and_then(|v| v.as_str())
                            .ok_or_else(|| {
                                LitError::with_code(ErrorCode::InvalidInput, "Missing 'agent_id'")
                            })?;
                    validate_safe_name(agent_id, "agent_id")?;
                    run(
                        &[
                            "swarm".into(),
                            "register".into(),
                            "--".into(),
                            agent_id.into(),
                        ],
                        None,
                    )
                }
                "lease_acquire" | "lease-acquire" => {
                    let agent_id =
                        args.get("agent_id")
                            .and_then(|v| v.as_str())
                            .ok_or_else(|| {
                                LitError::with_code(ErrorCode::InvalidInput, "Missing 'agent_id'")
                            })?;
                    let path = args.get("path").and_then(|v| v.as_str()).ok_or_else(|| {
                        LitError::with_code(ErrorCode::InvalidInput, "Missing 'path'")
                    })?;
                    let duration = args.get("duration").and_then(|v| v.as_u64()).unwrap_or(300);
                    validate_safe_name(agent_id, "agent_id")?;
                    ctx.resolve_path(path)?;
                    run(
                        &[
                            "swarm".into(),
                            "lease-acquire".into(),
                            format!("--agent={agent_id}"),
                            format!("--path={path}"),
                            format!("--duration={duration}"),
                        ],
                        None,
                    )
                }
                "lease_release" | "lease-release" => {
                    let agent_id =
                        args.get("agent_id")
                            .and_then(|v| v.as_str())
                            .ok_or_else(|| {
                                LitError::with_code(ErrorCode::InvalidInput, "Missing 'agent_id'")
                            })?;
                    let path = args.get("path").and_then(|v| v.as_str()).ok_or_else(|| {
                        LitError::with_code(ErrorCode::InvalidInput, "Missing 'path'")
                    })?;
                    validate_safe_name(agent_id, "agent_id")?;
                    ctx.resolve_path(path)?;
                    run(
                        &[
                            "swarm".into(),
                            "lease-release".into(),
                            format!("--agent={agent_id}"),
                            format!("--path={path}"),
                        ],
                        None,
                    )
                }
                _ => Err(LitError::with_code(
                    ErrorCode::InvalidInput,
                    "Unknown swarm action",
                )),
            }
        }
        "lit_tx" => {
            let action = args
                .get("action")
                .and_then(|v| v.as_str())
                .ok_or_else(|| LitError::with_code(ErrorCode::InvalidInput, "Missing 'action'"))?;
            match action {
                "begin" | "commit" | "rollback" => run(&["tx".into(), action.into()], None),
                _ => Err(LitError::with_code(
                    ErrorCode::InvalidInput,
                    "Unknown tx action",
                )),
            }
        }
        "lit_batch" => {
            let ops = args
                .get("operations")
                .and_then(|v| v.as_array())
                .ok_or_else(|| {
                    LitError::with_code(ErrorCode::InvalidInput, "Missing 'operations' array")
                })?;
            if ops.is_empty() {
                return Err(LitError::with_code(
                    ErrorCode::InvalidInput,
                    "'operations' array must not be empty",
                ));
            }
            let mut jsonl = String::new();
            for op in ops {
                let line = serde_json::to_string(op).map_err(|_| {
                    LitError::with_code(ErrorCode::InvalidInput, "Invalid batch operation JSON")
                })?;
                jsonl.push_str(&line);
                jsonl.push('\n');
            }
            let mut cmd_args = vec!["batch".into()];
            if args
                .get("rollback_on_error")
                .and_then(|v| v.as_bool())
                .unwrap_or(false)
            {
                cmd_args.push("--rollback-on-error".into());
            } else if args
                .get("atomic")
                .and_then(|v| v.as_bool())
                .unwrap_or(false)
            {
                cmd_args.push("--atomic".into());
            }
            if args
                .get("dry_run")
                .and_then(|v| v.as_bool())
                .unwrap_or(false)
            {
                cmd_args.push("--dry-run".into());
            }
            if args
                .get("fail_on_error")
                .and_then(|v| v.as_bool())
                .unwrap_or(false)
            {
                cmd_args.push("--fail-on-error".into());
            }
            run(&cmd_args, Some(jsonl.as_bytes()))
        }
        "lit_remote" => {
            let action = args
                .get("action")
                .and_then(|v| v.as_str())
                .unwrap_or("list");
            match action {
                "list" => {
                    let mut cmd_args = vec!["remote".into(), "list".into()];
                    if args
                        .get("verbose")
                        .and_then(|v| v.as_bool())
                        .unwrap_or(false)
                    {
                        cmd_args.push("--verbose".into());
                    }
                    run(&cmd_args, None)
                }
                "add" => {
                    let rname = args.get("name").and_then(|v| v.as_str()).ok_or_else(|| {
                        LitError::with_code(ErrorCode::InvalidInput, "Missing 'name'")
                    })?;
                    let url = args.get("url").and_then(|v| v.as_str()).ok_or_else(|| {
                        LitError::with_code(ErrorCode::InvalidInput, "Missing 'url'")
                    })?;
                    validate_safe_name(rname, "remote name")?;
                    reject_local_filesystem_url(url)?;
                    run(
                        &[
                            "remote".into(),
                            "add".into(),
                            "--".into(),
                            rname.into(),
                            url.into(),
                        ],
                        None,
                    )
                }
                "remove" => {
                    let rname = args.get("name").and_then(|v| v.as_str()).ok_or_else(|| {
                        LitError::with_code(ErrorCode::InvalidInput, "Missing 'name'")
                    })?;
                    validate_safe_name(rname, "remote name")?;
                    run(
                        &["remote".into(), "remove".into(), "--".into(), rname.into()],
                        None,
                    )
                }
                _ => Err(LitError::with_code(
                    ErrorCode::InvalidInput,
                    "Unknown remote action",
                )),
            }
        }
        "lit_audit_verify" => {
            if args.get("log").is_some() {
                return Err(LitError::with_code(
                    ErrorCode::InvalidInput,
                    "Custom audit log paths are disabled over MCP",
                ));
            }
            run(&["audit".into(), "verify".into()], None)
        }
        _ => Err(LitError::with_code(
            ErrorCode::InvalidInput,
            format!("Unknown tool: {name}"),
        )),
    }
}

fn read_resource(
    uri: &str,
    registry: &RepoRegistry,
    requested_repo: Option<&str>,
    secrets: &[&str],
    cancel: Option<&AtomicBool>,
) -> Result<(String, &'static str), LitError> {
    let all_roots = registry.all_roots();
    match uri {
        "lit://ontology" => {
            let ontology = ontology::get_ontology();
            let text = serde_json::to_string_pretty(&ontology).map_err(|e| e.to_string())?;
            Ok((text, "application/json"))
        }
        "lit://schema" => {
            let schema = ontology::generate_schemas();
            let text = serde_json::to_string_pretty(&schema).map_err(|e| e.to_string())?;
            Ok((text, "application/schema+json"))
        }
        "lit://status" => {
            let (_, ctx) = registry.resolve(requested_repo)?;
            let resp = commands::status::execute_in(&ctx)?;
            let text = serde_json::to_string_pretty(&resp).map_err(|e| e.to_string())?;
            Ok((text, "application/json"))
        }
        "lit://branches" => {
            let (_, pinned, ctx) = registry.resolve_pinned(requested_repo)?;
            let data = run_cli_data_in(
                &ctx,
                &pinned,
                &["branch".into(), "--all".into()],
                None,
                DEFAULT_COMMAND_TIMEOUT,
                secrets,
                &all_roots,
                cancel,
            )?;
            let text = serde_json::to_string_pretty(&data).map_err(|e| e.to_string())?;
            Ok((text, "application/json"))
        }
        "lit://log" => {
            let (_, pinned, ctx) = registry.resolve_pinned(requested_repo)?;
            let data = run_cli_data_in(
                &ctx,
                &pinned,
                &["log".into(), "--count".into(), "50".into()],
                None,
                DEFAULT_COMMAND_TIMEOUT,
                secrets,
                &all_roots,
                cancel,
            )?;
            let text = serde_json::to_string_pretty(&data).map_err(|e| e.to_string())?;
            Ok((text, "application/json"))
        }
        _ => Err(LitError::with_code(
            ErrorCode::InvalidInput,
            format!("Unknown resource: {uri}"),
        )),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::{BufRead, BufReader, Read, Write};
    use std::net::TcpStream;
    use tempfile::TempDir;

    fn http_post(
        addr: &str,
        path: &str,
        body: &str,
        extra_headers: &[(&str, &str)],
    ) -> (u16, Vec<(String, String)>, String) {
        let mut stream = TcpStream::connect(addr).unwrap();
        stream
            .set_read_timeout(Some(Duration::from_secs(5)))
            .unwrap();
        let mut req = format!(
            "POST {path} HTTP/1.1\r\nHost: {addr}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n",
            body.len()
        );
        for (k, v) in extra_headers {
            req.push_str(&format!("{k}: {v}\r\n"));
        }
        req.push_str("\r\n");
        req.push_str(body);
        stream.write_all(req.as_bytes()).unwrap();
        stream.flush().unwrap();

        let mut raw = String::new();
        stream.read_to_string(&mut raw).unwrap();
        let (head, resp_body) = raw.split_once("\r\n\r\n").unwrap_or((&raw, ""));
        let mut lines = head.lines();
        let status_line = lines.next().unwrap_or("");
        let status = status_line
            .split_whitespace()
            .nth(1)
            .and_then(|s| s.parse().ok())
            .unwrap_or(0);
        let headers = lines
            .filter_map(|l| {
                l.split_once(':')
                    .map(|(k, v)| (k.trim().to_ascii_lowercase(), v.trim().to_string()))
            })
            .collect();
        (status, headers, resp_body.to_string())
    }

    #[test]
    fn sse_queue_evicts_slow_consumer_when_full() {
        let queue = SseQueue::new();
        for i in 0..MAX_SSE_QUEUE {
            assert!(queue.push(format!("data: {i}\n\n")));
        }
        // Next push overflows MAX_SSE_QUEUE -> evicts and closes queue
        assert!(!queue.push("data: overflow\n\n".to_string()));
        assert!(queue.is_closed());
    }

    #[test]
    fn saturated_sse_pool_keeps_post_and_graceful_shutdown_responsive() {
        let tmp = TempDir::new().unwrap();
        commands::init::execute(false, Some(tmp.path().to_str().unwrap().to_string())).unwrap();
        let spec = format!("alpha={}", tmp.path().display());
        let registry = RepoRegistry::from_specs(&[spec], None).unwrap();
        let handle =
            start_http_server(0, Some("sse-tok".to_string()), registry, Vec::new()).unwrap();
        let addr = handle.addr.clone();

        let init_body = serde_json::json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "initialize",
            "params": {
                "protocolVersion": PROTOCOL_V2,
                "capabilities": {},
                "clientInfo": {"name": "sse-test", "version": "1"}
            }
        })
        .to_string();

        let mut sessions = Vec::new();
        for _ in 0..=MCP_SSE_WORKERS {
            let (status, headers, _) = http_post(
                &addr,
                MCP_V2_PATH,
                &init_body,
                &[("Authorization", "Bearer sse-tok")],
            );
            assert_eq!(status, 200);
            let sid = headers
                .iter()
                .find(|(k, _)| k == "mcp-session-id")
                .map(|(_, v)| v.clone())
                .expect("Mcp-Session-Id header");
            sessions.push(sid);
        }

        // Open MCP_SSE_WORKERS concurrent SSE streams to saturate the dedicated SSE pool.
        let mut sse_streams = Vec::new();
        for sid in sessions.iter().take(MCP_SSE_WORKERS) {
            let mut stream = TcpStream::connect(&addr).unwrap();
            stream
                .set_read_timeout(Some(Duration::from_secs(5)))
                .unwrap();
            let req = format!(
                "GET {MCP_V2_PATH} HTTP/1.1\r\nHost: {addr}\r\nAuthorization: Bearer sse-tok\r\nAccept: text/event-stream\r\nMcp-Session-Id: {sid}\r\n\r\n"
            );
            stream.write_all(req.as_bytes()).unwrap();
            stream.flush().unwrap();
            let mut reader = BufReader::new(stream);
            let mut status_line = String::new();
            reader.read_line(&mut status_line).unwrap();
            assert!(
                status_line.contains("200"),
                "expected 200 SSE response, got: {status_line}"
            );
            sse_streams.push(reader);
        }

        // Wait briefly for all SSE worker threads to settle.
        let deadline = Instant::now() + Duration::from_secs(2);
        while handle.active_sse_streams() < MCP_SSE_WORKERS && Instant::now() < deadline {
            thread::sleep(Duration::from_millis(10));
        }
        assert_eq!(handle.active_sse_streams(), MCP_SSE_WORKERS);

        // 17th SSE stream must be rejected immediately with 503 Service Unavailable.
        let extra_sid = &sessions[MCP_SSE_WORKERS];
        let mut overflow = TcpStream::connect(&addr).unwrap();
        overflow
            .set_read_timeout(Some(Duration::from_secs(2)))
            .unwrap();
        let req = format!(
            "GET {MCP_V2_PATH} HTTP/1.1\r\nHost: {addr}\r\nAuthorization: Bearer sse-tok\r\nAccept: text/event-stream\r\nMcp-Session-Id: {extra_sid}\r\nConnection: close\r\n\r\n"
        );
        overflow.write_all(req.as_bytes()).unwrap();
        let mut overflow_resp = String::new();
        overflow.read_to_string(&mut overflow_resp).unwrap();
        assert!(
            overflow_resp.starts_with("HTTP/1.1 503"),
            "expected 503 when SSE pool saturated, got: {overflow_resp}"
        );

        // Verify POST ping and lit_status remain responsive while SSE pool is saturated.
        let ping_body = r#"{"jsonrpc":"2.0","id":"p1","method":"ping"}"#;
        let (status, _, body) = http_post(
            &addr,
            MCP_V2_PATH,
            ping_body,
            &[
                ("Authorization", "Bearer sse-tok"),
                ("Mcp-Session-Id", extra_sid),
            ],
        );
        assert_eq!(status, 200, "{body}");

        let status_call = serde_json::json!({
            "jsonrpc": "2.0",
            "id": "s1",
            "method": "tools/call",
            "params": {"name": "lit_status", "arguments": {"repo": "alpha"}}
        })
        .to_string();
        let (status, _, body) = http_post(
            &addr,
            MCP_V2_PATH,
            &status_call,
            &[
                ("Authorization", "Bearer sse-tok"),
                ("Mcp-Session-Id", extra_sid),
            ],
        );
        assert_eq!(status, 200, "{body}");
        let parsed: Value = serde_json::from_str(&body).unwrap();
        assert_eq!(parsed["result"]["structuredContent"]["branch"], "main");

        // Graceful shutdown must complete promptly even with 16 active SSE connections.
        assert!(handle.push_sse_event(&sessions[0], "data: ping\n\n".to_string()));
        let start = Instant::now();
        handle.stop();
        assert!(
            start.elapsed() < Duration::from_secs(3),
            "graceful shutdown took too long: {:?}",
            start.elapsed()
        );
        drop(sse_streams);
    }
}
