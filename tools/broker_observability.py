"""Structured JSON logging and Prometheus metrics for the OpenLit broker."""
from datetime import datetime, timezone
import json
import re
import secrets
import sys
import threading

REQUEST_ID_RE = re.compile(r'^[A-Za-z0-9._-]{1,64}$')

KNOWN_ROUTES = frozenset((
    '/assign',
    '/claims',
    '/dependencies',
    '/health',
    '/metrics',
    '/path-hints',
    '/policy',
    '/propose',
    '/publication',
    '/reconcile-publication',
    '/recover-removed',
    '/register',
    '/registration',
    '/repository-token',
    '/status',
    '/v4/artifacts',
    '/v4/propose',
))

REPLICA_ROUTES = frozenset((
    '/backup',
    '/bootstrap',
    '/broker-reader',
    '/checkpoint',
    '/head',
    '/promote',
    '/provider',
    '/reader',
    '/snapshot',
))

_SECRET_MARKER_RE = re.compile(
    r'(lit_claim_v1_|gh[spour]_|github_pat_|BEGIN\s+[A-Z ]+PRIVATE\s+KEY|Bearer\s+)',
    re.IGNORECASE,
)

_SAFE_ERROR_CODE_RE = re.compile(r'^[a-z0-9_]{1,64}$')

FORBIDDEN_LOG_KEYS = frozenset((
    'app_key',
    'authorization',
    'body',
    'capability',
    'content',
    'cookie',
    'files',
    'key',
    'password',
    'payload',
    'secret',
    'token',
))

LATENCY_BUCKETS = (0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1.0, 2.5, 5.0, 10.0)


def utc_timestamp():
    return datetime.now(timezone.utc).isoformat(timespec='milliseconds').replace('+00:00', 'Z')


def normalize_request_id(raw):
    if (isinstance(raw, str) and REQUEST_ID_RE.fullmatch(raw)
            and not _SECRET_MARKER_RE.search(raw)):
        return raw
    return secrets.token_hex(8)


def normalize_route(route):
    return route if route in KNOWN_ROUTES else '/other'


def normalize_replica_route(route):
    return route if route in REPLICA_ROUTES else '/other'


_LOG_LOCK = threading.Lock()


def _scrub_value(value):
    if isinstance(value, str):
        return '[redacted]' if _SECRET_MARKER_RE.search(value) else value
    if isinstance(value, dict):
        return _scrub_fields(value)
    if isinstance(value, (list, tuple)):
        return [_scrub_value(item) for item in value]
    return value


def _scrub_fields(fields):
    clean = {}
    for key, value in fields.items():
        if str(key).casefold() in FORBIDDEN_LOG_KEYS:
            continue
        clean[key] = _scrub_value(value)
    return clean


def log_event(event, *, stream=None, **fields):
    record = {'ts': utc_timestamp(), 'event': event}
    record.update(_scrub_fields(fields))
    target = sys.stdout if stream is None else stream
    line = json.dumps(record, separators=(',', ':')) + '\n'
    with _LOG_LOCK:
        target.write(line)
        target.flush()


def _escape_label(value):
    return str(value).replace('\\', '\\\\').replace('\n', '\\n').replace('"', '\\"')


class BrokerMetrics:
    """Thread-safe Prometheus metrics collector with bounded label cardinality."""

    def __init__(self):
        self._lock = threading.Lock()
        self._requests = {}
        self._errors = {}
        self._latency_buckets = {}
        self._latency_sum = {}
        self._latency_count = {}
        self._active_connections = 0
        self._tls_handshake_failures = 0
        self._allowlist_reloads = 0
        self._allowlist_reload_failures = 0
        self._replica_sync_total = 0
        self._replica_sync_uploads = 0
        self._replica_sync_skips = 0
        self._replica_sync_errors = 0

    def inc_connections(self):
        with self._lock:
            self._active_connections += 1

    def dec_connections(self):
        with self._lock:
            if self._active_connections > 0:
                self._active_connections -= 1

    def inc_tls_failure(self):
        with self._lock:
            self._tls_handshake_failures += 1

    def inc_reload(self, *, ok=True):
        with self._lock:
            if ok:
                self._allowlist_reloads += 1
            else:
                self._allowlist_reload_failures += 1

    def record_replica_sync(self, outcome):
        with self._lock:
            if outcome == 'skip':
                self._replica_sync_skips += 1
            elif outcome == 'upload':
                self._replica_sync_total += 1
                self._replica_sync_uploads += 1
            elif outcome == 'unchanged':
                self._replica_sync_total += 1
            elif outcome == 'error':
                self._replica_sync_errors += 1

    def record_request(self, method, route, status, duration_seconds, error_code=None):
        norm_method = method if method in ('GET', 'POST', 'HEAD', 'PUT', 'DELETE', 'PATCH', 'OPTIONS') else 'OTHER'
        norm_route = normalize_route(route)
        status_str = str(int(status))
        duration = max(0.0, float(duration_seconds))
        with self._lock:
            key = (norm_method, norm_route, status_str)
            self._requests[key] = self._requests.get(key, 0) + 1
            if error_code:
                raw_code = str(error_code)
                if _SECRET_MARKER_RE.search(raw_code) or not _SAFE_ERROR_CODE_RE.fullmatch(raw_code):
                    safe_code = 'other_error'
                else:
                    safe_code = raw_code
                ekey = (norm_route, safe_code)
                self._errors[ekey] = self._errors.get(ekey, 0) + 1
            bkey = (norm_method, norm_route)
            counts = self._latency_buckets.get(bkey)
            if counts is None:
                counts = [0] * len(LATENCY_BUCKETS)
                self._latency_buckets[bkey] = counts
            for idx, bound in enumerate(LATENCY_BUCKETS):
                if duration <= bound:
                    counts[idx] += 1
            self._latency_sum[bkey] = self._latency_sum.get(bkey, 0.0) + duration
            self._latency_count[bkey] = self._latency_count.get(bkey, 0) + 1

    def render(self, *, queue_depths=None, mutation_revision=None, schema_version=None, replica_stats=None):
        lines = []
        with self._lock:
            requests = dict(self._requests)
            errors = dict(self._errors)
            buckets = {k: list(v) for k, v in self._latency_buckets.items()}
            sums = dict(self._latency_sum)
            counts = dict(self._latency_count)
            active = self._active_connections
            tls_failures = self._tls_handshake_failures
            reloads = self._allowlist_reloads
            reload_failures = self._allowlist_reload_failures
            sync_total = self._replica_sync_total
            sync_uploads = self._replica_sync_uploads
            sync_skips = self._replica_sync_skips
            sync_errors = self._replica_sync_errors

        if replica_stats:
            sync_total = replica_stats.get('backups', sync_total)
            sync_uploads = replica_stats.get('uploads', sync_uploads)
            sync_skips = replica_stats.get('skips', sync_skips)
            sync_errors = replica_stats.get('errors', sync_errors)

        lines.append('# HELP lit_broker_requests_total Total authenticated/handled HTTP requests.')
        lines.append('# TYPE lit_broker_requests_total counter')
        for (method, route, status), val in sorted(requests.items()):
            lines.append(
                f'lit_broker_requests_total{{method="{_escape_label(method)}",'
                f'route="{_escape_label(route)}",status="{_escape_label(status)}"}} {val}'
            )

        lines.append('# HELP lit_broker_errors_total Total broker request errors by route and code.')
        lines.append('# TYPE lit_broker_errors_total counter')
        for (route, code), val in sorted(errors.items()):
            lines.append(
                f'lit_broker_errors_total{{route="{_escape_label(route)}",'
                f'code="{_escape_label(code)}"}} {val}'
            )

        lines.append('# HELP lit_broker_request_duration_seconds HTTP request latency in seconds.')
        lines.append('# TYPE lit_broker_request_duration_seconds histogram')
        for (method, route) in sorted(counts):
            m = _escape_label(method)
            r = _escape_label(route)
            bcounts = buckets[(method, route)]
            for idx, bound in enumerate(LATENCY_BUCKETS):
                lines.append(
                    f'lit_broker_request_duration_seconds_bucket{{method="{m}",route="{r}",le="{bound}"}} {bcounts[idx]}'
                )
            lines.append(
                f'lit_broker_request_duration_seconds_bucket{{method="{m}",route="{r}",le="+Inf"}} {counts[(method, route)]}'
            )
            lines.append(
                f'lit_broker_request_duration_seconds_sum{{method="{m}",route="{r}"}} {sums[(method, route)]:.6f}'
            )
            lines.append(
                f'lit_broker_request_duration_seconds_count{{method="{m}",route="{r}"}} {counts[(method, route)]}'
            )

        lines.append('# HELP lit_broker_active_connections Currently active TCP/TLS connections.')
        lines.append('# TYPE lit_broker_active_connections gauge')
        lines.append(f'lit_broker_active_connections {active}')

        lines.append('# HELP lit_broker_tls_handshake_failures_total Failed or timed-out TLS handshakes.')
        lines.append('# TYPE lit_broker_tls_handshake_failures_total counter')
        lines.append(f'lit_broker_tls_handshake_failures_total {tls_failures}')

        lines.append('# HELP lit_broker_allowlist_reloads_total Successful SIGHUP allowlist reloads.')
        lines.append('# TYPE lit_broker_allowlist_reloads_total counter')
        lines.append(f'lit_broker_allowlist_reloads_total {reloads}')

        lines.append('# HELP lit_broker_allowlist_reload_failures_total Failed SIGHUP allowlist reloads.')
        lines.append('# TYPE lit_broker_allowlist_reload_failures_total counter')
        lines.append(f'lit_broker_allowlist_reload_failures_total {reload_failures}')

        lines.append('# HELP lit_broker_replica_sync_total Consistent SQLite backup snapshots executed.')
        lines.append('# TYPE lit_broker_replica_sync_total counter')
        lines.append(f'lit_broker_replica_sync_total {sync_total}')

        lines.append('# HELP lit_broker_replica_sync_uploads_total Snapshot checkpoints uploaded to replica.')
        lines.append('# TYPE lit_broker_replica_sync_uploads_total counter')
        lines.append(f'lit_broker_replica_sync_uploads_total {sync_uploads}')

        lines.append('# HELP lit_broker_replica_sync_skips_total Sync calls skipped because mutation_revision was unchanged.')
        lines.append('# TYPE lit_broker_replica_sync_skips_total counter')
        lines.append(f'lit_broker_replica_sync_skips_total {sync_skips}')

        lines.append('# HELP lit_broker_replica_sync_errors_total Replica sync failures.')
        lines.append('# TYPE lit_broker_replica_sync_errors_total counter')
        lines.append(f'lit_broker_replica_sync_errors_total {sync_errors}')

        if queue_depths is not None:
            lines.append('# HELP lit_broker_queue_depth Current durable queue depths.')
            lines.append('# TYPE lit_broker_queue_depth gauge')
            for name, value in sorted(queue_depths.items()):
                lines.append(f'lit_broker_queue_depth{{queue="{_escape_label(name)}"}} {int(value)}')

        if mutation_revision is not None:
            lines.append('# HELP lit_broker_mutation_revision Current durable SQLite mutation revision.')
            lines.append('# TYPE lit_broker_mutation_revision gauge')
            lines.append(f'lit_broker_mutation_revision {int(mutation_revision)}')

        if schema_version is not None:
            lines.append('# HELP lit_broker_schema_version Current SQLite schema version.')
            lines.append('# TYPE lit_broker_schema_version gauge')
            lines.append(f'lit_broker_schema_version {int(schema_version)}')

        return '\n'.join(lines) + '\n'
