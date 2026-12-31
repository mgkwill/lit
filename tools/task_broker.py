"""Mutually authenticated TLS boundary for the scheduler-owned queue authority."""
import argparse
from contextlib import ExitStack, closing, nullcontext
from dataclasses import dataclass
import hashlib
import hmac
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import math
import os
from pathlib import Path
import re
import signal
from socketserver import TCPServer
import sqlite3
import ssl
import stat
import sys
import tempfile
import threading
import time
from types import MappingProxyType, SimpleNamespace
from urllib.parse import parse_qs, urlencode, urlsplit

import broker_admission as admission
import broker_db
import broker_observability as obs
import forge_adapter
from github_app_credentials import InstallationToken
import github_queue_coordinator as queue
import task_ownership as ownership


PRINCIPAL_OWNER_RE = re.compile(r'[A-Za-z0-9][A-Za-z0-9_.:\[\]-]{0,127}')
FINGERPRINT_RE = re.compile(r'[0-9a-f]{64}')
ALLOWED_ROLES = frozenset(('scheduler', 'worker', 'policy_observer'))
IMMUTABLE_CONFIG_KEYS = (
    'state',
    'manifest',
    'broker_app_id',
    'broker_author',
    'publication_ruleset',
    'worker_installations',
)


@dataclass(frozen=True)
class AuthState:
    principals: object  # MappingProxyType[str, MappingProxyType[str, object]]
    owners: frozenset


def validate_principals(principals):
    if not isinstance(principals, dict):
        raise ValueError('principals must be an object')
    for fingerprint, principal in principals.items():
        if (not isinstance(fingerprint, str) or not FINGERPRINT_RE.fullmatch(fingerprint)
                or not isinstance(principal, dict)
                or principal.get('role') not in ALLOWED_ROLES
                or (principal['role'] == 'worker' and (
                    not isinstance(principal.get('owner'), str)
                    or not PRINCIPAL_OWNER_RE.fullmatch(principal['owner'])))):
            raise ValueError('invalid principal')


def build_auth_state(principals):
    validate_principals(principals)
    frozen = {
        fp: MappingProxyType({'role': p['role'], 'owner': p.get('owner')})
        for fp, p in principals.items()
    }
    owners = frozenset(p['owner'] for p in frozen.values() if p['role'] == 'worker')
    return AuthState(principals=MappingProxyType(frozen), owners=owners)


def private_file(path):
    path = Path(path)
    info = path.lstat()
    if not stat.S_ISREG(info.st_mode) or info.st_mode & 0o077:
        raise ValueError('configuration and private keys must be private regular files')
    return path


class Server(ThreadingHTTPServer):
    daemon_threads = True
    request_queue_size = 128

    def __init__(self, server_address, RequestHandlerClass, bind_and_activate=True):
        self._active_lock = threading.Lock()
        self._active_cond = threading.Condition(self._active_lock)
        self._active_count = 0
        self.tls = None
        self.slots = None
        self.handshake_slots = None
        self.handshake_timeout = 5.0
        self.request_timeout = 30.0
        self.stopping = None
        self.metrics = None
        self.auth = None
        self.auth_lock = threading.Lock()
        super().__init__(server_address, RequestHandlerClass, bind_and_activate)

    @property
    def owners(self):
        auth = self.auth
        return auth.owners if auth is not None else frozenset()

    def server_bind(self):
        # The configured listening address is sufficient for server metadata.
        # Reverse DNS must not delay readiness or the independent writer fence.
        TCPServer.server_bind(self)
        self.server_name, self.server_port = self.server_address[:2]

    def get_request(self):
        # Accept raw TCP only; TLS handshake runs off the accept thread inside
        # process_request_thread so a stalled client cannot block /health.
        return self.socket.accept()

    def _begin_connection(self):
        with self._active_lock:
            self._active_count += 1
        if self.metrics is not None:
            self.metrics.inc_connections()

    def _end_connection(self):
        if self.metrics is not None:
            self.metrics.dec_connections()
        with self._active_cond:
            if self._active_count > 0:
                self._active_count -= 1
            if self._active_count == 0:
                self._active_cond.notify_all()

    def drain_connections(self, timeout=10.0):
        deadline = time.monotonic() + max(0.0, float(timeout))
        with self._active_cond:
            while self._active_count > 0:
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    return False
                self._active_cond.wait(timeout=remaining)
        return True

    def process_request(self, request, client_address):
        if self.stopping is not None and self.stopping.is_set():
            try:
                request.close()
            except OSError:
                pass
            return
        if not self.slots.acquire(blocking=False):
            try:
                request.close()
            except OSError:
                pass
            return
        self._begin_connection()
        try:
            super().process_request(request, client_address)
        except BaseException:
            self._end_connection()
            self.slots.release()
            raise

    def process_request_thread(self, request, client_address):
        tls_socket = None
        handshake_done = False
        try:
            if self.stopping is not None and self.stopping.is_set():
                return
            target = request
            if self.tls is not None:
                hslots = self.handshake_slots
                acquired = False
                if hslots is not None:
                    acquired = hslots.acquire(blocking=False)
                    if not acquired:
                        if self.metrics is not None:
                            self.metrics.inc_tls_failure()
                        obs.log_event('tls_handshake_rejected', reason='handshake_limit')
                        return
                try:
                    request.settimeout(self.handshake_timeout)
                    tls_socket = self.tls.wrap_socket(request, server_side=True)
                    tls_socket.settimeout(self.request_timeout)
                    target = tls_socket
                    handshake_done = True
                finally:
                    if acquired:
                        hslots.release()
            else:
                handshake_done = True
            self.finish_request(target, client_address)
            self.shutdown_request(target)
        except (ssl.SSLError, TimeoutError, OSError) as error:
            if not handshake_done:
                if self.metrics is not None:
                    self.metrics.inc_tls_failure()
                obs.log_event('tls_handshake_failed', error=type(error).__name__)
            else:
                obs.log_event('connection_failed', error=type(error).__name__)
            self.shutdown_request(tls_socket if tls_socket is not None else request)
        except Exception:
            self.handle_error(tls_socket if tls_socket is not None else request, client_address)
            self.shutdown_request(tls_socket if tls_socket is not None else request)
        finally:
            if tls_socket is not None and tls_socket is not request:
                try:
                    tls_socket.close()
                except OSError:
                    pass
            try:
                request.close()
            except OSError:
                pass
            self._end_connection()
            self.slots.release()

    def handle_error(self, request, client_address):
        obs.log_event('request_failed')


def collect_metrics(server):
    state = Path(server.config['state'])
    queue_depths = None
    mutation_revision = None
    schema_version = None
    try:
        with closing(broker_db.connect(state, readonly=True)) as db:
            mutation_revision = broker_db.read_mutation_revision(db)
            schema_version = broker_db.read_schema_version(db)
            queue_depths = {
                'publication_queued': db.execute("SELECT count(*) FROM publication_jobs WHERE phase='queued'").fetchone()[0],
                'publication_running': db.execute("SELECT count(*) FROM publication_jobs WHERE phase='running'").fetchone()[0],
                'publication_unknown': db.execute("SELECT count(*) FROM publication_jobs WHERE phase='unknown'").fetchone()[0],
                'registration_queued': db.execute("SELECT count(*) FROM registration_jobs WHERE phase='queued'").fetchone()[0],
                'proposals_active': db.execute(
                    "SELECT count(*) FROM proposals WHERE phase NOT IN ('merged','held_conflict','superseded','closed','ownership_retired')"
                ).fetchone()[0],
            }
    except (OSError, sqlite3.Error):
        pass
    replica_stats = server.replica.stats() if server.replica else None
    return server.metrics.render(
        queue_depths=queue_depths,
        mutation_revision=mutation_revision,
        schema_version=schema_version,
        replica_stats=replica_stats,
    )


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def reply(self, code, data):
        self._response_status = code
        replica = self.server.replica
        if replica and code in (200,202):
            if self.path!='/policy':
                replica.sync()
            replica.confirm()
        if 'error' in data:
            self._error_code = data['error']
            data={'retryable':False,**data}
        body=json.dumps(data).encode()
        self.send_response(code)
        self.send_header('Content-Type','application/json')
        self.send_header('Content-Length',str(len(body)))
        self.send_header('Cache-Control','no-store')
        self.send_header('X-Content-Type-Options','nosniff')
        self.send_header('X-Request-ID', getattr(self, '_request_id', ''))
        if data.get('retryable') or code==202:
            self.send_header('Retry-After',str(data.get('poll_after_seconds',1)))
        self.end_headers()
        self.wfile.write(body)

    def reply_metrics(self, text):
        self._response_status = 200
        body = text.encode('utf-8')
        self.send_response(200)
        self.send_header('Content-Type', 'text/plain; version=0.0.4; charset=utf-8')
        self.send_header('Content-Length', str(len(body)))
        self.send_header('Cache-Control', 'no-store')
        self.send_header('X-Content-Type-Options', 'nosniff')
        self.send_header('X-Request-ID', getattr(self, '_request_id', ''))
        self.end_headers()
        self.wfile.write(body)

    def dispatch(self):
        started = time.monotonic()
        self._request_id = obs.normalize_request_id(self.headers.get('X-Request-ID'))
        self._response_status = None
        self._error_code = None
        self._role = 'anonymous'
        route = urlsplit(self.path).path
        try:
            if not self.server.replica:
                self._auth = self.server.auth
                return self.dispatch_request()
            with self.server.replica_lock:
                try:
                    self.server.replica.confirm()
                    self._auth = self.server.auth
                    return self.dispatch_request()
                except OSError:
                    return self.reply(503,{'error':'authority_unavailable','retryable':True})
        finally:
            elapsed = time.monotonic() - started
            status = self._response_status if self._response_status is not None else 500
            if self.server.metrics is not None:
                self.server.metrics.record_request(self.command, route, status, elapsed, self._error_code)
            obs.log_event(
                'http_request',
                request_id=self._request_id,
                method=self.command,
                route=obs.normalize_route(route),
                status=status,
                role=self._role,
                duration_ms=round(elapsed * 1000.0, 3),
                error=self._error_code,
            )

    def dispatch_request(self):
        certificate=self.connection.getpeercert(binary_form=True)
        auth=self._auth
        principal=auth.principals.get(hashlib.sha256(certificate).hexdigest())
        if not principal or self.headers.get('Origin'):
            return self.reply(403,{'error':'forbidden'})
        role=principal['role']
        self._role=role
        route=urlsplit(self.path).path
        if ((self.path in ('/assign','/dependencies','/path-hints','/status','/recover-removed','/reconcile-publication') and role != 'scheduler')
                or (self.path == '/policy' and role != 'policy_observer')
                or (route == '/metrics' and role not in ('scheduler', 'policy_observer'))
                or (route in ('/claims','/repository-token','/register','/propose',
                              '/publication','/registration','/v4/propose') and role!='worker')
                or (route == '/v4/artifacts' and self.command == 'POST' and role != 'worker')
                or (route == '/v4/artifacts' and self.command == 'GET' and role not in ('worker', 'scheduler'))):
            return self.reply(403,{'error':'forbidden'})
        try:
            config=self.server.config
            state=Path(config['state'])
            if self.command == 'GET':
                if route == '/metrics':
                    return self.reply_metrics(collect_metrics(self.server))
                with queue.database(state) as db:
                    if route in ('/publication','/registration'):
                        query=parse_qs(urlsplit(self.path).query,keep_blank_values=True)
                        if set(query)!={'claim'} or len(query['claim'])!=1 or not re.fullmatch(r'[0-9a-f]{32}',query['claim'][0]):
                            raise admission.Rejected('invalid_'+route[1:]+'_query',400)
                        lookup = admission.status if route=='/publication' else admission.registration_status
                        code,result=lookup(db,principal,query['claim'][0])
                        return self.reply(code,result)
                    if self.path == '/repository-token' and role == 'worker':
                        token,expires=repository_credentials(self.server,'repository_token_unavailable')
                        return self.reply(200,{'token':token,'repository':config['manifest']['repo'],
                            'permissions':{'contents':'read','pull_requests':'read'},
                            'expires_at':expires})
                    if self.path == '/claims' and role == 'worker':
                        rows=list(db.execute('SELECT * FROM claims WHERE owner=? ORDER BY generation', (principal['owner'],)))
                        claims=[]
                        for row in rows:
                            with ownership.fence(state,row['task']):
                                fresh=db.execute('SELECT * FROM claims WHERE claim=?',(row['claim'],)).fetchone()
                                claims.append(ownership.receipt(db,fresh))
                        return self.reply(200,{'claims':claims})
                    if self.path == '/status' and role == 'scheduler':
                        return self.reply(200,queue.status(db)|{
                            'registration_jobs':[dict(r) for r in db.execute('SELECT id,claim,owner,phase,error FROM registration_jobs ORDER BY id')],
                            'publication_jobs':[dict(r) for r in db.execute('SELECT id,claim,owner,phase,error FROM publication_jobs ORDER BY id')],
                            'publications':[{'claim':r['claim'],'phase':r['phase'],'receipt':json.loads(r['receipt']) if r['receipt'] else None} for r in db.execute('SELECT * FROM publications')],
                            'path_hints':ownership.path_hints(db),
                            'dependency_plans':[ownership.dependency_plan_status(db,r['task']) for r in
                                db.execute('SELECT DISTINCT task FROM task_dependencies ORDER BY task')]})
                    if route == '/v4/artifacts':
                        if self.server.replica is not None:
                            raise admission.Rejected('artifact_replication_unsupported',503,False)
                        query=parse_qs(urlsplit(self.path).query,keep_blank_values=True)
                        if set(query)!={'sha256'} or len(query['sha256'])!=1 or not re.fullmatch(r'[0-9a-f]{64}',query['sha256'][0]):
                            raise admission.Rejected('invalid_artifact_digest',400)
                        digest=query['sha256'][0]
                        if role == 'worker':
                            row=db.execute('SELECT * FROM artifact_manifests WHERE owner=? AND sha256=?',(principal['owner'],digest)).fetchone()
                        else:
                            row=db.execute('SELECT * FROM artifact_manifests WHERE sha256=? ORDER BY created_at DESC LIMIT 1',(digest,)).fetchone()
                        if not row:
                            raise admission.Rejected('artifact_not_found',404)
                        # Verify integrity on read without exposing raw host paths.
                        admission.read_artifact(state,digest,max_bytes=int(config.get('max_artifact_bytes',admission.MAX_ARTIFACT_BYTES)))
                        return self.reply(200,{
                            'artifact_id':row['artifact_id'],'sha256':row['sha256'],
                            'size_bytes':row['size_bytes'],'kind':row['kind'],
                            'commit_count':row['commit_count'],'phase':row['phase'],
                            'claim':row['claim'],'metadata':json.loads(row['metadata']),
                        })
                    if self.path == '/health':
                        v4_live = callable(getattr(self.server, 'v4_publisher', None))
                        return self.reply(200,{'service':'lit-task-broker','last_cycle':self.server.last_cycle,
                                               'last_error':self.server.last_error,'api_version':3,
                                               'supported_api_versions':[3,4] if v4_live else [3],
                                               'v4_proposal_enabled':v4_live})
            if self.command == 'POST' and route == '/v4/artifacts':
                if self.server.replica is not None:
                    raise admission.Rejected('artifact_replication_unsupported',503,False)
                if not callable(getattr(self.server, 'v4_publisher', None)):
                    raise admission.Rejected('v4_publisher_unconfigured',501,False)
                lengths=self.headers.get_all('Content-Length',[])
                max_bytes=int(config.get('max_artifact_bytes',admission.MAX_ARTIFACT_BYTES))
                if (len(lengths)!=1 or not lengths[0].isdigit() or not 0<int(lengths[0])<=max_bytes
                        or self.headers.get('Transfer-Encoding')
                        or self.headers.get('Content-Type')!='application/octet-stream'):
                    return self.reply(400,{'error':'invalid_artifact_body'})
                kind=self.headers.get('X-Lit-Artifact-Kind','')
                expected_sha=self.headers.get('X-Lit-Artifact-Sha256') or None
                commit_header=self.headers.get('X-Lit-Commit-Count','1')
                if not commit_header.isdigit():
                    return self.reply(400,{'error':'invalid_commit_count'})
                raw_data=self.rfile.read(int(lengths[0]))
                if len(raw_data)!=int(lengths[0]):
                    return self.reply(400,{'error':'truncated_artifact_body'})
                with queue.database(state) as db:
                    manifest=admission.register_artifact_manifest(
                        db,state,principal['owner'],raw_data,kind=kind,
                        expected_sha256=expected_sha,commit_count=int(commit_header),
                        max_bytes=max_bytes,
                        max_store_bytes=int(config.get('max_artifact_store_bytes',admission.MAX_ARTIFACT_STORE_BYTES)),
                        max_count=int(config.get('max_artifact_count',admission.MAX_ARTIFACT_COUNT)),
                    )
                return self.reply(201,manifest)
            if self.command != 'POST' or self.path not in ('/assign','/dependencies','/path-hints','/register','/policy','/recover-removed','/reconcile-publication','/propose','/v4/propose'):
                return self.reply(404,{'error':'unknown_route'})
            lengths=self.headers.get_all('Content-Length',[])
            if (len(lengths)!=1 or not lengths[0].isdigit() or not 0<int(lengths[0])<=65536
                    or self.headers.get('Transfer-Encoding')
                    or self.headers.get('Content-Type')!='application/json'):
                return self.reply(400,{'error':'invalid_body'})
            body=json.loads(self.rfile.read(int(lengths[0])))
            if not isinstance(body,dict):
                raise ValueError('expected object')
            if self.path == '/dependencies':
                if (set(body)!={'task','requires'} or not valid_task(body['task'])
                        or not isinstance(body['requires'],list) or not 0<len(body['requires'])<=32
                        or not all(valid_task(name) for name in body['requires'])):
                    return self.reply(400,{'error':'invalid_dependency_plan'})
                with queue.database(state) as db, ownership.fence(state,body['task']):
                    return self.reply(200,ownership.plan_dependencies(db,body['task'],body['requires']))
            if self.path == '/path-hints':
                if (set(body)!={'task','paths'} or not valid_task(body['task'])
                        or not isinstance(body['paths'],list) or len(body['paths'])>32
                        or not all(valid_hint_path(path) for path in body['paths'])
                        or len(set(body['paths']))!=len(body['paths'])):
                    return self.reply(400,{'error':'invalid_path_hints'})
                with queue.database(state) as db:
                    paths=sorted(body['paths'])
                    ownership.set_path_hints(db,body['task'],paths)
                    overlaps=active_path_overlaps(db,body['task'],paths)
                    return self.reply(200,{'task':body['task'],'paths':paths,'overlaps':overlaps})
            if self.path == '/propose':
                if role!='worker':return self.reply(403,{'error':'worker_identity_required'})
                code,result=admission.submit(self.server,principal,body)
                return self.reply(code,result)
            if self.path == '/v4/propose':
                if role!='worker':return self.reply(403,{'error':'worker_identity_required'})
                code,result=admission.submit_v4_proposal(self.server,principal,body)
                return self.reply(code,result)
            if self.path == '/recover-removed':
                if (set(body)!={'number','event'} or type(body['number']) is not int or body['number']<=0
                        or not isinstance(body['event'],str) or not 0<len(body['event'])<=512):
                    raise ValueError('invalid removal recovery')
                return self.reply(200,recover_removed(self.server,body['number'],body['event']))
            if self.path == '/reconcile-publication':
                if (set(body)!={'claim'} or not isinstance(body['claim'],str)
                        or not re.fullmatch(r'[0-9a-f]{32}',body['claim'])):
                    return self.reply(400,{'error':'invalid_publication_claim'})
                return self.reply(200,reconcile_publication(self.server,state,body['claim'],auth=auth))
            if self.path == '/policy':
                if set(body)!={'observed_at','rules','workers'} or not isinstance(body['observed_at'],(int,float)) or not math.isfinite(body['observed_at']):
                    raise ValueError('invalid observation')
                expected={str(config['manifest'][key]) for key in ('main_ruleset','freeze_ruleset')}|{str(config['publication_ruleset'])}
                if (not isinstance(body['rules'],dict) or set(body['rules'])!=expected
                        or not isinstance(body['workers'],dict) or set(body['workers'])!=set(config['worker_installations'])
                        or abs(time.time()-body['observed_at'])>15
                        or any(not isinstance(rule,dict) or 'bypass_actors' not in rule for rule in body['rules'].values())):
                    raise ValueError('incomplete or stale policy observation')
                with self.server.policy_lock:
                    if self.server.policy and body['observed_at']<=self.server.policy['observed_at']:
                        raise ValueError('replayed policy observation')
                    self.server.policy=body
                    self.server.policy_received=time.monotonic()
                return self.reply(200,{'accepted':True})
            if self.path == '/assign':
                if set(body)!={'task','expect','owner','base','request'}:
                    raise ValueError('invalid assignment')
                if (not valid_task(body['task'])
                        or type(body['expect']) is not int or body['expect']<0
                        or not isinstance(body['request'],str) or not 0<len(body['request'])<=256
                        or not isinstance(body['base'],str) or not re.fullmatch(r'[0-9a-f]{40}',body['base'])
                        or body['owner'] not in auth.owners):
                    return self.reply(400,{'error':'invalid_assignment'})
                return self.reply(200,assign_task(self.server,state,body))
            code,result=admission.submit_registration(self.server,principal,body)
            return self.reply(code,result)
        except admission.Rejected as error:
            return self.reply(error.status,{'error':error.code,'retryable':error.retryable})
        except ownership.DependenciesBlocked as error:
            return self.reply(409,{'error':error.code,'prerequisites':error.prerequisites})
        except ownership.AuthorityBusy:
            return self.reply(503,{'error':'authority_busy','retryable':True})
        except (ValueError,RuntimeError,KeyError,TypeError):
            return self.reply(409,{'error':'request_rejected','retryable':False})
        except (OSError,sqlite3.Error):
            return self.reply(503,{'error':'authority_unavailable','retryable':True})

    do_GET=dispatch
    do_POST=dispatch


def valid_task(name):
    return isinstance(name,str) and 0<len(name)<=256


def valid_hint_path(path):
    if not isinstance(path,str) or not 0<len(path)<=1024 or '\\' in path or '\0' in path:
        return False
    try:
        path.encode('utf-8')
    except UnicodeError:
        return False
    return all(part and part.casefold() not in ('.','..','.git') for part in path.split('/'))


def active_path_overlaps(db, task, paths):
    overlaps = {}
    rows = db.execute('''SELECT h.task,h.path,c.generation,c.phase,p.phase AS proposal_phase
        FROM task_path_hints h JOIN tasks t ON t.task=h.task
        JOIN claims c ON c.task=t.task AND c.generation=t.generation
        LEFT JOIN proposals p ON p.number=c.proposal
        WHERE h.task!=? AND c.phase IN ('active','draining') ORDER BY h.task,h.path''', (task,))
    for row in rows:
        if row['proposal_phase'] in queue.TERMINAL:
            continue
        other=row['path']
        if any(path==other or path.startswith(other+'/') or other.startswith(path+'/') for path in paths):
            overlap=overlaps.setdefault(row['task'],{
                'task':row['task'],'generation':row['generation'],'phase':row['phase'],'paths':[]})
            overlap['paths'].append(other)
    return list(overlaps.values())


def assign_task(server, state, body):
    with queue.database(state) as db:
        dependencies = []
        if not db.execute('SELECT 1 FROM claims WHERE request=?', (body['request'],)).fetchone():
            dependencies, blocked = ownership.dependency_state(db,body['task'])
            if blocked:
                raise ownership.DependenciesBlocked('prerequisite_merge_unverified',blocked)
            verify_dependency_base(server,body['base'],dependencies)
        # The comparison is against immutable Git SHAs. Recheck generations
        # and receipts in the assignment transaction after the provider read.
        with ownership.fence(state,body['task']):
            return ownership.assign(db,SimpleNamespace(**body),dependencies)


def verify_dependency_base(server, base, dependencies):
    commits = {item['merge_commit'] for item in dependencies} - {base}
    if not commits:
        return
    repo = server.config['manifest']['repo']
    github = repository_reader(server,'dependency_proof_unavailable')
    missing = set()
    for commit in sorted(commits):
        if not re.fullmatch(r'[0-9a-f]{40}',commit):
            raise ValueError('invalid prerequisite merge ID')
        try:
            result = github.api(f'repos/{repo}/compare/{commit}...{base}?per_page=1')
        except queue.ApiError as error:
            if error.code in (404,422):
                missing.add(commit)
                continue
            raise admission.Rejected('dependency_proof_unavailable',503,True) from None
        except queue.ResponseUnavailable:
            raise admission.Rejected('dependency_proof_unavailable',503,True) from None
        if (result.get('status')!='ahead' or result.get('behind_by')!=0
                or (result.get('base_commit') or {}).get('sha')!=commit
                or (result.get('merge_base_commit') or {}).get('sha')!=commit):
            missing.add(commit)
    if missing:
        raise ownership.DependenciesBlocked('dependency_base_unverified',
            [item['task'] for item in dependencies if item['merge_commit'] in missing])


def repository_reader(server, unavailable):
    token,_=repository_credentials(server,unavailable)
    return queue.GitHub(server.api_url,token=token,observer_token='')


def repository_credentials(server, unavailable):
    try:
        token,expires = server.read_credentials()
        if not token:
            raise ValueError('repository reader unavailable')
        return token,expires
    except (RuntimeError,ValueError,OSError):
        raise admission.Rejected(unavailable,503,True) from None


def publication_entries(github, git_api, base_tree, files):
    # Resolve edited paths against the immutable assignment base. Fetch only
    # touched directories, at most once per distinct tree in this request.
    trees = {}
    entries = []
    for file in files:
        path = file['path']
        parts = path.split('/')
        tree = base_tree
        previous = None
        for i, part in enumerate(parts):
            if tree not in trees:
                if not re.fullmatch(r'[0-9a-f]{40}',tree):
                    raise RuntimeError('invalid base tree ID')
                result = github.api(f'{git_api}/trees/{tree}')
                if result['sha'] != tree or result['truncated'] is not False:
                    raise RuntimeError('incomplete or mismatched base tree')
                trees[tree] = {item['path']: item for item in result['tree']}
            previous = trees[tree].get(part)
            if previous is None or i == len(parts) - 1:
                break
            if previous['type'] != 'tree' or previous['mode'] != '040000':
                raise admission.Rejected('publication_path_not_regular')
            tree = previous['sha']
        if previous is not None and (previous['type'] != 'blob' or previous['mode'] not in admission.REGULAR_MODES):
            raise admission.Rejected('publication_path_not_regular')
        entry = {'path': path, 'type': 'blob'}
        if 'content' in file:
            entry.update(mode=file.get('mode', '100644'), content=file['content'])
        else:
            if previous is None:
                raise admission.Rejected('publication_path_not_found')
            sha = previous['sha']
            if not re.fullmatch(r'[0-9a-f]{40}',sha):
                raise RuntimeError('invalid base blob ID')
            entry.update(mode=file.get('mode', previous['mode']), sha=None if 'delete' in file else sha)
        entries.append(entry)
    return entries


def propose(server,principal,body,db=None):
    _,digest=admission.request(body)
    root=Path(server.config['state'])
    with (nullcontext(db) if db is not None else queue.writer(root)) as db, ownership.fence(root,body['task']):
        binding={k:body[k] for k in ('task','generation','claim','base')}|{'author':principal['owner']}
        claim=ownership.binding(db,binding)
        if (claim['phase']!='active' or claim['owner']!=principal['owner']
                or not hmac.compare_digest(body['capability'].encode(),ownership.token(db,claim['claim']).encode())):
            raise ValueError('publication assignment revoked')
        request_key=queue.encoded([claim['claim'],body['request']])
        previous=db.execute('SELECT * FROM publications WHERE claim=?',(claim['claim'],)).fetchone()
        if previous:
            if previous['request'] not in (body['request'],request_key) or previous['digest']!=digest:
                raise ValueError('publication request changed')
            if previous['phase']=='published':return json.loads(previous['receipt'])
            raise RuntimeError('publication outcome unknown; use a new fenced attempt')
        if claim['proposal'] is not None or db.execute('SELECT 1 FROM publications WHERE request=?',(request_key,)).fetchone():
            raise ValueError('attempt or request already used')
        github=PolicyGitHub(server,server.api_url,server.token_source())
        github.authenticate_writer(server.config['manifest']['repo'],force=True)
        queue.policies(github,server.config['manifest'],queue.required_frozen_specs(db))
        namespace=github.api(f"repos/{server.config['manifest']['repo']}/rulesets/{server.config['publication_ruleset']}")
        if (namespace['target']!='branch' or namespace['enforcement']!='active'
                or namespace['conditions']['ref_name']!={'include':['refs/heads/agents/broker/**/*'],'exclude':[]}
                or {r['type'] for r in namespace['rules']}!={'creation','update','deletion'}
                or namespace.get('bypass_actors')!=[{'actor_id':server.config['broker_app_id'],'actor_type':'Integration','bypass_mode':'exempt'}]):
            raise RuntimeError('broker publication namespace protection required')
        repo=server.config['manifest']['repo']
        git_api=f'repos/{repo}/git'
        base=github.api(f"{git_api}/commits/{claim['base']}")
        if base['sha']!=claim['base']:
            raise RuntimeError('mismatched publication base')
        base_tree=base['tree']['sha']
        entries=publication_entries(github,git_api,base_tree,body['files'])
        with db:
            db.execute("INSERT INTO publications VALUES (?,?,?,'pending',NULL)",(claim['claim'],request_key,digest))
        for file,entry in zip(body['files'],entries):
            if file.get('encoding')=='base64':
                blob=github.api(f'{git_api}/blobs',{'encoding':'base64','content':entry.pop('content')},writer=True)
                if not re.fullmatch(r'[0-9a-f]{40}',blob['sha']):
                    raise RuntimeError('invalid published blob ID')
                entry['sha']=blob['sha']
        tree=github.api(f'{git_api}/trees',{'base_tree':base_tree,'tree':entries},writer=True)
        commit=github.api(f'{git_api}/commits',{'message':'Task '+claim['task']+' attempt '+str(claim['generation']),
            'tree':tree['sha'],'parents':[claim['base']]},writer=True)
        expected_head=commit['sha']
        if not re.fullmatch(r'[0-9a-f]{40}',expected_head):
            raise RuntimeError('invalid publication commit ID')
        with db:
            db.execute('INSERT INTO publication_heads VALUES (?,?)',(claim['claim'],expected_head))
        branch='agents/broker/attempt/'+claim['claim']
        target_branch=queue.manifest_target_branch(server.config['manifest'])
        github.api(f'{git_api}/refs',{'ref':'refs/heads/'+branch,'sha':expected_head},writer=True)
        pr=github.api(f'repos/{repo}/pulls',{'head':branch,'base':target_branch,
            'title':'Task '+claim['task']+' attempt '+str(claim['generation']),
            'body':'Broker publication for a TLS-authenticated task owner. Admission requires a frozen ref and active claim.'},writer=True)
        if (pr['head']['sha']!=expected_head or pr['head']['ref']!=branch
                or pr['user']['login']!=server.config['broker_author']):
            raise RuntimeError('publication identity differs')
        receipt=publication_receipt(claim,expected_head,branch,server.config['broker_author'],pr['number'])
        with db:
            db.execute("UPDATE publications SET phase='published',receipt=? WHERE claim=?",(queue.encoded(receipt),claim['claim']))
        return receipt


def publication_receipt(claim, head, branch, author, number):
    return {'number':number,'head':head,'branch':branch,'author':author,'agent':claim['owner']} | {
        k:claim[k] for k in ('task','generation','claim','base')}


def reconcile_publication(server, state, claim_id, auth=None):
    effective_auth = auth if auth is not None else server.auth
    with queue.database(state) as db:
        initial=db.execute('SELECT task FROM claims WHERE claim=?',(claim_id,)).fetchone()
        if not initial:
            raise admission.Rejected('publication_not_found',404)
        with ownership.fence(state,initial['task']):
            claim=db.execute('SELECT * FROM claims WHERE claim=?',(claim_id,)).fetchone()
            if claim['phase']!='active' or claim['owner'] not in effective_auth.owners:
                raise admission.Rejected('assignment_revoked')
            publication=db.execute('SELECT * FROM publications WHERE claim=?',(claim_id,)).fetchone()
            job=db.execute('SELECT * FROM publication_jobs WHERE claim=?',(claim_id,)).fetchone()
            if not publication or not job or publication['digest']!=job['digest']:
                raise admission.Rejected('publication_not_found',404)
            if publication['phase']=='published':
                return json.loads(publication['receipt'])
            if publication['phase']!='pending' or job['phase']!='unknown' or claim['proposal'] is not None:
                raise admission.Rejected('publication_not_reconcilable')
            intent=db.execute('SELECT head FROM publication_heads WHERE claim=?',(claim_id,)).fetchone()
            if not intent:
                raise admission.Rejected('publication_head_unrecorded')
            head=intent['head']
            branch='agents/broker/attempt/'+claim_id
            repo=server.config['manifest']['repo']
            author=server.config['broker_author']
            number=observed_publication(server,repo,branch,head,author)
            receipt=publication_receipt(claim,head,branch,author,number)
            with db:
                db.execute("UPDATE publications SET phase='published',receipt=? WHERE claim=?",
                           (queue.encoded(receipt),claim_id))
                db.execute("UPDATE publication_jobs SET phase='done',error=NULL,payload='{}' WHERE claim=?",(claim_id,))
                db.execute("UPDATE artifact_manifests SET phase='done' WHERE claim=? AND phase='bound'",(claim_id,))
                db.execute('INSERT INTO events(number,kind,data,created) VALUES (NULL,?,?,?)' if number is None else 'INSERT INTO events(number,kind,data,created) VALUES (?,?,?,?)',
                           ('publication_reconciled',queue.encoded(receipt),time.time()) if number is None else (number,'publication_reconciled',queue.encoded(receipt),time.time()))
            return receipt


def observed_publication(server, repo, branch, head, author):
    unavailable='publication_proof_unavailable'
    github=repository_reader(server,unavailable)
    target_branch=queue.manifest_target_branch(server.config['manifest'])
    query=urlencode({'head':repo.split('/')[0]+':'+branch,'base':target_branch,'state':'all','per_page':2})
    try:
        pulls=github.api(f'repos/{repo}/pulls?{query}')
        ref=github.api(f'repos/{repo}/git/ref/heads/{branch}')
    except queue.ApiError as error:
        if error.code==404:
            raise admission.Rejected('publication_not_observed') from None
        raise admission.Rejected(unavailable,503,True) from None
    except queue.ResponseUnavailable:
        raise admission.Rejected(unavailable,503,True) from None
    if not isinstance(pulls,list) or len(pulls)!=1:
        raise admission.Rejected('publication_not_observed')
    pr,=pulls
    if (ref['ref']!='refs/heads/'+branch or ref['object']['type']!='commit' or ref['object']['sha']!=head
            or pr['state']!='open' or pr['merged_at'] is not None
            or pr['head']['ref']!=branch or pr['head']['sha']!=head
            or (pr['head']['repo'] or {}).get('full_name')!=repo
            or pr['base']['ref']!=target_branch or (pr['base']['repo'] or {}).get('full_name')!=repo
            or pr['user']['type']!='Bot' or pr['user']['login']!=author
            or type(pr['number']) is not int or pr['number']<=0):
        raise admission.Rejected('publication_not_observed')
    return pr['number']


def recover_removed(server,number,event_id):
    root=Path(server.config['state'])
    with queue.writer(root) as db:
        row=db.execute('SELECT * FROM proposals WHERE number=?',(number,)).fetchone()
        if not row:raise ValueError('unknown proposal')
        spec=json.loads(row['spec'])
        with ownership.fence(root,spec['task']):
            claim=ownership.binding(db,spec)
            if claim['phase']!='active':raise ValueError('assignment is not active')
            key='recovered_queue_event:'+event_id
            receipt={'number':number,'event':event_id,'claim':claim['claim']}
            consumed=db.execute('SELECT value FROM metadata WHERE key=?',(key,)).fetchone()
            if consumed:
                if consumed[0]!=queue.encoded(receipt):raise ValueError('receipt belongs to another attempt')
                return receipt|{'already_consumed':True}
            if (row['phase'] not in ('queued','awaiting_outcome','removed')
                    or db.execute("SELECT 1 FROM actions WHERE number=? AND status IN ('pending','acknowledged')",(number,)).fetchone()):
                raise ValueError('outcome remains unknown; refusing retry')
            manifest=json.loads(db.execute("SELECT value FROM metadata WHERE key='manifest'").fetchone()[0])
            github=PolicyGitHub(server,server.api_url,server.token_source())
            github.authenticate_writer(manifest['repo'],force=True)
            queue.policies(github,manifest,queue.required_frozen_specs(db))
            pr=github.snapshot(manifest['repo'],number)['pullRequest']
            events=pr.get('queueEvents',{}).get('nodes',[])
            target_branch=queue.manifest_target_branch(manifest)
            if (not queue.identity(manifest['repo'],spec,pr,target_branch) or pr['closed'] or pr['merged']
                    or pr['mergeQueueEntry'] or len(events)!=1):
                raise ValueError('proposal is not safely recoverable')
            event=events[0]
            if (event.get('__typename')!='RemovedFromMergeQueueEvent' or event.get('id')!=event_id
                    or event.get('reason')!='branch_protection_failure'
                    or event.get('actor')!={'__typename':'Bot','login':'github-merge-queue'}):
                raise ValueError('native removal receipt is required')
            with db:
                db.execute('INSERT INTO metadata VALUES (?,?)',(key,queue.encoded(receipt)))
                db.execute("UPDATE proposals SET phase='registered',stale_since=NULL,entry_id=NULL WHERE number=?",(number,))
                db.execute('INSERT INTO events(number,kind,data,created) VALUES (?,?,?,?)',
                           (number,'confirmed_removal_recovered',queue.encoded(receipt),time.time()))
            return receipt|{'already_consumed':False}


class PolicyGitHub(queue.GitHub):
    def __init__(self,server,url,token):
        target_branch=queue.manifest_target_branch(server.config.get('manifest') or {})
        super().__init__(url,token=token,observer_token='',target_branch=target_branch)
        self.server=server

    def observation(self):
        with self.server.policy_lock:
            if not self.server.policy or time.monotonic()-self.server.policy_received>self.server.config.get('policy_ttl_seconds',30):
                raise RuntimeError('fresh authenticated policy observation required')
            for owner,expected in self.server.config['worker_installations'].items():
                worker=self.server.policy.get('workers',{}).get(owner,{})
                if (any(worker.get(k)!=expected[k] for k in ('app_id','installation_id'))
                        or not isinstance(worker.get('suspended_at'),str) or not worker['suspended_at']):
                    raise RuntimeError('worker GitHub write installations must remain suspended')
            return self.server.policy

    def api(self,path,payload=None,writer=False):
        if writer and self.server.config.get('require_policy_observer',True):self.observation()
        replica=self.server.replica
        if writer and replica:
            if payload is None:
                if path!='installation/repositories':
                    raise ValueError('unexpected writer read')
                actual=replica.send('/provider',{'operation':'installation'})
            else:
                if self.server.stopping.is_set():
                    raise queue.ShutdownCancelled('broker stopping before provider mutation')
                replica.sync(force=True)
                if self.server.stopping.is_set():
                    raise queue.ShutdownCancelled('broker stopping before provider mutation')
                actual=replica.send('/provider',{'operation':'publish','path':path,'payload':payload})
        else:
            if writer and payload is not None and self.server.stopping.is_set():
                raise queue.ShutdownCancelled('broker stopping before provider mutation')
            actual=super().api(path,payload,writer)
        if '/rulesets/' in path and 'bypass_actors' not in actual:
            observed=self.observation()['rules'].get(path.rsplit('/',1)[-1])
            if not observed or any(actual.get(k)!=observed.get(k) for k in ('target','enforcement','conditions','rules')):
                raise RuntimeError('observed policy differs from live GitHub policy')
            return actual|{'bypass_actors':observed['bypass_actors']}
        return actual

    def mutate(self,kind,node,head):
        if self.server.config.get('require_policy_observer',True):
            self.observation()
        if self.server.stopping.is_set():
            raise queue.ShutdownCancelled('broker stopping before provider mutation')
        if self.server.replica:
            self.server.replica.sync(force=True)
            if self.server.stopping.is_set():
                raise queue.ShutdownCancelled('broker stopping before provider mutation')
            return self.server.replica.send('/provider',{'operation':'queue','kind':kind,'node':node,'head':head})
        return super().mutate(kind,node,head)


def coordinate(server, token_source, api_url):
    config=server.config;root=Path(config['state'])
    args=SimpleNamespace(state=root,stale_seconds=config.get('stale_seconds',120),
                         test_git_remote=None,max_proposals=4,stop_event=server.stopping)
    next_tick=0
    while not server.stopping.is_set():
        try:
            replica=server.replica
            with server.replica_lock if replica else nullcontext():
                if server.stopping.is_set():
                    break
                if replica:
                    replica.confirm()
                    if server.stopping.is_set():
                        break
                try:
                    next_tick=coordinate_turn(server,root,args,token_source,api_url,next_tick)
                finally:
                    if replica:
                        replica.sync()
            server.stopping.wait(min(.1, config.get('poll_seconds', 5)))
        except Exception as error:
            # No provider errors, URLs, payloads, credentials or private paths in logs/API.
            server.last_error=type(error).__name__
            obs.log_event('cycle_blocked', error=server.last_error)
            server.stopping.wait(min(1,config.get('poll_seconds',5)))


def coordinate_turn(server,root,args,token_source,api_url,next_tick):
    for _ in range(8):
        if server.stopping.is_set():
            return next_tick
        if not admission.run_registration(server):
            break
    try:
        if not server.stopping.is_set() and time.monotonic() >= next_tick:
            with queue.writer(root) as db:
                # A fresh broker already has a binding but no queue work yet.
                saved = db.execute("SELECT value FROM metadata WHERE key='manifest' "
                                   "AND EXISTS (SELECT 1 FROM proposals)").fetchone()
                if saved and not server.stopping.is_set():
                    manifest = json.loads(saved[0])
                    github = PolicyGitHub(server, api_url, token_source())
                    github.authenticate_writer(manifest['repo'], force=True)
                    queue.tick(db, github, manifest, args)
            if saved and not server.stopping.is_set():
                server.last_cycle = time.time()
                server.last_error = None
            next_tick = time.monotonic() + server.config.get('poll_seconds', 5)
    finally:
        # Publication has its own policy checks and can proceed when an
        # unrelated reconciliation read fails.
        if not server.stopping.is_set():
            admission.run_one(server, propose)
    return next_tick


def reload_auth(server, config_path):
    """Atomically reload principal fingerprints and derived worker owners."""
    try:
        updated = json.loads(private_file(config_path).read_text())
        if not isinstance(updated, dict):
            raise ValueError('config_root_must_be_object')
        for key in IMMUTABLE_CONFIG_KEYS:
            if updated.get(key) != server.config.get(key):
                raise ValueError('immutable_config_changed')
        new_auth = build_auth_state(updated['principals'])
        with server.auth_lock:
            server.auth = new_auth
        if server.metrics is not None:
            server.metrics.inc_reload(ok=True)
        obs.log_event(
            'allowlist_reloaded',
            principals=len(new_auth.principals),
            owners=len(new_auth.owners),
        )
        return True
    except (ValueError, OSError, KeyError, TypeError, AttributeError) as error:
        if server.metrics is not None:
            server.metrics.inc_reload(ok=False)
        obs.log_event('reload_failed', error=type(error).__name__)
        return False


def main():
    os.umask(0o077)
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--config',type=Path,required=True)
    parser.add_argument('--ready-file',type=Path)
    parser.add_argument('--test-api-url')
    parser.add_argument('--test-token-file',type=Path)
    parser.add_argument('--test-read-token-file',type=Path)
    parser.add_argument('--cutover-state',action='store_true')
    args=parser.parse_args()
    service_locks=ExitStack()
    try:
        config=json.loads(private_file(args.config).read_text())
        if not isinstance(config, dict):
            raise ValueError('config root must be an object')
        manifest=config['manifest']
        required_manifest={'repo','main_ruleset','freeze_ruleset'}
        optional_manifest={'target_branch','api_base_url'}
        if (not isinstance(manifest,dict)
                or not required_manifest <= set(manifest)
                or not set(manifest) <= (required_manifest | optional_manifest)
                or any(type(manifest[k]) is not int or manifest[k]<=0 for k in ('main_ruleset','freeze_ruleset'))
                or type(config['broker_app_id']) is not int or config['broker_app_id']<=0
                or type(config['publication_ruleset']) is not int or config['publication_ruleset']<=0
                or not re.fullmatch(r'[A-Za-z0-9-]+\[bot\]',config['broker_author'])):
            raise ValueError('broker requires pinned repository, identity and policy IDs')
        forge_adapter.validate_repo_slug(manifest['repo'])
        forge_adapter.validate_target_branch(manifest.get('target_branch','main'))
        manifest_api_url=forge_adapter.validate_github_api_url(manifest.get('api_base_url','https://api.github.com'))
        for owner,worker in config['worker_installations'].items():
            if (not re.fullmatch(r'[A-Za-z0-9-]+\[bot\]',owner)
                    or set(worker)!={'app_id','installation_id'}
                    or any(type(v) is not int or v<=0 for v in worker.values())
                    or worker['app_id']==config['broker_app_id']):
                raise ValueError('invalid worker installation identity')
        if not 0<config.get('policy_ttl_seconds',30)<=30:
            raise ValueError('policy observation lifetime must be at most 30 seconds')
        if config.get('poll_seconds',1)<=0:
            raise ValueError('invalid polling interval')
        if any(type(config.get(k,d)) is not int or not 1<=config.get(k,d)<=1024
               for k,d in (('admission_limit',128),('admission_per_owner',4),
                           ('max_connections',32),('max_handshakes',16))):
            raise ValueError('invalid admission or connection limits')
        if config.get('max_handshakes',16) > config.get('max_connections',32):
            raise ValueError('max_handshakes cannot exceed max_connections')
        if not 0 < config.get('handshake_timeout_seconds', 5.0) <= 60:
            raise ValueError('invalid handshake timeout')
        if not 0 < config.get('request_timeout_seconds', 30.0) <= 300:
            raise ValueError('invalid request timeout')
        if not 0 < config.get('shutdown_timeout_seconds', 10.0) <= 120:
            raise ValueError('invalid shutdown timeout')
        auth_state = build_auth_state(config['principals'])
        root=Path(config['state'])
        root.mkdir(mode=0o700,parents=True,exist_ok=True)
        service_locks.enter_context(ownership.broker_instance(root))
        replica_marker=root/'replicated-authority'
        if replica_marker.exists() and 'replica' not in config:
            raise ValueError('replicated state requires its independent authority')
        replica=None
        if 'replica' in config:
            if args.cutover_state or config.get('app_key') or args.test_token_file or args.test_read_token_file:
                raise ValueError('replicated broker requires the independent writer')
            from task_broker_replica import BrokerReplica
            replica=BrokerReplica(config['replica'],root)
            replica.restore(manifest)
            replica_marker.touch(mode=0o600,exist_ok=True)
        if broker_db.has_sidecars(root/'queue.sqlite'):
            raise ValueError('local SQLite sidecar requires offline recovery')
        if args.cutover_state:
            with queue.writer(root) as db:
                saved=db.execute("SELECT value FROM metadata WHERE key='manifest'").fetchone()
                if not saved:raise ValueError('no existing state to cut over')
                old=json.loads(saved[0])
                if ({k:old.get(k) for k in manifest}!=manifest
                        or set(old)!={'repo','main_ruleset','freeze_ruleset','admission_ruleset','broker_app_id'}
                        or old['broker_app_id']!=config['broker_app_id']):
                    raise ValueError('cutover must preserve repository and original policy identity')
                backup=root/'before-credential-cutover.sqlite'
                if backup.exists():raise ValueError('cutover backup already exists')
                fd, staged_name = tempfile.mkstemp(prefix='.cutover-', dir=root)
                os.close(fd)
                staged = Path(staged_name)
                try:
                    staged.chmod(0o600)
                    with closing(sqlite3.connect(staged)) as copy:
                        db.backup(copy)
                    staged.chmod(0o600)
                    os.link(staged, backup)
                finally:
                    staged.unlink(missing_ok=True)
                with db:
                    db.execute("UPDATE metadata SET value=? WHERE key='manifest'",(queue.encoded(manifest),))
                    db.execute('INSERT INTO events(number,kind,data,created) VALUES (NULL,?,?,?)',
                        ('credential_separation_cutover',queue.encoded({'previous':old,'workers':config['worker_installations']}),time.time()))
            return 0
        # Initialize schema, triggers, and recover interrupted running jobs ONCE
        # under the exclusive authority lock instead of per-request DDL.
        with queue.writer(root) as db:
            broker_db.initialize_broker(db)
            saved=db.execute("SELECT value FROM metadata WHERE key='manifest'").fetchone()
            if saved and json.loads(saved[0])!=manifest:raise ValueError('explicit admission-state cutover required')
            # Claims and publications can precede registration. Checkpoints must
            # carry the same policy binding at every stage of that lifecycle.
            if not saved:
                with db:
                    queue.register_specs(db, manifest, [], {})
            admission.classify_inflight(db)
        if replica:
            replica.sync(force=True)
        tls=ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        tls.minimum_version=ssl.TLSVersion.TLSv1_2
        tls.verify_mode=ssl.CERT_REQUIRED
        tls.load_verify_locations(config['client_ca'])
        tls.load_cert_chain(config['server_cert'],str(private_file(config['server_key'])))
        server=Server((config['listen'],config['port']),Handler)
        server.tls=tls;server.config=config
        server.replica=replica;server.replica_lock=threading.Lock()
        server.slots=threading.BoundedSemaphore(int(config.get('max_connections', 32)))
        server.handshake_slots=threading.BoundedSemaphore(int(config.get('max_handshakes', 16)))
        server.handshake_timeout=float(config.get('handshake_timeout_seconds', 5.0))
        server.request_timeout=float(config.get('request_timeout_seconds', 30.0))
        server.auth=auth_state
        server.metrics=obs.BrokerMetrics()
        server.last_cycle=None;server.last_error=None
        server.policy_lock=threading.Lock();server.policy=None;server.policy_received=0
        server.stopping=threading.Event()
        api_url=args.test_api_url or manifest_api_url
        if not args.test_api_url and forge_adapter.is_loopback_api_url(api_url):
            raise ValueError('production broker requires an HTTPS GitHub or GHES API URL')
        if replica:
            if args.test_api_url:
                if not queue.GitHub(api_url,token='test',observer_token='').local:
                    raise ValueError('replica test provider requires loopback')
            elif config.get('require_policy_observer') is False:
                raise ValueError('production requires a policy observer')
            read_credentials=replica.credentials
            token_source=replica.broker_token
        elif args.test_api_url or args.test_token_file or args.test_read_token_file:
            if not args.test_api_url or not args.test_token_file or not queue.GitHub(api_url,token='test',observer_token='').local:
                raise ValueError('test credentials require an explicit loopback forge')
            token_source=lambda:private_file(args.test_token_file).read_text().strip()
            if not args.test_read_token_file:raise ValueError('separate test reader credential required')
            read_credentials=lambda:(private_file(args.test_read_token_file).read_text().strip(),time.time()+300)
        else:
            if config.get('require_policy_observer') is False:
                raise ValueError('production requires a policy observer')
            token_source=InstallationToken(config['broker_app_id'],config['installation_id'],
                private_file(config['app_key']),manifest['repo'],api_base_url=api_url)
            read_credentials=InstallationToken(config['broker_app_id'],config['installation_id'],
                private_file(config['app_key']),manifest['repo'],
                permissions={'contents':'read','pull_requests':'read'},api_base_url=api_url).credentials
        server.api_url=api_url;server.token_source=token_source;server.read_credentials=read_credentials
        pending_signals={'stop':False,'reload':False}

        def _on_stop(signum, frame):
            pending_signals['stop']=True

        def _on_reload(signum, frame):
            pending_signals['reload']=True

        prev_term=signal.signal(signal.SIGTERM, _on_stop)
        prev_int=signal.signal(signal.SIGINT, _on_stop)
        prev_hup=signal.signal(signal.SIGHUP, _on_reload)
        worker=threading.Thread(target=coordinate,args=(server,token_source,api_url),daemon=True)
        worker.start()
        if args.ready_file:
            # Readers must never observe the empty/partial file created by open.
            with tempfile.NamedTemporaryFile(mode='w',dir=args.ready_file.parent,
                    prefix=args.ready_file.name+'.',delete=False) as ready:
                json.dump({'port':server.server_port},ready)
            Path(ready.name).replace(args.ready_file)
        shutdown_timeout=float(config.get('shutdown_timeout_seconds', 10.0))
        exit_code=0
        try:
            server.timeout=0.1
            while not server.stopping.is_set():
                if pending_signals['stop']:
                    server.stopping.set()
                    break
                if pending_signals['reload']:
                    pending_signals['reload']=False
                    reload_auth(server, args.config)
                server.handle_request()
        except KeyboardInterrupt:
            server.stopping.set()
        finally:
            # Ordered shutdown:
            # (1) stop admission (close listening socket)
            # (2) stop scheduling provider work (stopping Event set)
            # (3) drain in-flight HTTP requests & coordinator, classify running jobs
            # (4) sync committed state to replica if attached
            # (5) close DB connections (all per-op connections already closed)
            # (6) release authority lock last (outer finally)
            server.stopping.set()
            try:
                server.socket.close()
            except OSError:
                pass
            deadline=time.monotonic()+shutdown_timeout
            drained_http=server.drain_connections(timeout=max(0.0, deadline-time.monotonic()))
            worker.join(timeout=max(0.0, deadline-time.monotonic()))
            drained_worker=not worker.is_alive()
            classified=0
            classified_ok=False
            synced=False
            if drained_http and drained_worker:
                try:
                    with queue.writer(root) as db:
                        classified=admission.classify_inflight(db)
                    classified_ok=True
                except (ownership.AuthorityBusy, OSError, sqlite3.Error) as error:
                    obs.log_event('shutdown_classify_failed', error=type(error).__name__)
                if replica:
                    with server.replica_lock:
                        try:
                            replica.sync()
                            synced=True
                        except (OSError, sqlite3.Error) as error:
                            obs.log_event('shutdown_sync_failed', error=type(error).__name__)
                else:
                    synced=True
            try:
                server.server_close()
            except OSError:
                pass
            signal.signal(signal.SIGTERM, prev_term)
            signal.signal(signal.SIGINT, prev_int)
            signal.signal(signal.SIGHUP, prev_hup)
            clean=drained_http and drained_worker and classified_ok and synced
            if not clean:
                exit_code=1
            obs.log_event(
                'shutdown_complete' if clean else 'shutdown_incomplete',
                drained_http=drained_http,
                drained_worker=drained_worker,
                classified=classified,
                classified_ok=classified_ok,
                synced=synced,
            )
    except (ValueError,OSError,KeyError,ownership.AuthorityBusy) as error:
        print(json.dumps({'event':'startup_failed','error':type(error).__name__}),file=sys.stderr)
        return 1
    finally:
        service_locks.close()
    return exit_code


if __name__ == '__main__':
    sys.exit(main())
