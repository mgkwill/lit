"""Independent broker authority replica and GitHub writer fence."""
import argparse
from contextlib import closing
import hashlib
from http.server import BaseHTTPRequestHandler
import json
import os
from pathlib import Path
import re
import signal
import sqlite3
import ssl
import socket
import stat
import sys
import tempfile
import threading
import time
from urllib.error import HTTPError, URLError
from urllib.parse import urlsplit
from urllib.request import HTTPSHandler, Request, build_opener

import broker_db
import broker_observability as obs
import forge_adapter
import github_queue_coordinator as queue
from github_app_credentials import InstallationToken
from task_broker_checkpoint import staging_file, verify_checkpoint

MAX_SNAPSHOT = 128 * 1024 * 1024
WORKER_READ = {'contents':'read','pull_requests':'read'}
BROKER_READ = WORKER_READ | {'administration':'read','actions':'read','checks':'read'}


class ReplicaUnavailable(OSError):
    """Authority could not be confirmed. Do not start an external effect."""


class EndpointUnavailable(ReplicaUnavailable):
    """No endpoint answered a retryable request."""


class Rejected(ValueError):
    pass


def digest(data):
    return hashlib.sha256(data).hexdigest()


class Authority:
    def __init__(self, root, manifest, github, reader, broker_reader):
        self.root = root
        self.manifest = manifest
        forge_adapter.validate_target_branch(manifest.get('target_branch', 'main'))
        if 'api_base_url' in manifest:
            forge_adapter.validate_github_api_url(manifest['api_base_url'])
        self.github = github
        self.reader = reader
        self.broker_reader = broker_reader
        self.lock = threading.Lock()
        with closing(self.db()) as db, db:
            db.execute('''CREATE TABLE IF NOT EXISTS authority (
                id INTEGER PRIMARY KEY CHECK(id=1), holder TEXT NOT NULL, epoch INTEGER NOT NULL,
                revision INTEGER NOT NULL, sha256 TEXT NOT NULL, snapshot BLOB NOT NULL,
                handoff TEXT, binding TEXT NOT NULL)''')
            row = db.execute('SELECT binding FROM authority').fetchone()
            if row and json.loads(row['binding']) != manifest:
                raise ValueError('authority replica repository binding differs')

    def db(self):
        db = sqlite3.connect(self.root / 'replica.sqlite')
        db.row_factory = sqlite3.Row
        db.execute(f'PRAGMA busy_timeout={broker_db.BUSY_TIMEOUT_MS}')
        db.execute('PRAGMA synchronous=FULL')
        return db

    def validate(self, data, previous_data=None):
        with staging_file(self.root) as path:
            path.write_bytes(data)
            verify_checkpoint(path, self.manifest)
            try:
                incoming_rev = broker_db.read_mutation_revision_path_strict(path)
            except (ValueError, sqlite3.Error) as error:
                raise Rejected('malformed incoming mutation revision') from error
            if previous_data is not None:
                with staging_file(self.root) as prev_path:
                    prev_path.write_bytes(previous_data)
                    try:
                        previous_rev = broker_db.read_mutation_revision_path_strict(prev_path)
                    except (ValueError, sqlite3.Error) as error:
                        raise Rejected('malformed stored mutation revision') from error
                    if previous_rev is not None:
                        if incoming_rev is None or incoming_rev < previous_rev:
                            raise Rejected('checkpoint mutation revision regressed')
                        if incoming_rev == previous_rev:
                            if broker_db.logical_digest(path) != broker_db.logical_digest(prev_path):
                                raise Rejected('checkpoint diverged at equal mutation revision')
                            return 'identical'
        return 'advance'

    def head(self, row):
        return {name: row[name] for name in ('holder', 'epoch', 'revision', 'sha256')} | {
            'binding':self.manifest}

    def request(self, actor, route, data, epoch, revision):
        # Promotion and provider submission share the same exclusion boundary.
        # A request already sent to GitHub retains its replicated recovery intent.
        with self.lock, closing(self.db()) as db, db:
            row = db.execute('SELECT holder,epoch,revision,sha256,handoff FROM authority WHERE id=1').fetchone()
            if route == '/bootstrap' and actor == 'manager' and row is None:
                holder = json.loads(data[:data.index(b'\n')])['holder']
                if holder not in ('primary', 'standby'):
                    raise Rejected('invalid initial holder')
                snapshot = data[data.index(b'\n')+1:]
                self.validate(snapshot)
                db.execute('INSERT INTO authority VALUES (1,?,1,0,?,?,NULL,?)',
                           (holder, digest(snapshot), snapshot, queue.encoded(self.manifest)))
                return {'holder':holder,'epoch':1,'revision':0,'sha256':digest(snapshot),'binding':self.manifest}
            if row is None:
                raise Rejected('authority is not initialized')
            if route == '/head':
                return self.head(row)
            if route == '/promote' and actor == 'manager':
                change = json.loads(data)
                handoff = queue.encoded(change)
                if row['handoff'] == handoff:
                    return self.head(row)
                if (set(change) != {'from', 'to', 'epoch', 'request'}
                        or change['from'] != row['holder'] or change['epoch'] != row['epoch']
                        or change['to'] not in ('primary', 'standby') or change['to'] == row['holder']
                        or not re.fullmatch(r'[0-9a-f]{32}', change['request'])):
                    raise Rejected('authority promotion precondition differs')
                db.execute('UPDATE authority SET holder=?,epoch=epoch+1,handoff=? WHERE id=1',
                           (change['to'], handoff))
                return self.head(row) | {'holder':change['to'],'epoch':row['epoch']+1}
            if actor != row['holder'] or epoch != row['epoch']:
                raise Rejected('actor is fenced')
            if route == '/snapshot':
                if revision != row['revision']:
                    raise Rejected('snapshot revision changed')
                return bytes(db.execute('SELECT snapshot FROM authority WHERE id=1').fetchone()[0])
            if route == '/checkpoint':
                checksum = digest(data)
                if revision == row['revision'] - 1 and checksum == row['sha256']:
                    return self.head(row)
                if revision != row['revision']:
                    raise Rejected('checkpoint revision differs')
                if checksum != row['sha256']:
                    previous = bytes(db.execute('SELECT snapshot FROM authority WHERE id=1').fetchone()[0])
                    status = self.validate(data, previous_data=previous)
                    if status == 'identical':
                        return self.head(row) | {'unchanged': True}
                    db.execute('UPDATE authority SET revision=revision+1,sha256=?,snapshot=? WHERE id=1',
                               (checksum, data))
                    return self.head(row) | {'revision':row['revision']+1,'sha256':checksum}
                return self.head(row)
            if revision != row['revision']:
                raise Rejected('provider request revision differs')
            if route in ('/reader','/broker-reader'):
                token, expires = (self.reader if route=='/reader' else self.broker_reader)()
                return {'token': token, 'expires': expires}
            if route == '/provider':
                return self.provider(json.loads(data))
            raise Rejected('unknown replica operation')

    def _verify_queue_target(self, github, node, head, target_branch, *, registered_branches=None):
        query = """query VerifyQueueTarget($id:ID!) {
          node(id:$id) {
            ... on PullRequest {
              id headRefOid headRefName baseRefName
              repository { nameWithOwner }
              headRepository { nameWithOwner }
            }
          }
        }"""
        result = github.api('graphql', {'operationName': 'VerifyQueueTarget', 'query': query, 'variables': {'id': node}})
        pr = ((result or {}).get('data') or {}).get('node') if isinstance(result, dict) else None
        head_ref = pr.get('headRefName', '') if isinstance(pr, dict) else ''
        allowed_branch = bool(re.fullmatch(r'agents/broker/attempt/[0-9a-f]{32}', head_ref))
        if not allowed_branch and registered_branches:
            allowed_branch = head_ref in registered_branches
        if (not isinstance(pr, dict)
                or pr.get('id') != node
                or pr.get('headRefOid') != head
                or pr.get('baseRefName') != target_branch
                or (pr.get('repository') or {}).get('nameWithOwner') != self.manifest['repo']
                or (pr.get('headRepository') or {}).get('nameWithOwner') != self.manifest['repo']
                or not allowed_branch):
            raise Rejected('queue target does not match repository, target branch, or registered proposal')

    def _registered_branches_for_head(self, head, snapshot_raw=None):
        branches = set()
        try:
            raw_bytes = snapshot_raw
            if raw_bytes is None:
                with closing(self.db()) as db:
                    row = db.execute('SELECT snapshot FROM authority WHERE id=1').fetchone()
                raw_bytes = bytes(row['snapshot']) if row and row['snapshot'] else None
            if raw_bytes:
                with staging_file(self.root) as path:
                    path.write_bytes(raw_bytes)
                    with closing(sqlite3.connect(path.resolve().as_uri() + '?mode=ro', uri=True)) as sdb:
                        if sdb.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name='proposals'").fetchone():
                            for (spec_raw,) in sdb.execute('SELECT spec FROM proposals'):
                                spec = json.loads(spec_raw)
                                if spec.get('head') == head and isinstance(spec.get('branch'), str):
                                    branches.add(spec['branch'])
        except (OSError, sqlite3.Error, ValueError):
            pass
        return branches

    def provider(self, request, github=None, snapshot_raw=None):
        if github is None:
            github = self.github()
        target_branch = forge_adapter.validate_target_branch(self.manifest.get('target_branch', 'main'))
        if request == {'operation':'installation'}:
            return github.api('installation/repositories', writer=True)
        if request.get('operation') == 'queue':
            if (set(request) != {'operation','kind','node','head'}
                    or request['kind'] not in ('enqueue', 'dequeue', 'close')
                    or not isinstance(request['node'], str) or not 0 < len(request['node']) <= 256
                    or not isinstance(request['head'], str) or not re.fullmatch(r'[0-9a-f]{40}', request['head'])):
                raise Rejected('invalid queue operation')
            registered = self._registered_branches_for_head(request['head'], snapshot_raw=snapshot_raw)
            self._verify_queue_target(github, request['node'], request['head'], target_branch, registered_branches=registered)
            return github.mutate(request['kind'],request['node'],request['head'])
        if request.get('operation') != 'publish' or set(request) != {'operation','path','payload'}:
            raise Rejected('invalid publication operation')
        path, payload = request['path'], request['payload']
        prefix = 'repos/'+self.manifest['repo']+'/'
        allowed = ('git/blobs','git/trees','git/commits','git/refs','pulls')
        if path not in tuple(prefix+item for item in allowed) or not isinstance(payload,dict):
            raise Rejected('publication target is outside this repository')
        branch = r'agents/broker/attempt/[0-9a-f]{32}'
        if path == prefix+'git/refs' and not re.fullmatch('refs/heads/'+branch,payload.get('ref','')):
            raise Rejected('ref is outside the broker namespace')
        if path == prefix+'pulls' and (payload.get('base') != target_branch or not re.fullmatch(branch,payload.get('head',''))):
            raise Rejected('pull request is outside the broker namespace')
        return github.api(path,payload,writer=True)


class Client:
    def __init__(self, config):
        self.url = config['url']
        extra = config.get('alternates', [])
        if not isinstance(extra,list) or len(extra)>4 or not all(isinstance(url,str) for url in extra):
            raise ValueError('invalid replica alternate origins')
        self.urls = list(dict.fromkeys([self.url,*extra]))
        self.active_url = self.url
        for url in self.urls:
            origin = urlsplit(url)
            if (origin.scheme != 'https' or not origin.hostname or origin.username is not None
                    or origin.path or origin.query or origin.fragment):
                raise ValueError('replica requires a pinned HTTPS origin')
        ctx = ssl.create_default_context(cafile=config['ca'])
        ctx.load_cert_chain(config['cert'],config['key'])
        self.opener = build_opener(queue.NoRedirect(),HTTPSHandler(context=ctx))

    def call(self, route, data=None, epoch=None, revision=None, binary=False, *, probe=False):
        if isinstance(data,dict):
            data = queue.encoded(data).encode()
        headers = {}
        if epoch is not None:
            headers = {'X-Lit-Epoch':str(epoch),'X-Lit-Revision':str(revision)}
        retryable = route in ('/head','/snapshot','/backup','/reader','/broker-reader','/checkpoint','/promote')
        for url in dict.fromkeys([self.active_url,*self.urls]):
            timeout = 45 if not probe and (len(self.urls)==1 or route in ('/provider','/promote')) else 3
            try:
                with self.opener.open(Request(url+route,data,headers),timeout=timeout) as response:
                    raw_reply = response.read(MAX_SNAPSHOT+1)
                    if len(raw_reply) > MAX_SNAPSHOT:
                        raise ReplicaUnavailable('authority response too large')
                    result = raw_reply if binary else json.loads(raw_reply)
            except HTTPError as error:
                with error:
                    if route == '/provider' and error.headers.get('X-Lit-Provider') == 'github':
                        raise queue.ApiError(error.code) from None
                    if retryable and error.code==503:
                        continue
                raise ReplicaUnavailable('independent authority unavailable or fenced') from None
            except OSError as error:
                cause = error.reason if isinstance(error,URLError) else error
                if isinstance(cause,ssl.SSLCertVerificationError):
                    raise ReplicaUnavailable('authority TLS verification failed') from None
                if retryable or isinstance(cause,(ConnectionRefusedError,socket.gaierror)):
                    continue
                raise ReplicaUnavailable('independent authority response unavailable') from None
            except ValueError:
                raise ReplicaUnavailable('invalid authority response') from None
            self.active_url = url
            return result
        raise EndpointUnavailable('independent authority response unavailable')


class BrokerReplica:
    def __init__(self, settings, root):
        self.client = Client(settings)
        self.actor = settings['actor']
        self.root = Path(root)
        self.state = None
        self.pending = None
        self._pending_meta = None
        self._last_synced_revision = None
        self._last_synced_stat = None
        self._last_synced_logical = None
        self.sync_backups = 0
        self.sync_uploads = 0
        self.sync_skips = 0
        self.sync_errors = 0

    def stats(self):
        return {
            'backups': self.sync_backups,
            'uploads': self.sync_uploads,
            'skips': self.sync_skips,
            'errors': self.sync_errors,
        }

    def restore(self, manifest):
        head = self.client.call('/head')
        if head['holder'] != self.actor or head['binding'] != manifest:
            raise ReplicaUnavailable('broker is fenced or repository binding differs')
        data = self.client.call('/snapshot',epoch=head['epoch'],revision=head['revision'],binary=True)
        if len(data)>MAX_SNAPSHOT or digest(data)!=head['sha256']:
            raise ReplicaUnavailable('replicated snapshot digest differs')
        with staging_file(self.root) as path:
            path.write_bytes(data)
            verify_checkpoint(path,manifest)
            with path.open('rb') as source:
                os.fsync(source.fileno())
            if broker_db.has_sidecars(self.root/'queue.sqlite'):
                raise ReplicaUnavailable('local SQLite sidecar requires offline recovery')
            os.replace(path,self.root/'queue.sqlite')
            directory=os.open(self.root,os.O_RDONLY)
            try:
                os.fsync(directory)
            finally:
                os.close(directory)
        self.state = head
        self.pending = None
        self._pending_meta = None
        self._last_synced_revision = None
        self._last_synced_stat = None
        self._last_synced_logical = None

    def confirm(self):
        if self.pending is not None:
            self.flush()
        db_path = self.root / 'queue.sqlite'
        if self._last_synced_revision is not None:
            if not db_path.is_file():
                self.sync_errors += 1
                raise ReplicaUnavailable('local authority database missing')
            if broker_db.has_sidecars(db_path):
                self.sync_errors += 1
                raise ReplicaUnavailable('local SQLite sidecar requires offline recovery')
            try:
                sig = self._file_signature(db_path)
                local_rev = broker_db.read_mutation_revision_path(db_path)
            except (OSError, sqlite3.Error):
                self.sync_errors += 1
                raise ReplicaUnavailable('local mutation revision unavailable') from None
            if local_rev is None or local_rev < self._last_synced_revision:
                self.sync_errors += 1
                raise ReplicaUnavailable('local mutation revision regressed')
            if (self._last_synced_logical is not None
                    and local_rev == self._last_synced_revision
                    and sig != self._last_synced_stat):
                try:
                    cur_logical = broker_db.logical_digest(db_path)
                except (OSError, sqlite3.Error):
                    self.sync_errors += 1
                    raise ReplicaUnavailable('local authority verification failed') from None
                if cur_logical != self._last_synced_logical:
                    self.sync_errors += 1
                    raise ReplicaUnavailable('local authority database diverged')
        if self.client.call('/head') != self.state:
            raise ReplicaUnavailable('broker no longer holds replicated authority')

    def flush(self):
        if self.pending is None:
            return
        pending_sha = digest(self.pending)
        try:
            result = self.send('/checkpoint',self.pending)
        except BaseException:
            self.sync_errors += 1
            raise
        uploaded = result.get('sha256') == pending_sha
        confirmed_unchanged = (
            result.get('unchanged') is True
            and result.get('revision') == self.state['revision']
            and result.get('sha256') == self.state['sha256']
        )
        if (result.get('epoch') != self.state['epoch']
                or result.get('holder') != self.actor
                or not (uploaded or confirmed_unchanged)):
            self.sync_errors += 1
            raise ReplicaUnavailable('replica acknowledged different authority')
        self.state = {k: result[k] for k in ('holder', 'epoch', 'revision', 'sha256', 'binding')}
        meta = self._pending_meta
        self.pending = None
        self._pending_meta = None
        if meta is not None:
            rev, sig, logical = meta
            if rev is not None and (self._last_synced_revision is None or rev >= self._last_synced_revision):
                self._last_synced_revision = rev
                self._last_synced_stat = sig
                self._last_synced_logical = logical
        if uploaded:
            self.sync_uploads += 1

    def _file_signature(self, path):
        info = path.stat()
        return (info.st_ino, info.st_size, info.st_mtime_ns)

    def sync(self, *, force=False):
        self.flush()
        db_path = self.root / 'queue.sqlite'
        # Fail closed on unexpected sidecars or unreadable/missing mutation_revision.
        if broker_db.has_sidecars(db_path):
            self.sync_errors += 1
            raise ReplicaUnavailable('local SQLite sidecar requires offline recovery')
        try:
            rev_before = broker_db.read_mutation_revision_path(db_path)
            sig_before = self._file_signature(db_path)
        except (OSError, sqlite3.Error):
            self.sync_errors += 1
            raise ReplicaUnavailable('local mutation revision unavailable') from None
        if rev_before is None:
            self.sync_errors += 1
            raise ReplicaUnavailable('local mutation revision unavailable')
        if self._last_synced_revision is not None and rev_before < self._last_synced_revision:
            self.sync_errors += 1
            raise ReplicaUnavailable('local mutation revision regressed')
        if (not force and self.pending is None
                and rev_before == self._last_synced_revision
                and sig_before == self._last_synced_stat):
            self.sync_skips += 1
            return False
        try:
            with tempfile.TemporaryDirectory(dir=self.root) as directory:
                path = Path(directory)/'snapshot.sqlite'
                with closing(sqlite3.connect(db_path)) as source, closing(sqlite3.connect(path)) as target:
                    source.execute(f'PRAGMA busy_timeout={broker_db.BUSY_TIMEOUT_MS}')
                    source.backup(target)
                logical = broker_db.logical_digest(path)
                self.pending = path.read_bytes()
                self._pending_meta = (rev_before, sig_before, logical)
            self.sync_backups += 1
            if digest(self.pending) == self.state['sha256']:
                self.pending = None
                self._pending_meta = None
                self._last_synced_revision = rev_before
                self._last_synced_stat = sig_before
                self._last_synced_logical = logical
            else:
                self.flush()
            return True
        except ReplicaUnavailable:
            raise
        except (OSError, sqlite3.Error):
            self.sync_errors += 1
            raise

    def send(self, path, data=None):
        return self.client.call(path,data,epoch=self.state['epoch'],revision=self.state['revision'])

    def credentials(self):
        result = self.send('/reader')
        return result['token'],result['expires']

    def broker_token(self):
        return self.send('/broker-reader')['token']


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def dispatch(self):
        started = time.monotonic()
        request_id = obs.normalize_request_id(self.headers.get('X-Request-ID'))
        self._request_id = request_id
        self._response_status = None
        self._error_code = None
        actor = None
        try:
            actor = self.server.actors.get(digest(self.connection.getpeercert(binary_form=True)))
            if actor is None or self.headers.get('Origin'):
                return self.reply(403,{'error':'forbidden'})
            get = ('/head','/snapshot','/backup','/reader','/broker-reader')
            post = ('/bootstrap','/checkpoint','/promote','/provider')
            if self.path not in (get if self.command=='GET' else post):
                return self.reply(404,{'error':'unknown_replica_operation'})
            length = int(self.headers.get('Content-Length','0'))
            if not 0<=length<=MAX_SNAPSHOT or len(self.headers.get_all('Content-Length',[]))>1 or self.headers.get('Transfer-Encoding'):
                raise Rejected('invalid replica request length')
            data = self.rfile.read(length)
            if len(data)!=length:
                raise Rejected('truncated replica request')
            result = self.server.authority.request(actor,self.path,data,
                int(self.headers.get('X-Lit-Epoch','0')),int(self.headers.get('X-Lit-Revision','-1')))
            return self.reply(200,result)
        except queue.ApiError as error:
            return self.reply(error.code,{'error':'provider_denied'},provider=True)
        except (ValueError,KeyError,TypeError,sqlite3.Error):
            return self.reply(409,{'error':'replica_request_rejected'})
        except (OSError,RuntimeError):
            return self.reply(503,{'error':'replica_unavailable'})
        finally:
            obs.log_event(
                'replica_http_request',
                request_id=request_id,
                method=self.command,
                route=obs.normalize_replica_route(urlsplit(self.path).path),
                status=self._response_status or 500,
                actor=actor or 'anonymous',
                duration_ms=round((time.monotonic() - started) * 1000.0, 3),
                error=self._error_code,
            )

    def reply(self, code, data, provider=False):
        self._response_status = code
        if isinstance(data, dict) and 'error' in data:
            self._error_code = data['error']
        raw = data if isinstance(data,bytes) else queue.encoded(data).encode()
        self.send_response(code)
        self.send_header('Content-Type','application/octet-stream' if isinstance(data,bytes) else 'application/json')
        self.send_header('Content-Length',str(len(raw)))
        self.send_header('Cache-Control','no-store')
        self.send_header('X-Request-ID', getattr(self, '_request_id', ''))
        if provider:
            self.send_header('X-Lit-Provider','github')
        self.end_headers()
        self.wfile.write(raw)

    do_GET = dispatch
    do_POST = dispatch


def main():
    from task_broker import Server, private_file
    from task_ownership import state_lock
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--config',type=Path,required=True)
    parser.add_argument('--test-api-url')
    parser.add_argument('--test-token-file',type=Path)
    parser.add_argument('--test-read-token-file',type=Path)
    args = parser.parse_args()
    os.umask(0o077)
    config = json.loads(private_file(args.config).read_text())
    root = Path(config['state'])
    root.mkdir(mode=0o700,parents=True,exist_ok=True)
    mode = root.lstat().st_mode
    if not stat.S_ISDIR(mode) or mode & 0o077:
        raise ValueError('replica state requires a private directory')
    roles = list(config['actors'].values())
    required = {'manager','primary','standby'}
    optional = {'backup'} if config.get('quorum') else set()
    if (not required<=set(roles)<=required|optional or roles.count('primary')!=1 or roles.count('standby')!=1
            or not all(re.fullmatch(r'[0-9a-f]{64}',fingerprint) for fingerprint in config['actors'])):
        raise ValueError('replica needs distinct manager, primary and standby identities')
    repo = config['manifest']['repo']
    target_branch = forge_adapter.validate_target_branch(config['manifest'].get('target_branch', 'main'))
    api_base_url = forge_adapter.validate_github_api_url(config['manifest'].get('api_base_url', 'https://api.github.com'))
    quorum = config.get('quorum')
    if args.test_api_url:
        if quorum:
            raise ValueError('live quorum requires scoped GitHub credentials')
        if not queue.GitHub(args.test_api_url,token='test',observer_token='',target_branch=target_branch).local:
            raise ValueError('test provider requires loopback')
        def github():
            return queue.GitHub(args.test_api_url,token=private_file(args.test_token_file).read_text().strip(),observer_token='',target_branch=target_branch)
        reader = lambda:(private_file(args.test_read_token_file).read_text().strip(),time.time()+300)
        broker_reader = reader
    else:
        if args.test_token_file or args.test_read_token_file:
            raise ValueError('test credentials require a loopback provider')
        if forge_adapter.is_loopback_api_url(api_base_url):
            raise ValueError('production replica requires an HTTPS GitHub or GHES API URL')
        key = private_file(config['app_key'])
        writer = InstallationToken(config['broker_app_id'],config['installation_id'],key,repo,api_base_url=api_base_url)
        reader = InstallationToken(config['broker_app_id'],config['installation_id'],key,repo,
            permissions=WORKER_READ,api_base_url=api_base_url).credentials
        broker_reader = InstallationToken(config['broker_app_id'],config['installation_id'],key,repo,
            permissions=BROKER_READ,api_base_url=api_base_url).credentials
        def github(token=None):
            return queue.GitHub(api_base_url,token=token if token is not None else writer(),observer_token='',target_branch=target_branch)
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.minimum_version = ssl.TLSVersion.TLSv1_2
    ctx.verify_mode = ssl.CERT_REQUIRED
    ctx.load_verify_locations(config['client_ca'])
    ctx.load_cert_chain(config['server_cert'],str(private_file(config['server_key'])))
    with state_lock(root,'replica-service.lock','replica already running'), Server((config['listen'],config['port']),Handler) as server:
        server.tls = ctx
        server.slots = threading.BoundedSemaphore(16)
        server.handshake_slots = threading.BoundedSemaphore(8)
        server.handshake_timeout = config.get('handshake_timeout_seconds', 5.0)
        server.request_timeout = config.get('request_timeout_seconds', 30.0)
        server.stopping = threading.Event()
        if quorum:
            from task_broker_quorum import EtcdStore, QuorumAuthority
            server.authority = QuorumAuthority(root,config['manifest'],EtcdStore(quorum,repo),
                                               lambda:writer.mint()[0],reader,broker_reader,github,
                                               api_base_url=api_base_url)
        else:
            server.authority = Authority(root,config['manifest'],github,reader,broker_reader)
        server.actors = config['actors']
        pending_signals = {'stop': False}

        def _on_stop(signum, frame):
            pending_signals['stop'] = True

        prev_term = signal.signal(signal.SIGTERM, _on_stop)
        prev_int = signal.signal(signal.SIGINT, _on_stop)
        print(json.dumps({'port':server.server_port}),flush=True)
        shutdown_timeout = float(config.get('shutdown_timeout_seconds', 10.0))
        drained = False
        try:
            server.timeout = 0.1
            while not server.stopping.is_set():
                if pending_signals['stop']:
                    server.stopping.set()
                    break
                server.handle_request()
        except KeyboardInterrupt:
            server.stopping.set()
        finally:
            # Ordered shutdown: (1) stop admission, (2) drain in-flight requests,
            # (3) close sockets/DB handles, (4) release replica-service.lock last.
            server.stopping.set()
            try:
                server.socket.close()
            except OSError:
                pass
            drained = server.drain_connections(timeout=shutdown_timeout)
            signal.signal(signal.SIGTERM, prev_term)
            signal.signal(signal.SIGINT, prev_int)
            if drained:
                obs.log_event('shutdown_complete', service='lit-task-broker-replica', drained=True)
            else:
                obs.log_event('shutdown_incomplete', service='lit-task-broker-replica', drained=False)
    return 0 if drained else 1


if __name__ == '__main__':
    sys.exit(main())
