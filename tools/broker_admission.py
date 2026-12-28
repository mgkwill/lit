"""Durable bounded broker admission with round-robin turns per logical owner.

Only queued jobs may start. A process interrupted in 'running' never replays a
GitHub mutation, even if the interruption preceded the first provider call.
"""
import base64
from contextlib import contextmanager
import fcntl
import hashlib
import hmac
import json
import math
import os
from pathlib import Path
import re
import secrets
import stat
import tempfile
import threading
import time
import github_queue_coordinator as queue
import task_ownership as ownership


REGULAR_MODES = ('100644', '100755')
ARTIFACT_KINDS = ('lit_bundle', 'patchset')
MAX_ARTIFACT_BYTES = 16 * 1024 * 1024
MAX_ARTIFACT_STORE_BYTES = 256 * 1024 * 1024
MAX_ARTIFACT_COUNT = 256
ARTIFACT_TTL_SECONDS = 24 * 3600
_SHA256_RE = re.compile(r'^[0-9a-f]{64}$')
_SHA1_RE = re.compile(r'^[0-9a-f]{40}$')
_CLAIM_RE = re.compile(r'^[0-9a-f]{32}$')


class Rejected(RuntimeError):
    def __init__(self, code, status=409, retryable=False):
        self.code, self.status, self.retryable = code, status, retryable
        super().__init__(code)


def _has_valid_receipt(row, expected_digest):
    if not row or row['phase'] != 'published' or row['digest'] != expected_digest:
        return False
    raw = row['receipt']
    if not isinstance(raw, str) or not raw:
        return False
    try:
        parsed = json.loads(raw)
    except (TypeError, ValueError):
        return False
    return isinstance(parsed, dict) and bool(parsed)


def classify_inflight(db):
    # Published receipts are authoritative; everything else running at restart
    # or shutdown drain is uncertain. Queued jobs have no external intent and
    # remain executable. Keep artifact_manifests synchronized on terminal transitions.
    with db:
        rows = db.execute("SELECT id, claim, digest FROM publication_jobs WHERE phase='running'").fetchall()
        for row in rows:
            pub = db.execute("SELECT phase, digest, receipt FROM publications WHERE claim=?", (row['claim'],)).fetchone()
            if _has_valid_receipt(pub, row['digest']):
                db.execute("UPDATE publication_jobs SET phase='done', error=NULL WHERE id=?", (row['id'],))
                db.execute("UPDATE artifact_manifests SET phase='done' WHERE claim=? AND phase='bound'", (row['claim'],))
            else:
                db.execute(
                    "UPDATE publication_jobs SET phase='unknown', error='publication_outcome_unknown' WHERE id=?",
                    (row['id'],),
                )
    return len(rows)


def initialize(db):
    import broker_db
    broker_db.initialize_admission(db)
    classify_inflight(db)


def request(body):
    expected={'task','generation','claim','base','capability','request','files'}
    if (set(body)!=expected or any(not isinstance(body[k],str) for k in ('task','claim','base','capability','request'))
            or type(body['generation']) is not int or body['generation']<=0
            or not re.fullmatch(r'[0-9a-f]{32}',body['claim'])
            or not re.fullmatch(r'[0-9a-f]{40}',body['base'])
            or not 0<len(body['task'])<=256 or not 0<len(body['request'])<=256
            or not isinstance(body['files'],list) or not 0<len(body['files'])<=32):
        raise Rejected('invalid_publication',400)
    paths=set()
    for file in body['files']:
        if not isinstance(file,dict) or not isinstance(file.get('path'),str):
            raise Rejected('invalid_publication',400)
        path=file['path']
        parts=[p.casefold().rstrip(' .') for p in path.split('/')]
        if (len(path)>1024 or '\\' in path or '\0' in path
                or any(p in ('','.git','git~1') for p in parts)
                or parts==['.github'] or parts[:2]==['.github','workflows']):
            raise Rejected('invalid_publication_path',400)
        if path in paths:
            raise Rejected('duplicate_publication_path',400)
        paths.add(path)
        validate_file(file)
    for path in paths:
        parts=path.split('/')
        if any('/'.join(parts[:i]) in paths for i in range(1,len(parts))):
            raise Rejected('overlapping_publication_paths',400)
    public={k:v for k,v in body.items() if k!='capability'}
    return public, hashlib.sha256(queue.encoded(public).encode()).hexdigest()


def validate_file(file):
    try:
        file['path'].encode('utf-8')
        if set(file)=={'path','delete'} and file['delete'] is True:
            return
        if 'mode' in file and file['mode'] not in REGULAR_MODES:
            raise ValueError
        if set(file)=={'path','mode'}:
            return
        if (set(file)-{'path','content','encoding','mode'}
                or not isinstance(file.get('content'),str)):
            raise ValueError
        encoding=file.get('encoding','utf-8')
        content=file['content'].encode('utf-8')
        if encoding=='utf-8':
            return
        if encoding=='base64' and base64.b64encode(base64.b64decode(content,validate=True))==content:
            return
    except ValueError:
        pass
    raise Rejected('invalid_publication',400)


def active(db, principal, claim_id, capability=None):
    row=db.execute('SELECT * FROM claims WHERE claim=?',(claim_id,)).fetchone()
    if not row or row['owner']!=principal['owner']:raise Rejected('wrong_owner',403)
    if row['phase']!='active':raise Rejected('assignment_revoked')
    if capability is not None and not hmac.compare_digest(capability.encode(),ownership.token(db,claim_id).encode()):
        raise Rejected('invalid_capability',403)
    return row


def poll_delay(db, *, publication):
    """Pace read traffic during a burst while keeping small queues responsive."""
    if publication:
        backlog = db.execute("SELECT count(*) FROM publication_jobs WHERE phase IN ('queued','running')").fetchone()[0]
        return min(12, max(1, (backlog + 3) // 4))
    backlog = db.execute("SELECT count(*) FROM registration_jobs WHERE phase='queued'").fetchone()[0]
    return min(6, max(1, (backlog + 7) // 8))


def status(db,principal,claim_id):
    active(db,principal,claim_id)
    job=db.execute('SELECT * FROM publication_jobs WHERE claim=?',(claim_id,)).fetchone()
    if not job:raise Rejected('publication_not_found',404)
    if job['phase']=='done':
        published=db.execute("SELECT phase, digest, receipt FROM publications WHERE claim=?",(claim_id,)).fetchone()
        if not _has_valid_receipt(published, job['digest']):raise Rejected('publication_outcome_unknown')
        return 200,json.loads(published['receipt'])
    if job['phase'] in ('unknown','rejected'):
        raise Rejected(job['error'] or 'publication_outcome_unknown')
    return 202,{'operation':claim_id,'state':job['phase'],'retryable':False,
        'poll_after_seconds':max(poll_delay(db, publication=True), min(5, math.ceil(job['next_at']-time.time()))),
        'status_path':'/publication?claim='+claim_id,
        'blocked_reason':job['error']}


def submit(server,principal,body):
    payload,digest=request(body)
    root=Path(server.config['state'])
    with queue.database(root) as db:
        # A short SQLite transaction admits requests even while remote writes
        # hold the coordinator writer lock. Capabilities never enter this table.
        db.execute('BEGIN IMMEDIATE')
        try:
            row=active(db,principal,body['claim'],body['capability'])
            if any(row[k]!=body[k] for k in ('task','generation','base')):raise Rejected('assignment_mismatch')
            job=db.execute('SELECT * FROM publication_jobs WHERE claim=?',(row['claim'],)).fetchone()
            if job:
                if job['digest']!=digest:raise Rejected('publication_request_conflict')
            else:
                previous=db.execute('SELECT * FROM publications WHERE claim=?',(row['claim'],)).fetchone()
                if previous:
                    if previous['digest']!=digest:raise Rejected('publication_request_conflict')
                    phase='done' if previous['phase']=='published' else 'unknown'
                else:
                    phase='queued'
                    total=db.execute("SELECT count(*) FROM publication_jobs WHERE phase IN ('queued','running')").fetchone()[0]
                    own=db.execute("SELECT count(*) FROM publication_jobs WHERE owner=? AND phase IN ('queued','running')",(principal['owner'],)).fetchone()[0]
                    if total>=server.config.get('admission_limit',128) or own>=server.config.get('admission_per_owner',4):
                        raise Rejected('admission_full',429,True)
                    if row['proposal'] is not None:raise Rejected('attempt_already_bound')
                db.execute('INSERT INTO publication_jobs(claim,owner,digest,payload,phase,error) VALUES (?,?,?,?,?,?)',
                    (row['claim'],row['owner'],digest,queue.encoded(payload),phase,
                     'publication_outcome_unknown' if phase=='unknown' else None))
            db.commit()
        except BaseException:
            db.rollback();raise
        return status(db,principal,row['claim'])


def run_one(server,publish):
    root=Path(server.config['state'])
    with queue.writer(root) as db:
        heads={}
        for row in db.execute("SELECT * FROM publication_jobs WHERE phase='queued' ORDER BY id"):
            heads.setdefault(row['owner'],row)
        ready=[row for row in heads.values() if row['next_at']<=time.time()]
        job = next_owner_job(db, ready, 'admission_last_owner')
        if not job:
            return False
        owner = job['owner']
        with db:
            db.execute("UPDATE publication_jobs SET phase='running' WHERE id=?", (job['id'],))
            save_turn(db, 'admission_last_owner', owner)
        try:
            if owner not in server.owners:raise Rejected('identity_revoked')
            claim=active(db,{'owner':owner},job['claim'])
            body=json.loads(job['payload'])|{'capability':ownership.token(db,claim['claim'])}
            is_v4 = body.get('api_version') == 4
            if is_v4:
                v4_publisher = getattr(server, 'v4_publisher', None)
                if not callable(v4_publisher):
                    raise Rejected('v4_publisher_unconfigured', 501, False)
                v4_publisher(server, {'owner': owner}, body, db=db)
                pub = db.execute(
                    "SELECT phase, digest, receipt FROM publications WHERE claim=?",
                    (job['claim'],),
                ).fetchone()
                if not _has_valid_receipt(pub, job['digest']):
                    raise RuntimeError('v4 publisher did not record a durable publication receipt')
                with db:
                    db.execute(
                        "UPDATE artifact_manifests SET phase='done' WHERE claim=? AND phase='bound'",
                        (job['claim'],),
                    )
            else:
                publish(server,{'owner':owner},body,db=db)
        except Exception as error:
            previous=db.execute('SELECT phase,digest,receipt FROM publications WHERE claim=?',(job['claim'],)).fetchone()
            if previous:
                if _has_valid_receipt(previous, job['digest']):
                    phase='done';code=None
                else:
                    phase='unknown';code='publication_outcome_unknown'
            elif isinstance(error,Rejected):
                phase='rejected';code=error.code
            else:
                # No publication intent exists: no provider mutation was started.
                phase='queued';code='publication_precondition_unavailable'
                try:active(db,{'owner':owner},job['claim'])
                except Rejected as revoked:phase='rejected';code=revoked.code
            with db:
                db.execute('UPDATE publication_jobs SET phase=?,error=?,next_at=? WHERE id=?',
                           (phase,code,time.time()+5,job['id']))
                if phase in ('done', 'rejected'):
                    db.execute(
                        "UPDATE artifact_manifests SET phase=? WHERE claim=? AND phase='bound'",
                        (phase, job['claim']),
                    )
        else:
            with db:
                db.execute("UPDATE publication_jobs SET phase='done',error=NULL,payload='{}' WHERE id=?",(job['id'],))
                db.execute(
                    "UPDATE artifact_manifests SET phase='done' WHERE claim=? AND phase='bound'",
                    (job['claim'],),
                )
        return True



def next_owner_job(db, jobs, cursor):
    """Take the oldest eligible job for the next owner in cyclic order."""
    heads = {}
    for job in jobs:
        heads.setdefault(job['owner'], job)
    if not heads:
        return None
    last = db.execute("SELECT value FROM metadata WHERE key=?", (cursor,)).fetchone()
    owners = sorted(heads)
    owner = next((name for name in owners if not last or name > last[0]), owners[0])
    return heads[owner]


def save_turn(db, cursor, owner):
    db.execute("""INSERT INTO metadata VALUES (?,?)
        ON CONFLICT(key) DO UPDATE SET value=excluded.value""", (cursor, owner))


def registration_status(db, principal, claim_id):
    active(db, principal, claim_id)
    job = db.execute("SELECT spec,phase,error FROM registration_jobs WHERE claim=?", (claim_id,)).fetchone()
    if not job:
        raise Rejected('registration_not_found', 404)
    if job['phase'] == 'done':
        return 200, {'registered': json.loads(job['spec'])['number']}
    if job['phase'] == 'rejected':
        raise Rejected(job['error'])
    return 202, {'operation': claim_id, 'state': 'queued', 'retryable': False,
                 'poll_after_seconds': poll_delay(db, publication=False), 'status_path': '/registration?claim='+claim_id}


def verify_registration(db, config, principal, spec, capability=None):
    claim = active(db, principal, spec['claim'], capability)
    if any(claim[k] != spec[k] for k in ('task', 'generation', 'base')):
        raise Rejected('assignment_mismatch')
    if spec['author'] != principal['owner']:
        published = db.execute("SELECT receipt FROM publications WHERE claim=? AND phase='published'",
                               (spec['claim'],)).fetchone()
        if spec['author'] != config['broker_author'] or not published or json.loads(published[0]) != spec:
            raise Rejected('unproven_broker_publication', 403)
    return claim


def submit_registration(server, principal, body):
    required = {'number', 'head', 'branch', 'author', 'task', 'generation', 'claim', 'base'}
    spec = body.get('proposal')
    if (set(body) != {'proposal', 'capability'} or not isinstance(body['capability'], str)
            or not isinstance(spec, dict) or spec.keys() not in (required, required | {'agent'})
            or any(not isinstance(spec[k], str) for k in required - {'number', 'generation'})
            or type(spec['generation']) is not int or not re.fullmatch(r'[0-9a-f]{32}', spec['claim'])):
        raise Rejected('invalid_registration')
    owner = principal['owner']
    if spec.get('agent', spec['author']) != owner:
        raise Rejected('wrong_owner', 403)
    config = server.config
    queue.validate_registration(config['manifest'], [spec])
    claim_id = spec['claim']
    encoded = queue.encoded(spec)
    with queue.database(Path(config['state'])) as db:
        with db:
            db.execute('BEGIN IMMEDIATE')
            claim = verify_registration(db, config, principal, spec, body['capability'])
            existing = db.execute("SELECT spec FROM registration_jobs WHERE claim=?", (claim_id,)).fetchone()
            if existing:
                if existing['spec'] != encoded:
                    raise Rejected('registration_request_conflict')
            elif claim['proposal'] is not None:
                saved = db.execute("SELECT spec FROM proposals WHERE number=?", (claim['proposal'],)).fetchone()
                if not saved or saved['spec'] != encoded:
                    raise Rejected('attempt_already_bound')
                return 200, {'registered': claim['proposal']}
            else:
                total, own = db.execute("""SELECT count(*), count(CASE WHEN owner=? THEN 1 END)
                    FROM registration_jobs WHERE phase='queued'""", (owner,)).fetchone()
                if total >= config.get('admission_limit', 128) or own >= config.get('admission_per_owner', 4):
                    raise Rejected('registration_full', 429, True)
                db.execute("INSERT INTO registration_jobs(claim,owner,spec,phase) VALUES (?,?,?,'queued')",
                           (claim_id, owner, encoded))
        return registration_status(db, principal, claim_id)


def run_registration(server):
    config = server.config
    root = Path(config['state'])
    cursor = 'registration_last_owner'
    with queue.writer(root) as db:
        jobs = db.execute("SELECT * FROM registration_jobs WHERE phase='queued' ORDER BY id")
        job = next_owner_job(db, jobs, cursor)
        if not job:
            return False
        owner, claim_id = job['owner'], job['claim']
        spec = json.loads(job['spec'])
        try:
            with ownership.fence(root, spec['task']), db:
                db.execute('BEGIN IMMEDIATE')
                if owner not in server.owners:
                    raise Rejected('identity_revoked')
                verify_registration(db, config, {'owner': owner}, spec)
                queue.register_specs(db, config['manifest'], [spec],
                                     {claim_id: ownership.token(db, claim_id)})
                db.execute("UPDATE registration_jobs SET phase='done' WHERE id=?", (job['id'],))
                save_turn(db, cursor, owner)
        except ownership.AuthorityBusy:
            with db:
                save_turn(db, cursor, owner)
        except (Rejected, ValueError) as error:
            code = error.code if isinstance(error, Rejected) else 'registration_rejected'
            with db:
                db.execute("UPDATE registration_jobs SET phase='rejected',error=? WHERE id=?",
                           (code, job['id']))
                save_turn(db, cursor, owner)
        else:
            queue.output(event='registration_completed', number=spec['number'], ts=queue.utc_timestamp())
        return True


# ─── v4 Content-Addressed Artifact Storage & Proposals ───────────────────────

def _ensure_private_dir(path):
    path = Path(path)
    if os.path.lexists(path):
        info = path.lstat()
        if not stat.S_ISDIR(info.st_mode):
            raise Rejected('artifact_store_blocked', 503)
        if info.st_mode & 0o077:
            os.chmod(path, 0o700)
    else:
        path.mkdir(mode=0o700, parents=False, exist_ok=True)
        os.chmod(path, 0o700)
    return path


def _artifact_object_path(state_dir, sha256_digest, *, create_dirs=False):
    if not isinstance(sha256_digest, str) or not _SHA256_RE.fullmatch(sha256_digest):
        raise Rejected('invalid_artifact_digest', 400)
    root = Path(state_dir) / 'artifacts'
    sha_dir = root / 'sha256'
    fanout = sha_dir / sha256_digest[:2]
    target = fanout / sha256_digest
    if create_dirs:
        _ensure_private_dir(root)
        _ensure_private_dir(sha_dir)
        _ensure_private_dir(fanout)
    else:
        for directory in (root, sha_dir, fanout):
            if not os.path.lexists(directory):
                raise Rejected('artifact_not_found', 404)
            if not stat.S_ISDIR(directory.lstat().st_mode):
                raise Rejected('artifact_store_blocked', 503)
    if os.path.lexists(target) and not stat.S_ISREG(target.lstat().st_mode):
        raise Rejected('artifact_store_blocked', 503)
    return target


def _open_dir_nofollow(path):
    flags = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW
    try:
        return os.open(path, flags)
    except FileNotFoundError:
        raise Rejected('artifact_not_found', 404) from None
    except OSError:
        raise Rejected('artifact_store_blocked', 503) from None


def _validate_artifact_rel_path(path):
    if not isinstance(path, str) or len(path) > 1024 or '\\' in path or '\0' in path:
        raise Rejected('invalid_publication_path', 400)
    parts = [p.casefold().rstrip(' .') for p in path.split('/')]
    if (any(p in ('', '.git', 'git~1') for p in parts)
            or parts == ['.github'] or parts[:2] == ['.github', 'workflows']):
        raise Rejected('invalid_publication_path', 400)


def _validate_patchset_semantics(payload, expected_commit_count):
    try:
        decoded = json.loads(payload.decode('utf-8'))
    except (UnicodeDecodeError, json.JSONDecodeError) as error:
        raise Rejected('invalid_artifact_payload', 400) from error
    if not isinstance(decoded, dict) or not isinstance(decoded.get('commits'), list):
        raise Rejected('invalid_artifact_payload', 400)
    commits = decoded['commits']
    if not commits or len(commits) != expected_commit_count:
        raise Rejected('artifact_commit_count_mismatch', 400)
    paths = set()
    for commit in commits:
        if not isinstance(commit, dict) or not isinstance(commit.get('files'), list):
            raise Rejected('invalid_artifact_payload', 400)
        commit_paths = set()
        for entry in commit['files']:
            if not isinstance(entry, dict) or not isinstance(entry.get('path'), str):
                raise Rejected('invalid_artifact_payload', 400)
            path = entry['path']
            _validate_artifact_rel_path(path)
            validate_file(entry)
            if path in commit_paths:
                raise Rejected('duplicate_artifact_path', 400)
            parts = path.split('/')
            for existing_path in commit_paths:
                ex_parts = existing_path.split('/')
                if (len(ex_parts) < len(parts) and parts[:len(ex_parts)] == ex_parts) or (
                    len(parts) < len(ex_parts) and ex_parts[:len(parts)] == parts
                ):
                    raise Rejected('overlapping_artifact_path', 400)
            commit_paths.add(path)
            paths.add(path)
    return len(paths)


def _fsync_dir(directory):
    fd = _open_dir_nofollow(directory)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def _artifact_store_usage(state_dir):
    root = Path(state_dir) / 'artifacts'
    if not os.path.lexists(root):
        return 0, 0, []
    root_fd = _open_dir_nofollow(root)
    os.close(root_fd)
    sha_dir = root / 'sha256'
    if not os.path.lexists(sha_dir):
        return 0, 0, []
    sha_fd = _open_dir_nofollow(sha_dir)
    os.close(sha_fd)
    total = 0
    files = []
    for fanout in sha_dir.iterdir():
        info = fanout.lstat()
        if not stat.S_ISDIR(info.st_mode) or len(fanout.name) != 2:
            continue
        for entry in fanout.iterdir():
            einfo = entry.lstat()
            if not stat.S_ISREG(einfo.st_mode) or not _SHA256_RE.fullmatch(entry.name):
                continue
            total += einfo.st_size
            files.append((einfo.st_mtime, entry.name, einfo.st_size, entry))
    return total, len(files), files


def expire_unbound_artifacts(db, *, ttl_seconds=ARTIFACT_TTL_SECONDS, now=None):
    """Mark TTL-expired unbound uploaded artifact manifests as expired."""
    now = time.time() if now is None else now
    cursor = db.execute(
        "UPDATE artifact_manifests SET phase='expired' WHERE phase='uploaded' AND claim IS NULL AND ? - created_at >= ?",
        (now, ttl_seconds),
    )
    return cursor.rowcount


_ARTIFACT_LOCKS_GUARD = threading.Lock()
_ARTIFACT_THREAD_LOCKS = {}


@contextmanager
def artifact_store_lock(state_dir):
    """Serialize artifact pruning, unlink, and registration across threads and processes."""
    root = Path(state_dir).resolve()
    root.mkdir(mode=0o700, parents=True, exist_ok=True)
    with _ARTIFACT_LOCKS_GUARD:
        tlock = _ARTIFACT_THREAD_LOCKS.get(root)
        if tlock is None:
            tlock = threading.Lock()
            _ARTIFACT_THREAD_LOCKS[root] = tlock
    with tlock:
        lock_path = root / 'artifacts.lock'
        fd = os.open(lock_path, os.O_CREAT | os.O_RDWR | os.O_NOFOLLOW, 0o600)
        try:
            fcntl.flock(fd, fcntl.LOCK_EX)
            yield
        finally:
            try:
                fcntl.flock(fd, fcntl.LOCK_UN)
            finally:
                os.close(fd)


def _unlink_unreferenced_artifacts_locked(db, state_dir, *, ttl_seconds=ARTIFACT_TTL_SECONDS,
                                          max_store_bytes=MAX_ARTIFACT_STORE_BYTES,
                                          max_count=MAX_ARTIFACT_COUNT, now=None):
    """Unlink expired/over-budget artifact files NOT pinned by committed manifests (lock held)."""
    if db.in_transaction:
        raise RuntimeError('unlink_unreferenced_artifacts must run after transaction commit')
    now = time.time() if now is None else now
    pinned = set()
    rows = db.execute(
        "SELECT sha256 FROM artifact_manifests WHERE phase NOT IN ('expired', 'pruned', 'rejected', 'done')"
    )
    for row in rows:
        pinned.add(row['sha256'])
    total, count, files = _artifact_store_usage(state_dir)
    removed = 0
    for mtime, digest, size, path in sorted(files, key=lambda item: item[0]):
        if digest in pinned:
            continue
        expired = (now - mtime) >= ttl_seconds
        over_budget = total > max_store_bytes or count > max_count
        if expired or over_budget:
            try:
                _open_and_unlink_nofollow(path)
                total -= size
                count -= 1
                removed += 1
            except FileNotFoundError:
                pass
    return {'removed': removed, 'remaining_bytes': total, 'remaining_count': count}


def unlink_unreferenced_artifacts(db, state_dir, *, ttl_seconds=ARTIFACT_TTL_SECONDS,
                                  max_store_bytes=MAX_ARTIFACT_STORE_BYTES,
                                  max_count=MAX_ARTIFACT_COUNT, now=None):
    """Unlink expired/over-budget artifact files NOT pinned by committed manifests."""
    with artifact_store_lock(state_dir):
        return _unlink_unreferenced_artifacts_locked(
            db, state_dir, ttl_seconds=ttl_seconds,
            max_store_bytes=max_store_bytes, max_count=max_count, now=now,
        )


def _prune_unreferenced_artifacts_locked(db, state_dir, *, ttl_seconds=ARTIFACT_TTL_SECONDS,
                                         max_store_bytes=MAX_ARTIFACT_STORE_BYTES,
                                         max_count=MAX_ARTIFACT_COUNT, now=None):
    """Commit DB expiry first, then unlink unreferenced artifact files (lock held)."""
    if db.in_transaction:
        raise RuntimeError('prune_unreferenced_artifacts must not run inside an open transaction')
    now = time.time() if now is None else now
    with db:
        expire_unbound_artifacts(db, ttl_seconds=ttl_seconds, now=now)
    return _unlink_unreferenced_artifacts_locked(
        db, state_dir, ttl_seconds=ttl_seconds,
        max_store_bytes=max_store_bytes, max_count=max_count, now=now,
    )


def prune_unreferenced_artifacts(db, state_dir, *, ttl_seconds=ARTIFACT_TTL_SECONDS,
                                 max_store_bytes=MAX_ARTIFACT_STORE_BYTES,
                                 max_count=MAX_ARTIFACT_COUNT, now=None):
    """Commit DB expiry first, then unlink unreferenced artifact files outside any transaction."""
    if db.in_transaction:
        raise RuntimeError('prune_unreferenced_artifacts must not run inside an open transaction')
    with artifact_store_lock(state_dir):
        return _prune_unreferenced_artifacts_locked(
            db, state_dir, ttl_seconds=ttl_seconds,
            max_store_bytes=max_store_bytes, max_count=max_count, now=now,
        )


def _open_and_unlink_nofollow(path):
    parent_fd = _open_dir_nofollow(path.parent)
    try:
        os.unlink(path.name, dir_fd=parent_fd)
    finally:
        os.close(parent_fd)


def _store_artifact_locked(state_dir, data, *, kind, expected_sha256=None, db=None,
                           max_bytes=MAX_ARTIFACT_BYTES,
                           max_store_bytes=MAX_ARTIFACT_STORE_BYTES,
                           max_count=MAX_ARTIFACT_COUNT):
    if kind not in ARTIFACT_KINDS:
        raise Rejected('invalid_artifact_kind', 400)
    if not isinstance(data, (bytes, bytearray)) or not 0 < len(data) <= max_bytes:
        raise Rejected('invalid_artifact_size', 413 if isinstance(data, (bytes, bytearray)) and len(data) > max_bytes else 400)
    payload = bytes(data)
    digest = hashlib.sha256(payload).hexdigest()
    if expected_sha256 is not None:
        if not isinstance(expected_sha256, str) or not _SHA256_RE.fullmatch(expected_sha256):
            raise Rejected('invalid_artifact_digest', 400)
        if not hmac.compare_digest(digest, expected_sha256):
            raise Rejected('artifact_digest_mismatch', 400)

    target = _artifact_object_path(state_dir, digest, create_dirs=True)
    if os.path.lexists(target):
        existing = read_artifact(state_dir, digest, max_bytes=max_bytes)
        if len(existing) != len(payload) or not hmac.compare_digest(existing, payload):
            raise Rejected('artifact_hash_collision', 409)
        return {'sha256': digest, 'size_bytes': len(payload), 'deduplicated': True}

    if db is not None:
        _prune_unreferenced_artifacts_locked(
            db, state_dir, max_store_bytes=max_store_bytes, max_count=max_count
        )
    used_bytes, used_count, _ = _artifact_store_usage(state_dir)
    if used_bytes + len(payload) > max_store_bytes or used_count + 1 > max_count:
        raise Rejected('artifact_store_full', 507, retryable=True)

    fanout = target.parent
    tmp_path = None
    try:
        with tempfile.NamedTemporaryFile(dir=fanout, prefix='.tmp-', delete=False) as stream:
            tmp_path = Path(stream.name)
            os.fchmod(stream.fileno(), 0o400)
            stream.write(payload)
            stream.flush()
            os.fsync(stream.fileno())
        os.replace(tmp_path, target)
        tmp_path = None
        _fsync_dir(fanout)
    finally:
        if tmp_path is not None:
            tmp_path.unlink(missing_ok=True)
    return {'sha256': digest, 'size_bytes': len(payload), 'deduplicated': False}


def store_artifact(state_dir, data, *, kind, expected_sha256=None, db=None,
                   max_bytes=MAX_ARTIFACT_BYTES,
                   max_store_bytes=MAX_ARTIFACT_STORE_BYTES,
                   max_count=MAX_ARTIFACT_COUNT):
    with artifact_store_lock(state_dir):
        return _store_artifact_locked(
            state_dir, data, kind=kind, expected_sha256=expected_sha256, db=db,
            max_bytes=max_bytes, max_store_bytes=max_store_bytes, max_count=max_count,
        )


def read_artifact(state_dir, sha256_digest, *, max_bytes=MAX_ARTIFACT_BYTES):
    target = _artifact_object_path(state_dir, sha256_digest, create_dirs=False)
    try:
        fd = os.open(target, os.O_RDONLY | os.O_NOFOLLOW)
    except FileNotFoundError:
        raise Rejected('artifact_not_found', 404) from None
    except OSError:
        raise Rejected('artifact_store_blocked', 503) from None
    try:
        with os.fdopen(fd, 'rb') as stream:
            data = stream.read(max_bytes + 1)
    except OSError:
        raise Rejected('artifact_unreadable', 503) from None
    if len(data) > max_bytes:
        raise Rejected('invalid_artifact_size', 413)
    actual = hashlib.sha256(data).hexdigest()
    if not hmac.compare_digest(actual, sha256_digest):
        raise Rejected('artifact_corrupt', 500)
    return data


def register_artifact_manifest(db, state_dir, owner, data, *, kind,
                               expected_sha256=None, commit_count=1,
                               metadata=None, max_bytes=MAX_ARTIFACT_BYTES,
                               max_store_bytes=MAX_ARTIFACT_STORE_BYTES,
                               max_count=MAX_ARTIFACT_COUNT):
    if type(commit_count) is not int or not 1 <= commit_count <= 1024:
        raise Rejected('invalid_commit_count', 400)
    if kind == 'patchset':
        _validate_patchset_semantics(data, commit_count)
    meta = metadata if metadata is not None else {}
    if not isinstance(meta, dict):
        raise Rejected('invalid_artifact_metadata', 400)
    meta_encoded = queue.encoded(meta)
    if len(meta_encoded) > 4096:
        raise Rejected('invalid_artifact_metadata', 400)
    # Serialize expiry, post-commit unlink, and registration under `artifact_store_lock`
    # so concurrent pruning can never unlink bytes belonging to a fresh registration.
    with artifact_store_lock(state_dir):
        if not db.in_transaction:
            _prune_unreferenced_artifacts_locked(
                db, state_dir, max_store_bytes=max_store_bytes, max_count=max_count
            )
        db.execute('BEGIN IMMEDIATE')
        try:
            stored = _store_artifact_locked(
                state_dir, data, kind=kind, expected_sha256=expected_sha256, db=None,
                max_bytes=max_bytes, max_store_bytes=max_store_bytes, max_count=max_count,
            )
            digest = stored['sha256']
            size_bytes = stored['size_bytes']
            existing = db.execute(
                'SELECT artifact_id, owner, kind, sha256, size_bytes, commit_count, phase, claim '
                'FROM artifact_manifests WHERE owner=? AND sha256=?',
                (owner, digest),
            ).fetchone()
            if existing:
                if existing['kind'] != kind:
                    raise Rejected('artifact_kind_conflict', 409)
                if existing['phase'] in ('expired', 'rejected', 'done'):
                    db.execute(
                        "UPDATE artifact_manifests SET phase='uploaded', created_at=?, commit_count=?, metadata=?, claim=NULL WHERE artifact_id=?",
                        (time.time(), commit_count, meta_encoded, existing['artifact_id']),
                    )
                    db.commit()
                    return {
                        'artifact_id': existing['artifact_id'],
                        'sha256': existing['sha256'],
                        'size_bytes': existing['size_bytes'],
                        'kind': kind,
                        'commit_count': commit_count,
                        'phase': 'uploaded',
                        'deduplicated': False,
                    }
                db.commit()
                return {
                    'artifact_id': existing['artifact_id'],
                    'sha256': existing['sha256'],
                    'size_bytes': existing['size_bytes'],
                    'kind': existing['kind'],
                    'commit_count': existing['commit_count'],
                    'phase': existing['phase'],
                    'deduplicated': True,
                }
            artifact_id = secrets.token_hex(16)
            db.execute(
                'INSERT INTO artifact_manifests(artifact_id, owner, kind, sha256, size_bytes, '
                'commit_count, metadata, phase, created_at, claim) VALUES (?,?,?,?,?,?,?,?,?,NULL)',
                (artifact_id, owner, kind, digest, size_bytes, commit_count, meta_encoded, 'uploaded', time.time()),
            )
            db.commit()
        except BaseException:
            db.rollback()
            raise
    return {
        'artifact_id': artifact_id,
        'sha256': digest,
        'size_bytes': size_bytes,
        'kind': kind,
        'commit_count': commit_count,
        'phase': 'uploaded',
        'deduplicated': stored['deduplicated'],
    }


def validate_v4_proposal(body):
    required = {
        'task', 'generation', 'claim', 'base', 'capability', 'request',
        'kind', 'artifact_sha256', 'commit_count', 'head', 'files_count',
    }
    optional = {'metadata'}
    if (not isinstance(body, dict) or not required <= set(body.keys())
            or not set(body.keys()) <= (required | optional)):
        raise Rejected('invalid_v4_publication', 400)
    if (any(not isinstance(body[k], str) for k in ('task', 'claim', 'base', 'capability', 'request', 'kind', 'artifact_sha256', 'head'))
            or type(body['generation']) is not int or body['generation'] <= 0
            or not _CLAIM_RE.fullmatch(body['claim'])
            or not _SHA1_RE.fullmatch(body['base'])
            or not _SHA1_RE.fullmatch(body['head'])
            or not _SHA256_RE.fullmatch(body['artifact_sha256'])
            or body['kind'] not in ARTIFACT_KINDS
            or type(body['commit_count']) is not int or not 1 <= body['commit_count'] <= 1024
            or type(body['files_count']) is not int or not 1 <= body['files_count'] <= 4096
            or not 0 < len(body['task']) <= 256
            or not 0 < len(body['request']) <= 256):
        raise Rejected('invalid_v4_publication', 400)
    meta = body.get('metadata', {})
    if not isinstance(meta, dict) or len(queue.encoded(meta)) > 4096:
        raise Rejected('invalid_v4_publication', 400)
    public = {k: v for k, v in body.items() if k != 'capability'} | {'api_version': 4}
    return public, hashlib.sha256(queue.encoded(public).encode()).hexdigest()


def submit_v4_proposal(server, principal, body):
    """Admit a v4 proposal referencing a content-addressed artifact stored outside SQLite."""
    if getattr(server, 'replica', None) is not None:
        # Fail closed rather than accepting artifact references that the replica
        # cannot recover on failover (replica replicates SQLite only today).
        raise Rejected('artifact_replication_unsupported', 503, retryable=False)
    if not callable(getattr(server, 'v4_publisher', None)):
        # Never enqueue unexecutable v4 jobs that consume v3's shared admission budget.
        raise Rejected('v4_publisher_unconfigured', 501, retryable=False)
    payload, digest = validate_v4_proposal(body)
    root = Path(server.config['state'])
    max_bytes = int(server.config.get('max_artifact_bytes', MAX_ARTIFACT_BYTES))
    with queue.database(root) as db:
        db.execute('BEGIN IMMEDIATE')
        try:
            row = active(db, principal, body['claim'], body['capability'])
            if any(row[k] != body[k] for k in ('task', 'generation', 'base')):
                raise Rejected('assignment_mismatch')
            # Handle idempotent replay of an already-admitted or completed job before checking manifest phase.
            existing_job = db.execute('SELECT * FROM publication_jobs WHERE claim=?', (row['claim'],)).fetchone()
            if existing_job:
                if existing_job['digest'] != digest:
                    raise Rejected('publication_request_conflict')
                db.commit()
                return status(db, principal, row['claim'])
            existing_pub = db.execute('SELECT * FROM publications WHERE claim=?', (row['claim'],)).fetchone()
            if existing_pub:
                if existing_pub['digest'] != digest:
                    raise Rejected('publication_request_conflict')
                db.commit()
                return status(db, principal, row['claim'])
            manifest = db.execute(
                'SELECT * FROM artifact_manifests WHERE owner=? AND sha256=?',
                (principal['owner'], body['artifact_sha256']),
            ).fetchone()
            if not manifest:
                raise Rejected('artifact_not_found', 404)
            if manifest['kind'] != body['kind']:
                raise Rejected('artifact_kind_conflict', 409)
            if manifest['phase'] not in ('uploaded', 'bound'):
                raise Rejected('artifact_unavailable', 409)
            if manifest['commit_count'] != body['commit_count']:
                raise Rejected('artifact_commit_count_mismatch', 400)
            if manifest['claim'] is not None and manifest['claim'] != row['claim']:
                raise Rejected('artifact_already_bound', 409)
            # Confirm the immutable content-addressed object exists and matches SHA-256.
            artifact_bytes = read_artifact(root, body['artifact_sha256'], max_bytes=max_bytes)
            if len(artifact_bytes) != manifest['size_bytes']:
                raise Rejected('artifact_corrupt', 500)
            if body['kind'] == 'patchset':
                computed_files = _validate_patchset_semantics(artifact_bytes, manifest['commit_count'])
                if body['files_count'] != computed_files:
                    raise Rejected('artifact_files_count_mismatch', 400)
            if row['proposal'] is not None:
                raise Rejected('attempt_already_bound')
            total = db.execute("SELECT count(*) FROM publication_jobs WHERE phase IN ('queued','running')").fetchone()[0]
            own = db.execute("SELECT count(*) FROM publication_jobs WHERE owner=? AND phase IN ('queued','running')",
                             (principal['owner'],)).fetchone()[0]
            if total >= server.config.get('admission_limit', 128) or own >= server.config.get('admission_per_owner', 4):
                raise Rejected('admission_full', 429, True)
            db.execute(
                "UPDATE artifact_manifests SET phase='bound', claim=? WHERE artifact_id=?",
                (row['claim'], manifest['artifact_id']),
            )
            db.execute(
                'INSERT INTO publication_jobs(claim,owner,digest,payload,phase,error) VALUES (?,?,?,?,?,?)',
                (row['claim'], row['owner'], digest, queue.encoded(payload), 'queued', None),
            )
            db.commit()
        except BaseException:
            db.rollback()
            raise
        return 202, {
            'api_version': 4,
            'operation': row['claim'],
            'state': 'queued',
            'artifact_id': manifest['artifact_id'],
            'artifact_sha256': manifest['sha256'],
            'size_bytes': manifest['size_bytes'],
            'commit_count': body['commit_count'],
            'files_count': body['files_count'],
            'status_path': '/publication?claim=' + row['claim'],
            'poll_after_seconds': poll_delay(db, publication=True),
            'retryable': False,
        }
