"""Export or restore a private SQLite checkpoint of stopped broker authority."""
import argparse
from contextlib import closing, contextmanager
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import sqlite3
import sys
import tempfile
import time

from task_broker import private_file
import task_ownership as ownership


def database_readonly(path):
    return closing(sqlite3.connect(path.resolve().as_uri()+'?mode=ro',uri=True))


def verify_database(db, manifest):
    journal_row = db.execute('PRAGMA journal_mode').fetchone()
    if journal_row and str(journal_row[0]).lower() == 'wal':
        raise ValueError('checkpoint must not use WAL journal mode')
    checks=[tuple(row) for row in db.execute('PRAGMA quick_check').fetchall()]
    if checks!=[('ok',)]:
        raise ValueError('checkpoint integrity check failed')
    tables={name for name, in db.execute("SELECT name FROM sqlite_master WHERE type='table'")}
    required={'metadata','claims','tasks','proposals','actions','events','publications',
              'publication_jobs','registration_jobs','integrations'}
    if not required<=tables:
        raise ValueError('checkpoint is missing broker state')
    binding=db.execute("SELECT value FROM metadata WHERE key='manifest'").fetchone()
    if not binding or json.loads(binding[0])!=manifest:
        raise ValueError('checkpoint repository or ruleset binding differs')
    if 'artifact_manifests' in tables:
        external=db.execute(
            "SELECT count(*) FROM artifact_manifests WHERE phase NOT IN ('expired','pruned','rejected','done')"
        ).fetchone()[0]
        if external:
            raise ValueError('checkpoint contains external artifact references incompatible with SQLite-only checkpoints')
    unresolved_v4=db.execute(
        "SELECT count(*) FROM publication_jobs "
        "WHERE coalesce(json_extract(payload,'$.api_version'),3)=4 AND phase NOT IN ('done','rejected')"
    ).fetchone()[0]
    if unresolved_v4:
        raise ValueError('checkpoint contains unresolved v4 publication job referencing external artifacts')


def verify_checkpoint(path, manifest):
    with database_readonly(path) as db:
        verify_database(db,manifest)


def sha256(path):
    digest=hashlib.sha256()
    with path.open('rb') as data:
        for chunk in iter(lambda:data.read(1024*1024),b''):
            digest.update(chunk)
    return digest.hexdigest()


@contextmanager
def staging_file(directory):
    fd, name=tempfile.mkstemp(prefix='.broker-checkpoint-',dir=directory)
    os.close(fd)
    path=Path(name)
    try:
        yield path
    finally:
        path.unlink(missing_ok=True)


def install_new(staged, destination):
    with staged.open('rb') as data:
        os.fsync(data.fileno())
    os.link(staged,destination)
    directory=os.open(destination.parent,os.O_RDONLY)
    try:
        os.fsync(directory)
    finally:
        os.close(directory)


def expire_stale_artifacts_before_export(root, manifest, *, ttl_seconds=None, now=None):
    """Transactionally expire TTL-elapsed unbound artifacts on a verified idle stopped broker."""
    import broker_admission as admission
    import broker_db
    source=private_file(root/'queue.sqlite')
    if broker_db.has_sidecars(source):
        raise ValueError('export requires a checkpoint database without SQLite sidecars')
    ttl=admission.ARTIFACT_TTL_SECONDS if ttl_seconds is None else ttl_seconds
    ts=time.time() if now is None else now
    with database_readonly(source) as ro:
        checks=[tuple(row) for row in ro.execute('PRAGMA quick_check').fetchall()]
        if checks!=[('ok',)]:
            raise ValueError('checkpoint integrity check failed')
        binding=ro.execute("SELECT value FROM metadata WHERE key='manifest'").fetchone()
        if not binding or json.loads(binding[0])!=manifest:
            raise ValueError('checkpoint repository or ruleset binding differs')
        has_table=ro.execute(
            "SELECT 1 FROM sqlite_master WHERE type='table' AND name='artifact_manifests'"
        ).fetchone()
        if not has_table:
            return 0
        stale=ro.execute(
            "SELECT count(*) FROM artifact_manifests "
            "WHERE phase='uploaded' AND claim IS NULL AND ? - created_at >= ?",
            (ts,ttl),
        ).fetchone()[0]
        if not stale:
            return 0
    with admission.artifact_store_lock(root):
        with closing(sqlite3.connect(source)) as rw:
            rw.row_factory=sqlite3.Row
            rw.execute('PRAGMA busy_timeout=5000')
            rw.execute('PRAGMA synchronous=FULL')
            jrow=rw.execute('PRAGMA journal_mode').fetchone()
            if jrow and str(jrow[0]).lower()=='wal':
                raise ValueError('export requires a non-WAL database')
            with rw:
                expired=admission.expire_unbound_artifacts(rw,ttl_seconds=ttl,now=ts)
            # Only unlink files AFTER the SQLite expiry transaction has committed.
            admission._unlink_unreferenced_artifacts_locked(rw,root,ttl_seconds=ttl,now=ts)
    return expired


def export_checkpoint(root, path, manifest):
    import broker_db
    source=private_file(root/'queue.sqlite')
    if broker_db.has_sidecars(source):
        raise ValueError('export requires a checkpoint database without SQLite sidecars')
    expire_stale_artifacts_before_export(root,manifest)
    with staging_file(path.parent) as staged:
        with database_readonly(source) as db, closing(sqlite3.connect(staged)) as copy:
            db.backup(copy)
        verify_checkpoint(staged,manifest)
        digest=sha256(staged)
        install_new(staged,path)
    return digest


def restore_checkpoint(root, path, manifest, expected):
    import broker_db
    destination=root/'queue.sqlite'
    if os.path.lexists(destination) or broker_db.has_sidecars(destination):
        raise ValueError('restore requires an unused authority database path')
    with staging_file(root) as staged:
        shutil.copyfile(private_file(path),staged)
        if sha256(staged)!=expected:
            raise ValueError('checkpoint digest differs')
        verify_checkpoint(staged,manifest)
        install_new(staged,destination)
    return expected


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--config',type=Path,required=True)
    commands=parser.add_subparsers(dest='command',required=True)
    commands.add_parser('export').add_argument('checkpoint',type=Path)
    restore=commands.add_parser('restore')
    restore.add_argument('checkpoint',type=Path)
    restore.add_argument('--sha256',required=True)
    args=parser.parse_args()
    try:
        config=json.loads(private_file(args.config).read_text())
        root=Path(config['state'])
        manifest=config['manifest']
        if args.command=='restore':
            if not re.fullmatch(r'[0-9a-f]{64}',args.sha256):
                raise ValueError('invalid checkpoint digest')
            root.mkdir(mode=0o700,parents=True,exist_ok=True)
        with ownership.broker_instance(root), ownership.state_lock(root,'writer.lock','coordinator owns this state directory'):
            if args.command=='export':
                digest=export_checkpoint(root,args.checkpoint,manifest)
            else:
                digest=restore_checkpoint(root,args.checkpoint,manifest,args.sha256)
        print(json.dumps({'operation':args.command,'sha256':digest,'repository':manifest['repo']}))
    except (ValueError,OSError,KeyError,sqlite3.Error,ownership.AuthorityBusy) as error:
        print(json.dumps({'operation':args.command,'error':type(error).__name__}),file=sys.stderr)
        return 1
    return 0


if __name__=='__main__':
    sys.exit(main())
