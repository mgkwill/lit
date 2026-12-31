"""Operator CLI entrypoint (`lit-broker`) for OpenLit broker services and ops."""
import argparse
from contextlib import closing
from datetime import datetime, timezone
import hashlib
import json
import os
from pathlib import Path
import re
import sqlite3
import ssl
import stat
import subprocess
import sys
import tempfile
import time

import broker_db
import task_broker
import task_broker_checkpoint as checkpoint
import task_broker_failover as failover
import task_broker_policy_observer as observer
import task_broker_quorum_backup_job as backup_job
import task_broker_replica as replica

FINGERPRINT_RE = re.compile(r'^[0-9a-f]{64}$')
WORKER_NAME_RE = re.compile(r'^[A-Za-z0-9][A-Za-z0-9_.:\[\]-]{0,127}$')
SAFE_FILE_STEM_RE = re.compile(r'^[A-Za-z0-9][A-Za-z0-9_.-]{0,63}$')


def _cert_fingerprint(path):
    pem = Path(path).read_text()
    if pem.count('-----BEGIN CERTIFICATE-----') != 1 or pem.count('-----END CERTIFICATE-----') != 1:
        raise ValueError('expected exactly one PEM certificate')
    return hashlib.sha256(ssl.PEM_cert_to_DER_cert(pem)).hexdigest()


def _cert_not_after(openssl_bin, path):
    run = subprocess.run(
        [openssl_bin, 'x509', '-in', str(path), '-noout', '-enddate'],
        capture_output=True,
        text=True,
        timeout=15,
    )
    if run.returncode != 0:
        raise ValueError('certificate inspection failed')
    name, value = run.stdout.strip().split('=', 1)
    if name != 'notAfter':
        raise ValueError('certificate expiration unavailable')
    return ssl.cert_time_to_seconds(value)


def _fsync_dir(path):
    fd = os.open(path, os.O_RDONLY)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def _atomic_write_private(path, data):
    path = Path(path)
    orig_stat = path.lstat()
    fd, tmp_name = tempfile.mkstemp(prefix='.' + path.name + '.', dir=path.parent)
    tmp_path = Path(tmp_name)
    try:
        os.fchmod(fd, 0o600)
        cur_stat = os.fstat(fd)
        if cur_stat.st_uid != orig_stat.st_uid or cur_stat.st_gid != orig_stat.st_gid:
            os.fchown(fd, orig_stat.st_uid, orig_stat.st_gid)
            cur_stat = os.fstat(fd)
        if (cur_stat.st_uid != orig_stat.st_uid
                or cur_stat.st_gid != orig_stat.st_gid
                or (stat.S_IMODE(cur_stat.st_mode) & 0o077)):
            raise PermissionError('failed to preserve private config ownership')
        with os.fdopen(fd, 'wb') as handle:
            fd = None
            handle.write(data)
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(tmp_path, path)
        _fsync_dir(path.parent)
    except BaseException:
        if fd is not None:
            try:
                os.close(fd)
            except OSError:
                pass
        tmp_path.unlink(missing_ok=True)
        raise


def _run_openssl(openssl_bin, cwd, *args):
    result = subprocess.run(
        [openssl_bin, *args],
        cwd=cwd,
        capture_output=True,
        text=True,
        timeout=30,
    )
    if result.returncode != 0:
        raise RuntimeError(f'openssl {args[0]} failed')
    return result.stdout


def _worker_file_stem(name, index):
    cleaned = re.sub(r'[^A-Za-z0-9_.-]+', '-', name).strip('.-')
    if not cleaned or not SAFE_FILE_STEM_RE.fullmatch(cleaned):
        return f'worker-{index}'
    return cleaned


def cmd_init_pki(args):
    out_dir = Path(args.out_dir)
    if not 1 <= args.days <= 3650 or not 1 <= args.ca_days <= 3650:
        raise ValueError('certificate validity must be between 1 and 3650 days')
    workers = args.worker or ['worker-001']
    if len(set(workers)) != len(workers):
        raise ValueError('duplicate worker names')
    for worker in workers:
        if not WORKER_NAME_RE.fullmatch(worker):
            raise ValueError(f'invalid worker owner name: {worker!r}')

    for label, value in (('--common-name', args.common_name), ('--server-cn', args.server_cn)):
        if not value or '/' in value or '\n' in value or '\r' in value or '\x00' in value or any(ord(c) < 32 for c in value):
            raise ValueError(f'invalid {label} value')
    if not args.san or '\n' in args.san or '\r' in args.san or '\x00' in args.san or any(ord(c) < 32 for c in args.san):
        raise ValueError('invalid --san value')
    if not re.fullmatch(r'(?:(?:DNS:[A-Za-z0-9.*-]+|IP:[0-9a-fA-F:.]+)(?:,\s*)?)+', args.san):
        raise ValueError('invalid --san entries (expected comma-separated DNS: or IP: values)')

    if out_dir.exists():
        info = out_dir.lstat()
        if not stat.S_ISDIR(info.st_mode):
            raise ValueError('output path exists and is not a directory')
        if any(out_dir.iterdir()) and not args.overwrite:
            raise ValueError('output directory is not empty (pass --overwrite to replace)')
        out_dir.chmod(0o700)
    else:
        out_dir.mkdir(mode=0o700, parents=True)

    old_umask = os.umask(0o077)
    temp_files = []
    try:
        ca_cnf = out_dir / '.ca.cnf'
        ca_cnf.write_text(
            '[req]\n'
            'distinguished_name=dn\n'
            'x509_extensions=ca\n'
            '[dn]\n'
            '[ca]\n'
            'basicConstraints=critical,CA:TRUE\n'
            'keyUsage=critical,keyCertSign,cRLSign\n'
            'subjectKeyIdentifier=hash\n'
            'authorityKeyIdentifier=keyid:always\n'
        )
        temp_files.append(ca_cnf)

        _run_openssl(
            args.openssl, out_dir,
            'req', '-x509', '-newkey', 'rsa:2048', '-nodes',
            '-keyout', 'ca.key', '-out', 'ca.crt',
            '-config', ca_cnf.name,
            '-subj', f'/CN={args.common_name}',
            '-days', str(args.ca_days),
        )
        (out_dir / 'ca.key').chmod(0o600)
        (out_dir / 'ca.crt').chmod(0o644)

        def issue_leaf(stem, cn, *, server):
            key_path = out_dir / f'{stem}.key'
            csr_path = out_dir / f'{stem}.csr'
            crt_path = out_dir / f'{stem}.crt'
            ext_path = out_dir / f'.{stem}.ext'
            temp_files.extend([csr_path, ext_path])
            eku = 'serverAuth' if server else 'clientAuth'
            ku = 'digitalSignature,keyEncipherment' if server else 'digitalSignature'
            ext_lines = [
                'basicConstraints=critical,CA:FALSE',
                'authorityKeyIdentifier=keyid,issuer',
                'subjectKeyIdentifier=hash',
                f'keyUsage=critical,{ku}',
                f'extendedKeyUsage={eku}',
            ]
            if server:
                ext_lines.append(f'subjectAltName={args.san}')
            ext_path.write_text('\n'.join(ext_lines) + '\n')
            _run_openssl(
                args.openssl, out_dir,
                'req', '-newkey', 'rsa:2048', '-nodes',
                '-keyout', key_path.name, '-out', csr_path.name,
                '-subj', f'/CN={cn}',
            )
            _run_openssl(
                args.openssl, out_dir,
                'x509', '-req',
                '-in', csr_path.name,
                '-CA', 'ca.crt', '-CAkey', 'ca.key', '-CAcreateserial',
                '-out', crt_path.name,
                '-days', str(args.days),
                '-extfile', ext_path.name,
            )
            key_path.chmod(0o600)
            crt_path.chmod(0o644)
            return crt_path, key_path, _cert_fingerprint(crt_path)

        server_crt, server_key, server_fp = issue_leaf('server', args.server_cn, server=True)
        sched_crt, sched_key, sched_fp = issue_leaf('scheduler', 'scheduler', server=False)
        obs_crt, obs_key, obs_fp = issue_leaf('observer', 'policy_observer', server=False)

        principals = {
            sched_fp: {'role': 'scheduler', 'owner': None},
            obs_fp: {'role': 'policy_observer', 'owner': None},
        }
        worker_certs = {}
        used_stems = {'ca', 'server', 'scheduler', 'observer'}
        for idx, owner in enumerate(workers, start=1):
            stem = _worker_file_stem(owner, idx)
            if stem.casefold() in used_stems:
                suffix = idx
                while f'worker-{suffix}'.casefold() in used_stems:
                    suffix += 1
                stem = f'worker-{suffix}'
            used_stems.add(stem.casefold())
            wcrt, wkey, wfp = issue_leaf(stem, owner, server=False)
            principals[wfp] = {'role': 'worker', 'owner': owner}
            worker_certs[owner] = {
                'cert': str(wcrt),
                'key': str(wkey),
                'sha256': wfp,
            }

        temp_files.append(out_dir / 'ca.srl')
        receipt = {
            'directory': str(out_dir),
            'ca_cert': str(out_dir / 'ca.crt'),
            'ca_key': str(out_dir / 'ca.key'),
            'server': {'cert': str(server_crt), 'key': str(server_key), 'sha256': server_fp},
            'scheduler': {'cert': str(sched_crt), 'key': str(sched_key), 'sha256': sched_fp},
            'observer': {'cert': str(obs_crt), 'key': str(obs_key), 'sha256': obs_fp},
            'workers': worker_certs,
            'principals': principals,
        }
        print(json.dumps(receipt, indent=2))
        return 0
    finally:
        for path in temp_files:
            path.unlink(missing_ok=True)
        os.umask(old_umask)


def cmd_revoke_client(args):
    import task_ownership as ownership
    config_path = task_broker.private_file(args.config)
    if args.cert:
        target_fp = _cert_fingerprint(args.cert)
    else:
        target_fp = args.fingerprint.strip().lower()
    if not FINGERPRINT_RE.fullmatch(target_fp):
        raise ValueError('invalid SHA-256 DER fingerprint')

    # Serialize concurrent config revocations across the full read-modify-write.
    with ownership.state_lock(
        config_path.parent,
        '.' + config_path.name + '.lock',
        'another config update is in progress',
    ):
        config_path = task_broker.private_file(config_path)
        raw_bytes = config_path.read_bytes()
        config = json.loads(raw_bytes.decode('utf-8'))
        if not isinstance(config, dict):
            raise ValueError('config root must be an object')
        principals = config.get('principals')
        if not isinstance(principals, dict):
            raise ValueError('config is missing principals map')
        if target_fp not in principals:
            raise ValueError('fingerprint not present in broker principals')

        removed = principals[target_fp]
        updated_principals = {k: v for k, v in principals.items() if k != target_fp}
        updated_config = dict(config)
        updated_config['principals'] = updated_principals
        remaining_owners = sorted({
            p['owner'] for p in updated_principals.values()
            if isinstance(p, dict) and p.get('role') == 'worker' and p.get('owner')
        })

        backup_path = None
        if not args.dry_run:
            if args.backup_dir:
                backup_dir = Path(args.backup_dir)
                if backup_dir.exists() or backup_dir.is_symlink():
                    binfo = backup_dir.lstat()
                    if stat.S_ISLNK(binfo.st_mode) or not stat.S_ISDIR(binfo.st_mode) or (binfo.st_mode & 0o077):
                        raise ValueError('backup directory must be a non-symlink 0700 directory')
                else:
                    backup_dir.mkdir(mode=0o700, parents=True)
                    backup_dir.chmod(0o700)
            else:
                backup_dir = config_path.parent
                backup_dir.mkdir(mode=0o700, parents=True, exist_ok=True)
            stamp = f'{time.time_ns()}'
            backup_path = backup_dir / f'{config_path.name}.bak.{stamp}'
            with checkpoint.staging_file(backup_dir) as staged_backup:
                staged_backup.write_bytes(raw_bytes)
                staged_backup.chmod(0o600)
                checkpoint.install_new(staged_backup, backup_path)
            _atomic_write_private(config_path, (json.dumps(updated_config, indent=2) + '\n').encode('utf-8'))

    receipt = {
        'revoked_fingerprint': target_fp,
        'removed_principal': removed,
        'backup': str(backup_path) if backup_path else None,
        'dry_run': bool(args.dry_run),
        'remaining_principals': len(updated_principals),
        'remaining_owners': remaining_owners,
        'reload_hint': 'send SIGHUP to running lit-broker serve process',
    }
    print(json.dumps(receipt, indent=2))
    return 0


def cmd_status(args):
    if args.url:
        if not all((args.cert, args.key, args.ca)):
            raise ValueError('--url requires --cert, --key, and --ca')
        import task_broker_client as client
        sys.argv = [
            'task_broker_client',
            '--url', args.url,
            '--cert', str(args.cert),
            '--key', str(args.key),
            '--ca', str(args.ca),
            '--no-wait',
            'status',
        ]
        return client.main()
    if not args.config:
        raise ValueError('specify either --config or --url')
    config = json.loads(task_broker.private_file(args.config).read_text())
    root = Path(config['state'])
    db_path = root / 'queue.sqlite'
    report = {
        'state': str(root),
        'database_exists': db_path.is_file(),
        'sidecars_present': broker_db.has_sidecars(db_path),
        'replicated': (root / 'replicated-authority').exists(),
        'principals': len(config.get('principals', {})),
        'owners': sorted({
            p['owner'] for p in config.get('principals', {}).values()
            if isinstance(p, dict) and p.get('role') == 'worker' and p.get('owner')
        }),
    }
    if db_path.is_file():
        with closing(broker_db.connect(root, readonly=True)) as db:
            report.update({
                'journal_mode': broker_db.read_journal_mode(db),
                'schema_version': broker_db.read_schema_version(db),
                'mutation_revision': broker_db.read_mutation_revision(db),
                'proposals': db.execute('SELECT count(*) FROM proposals').fetchone()[0],
                'claims': db.execute('SELECT count(*) FROM claims').fetchone()[0],
                'publication_jobs_queued': db.execute(
                    "SELECT count(*) FROM publication_jobs WHERE phase='queued'"
                ).fetchone()[0] if _table_exists(db, 'publication_jobs') else 0,
                'publication_jobs_unknown': db.execute(
                    "SELECT count(*) FROM publication_jobs WHERE phase='unknown'"
                ).fetchone()[0] if _table_exists(db, 'publication_jobs') else 0,
                'registration_jobs_queued': db.execute(
                    "SELECT count(*) FROM registration_jobs WHERE phase='queued'"
                ).fetchone()[0] if _table_exists(db, 'registration_jobs') else 0,
            })
    print(json.dumps(report, indent=2))
    return 0


def _table_exists(db, name):
    return db.execute(
        "SELECT 1 FROM sqlite_master WHERE type='table' AND name=?", (name,)
    ).fetchone() is not None


def cmd_doctor(args):
    checks = []
    warnings = []
    failures = []

    def ok(name, detail=None):
        entry = {'check': name, 'status': 'ok'}
        if detail is not None:
            entry['detail'] = detail
        checks.append(entry)

    def warn(name, detail):
        warnings.append({'check': name, 'status': 'warn', 'detail': detail})
        checks.append({'check': name, 'status': 'warn', 'detail': detail})

    def fail(name, detail):
        failures.append({'check': name, 'status': 'fail', 'detail': detail})
        checks.append({'check': name, 'status': 'fail', 'detail': detail})

    try:
        config_path = task_broker.private_file(args.config)
        ok('config_permissions', '0600-compatible regular file')
    except (OSError, ValueError) as error:
        fail('config_permissions', str(error))
        print(json.dumps({'ok': False, 'checks': checks, 'warnings': warnings, 'failures': failures}, indent=2))
        return 1

    try:
        config = json.loads(config_path.read_text())
        if not isinstance(config, dict):
            raise ValueError('config root must be an object')
        ok('config_json')
    except (OSError, ValueError) as error:
        fail('config_json', type(error).__name__)
        print(json.dumps({'ok': False, 'checks': checks, 'warnings': warnings, 'failures': failures}, indent=2))
        return 1

    try:
        manifest = config['manifest']
        import forge_adapter
        required_manifest = {'repo', 'main_ruleset', 'freeze_ruleset'}
        optional_manifest = {'target_branch', 'api_base_url'}
        if (not isinstance(manifest, dict)
                or not required_manifest <= set(manifest)
                or not set(manifest) <= (required_manifest | optional_manifest)
                or any(type(manifest[k]) is not int or manifest[k] <= 0 for k in ('main_ruleset', 'freeze_ruleset'))):
            raise ValueError('invalid manifest')
        forge_adapter.validate_repo_slug(manifest['repo'])
        forge_adapter.validate_target_branch(manifest.get('target_branch', 'main'))
        if 'api_base_url' in manifest:
            forge_adapter.validate_github_api_url(manifest['api_base_url'])
        task_broker.validate_principals(config['principals'])
        ok('config_schema', {'principals': len(config['principals'])})
    except (KeyError, TypeError, ValueError) as error:
        fail('config_schema', str(error))

    for key_field in ('server_key', 'app_key'):
        path = config.get(key_field)
        if not path:
            continue
        try:
            task_broker.private_file(path)
            ok(f'{key_field}_permissions')
        except (OSError, ValueError) as error:
            fail(f'{key_field}_permissions', str(error))

    certs = {field: config.get(field) for field in ('server_cert', 'client_ca')}
    if 'replica' in config:
        replica_config = config['replica']
        if isinstance(replica_config, dict):
            certs.update(replica_cert=replica_config.get('cert'), replica_ca=replica_config.get('ca'))
        else:
            fail('replica_config', 'expected a replica configuration object')
    for cert_field, cert_path in certs.items():
        if not isinstance(cert_path, str) or not cert_path:
            fail(f'{cert_field}_exists', 'missing from config')
            continue
        p = Path(cert_path)
        if not p.is_file():
            fail(f'{cert_field}_exists', 'file not found')
            continue
        try:
            expires_at = _cert_not_after(args.openssl, p)
            remaining_days = (expires_at - time.time()) / 86400.0
            if remaining_days <= 0:
                fail(f'{cert_field}_expiry', 'certificate expired')
            elif remaining_days < 7:
                warn(f'{cert_field}_expiry', f'expires in {remaining_days:.1f} days')
            else:
                ok(f'{cert_field}_expiry', f'{remaining_days:.1f} days remaining')
        except (OSError, ValueError, subprocess.TimeoutExpired) as error:
            fail(f'{cert_field}_expiry', type(error).__name__)

    root = Path(config.get('state', '')) if config.get('state') else None
    if root is None:
        fail('state_dir', 'missing from config')
    elif not root.exists():
        warn('state_dir', 'state directory does not exist yet')
    else:
        mode = root.lstat().st_mode
        if not stat.S_ISDIR(mode) or mode & 0o077:
            fail('state_dir', 'state directory must be a private directory (0700)')
        else:
            ok('state_dir', '0700-compatible directory')

        marker = root / 'replicated-authority'
        if marker.exists() and 'replica' not in config:
            fail('replica_binding', 'replicated-authority marker present without replica config')
        else:
            ok('replica_binding')

        db_path = root / 'queue.sqlite'
        if broker_db.has_sidecars(db_path):
            fail('sqlite_sidecars', 'unexpected -wal, -shm, or -journal sidecar present')
        else:
            ok('sqlite_sidecars')

        if db_path.is_file():
            try:
                with closing(broker_db.connect(root, readonly=True)) as db:
                    jmode = broker_db.read_journal_mode(db)
                    if jmode == 'wal':
                        fail('sqlite_journal_mode', 'WAL mode is forbidden')
                    else:
                        ok('sqlite_journal_mode', jmode)
                    check_rows = [row[0] for row in db.execute('PRAGMA quick_check').fetchall()]
                    if check_rows != ['ok']:
                        fail('sqlite_quick_check', 'integrity check failed')
                    else:
                        ok('sqlite_quick_check')
                    ok('sqlite_metadata', {
                        'schema_version': broker_db.read_schema_version(db),
                        'mutation_revision': broker_db.read_mutation_revision(db),
                    })
            except (OSError, sqlite3.Error) as error:
                fail('sqlite_integrity', type(error).__name__)

    if config.get('require_policy_observer') is False:
        warn('policy_observer', 'require_policy_observer is disabled (test mode only)')

    report = {
        'ok': len(failures) == 0,
        'checked_at': datetime.now(timezone.utc).isoformat().replace('+00:00', 'Z'),
        'checks': checks,
        'warnings': warnings,
        'failures': failures,
    }
    print(json.dumps(report, indent=2))
    return 0 if report['ok'] else 1


def _delegate(module_main, argv_name, remainder):
    sys.argv = [argv_name, *remainder]
    return module_main()


def main(argv=None):
    argv = list(sys.argv[1:] if argv is None else argv)
    if argv and argv[0] in ('serve', 'replica', 'observer', 'failover', 'backup'):
        command, remainder = argv[0], argv[1:]
        dispatch = {
            'serve': (task_broker.main, 'lit-broker serve'),
            'replica': (replica.main, 'lit-broker replica'),
            'observer': (observer.main, 'lit-broker observer'),
            'failover': (failover.main, 'lit-broker failover'),
            'backup': (backup_job.main, 'lit-broker backup'),
        }
        fn, name = dispatch[command]
        return _delegate(fn, name, remainder)

    parser = argparse.ArgumentParser(
        prog='lit-broker',
        description='OpenLit broker operator CLI (serve, replica, observer, failover, backup, init-pki, revoke-client, status, doctor)',
    )
    sub = parser.add_subparsers(dest='command', required=True)
    for passthrough, help_text in (
        ('serve', 'Run the authenticated task broker'),
        ('replica', 'Run the independent authority replica'),
        ('observer', 'Run the policy observer daemon'),
        ('failover', 'Run failover watch / host / seed-replica'),
        ('backup', 'Run the encrypted quorum backup job'),
    ):
        sub.add_parser(passthrough, help=help_text)

    pki = sub.add_parser('init-pki', help='Generate CA, server, scheduler, observer, and worker mTLS certificates')
    pki.add_argument('--out-dir', type=Path, required=True)
    pki.add_argument('--common-name', '--cn', default='lit-broker-ca')
    pki.add_argument('--server-cn', default='localhost')
    pki.add_argument('--san', default='DNS:localhost,IP:127.0.0.1')
    pki.add_argument('--days', type=int, default=30)
    pki.add_argument('--ca-days', type=int, default=365)
    pki.add_argument('--worker', action='append', default=[])
    pki.add_argument('--openssl', default='openssl')
    pki.add_argument('--overwrite', action='store_true')

    revoke = sub.add_parser('revoke-client', help='Emergency revocation of a client fingerprint without a replacement cert')
    revoke.add_argument('--config', type=Path, required=True)
    target = revoke.add_mutually_exclusive_group(required=True)
    target.add_argument('--fingerprint')
    target.add_argument('--cert', type=Path)
    revoke.add_argument('--backup-dir', type=Path)
    revoke.add_argument('--dry-run', action='store_true')

    status_p = sub.add_parser('status', help='Inspect local broker state (read-only) or authenticated /status endpoint')
    status_p.add_argument('--config', type=Path)
    status_p.add_argument('--url')
    status_p.add_argument('--cert', type=Path)
    status_p.add_argument('--key', type=Path)
    status_p.add_argument('--ca', type=Path)

    doctor_p = sub.add_parser('doctor', help='Run offline security, permissions, cert, and SQLite health checks')
    doctor_p.add_argument('--config', type=Path, required=True)
    doctor_p.add_argument('--openssl', default='openssl')

    args = parser.parse_args(argv)
    try:
        if args.command == 'init-pki':
            return cmd_init_pki(args)
        if args.command == 'revoke-client':
            return cmd_revoke_client(args)
        if args.command == 'status':
            return cmd_status(args)
        if args.command == 'doctor':
            return cmd_doctor(args)
        raise ValueError(f'unknown command: {args.command}')
    except (OSError, ValueError, RuntimeError, KeyError, sqlite3.Error, subprocess.TimeoutExpired) as error:
        print(json.dumps({'event': 'cli_failed', 'command': args.command, 'error': str(error) if isinstance(error, ValueError) else type(error).__name__}), file=sys.stderr)
        return 1


if __name__ == '__main__':
    sys.exit(main())
