"""Remote half of broker maintenance. Read public inventory and install exact replacements."""
import hashlib
import json
import os
from pathlib import Path
import re
import ssl
import stat
import subprocess
import sys
import tempfile


def replace(path, data):
    info = path.lstat()
    fd, temp = tempfile.mkstemp(dir=path.parent)
    try:
        with os.fdopen(fd, 'wb') as f:
            f.write(data)
            if os.geteuid() == 0:
                os.fchown(fd, info.st_uid, info.st_gid)
            os.fchmod(fd, stat.S_IMODE(info.st_mode))
            f.flush()
            os.fsync(fd)
        os.replace(temp, path)
        directory = os.open(path.parent, os.O_RDONLY)
        try:
            os.fsync(directory)
        finally:
            os.close(directory)
    finally:
        Path(temp).unlink(missing_ok=True)


def inventory(rows):
    result = {}
    for name, row in rows.items():
        path = Path(row['path'])
        if not path.is_absolute() or not stat.S_ISREG(path.lstat().st_mode):
            raise ValueError('expected absolute regular file')
        old = path.read_bytes()
        if row['kind'] == 'leaf':
            ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT).load_cert_chain(path, path.with_suffix('.key'))
        elif row['kind'] == 'pins':
            config = json.loads(old)
            if row['map'] not in ('actors', 'principals') or not isinstance(config[row['map']], dict):
                raise ValueError('invalid identity map')
        elif row['kind'] != 'trust':
            raise ValueError('unknown inventory item')
        if 'new' in row:
            new = row['new'].encode()
            if old != new:
                if hashlib.sha256(old).hexdigest() != row['sha256']:
                    raise ValueError('file changed before install: '+name)
                replace(path, new)
            if path.read_bytes() != new:
                raise ValueError('replacement did not persist')
        else:
            result[name] = old.decode()
    return result


WATCH = Path('/etc/lit-broker-watch/watch.json')
POLICY = Path('/etc/lit-maintenance/node.json')


def validate_update(item, new):
    if item['kind'] == 'pins':
        old = json.loads(Path(item['path']).read_bytes())
        updated = json.loads(new)
        field = item['map']
        before, after = old.pop(field), updated.pop(field)

        def roles(entries):
            return sorted(json.dumps(v, sort_keys=True) for v in entries.values())

        if (old != updated or roles(before) != roles(after)
                or (before != after and before.keys() & after.keys())
                or not all(re.fullmatch('[0-9a-f]{64}', k) for k in after)):
            raise ValueError('only replacement fingerprints may change')
    else:
        if not re.fullmatch(r'-----BEGIN CERTIFICATE-----[A-Za-z0-9+/=\r\n]+-----END CERTIFICATE-----\s*', new):
            raise ValueError('expected one public certificate')
        # An envelope and valid base64 alone do not establish an X.509 certificate.
        ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT).load_verify_locations(cadata=new)


def dispatch(policy, request):
    """Only accept fixed operations for this host. Never execute supplied source."""
    args = request['command']
    if args == ['inventory']:
        rows = request['payload']
        if rows.keys() != policy['inventory'].keys():
            raise ValueError('wrong inventory')
        if len({'new' in row for row in rows.values()}) != 1:
            raise ValueError('expected a complete read or replacement')
        for name, row in rows.items():
            spec = {k: v for k, v in row.items() if k not in ('sha256', 'new')}
            if spec != policy['inventory'][name]:
                raise ValueError('unregistered file')
            if 'new' in row:
                validate_update(spec, row['new'])
        return inventory(rows)
    units = policy['units']
    if (len(args) >= 3 and args[0] == 'systemctl'
            and args[1] in ('is-active', 'start', 'stop', 'restart')
            and set(args[2:]) <= set(units)):
        subprocess.run(['/usr/bin/systemctl', *args[1:]], check=True, stdout=subprocess.DEVNULL)
        return {}
    if args == ['doctor'] and 'lit-task-broker' in units:
        return json.loads(subprocess.check_output(['/usr/bin/python3', '-B',
            '/opt/lit-task-broker/broker_cli.py', 'doctor', '--config', '/etc/lit-task-broker/config.json']))
    if 'lit-broker-watch' not in units:
        raise ValueError('operation not permitted')
    watch = json.loads(WATCH.read_bytes())
    journal = Path(watch['journal'])
    if args == ['watch']:
        return watch
    if args == ['intent']:
        return json.loads(journal.read_bytes())
    if args == ['armed']:
        return json.loads(Path(str(journal)+'.armed').read_bytes())
    if len(args) == 2 and args[0] == 'arm' and type(args[1]) is int and args[1] > 0:
        target = journal.with_name(f'takeover-epoch-{args[1]}.json')
        if os.path.lexists(target):
            raise RuntimeError('target handoff journal already used')
        watch['journal'] = str(target)
        replace(WATCH, json.dumps(watch).encode())
        return {}
    raise ValueError('operation not permitted')


JOURNAL = Path('/etc/lit-maintenance/state.json')


def serve(policy, source, output):
    import fcntl
    import signal

    voter = 'lit-broker-consensus' in policy['units']
    lock = None
    state = None
    while True:
        # A partition must release the lock even if TCP stays half open.
        signal.alarm(150)
        line = source.readline()
        signal.alarm(0)
        if not line:
            return
        request = json.loads(line)
        args = request['command']
        if voter and lock is None:
            if args != ['lock']:
                raise ValueError('expected locked session')
            lock = JOURNAL.with_suffix('.lock').open('a')
            try:
                fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
            except BlockingIOError:
                print(json.dumps({'result': None}), file=output, flush=True)
                return
            state = result = json.loads(JOURNAL.read_bytes())
        elif voter and args in (['persist'], ['catchup']):
            new = request['payload']
            previous = hashlib.sha256(json.dumps(state, sort_keys=True).encode()).hexdigest()
            if args == ['catchup']:
                valid = ('lit-task-broker' not in policy['units'] and new['seq'] > state['seq']
                         and new['missed'].get(str(state['seq'])) == previous)
            else:
                valid = new['seq'] == state['seq']+1 and new['parent'] == previous
            if not valid or new['binding'] != state['binding']:
                raise ValueError('invalid maintenance sequence')
            replace(JOURNAL, json.dumps(new).encode())
            state = new
            result = {}
        else:
            try:
                result = dispatch(policy, request)
            except (ValueError, OSError, subprocess.SubprocessError, RuntimeError) as error:
                print(json.dumps({'error': type(error).__name__}), file=output, flush=True)
                continue
        print(json.dumps({'result': result}), file=output, flush=True)


if __name__ == '__main__':
    os.umask(0o077)
    serve(json.loads(POLICY.read_bytes()), sys.stdin, sys.stdout)
