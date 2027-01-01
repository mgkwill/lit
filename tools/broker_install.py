"""Remote half of broker maintenance. Read public inventory and install exact replacements."""
import hashlib
import json
import os
from pathlib import Path
import ssl
import stat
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


if __name__ == '__main__':
    if len(sys.argv) == 1:
        print(json.dumps(inventory(json.load(sys.stdin))))
    else:
        path = Path(sys.argv[1])
        watch = json.loads(path.read_bytes())
        journal = Path(watch['journal']).with_name(f'takeover-epoch-{int(sys.argv[2])}.json')
        if os.path.lexists(journal):
            raise RuntimeError('target handoff journal already used')
        watch['journal'] = str(journal)
        replace(path, json.dumps(watch).encode())
