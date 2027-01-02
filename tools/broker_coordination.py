"""Replicate maintenance intent outside the quorum services that renewal stops."""
from contextlib import ExitStack
from copy import deepcopy
import hashlib
import json
import subprocess
import threading


def fingerprint(record):
    return hashlib.sha256(json.dumps(record, sort_keys=True).encode()).hexdigest()


def binding(cfg):
    shared = {k: v for k, v in cfg.items() if k != 'controller'}
    return fingerprint(shared)


class Busy(Exception):
    pass


class Session:
    """Commands can only travel on the connection that owns the node lock."""

    def __init__(self, argv, stack):
        self.proc = stack.enter_context(subprocess.Popen(
            argv, stdin=subprocess.PIPE, stdout=subprocess.PIPE))
        stack.callback(self.proc.kill)
        self.lock = threading.Lock()

    def call(self, *command, payload=None):
        with self.lock:
            if self.proc.poll() is not None:
                raise ConnectionError('lost maintenance lock')
            self.proc.stdin.write(json.dumps(dict(command=command, payload=payload)).encode()+b'\n')
            self.proc.stdin.flush()
            line = self.proc.stdout.readline()
            if not line:
                raise ConnectionError('lost maintenance lock')
            reply = json.loads(line)
            if 'error' in reply:
                raise RuntimeError('node rejected operation: '+reply['error'])
            return reply['result']


class Journal:
    def __init__(self, fleet):
        self.fleet = fleet
        self.stack = ExitStack()

    def __enter__(self):
        try:
            records = []
            for host in self.fleet.members:
                session = Session(self.fleet.ssh(host), self.stack)
                try:
                    record = session.call('lock')
                except (ConnectionError, BrokenPipeError):
                    # Both broker hosts participate in every transfer. The
                    # third, voter-only host can rejoin after a missed cutover.
                    if host != self.fleet.third or len(records) != 2:
                        raise
                    continue
                if record is None:
                    raise Busy
                self.fleet.sessions[host] = session
                records.append(record)
            self.reconcile(records)
            return self
        except BaseException:
            self.stack.close()
            raise

    def __exit__(self, *exc):
        self.stack.close()

    def reconcile(self, records):
        # Writes always start at the primary broker host. Both broker hosts
        # must agree before acting. The last replica can lag by many ticks.
        if len(records) < 2:
            raise RuntimeError('maintenance majority unavailable')
        current = max(records, key=lambda r: r['seq'])
        if current['binding'] != binding(self.fleet.cfg):
            raise RuntimeError('different maintenance enrollment')
        for index, record in enumerate(records):
            if record == current:
                continue
            distance = current['seq'] - record['seq']
            parent = distance == 1 and current.get('parent') == fingerprint(record)
            lagging = (index == 2 and distance > 1 and
                       current.get('missed', {}).get(str(record['seq'])) == fingerprint(record))
            if record['binding'] != current['binding'] or not (parent or lagging):
                raise RuntimeError('divergent maintenance journals')
        for index, (session, record) in enumerate(zip(self.fleet.sessions.values(), records, strict=True)):
            if record != current:
                if index == 2:
                    self.fleet.rejoin(record, current)
                op = 'persist' if record['seq']+1 == current['seq'] else 'catchup'
                session.call(op, payload=current)
        self.state = current

    def save(self, **changes):
        updated = dict(self.state, **deepcopy(changes), seq=self.state['seq']+1,
                       parent=fingerprint(self.state))
        # A lost acknowledgement can leave the last node one step behind
        # even before the first tick without it.
        updated['missed'] = dict(self.state.get('missed', {})) if len(self.fleet.sessions) == 2 else {}
        if 'parent' in self.state:
            updated['missed'][str(self.state['seq']-1)] = self.state['parent']
        for session in self.fleet.sessions.values():
            session.call('persist', payload=updated)
        self.state = updated
