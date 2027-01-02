"""Host operations for the three-member Linux broker deployment."""
from concurrent.futures import ThreadPoolExecutor
import json
from pathlib import Path
import ssl
import subprocess
import time

import broker_install
from broker_issuance import digest
from task_broker_failover import reachable
from task_broker_quorum import EtcdStore
from task_broker_quorum_backup import capture, decode_head
from task_broker_quorum_backup_job import run_backup
from task_broker_replica import Client


def require(condition, message):
    if not condition:
        raise RuntimeError(message)


def parallel(items, fn):
    with ThreadPoolExecutor(max_workers=8) as pool:
        return list(pool.map(fn, items))


def wait_for(check, seconds=60):
    deadline = time.monotonic() + seconds
    while True:
        try:
            if check():
                return
        except (OSError, RuntimeError, subprocess.SubprocessError):
            pass
        if time.monotonic() >= deadline:
            raise RuntimeError('readiness deadline exceeded: '+check.__name__)
        time.sleep(2)


class Fleet:
    def __init__(self, config):
        self.cfg = config
        self.job = json.loads(Path(config['backup']).read_bytes())
        self.primary, self.standby, self.third = self.members = config['members']
        require(len(set(self.members)) == 3, 'expected three hosts')
        self.ssh_config = config['ssh_config']
        require('observer_restart' not in config, 'desktop observer configuration is unsupported')
        require(all(Path(row['path']).is_absolute() and not row['path'].startswith('/Users/')
                    for row in config['inventory'].values()), 'expected Linux inventory')

        self.controller = config['controller']
        self.controllers = set(config['controllers'])
        require(len(self.controllers) == 2 and self.controller in self.controllers
                and self.controllers.isdisjoint(self.members), 'expected two independent controllers')
        self.sessions = {}
        self.public = {}

    def ssh(self, host):
        return ['ssh', '-F', self.ssh_config, '-oBatchMode=yes',
                '-oStrictHostKeyChecking=yes', '-oIdentitiesOnly=yes',
                '-oConnectTimeout=6', '-oServerAliveInterval=10', '-oServerAliveCountMax=3',
                '--', host, 'broker-maintenance']

    def remote(self, host, *args, payload=None):
        if host in self.members:
            return json.dumps(self.sessions[host].call(*args, payload=payload)).encode()
        require(host == self.controller and args == ('inventory',), 'unexpected destination')
        body = json.dumps({'command': args, 'payload': payload}).encode()+b'\n'
        raw = subprocess.run(self.ssh(host), input=body, check=True,
                             stdout=subprocess.PIPE, timeout=120).stdout
        result = json.loads(raw)
        require('result' in result, 'controller inventory rejected')
        return json.dumps(result['result']).encode()

    def local_files(self, rows, desired):
        # Controller clients catch up from the replicated public generation.
        # Their keys never leave the machine. Workers use the restricted helper.
        def apply(batch):
            if next(iter(batch.values())).get('owned'):
                return broker_install.inventory(batch)
            return json.loads(self.remote(self.controller, 'inventory', payload=batch))

        for owned in (True, False):
            batch = {k: dict(row) for k, row in rows.items() if bool(row.get('owned')) == owned}
            if not batch:
                continue
            actual = apply(batch)
            if any(actual[k] != desired[k] for k in batch):
                for k, row in batch.items():
                    require(row['kind'] in ('leaf', 'trust'), 'unexpected controller file')
                    row.update(new=desired[k], sha256=digest(actual[k].encode()))
                apply(batch)
                actual = apply({k: rows[k] for k in batch})
            require(all(actual[k] == desired[k] for k in batch), 'local catch-up failed')

    def restore(self, state):
        inv = self.cfg['inventory']
        require(inv.keys() == state['hashes'].keys(), 'enrollment mismatch')
        for k, row in inv.items():
            row['sha256'] = state['hashes'][k]
        self.cfg['expires'] = state['expires']
        self.public = state['public']
        require(all(digest(self.public[k].encode()) == v['sha256']
                    for k, v in inv.items() if v['host'] in self.controllers), 'bad public cache')
        pending = state['pending']
        installing = pending and pending['phase'] == 'install'
        self.local_files({k: v for k, v in inv.items() if v['host'] == self.controller},
                         pending['updates'] if installing else self.public)

    def files(self, inventory, updates=None):
        batches = {}
        for name, item in inventory.items():
            if item['host'] in self.controllers:
                continue
            row = dict(item)
            if updates is not None:
                row['new'] = updates[name]
            batches.setdefault(item['host'], {})[name] = row

        def visit(host):
            return json.loads(self.remote(host, 'inventory', payload=batches[host]))

        data = {k: v.encode() for batch in parallel(batches, visit) for k, v in batch.items()}
        if updates is not None:
            self.local_files({k: v for k, v in inventory.items() if v['host'] == self.controller}, updates)
            self.public = {k: updates[k] for k, v in inventory.items() if v['host'] in self.controllers}
        return data | {k: v.encode() for k, v in self.public.items()}

    def service(self, host, operation, *units):
        self.remote(host, 'systemctl', operation, *units)

    def all(self, operation, unit):
        parallel(self.members, lambda host: self.service(host, operation, unit))

    def head(self):
        m = self.job['manager']
        urls = [m['url'], *m['alternates']]
        require(len(set(urls)) == len(urls) == 3, 'expected three gateways')
        heads = parallel(urls, lambda url: Client(dict(m, url=url, alternates=[])).call('/head'))
        require(heads[0] == heads[1] == heads[2], 'gateway disagreement')
        return decode_head(heads[0], self.job['manifest'])

    def store(self):
        j = self.job
        return EtcdStore(j['quorum'], j['manifest']['repo'], j['cluster_id'])

    def quiet(self, expected):
        store = self.store()
        parallel(store.urls, lambda url: store.post(url, b'{"compare":[],"success":[]}'))
        for delay in (0.25, 0.5, 1, 0):
            report, _ = capture(store, self.job['manifest'])
            require(report['head'] == expected, 'quorum checkpoint changed')
            if report['recovery_blockers'] != ['writer'] or not delay:
                break
            time.sleep(delay)
        require(not report['recovery_blockers'], 'busy quorum checkpoint')

    def backup(self, expected):
        report = run_backup(self.job, self.store(), Client(self.job['manager']))
        require(report['epoch'] == expected['epoch'] and report['revision'] == expected['revision']
                and not report['recovery_blockers'], 'backup differs or is busy')

    def promote(self, request):
        return Client(self.job['manager']).call('/promote', request)

    def healthy(self, actor):
        probe = self.cfg['probe']
        ctx = ssl.create_default_context(cafile=probe['ca'])
        ctx.load_cert_chain(probe['cert'], probe['key'])
        result = reachable(probe[actor], ctx)
        return bool(result and result.get('last_error') is None and result.get('last_cycle')
                    and -5 <= time.time()-result['last_cycle'] < 30)

    def preflight(self):
        self.service(self.primary, 'is-active', 'lit-broker-policy-alt')
        self.service(self.standby, 'is-active', 'lit-broker-policy-alt')
        report = json.loads(self.remote(self.primary, 'doctor'))
        require(report['ok'], 'primary doctor failed')
        watch = json.loads(self.remote(self.standby, 'watch'))
        for actor in ('primary', 'standby'):
            require(watch[actor]['url'] == self.cfg['probe'][actor], 'watch endpoint changed')
        return watch

    def takeover(self, epoch):
        watch = self.preflight()
        intent = json.loads(self.remote(self.standby, 'intent'))
        req = intent['request']
        require(intent['mode'] == 'replica' and req['epoch'] == epoch-1
                and req['from'] == 'primary' and req['to'] == 'standby'
                and intent['target']['binding'] == self.job['manifest'], 'unrecognized takeover')
        records = self.store().read('head')
        row = json.loads(records['head'].data)
        require(row['epoch'] == epoch and json.loads(row['handoff']) == req,
                'takeover journal differs from quorum')

    def arm(self, epoch):
        watch = self.preflight()
        journal = str(Path(watch['journal']).with_name(f'takeover-epoch-{epoch}.json'))
        if watch['journal'] != journal:
            self.remote(self.standby, 'arm', epoch)
        self.service(self.standby, 'start', 'lit-broker-watch')

        def armed():
            raw = self.remote(self.standby, 'armed')
            self.service(self.standby, 'is-active', 'lit-broker-watch')
            head = self.head()
            return (json.loads(raw)['epoch'] == epoch == head['epoch']
                    and head['holder'] == 'primary')
        wait_for(armed, 30)

    def observers(self, operation):
        parallel([self.primary, self.standby],
                 lambda host: self.service(host, operation, 'lit-broker-policy-alt'))
