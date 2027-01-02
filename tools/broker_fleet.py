"""Host operations for the three-member Linux broker deployment."""
from concurrent.futures import ThreadPoolExecutor
import json
from pathlib import Path
import ssl
import subprocess
import time

import broker_install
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

    def remote(self, host, *args, payload=None):
        body = json.dumps({'command': args, 'payload': payload}).encode()
        return subprocess.run(['ssh', '-F', self.ssh_config, '-oBatchMode=yes',
                               '-oStrictHostKeyChecking=yes', '-oIdentitiesOnly=yes',
                               '-oConnectTimeout=6', '--', host, 'broker-maintenance'], input=body,
                              check=True, stdout=subprocess.PIPE, timeout=120).stdout

    def files(self, inventory, updates=None):
        batches = {}
        for name, item in inventory.items():
            row = dict(item)
            if updates is not None:
                row['new'] = updates[name]
            batches.setdefault(item['host'], {})[name] = row

        def visit(host):
            rows = batches[host]
            if host == 'local':
                return broker_install.inventory(rows)
            return json.loads(self.remote(host, 'inventory', payload=rows))

        return {k: v.encode() for batch in parallel(batches, visit) for k, v in batch.items()}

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
