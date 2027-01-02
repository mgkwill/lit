"""Host operations for the three-member Linux broker deployment."""
from concurrent.futures import ThreadPoolExecutor
import json
from pathlib import Path
import ssl
import socket
import subprocess
import time

import broker_install
from broker_issuance import digest
from task_broker_failover import reachable
from task_broker_quorum import EtcdStore
from task_broker_quorum_backup import capture, decode_head
from task_broker_quorum_backup_job import run_backup
from task_broker_replica import Client, EndpointUnavailable
from urllib.error import HTTPError, URLError
from urllib.parse import urlsplit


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


def available_heads(manager):
    urls = [manager['url'], *manager['alternates']]
    require(len({urlsplit(u).hostname for u in urls}) == len(urls) == 3, 'expected three gateways')

    def read(url):
        try:
            reply = Client(dict(manager, url=url, alternates=[])).call('/head', probe=True)
            require(reply is not None, 'empty gateway response')
            return reply
        except EndpointUnavailable:
            return None

    replies = parallel(urls, read)
    answers = [h for h in replies if h is not None]
    require(len(answers) >= 2, 'gateway majority unavailable')
    require(all(h == answers[0] for h in answers), 'gateway disagreement')
    # A promotion can block for 45 seconds on each unreachable endpoint.
    # Keep the enrollment unchanged so the next read probes all three again.
    live = [url for url, answer in zip(urls, replies) if answer is not None]
    return answers[0], dict(manager, url=live[0], alternates=live[1:])


def check_voters(store):
    def probe(url):
        try:
            return store.post(url, b'{"compare":[],"success":[]}')['header']['member_id']
        except HTTPError as error:
            if error.code not in (502, 503, 504):
                raise
        except URLError as error:
            if isinstance(error.reason, ssl.SSLError):
                raise
        except (TimeoutError, ConnectionError):
            pass
        return None

    ids = parallel(store.urls, probe)
    require(len(ids) == 3 and len({i for i in ids if i}) >= 2, 'voter majority unavailable')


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
        self.reserve = {}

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

        self.reserve = state.get('reserve', {})

    def check_isolation(self):
        manager = self.job['manager']
        for host in set(self.members) - self.sessions.keys():
            endpoints = []
            for urls in ([manager['url'], *manager['alternates']], self.job['quorum']['urls']):
                target, = [urlsplit(url) for url in urls if urlsplit(url).hostname == host]
                endpoints.append(target)
            for role in ('primary', 'standby'):
                if host == getattr(self, role):
                    endpoints.append(urlsplit(self.cfg['probe'][role]))
            for target in endpoints:
                try:
                    with socket.create_connection((target.hostname, target.port or 443), timeout=2):
                        raise RuntimeError('unlocked voter endpoint still reachable')
                except OSError:
                    pass

    def member_rows(self, hosts):
        return {k: v for k, v in self.cfg['inventory'].items() if v['host'] in hosts}

    def rejoin(self, host, prior, current):
        rows = self.member_rows([host])
        if all(prior['hashes'][k] == current['hashes'][k] for k in rows):
            return
        desired = {k: current['reserve'][k] for k in rows}
        require(all(digest(desired[k].encode()) == current['hashes'][k] for k in rows),
                'bad voter cache')
        broker = host in (self.primary, self.standby)
        if host == self.standby:
            self.service(host, 'stop', 'lit-broker-watch')
        if broker:
            self.service(host, 'stop', 'lit-task-broker', 'lit-broker-policy-alt')
        self.service(host, 'stop', 'lit-task-replica')
        self.service(host, 'stop', 'lit-broker-consensus')
        actual = json.loads(self.remote(host, 'inventory', payload=rows))
        batch = {}
        for k, row in rows.items():
            old = digest(actual[k].encode())
            pending = prior['pending'] or {}
            require(old in (prior['hashes'][k], current['hashes'][k])
                    or actual[k] == pending.get('updates', {}).get(k), 'unexpected returning file')
            batch[k] = dict(row, new=desired[k], sha256=old)
        self.remote(host, 'inventory', payload=batch)
        require(json.loads(self.remote(host, 'inventory', payload=rows)) == desired,
                'returning voter readback differs')
        self.service(host, 'start', 'lit-broker-consensus')
        self.service(host, 'start', 'lit-task-replica')
        if broker:
            self.service(host, 'start', 'lit-broker-policy-alt')

    def files(self, inventory, updates=None):
        batches = {}
        deferred = set(self.members) - self.sessions.keys()
        for name, item in inventory.items():
            if item['host'] in self.controllers or item['host'] in deferred:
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
            self.reserve = {k: updates[k] for k in self.member_rows(self.members)}
        for k, row in self.member_rows(deferred).items():
            require(k in self.reserve, 'missing voter cache')
            data[k] = self.reserve[k].encode()
        return data | {k: v.encode() for k, v in self.public.items()}

    def service(self, host, operation, *units):
        self.remote(host, 'systemctl', operation, *units)

    def all(self, operation, unit):
        def apply(host):
            try:
                self.service(host, operation, unit)
                return True
            except RuntimeError:
                if operation != 'start':
                    raise
                return False

        require(sum(parallel(self.sessions, apply)) >= 2, 'service majority unavailable')

    def head(self):
        raw, manager = available_heads(self.job['manager'])
        head = decode_head(raw, self.job['manifest'])
        self.confirmed_manager = manager
        return head

    def store(self):
        j = self.job
        return EtcdStore(j['quorum'], j['manifest']['repo'], j['cluster_id'])

    def quiet(self, expected):
        store = self.store()
        check_voters(store)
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
        return Client(self.confirmed_manager).call('/promote', request)

    def healthy(self, actor):
        probe = self.cfg['probe']
        ctx = ssl.create_default_context(cafile=probe['ca'])
        ctx.load_cert_chain(probe['cert'], probe['key'])
        result = reachable(probe[actor], ctx)
        return bool(result and result.get('last_error') is None and result.get('last_cycle')
                    and -5 <= time.time()-result['last_cycle'] < 30)

    def brokers(self):
        return [h for h in (self.primary, self.standby) if h in self.sessions]

    def preflight(self):
        self.observers('is-active')
        for host in self.brokers():
            report = json.loads(self.remote(host, 'doctor'))
            require(report['ok'], 'broker doctor failed')
        if self.standby not in self.sessions:
            return None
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
        parallel(self.brokers(),
                 lambda host: self.service(host, operation, 'lit-broker-policy-alt'))
