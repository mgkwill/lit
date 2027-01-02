"""Periodic, single-operator hard cutover and quorum-fenced failback."""
import argparse
import datetime as dt
import json
import os
from pathlib import Path
import secrets
import subprocess
import sys
import time

from broker_fleet import Fleet, require, wait_for
from broker_issuance import certificate, digest, replacements
from task_broker import private_file
from task_broker_failover import sync_json
from task_broker_quorum_backup import private_directory
from task_ownership import state_lock


def event(name, **data):
    print(json.dumps(dict(event=name, utc=dt.datetime.now(dt.timezone.utc).isoformat(), **data)), flush=True)


def next_request(head):
    actor = head['holder']
    return {'epoch': head['epoch'], 'from': actor,
            'to': 'primary' if actor == 'standby' else 'standby', 'request': secrets.token_hex(16)}


def transition(fleet, before, request):
    """Replay only an identical quorum CAS after a lost reply."""
    require(request['epoch'] == before['epoch'] and request['from'] == before['holder']
            and request['to'] != request['from'], 'wrong transition')
    current = fleet.head()
    if current == before:
        fleet.quiet(before)
    else:
        require(current['epoch'] == request['epoch']+1 and current['holder'] == request['to'],
                'stale transition')
    receipt = fleet.promote(request)
    require(receipt['epoch'] == request['epoch']+1 and receipt['holder'] == request['to']
            and receipt['binding'] == before['binding'] and receipt['revision'] >= before['revision']
            and (receipt['revision'] != before['revision'] or receipt['sha256'] == before['sha256']),
            'transition receipt differs')
    return receipt


class Maintenance:
    def __init__(self, path, fleet):
        self.path = path
        self.fleet = fleet
        self.cfg = fleet.cfg
        self.pending = path.parent/'pending.json'
        self.baseline = path.parent/'stable.json'

    def phase(self, job, phase):
        job['phase'] = phase
        sync_json(self.pending, job, replace=True)
        event(phase, epoch=job['head']['epoch'])

    def finish(self, job):
        receipt = {k: v for k, v in job.items() if k != 'updates'}
        sync_json(self.path.parent/(job['id']+'.json'), receipt, replace=True)
        self.pending.unlink()
        self.baseline.unlink(missing_ok=True)
        event('superseded' if job['phase'] == 'superseded' else 'complete',
              operation=job['kind'], epoch=job['head']['epoch'])

    def plan(self, head):
        inventory = self.cfg['inventory']
        original = self.fleet.files(inventory)
        now = dt.datetime.now(dt.timezone.utc)
        updates = replacements(inventory, original, now, self.cfg['days'])
        expiry = min(certificate(raw).not_valid_after_utc for k, raw in updates.items()
                     if inventory[k]['kind'] != 'pins')
        require(0 < self.cfg['renew_before'] < self.cfg['days']//2, 'invalid renewal margin')
        return dict(id=secrets.token_hex(12), kind='issue', head=head, phase='drain',
                    expires=expiry.timestamp(), updates={k: v.decode() for k, v in updates.items()})

    def issue(self, job):
        f = self.fleet
        head = job['head']
        if job['phase'] == 'drain':
            current = f.head()
            if (current['epoch'] > head['epoch'] or
                    (current['epoch'] == head['epoch'] and current['revision'] > head['revision'])):
                # Nothing was installed. A fresh tick must plan against the new holder.
                job['phase'] = 'superseded'
                self.finish(job)
                return
            require(current == head and head['holder'] == 'primary', 'authority changed')
            f.service(f.standby, 'stop', 'lit-broker-watch')
            try:
                f.service(f.standby, 'stop', 'lit-task-broker')
                f.service(f.primary, 'stop', 'lit-task-broker')
                f.quiet(head)
                self.phase(job, 'install')
            except Exception:
                f.service(f.primary, 'start', 'lit-task-broker')
                f.service(f.standby, 'start', 'lit-broker-watch')
                raise
        if job['phase'] == 'install':
            # Repeat the stops on recovery in case a member rebooted mid-cutover.
            f.service(f.standby, 'stop', 'lit-broker-watch', 'lit-task-broker')
            f.service(f.primary, 'stop', 'lit-task-broker')
            f.observers('stop')
            f.all('stop', 'lit-task-replica')
            f.all('stop', 'lit-broker-consensus')
            inv = self.cfg['inventory']
            f.files(inv, job['updates'])
            installed = f.files(inv)
            require({k: v.decode() for k, v in installed.items()} == job['updates'], 'readback differs')
            for name, item in inv.items():
                item['sha256'] = digest(installed[name])
            self.cfg['expires'] = job['expires']
            sync_json(self.path, self.cfg, replace=True)
            self.phase(job, 'restart')
        if job['phase'] == 'restart':
            f.all('start', 'lit-broker-consensus')
            f.all('start', 'lit-task-replica')
            wait_for(lambda: f.head() == head)
            f.quiet(head)
            f.observers('start')
            self.phase(job, 'activate')
        if job['phase'] == 'activate':
            require(f.head()['epoch'] == head['epoch'], 'epoch changed during maintenance')
            f.service(f.primary, 'start', 'lit-task-broker')
            wait_for(lambda: f.healthy('primary'))
            f.arm(head['epoch'])
            self.phase(job, 'verify')
        require(job['phase'] == 'verify', 'invalid issuance phase')
        f.backup(f.head())
        self.finish(job)

    def failback(self, job):
        f = self.fleet
        if job['phase'] == 'return':
            current = f.head()
            before = job['before']
            if (current['epoch'] == before['epoch'] and current['holder'] == before['holder']
                    and current['revision'] > before['revision']):
                # No promotion was committed. Start over on the newer checkpoint.
                job['phase'] = 'superseded'
                self.finish(job)
                return
            job['head'] = transition(f, before, job['request'])
            self.phase(job, 'activate')
        if job['phase'] == 'activate':
            head = job['head']
            require(f.head()['epoch'] == head['epoch'], 'failback was superseded')
            try:
                f.service(f.primary, 'restart', 'lit-task-broker')
                wait_for(lambda: f.healthy('primary'))
                f.service(f.standby, 'stop', 'lit-task-broker')
                f.arm(head['epoch'])
            except (RuntimeError, OSError, subprocess.SubprocessError):
                # A broken new primary must not leave the deployment without a writer.
                current = f.head()
                require(current['epoch'] == head['epoch'], 'authority already moved')
                job['reverse'] = next_request(current)
                job['failed'] = current
                self.phase(job, 'recover')
            else:
                self.phase(job, 'verify')
        if job['phase'] == 'recover':
            f.service(f.standby, 'stop', 'lit-broker-watch')
            job['head'] = transition(f, job['failed'], job['reverse'])
            self.phase(job, 'restore')
        if job['phase'] == 'restore':
            f.service(f.primary, 'stop', 'lit-task-broker')
            f.service(f.standby, 'restart', 'lit-task-broker')
            wait_for(lambda: f.healthy('standby'))
            self.phase(job, 'hold')
        require(job['phase'] == 'verify', 'failback paused for operator review')
        self.finish(job)

    def tick(self, command):
        f = self.fleet
        if self.pending.exists():
            require(command == 'tick', 'resume existing maintenance first')
            job = json.loads(private_file(self.pending).read_bytes())
        else:
            try:
                head = f.head()
            except Exception:
                self.baseline.unlink(missing_ok=True)
                raise
            if head['holder'] == 'primary':
                self.baseline.unlink(missing_ok=True)
                if command == 'tick' and time.time() < self.cfg['expires']-86400*self.cfg['renew_before']:
                    return
                require(f.healthy('primary'), 'primary unhealthy')
                f.preflight()
                f.quiet(head)
                job = self.plan(head)
                if command == 'check':
                    event('validated', files=len(job['updates']), epoch=head['epoch'])
                    return
            else:
                require(command == 'tick', 'issuance requires primary')
                try:
                    require(f.healthy('standby'), 'standby not ready')
                    f.takeover(head['epoch'])
                    f.quiet(head)
                except Exception:
                    self.baseline.unlink(missing_ok=True)
                    raise
                now = time.time()
                if self.baseline.exists():
                    last = json.loads(private_file(self.baseline).read_bytes())
                    if last['head'] == head and 0 <= now-last['at'] < 30:
                        return
                    if last['head'] == head and 30 <= now-last['at'] <= 150:
                        job = dict(id=secrets.token_hex(12), kind='failback', phase='return',
                                   before=head, head=head, request=next_request(head))
                    else:
                        sync_json(self.baseline, dict(head=head, at=now), replace=True)
                        return
                else:
                    sync_json(self.baseline, dict(head=head, at=now))
                    event('standby_stable', epoch=head['epoch'])
                    return
            f.backup(head)
            sync_json(self.pending, job)
        if job['kind'] == 'issue':
            self.issue(job)
        elif job['kind'] == 'failback':
            self.failback(job)
        else:
            raise RuntimeError('unknown maintenance operation')


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('command', choices=['check', 'issue', 'tick'])
    parser.add_argument('--config', type=Path, required=True)
    args = parser.parse_args()
    os.umask(0o077)
    private_directory(args.config.parent)
    with state_lock(args.config.parent, 'maintenance.lock', 'maintenance already active'):
        fleet = Fleet(json.loads(private_file(args.config).read_bytes()))
        Maintenance(args.config, fleet).tick(args.command)


if __name__ == '__main__':
    try:
        main()
    except Exception as error:
        event('blocked', reason=str(error) if type(error) is RuntimeError else type(error).__name__)
        sys.exit(1)
