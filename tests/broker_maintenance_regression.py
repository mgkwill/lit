"""Offline regression tests for the operator-only maintenance job."""
import datetime as dt
import json
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import Mock, patch

from cryptography import x509
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import ExtendedKeyUsageOID as EKU

sys.path.insert(0, str(Path(__file__).resolve().parents[1]/'tools'))
import broker_issuance as pki
import broker_install
import broker_fleet
import broker_maintenance as ops


class Issuance(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.now = dt.datetime.now(dt.timezone.utc)
        cls.ca, key = pki.issuer('test', cls.now)
        cls.old = (x509.CertificateBuilder().issuer_name(cls.ca.subject).subject_name(cls.ca.subject)
                   .public_key(rsa.generate_private_key(public_exponent=65537, key_size=2048).public_key())
                   .serial_number(5).not_valid_before(cls.now-dt.timedelta(days=1))
                   .not_valid_after(cls.now+dt.timedelta(days=1))
                   .add_extension(x509.BasicConstraints(False, None), True)
                   .add_extension(x509.ExtendedKeyUsage([EKU.CLIENT_AUTH]), False)
                   .sign(key, hashes.SHA256()))
        cls.original = {'ca': pki.encode(cls.ca), 'client': pki.encode(cls.old),
                        'map': json.dumps({'actors': {pki.pin(cls.old): 'backup'}}).encode()}

    def plan(self, raw):
        items = {'ca': dict(kind='trust', group='clients'), 'client': dict(kind='leaf', group='clients', map='actors'),
                 'map': dict(kind='pins', map='actors')}
        for name, item in items.items():
            item['sha256'] = pki.digest(self.original[name])
        return pki.replacements(items, raw, self.now, 60)

    def test_no_overlap_and_repeated_issuance(self):
        for _ in range(2):
            new = self.plan(self.original)
            self.assertNotIn(b'PRIVATE KEY', b''.join(new.values()))
            ca, leaf = map(pki.certificate, (new['ca'], new['client']))
            leaf.verify_directly_issued_by(ca)
            self.assertEqual(leaf.public_key().public_numbers(), self.old.public_key().public_numbers())
            self.assertEqual(list(leaf.extensions), list(self.old.extensions))
            self.assertGreater(leaf.not_valid_after_utc, self.old.not_valid_after_utc)
            self.assertEqual(json.loads(new['map'])['actors'], {pki.pin(leaf): 'backup'})
            with self.assertRaises((ValueError, InvalidSignature)):
                self.old.verify_directly_issued_by(ca)
            self.original = new
            self.old = leaf
            self.now += dt.timedelta(days=31)

    def test_refuses_drift_and_incomplete_pins(self):
        with self.assertRaisesRegex(ValueError, 'inventory changed'):
            self.plan(dict(self.original, client=b'other'))
        self.original = dict(self.original, map=b'{"actors":{}}')
        with self.assertRaisesRegex(ValueError, 'incomplete identity'):
            self.plan(self.original)

    def test_install_replay_preserves_mode_and_refuses_drift(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp)/'leaf.crt'
            path.write_bytes(b'old')
            path.chmod(0o600)
            rows = {'item':dict(kind='trust', path=str(path), sha256=pki.digest(b'old'), new='new')}
            broker_install.inventory(rows)
            broker_install.inventory(rows)
            self.assertEqual(path.read_bytes(), b'new')
            self.assertEqual(path.stat().st_mode & 0o777, 0o600)
            path.write_bytes(b'drift')
            with self.assertRaises(ValueError):
                broker_install.inventory(rows)


class NodeProtocol(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.path = self.root / 'config.json'
        self.original = {'manifest': {'repo': 'test'},
                         'actors': {'a'*64: 'manager', 'b'*64: 'backup'}}
        self.path.write_text(json.dumps(self.original))
        self.spec = dict(host='member', path=str(self.path), kind='pins', map='actors')
        self.policy = dict(units=['lit-task-replica'], inventory={'cfg': self.spec})
        self.new = dict(self.original, actors={'c'*64: 'manager', 'd'*64: 'backup'})

    def request(self, new, **kwargs):
        row = dict(self.spec, sha256=pki.digest(self.path.read_bytes()), new=json.dumps(new))
        row.update(kwargs)
        return dict(command=['inventory'], payload={'cfg': row})

    def test_replaces_once_then_replays_exact_generation(self):
        request = self.request(self.new)
        broker_install.dispatch(self.policy, request)
        broker_install.dispatch(self.policy, request)
        self.assertEqual(json.loads(self.path.read_text()), self.new)

    def test_only_complete_disjoint_pin_replacement_is_allowed(self):
        for bad in [dict(self.new, actors={'a'*64: 'manager', 'd'*64: 'backup'}),
                    dict(self.new, actors={'c'*64: 'manager', 'd'*64: 'manager'}),
                    dict(self.new, manifest={'repo': 'other'}),
                    dict(self.new, actors={'invalid': 'manager', 'd'*64: 'backup'})]:
            with self.subTest(bad=bad), self.assertRaises(ValueError):
                broker_install.dispatch(self.policy, self.request(bad))
            self.assertEqual(json.loads(self.path.read_text()), self.original)

    def test_partial_and_redirected_inventory_fail(self):
        for request in [dict(command=['inventory'], payload={}),
                        self.request(self.new, path=str(self.root/'other')),
                        self.request(self.new, kind='trust')]:
            with self.assertRaises(ValueError):
                broker_install.dispatch(self.policy, request)

    def test_node_rejects_mixed_install_and_read_batches(self):
        self.policy['inventory']['other'] = dict(self.spec)
        request = self.request(self.new)
        request['payload']['other'] = dict(self.spec)
        with self.assertRaises(ValueError):
            broker_install.dispatch(self.policy, request)
        self.assertEqual(json.loads(self.path.read_text()), self.original)

    def test_node_requires_parseable_certificate(self):
        with self.assertRaises((ValueError, OSError)):
            broker_install.validate_update(dict(kind='leaf'),
                '-----BEGIN CERTIFICATE-----\nYWJj\n-----END CERTIFICATE-----\n')

    @patch.object(broker_install.subprocess, 'run')
    def test_node_accepts_only_assigned_service_operations(self, run):
        for args in [['systemctl','restart','lit-task-broker'], ['systemctl','enable','lit-task-replica'],
                     ['watch'], ['doctor'], ['arm', 3], ['other']]:
            with self.assertRaises(ValueError):
                broker_install.dispatch(self.policy, {'command': args})
        run.assert_not_called()
        broker_install.dispatch(self.policy, {'command': ['systemctl','start','lit-task-replica']})
        self.assertEqual(run.call_args.args[0], ['/usr/bin/systemctl','start','lit-task-replica'])

    def test_rearm_rejects_used_or_invalid_epochs(self):
        watch = self.root/'watch.json'
        journal = self.root/'takeover-epoch-9.json'
        watch.write_text(json.dumps(dict(journal=str(journal))))
        journal.touch()
        self.policy['units'].append('lit-broker-watch')
        with patch.object(broker_install, 'WATCH', watch):
            for invalid in [True, 0, -1, 9, '10']:
                with self.assertRaises((RuntimeError,ValueError)):
                    broker_install.dispatch(self.policy, {'command':['arm',invalid]})
            broker_install.dispatch(self.policy, {'command':['arm',10]})
            self.assertEqual(Path(json.loads(watch.read_text())['journal']).name,
                             'takeover-epoch-10.json')

    def test_dedicated_transport_and_both_observers(self):
        fleet = broker_fleet.Fleet.__new__(broker_fleet.Fleet)
        fleet.primary, fleet.standby, fleet.ssh_config = 'a','b','/etc/ssh-test'
        with patch.object(broker_fleet.subprocess,'run') as run:
            fleet.observers('start')
            self.assertEqual({call.args[0][-2] for call in run.call_args_list}, {'a','b'})
            for call in run.call_args_list:
                self.assertEqual(call.args[0][-1], 'broker-maintenance')
                self.assertIn('-oStrictHostKeyChecking=yes',call.args[0])
                self.assertEqual(json.loads(call.kwargs['input'])['command'],
                                 ['systemctl','start','lit-broker-policy-alt'])

    def test_linux_maintenance_rejects_desktop_configuration(self):
        config = dict(backup=str(self.path), ssh_config='/etc/maintenance/ssh_config',
                      members=['a','b','c'], inventory={}, observer_restart=['desktop'])
        with self.assertRaises(RuntimeError):
            broker_fleet.Fleet(config)
        del config['observer_restart']
        config['inventory'] = {'client': {'host':'local','path':'relative/client.crt'}}
        with self.assertRaises(RuntimeError):
            broker_fleet.Fleet(config)


class Controller(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.f = Mock(primary='A', standby='B', cfg={'expires': 10**11, 'renew_before': 14})
        self.head = dict(epoch=5, holder='standby', revision=9, sha256='a'*64, binding={'repo':'test'})
        self.after = dict(self.head, epoch=6, holder='primary')
        self.f.head.return_value = self.head
        self.f.healthy.return_value = True
        self.op = ops.Maintenance(Path(tmp.name)/'config.json', self.f)

    def sample(self, now):
        with patch.object(ops.time, 'time', return_value=now):
            self.op.tick('tick')

    def test_stable_return_restarts_stale_primary_and_rearms(self):
        self.sample(50)
        self.f.promote.assert_not_called()
        def promote(payload):
            self.f.head.return_value = self.after
            return self.after
        self.f.promote.side_effect = promote
        self.sample(100)
        self.f.service.assert_any_call('A','restart','lit-task-broker')
        self.f.service.assert_any_call('B','stop','lit-task-broker')
        self.f.arm.assert_called_once_with(6)
        self.assertFalse(self.op.pending.exists())

    def test_changed_or_busy_checkpoint_resets_baseline(self):
        self.sample(50)
        self.f.head.return_value = dict(self.head, revision=10)
        self.sample(100)
        self.f.quiet.side_effect = RuntimeError('writer')
        with self.assertRaises(RuntimeError):
            self.sample(150)
        self.f.quiet.side_effect = None
        self.sample(200)
        self.f.promote.assert_not_called()

    def test_lost_promotion_reply_resumes_same_request(self):
        self.sample(50)
        self.f.promote.side_effect = OSError()
        with self.assertRaises(OSError):
            self.sample(100)
        request = self.f.promote.call_args.args[0].copy()
        self.f.head.return_value = self.after
        self.f.promote.side_effect = None
        self.f.promote.return_value = self.after
        self.sample(160)
        self.f.promote.assert_called_with(request)
        self.f.arm.assert_called_once_with(6)

    def test_stale_epoch_never_promoted(self):
        self.f.head.return_value = dict(self.head,epoch=7)
        with self.assertRaisesRegex(RuntimeError,'stale'):
            ops.transition(self.f,self.head,ops.next_request(self.head))
        self.f.promote.assert_not_called()

    def test_failed_primary_returns_to_standby_and_holds(self):
        self.sample(50)
        def promote(payload):
            self.f.head.return_value = dict(self.head, epoch=payload['epoch']+1, holder=payload['to'])
            return self.f.head.return_value
        self.f.promote.side_effect = promote
        with patch.object(ops,'wait_for',side_effect=[RuntimeError('timeout'),None]):
            with self.assertRaisesRegex(RuntimeError, 'paused'):
                self.sample(100)
        self.assertEqual(self.f.head()['holder'],'standby')
        self.f.service.assert_any_call('B','restart','lit-task-broker')
        with self.assertRaisesRegex(RuntimeError,'paused'):
            self.sample(200)
        self.assertEqual(self.f.promote.call_count,2)

    def test_checkpoint_advancement_before_drain_does_not_block_future_ticks(self):
        job = dict(kind='issue', id='pending',head=self.after, phase='drain', expires=100,
                   updates={'a':'new'})
        ops.sync_json(self.op.pending,job)
        self.f.head.return_value = dict(self.after,revision=10,sha256='b'*64)
        self.sample(50)
        self.assertFalse(self.op.pending.exists())
        self.f.service.assert_not_called()

    def test_interrupted_install_reuses_generation(self):
        self.f.head.return_value = self.after
        self.f.cfg['inventory'] = {'a':{}}
        job = dict(kind='issue', id='example', head=self.after, phase='drain', expires=100,
                   updates={'a':'new'})
        self.f.files.side_effect = [OSError(), None, {'a':b'new'}]
        with self.assertRaises(OSError):
            self.op.issue(job)
        self.f.arm.assert_not_called()
        self.sample(100)
        self.assertEqual(self.f.files.call_args_list[1].args[1],job['updates'])
        self.f.arm.assert_called_once_with(6)
        self.assertEqual([x.args[0] for x in self.f.observers.call_args_list], ['stop','stop','start'])

    def test_transient_writer_must_clear_before_handoff(self):
        self.f.job = {'manifest':self.head['binding']}
        self.f.store.return_value.urls = []
        busy = {'head':self.head, 'recovery_blockers':['writer']}
        free = dict(busy, recovery_blockers=[])
        with patch.object(broker_fleet.time, 'sleep'), patch.object(broker_fleet, 'capture') as capture:
            capture.side_effect = [(busy, None), (free, None)]
            broker_fleet.Fleet.quiet(self.f, self.head)
            self.assertEqual(capture.call_count, 2)
            capture.side_effect = None
            capture.return_value = busy, None
            with self.assertRaisesRegex(RuntimeError, 'busy quorum'):
                broker_fleet.Fleet.quiet(self.f, self.head)
            capture.return_value = dict(free, recovery_blockers=['actions']), None
            with self.assertRaisesRegex(RuntimeError, 'busy quorum'):
                broker_fleet.Fleet.quiet(self.f, self.head)

    def test_stale_takeover_journal_is_not_authority(self):
        self.f.preflight.return_value = {'journal':'journal'}
        self.f.job = {'manifest':self.head['binding']}
        intent = dict(mode='replica', target={'binding':self.head['binding']},
                      request={'from':'primary','to':'standby','epoch':4,'request':'different'})
        self.f.remote.return_value = json.dumps(intent)
        self.f.store.return_value.read.return_value = {'head':Mock(data=json.dumps(dict(epoch=5,handoff='{}')))}
        with self.assertRaisesRegex(RuntimeError,'journal differs'):
            broker_fleet.Fleet.takeover(self.f, 5)
        self.f.promote.assert_not_called()

    def test_gateway_failure_clears_previous_observation(self):
        self.sample(50)
        self.f.head.side_effect = OSError('gateway unreachable')
        with self.assertRaises(OSError):
            self.sample(110)
        self.assertFalse(self.op.baseline.exists())

    def test_stale_pre_promotion_intent_restarts_observations(self):
        job = dict(kind='failback', id='initial', head=self.head, before=self.head,
                   phase='return', request=ops.next_request(self.head))
        ops.sync_json(self.op.pending, job)
        self.f.head.return_value = dict(self.head, revision=10, sha256='b'*64)
        self.sample(100)
        self.assertFalse(self.op.pending.exists())
        self.f.promote.assert_not_called()

    def test_early_poll_keeps_original_stability_window(self):
        self.sample(50)
        self.sample(65)
        self.assertEqual(json.loads(self.op.baseline.read_bytes())['at'], 50)
        self.f.promote.assert_not_called()

    def test_not_due_does_not_interrupt_brokers(self):
        self.f.head.return_value = self.after
        self.sample(50)
        self.f.service.assert_not_called()
        self.f.files.assert_not_called()


if __name__ == '__main__':
    unittest.main()
