"""Offline regression tests for the paired maintenance job."""
import contextlib
import functools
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
import broker_coordination as coordination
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
        fleet.members = ['a','b','c']
        fleet.sessions = {h:Mock() for h in fleet.members}
        for session in fleet.sessions.values():
            session.call.return_value = {}
        fleet.observers('start')
        for host in 'ab':
            self.assertIn('-oStrictHostKeyChecking=yes',fleet.ssh(host))
            fleet.sessions[host].call.assert_called_once_with(
                'systemctl','start','lit-broker-policy-alt',payload=None)
        fleet.sessions['c'].call.assert_not_called()

    def test_linux_maintenance_rejects_desktop_configuration(self):
        config = dict(backup=str(self.path), ssh_config='/etc/maintenance/ssh_config',
                      members=['a','b','c'], inventory={}, observer_restart=['desktop'])
        with self.assertRaises(RuntimeError):
            broker_fleet.Fleet(config)
        del config['observer_restart']
        config['inventory'] = {'client': {'host':'local','path':'relative/client.crt'}}
        with self.assertRaises(RuntimeError):
            broker_fleet.Fleet(config)


class VoterLoss(unittest.TestCase):
    def test_scheduled_overlap_is_idle_but_explicit_issue_fails(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp)/'config.json'
            with ops.state_lock(path.parent, 'maintenance.lock', 'busy'), patch.object(ops,'event') as event:
                with patch.object(sys,'argv',['maintenance','tick','--config',str(path)]):
                    ops.main()
                event.assert_called_once_with('local_active')
                with patch.object(sys,'argv',['maintenance','issue','--config',str(path)]):
                    with self.assertRaises(ops.AuthorityBusy):
                        ops.main()

    def test_ssh_loss_alone_cannot_authorize_deferred_installation(self):
        f = broker_fleet.Fleet.__new__(broker_fleet.Fleet)
        f.primary, f.standby, f.members, f.sessions = 'a', 'b', ['a','b','c'], {'a':1,'b':1}
        f.job = dict(manager=dict(url='https://c',alternates=[]),quorum=dict(urls=['https://c']))
        with patch.object(broker_fleet.socket,'create_connection') as connect:
            with self.assertRaisesRegex(RuntimeError,'still reachable'):
                f.check_isolation()
            connect.side_effect = TimeoutError
            f.check_isolation()

    def test_start_accepts_two_but_stop_requires_every_connected_member(self):
        f = broker_fleet.Fleet.__new__(broker_fleet.Fleet)
        f.sessions = dict.fromkeys('abc')
        failed = {'a'}

        def service(host, *args):
            if host in failed:
                raise RuntimeError('unit refused')

        f.service = service
        f.all('start', 'lit-task-replica')
        with self.assertRaisesRegex(RuntimeError,'refused'):
            f.all('stop', 'lit-task-replica')
        failed.add('b')
        with self.assertRaisesRegex(RuntimeError,'majority'):
            f.all('start', 'lit-task-replica')

    def test_two_distinct_voters_required_and_tls_errors_propagate(self):
        s = Mock(urls=['a','b','c'])
        def answer(url, body):
            if url == 'a':
                raise ConnectionRefusedError
            return {'header':{'member_id':url}}
        s.post.side_effect = answer
        broker_fleet.check_voters(s)
        s.urls = ['a','b','b']
        with self.assertRaises(RuntimeError):
            broker_fleet.check_voters(s)
        s.urls = ['a','b','c']
        s.post.side_effect = broker_fleet.URLError(broker_fleet.ssl.SSLError())
        with self.assertRaises(broker_fleet.URLError):
            broker_fleet.check_voters(s)

    def test_two_matching_gateways_never_outvote_a_conflict(self):
        manager = dict(url='https://a', alternates=['https://b','https://c'])
        def client(cfg):
            stub = Mock()
            answer = replies[cfg['url'][-1]]
            if isinstance(answer, Exception):
                stub.call.side_effect = answer
            else:
                stub.call.return_value = answer
            return stub
        with patch.object(broker_fleet,'Client',client):
            down = broker_fleet.EndpointUnavailable()
            replies = dict(a=down,b=1,c=1)
            head, live = broker_fleet.available_heads(manager)
            self.assertEqual(head,1)
            self.assertEqual(live,dict(url='https://b',alternates=['https://c']))
            self.assertEqual(manager['url'],'https://a')
            replies['a'] = 2
            with self.assertRaisesRegex(RuntimeError,'disagreement'):
                broker_fleet.available_heads(manager)
            replies['a'] = replies['b'] = down
            with self.assertRaisesRegex(RuntimeError,'majority'):
                broker_fleet.available_heads(manager)
            replies.update(a=None,b=1)
            with self.assertRaisesRegex(RuntimeError,'empty gateway'):
                broker_fleet.available_heads(manager)
            replies.update(a=ValueError(),b=1)
            with self.assertRaises(ValueError):
                broker_fleet.available_heads(manager)

    def test_third_node_replays_only_verified_ancestry(self):
        fleet = Mock(cfg={},sessions={'a':Mock(),'b':Mock()})
        j = coordination.Journal(fleet)
        original = dict(seq=1,binding=coordination.binding({}))
        j.reconcile([original,original])
        for i in range(6):
            j.save(count=i)
        fleet.sessions['c']=Mock()
        with self.assertRaisesRegex(RuntimeError,'divergent'):
            j.reconcile([j.state,j.state,dict(original,other=True)])
        fleet.rejoin.assert_not_called()
        j.reconcile([j.state,j.state,original])
        fleet.rejoin.assert_called_once_with('c',original,j.state)
        fleet.sessions['c'].call.assert_called_once_with('catchup',payload=j.state)
        with self.assertRaises(RuntimeError):
            j.reconcile([j.state])
        j.reconcile([j.state,original,j.state])
        fleet.rejoin.assert_called_with('b',original,j.state)

    def test_returning_node_drift_blocks_activation(self):
        f=broker_fleet.Fleet.__new__(broker_fleet.Fleet)
        f.primary, f.standby = 'a','b'
        f.cfg={'inventory':{'key':{'host':'c'}}}
        f.service=Mock()
        f.remote=Mock(return_value=json.dumps({'key':'drift'}))
        old = dict(hashes={'key':pki.digest(b'old')},pending=None)
        new = dict(hashes={'key':pki.digest(b'new')},reserve={'key':'new'})
        with self.assertRaisesRegex(RuntimeError,'unexpected returning file'):
            f.rejoin('c',old,new)
        self.assertEqual([x.args[1] for x in f.service.call_args_list],['stop','stop'])
        f.remote.side_effect = [json.dumps({'key':'old'}),b'{}',json.dumps({'key':'new'})]
        f.rejoin('c',old,new)
        f.service.assert_called_with('c','start','lit-task-replica')


class Coordination(unittest.TestCase):
    def setUp(self):
        self.cfg = {'controller':'x','controllers':['x','y']}
        self.sessions = {h:Mock() for h in 'abc'}
        self.j = coordination.Journal(Mock(cfg=self.cfg, sessions=self.sessions))
        self.old = dict(seq=3, binding=coordination.binding(self.cfg), pending=None)
        self.new = dict(self.old, seq=4, parent=coordination.fingerprint(self.old),
                        pending={'phase':'install','updates':{'leaf':'exact'}})

    def test_one_surviving_write_resumes_exact_generation(self):
        self.j.reconcile([self.new,self.old,self.old])
        self.sessions['a'].call.assert_not_called()
        for host in 'bc':
            self.sessions[host].call.assert_called_once_with('persist', payload=self.new)
        self.assertEqual(self.j.state, self.new)

    def test_conflict_gap_or_different_enrollment_blocks_before_repair(self):
        for record in [dict(self.old, pending={}), dict(self.old,seq=1), dict(self.old,binding='other')]:
            with self.assertRaises(RuntimeError):
                self.j.reconcile([self.old,record,self.old])
        for session in self.sessions.values():
            session.call.assert_not_called()

    def test_one_step_apart_with_unrelated_parent_is_not_repaired(self):
        with self.assertRaises(RuntimeError):
            self.j.reconcile([self.new,self.old,dict(self.old,stable={'at':30})])
        for session in self.sessions.values():
            session.call.assert_not_called()

    def test_saved_intent_is_an_immutable_snapshot(self):
        self.j.reconcile([self.old]*3)
        job = {'phase':'return'}
        self.j.save(pending=job)
        job['phase']='activate'
        self.assertEqual(self.j.state['pending']['phase'],'return')

    def test_lost_lock_cannot_publish_or_reconnect(self):
        self.j.reconcile([self.old]*3)
        self.sessions['b'].call.side_effect = ConnectionError
        with self.assertRaises(ConnectionError):
            self.j.save(pending={'phase':'return'})
        self.assertEqual(self.j.state, self.old)
        self.sessions['c'].call.assert_not_called()

    def test_controller_identity_excluded_but_order_and_policy_bound(self):
        self.assertEqual(coordination.binding(dict(self.cfg,controller='y')),self.old['binding'])
        self.assertNotEqual(coordination.binding(dict(self.cfg,days=45)),self.old['binding'])

    def test_returning_controller_restores_only_own_files(self):
        f = broker_fleet.Fleet.__new__(broker_fleet.Fleet)
        f.controller, f.controllers = 'y', {'x','y'}
        f.cfg = {'inventory':{'a':{'host':'x'}, 'b':{'host':'y'}}}
        f.local_files = Mock()
        state = dict(hashes={k:pki.digest(k.encode()) for k in 'ab'}, expires=123,
                     public={'a':'a','b':'b'},pending=None)
        f.restore(state)
        f.local_files.assert_called_once_with({'b':f.cfg['inventory']['b']},state['public'])
        state['pending'] = self.new['pending']
        f.restore(state)
        self.assertEqual(f.local_files.call_args.args[1], self.new['pending']['updates'])
        state['public']['a']='changed'
        with self.assertRaises(RuntimeError):
            f.restore(state)

    @unittest.skipIf(sys.platform == 'win32', 'Linux node protocol')
    def test_live_process_lock_contention_eof_and_replay(self):
        import subprocess
        with tempfile.TemporaryDirectory() as tmp, contextlib.ExitStack() as stack:
            path = Path(tmp)/'state'
            path.write_text(json.dumps(self.old))
            script = ("import broker_install as b,sys; b.JOURNAL=b.Path(sys.argv[1]);"
                      "b.serve({'units':['lit-broker-consensus']},sys.stdin,sys.stdout)")
            cmd = [sys.executable,'-B','-c',script,str(path)]
            def session():
                with patch.object(coordination.subprocess,'Popen',
                                  functools.partial(subprocess.Popen,cwd=Path(broker_install.__file__).parent)):
                    return coordination.Session(cmd,stack)
            leader = session()
            self.assertEqual(leader.call('lock'),self.old)
            self.assertIsNone(session().call('lock'))
            leader.call('persist',payload=self.new)
            leader.proc.kill()
            leader.proc.wait(timeout=5)
            self.assertEqual(session().call('lock'),self.new)
            with self.assertRaises(OSError):
                leader.call('persist',payload=self.old)


class Controller(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.f = Mock(primary='A', standby='B', public={}, cfg={'expires': 10**11, 'renew_before': 14})
        self.f.sessions = {'A':Mock(),'B':Mock()}
        self.f.brokers.side_effect = lambda: list(self.f.sessions)
        self.head = dict(epoch=5, holder='standby', revision=9, sha256='a'*64, binding={'repo':'test'})
        self.after = dict(self.head, epoch=6, holder='primary')
        self.f.head.return_value = self.head
        self.f.healthy.return_value = True
        self.j = coordination.Journal(Mock(sessions={}))
        self.j.state = dict(seq=0, pending=None, stable=None)
        self.op = ops.Maintenance(self.j, self.f)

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
        self.assertFalse(self.j.state['pending'])

    def test_peer_finishes_activation_after_controller_death(self):
        self.sample(50)

        def promote(payload):
            self.f.head.return_value = self.after
            return self.after

        self.f.promote.side_effect = promote
        self.f.service.side_effect = SystemExit
        with self.assertRaises(SystemExit):
            self.sample(100)
        self.assertEqual(self.j.state['pending']['phase'], 'activate')
        peer = coordination.Journal(Mock(sessions={}))
        peer.state = json.loads(json.dumps(self.j.state))
        self.f.service.side_effect = None
        ops.Maintenance(peer, self.f).tick('tick')
        self.assertIsNone(peer.state['pending'])
        self.f.promote.assert_called_once()
        self.f.arm.assert_called_once_with(6)
        self.f.backup.assert_called_with(self.after)

    def test_failure_sealing_return_resumes_without_another_promotion(self):
        self.sample(50)
        def promote(payload):
            self.f.head.return_value = self.after
            return self.after
        self.f.promote.side_effect = promote
        self.f.backup.side_effect = [None, OSError('vault'), None]
        with self.assertRaises(OSError):
            self.sample(100)
        self.assertEqual(self.j.state['pending']['phase'], 'verify')
        self.sample(160)
        self.f.promote.assert_called_once()
        self.f.backup.assert_called_with(self.after)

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

    def test_takeover_retires_unstarted_plan_even_when_primary_is_lost(self):
        del self.f.sessions['A']
        self.j.save(pending=dict(kind='issue',id='old',head=dict(self.after,epoch=4),
                                 phase='drain',updates={}))
        self.sample(50)
        self.assertIsNone(self.j.state['pending'])
        self.f.service.assert_not_called()

    def test_checkpoint_advancement_before_drain_does_not_block_future_ticks(self):
        job = dict(kind='issue', id='pending',head=self.after, phase='drain', expires=100,
                   updates={'a':'new'})
        self.j.save(pending=job)
        self.f.head.return_value = dict(self.after,revision=10,sha256='b'*64)
        self.sample(50)
        self.assertFalse(self.j.state['pending'])
        self.f.service.assert_not_called()

    def prepare_renewal(self, head):
        self.f.cfg.update(inventory={'leaf':{}}, expires=1)
        self.f.head.return_value = head
        self.f.reserve = {}
        self.f.files.side_effect = [None, {'leaf':b'new'}]
        self.op.plan = Mock(return_value=dict(kind='issue',id='test',head=head,
            phase='drain',expires=10**11,updates={'leaf':'new'}))

    def test_due_renewal_on_standby_does_not_contact_missing_primary(self):
        del self.f.sessions['A']
        self.prepare_renewal(self.head)
        self.sample(60)
        self.f.takeover.assert_called_once_with(5)
        self.f.promote.assert_not_called()
        self.f.service.assert_any_call('B','start','lit-task-broker')
        self.assertTrue(all(call.args[0]=='B' for call in self.f.service.call_args_list))
        self.f.arm.assert_not_called()
        self.assertIsNone(self.j.state['pending'])
        self.sample(120)
        self.assertIsNone(self.j.state['stable'])

    def test_watch_is_deferred_until_standby_returns(self):
        del self.f.sessions['B']
        self.prepare_renewal(self.after)
        self.sample(60)
        self.assertTrue(self.j.state['watch_due'])
        self.assertTrue(all(call.args[0]=='A' for call in self.f.service.call_args_list))
        self.f.arm.assert_not_called()
        self.f.sessions['B'] = Mock()
        self.sample(120)
        self.f.arm.assert_called_once_with(6)
        self.assertFalse(self.j.state['watch_due'])

    def test_no_drain_without_control_of_holder(self):
        del self.f.sessions['B']
        self.prepare_renewal(self.head)
        with self.assertRaisesRegex(RuntimeError,'holder control'):
            self.sample(60)
        self.f.service.assert_not_called()

    def test_standby_renewal_refuses_unverified_takeover(self):
        del self.f.sessions['A']
        self.prepare_renewal(self.head)
        self.f.takeover.side_effect = RuntimeError('journal mismatch')
        with self.assertRaisesRegex(RuntimeError,'mismatch'):
            self.sample(60)
        self.op.plan.assert_not_called()
        self.f.service.assert_not_called()

    def test_interrupted_install_reuses_generation(self):
        self.f.head.return_value = self.after
        self.f.cfg['inventory'] = {'a':{}}
        self.f.reserve = {}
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
        self.f.store.return_value.urls = ['a','b','c']
        self.f.store.return_value.post.side_effect = lambda url, body: {'header':{'member_id':url}}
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
        self.assertFalse(self.j.state['stable'])

    def test_stale_pre_promotion_intent_restarts_observations(self):
        job = dict(kind='failback', id='initial', head=self.head, before=self.head,
                   phase='return', request=ops.next_request(self.head))
        self.j.save(pending=job)
        self.f.head.return_value = dict(self.head, revision=10, sha256='b'*64)
        self.sample(100)
        self.assertFalse(self.j.state['pending'])
        self.f.promote.assert_not_called()

    def test_early_poll_keeps_original_stability_window(self):
        self.sample(50)
        self.sample(65)
        self.assertEqual(self.j.state['stable']['at'], 50)
        self.f.promote.assert_not_called()

    def test_not_due_does_not_interrupt_brokers(self):
        self.f.head.return_value = self.after
        self.sample(50)
        self.f.service.assert_not_called()
        self.f.files.assert_not_called()


if __name__ == '__main__':
    unittest.main()
