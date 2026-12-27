"""Independent durable authority and fencing contract tests."""
from concurrent.futures import ThreadPoolExecutor
from contextlib import closing, redirect_stdout
import hashlib
import io
import json
from pathlib import Path
import sqlite3
import sys
import tempfile
import threading
import unittest
from unittest.mock import patch

sys.path.insert(0,str(Path(__file__).resolve().parents[1]/'tools'))
import broker_admission as admission
import github_queue_coordinator as queue
import task_broker_failover as failover
import task_broker_replica as replica

BINDING = {'repo':'100latent/lit-merge-queue-sandbox','main_ruleset':10,'freeze_ruleset':11}


class Provider:
    def __init__(self):
        self.calls = []
        self.sent = threading.Event()
        self.release = threading.Event()

    def mutate(self, kind, node, head):
        self.calls.append((kind,node,head))
        self.sent.set()
        if not self.release.wait(5):
            raise RuntimeError('fixture provider did not respond')
        return {'observed':True}

    def api(self, path, payload=None, writer=False):
        self.calls.append((path,payload,writer))
        if path == 'graphql' and isinstance(payload, dict) and payload.get('operationName') == 'VerifyQueueTarget':
            node_id = payload['variables']['id']
            return {'data': {'node': {
                'id': node_id, 'headRefOid': 'a'*40,
                'headRefName': 'agents/broker/attempt/' + '1'*32,
                'baseRefName': 'main',
                'repository': {'nameWithOwner': BINDING['repo']},
                'headRepository': {'nameWithOwner': BINDING['repo']},
            }}}
        return {'ok':True}


class ReplicaTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        (self.root/'replica').mkdir()
        self.provider = Provider()
        self.authority = replica.Authority(self.root/'replica',BINDING,lambda:self.provider,
                                           lambda:('read-only-fixture',100),lambda:('broker-read-only',100))
        with queue.database(self.root/'broker') as db, db:
            db.execute('CREATE TABLE publications(claim TEXT PRIMARY KEY, request TEXT, digest TEXT, phase TEXT, receipt TEXT)')
            admission.initialize(db)
            db.execute("INSERT INTO metadata VALUES ('manifest',?)",(queue.encoded(BINDING),))
        self.path = self.root/'broker'/'queue.sqlite'
        self.original = self.path.read_bytes()
        self.authority.request('manager','/bootstrap',b'{"holder":"primary"}\n'+self.original,0,-1)

    def request(self, actor, route, payload=b'', epoch=1, revision=0):
        if isinstance(payload,dict):
            payload = queue.encoded(payload).encode()
        return self.authority.request(actor,route,payload,epoch,revision)

    def change(self):
        return {'from':'primary','to':'standby','epoch':1,'request':'a'*32}

    def test_committed_snapshot_survives_replica_restart_and_response_retry(self):
        with closing(sqlite3.connect(self.path)) as db, db:
            db.execute("INSERT INTO metadata VALUES ('marker','durable')")
        newer = self.path.read_bytes()
        first = self.request('primary','/checkpoint',newer)
        self.assertEqual(first['revision'],1)
        self.assertEqual(self.request('primary','/checkpoint',newer), first)
        with self.assertRaises(replica.Rejected):
            self.request('primary','/checkpoint',self.original)
        self.authority=replica.Authority(self.root/'replica',BINDING,lambda:self.provider,
                                         lambda:('reader',100),lambda:('broker-read-only',100))
        self.assertEqual(self.request('standby','/head'),first)
        self.assertEqual(self.request('primary','/snapshot',revision=1),newer)

    def test_promotion_serializes_against_an_inflight_provider_request(self):
        outgoing={'operation':'queue','kind':'enqueue','node':'PR_1','head':'a'*40}
        with ThreadPoolExecutor(max_workers=2) as pool:
            sending=pool.submit(self.request,'primary','/provider',outgoing)
            self.assertTrue(self.provider.sent.wait(3))
            entering=threading.Event()
            def promote():
                entering.set()
                return self.request('manager','/promote',self.change())
            switch=pool.submit(promote)
            self.assertTrue(entering.wait(3))
            self.assertFalse(switch.done())
            self.provider.release.set()
            self.assertEqual(sending.result(timeout=3),{'observed':True})
            moved=switch.result(timeout=3)
        self.assertEqual(moved,self.request('manager','/promote',self.change()))
        self.assertEqual(self.request('standby','/snapshot',epoch=2),self.original)
        with self.assertRaises(replica.Rejected):
            self.request('primary','/provider',outgoing)
        with self.assertRaises(replica.Rejected):
            self.request('primary','/checkpoint',self.original)
        with self.assertRaises(replica.Rejected):
            self.request('primary','/provider',outgoing,epoch=2)
        self.assertEqual([c[0] for c in self.provider.calls], ['graphql', 'enqueue'])
        self.assertEqual(len([c for c in self.provider.calls if c[0] != 'graphql']), 1)

    def test_provider_is_pinned_to_broker_namespace_and_no_writer_tokens_are_returned(self):
        for path,payload in (
            ('repos/other/repo/git/trees',{}),('repos/'+BINDING['repo']+'/statuses/a',{}),
            ('repos/'+BINDING['repo']+'/git/refs',{'ref':'refs/heads/main'}),
            ('repos/'+BINDING['repo']+'/pulls',{'base':'main','head':'foreign'}),
        ):
            with self.subTest(path=path), self.assertRaises(replica.Rejected):
                self.request('primary','/provider',{'operation':'publish','path':path,'payload':payload})
        self.assertEqual(self.provider.calls,[])
        self.assertEqual(self.request('primary','/reader')['token'],'read-only-fixture')
        self.assertEqual(self.request('primary','/broker-reader')['token'],'broker-read-only')
        self.assertTrue(all(value=='read' for value in replica.BROKER_READ.values()))
        with self.assertRaises(replica.Rejected):
            self.request('standby','/reader')

    def test_watch_transfer_uses_independent_fence_and_can_resume(self):
        calls=[]
        def standby(action):
            calls.append(action)
            if action in ('ready','identity'):
                return {'binding':BINDING,'machine':'standby','replica_actor':'standby',
                        'replica_url':'https://replica'}
            self.assertEqual(self.request('primary','/head')['holder'],'standby')
        class Manager:
            url='https://replica'
            call=lambda inner,route,data=b'':self.request('manager',route,data)
        with redirect_stdout(io.StringIO()):
            journal=self.root/'handoff.json'
            first=failover.transfer_replica(Manager(),standby,journal)
            self.assertEqual(first,failover.transfer_replica(Manager(),standby,journal))
            failback={'from':'standby','to':'primary','epoch':2,'request':'b'*32}
            self.request('manager','/promote',failback)
            second=failover.transfer_replica(Manager(),standby,self.root/'handoff-epoch-3.json')
        self.assertEqual(first['sha256'],hashlib.sha256(self.original).hexdigest())
        self.assertEqual(second['sha256'],first['sha256'])
        self.assertNotEqual(second['handoff'],first['handoff'])
        self.assertEqual(self.request('manager','/head')['epoch'],4)
        self.assertEqual(calls,['ready','identity','start-replica','identity','start-replica',
                                'ready','identity','start-replica'])

    def test_replicated_standby_accepts_only_its_verified_previous_cache(self):
        host=failover.SystemdHost('fixture.service',{'state':str(self.path.parent),'manifest':BINDING,
            'replica':{'actor':'standby','url':'https://replica'}})
        host.marker=self.root/'fence'
        host.restored=self.root/'restored'
        self.path.chmod(0o600)
        with patch.object(host,'stopped'), patch.object(host,'identity',return_value={'replica_actor':'standby'}):
            with self.assertRaises(FileNotFoundError):
                host.ready()
            (self.path.parent/'replicated-authority').touch(mode=0o600)
            self.assertEqual(host.ready(),{'replica_actor':'standby'})
            sidecar=self.path.with_name('queue.sqlite-wal')
            sidecar.touch()
            with self.assertRaisesRegex(RuntimeError,'sidecar'):
                host.ready()
            sidecar.unlink()
            host.binding=BINDING | {'repo':'other/repository'}
            with self.assertRaisesRegex(ValueError,'binding differs'):
                host.ready()
            host.replica=None
            with self.assertRaisesRegex(RuntimeError,'already bound'):
                host.ready()

    def test_watcher_restart_during_outage_reuses_only_the_armed_epoch(self):
        class Manager:
            url='https://replica'
            call=lambda inner,route,data=b'':self.request('manager',route,data)
        authority=Manager()
        config={'ca':'ca.crt','cert':'client.crt','key':'client.key','replica':{},
                'poll_seconds':.01,'failure_threshold':2,
                'primary':{'url':'https://primary'},'standby':{'url':'https://standby'}}
        journal=self.root/'handoff.json'
        armed=self.root/'handoff.json.armed'
        target={'binding':BINDING,'machine':'standby','replica_actor':'standby','replica_url':authority.url}
        online={'last_error':None,'last_cycle':failover.time.time()}
        def standby(action):
            if action in ('ready','identity'):
                return target
            self.assertEqual(authority.call('/head')['holder'],'standby')

        with (patch.object(failover.ssl,'create_default_context'), patch.object(replica,'Client',return_value=authority),
              patch.object(failover,'Remote',return_value=standby), redirect_stdout(io.StringIO())):
            with patch.object(failover,'reachable',return_value=False):
                with self.assertRaisesRegex(RuntimeError,'authenticated primary baseline'):
                    failover.watch(config,journal)
            self.assertFalse(armed.exists())
            with patch.object(failover,'reachable',side_effect=[online,KeyboardInterrupt()]):
                with self.assertRaises(KeyboardInterrupt):
                    failover.watch(config,journal)
            self.assertFalse(journal.exists())
            self.assertEqual(armed.stat().st_mode & 0o777,0o600)
            with patch.object(failover,'reachable',side_effect=[False,False,online]):
                failover.watch(config,journal)
            self.assertEqual(authority.call('/head')['epoch'],2)
            self.request('manager','/promote',{'from':'standby','to':'primary','epoch':2,'request':'b'*32})
            saved=self.root/'stale-epoch.json'
            armed.rename(saved.with_name(saved.name+'.armed'))
            with patch.object(failover,'reachable',return_value=False) as probe:
                with self.assertRaisesRegex(RuntimeError,'binding or epoch differs'):
                    failover.watch(config,saved)
                probe.assert_not_called()
            with self.assertRaisesRegex(RuntimeError,'advanced beyond the armed epoch'):
                failover.transfer_replica(authority,standby,saved,expected_epoch=1)
            self.assertEqual(authority.call('/head')['epoch'],3)
            self.assertFalse(saved.exists())

    def test_mutation_gated_sync_skips_clean_reads_and_triggers_on_writes(self):
        import broker_db
        broker_root = self.path.parent
        with queue.database(broker_root) as db:
            broker_db.initialize_broker(db)
            self.assertNotEqual(broker_db.read_journal_mode(db), 'wal')
            initial_rev = broker_db.read_mutation_revision(db)
            self.assertIsNotNone(initial_rev)

        class LocalClient:
            def call(inner, route, data=None, epoch=None, revision=None, binary=False):
                return self.authority.request('primary', route, data or b'', epoch or 1, revision if revision is not None else 0)
        with patch.object(replica, 'Client', return_value=LocalClient()):
            client_replica = replica.BrokerReplica({'url': 'https://replica.invalid', 'ca': str(self.root / 'ca'), 'cert': str(self.root / 'c'), 'key': str(self.root / 'k'), 'actor': 'primary'}, broker_root)
        # Re-bootstrap replica with the upgraded broker schema snapshot.
        (self.root/'replica-mut').mkdir()
        self.authority = replica.Authority(self.root/'replica-mut', BINDING, lambda: self.provider,
                                           lambda: ('read-only-fixture', 100), lambda: ('broker-read-only', 100))
        self.authority.request('manager', '/bootstrap', b'{"holder":"primary"}\n' + self.path.read_bytes(), 0, -1)
        client_replica.state = self.authority.request('primary', '/head', b'', 1, 0)

        # First sync performs a backup to establish the baseline revision.
        backup_calls = 0
        orig_connect = replica.sqlite3.connect

        class ConnProxy:
            def __init__(self, inner):
                object.__setattr__(self, '_inner', inner)

            def backup(self, target, *a, **kw):
                nonlocal backup_calls
                backup_calls += 1
                return self._inner.backup(target._inner if isinstance(target, ConnProxy) else target, *a, **kw)

            def __enter__(self):
                return self._inner.__enter__()

            def __exit__(self, *args):
                return self._inner.__exit__(*args)

            def __getattr__(self, name):
                return getattr(self._inner, name)

            def __setattr__(self, name, value):
                return setattr(self._inner, name, value)

        def counting_connect(*args, **kwargs):
            return ConnProxy(orig_connect(*args, **kwargs))

        with patch.object(replica.sqlite3, 'connect', side_effect=counting_connect):
            self.assertTrue(client_replica.sync())
            self.assertEqual(backup_calls, 1)
            uploads_after_baseline = client_replica.sync_uploads
            rev_after_baseline = client_replica.state['revision']

            # Pure read GET (no mutations) MUST skip sqlite3.backup().
            with closing(broker_db.connect(broker_root, readonly=True)) as db:
                _ = db.execute('SELECT * FROM proposals').fetchall()
            self.assertFalse(client_replica.sync())
            self.assertFalse(client_replica.sync())
            self.assertEqual(backup_calls, 1)
            self.assertEqual(client_replica.sync_skips, 2)

            # Forced pre-provider sync MUST execute sqlite3.backup() even when clean.
            self.assertTrue(client_replica.sync(force=True))
            self.assertEqual(backup_calls, 2)

            # Mutation MUST bump mutation_revision and trigger backup + upload.
            with queue.database(broker_root) as db, db:
                db.execute("INSERT INTO metadata VALUES ('test_marker', 'v1')")
                self.assertGreater(broker_db.read_mutation_revision(db), initial_rev)
            self.assertTrue(client_replica.sync())
            self.assertEqual(backup_calls, 3)
            self.assertEqual(client_replica.sync_uploads, uploads_after_baseline + 1)
            self.assertEqual(client_replica.state['revision'], rev_after_baseline + 1)

            # Another clean sync skips again.
            self.assertFalse(client_replica.sync())
            self.assertEqual(backup_calls, 3)
            self.assertEqual(client_replica.sync_skips, 3)

            # Pending buffered snapshot MUST flush before skipping.
            client_replica.pending = self.path.read_bytes()
            with queue.database(broker_root) as db, db:
                db.execute("UPDATE metadata SET value='v2' WHERE key='test_marker'")
            self.assertTrue(client_replica.sync())
            self.assertEqual(backup_calls, 4)

            # Regressed mutation_revision MUST fail closed with ReplicaUnavailable.
            with closing(orig_connect(self.path)) as db, db:
                db.execute("UPDATE metadata SET value='0' WHERE key='mutation_revision'")
            with self.assertRaises(replica.ReplicaUnavailable):
                client_replica.sync()

    def test_authority_rejects_mutation_revision_rollback_and_sidecar_fails_closed(self):
        import broker_db
        broker_root = self.root / 'rollback-check'
        with queue.database(broker_root) as db:
            broker_db.initialize_broker(db)
            with db:
                db.execute("INSERT INTO metadata VALUES ('manifest', ?)", (queue.encoded(BINDING),))
                db.execute("INSERT INTO metadata VALUES ('step', '1')")
        db_path = broker_root / 'queue.sqlite'
        snap1 = db_path.read_bytes()
        with queue.database(broker_root) as db, db:
            db.execute("INSERT INTO metadata VALUES ('step2', '2')")
            high_rev = broker_db.read_mutation_revision(db)
        snap2 = db_path.read_bytes()

        rep_dir = self.root / 'replica-rollback'
        rep_dir.mkdir()
        auth = replica.Authority(rep_dir, BINDING, lambda: self.provider,
                                 lambda: ('reader', 100), lambda: ('broker-reader', 100))
        auth.request('manager', '/bootstrap', b'{"holder":"primary"}\n' + snap1, 0, -1)
        head = auth.request('primary', '/checkpoint', snap2, 1, 0)
        self.assertEqual(head['revision'], 1)
        # Authority itself MUST reject a snapshot with a lower OR equal
        # mutation_revision (different bytes) even if epoch and revision match.
        with self.assertRaises(replica.Rejected):
            auth.request('primary', '/checkpoint', snap1, 1, 1)
        with queue.database(broker_root) as db, db:
            db.execute("INSERT INTO metadata VALUES ('divergent', 'x')")
            # Force revision back down to high_rev to simulate divergent branch catching up numerically.
            db.execute("UPDATE metadata SET value=? WHERE key='mutation_revision'", (str(high_rev),))
        divergent_snap = db_path.read_bytes()
        with self.assertRaises(replica.Rejected):
            auth.request('primary', '/checkpoint', divergent_snap, 1, 1)

        # Pending flush MUST advance _last_synced_revision watermark.
        class LocalClient:
            def call(inner, route, data=None, epoch=None, revision=None, binary=False):
                return auth.request('primary', route, data or b'', epoch or 1, revision if revision is not None else 0)
        with patch.object(replica, 'Client', return_value=LocalClient()):
            br = replica.BrokerReplica({'url': 'https://r.invalid', 'ca': 'c', 'cert': 'c', 'key': 'k', 'actor': 'primary'}, broker_root)
        br.state = head
        br.pending = snap2
        br._pending_meta = (high_rev, br._file_signature(db_path), broker_db.logical_digest(db_path))
        br.flush()
        self.assertEqual(br._last_synced_revision, high_rev)

        # confirm() MUST reject a divergent local DB at equal mutation_revision.
        with closing(sqlite3.connect(db_path)) as db, db:
            db.execute("INSERT INTO metadata VALUES ('local_diverge', 'z')")
            db.execute("UPDATE metadata SET value=? WHERE key='mutation_revision'", (str(high_rev),))
        with self.assertRaises(replica.ReplicaUnavailable):
            br.confirm()

        # Authority MUST reject malformed previous mutation_revision (Unicode digits).
        malformed_dir = self.root / 'malformed-rep'
        malformed_dir.mkdir()
        malformed_auth = replica.Authority(malformed_dir, BINDING, lambda: self.provider,
                                           lambda: ('reader', 100), lambda: ('broker-reader', 100))
        with closing(sqlite3.connect(db_path)) as db, db:
            db.execute("UPDATE metadata SET value='١٢' WHERE key='mutation_revision'")
        bad_snap = db_path.read_bytes()
        with self.assertRaises(replica.Rejected):
            malformed_auth.request('manager', '/bootstrap', b'{"holder":"primary"}\n' + bad_snap, 0, -1)
        with self.assertRaises(replica.Rejected):
            malformed_auth.validate(snap2, previous_data=bad_snap)

        # Invalid UTF-8 TEXT mutation_revision must also fail closed (never downgrade to None).
        with closing(sqlite3.connect(db_path)) as db, db:
            db.execute("UPDATE metadata SET value=CAST(X'ff' AS TEXT) WHERE key='mutation_revision'")
        utf8_bad_snap = db_path.read_bytes()
        with self.assertRaises(replica.Rejected):
            malformed_auth.request('manager', '/bootstrap', b'{"holder":"primary"}\n' + utf8_bad_snap, 0, -1)
        with self.assertRaises(replica.Rejected):
            malformed_auth.validate(snap2, previous_data=utf8_bad_snap)

        # flush() MUST reject a stale authority reply without explicit unchanged=True.
        stale_reply = dict(br.state)
        class StaleClient:
            def call(inner, route, data=None, epoch=None, revision=None, binary=False):
                return stale_reply
        real_client = br.client
        br.client = StaleClient()
        br.pending = snap1
        br._pending_meta = (1, br._file_signature(db_path), '0' * 64)
        with self.assertRaises(replica.ReplicaUnavailable):
            br.flush()
        self.assertEqual(br.pending, snap1)
        br.client = real_client
        br.pending = None
        br._pending_meta = None

        # Broken symlink sidecar MUST fail closed (lexists, not exists).
        with closing(sqlite3.connect(db_path)) as db, db:
            db.execute("UPDATE metadata SET value=? WHERE key='mutation_revision'", (str(high_rev),))
        sidecar = db_path.with_name('queue.sqlite-wal')
        sidecar.symlink_to(self.root / 'nonexistent-target')
        try:
            with self.assertRaisesRegex(replica.ReplicaUnavailable, 'sidecar'):
                br.sync()
        finally:
            sidecar.unlink()

        # Missing/malformed mutation_revision MUST fail closed.
        with closing(sqlite3.connect(db_path)) as db, db:
            db.execute("UPDATE metadata SET value='not-an-int' WHERE key='mutation_revision'")
        with self.assertRaisesRegex(replica.ReplicaUnavailable, 'revision unavailable'):
            br.sync()

    def test_drifted_mutation_trigger_is_repaired_and_advances_revision(self):
        import broker_db
        tmp_dir = self.root / 'trigger-drift'
        with queue.database(tmp_dir) as db:
            broker_db.initialize_broker(db)
            before = broker_db.read_mutation_revision(db)
            with db:
                db.execute('DROP TRIGGER tr_mutrev_tasks_ins')
                db.execute("CREATE TRIGGER tr_mutrev_tasks_ins AFTER INSERT ON tasks BEGIN SELECT 1; END")
            repaired_rev = broker_db.initialize_broker(db)
            self.assertGreater(repaired_rev, before)
            with db:
                db.execute("INSERT INTO tasks VALUES ('repaired', 1)")
            after_insert = broker_db.read_mutation_revision(db)
            self.assertGreater(after_insert, repaired_rev)
            # Dropping a trigger completely must also repair and advance revision.
            with db:
                db.execute('DROP TRIGGER tr_mutrev_tasks_ins')
            repaired_missing = broker_db.initialize_broker(db)
            self.assertGreater(repaired_missing, after_insert)
            # Unicode non-ASCII digits must be rejected as malformed.
            with db:
                db.execute("UPDATE metadata SET value='١٢' WHERE key='mutation_revision'")
            self.assertIsNone(broker_db.read_mutation_revision(db))

    def test_mutation_revision_triggers_cover_every_broker_table(self):
        import broker_db
        tmp_dir = self.root / 'trigger-check'
        with queue.database(tmp_dir) as db:
            broker_db.initialize_broker(db)
            def rev():
                return broker_db.read_mutation_revision(db)

            last = rev()
            mutations = [
                ("INSERT INTO metadata VALUES ('k1','v1')", ()),
                ("UPDATE metadata SET value='v2' WHERE key='k1'", ()),
                ("DELETE FROM metadata WHERE key='k1'", ()),
                ("INSERT INTO proposals VALUES (1,'{}','registered',NULL,NULL)", ()),
                ("UPDATE proposals SET phase='queued' WHERE number=1", ()),
                ("DELETE FROM proposals WHERE number=1", ()),
                ("INSERT INTO actions VALUES (1,1,'enqueue','pending',NULL,0.0)", ()),
                ("UPDATE actions SET status='observed' WHERE id=1", ()),
                ("DELETE FROM actions WHERE id=1", ()),
                ("INSERT INTO integrations VALUES (1,NULL,'pending',0.0)", ()),
                ("UPDATE integrations SET reason='done' WHERE number=1", ()),
                ("DELETE FROM integrations WHERE number=1", ()),
                ("INSERT INTO events VALUES (1,1,'kind','{}',0.0)", ()),
                ("UPDATE events SET kind='kind2' WHERE id=1", ()),
                ("DELETE FROM events WHERE id=1", ()),
                ("INSERT INTO tasks VALUES ('t1',1)", ()),
                ("UPDATE tasks SET generation=2 WHERE task='t1'", ()),
                ("DELETE FROM tasks WHERE task='t1'", ()),
                ("INSERT INTO claims VALUES ('" + 'a'*32 + "','t1',1,'w','"+'b'*40+"','active',NULL,'r1','[]')", ()),
                ("UPDATE claims SET phase='revoked' WHERE claim='" + 'a'*32 + "'", ()),
                ("DELETE FROM claims WHERE claim='" + 'a'*32 + "'", ()),
                ("INSERT INTO task_dependencies VALUES ('t2','t1')", ()),
                ("UPDATE task_dependencies SET prerequisite='t3' WHERE task='t2'", ()),
                ("DELETE FROM task_dependencies WHERE task='t2'", ()),
                ("INSERT INTO task_path_hints VALUES ('t1','a/b')", ()),
                ("UPDATE task_path_hints SET path='a/c' WHERE task='t1'", ()),
                ("DELETE FROM task_path_hints WHERE task='t1'", ()),
                ("INSERT INTO publications VALUES ('" + 'a'*32 + "','r1','d1','pending',NULL)", ()),
                ("UPDATE publications SET phase='published' WHERE claim='" + 'a'*32 + "'", ()),
                ("DELETE FROM publications WHERE claim='" + 'a'*32 + "'", ()),
                ("INSERT INTO publication_jobs(claim,owner,digest,payload,phase,error,next_at) VALUES ('" + 'a'*32 + "','w','d1','{}','queued',NULL,0)", ()),
                ("UPDATE publication_jobs SET phase='running' WHERE claim='" + 'a'*32 + "'", ()),
                ("DELETE FROM publication_jobs WHERE claim='" + 'a'*32 + "'", ()),
                ("INSERT INTO registration_jobs(claim,owner,spec,phase,error) VALUES ('" + 'a'*32 + "','w','{}','queued',NULL)", ()),
                ("UPDATE registration_jobs SET phase='done' WHERE claim='" + 'a'*32 + "'", ()),
                ("DELETE FROM registration_jobs WHERE claim='" + 'a'*32 + "'", ()),
                ("INSERT INTO publication_heads VALUES ('" + 'a'*32 + "','" + 'c'*40 + "')", ()),
                ("UPDATE publication_heads SET head='" + 'd'*40 + "' WHERE claim='" + 'a'*32 + "'", ()),
                ("DELETE FROM publication_heads WHERE claim='" + 'a'*32 + "'", ()),
            ]
            for sql, params in mutations:
                with db:
                    db.execute(sql, params)
                current = rev()
                self.assertGreater(current, last, f'mutation_revision did not bump for: {sql}')
                last = current


if __name__=='__main__':
    unittest.main()
