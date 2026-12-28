"""Regression tests for tools/task_broker_freeze_proposal.py."""
from http.server import BaseHTTPRequestHandler, HTTPServer
import json
from pathlib import Path
import ssl
import subprocess
import sys
import tempfile
import threading
import unittest

FREEZE_SCRIPT = Path(__file__).resolve().parents[1] / 'tools/task_broker_freeze_proposal.py'


class FreezeProposalTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.cert_dir = tempfile.TemporaryDirectory(prefix='lit-freeze-certs-')
        cls.pki = Path(cls.cert_dir.name)

        def openssl(*args):
            subprocess.run(['openssl', *args], cwd=cls.pki, check=True, capture_output=True)

        (cls.pki / 'ca.cnf').write_text(
            '[req]\ndistinguished_name=dn\nx509_extensions=ca\n[dn]\n[ca]\n'
            'basicConstraints=critical,CA:TRUE\nkeyUsage=critical,keyCertSign,cRLSign\n'
            'subjectKeyIdentifier=hash\nauthorityKeyIdentifier=keyid:always\n'
        )
        openssl(
            'req', '-x509', '-newkey', 'rsa:2048', '-nodes',
            '-keyout', 'ca.key', '-out', 'ca.crt',
            '-config', 'ca.cnf', '-subj', '/CN=Lit freeze test CA', '-days', '2',
        )
        for name in ('server', 'scheduler'):
            openssl(
                'req', '-newkey', 'rsa:2048', '-nodes',
                '-keyout', f'{name}.key', '-out', f'{name}.csr',
                '-subj', f'/CN={name}',
            )
            eku = 'serverAuth' if name == 'server' else 'clientAuth'
            (cls.pki / 'ext').write_text(
                'basicConstraints=critical,CA:FALSE\n'
                'authorityKeyIdentifier=keyid,issuer\n'
                'subjectKeyIdentifier=hash\n'
                'subjectAltName=DNS:localhost,IP:127.0.0.1\n'
                f'extendedKeyUsage={eku}\n'
            )
            openssl(
                'x509', '-req', '-in', f'{name}.csr',
                '-CA', 'ca.crt', '-CAkey', 'ca.key', '-CAcreateserial',
                '-out', f'{name}.crt', '-days', '2', '-extfile', 'ext',
            )
            (cls.pki / f'{name}.key').chmod(0o600)

    @classmethod
    def tearDownClass(cls):
        cls.cert_dir.cleanup()

    def setUp(self):
        tmp = tempfile.TemporaryDirectory(prefix='lit-freeze-test-')
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.repo = '100latent/lit-merge-queue-sandbox'
        self.branch = 'agents/broker/attempt/' + 'a' * 32
        self.head = 'b' * 40
        self.receipt = {
            'number': 42,
            'head': self.head,
            'branch': self.branch,
            'author': 'broker[bot]',
            'agent': 'worker[bot]',
            'task': 'task-1',
            'generation': 1,
            'claim': 'a' * 32,
            'base': 'c' * 40,
        }
        self.manifest = {
            'repo': self.repo,
            'broker_author': 'broker[bot]',
            'freeze_ruleset': 11,
        }
        self.manifest_path = self.root / 'manifest.json'
        self.manifest_path.write_text(json.dumps(self.manifest))

        self.broker_publications = [{'claim': self.receipt['claim'], 'phase': 'published', 'receipt': self.receipt}]
        test = self

        class StatusHandler(BaseHTTPRequestHandler):
            def log_message(self, *args):
                pass

            def do_GET(self):
                if self.path != '/status':
                    self.send_response(404)
                    self.end_headers()
                    return
                payload = json.dumps({'publications': test.broker_publications}).encode()
                self.send_response(200)
                self.send_header('Content-Type', 'application/json')
                self.send_header('Content-Length', str(len(payload)))
                self.end_headers()
                self.wfile.write(payload)

        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ctx.minimum_version = ssl.TLSVersion.TLSv1_2
        ctx.verify_mode = ssl.CERT_REQUIRED
        ctx.load_verify_locations(str(self.pki / 'ca.crt'))
        ctx.load_cert_chain(str(self.pki / 'server.crt'), str(self.pki / 'server.key'))
        self.server = HTTPServer(('127.0.0.1', 0), StatusHandler)
        self.server.socket = ctx.wrap_socket(self.server.socket, server_side=True)
        self.url = f'https://localhost:{self.server.server_port}'
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()
        self.addCleanup(self.server.server_close)
        self.addCleanup(self.server.shutdown)

        self.gh_state_path = self.root / 'gh-state.json'
        self.gh_state = {
            'pr': {
                'head': {'sha': self.head, 'ref': self.branch, 'repo': {'full_name': self.repo}},
                'user': {'login': 'broker[bot]'},
                'base': {'ref': 'main', 'repo': {'full_name': self.repo}},
                'state': 'open',
                'merged': False,
            },
            'ruleset': {
                'name': 'frozen-proposals',
                'target': 'branch',
                'enforcement': 'active',
                'conditions': {'ref_name': {'include': [], 'exclude': []}},
                'rules': [{'type': 'update'}, {'type': 'deletion'}],
                'bypass_actors': [],
            },
            'puts': [],
        }
        self.gh_script = self.root / 'fake-gh'
        self.gh_script.write_text(
            '#!/usr/bin/env python3\n'
            'import json, sys\n'
            'from pathlib import Path\n'
            f'state_path = Path({str(self.gh_state_path)!r})\n'
            'state = json.loads(state_path.read_text())\n'
            'args = sys.argv[1:]\n'
            'assert args[0] == "api"\n'
            'assert args[1] == "--hostname" and args[2] == "github.com"\n'
            'path = args[3]\n'
            'if "-X" in args:\n'
            '    body = json.loads(sys.stdin.read())\n'
            '    state["puts"].append({"path": path, "body": body})\n'
            '    state["ruleset"] = body\n'
            '    state_path.write_text(json.dumps(state))\n'
            '    print(json.dumps(body))\n'
            'elif "/pulls/" in path:\n'
            '    print(json.dumps(state["pr"]))\n'
            'elif "/rulesets/" in path:\n'
            '    print(json.dumps(state["ruleset"]))\n'
            'else:\n'
            '    sys.exit(1)\n'
        )
        self.gh_script.chmod(0o755)

    def run_freeze(self, raw_stdin=None, url=None):
        self.gh_state_path.write_text(json.dumps(self.gh_state))
        data = json.dumps(self.receipt).encode() if raw_stdin is None else raw_stdin
        return subprocess.run(
            [
                sys.executable, '-B', str(FREEZE_SCRIPT),
                '--url', url or self.url,
                '--cert', str(self.pki / 'scheduler.crt'),
                '--key', str(self.pki / 'scheduler.key'),
                '--ca', str(self.pki / 'ca.crt'),
                '--manifest', str(self.manifest_path),
                '--gh', str(self.gh_script),
            ],
            input=data,
            capture_output=True,
            timeout=15,
        )

    def test_freezes_proven_proposal_and_is_idempotent(self):
        first = self.run_freeze()
        self.assertEqual(first.returncode, 0, first.stderr)
        self.assertEqual(
            json.loads(first.stdout),
            {'frozen': 42, 'head': self.head, 'branch': self.branch},
        )
        saved = json.loads(self.gh_state_path.read_text())
        self.assertEqual(len(saved['puts']), 1)
        expected_ref = 'refs/heads/' + self.branch
        self.assertEqual(saved['ruleset']['conditions']['ref_name']['include'], [expected_ref])

        # Re-running with the ref already present must not issue another PUT.
        self.gh_state = saved
        second = self.run_freeze()
        self.assertEqual(second.returncode, 0, second.stderr)
        saved_after = json.loads(self.gh_state_path.read_text())
        self.assertEqual(len(saved_after['puts']), 1)

    def test_rejects_unproven_or_invalid_receipts_and_urls(self):
        self.assertEqual(self.run_freeze(url='http://localhost:9999').returncode, 1)
        self.assertEqual(self.run_freeze(url=self.url + '/extra').returncode, 1)
        self.assertEqual(self.run_freeze(raw_stdin=b'{' + b' ' * 65537 + b'}').returncode, 1)

        bad_author = self.receipt | {'author': 'other[bot]'}
        self.assertEqual(self.run_freeze(raw_stdin=json.dumps(bad_author).encode()).returncode, 1)

        bad_branch = self.receipt | {'branch': 'refs/heads/main'}
        self.assertEqual(self.run_freeze(raw_stdin=json.dumps(bad_branch).encode()).returncode, 1)

        self.broker_publications = []
        result = self.run_freeze()
        self.assertEqual(result.returncode, 1)
        self.assertEqual(json.loads(result.stderr)['error'], 'freeze_rejected')

    def test_rejects_pr_identity_mismatch(self):
        original = json.loads(json.dumps(self.gh_state['pr']))
        for mutate in (
            lambda p: p['head'].__setitem__('sha', 'f' * 40),
            lambda p: p['head'].__setitem__('ref', 'agents/broker/attempt/' + 'd' * 32),
            lambda p: p['user'].__setitem__('login', 'impostor[bot]'),
            lambda p: p['base'].__setitem__('ref', 'develop'),
            lambda p: p['base']['repo'].__setitem__('full_name', 'other/repo'),
            lambda p: p.__setitem__('state', 'closed'),
            lambda p: p.__setitem__('merged', True),
        ):
            self.gh_state['pr'] = json.loads(json.dumps(original))
            mutate(self.gh_state['pr'])
            res = self.run_freeze()
            self.assertEqual(res.returncode, 1, self.gh_state['pr'])
            self.assertEqual(json.loads(self.gh_state_path.read_text())['puts'], [])

    def test_rejects_unsafe_freeze_ruleset(self):
        original = json.loads(json.dumps(self.gh_state['ruleset']))
        for mutate in (
            lambda r: r.__setitem__('target', 'tag'),
            lambda r: r.__setitem__('enforcement', 'evaluate'),
            lambda r: r.__setitem__('bypass_actors', [{'actor_id': 1}]),
            lambda r: r['conditions']['ref_name'].__setitem__('exclude', ['refs/heads/x']),
            lambda r: r['conditions']['ref_name'].__setitem__('include', ['refs/heads/agents/*']),
            lambda r: r['conditions']['ref_name'].__setitem__('include', ['~ALL']),
            lambda r: r.__setitem__('rules', [{'type': 'update'}]),
        ):
            self.gh_state['ruleset'] = json.loads(json.dumps(original))
            mutate(self.gh_state['ruleset'])
            res = self.run_freeze()
            self.assertEqual(res.returncode, 1, self.gh_state['ruleset'])
            self.assertEqual(json.loads(self.gh_state_path.read_text())['puts'], [])


if __name__ == '__main__':
    unittest.main()
