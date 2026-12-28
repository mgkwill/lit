# SPDX-License-Identifier: MIT
"""Regression tests for ForgeAdapter, LocalSandboxForgeAdapter, v4 artifacts, and pi_pilot decoupling."""
import hashlib
import json
import os
from pathlib import Path
import sqlite3
import stat
import subprocess
import sys
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))

import broker_admission as admission
import broker_db
import forge_adapter as fa
import github_app_credentials as gh_creds
import github_queue_coordinator as queue
import pi_pilot_lab
import task_broker_checkpoint as checkpoint
import task_broker_quorum as quorum
import task_broker_replica as replica


def _git(cwd, *args):
    env = {k: v for k, v in os.environ.items() if not k.startswith("GIT_")}
    env.update(
        GIT_CONFIG_GLOBAL=os.devnull,
        GIT_CONFIG_NOSYSTEM="1",
        GIT_TERMINAL_PROMPT="0",
    )
    res = subprocess.run(
        ["git", "-c", "user.name=Test", "-c", "user.email=test@example.invalid", *args],
        cwd=str(cwd), env=env, capture_output=True, text=True, check=True, timeout=30,
    )
    return res.stdout.strip()


def _init_local_forge_repo(root, branch="main"):
    work = root / "work"
    bare = root / "origin.git"
    work.mkdir(parents=True)
    bare.mkdir(parents=True)
    _git(bare, "init", "--bare", "--template=", "--object-format=sha1", "-b", branch)
    _git(work, "init", "--template=", "--object-format=sha1", "-b", branch)
    (work / "shared.txt").write_text("line-1\nline-2\n")
    _git(work, "add", "shared.txt")
    _git(work, "commit", "-m", "initial")
    base = _git(work, "rev-parse", "HEAD")
    _git(work, "push", str(bare), f"HEAD:refs/heads/{branch}")
    return work, bare, base


def _make_proposal(work, bare, base, branch_name, filename, content, message):
    _git(work, "fetch", "--no-tags", str(bare), base)
    _git(work, "checkout", "--detach", base)
    (work / filename).write_text(content)
    _git(work, "add", filename)
    _git(work, "commit", "-m", message)
    head = _git(work, "rev-parse", "HEAD")
    _git(work, "push", str(bare), f"{head}:refs/heads/{branch_name}")
    return head


class ForgeAdapterTests(unittest.TestCase):
    def test_github_adapter_accepts_ghes_branch_and_personal_or_org_repos(self):
        for repo in ("my-org/platform-repo", "alice/personal-repo"):
            adapter = fa.GitHubForgeAdapter(
                "https://ghes.corp.example/api/v3",
                repo=repo,
                target_branch="release/2026",
                main_ruleset=10,
                freeze_ruleset=11,
            )
            self.assertEqual(adapter.target_branch, "release/2026")
            self.assertEqual(adapter.target_ref, "refs/heads/release/2026")
            self.assertEqual(adapter.graphql_url(), "https://ghes.corp.example/api/graphql")
            self.assertEqual(adapter.git_origin(), f"https://ghes.corp.example/{repo}.git")
            self.assertEqual(adapter.receipt_kind(), fa.GITHUB_RECEIPT_KIND)

        # Reject untrusted non-HTTPS URLs, userinfo, queries, fragments, and bad paths
        bad_urls = [
            "http://ghes.corp.example/api/v3",
            "http://api.github.com",
            "http://localhost:8080",
            "http://127.0.0.1:8080/api/v3",
            "https://user:pass@ghes.corp.example/api/v3",
            "https://ghes.corp.example/api/v3?foo=bar",
            "https://ghes.corp.example/api/v3#frag",
            "https://ghes.corp.example/api/v3/",
            "https://ghes.corp.example/wrong",
            "https://api.github.com/api/v3",
            "ftp://ghes.corp.example/api/v3",
        ]
        for url in bad_urls:
            with self.subTest(url=url):
                with self.assertRaises(ValueError):
                    fa.GitHubForgeAdapter(url, repo="org/repo")

        # Reject invalid target branches
        for branch in ("", "refs/heads/main", "bad..branch", "bad*", "/leading", "trailing.lock", "a b"):
            with self.subTest(branch=branch):
                with self.assertRaises(ValueError):
                    fa.GitHubForgeAdapter("https://api.github.com", repo="org/repo", target_branch=branch)

        # Explicit loopback test server remains allowed
        loopback = fa.GitHubForgeAdapter("http://127.0.0.1:18443", repo="org/repo")
        self.assertTrue(loopback.local)
        with self.assertRaises(ValueError):
            loopback.git_origin()
        self.assertEqual(loopback.git_origin("file:///tmp/repo.git"), "file:///tmp/repo.git")

    def test_replica_authority_fencing_honors_configurable_target_branch_and_rejects_bad_urls(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            manifest = {
                "repo": "alice/service",
                "main_ruleset": 1,
                "freeze_ruleset": 2,
                "target_branch": "develop",
                "api_base_url": "https://ghes.example.test/api/v3",
            }
            calls = []

            class FakeGitHub:
                def api(self, path, payload=None, writer=False):
                    calls.append((path, payload, writer))
                    if path == "graphql" and isinstance(payload, dict) and payload.get("operationName") == "VerifyQueueTarget":
                        return {"data": {"node": {
                            "id": payload["variables"]["id"],
                            "headRefOid": "c" * 40,
                            "headRefName": "agents/broker/attempt/" + ("a" * 32),
                            "baseRefName": "develop",
                            "repository": {"nameWithOwner": "alice/service"},
                            "headRepository": {"nameWithOwner": "alice/service"},
                        }}}
                    return {"ok": True}

            auth = replica.Authority(root, manifest, FakeGitHub, lambda: ("r", 999), lambda: ("b", 999))
            claim_branch = "agents/broker/attempt/" + ("a" * 32)
            # Allowed: PR targeting configured target_branch ("develop") from broker namespace
            auth.provider({
                "operation": "publish",
                "path": "repos/alice/service/pulls",
                "payload": {"head": claim_branch, "base": "develop", "title": "t"},
            })
            self.assertEqual(len(calls), 1)
            # Rejected: PR targeting "main" when manifest pins "develop"
            with self.assertRaises(replica.Rejected):
                auth.provider({
                    "operation": "publish",
                    "path": "repos/alice/service/pulls",
                    "payload": {"head": claim_branch, "base": "main", "title": "t"},
                })
            # Rejected: ref outside broker namespace
            with self.assertRaises(replica.Rejected):
                auth.provider({
                    "operation": "publish",
                    "path": "repos/alice/service/git/refs",
                    "payload": {"ref": "refs/heads/develop", "sha": "b" * 40},
                })
            # Rejected: non-HTTPS remote URL in manifest
            with self.assertRaises(ValueError):
                replica.Authority(
                    root / "bad",
                    manifest | {"api_base_url": "http://ghes.example.test/api/v3"},
                    FakeGitHub, lambda: ("r", 999), lambda: ("b", 999),
                )

            # H5: Queue mutations with target-check enabled reject wrong base branch or repo
            class QueueCheckGitHub:
                require_queue_target_check = True

                def __init__(self, base_ref, repo_name="alice/service", branch=claim_branch, oid="c" * 40):
                    self.base_ref = base_ref
                    self.repo_name = repo_name
                    self.branch = branch
                    self.oid = oid
                    self.mutated = False

                def api(self, path, payload=None, writer=False):
                    return {"data": {"node": {
                        "id": "PR_1", "headRefOid": self.oid, "headRefName": self.branch,
                        "baseRefName": self.base_ref,
                        "repository": {"nameWithOwner": self.repo_name},
                        "headRepository": {"nameWithOwner": self.repo_name},
                    }}}

                def mutate(self, kind, node, head):
                    self.mutated = True
                    return {"ok": True}

            bad_branch_gh = QueueCheckGitHub(base_ref="main")
            with self.assertRaises(replica.Rejected):
                auth.provider({"operation": "queue", "kind": "enqueue", "node": "PR_1", "head": "c" * 40}, github=bad_branch_gh)
            self.assertFalse(bad_branch_gh.mutated)
            good_gh = QueueCheckGitHub(base_ref="develop")
            self.assertEqual(
                auth.provider({"operation": "queue", "kind": "enqueue", "node": "PR_1", "head": "c" * 40}, github=good_gh),
                {"ok": True},
            )
            self.assertTrue(good_gh.mutated)

            # H4: GHES origin flows into InstallationToken and QuorumAuthority,
            # and GitHub client never leaks ambient GH_TOKEN to a GHES origin.
            tok = gh_creds.InstallationToken(1, 2, root / "k.pem", "alice/service", api_base_url="https://ghes.example.test/api/v3")
            self.assertEqual(tok.api_base_url, "https://ghes.example.test/api/v3")
            qa = quorum.QuorumAuthority(root / "q", manifest, object(), lambda: "t", lambda: ("r", 1), lambda: ("b", 1), lambda t: None)
            self.assertEqual(qa.api_base_url, "https://ghes.example.test/api/v3")
            with patch.dict(os.environ, {"GH_TOKEN": "ambient-gh-token", "LIT_QUEUE_OBSERVER_TOKEN": "ambient-obs-token"}, clear=False):
                with patch("subprocess.check_output", return_value="ghes-host-token\n") as mock_gh:
                    ghes_client = queue.GitHub("https://ghes.example.test/api/v3")
                    self.assertEqual(ghes_client.token, "ghes-host-token")
                    self.assertIsNone(ghes_client.observer_token)
                    mock_gh.assert_called_once()
                    self.assertIn("ghes.example.test", mock_gh.call_args[0][0])

            # H2: Tree validation rejects symlinks, .sandbox.toml, and sandbox-skipped dirs (target/, node_modules/)
            work, bare, base = _init_local_forge_repo(root / "h2repo", branch="main")
            _git(work, "checkout", "-b", "skipdir")
            (work / "target").mkdir()
            (work / "target/artifact.bin").write_text("hidden")
            _git(work, "add", "target/artifact.bin")
            _git(work, "commit", "-m", "skipdir")
            skip_tree = _git(work, "rev-parse", "HEAD^{tree}")
            with self.assertRaises(fa.ForgeError):
                fa._candidate_tree_entries(work, skip_tree, strict_sandbox=True)
            _git(work, "checkout", "--detach", base)
            (work / ".sandbox.toml").write_text("evil = true\n")
            _git(work, "add", ".sandbox.toml")
            _git(work, "commit", "-m", "sandbox meta")
            meta_tree = _git(work, "rev-parse", "HEAD^{tree}")
            with self.assertRaises(fa.ForgeError):
                fa._candidate_tree_entries(work, meta_tree, strict_sandbox=True)

            # H8: Packaging manifests include forge_adapter
            self.assertIn('"forge_adapter"', (ROOT / "pyproject.toml").read_text())
            self.assertIn("tools/forge_adapter.py", (ROOT / "tools/deployment/Dockerfile").read_text())

    def test_local_sandbox_adapter_merges_sequentially_rejects_stale_and_conflict(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            work, bare, base = _init_local_forge_repo(root, branch="release/v1")
            p1 = _make_proposal(work, bare, base, "agents/p1", "a.txt", "alpha\n", "proposal 1")
            p2 = _make_proposal(work, bare, base, "agents/p2", "b.txt", "beta\n", "proposal 2")
            conflict_p = _make_proposal(work, bare, base, "agents/c1", "shared.txt", "conflict!\n", "conflict proposal")
            # Also create a proposal that modifies shared.txt directly on base for conflict check
            p_shared_a = _make_proposal(work, bare, base, "agents/sa", "shared.txt", "from-a\n", "shared a")

            seen = []

            def hook(verify_dir, info):
                seen.append(info)
                return {"exit_code": 0, "output": f"checked {info['candidate_commit']}"}

            # Test hook must be explicitly opted in
            with self.assertRaises(ValueError):
                fa.LocalSandboxForgeAdapter(bare, hmac_key=b"k" * 32, test_runner=hook)

            key = b"local-forge-test-hmac-key-012345"
            adapter = fa.LocalSandboxForgeAdapter(
                bare,
                hmac_key=key,
                target_branch="release/v1",
                policy_id="test-local-v1",
                test_runner=hook,
                allow_test_hook=True,
                verify_command=["true"],
            )

            # Zero GitHub access: fail if urllib/gh is invoked
            with patch("urllib.request.urlopen", side_effect=AssertionError("network forbidden")):
                r1 = adapter.integrate_proposal(
                    base_oid=base, proposal_oid=p1, proposal_id=1,
                    proposal_branch="agents/p1", proposal_author="agent-1",
                )
            self.assertTrue(fa.verify_integration_receipt(
                r1, expected_provider="local_sandbox", hmac_key=key,
                expected_target_branch="release/v1", expected_policy_id="test-local-v1",
                require_strict_sandbox=False,
            ))
            # Strict sandbox verifier must reject test_hook receipt
            with self.assertRaises(fa.ReceiptVerificationError):
                fa.verify_integration_receipt(
                    r1, expected_provider="local_sandbox", hmac_key=key,
                    require_strict_sandbox=True,
                )
            # Proof boundary (H1): local receipt MUST NOT satisfy expected_provider="github"
            with self.assertRaises(fa.ReceiptVerificationError):
                fa.verify_integration_receipt(r1, expected_provider="github")
            # Even fully relabeled dict MUST fail closed without provider revalidation or attestation
            forged = json.loads(json.dumps(r1))
            forged["provider"] = "github"
            forged["receipt_kind"] = fa.GITHUB_RECEIPT_KIND
            forged["policy_identity"]["provider"] = "github"
            forged["evidence"]["provider"] = "github"
            forged["evidence"].pop("signature", None)
            forged["evidence"].pop("signature_alg", None)
            forged["evidence"]["merge_event_id"] = "fake-evt"
            forged["evidence"]["actions"] = {
                "app_id": fa.GITHUB_ACTIONS_APP_ID,
                "event": "merge_group",
                "check_run_id": 1,
                "run_id": 100,
                "check_suite_id": 200,
            }
            forged["tested_identity"]["app_id"] = fa.GITHUB_ACTIONS_APP_ID
            forged["tested_identity"]["kind"] = "github_actions_merge_group"
            forged["tested_identity"]["event"] = "merge_group"
            forged["tested_identity"]["run_id"] = 100
            forged["tested_identity"]["check_suite_id"] = 200
            forged["candidate"]["first_parent"] = forged["base"]["oid"]
            forged["integration_identity"]["repository"] = forged["policy_identity"]["repository"]
            forged["integration_identity"]["merge_commit"] = forged["candidate"]["oid"]
            forged["integration_identity"]["ref"] = forged["base"]["ref"]
            with self.assertRaises(fa.ReceiptVerificationError):
                fa.verify_integration_receipt(forged, expected_provider="github")
            # Even with a verifier callback returning False, forged receipt is rejected
            with self.assertRaises(fa.ReceiptVerificationError):
                fa.verify_integration_receipt(forged, expected_provider="github", github_verifier=lambda _: False)
            # Trusted authority attestation succeeds ONLY for genuinely attested GitHub receipts
            att_key = b"authority-attestation-key-0123456"
            attested = fa.attest_github_receipt(forged, att_key)
            self.assertTrue(fa.verify_integration_receipt(
                attested, expected_provider="github", authority_hmac_key=att_key
            ))
            tampered_att = json.loads(json.dumps(attested))
            tampered_att["candidate"]["oid"] = "1" * 40
            with self.assertRaises(fa.ReceiptVerificationError):
                fa.verify_integration_receipt(
                    tampered_att, expected_provider="github", authority_hmac_key=att_key
                )
            # Strict sandbox receipt MUST carry affirmative isolation controls (H3)
            incomplete_strict = json.loads(json.dumps(r1))
            incomplete_strict["policy_identity"]["sandbox_mode"] = "strict"
            incomplete_strict["tested_identity"]["sandbox_mode"] = "strict"
            incomplete_strict["evidence"]["controls_enforced"] = ["environment-scrub"]
            incomplete_strict = fa.sign_local_receipt(incomplete_strict, key)
            with self.assertRaises(fa.ReceiptVerificationError):
                fa.verify_integration_receipt(
                    incomplete_strict, expected_provider="local_sandbox", hmac_key=key,
                    require_strict_sandbox=True,
                )
            full_strict = json.loads(json.dumps(r1))
            full_strict["policy_identity"]["sandbox_mode"] = "strict"
            full_strict["tested_identity"]["sandbox_mode"] = "strict"
            full_strict["evidence"]["controls_enforced"] = sorted(fa.REQUIRED_STRICT_CONTROLS)
            full_strict = fa.sign_local_receipt(full_strict, key)
            self.assertTrue(fa.verify_integration_receipt(
                full_strict, expected_provider="local_sandbox", hmac_key=key,
                require_strict_sandbox=True,
            ))
            # Tampering with candidate digest breaks HMAC verification
            tampered = json.loads(json.dumps(r1))
            tampered["candidate"]["digest"] = "0" * 64
            with self.assertRaises(fa.ReceiptVerificationError):
                fa.verify_integration_receipt(
                    tampered, expected_provider="local_sandbox", hmac_key=key,
                    require_strict_sandbox=False,
                )

            # Proposal 2 pinned to old base MUST be rejected as stale
            with self.assertRaises(fa.StaleBaseError):
                adapter.integrate_proposal(
                    base_oid=base, proposal_oid=p2, proposal_id=2,
                    proposal_branch="agents/p2", proposal_author="agent-2",
                )

            # Re-pin proposal 2 onto updated target branch and integrate sequentially
            after_p1 = r1["candidate"]["oid"]
            self.assertEqual(_git(bare, "rev-parse", "refs/heads/release/v1"), after_p1)
            p2_fresh = _make_proposal(work, bare, after_p1, "agents/p2-fresh", "b.txt", "beta\n", "proposal 2 fresh")
            r2 = adapter.integrate_proposal(
                base_oid=after_p1, proposal_oid=p2_fresh, proposal_id=2,
                proposal_branch="agents/p2-fresh", proposal_author="agent-2",
            )
            self.assertTrue(fa.verify_integration_receipt(
                r2, expected_provider="local_sandbox", hmac_key=key,
                expected_target_branch="release/v1", require_strict_sandbox=False,
            ))
            after_p2 = r2["candidate"]["oid"]
            self.assertEqual(_git(bare, "rev-parse", "refs/heads/release/v1"), after_p2)
            self.assertEqual(_git(bare, "show", "refs/heads/release/v1:a.txt"), "alpha")
            self.assertEqual(_git(bare, "show", "refs/heads/release/v1:b.txt"), "beta")

            # Merge conflict on shared.txt MUST fail without moving target ref
            _make_proposal(work, bare, after_p2, "agents/sa-rebased", "shared.txt", "from-a\n", "shared a rebased")
            sa_rebased = _git(bare, "rev-parse", "refs/heads/agents/sa-rebased")
            r3 = adapter.integrate_proposal(
                base_oid=after_p2, proposal_oid=sa_rebased, proposal_id=3,
                proposal_branch="agents/sa-rebased", proposal_author="agent-3",
            )
            after_r3 = r3["candidate"]["oid"]
            # Conflict proposal cherry-pick/merge based off old base with conflicting shared.txt
            c_fresh = _make_proposal(work, bare, after_p2, "agents/c-rebased", "shared.txt", "conflict!\n", "conflict rebased")
            with self.assertRaises(fa.MergeConflictError):
                adapter.integrate_proposal(
                    base_oid=after_r3, proposal_oid=c_fresh, proposal_id=4,
                    proposal_branch="agents/c-rebased", proposal_author="agent-4",
                )
            self.assertEqual(_git(bare, "rev-parse", "refs/heads/release/v1"), after_r3)
            self.assertEqual(len(seen), 3)
            # Keep unused vars referenced cleanly
            self.assertTrue(conflict_p and p_shared_a)


class V4ArtifactProposalTests(unittest.TestCase):
    def _make_server(self, state_dir, replica_obj=None, v4_publisher=None):
        return SimpleNamespace(
            config={
                "state": str(state_dir),
                "admission_limit": 128,
                "admission_per_owner": 4,
                "max_artifact_bytes": 1024 * 1024,
            },
            owners=frozenset(("worker[bot]",)),
            replica=replica_obj,
            v4_publisher=v4_publisher,
        )

    def test_v4_stores_large_payload_outside_sqlite_and_bumps_mutation_revision(self):
        with tempfile.TemporaryDirectory() as tmp:
            state = Path(tmp)
            db = broker_db.connect(state)
            try:
                broker_db.initialize_broker(db)
                # Insert active task/claim with capability
                claim_id = "c" * 32
                base = "b" * 40
                head = "d" * 40
                cap = "cap-secret-token"
                with db:
                    db.execute("INSERT INTO tasks(task, generation) VALUES ('t1', 1)")
                    db.execute(
                        "INSERT INTO claims(claim, task, generation, owner, base, phase, proposal, request, request_spec) "
                        "VALUES (?, 't1', 1, 'worker[bot]', ?, 'active', NULL, 'assign-1', '{}')",
                        (claim_id, base),
                    )
                    db.execute(
                        "INSERT INTO metadata(key, value) VALUES (?, ?)",
                        (f"claim_token:{claim_id}", cap),
                    )
                rev_before = broker_db.read_mutation_revision(db)
                db_size_before = (state / "queue.sqlite").stat().st_size

                # Payload intentionally larger than v3's 64 KiB limit
                large_payload = json.dumps({
                    "api_version": 4,
                    "kind": "patchset",
                    "commits": [
                        {"id": i, "files": [{"path": f"pkg/f{i}.txt", "content": "x" * 1024}]}
                        for i in range(256)
                    ],
                }).encode("utf-8")
                self.assertGreater(len(large_payload), 256 * 1024)

                # M4: Semantic validation rejects commit count mismatch, unsafe paths, and symlink modes
                with self.assertRaises(admission.Rejected):
                    admission.register_artifact_manifest(
                        db, state, "worker[bot]", large_payload, kind="patchset", commit_count=120,
                    )
                bad_path_payload = json.dumps({
                    "api_version": 4,
                    "commits": [{"files": [{"path": ".github/workflows/pwn.yml", "content": "x"}]}],
                }).encode("utf-8")
                with self.assertRaises(admission.Rejected):
                    admission.register_artifact_manifest(
                        db, state, "worker[bot]", bad_path_payload, kind="patchset", commit_count=1,
                    )
                bad_mode_payload = json.dumps({
                    "api_version": 4,
                    "commits": [{"files": [{"path": "sym.txt", "mode": "120000", "content": "/etc/passwd"}]}],
                }).encode("utf-8")
                with self.assertRaises(admission.Rejected):
                    admission.register_artifact_manifest(
                        db, state, "worker[bot]", bad_mode_payload, kind="patchset", commit_count=1,
                    )

                expected_sha = hashlib.sha256(large_payload).hexdigest()
                with patch.object(admission.ownership, "token", return_value=cap):
                    manifest = admission.register_artifact_manifest(
                        db, state, "worker[bot]", large_payload,
                        kind="patchset", expected_sha256=expected_sha, commit_count=256,
                    )
                    rev_after_upload = broker_db.read_mutation_revision(db)
                    self.assertGreater(rev_after_upload, rev_before)
                    self.assertEqual(manifest["sha256"], expected_sha)
                    self.assertEqual(manifest["commit_count"], 256)

                    # Verify file lives outside SQLite and is read-only (0400)
                    obj_path = state / "artifacts" / "sha256" / expected_sha[:2] / expected_sha
                    self.assertTrue(obj_path.is_file())
                    self.assertFalse(obj_path.is_symlink())
                    self.assertEqual(stat.S_IMODE(obj_path.lstat().st_mode), 0o400)
                    self.assertEqual(obj_path.read_bytes(), large_payload)

                    # SQLite database stays tiny (manifest only, not 256+ KiB blob)
                    db_size = (state / "queue.sqlite").stat().st_size
                    self.assertLess(db_size - db_size_before, 16 * 1024)
                    self.assertLess(db_size, len(large_payload))

                    # H6: Without v4_publisher, submission MUST fail closed (501) without creating zombie jobs
                    unconfigured = self._make_server(state, v4_publisher=None)
                    with self.assertRaises(admission.Rejected) as ctx:
                        admission.submit_v4_proposal(
                            unconfigured,
                            {"owner": "worker[bot]"},
                            {
                                "task": "t1", "generation": 1, "claim": claim_id,
                                "base": base, "capability": cap, "request": "v4-req-1",
                                "kind": "patchset", "artifact_sha256": expected_sha,
                                "commit_count": 256, "head": head, "files_count": 256,
                            },
                        )
                    self.assertEqual(ctx.exception.status, 501)
                    self.assertEqual(db.execute("SELECT count(*) FROM publication_jobs").fetchone()[0], 0)

                    # Submit v4 proposal referencing content-addressed artifact with v4_publisher configured
                    published_v4 = []
                    def fake_v4_pub(srv, principal, body, db=None):
                        published_v4.append(body["artifact_sha256"])
                        pub_row = db.execute("SELECT digest FROM publication_jobs WHERE claim=?", (body["claim"],)).fetchone()
                        receipt = {"number": 42, "head": body["head"], "branch": "agents/broker/attempt/" + body["claim"],
                                   "author": "broker[bot]", "agent": principal["owner"],
                                   "task": body["task"], "generation": body["generation"], "claim": body["claim"], "base": body["base"]}
                        with db:
                            db.execute(
                                "INSERT INTO publications(claim, request, digest, phase, receipt) VALUES (?,?,?,'published',?)",
                                (body["claim"], body["request"], pub_row["digest"], json.dumps(receipt)),
                            )

                    server = self._make_server(state, v4_publisher=fake_v4_pub)
                    code, resp = admission.submit_v4_proposal(
                        server,
                        {"owner": "worker[bot]"},
                        {
                            "task": "t1",
                            "generation": 1,
                            "claim": claim_id,
                            "base": base,
                            "capability": cap,
                            "request": "v4-req-1",
                            "kind": "patchset",
                            "artifact_sha256": expected_sha,
                            "commit_count": 256,
                            "head": head,
                            "files_count": 256,
                        },
                    )
                    self.assertEqual(code, 202)
                    self.assertEqual(resp["api_version"], 4)
                    self.assertEqual(resp["artifact_sha256"], expected_sha)
                    self.assertGreater(broker_db.read_mutation_revision(db), rev_after_upload)

                    # H7: Checkpoint verifier rejects DB containing un-replicated external artifacts
                    # (and M6: confirm clean sqlite3.Row quick_check passes first!)
                    clean_manifest = {"repo": "o/r", "main_ruleset": 1, "freeze_ruleset": 2}
                    with db:
                        db.execute("INSERT OR IGNORE INTO metadata(key, value) VALUES ('manifest', ?)", (json.dumps(clean_manifest),))
                    with self.assertRaisesRegex(ValueError, "external artifact"):
                        checkpoint.verify_database(db, clean_manifest)

                    # Wrong owner cannot reference artifact
                    with self.assertRaises(admission.Rejected) as ctx:
                        admission.submit_v4_proposal(
                            server,
                            {"owner": "other[bot]"},
                            {
                                "task": "t1", "generation": 1, "claim": claim_id,
                                "base": base, "capability": cap, "request": "v4-req-2",
                                "kind": "patchset", "artifact_sha256": expected_sha,
                                "commit_count": 256, "head": head, "files_count": 256,
                            },
                        )
                    self.assertEqual(ctx.exception.status, 403)

                    # Replica attached MUST fail closed on v4 proposals
                    with self.assertRaises(admission.Rejected) as ctx:
                        admission.submit_v4_proposal(
                            self._make_server(state, replica_obj=object(), v4_publisher=fake_v4_pub),
                            {"owner": "worker[bot]"},
                            {
                                "task": "t1", "generation": 1, "claim": claim_id,
                                "base": base, "capability": cap, "request": "v4-req-1",
                                "kind": "patchset", "artifact_sha256": expected_sha,
                                "commit_count": 256, "head": head, "files_count": 256,
                            },
                        )
                    self.assertEqual(ctx.exception.code, "artifact_replication_unsupported")

                    # Execute queued v4 job via run_one() and confirm v4_publisher ran,
                    # manifest transitioned to 'done', and replay returns 200 receipt (H6 + M2)!
                    self.assertTrue(admission.run_one(server, lambda *a, **kw: None))
                    self.assertEqual(published_v4, [expected_sha])
                    job_phase = db.execute("SELECT phase FROM publication_jobs WHERE claim=?", (claim_id,)).fetchone()[0]
                    self.assertEqual(job_phase, "done")
                    manifest_phase = db.execute("SELECT phase FROM artifact_manifests WHERE claim=?", (claim_id,)).fetchone()[0]
                    self.assertEqual(manifest_phase, "done")
                    replay_code, replay_body = admission.submit_v4_proposal(
                        server,
                        {"owner": "worker[bot]"},
                        {
                            "task": "t1", "generation": 1, "claim": claim_id,
                            "base": base, "capability": cap, "request": "v4-req-1",
                            "kind": "patchset", "artifact_sha256": expected_sha,
                            "commit_count": 256, "head": head, "files_count": 256,
                        },
                    )
                    self.assertEqual(replay_code, 200)
                    self.assertEqual(replay_body["number"], 42)
                    # M6: Now that v4 job and manifest are both 'done', checkpoint MUST pass!
                    checkpoint.verify_database(db, clean_manifest)

                    # H7: Orphaned queued v4 job WITHOUT manifest MUST fail checkpoint verification!
                    with db:
                        db.execute("UPDATE publication_jobs SET phase='queued', payload='{\"api_version\":4}' WHERE claim=?", (claim_id,))
                        db.execute("DELETE FROM artifact_manifests WHERE claim=?", (claim_id,))
                    with self.assertRaisesRegex(ValueError, "unresolved v4 publication job"):
                        checkpoint.verify_database(db, clean_manifest)
                    # Restore for remaining assertions
                    with db:
                        db.execute("UPDATE publication_jobs SET phase='done', payload='{}' WHERE claim=?", (claim_id,))
                        db.execute(
                            "INSERT INTO artifact_manifests(artifact_id, owner, kind, sha256, size_bytes, commit_count, metadata, phase, created_at, claim) "
                            "VALUES ('restored-1', 'worker[bot]', 'patchset', ?, ?, 256, '{}', 'bound', ?, ?)",
                            (expected_sha, len(large_payload), 1.0, claim_id),
                        )

                # M7: Dropping artifact_manifests and re-running initialize_broker bumps mutation_revision
                # (checked after prune assertions so the live manifest pins obj_path first)

                # Path traversal digests rejected
                for bad_digest in ("../etc/passwd", "a" * 63, "A" * 64, "g" * 64):
                    with self.assertRaises(admission.Rejected):
                        admission.read_artifact(state, bad_digest)

                # Bounded cleanup removes expired unreferenced artifacts but preserves bound ones
                orphan_bytes = b"orphan-artifact-payload"
                orphan_meta = admission.store_artifact(state, orphan_bytes, kind="patchset", db=db)
                orphan_path = state / "artifacts" / "sha256" / orphan_meta["sha256"][:2] / orphan_meta["sha256"]
                old_time = 1000.0
                os.utime(orphan_path, (old_time, old_time))
                os.utime(obj_path, (old_time, old_time))
                prune = admission.prune_unreferenced_artifacts(db, state, ttl_seconds=60)
                self.assertEqual(prune["removed"], 1)
                self.assertFalse(orphan_path.exists())
                self.assertTrue(obj_path.exists())

                # v3 contract remains strictly capped at 32 files
                with self.assertRaises(admission.Rejected):
                    admission.request({
                        "task": "t1", "generation": 1, "claim": claim_id,
                        "base": base, "capability": cap, "request": "v3-too-many",
                        "files": [{"path": f"f{i}.txt", "content": "x"} for i in range(33)],
                    })
                # M7: Dropping artifact_manifests and re-running initialize_broker bumps mutation_revision
                rev_before_repair = broker_db.read_mutation_revision(db)
                with db:
                    db.execute("DROP TABLE artifact_manifests")
                broker_db.initialize_broker(db)
                self.assertGreater(broker_db.read_mutation_revision(db), rev_before_repair)
            finally:
                db.close()

    def test_v4_rejects_symlink_in_artifact_store(self):
        with tempfile.TemporaryDirectory() as tmp:
            state = Path(tmp)
            secret = state / "secret.txt"
            secret.write_text("do-not-read")
            fake_digest = "e" * 64
            fanout = state / "artifacts" / "sha256" / fake_digest[:2]
            fanout.mkdir(parents=True, mode=0o700)
            (fanout / fake_digest).symlink_to(secret)
            with self.assertRaises(admission.Rejected) as ctx:
                admission.read_artifact(state, fake_digest)
            self.assertEqual(ctx.exception.code, "artifact_store_blocked")

    def test_h7_unconfigured_v4_upload_501_and_idle_checkpoint_expiry(self):
        import io
        import sqlite3
        import time
        import task_broker
        import task_broker_checkpoint as checkpoint

        with tempfile.TemporaryDirectory() as tmp:
            state = Path(tmp)
            manifest = {"repo": "owner/repo", "rules": {"main": 1}}
            db = broker_db.connect(state)
            try:
                broker_db.initialize_broker(db)
                with db:
                    db.execute(
                        "INSERT OR REPLACE INTO metadata(key, value) VALUES ('manifest', ?)",
                        (json.dumps(manifest),),
                    )
            finally:
                db.close()
            os.chmod(state / "queue.sqlite", 0o600)

            # (a) HTTP POST /v4/artifacts returns 501 when v4_publisher is None
            payload = json.dumps({
                "api_version": 4,
                "kind": "patchset",
                "commits": [{"id": 0, "files": [{"path": "a.txt", "content": "hi\n"}]}],
            }).encode("utf-8")
            cert_bytes = b"fake-worker-cert"
            cert_digest = hashlib.sha256(cert_bytes).hexdigest()
            server = self._make_server(state, v4_publisher=None)
            server.config = {"state": str(state)}
            server.metrics = None
            captured = {}

            handler = object.__new__(task_broker.Handler)
            handler.server = server
            handler._auth = type("_A", (), {"principals": {cert_digest: {"role": "worker", "owner": "w[bot]"}}})()
            handler._role = None
            handler._error_code = None
            handler._request_id = "test-req-h7"
            handler.command = "POST"
            handler.path = "/v4/artifacts"
            handler.headers = type(
                "_H",
                (),
                {
                    "get": lambda self, k, d=None: {
                        "Content-Length": str(len(payload)),
                        "Content-Type": "application/octet-stream",
                        "X-Lit-Artifact-Kind": "patchset",
                    }.get(k, d),
                    "get_all": lambda self, k, d=None: [str(len(payload))] if k == "Content-Length" else (d or []),
                },
            )()
            handler.rfile = io.BytesIO(payload)
            handler.reply = lambda code, body: captured.update({"code": code, "body": body})
            handler.connection = type("_C", (), {"getpeercert": lambda self, binary_form=False: cert_bytes})()
            handler.client_address = ("127.0.0.1", 12345)
            handler.close_connection = False
            task_broker.Handler.dispatch_request(handler)
            self.assertEqual(captured.get("code"), 501, f"expected 501, got {captured}")
            self.assertEqual(captured.get("body", {}).get("error"), "v4_publisher_unconfigured")

            # (b) Fresh unbound uploaded artifact still blocks export_checkpoint
            db = broker_db.connect(state)
            try:
                rev_before = broker_db.read_mutation_revision(db)
                art = admission.register_artifact_manifest(
                    db, state, "w[bot]", payload, kind="patchset", commit_count=1,
                )
            finally:
                db.close()

            ckpt = state / "ckpt.sqlite"
            with self.assertRaises(ValueError):
                checkpoint.export_checkpoint(state, ckpt, manifest)
            self.assertFalse(ckpt.exists())

            # (c) H7: Wrong manifest binding must fail WITHOUT modifying DB or unlinking files
            db = sqlite3.connect(state / "queue.sqlite")
            try:
                old_ts = time.time() - admission.ARTIFACT_TTL_SECONDS - 60
                with db:
                    db.execute("UPDATE artifact_manifests SET created_at=? WHERE artifact_id=?", (old_ts, art["artifact_id"]))
            finally:
                db.close()
            art_file = state / "artifacts" / "sha256" / art["sha256"][:2] / art["sha256"]
            self.assertTrue(art_file.is_file())
            db = broker_db.connect(state)
            try:
                rev_before_bad = broker_db.read_mutation_revision(db)
            finally:
                db.close()
            with self.assertRaises(ValueError):
                checkpoint.export_checkpoint(state, ckpt, {"repo": "wrong/repo", "rules": {"main": 1}})
            db = broker_db.connect(state)
            try:
                self.assertEqual(broker_db.read_mutation_revision(db), rev_before_bad)
                self.assertEqual(
                    db.execute("SELECT phase FROM artifact_manifests WHERE artifact_id=?", (art["artifact_id"],)).fetchone()[0],
                    "uploaded",
                )
                self.assertTrue(art_file.is_file())
                # Calling prune_unreferenced_artifacts inside an open transaction must raise RuntimeError
                db.execute("BEGIN IMMEDIATE")
                try:
                    with self.assertRaises(RuntimeError):
                        admission.prune_unreferenced_artifacts(db, state)
                finally:
                    db.rollback()
            finally:
                db.close()

            # (d) Simulated unlink failure AFTER DB expiry keeps committed 'expired' state
            os.utime(art_file, (1000.0, 1000.0))
            with patch.object(admission, "_open_and_unlink_nofollow", side_effect=OSError("disk error")):
                with self.assertRaises(OSError):
                    checkpoint.export_checkpoint(state, ckpt, manifest)
            db = broker_db.connect(state)
            try:
                phase_after_err = db.execute("SELECT phase FROM artifact_manifests WHERE artifact_id=?", (art["artifact_id"],)).fetchone()[0]
                self.assertEqual(phase_after_err, "expired")
                self.assertGreater(broker_db.read_mutation_revision(db), rev_before + 1)
            finally:
                db.close()

            # (e) TTL-expired unbound artifact on an idle broker exports checkpoint cleanly
            digest = checkpoint.export_checkpoint(state, ckpt, manifest)
            self.assertEqual(len(digest), 64)
            self.assertTrue(ckpt.is_file())
            db = broker_db.connect(state)
            try:
                phase = db.execute("SELECT phase FROM artifact_manifests WHERE artifact_id=?", (art["artifact_id"],)).fetchone()[0]
                self.assertEqual(phase, "expired")
                self.assertGreater(broker_db.read_mutation_revision(db), rev_before + 1)
            finally:
                db.close()

    def test_concurrent_prune_and_register_serialized_by_artifact_lock(self):
        import threading
        import time

        with tempfile.TemporaryDirectory() as tmp:
            state = Path(tmp)
            db_setup = broker_db.connect(state)
            try:
                broker_db.initialize_broker(db_setup)
                payload = json.dumps({
                    "api_version": 4,
                    "kind": "patchset",
                    "commits": [{"id": 0, "files": [{"path": "race.txt", "content": "keep\n"}]}],
                }).encode("utf-8")
                art = admission.register_artifact_manifest(
                    db_setup, state, "w[bot]", payload, kind="patchset", commit_count=1,
                )
                old_ts = time.time() - admission.ARTIFACT_TTL_SECONDS - 120
                with db_setup:
                    db_setup.execute(
                        "UPDATE artifact_manifests SET created_at=? WHERE artifact_id=?",
                        (old_ts, art["artifact_id"]),
                    )
            finally:
                db_setup.close()
            os.chmod(state / "queue.sqlite", 0o600)
            art_file = state / "artifacts" / "sha256" / art["sha256"][:2] / art["sha256"]
            os.utime(art_file, (1000.0, 1000.0))

            in_unlink = threading.Event()
            release_unlink = threading.Event()
            reg_entered = threading.Event()
            reg_finished = threading.Event()
            errors = []
            orig_unlink = admission._open_and_unlink_nofollow

            def paused_unlink(path):
                in_unlink.set()
                release_unlink.wait(timeout=5)
                return orig_unlink(path)

            def prune_worker():
                db_a = broker_db.connect(state)
                try:
                    admission.prune_unreferenced_artifacts(db_a, state)
                except BaseException as exc:
                    errors.append(exc)
                finally:
                    db_a.close()

            def register_worker():
                reg_entered.set()
                db_b = broker_db.connect(state)
                try:
                    admission.register_artifact_manifest(
                        db_b, state, "w[bot]", payload, kind="patchset", commit_count=1,
                    )
                except BaseException as exc:
                    errors.append(exc)
                finally:
                    reg_finished.set()
                    db_b.close()

            with patch.object(admission, "_open_and_unlink_nofollow", side_effect=paused_unlink):
                t_a = threading.Thread(target=prune_worker)
                t_a.start()
                self.assertTrue(in_unlink.wait(timeout=5), "prune did not reach unlink")
                t_b = threading.Thread(target=register_worker)
                t_b.start()
                self.assertTrue(reg_entered.wait(timeout=5))
                # Registration MUST block behind artifact_store_lock while prune holds it.
                self.assertFalse(
                    reg_finished.wait(timeout=0.3),
                    "register_artifact_manifest bypassed artifact_store_lock during prune unlink",
                )
                release_unlink.set()
                t_a.join(timeout=5)
                t_b.join(timeout=5)

            self.assertEqual(errors, [])
            db_check = broker_db.connect(state)
            try:
                phase = db_check.execute(
                    "SELECT phase FROM artifact_manifests WHERE owner=? AND sha256=?",
                    ("w[bot]", art["sha256"]),
                ).fetchone()[0]
                self.assertEqual(phase, "uploaded")
            finally:
                db_check.close()
            self.assertTrue(
                art_file.is_file(),
                "concurrent prune deleted freshly registered artifact bytes",
            )
            self.assertEqual(art_file.read_bytes(), payload)


class PiPilotDecouplingTests(unittest.TestCase):
    def test_null_and_custom_workload_adapters_avoid_fixture_imports(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            run = "pinned-pi-decoupled"
            plan = {
                "run": run, "base": "e" * 40, "active_host": "worker", "build_capacity": 2,
                "endpoint": "https://broker.example.test", "repo": "owner/repo",
                "agents": [{"id": "w", "run": run, "task": run + "-w", "base": "e" * 40,
                            "host": "worker", "work_unit": "unit"}],
            }
            config = {
                "hosts": {"worker": {"destination": "unused"}}, "broker_hosts": ["worker"],
                "rules": {"main": 1, "freeze": 2, "namespace": 3},
                "worker_root": "/tmp/lit-live-" + run,
                "workflow": ".github/workflows/check.yml", "required_check": "test",
                "workload_adapter": {"type": "none"},
            }
            (root / "lab.json").write_text(json.dumps(config))
            journal = pi_pilot_lab.Journal(root / "journal")
            lab = pi_pilot_lab.open_lab(root, plan, journal)
            self.assertIsInstance(lab.workload_adapter, pi_pilot_lab.NullWorkloadAdapter)
            with self.assertRaises(pi_pilot_lab.PilotError):
                lab.workload_adapter.worker_bundle_files()
            # Journal must not contain fixture script hashes when workload_adapter is "none"
            hashed = set(journal.read("input")["lab-source-sha256"].keys())
            self.assertNotIn("pi-workspace-worker.py", hashed)

            class CustomAdapter(pi_pilot_lab.WorkloadAdapter):
                def source_files(self):
                    return []

                def verify_source(self, source_path, selected):
                    return 42

            custom_lab = pi_pilot_lab.Lab(root, plan, config, workload_adapter=CustomAdapter())
            self.assertEqual(custom_lab.workload_adapter.verify_source(root, []), 42)


if __name__ == "__main__":
    unittest.main()
