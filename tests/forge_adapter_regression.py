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
import github_queue_coordinator as queue
import pi_pilot_lab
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
    work.mkdir()
    bare.mkdir()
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
            # Proof boundary: local receipt MUST NOT satisfy expected_provider="github"
            with self.assertRaises(fa.ReceiptVerificationError):
                fa.verify_integration_receipt(r1, expected_provider="github")
            # Even if attacker mutates provider/receipt_kind/app_id fields
            forged = json.loads(json.dumps(r1))
            forged["provider"] = "github"
            forged["receipt_kind"] = fa.GITHUB_RECEIPT_KIND
            forged["policy_identity"]["provider"] = "github"
            forged["evidence"]["provider"] = "github"
            forged["tested_identity"]["app_id"] = fa.GITHUB_ACTIONS_APP_ID
            forged["tested_identity"]["kind"] = "github_actions_merge_group"
            forged["tested_identity"]["event"] = "merge_group"
            with self.assertRaises(fa.ReceiptVerificationError):
                fa.verify_integration_receipt(forged, expected_provider="github")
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
    def _make_server(self, state_dir, replica_obj=None):
        return SimpleNamespace(
            config={
                "state": str(state_dir),
                "admission_limit": 128,
                "admission_per_owner": 4,
                "max_artifact_bytes": 1024 * 1024,
            },
            replica=replica_obj,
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
                    "commits": [{"id": i, "data": "x" * 1024} for i in range(256)],
                }).encode("utf-8")
                self.assertGreater(len(large_payload), 256 * 1024)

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

                    # Submit v4 proposal referencing content-addressed artifact
                    server = self._make_server(state)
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
                            "commit_count": 120,
                            "head": head,
                            "files_count": 48,
                        },
                    )
                    self.assertEqual(code, 202)
                    self.assertEqual(resp["api_version"], 4)
                    self.assertEqual(resp["artifact_sha256"], expected_sha)
                    self.assertGreater(broker_db.read_mutation_revision(db), rev_after_upload)

                    # Wrong owner cannot reference artifact
                    with self.assertRaises(admission.Rejected) as ctx:
                        admission.submit_v4_proposal(
                            server,
                            {"owner": "other[bot]"},
                            {
                                "task": "t1", "generation": 1, "claim": claim_id,
                                "base": base, "capability": cap, "request": "v4-req-2",
                                "kind": "patchset", "artifact_sha256": expected_sha,
                                "commit_count": 120, "head": head, "files_count": 48,
                            },
                        )
                    self.assertEqual(ctx.exception.status, 403)

                    # Replica attached MUST fail closed on v4 proposals
                    with self.assertRaises(admission.Rejected) as ctx:
                        admission.submit_v4_proposal(
                            self._make_server(state, replica_obj=object()),
                            {"owner": "worker[bot]"},
                            {
                                "task": "t1", "generation": 1, "claim": claim_id,
                                "base": base, "capability": cap, "request": "v4-req-1",
                                "kind": "patchset", "artifact_sha256": expected_sha,
                                "commit_count": 120, "head": head, "files_count": 48,
                            },
                        )
                    self.assertEqual(ctx.exception.code, "artifact_replication_unsupported")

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
