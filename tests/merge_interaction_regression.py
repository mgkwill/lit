"""Check a clean merge that breaks a query only when both changes are present."""

from contextlib import closing
import json
from pathlib import Path
import sqlite3
import sys
import tempfile
import unittest

from agent_workflow_regression import MAIN, Workflow


BASE = {
    "schema.sql": "CREATE TABLE users(name TEXT, nickname TEXT);\n",
    "query.sql": "SELECT name FROM users;\n",
}
DROP_COLUMN = {"schema.sql": "CREATE TABLE users(name TEXT);\n"}
USE_COLUMN = {"query.sql": "SELECT coalesce(nickname, name) FROM users;\n"}
COMPATIBLE = {"query.sql": "SELECT trim(name) FROM users;\n"}


class MergeInteractionTests(unittest.TestCase):
    binary = Path("target/release/lit").resolve()

    def setUp(self):
        scratch = tempfile.TemporaryDirectory(prefix="lit-merge-interaction-")
        self.addCleanup(scratch.cleanup)
        self.workflow = Workflow(Path(scratch.name), self.binary, seed_files=BASE,
                                 test_candidate=self.check_query)

    def check_query(self, workspace):
        with closing(sqlite3.connect(":memory:")) as db:
            db.execute((workspace / "schema.sql").read_text())
            db.execute("INSERT INTO users(name) VALUES ('Ada')")
            result = db.execute((workspace / "query.sql").read_text()).fetchall()
            self.assertEqual(result, [("Ada",)])

    def test_native_clean_merge_breaks_query_in_either_order(self):
        workflow = self.workflow
        repo = workflow.root / "native"
        repo.mkdir()

        def lit(*args):
            output, _ = workflow.run(self.binary, "--json", *args, cwd=repo)
            return json.loads(output)

        def commit(message, files):
            for path, contents in files.items():
                (repo / path).write_text(contents)
            lit("add", *files)
            lit("commit", "-m", message)
            self.assertTrue(lit("status")["clean"])
            self.check_query(repo)

        lit("init", ".")
        commit("base", BASE)
        lit("branch", "schema")
        lit("checkout", "schema")
        commit("drop unused nickname", DROP_COLUMN)
        lit("checkout", "main")
        commit("prefer nickname", USE_COLUMN)

        for first, second in [("schema", "main"), ("main", "schema")]:
            with self.subTest(first=first):
                lit("checkout", first)
                lit("branch", f"candidate-{first}")
                lit("checkout", f"candidate-{first}")
                merge = lit("merge", second)
                self.assertTrue(merge["merged"])
                self.assertFalse(merge["fast_forward"])
                self.assertFalse(merge["has_conflicts"])
                status = lit("status")
                self.assertEqual(status["head"], merge["commit_hash"])
                self.assertTrue(status["clean"])
                self.assertTrue(lit("verify")["valid"])
                for path, contents in (DROP_COLUMN | USE_COLUMN).items():
                    self.assertEqual((repo / path).read_text(), contents)
                with self.assertRaisesRegex(sqlite3.OperationalError, "no such column: nickname"):
                    self.check_query(repo)

    def test_only_passing_combination_can_publish(self):
        wf = self.workflow
        self.check_query(wf.worktree("base", wf.base))

        def propose(task, change):
            attempt = wf.attempt(task)
            wf.refs(f"create refs/lit/claims/{task} {attempt}")
            worker = wf.prepare_worker(task, attempt)
            (path, contents), = change.items()
            proposal = wf.propose(task, attempt, path, contents, worker)
            checked = wf.check(worker, BASE | change)
            self.assertEqual(checked, proposal.oid)
            return proposal

        schema = propose("schema", DROP_COLUMN)
        query = propose("query", USE_COLUMN)
        pair = [schema, query]
        broken = wf.candidate("broken", wf.base, pair)
        candidate = wf.git("rev-parse", "HEAD", cwd=broken)
        # The combined tree passes Lit verification and the Git round trip.
        # Only the application check should stop the exact-commit verdict.
        with self.assertRaisesRegex(sqlite3.OperationalError, "no such column: nickname"):
            wf.check(broken, DROP_COLUMN | USE_COLUMN)
        verdict = f"refs/lit/checks/{candidate}"
        wf.assert_absent(verdict)
        wf.publish(wf.base, candidate, pair, rejected_ref=verdict)
        self.assertEqual(wf.ref(MAIN), wf.base)
        wf.assert_receipts(wf.base, [])

        compatible = propose("compatible", COMPATIBLE)
        pair = [schema, compatible]
        fixed = wf.candidate("fixed", wf.base, pair)
        checked = wf.check(fixed, DROP_COLUMN | COMPATIBLE)
        wf.publish(wf.base, checked, pair)
        self.assertEqual(wf.ref(MAIN), checked)
        wf.assert_receipts(checked, pair)
        wf.assert_absent(verdict)


if __name__ == "__main__":
    if len(sys.argv) > 1 and not sys.argv[1].startswith("-"):
        MergeInteractionTests.binary = Path(sys.argv.pop(1)).resolve()
    unittest.main()
