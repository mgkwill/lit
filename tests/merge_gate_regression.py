"""Exercise the required Actions check with local dependency results."""

import os
from pathlib import Path
import subprocess
import unittest

import yaml


WORKFLOWS = Path(__file__).resolve().parents[1] / ".github/workflows"
SHA = "a" * 40


def workflow(name):
    # Keep Actions keys such as 'on' as strings.
    return yaml.load((WORKFLOWS / name).read_text(), Loader=yaml.BaseLoader)


class MergeGateTests(unittest.TestCase):
    def setUp(self):
        self.gate = workflow("agent-merge-gate.yml")
        self.candidate = self.gate["jobs"]["candidate"]
        self.step, = self.candidate["steps"]

    def test_protected_check_waits_for_agents_and_full_ci_even_on_failure(self):
        self.assertIn("checks_requested", self.gate["on"]["merge_group"]["types"])
        integration = self.gate["jobs"]["integration"]
        self.assertEqual(integration["uses"], "./.github/workflows/ci.yml")
        self.assertNotIn("if", integration)
        self.assertIn("pull_request", self.gate["on"])
        self.assertNotIn("pull_request", workflow("ci.yml")["on"])
        self.assertEqual(self.candidate["name"], "Agent workflow candidate")
        self.assertCountEqual(self.candidate["needs"], ["agents", "integration"])
        self.assertEqual(self.candidate["if"], "always()")
        self.assertEqual(self.step["env"], {
            "AGENTS_RESULT": "${{ needs.agents.result }}",
            "CI_RESULT": "${{ needs.integration.result }}",
            "CI_SHA": "${{ needs.integration.outputs.tested_sha }}",
            "MERGE_SHA": "${{ github.event.merge_group.head_sha }}",
        })

    def test_ci_reports_the_checked_out_commit_for_every_suite(self):
        ci = workflow("ci.yml")
        output = ci["on"]["workflow_call"]["outputs"]["tested_sha"]["value"]
        for name in ("queue-coordinator", "test", "provenance-evidence"):
            with self.subTest(job=name):
                job = ci["jobs"][name]
                checkout, = [s for s in job["steps"] if s.get("id") == "checkout"]
                self.assertEqual(checkout["with"]["ref"], "${{ github.sha }}")
                self.assertEqual(job["outputs"]["tested_sha"], "${{ steps.checkout.outputs.commit }}")
                self.assertIn(f"jobs.{name}.outputs.tested_sha == github.sha", output)

    def test_every_ci_job_rejects_the_wrong_checkout(self):
        head = subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=WORKFLOWS, text=True).strip()
        for name, job in workflow("ci.yml")["jobs"].items():
            with self.subTest(job=name):
                verify, = [s for s in job["steps"] if s.get("name") == "Verify checked-out commit"]
                for sha, expected in [(head, 0), ("0" * 40, 1)]:
                    result = subprocess.run(
                        ["bash", "-e", "-c", verify["run"]], cwd=WORKFLOWS,
                        env=os.environ | {"GITHUB_SHA": sha}, timeout=5,
                    )
                    self.assertEqual(result.returncode, expected)

    def check_verdict(self, accepted, **overrides):
        env = {
            "PATH": os.environ["PATH"], "GITHUB_EVENT_NAME": "merge_group",
            "GITHUB_SHA": SHA, "MERGE_SHA": SHA, "CI_SHA": SHA,
            "AGENTS_RESULT": "success", "CI_RESULT": "success",
        } | overrides
        result = subprocess.run(
            [self.step["shell"], "-eo", "pipefail", "-c", self.step["run"]],
            env=env, capture_output=True, text=True, timeout=5,
        )
        self.assertEqual(result.returncode == 0, accepted, result.stdout + result.stderr)

    def test_merge_group_requires_two_successes_on_the_exact_commit(self):
        self.check_verdict(True)
        for field in ("AGENTS_RESULT", "CI_RESULT"):
            for result in ("failure", "cancelled", "skipped", ""):
                with self.subTest(field=field, result=result):
                    self.check_verdict(False, **{field: result})
        for field in ("MERGE_SHA", "CI_SHA", "GITHUB_SHA"):
            for value in ("b" * 40, ""):
                with self.subTest(field=field, value=value):
                    self.check_verdict(False, **{field: value})

    def test_pull_request_requires_full_ci_on_the_test_merge(self):
        pr = dict(GITHUB_EVENT_NAME="pull_request", MERGE_SHA="")
        self.check_verdict(True, **pr)
        for field in ("AGENTS_RESULT", "CI_RESULT"):
            for result in ("failure", "skipped", "cancelled", ""):
                self.check_verdict(False, **pr, **{field: result})
        self.check_verdict(False, **pr, CI_SHA="b" * 40)
        self.check_verdict(False, **pr, CI_SHA="", GITHUB_SHA="")
        self.check_verdict(False, GITHUB_EVENT_NAME="push")


if __name__ == "__main__":
    unittest.main()
