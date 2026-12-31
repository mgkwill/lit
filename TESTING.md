# Test OpenLit

Run tests from the MIT recovery checkout. Do not fetch post-MIT upstream source
or tests as implementation inputs. Historical references can be exercised only
as black-box executables. See [AGENTS.md](AGENTS.md).

## Local Rust tests

```sh
cargo fmt -- --check
cargo clippy --locked -- -D warnings
cargo test --locked -- --test-threads=1
cargo build --locked --release
cargo doc --locked --no-deps
```

Use one Rust test thread: some older command tests change the process working
directory or environment. Keep the test repositories disposable. A benchmark
is not a concurrency correctness test.

## Binary behavior

```sh
python3 -B tests/release_smoke.py target/release/lit
python3 -B tests/merge_interaction_regression.py target/release/lit -v
cargo test --locked --test git_interop_regressions -- --test-threads=1
python3 -B tests/remote_regression.py target/release/lit
python3 -B tests/authenticated_git_remote_regression.py target/release/lit
python3 -B tests/sandbox_regression.py target/release/lit
python3 -B tests/workspace_regression.py target/release/lit
python3 -B tests/repository_migration_regression.py target/release/lit
```

The authenticated remote fixture uses local HTTPS and SSH services. Read its
requirements before running it; results are distinct from live GitHub access.
Workspace tests require macOS or Linux. Windows strict sandbox tests require
refusal before payload launch. Repository migration tests run directly against
OpenLit (inspect, copy, rollback, interruption, and corruption denials).

### Clean merges that break the application

The merge interaction regression runs in Linux and macOS CI and in the agent
merge gate for pull requests and merge groups. One branch drops an unused
SQLite column while another starts reading it. Each passes alone. Both native
merge orders produce clean, valid Lit repositories, but the combined query
fails. `lit verify` checks repository integrity. The application test must run
on the combined candidate to catch this failure.

The local Git workflow checks that the failing candidate gets no verdict,
leaves `main` unchanged and creates no receipts. A compatible pair must publish.
Separate coordinator tests use a loopback forge to check that a failed job or
merge-group workflow prevents an integration receipt.

### Required merge check

[The agent gate](.github/workflows/agent-merge-gate.yml) runs
[full CI](.github/workflows/ci.yml) alongside agent tests on the same commit.
PRs test the proposed merge with 10 workers. Native merge groups test the
group head with 10, 50 and 100 workers. Each CI job verifies its checkout.
The required `Agent workflow candidate` check waits for both suites and compares
the reported commit with the event SHA. Missing or mismatched SHAs and failed,
cancelled or skipped dependencies block the candidate.

For this repository, require up-to-date pull requests and the GitHub Actions
checks named `Agent workflow candidate` and `integration / …` for all six CI
jobs. The unprefixed push checks run on the branch tip and cannot substitute
for the PR checks.

To exercise the gate locally, run these commands in a Python virtual environment.
The regression runs the final check's Bash script with simulated job results.
It does not submit a real merge group.

```sh
python3 -m pip install --only-binary=:all: PyYAML==6.0.3
python3 -B tests/merge_gate_regression.py
python3 -B tests/agent_workflow_regression.py target/release/lit
```

## Broker and controller

```sh
python3 -B tests/github_queue_coordinator_regression.py
python3 -B tests/task_broker_regression.py
python3 -B tests/github_app_credentials_regression.py
python3 -B tests/task_broker_failover_regression.py
python3 -B tests/task_broker_replica_regression.py
python3 -B tests/task_broker_quorum_regression.py
python3 -B tests/pi_pilot_runner_regression.py
python3 -B tests/pi_pilot_recovery_regression.py
python3 -B tests/pi_pilot_lab_regression.py
python3 -B tests/pi_pilot_control_regression.py
```

These use disposable fixtures, including loopback forges and simulated workers.
The 100-attempt controller test does not launch 100 language-model sessions.
Live tests use the private 100latent sandbox, the Actions-only rule, and bounded
Pi sessions with inference on host-a. They need their own authorization and
credentials; do not run a live burst as an ordinary unit test.

## Release archives

The release qualification workflow uses five native runners: Linux x86-64 and
arm64 on Ubuntu 22.04, macOS Intel and Apple Silicon on macOS 15, and Windows
x86-64 on Server 2022. It runs `tests/qualify_release_archive.py` against the
extracted archive. Linux checks require glibc 2.35 and compatible symbol versions.

Archive tests verify identity, version, license, batch rollback, MCP over stdio
and HTTP, native and Git remotes, and Windows sandbox refusal. The workflow has
no publication step. Signed release bytes need another qualification after signing.

Use host-a for Linux x86-64 and host-e/host-f for arm64 follow-up tests. Do not skip
x86-64 because arm64 passed. Record the exact candidate hash on every host.

## Record results

Save source commit, binary hashes, commands, platforms, exit codes, failures,
and limits. Keep historical results under `tests/fixtures/` unchanged. Distinguish
local success, hosted Actions, lab execution, live authorization, and release
signing. [Current candidate evidence](tests/fixtures/release-qualification/2026-11-20-openlit-notices.md)

Active docs and examples can be checked with `python3 -B tests/docs_smoke.py target/release/lit` once the binary has been built.

Check installer contracts and pinned dependency notices with:

```sh
python3 -B tests/install_script_regression.py
python3 -B tests/dependency_notice_regression.py
python3 tools/release_dependency_notices.py --check
```
