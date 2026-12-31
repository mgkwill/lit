# OpenLit 0.2.0 preparation

Local qualification began at 8335981 with the package version set to 0.2.0.
These results describe the development build and isolated test services.
Check the native build receipts separately for any distribution.

## Concurrent work

Two independent coding agents started at disposable Git base
`6d61bbde28506ddbbec62b89553b775c8e116edf`. One wrote an encoder and
one a decoder. Their local commits were `4f5eb11d620ead9f3608236fabaeb4ef52e20a76`
and `be234fcb38c394a4793567a1329d70d19fbcca12`.
Using the Git workflow in tests/agent_workflow_regression.py, submission
calls overlapped by 76.65 ms. The combined candidate passed a JSON round
trip, Lit import, verification, export and Git fsck. Two concurrent
publication calls overlapped by 140.22 ms. One advanced main to
`08ed5f11e62e802c5120c410dfa48bbc5287b445`. The other was rejected.
Two persisted receipts matched the winner. Durations measure overlapping
calls, not simultaneous writes inside the critical section.

## Broker recovery

A separate run submitted the same two files under different mTLS worker
identities to an isolated macOS broker. The forge used the loopback API
fixture backed by Git. The two requests overlapped by 411 ms. Both
published blobs matched the submitted bytes. A running writer blocked
checkpoint export. After forced process termination, export originally
failed because the database had no repository binding before registration.
The new startup binding fixes this and has a regression test.

After the fix, a separate Linux host restored the stopped writer's checkpoint
with SHA-256 `9aa00f31129a0872cb128cdea1957a3bdf4929eaafdea9b9b180cc33e04ee8d5`.
Both claims and both publication records survived. Repeating the same
requests returned identical receipts with the forge unavailable. The test
used temporary keys and an isolated state directory. This was a controlled
cross-host handoff. Automated quorum takeover and live hosted merge-group
publication remain separate deployment checks.

## Compatibility

The macOS arm64 and Linux x86-64 publisher signatures verified for both
previous releases. Testing also covered the disposable-key CI archives for
both platforms at e049568.
The original release source for 0.1.0 predates the privacy projection.
Each binary created loose and packed histories, both plain and encrypted.
All eight combinations on each platform passed copy, history, candidate write, rollback and
original-history checks. The old binaries could also read the plain copies
before a new write. Encrypted repositories required rotation of a duplicate
to seal legacy plaintext references. No downgrade guarantee applies to
newly written or rotated repositories.

Run `python3 -B tests/published_migration_regression.py OLD CANDIDATE` with
each verified historical executable on macOS or Linux. The script prints
binary hashes. Keep old repositories and their keys until migration and
rollback have both been checked. See [migration instructions](../docs/RELEASING.md).
