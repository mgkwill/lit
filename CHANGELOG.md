# OpenLit release notes

## 0.2.0 — release candidate

### Agent workflows and cutover

- Replace broker certificate fingerprints in one step. Remove the two-phase
  renewal interface. Check replica client and CA expiry with `lit-broker doctor`.

- Require full CI on the proposed merge and verify its SHA before acceptance.
- Bind broker checkpoints to repository policy before the first registration.
  Policy observation tolerates invisible installation slots while requiring
  a matching identity for every configured worker.
- Add workspace proposals, broker recovery tooling, MCP v2, batched transport,
  bundles, repository maintenance and expanded history commands.
- Handle file and directory replacements during staging, tracked paths under
  ignore rules and subdirectory checkout. Invalid verification reports now
  trigger batch failure policies and preserve diagnostics.
- Read the [migration notes](docs/RELEASING.md) before upgrading an encrypted
  0.1.x repository. Retain the original and rotate a separate duplicate.

### Security & Integrity
- Fail closed on plaintext refs and reflogs in encrypted repositories; seal
  `HEAD` on workspace encryption setup and encrypt `.lit/stash` with v2
  domain-separated AAD (`lit-enc-v2\0stash`).
- Atomic loose object writes staged in `.lit/tmp/` with symlink rejection,
  `0o600` encrypted file mode, `sync_all`, and bounded decompression.
- Hardened Windows/macOS/Linux reserved VCS path rejection (`.lit`/`.git`,
  trailing dots/spaces, NTFS ADS, 8.3 short names) across tree, ignore,
  transport, workspace, worktree, sandbox, swarm, and Git interop paths.
- Expanded Linux Landlock fallback seccomp filter to block cross-process debug
  and keyring syscalls; reported unenforced PID-namespace teardown honestly.
- Redacted embedded URL credentials and bearer tokens in `LitError::user_message`,
  CLI remote/clone/push responses, `.lit/git-cache/*.url`, and audit logs.
- Rejected empty/whitespace bearer tokens, added `Host` header DNS-rebinding
  checks on REST and MCP HTTP servers, forced `LIT_AUTO_SIGN=0` on server child
  subprocesses, disabled `agent.auto_sign` via repo-local config, and cleared
  DEK memoization between requests.
- Enforced bounded reads across stdio/HTTP/daemon transports and Python broker
  clients, per-upload staging locks and quotas, and non-force tag overwrite
  protection even when explicit CAS leases are supplied.
- Fixed Python broker quorum cleanup order (revoke before deleting writer
  marker on uncertain outcomes), etcd `cluster_id` config validation, WAL
  rejection in checkpoint verification, `cancelled_before_send` backup state,
  failover HTTP 503 probe handling, freeze-proposal `flock` + `head.repo`
  checks, patchset per-commit path overlap checks, and OpenSSL isolated CA
  flags.
- Replaced `ldd` static-linkage check in `release.yml` with `readelf`, added
  least-privilege workflow permissions and `persist-credentials: false`, and
  fixed Dockerfile build isolation and tmpfs UID/GID ownership.

### Correctness & Contracts
- Exit `1` on `lit verify` failure and `lit tag --verify` invalid/forged/revoked
  results (keeping exit `0` for unsigned tags).
- Serialized MsgPack responses as flattened named maps without trailing newline;
  validated `--output` values.
- Fixed `lit serve --stdio` framing, `lit bundle verify` missing-prerequisite
  ordering, `lit pull` submodule modify/delete and file-vs-gitlink conflicts,
  maximal-LCA `find_merge_base`, boundary insertion conflicts in 3-way merge,
  and two-phase worktree file↔dir replacement.
- Scoped MCP v2 `/mcp/v2` semantics (HTTP 400 on malformed JSON, `-32602` on
  unknown tools, newer `protocolVersion` negotiation, `lit_init`/`lit_clone`
  hidden on v2) while preserving the frozen legacy `2024-11-05` catalog.
- Added `$defs` and slugified `$id` to `generate_command_schema`.
- Updated `ENCRYPTION.md`, `DEPLOYMENT.md`, `KEY_DISTRIBUTION.md`, and
  `SECURITY_AUDIT.md` to accurately reflect implemented controls and limits.

## 0.1.1 — 2026-11-22

- Include the updated MIT copyright notice for Marcus G.K. Williams while
  preserving Nervosys attribution.
- Include `NOTICE.md` in every native archive and verify it against the build
  source before running the extracted executable.
- Build and sign from the current privacy-redacted source history. Previous
  0.1.0 signatures remain historical evidence for their original build.

[OpenLit 0.1.1 is published](https://github.com/mgkwill/lit/releases/tag/v0.1.1)
from signed source `777acec`. All 15 public assets match the approved candidate.
See the [qualification evidence](audits/release-0.1.1-2026-11-22.md) and
[publication record](audits/publication-0.1.1-2026-11-22.md).

## 0.1.0 — 2026-11-21

This is the first OpenLit release. Run it with `lit`.

This release includes batch rollback and interrupted transactions, merge
integrity and abort, packed objects and verification, encrypted packing and key
rotation, Git round trips and remotes, and strict sandbox refusal when isolation
is unavailable. Separate broker tools add task ownership, reassignment checks,
queued publication, verified integration receipts, and recovery support.

The product and Cargo package are named `openlit`. Archives will use that name,
but existing repository paths, environment variables, and MCP tool names remain
compatible. The guides have been rewritten in plain language.

Native candidate builds cover Linux x86-64 and arm64 on glibc 2.35, macOS Intel
and Apple Silicon, and Windows x86-64. Windows strict sandbox mode refuses to
launch because it has no confinement backend. Isolated workspaces and native
repository migration currently require macOS or Linux.

[OpenLit 0.1.0 is published](https://github.com/mgkwill/lit/releases/tag/v0.1.0)
from tested source `67cbd62`. It passed approval-protected publisher signing and
final signature, tamper-rejection, and archive checks. Public downloads were
verified against those exact bytes. See the
[signing evidence](audits/ci-publisher-signing-2026-11-21.md) and
[publication record](audits/publication-0.1.0-2026-11-21.md).
