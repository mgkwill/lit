# Provenance addendum — 2026-12-27 (PR #2)

This addendum supplements [provenance-2026-11-21.md](provenance-2026-11-21.md)
and [provenance-2026-11-17.md](provenance-2026-11-17.md) for PR #2
(`748922bd723e1447cae1403c7bd113450eb8940e..983aad3a4612513cf96f844edfcf14f4f68f2c86`,
merged to `main` on 2026-12-27).

## Summary

- **MIT baseline:** `98c59bb2dbebcf7f575993a4ad89e1300a578c83` (unchanged).
- **Implementation provenance:** All 74 commits in PR #2 (Pre-Wave, Waves 1–3,
  cross-wave review fixes, PR #1 merge, and Windows CI fixes) were authored
  inside this repository from the MIT-derived OpenLit baseline and our
  independently authored code.
- **Upstream exposure:** Zero post-MIT upstream Lit source was consulted,
  copied, or used as an implementation input during these 17 Antigravity
  sessions.
- **Independent review:** Design and code reviews across all waves and the
  cross-wave sign-off at `f2763f8` were performed with `gpt-6.3-astra`
  (final verdict `PASS`: 0 Critical, 0 High).
- **CI verification:** All PR #2 checks passed on Ubuntu, macOS, and Windows
  at `7dc9f2a`, and post-merge `main` `CI` and `Source release checks` passed
  at `983aad3`.

## Evidence archive and explicit gaps

- See [evidence/README-2026-12-27.md](evidence/README-2026-12-27.md) and
  [evidence/manifest-2026-12-27.json](evidence/manifest-2026-12-27.json).
- The preserved 2026-11-21 archive (`audits/evidence/manifest.json`, projected
  boundary `db4b9530952e0b2a1ee8a1090dfb5e2463d5b717`) is untouched and still
  verifies under its own `SHA256SUMS`.
- The 10 commits in `db4b953..748922b` (`v0.1.0`/`v0.1.1` publication, privacy
  rewrite verification, and PR #1 `codex/merge-interaction-tests`) were authored
  in external Codex sessions outside this Antigravity transcript custody and are
  explicitly enumerated in `external_uncovered_commits`.
- PR #3 (`chore/cargo-and-node24-actions`, which upgrades GitHub Actions to
  Node 24, removes the redundant `Cargo.toml` `homepage`, and adds this
  addendum) is outside the `983aad3` boundary.

## Verification limits

The exported `.jsonl.gz` files are minimized structural records with all
message bodies, thinking blocks, tool arguments/outputs, and local paths
withheld. Hash verification binds committed exports to operator-held
`transcript_full.jsonl` prefixes and commit-SHA references; it is not an
external attestation or a semantic reading of every payload byte.
