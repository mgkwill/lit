# OpenLit Packaging Templates

This directory holds package-manager templates for verified OpenLit binary
releases. Release versions are derived from `Cargo.toml` (the single source of
truth) rather than hardcoded in workflows or release scripts.

## Prerequisites

Before rendering any template for a release:

1. Verify the archive, `SHA256SUMS`, and `RELEASE.json` Minisign signatures
   against the pinned public key in [keys/openlit.pub](../keys/openlit.pub).
2. Confirm every archive's SHA-256 digest matches the authenticated `SHA256SUMS`
   file and `RELEASE.json` identity matches the expected version and commit.
3. Never populate template digests from unverified downloads.

```sh
minisign -V -H -p keys/openlit.pub -m openlit-VERSION-TARGET.tar.gz
minisign -V -H -p keys/openlit.pub -m SHA256SUMS
minisign -V -H -p keys/openlit.pub -m RELEASE.json
sha256sum -c SHA256SUMS
```

## Templates

| Template | Target manager | Format |
| --- | --- | --- |
| [homebrew/openlit.rb.tmpl](homebrew/openlit.rb.tmpl) | Homebrew | Ruby formula |
| [winget/openlit.yaml.tmpl](winget/openlit.yaml.tmpl) | Winget | Singleton YAML manifest (schema 1.6.0) |

### Placeholders

| Placeholder | Value |
| --- | --- |
| `{{VERSION}}` | Package version from `Cargo.toml` (without leading `v`) |
| `{{RELEASE_BASE_URL}}` | Release asset directory URL, e.g. `https://github.com/mgkwill/lit/releases/download/v0.1.1` |
| `{{SHA256_DARWIN_ARM64}}` | Lowercase hex SHA-256 of `openlit-VERSION-aarch64-apple-darwin.tar.gz` |
| `{{SHA256_DARWIN_X86_64}}` | Lowercase hex SHA-256 of `openlit-VERSION-x86_64-apple-darwin.tar.gz` |
| `{{SHA256_LINUX_ARM64}}` | Lowercase hex SHA-256 of `openlit-VERSION-aarch64-unknown-linux-gnu.tar.gz` |
| `{{SHA256_LINUX_X86_64}}` | Lowercase hex SHA-256 of `openlit-VERSION-x86_64-unknown-linux-gnu.tar.gz` |
| `{{SHA256_WINDOWS_X86_64}}` | Uppercase hex SHA-256 of `openlit-VERSION-x86_64-pc-windows-msvc.zip` |

## Static Linux musl Targets

`.github/workflows/release.yml` also defines an optional `build-static-musl`
job targeting `x86_64-unknown-linux-musl` and `aarch64-unknown-linux-musl`.
Those artifacts use the `static-musl-` artifact prefix so they remain separate
from the five-target `openlit-*` publisher-signing matrix.

## Notice Preservation

Both templates preserve `LICENSE`, `NOTICE.md`, and `THIRD_PARTY_NOTICES.txt`
alongside the installed `lit` (`lit.exe`) executable.
