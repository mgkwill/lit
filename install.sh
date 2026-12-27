#!/usr/bin/env bash
# Build and install OpenLit from this checkout, or install a verified release binary.
# The command remains lit.
set -euo pipefail

repo_dir="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"

usage() {
    cat >&2 <<'USAGE'
Usage:
  ./install.sh [--root INSTALL_DIRECTORY]
  ./install.sh --from-release [VERSION] [--root INSTALL_DIRECTORY]
               [--release-base-url URL] [--minisign-pubkey PATH] [--target TARGET]
USAGE
}

die() {
    echo "$1" >&2
    exit "${2:-1}"
}

read_cargo_version() {
    local manifest="$repo_dir/Cargo.toml"
    [[ -f "$manifest" && ! -L "$manifest" ]] || die "Cargo.toml not found at $manifest; pass --from-release VERSION explicitly." 2
    awk '
        /^\[package\][[:space:]]*$/ { in_pkg=1; next }
        /^\[/ { in_pkg=0 }
        in_pkg && /^[[:space:]]*version[[:space:]]*=/ {
            line=$0
            sub(/^[[:space:]]*version[[:space:]]*=[[:space:]]*"/, "", line)
            sub(/".*$/, "", line)
            print line
            found=1
            exit
        }
        END { if (!found) exit 1 }
    ' "$manifest"
}

detect_target() {
    local os arch
    os="$(uname -s)"
    arch="$(uname -m)"
    case "$os/$arch" in
        Linux/x86_64) printf '%s\n' 'x86_64-unknown-linux-gnu' ;;
        Linux/aarch64|Linux/arm64) printf '%s\n' 'aarch64-unknown-linux-gnu' ;;
        Darwin/x86_64) printf '%s\n' 'x86_64-apple-darwin' ;;
        Darwin/arm64|Darwin/aarch64) printf '%s\n' 'aarch64-apple-darwin' ;;
        *) die "Unsupported platform ($os/$arch). Pass --target explicitly or build from source." 1 ;;
    esac
}

validate_target() {
    case "$1" in
        x86_64-unknown-linux-gnu|\
        aarch64-unknown-linux-gnu|\
        x86_64-unknown-linux-musl|\
        aarch64-unknown-linux-musl|\
        x86_64-apple-darwin|\
        aarch64-apple-darwin)
            return 0
            ;;
        *)
            die "Unsupported release target: $1" 2
            ;;
    esac
}

validate_version() {
    local v="$1"
    local re='^[0-9]+\.[0-9]+\.[0-9]+([+-][0-9A-Za-z.-]+)?$'
    [[ "$v" =~ $re ]] || die "Invalid release version: $v" 2
}

check_regular_nonempty_file() {
    local path="$1"
    local label="$2"
    [[ -f "$path" && ! -L "$path" && -r "$path" && -s "$path" ]] || die "$label is missing, empty, unreadable, or a symlink: $path" 1
}

compute_sha256() {
    local file="$1"
    local digest
    if command -v sha256sum >/dev/null 2>&1; then
        digest="$(sha256sum -- "$file" | awk '{print $1}')"
    elif command -v shasum >/dev/null 2>&1; then
        digest="$(shasum -a 256 -- "$file" | awk '{print $1}')"
    else
        die 'sha256sum or shasum is required to verify release checksums.' 1
    fi
    local re='^[a-f0-9]{64}$'
    [[ "$digest" =~ $re ]] || die "Failed to compute SHA-256 digest for $file" 1
    printf '%s\n' "$digest"
}

verify_sha256sums() {
    local sums_file="$1"
    local target_name="$2"
    local actual_sha="$3"
    local line hash fname
    local seen='|'
    local expected_sha=''
    local found_count=0
    local line_re='^([a-f0-9]{64})  ([A-Za-z0-9._-]+)$'

    # Reject CR bytes so malformed CRLF lines cannot bypass strict matching.
    if LC_ALL=C grep -q $'\r' -- "$sums_file"; then
        die 'SHA256SUMS contains invalid carriage return characters.' 1
    fi

    while IFS= read -r line || [[ -n "$line" ]]; do
        [[ -n "$line" ]] || die 'SHA256SUMS contains an empty line.' 1
        if [[ ! "$line" =~ $line_re ]]; then
            die "SHA256SUMS contains a malformed entry: $line" 1
        fi
        hash="${BASH_REMATCH[1]}"
        fname="${BASH_REMATCH[2]}"
        case "$fname" in
            .*|*..*)
                die "SHA256SUMS contains an unsafe filename: $fname" 1
                ;;
        esac
        case "$seen" in
            *"|$fname|"*)
                die "SHA256SUMS contains a duplicate entry: $fname" 1
                ;;
        esac
        seen="${seen}${fname}|"
        if [[ "$fname" == "$target_name" ]]; then
            expected_sha="$hash"
            found_count=$((found_count + 1))
        fi
    done < "$sums_file"

    if [[ "$found_count" -ne 1 ]]; then
        die "SHA256SUMS does not contain a unique entry for $target_name" 1
    fi
    if [[ "$actual_sha" != "$expected_sha" ]]; then
        die "SHA-256 checksum mismatch for $target_name (expected $expected_sha, got $actual_sha)" 1
    fi
}

extract_verified_archive() {
    local archive_path="$1"
    local dest_dir="$2"

    if command -v python3 >/dev/null 2>&1; then
        python3 -I - "$archive_path" "$dest_dir" <<'PYEXTRACT'
import os
import sys
import tarfile

archive_path = sys.argv[1]
dest_dir = sys.argv[2]
allowed = {"lit", "LICENSE", "NOTICE.md", "THIRD_PARTY_NOTICES.txt"}
max_file_bytes = 128 * 1024 * 1024
max_total_bytes = 256 * 1024 * 1024

with tarfile.open(archive_path, mode="r:gz") as tf:
    members = tf.getmembers()
    seen = set()
    total = 0
    for m in members:
        name = m.name
        if (
            not name
            or "/" in name
            or "\\" in name
            or ".." in name
            or name.startswith("-")
            or name not in allowed
        ):
            raise SystemExit(f"Unsafe or unexpected archive entry: {name!r}")
        if name in seen:
            raise SystemExit(f"Duplicate archive entry: {name!r}")
        if not m.isfile():
            raise SystemExit(f"Archive entry is not a regular file: {name!r}")
        if m.size < 0 or m.size > max_file_bytes:
            raise SystemExit(f"Archive entry size out of bounds: {name!r} ({m.size})")
        total += m.size
        if total > max_total_bytes:
            raise SystemExit("Archive exceeds maximum allowed extracted size")
        seen.add(name)
    if seen != allowed:
        missing = sorted(allowed - seen)
        raise SystemExit(f"Archive is missing required entries: {missing}")

    for m in members:
        src = tf.extractfile(m)
        if src is None:
            raise SystemExit(f"Failed to read archive entry: {m.name!r}")
        out_path = os.path.join(dest_dir, m.name)
        mode = 0o755 if m.name == "lit" else 0o644
        fd = os.open(out_path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, mode)
        written = 0
        with os.fdopen(fd, "wb") as dst, src:
            while True:
                chunk = src.read(65536)
                if not chunk:
                    break
                written += len(chunk)
                if written > max_file_bytes or written > m.size:
                    raise SystemExit(f"Archive entry exceeded declared size: {m.name!r}")
                dst.write(chunk)
        if written != m.size:
            raise SystemExit(f"Archive entry truncated: {m.name!r}")
PYEXTRACT
        return
    fi

    # Fallback when python3 is absent: strictly validate with tar before streaming
    # each allowlisted regular file directly to a newly created file.
    local verbose_list plain_list entry seen_entries='|' count=0
    verbose_list="$(tar -tvzf "$archive_path")" || die 'Failed to list release archive.' 1
    plain_list="$(tar -tzf "$archive_path")" || die 'Failed to read release archive entries.' 1

    local regular_re='^-[rwxstST-]{9}'
    local vline
    local vcount=0
    while IFS= read -r vline || [[ -n "$vline" ]]; do
        [[ -n "$vline" ]] || continue
        if [[ ! "$vline" =~ $regular_re ]] || [[ "$vline" == *" -> "* ]]; then
            die "Release archive contains a non-regular entry: $vline" 1
        fi
        vcount=$((vcount + 1))
    done <<EOF
$verbose_list
EOF

    while IFS= read -r entry || [[ -n "$entry" ]]; do
        [[ -n "$entry" ]] || die 'Release archive contains an empty entry name.' 1
        case "$entry" in
            lit|LICENSE|NOTICE.md|THIRD_PARTY_NOTICES.txt) ;;
            *) die "Unsafe or unexpected archive entry: $entry" 1 ;;
        esac
        case "$seen_entries" in
            *"|$entry|"*) die "Duplicate archive entry: $entry" 1 ;;
        esac
        seen_entries="${seen_entries}${entry}|"
        count=$((count + 1))
    done <<EOF
$plain_list
EOF

    if [[ "$count" -ne 4 || "$vcount" -ne 4 ]]; then
        die 'Release archive must contain exactly lit, LICENSE, NOTICE.md, and THIRD_PARTY_NOTICES.txt.' 1
    fi

    local name
    for name in lit LICENSE NOTICE.md THIRD_PARTY_NOTICES.txt; do
        (
            set -C
            umask 077
            tar -xOf "$archive_path" -- "$name" > "$dest_dir/$name"
        ) || die "Failed to extract $name from release archive." 1
    done
    chmod 0755 "$dest_dir/lit"
    chmod 0644 "$dest_dir/LICENSE" "$dest_dir/NOTICE.md" "$dest_dir/THIRD_PARTY_NOTICES.txt"
}

from_release=0
version_arg=''
root_dir=''
release_base_url=''
minisign_pubkey=''
target_arg=''
seen_root=0
seen_base_url=0
seen_pubkey=0
seen_target=0

while [[ $# -gt 0 ]]; do
    case "$1" in
        --from-release)
            [[ "$from_release" -eq 0 ]] || { usage; exit 2; }
            from_release=1
            if [[ $# -ge 2 && "$2" != -* ]]; then
                [[ -n "$2" ]] || { usage; exit 2; }
                version_arg="$2"
                shift 2
            else
                shift
            fi
            ;;
        --from-release=*)
            [[ "$from_release" -eq 0 ]] || { usage; exit 2; }
            from_release=1
            version_arg="${1#--from-release=}"
            [[ -n "$version_arg" ]] || { usage; exit 2; }
            shift
            ;;
        --root)
            [[ "$seen_root" -eq 0 && $# -ge 2 && -n "$2" ]] || { usage; exit 2; }
            root_dir="$2"
            seen_root=1
            shift 2
            ;;
        --release-base-url)
            [[ "$seen_base_url" -eq 0 && $# -ge 2 && -n "$2" ]] || { usage; exit 2; }
            release_base_url="$2"
            seen_base_url=1
            shift 2
            ;;
        --minisign-pubkey)
            [[ "$seen_pubkey" -eq 0 && $# -ge 2 && -n "$2" ]] || { usage; exit 2; }
            minisign_pubkey="$2"
            seen_pubkey=1
            shift 2
            ;;
        --target)
            [[ "$seen_target" -eq 0 && $# -ge 2 && -n "$2" ]] || { usage; exit 2; }
            target_arg="$2"
            seen_target=1
            shift 2
            ;;
        *)
            usage
            exit 2
            ;;
    esac
done

if [[ "$from_release" -eq 0 ]]; then
    if [[ "$seen_base_url" -ne 0 || "$seen_pubkey" -ne 0 || "$seen_target" -ne 0 ]]; then
        usage
        exit 2
    fi
    install_args=(install --locked --path "$repo_dir" --bin lit)
    if [[ "$seen_root" -ne 0 ]]; then
        install_args+=(--root "$root_dir")
    fi
    if ! command -v cargo >/dev/null 2>&1; then
        echo 'Cargo is required. Install Rust, then run this script again.' >&2
        exit 1
    fi

    cargo "${install_args[@]}"
    echo 'OpenLit is installed. The executable is lit in your Cargo installation directory.'
    echo 'Run lit --version from that directory. See docs/INSTALL.md for setup details.'
    exit 0
fi

# --from-release verified binary installation mode
if [[ -z "$version_arg" ]]; then
    version_arg="$(read_cargo_version)"
fi
version="${version_arg#v}"
validate_version "$version"

if [[ -n "$target_arg" ]]; then
    target="$target_arg"
else
    target="$(detect_target)"
fi
validate_target "$target"

if [[ -n "$minisign_pubkey" ]]; then
    pubkey_path="$minisign_pubkey"
else
    pubkey_path="$repo_dir/keys/openlit.pub"
fi
check_regular_nonempty_file "$pubkey_path" 'Minisign public key'

if [[ -z "$release_base_url" ]]; then
    base_url="https://github.com/mgkwill/lit/releases/download/v${version}"
else
    base_url="$release_base_url"
fi

# Reject whitespace, control characters, query/fragment, userinfo, backslashes, and traversal segments.
bad_chars_re='[[:space:][:cntrl:]\\?#@]'
if [[ "$base_url" =~ $bad_chars_re ]]; then
    die "Invalid release base URL: $base_url" 2
fi
case "$base_url" in
    *"/../"*|*/..)
        die "Release base URL must not contain parent-directory traversal: $base_url" 2
        ;;
esac

# Strip trailing slashes so file joining is canonical.
while [[ "$base_url" == */ ]]; do
    base_url="${base_url%/}"
done

https_re='^https://[A-Za-z0-9.-]+(:[0-9]+)?(/[^[:space:]]*)?$'
loopback_http_re='^http://(127\.0\.0\.1|localhost|\[::1\])(:[0-9]+)?(/[^[:space:]]*)?$'
file_url_re='^file:///[^[:space:]]*$'

if [[ "$base_url" =~ $https_re ]]; then
    curl_proto_args=(--proto '=https' --proto-redir '=https' --tlsv1.2 --max-redirs 5)
elif [[ "$base_url" =~ $loopback_http_re ]]; then
    curl_proto_args=(--proto '=http' --max-redirs 0)
elif [[ "$base_url" =~ $file_url_re ]]; then
    curl_proto_args=(--proto '=file' --max-redirs 0)
else
    die "Release base URL must use https://, loopback http://, or file:///: $base_url" 2
fi

for required_cmd in curl minisign tar install; do
    command -v "$required_cmd" >/dev/null 2>&1 || die "$required_cmd is required for --from-release installation." 1
done

install_root="$root_dir"
if [[ -z "$install_root" ]]; then
    if [[ -n "${CARGO_HOME:-}" ]]; then
        install_root="$CARGO_HOME"
    elif [[ -n "${HOME:-}" ]]; then
        install_root="$HOME/.cargo"
    else
        die 'Unable to determine install directory; pass --root INSTALL_DIRECTORY.' 1
    fi
fi

archive_name="openlit-${version}-${target}.tar.gz"
sig_name="${archive_name}.minisig"
sums_name='SHA256SUMS'

tmpdir="$(mktemp -d "${TMPDIR:-/tmp}/openlit-release.XXXXXX")"
chmod 700 "$tmpdir"
staged_files=''
cleanup() {
    local f
    if [[ -n "$staged_files" ]]; then
        while IFS= read -r f; do
            [[ -n "$f" ]] && rm -f -- "$f"
        done <<EOF
$staged_files
EOF
    fi
    rm -rf -- "$tmpdir"
}
trap cleanup EXIT INT TERM HUP

download_asset() {
    local name="$1"
    local dest="$tmpdir/$name"
    local url="${base_url}/${name}"
    curl "${curl_proto_args[@]}" --fail --silent --show-error \
        --connect-timeout 15 --max-time 120 --max-filesize 268435456 \
        --output "$dest" -- "$url"
    check_regular_nonempty_file "$dest" "Downloaded $name"
}

download_asset "$archive_name"
download_asset "$sig_name"
download_asset "$sums_name"

archive_path="$tmpdir/$archive_name"
sig_path="$tmpdir/$sig_name"
sums_path="$tmpdir/$sums_name"

# 1. Verify Minisign signature against the pinned public key BEFORE trusting checksums or extracting.
if ! minisign -V -H -q -p "$pubkey_path" -x "$sig_path" -m "$archive_path"; then
    die "Minisign signature verification failed for $archive_name." 1
fi

# 2. Verify SHA-256 digest against SHA256SUMS.
actual_sha="$(compute_sha256 "$archive_path")"
verify_sha256sums "$sums_path" "$archive_name" "$actual_sha"

# 3. Validate every archive entry and extract into an isolated temporary directory.
extract_dir="$tmpdir/extract"
mkdir -m 700 -- "$extract_dir"
extract_verified_archive "$archive_path" "$extract_dir"

for expected_file in lit LICENSE NOTICE.md THIRD_PARTY_NOTICES.txt; do
    check_regular_nonempty_file "$extract_dir/$expected_file" "Extracted $expected_file"
done

# 4. Install atomically via staged temp files so destination symlinks are never followed.
bin_dir="$install_root/bin"
doc_dir="$install_root/share/doc/openlit"
mkdir -p -- "$bin_dir" "$doc_dir"

atomic_install() {
    local src="$1"
    local dir="$2"
    local name="$3"
    local mode="$4"
    local tmp
    tmp="$(mktemp "$dir/.${name}.tmp.XXXXXX")"
    staged_files="${staged_files}${tmp}
"
    install -m "$mode" -- "$src" "$tmp"
    mv -f -- "$tmp" "$dir/$name"
}

atomic_install "$extract_dir/lit" "$bin_dir" 'lit' '0755'
for notice in LICENSE NOTICE.md THIRD_PARTY_NOTICES.txt; do
    atomic_install "$extract_dir/$notice" "$doc_dir" "$notice" '0644'
done

echo "Verified and installed OpenLit $version ($target) to $bin_dir/lit"
echo "License and notices installed to $doc_dir"
echo 'Run lit --version from that directory. See docs/INSTALL.md for setup details.'
