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
               [--release-base-url URL] [--minisign-pubkey PATH]
               [--source-commit SHA] [--target TARGET]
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
    # Match SHA256SUMS filename grammar (no '+' build metadata).
    local re='^[0-9]+\.[0-9]+\.[0-9]+(-[0-9A-Za-z.-]+)?$'
    [[ "$v" =~ $re ]] || die "Invalid release version: $v" 2
}

validate_commit_sha() {
    local sha="$1"
    local re='^[a-f0-9]{40}$'
    [[ "$sha" =~ $re ]] || die "Invalid --source-commit SHA (expected 40 lowercase hex chars): $sha" 2
}

check_regular_nonempty_file() {
    local path="$1"
    local label="$2"
    [[ -f "$path" && ! -L "$path" && -r "$path" && -s "$path" ]] || die "$label is missing, empty, unreadable, or a symlink: $path" 1
}

ensure_real_directory() {
    local path="$1"
    [[ ! -L "$path" ]] || die "Refusing to install through symlinked directory: $path" 1
    if [[ -e "$path" ]]; then
        [[ -d "$path" ]] || die "Destination path is not a directory: $path" 1
    else
        mkdir -- "$path"
    fi
}

is_darwin_system_symlink() {
    local path="$1"
    [[ "$(uname -s)" == 'Darwin' ]] || return 1
    case "$path" in
        /var|/tmp|/etc)
            local target
            target="$(readlink -- "$path" 2>/dev/null || true)"
            [[ "$target" == "private${path}" ]]
            ;;
        *)
            return 1
            ;;
    esac
}

prepare_safe_install_root() {
    local raw="$1"
    [[ -n "$raw" ]] || die 'Install directory must not be empty.' 2
    local ctrl_re='[[:cntrl:]]'
    if [[ "$raw" =~ $ctrl_re ]]; then
        die 'Install directory must not contain control characters.' 2
    fi
    # Reject trailing /. or /.. or dot segments before stripping slashes.
    case "$raw" in
        .|..|*/.|*/..|*/./*|*/../*|./*|../*)
            die "Install directory must not contain dot or parent traversal segments: $raw" 2
            ;;
    esac
    local normalized="$raw"
    while [[ "$normalized" != '/' && "$normalized" == */ ]]; do
        normalized="${normalized%/}"
    done
    if [[ "$normalized" != /* ]]; then
        normalized="$(pwd -P)/$normalized"
    fi

    # Split path segments without word splitting or pathname glob expansion.
    local current=''
    local rest="${normalized#/}"
    local segment
    while [[ -n "$rest" ]]; do
        case "$rest" in
            */*)
                segment="${rest%%/*}"
                rest="${rest#*/}"
                ;;
            *)
                segment="$rest"
                rest=''
                ;;
        esac
        [[ -n "$segment" ]] || continue
        case "$segment" in
            .|..)
                die "Install directory must not contain dot or parent traversal segments: $raw" 2
                ;;
        esac
        current="${current}/${segment}"
        if [[ -L "$current" ]]; then
            if is_darwin_system_symlink "$current"; then
                continue
            fi
            die "Refusing to install through symlinked path component: $current" 1
        fi
        if [[ -e "$current" ]]; then
            [[ -d "$current" ]] || die "Destination path component is not a directory: $current" 1
        else
            mkdir -- "$current"
        fi
    done
    INSTALL_ROOT_RESOLVED="$normalized"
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

    # Reject CR and NUL bytes so malformed lines cannot bypass strict matching.
    if LC_ALL=C grep -q $'\r' -- "$sums_file"; then
        die 'SHA256SUMS contains invalid carriage return characters.' 1
    fi
    local raw_len clean_len
    raw_len="$(wc -c < "$sums_file" | tr -d '[:space:]')"
    clean_len="$(tr -d '\0' < "$sums_file" | wc -c | tr -d '[:space:]')"
    if [[ "$raw_len" != "$clean_len" ]]; then
        die 'SHA256SUMS contains invalid NUL bytes.' 1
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

verify_release_metadata() {
    local metadata_file="$1"
    local expected_version="$2"
    local archive_name="$3"
    local actual_sha="$4"
    local expected_commit="$5"

    if command -v python3 >/dev/null 2>&1; then
        python3 -I - "$metadata_file" "$expected_version" "$archive_name" "$actual_sha" "$expected_commit" <<'PYMETA'
import json
import re
import sys

def no_duplicate_keys(pairs):
    obj = {}
    for key, value in pairs:
        if key in obj:
            raise SystemExit(f"RELEASE.json contains duplicate key: {key!r}")
        obj[key] = value
    return obj

metadata_file, expected_version, archive_name, actual_sha, expected_commit = sys.argv[1:6]
with open(metadata_file, "r", encoding="utf-8") as fh:
    data = json.load(fh, object_pairs_hook=no_duplicate_keys)

required_keys = {"product", "version", "source_commit", "purpose", "archives"}
if not isinstance(data, dict) or set(data.keys()) != required_keys:
    raise SystemExit("RELEASE.json schema mismatch")
if data["product"] != "OpenLit":
    raise SystemExit(f"RELEASE.json product mismatch: {data['product']!r}")
if data["version"] != expected_version:
    raise SystemExit(f"RELEASE.json version mismatch (expected {expected_version!r}, got {data['version']!r})")
if data["purpose"] != "release-candidate":
    raise SystemExit(f"RELEASE.json purpose is not release-candidate: {data['purpose']!r}")
source_commit = data["source_commit"]
if not isinstance(source_commit, str) or not re.fullmatch(r"[a-f0-9]{40}", source_commit):
    raise SystemExit("RELEASE.json source_commit is invalid")
if expected_commit and source_commit != expected_commit:
    raise SystemExit(f"RELEASE.json source_commit mismatch (expected {expected_commit}, got {source_commit})")
archives = data["archives"]
if not isinstance(archives, dict) or not archives:
    raise SystemExit("RELEASE.json archives map is missing or empty")
for name, digest in archives.items():
    if (
        not isinstance(name, str)
        or not re.fullmatch(r"[A-Za-z0-9._-]+", name)
        or name.startswith(".")
        or ".." in name
    ):
        raise SystemExit(f"RELEASE.json contains unsafe archive key: {name!r}")
    if not isinstance(digest, str) or not re.fullmatch(r"[a-f0-9]{64}", digest):
        raise SystemExit(f"RELEASE.json contains invalid digest for {name!r}")
if archive_name not in archives:
    raise SystemExit(f"RELEASE.json does not list {archive_name}")
if archives[archive_name] != actual_sha:
    raise SystemExit(
        f"RELEASE.json digest mismatch for {archive_name} (expected {archives[archive_name]}, got {actual_sha})"
    )
PYMETA
        return
    fi

    if command -v jq >/dev/null 2>&1; then
        jq -es \
            --arg ver "$expected_version" \
            --arg arch "$archive_name" \
            --arg sha "$actual_sha" \
            --arg commit "$expected_commit" \
            '
            length == 1
            and (.[0] | (
                type == "object"
                and (keys | sort) == ["archives", "product", "purpose", "source_commit", "version"]
                and (.product | type == "string") and .product == "OpenLit"
                and (.version | type == "string") and .version == $ver
                and (.purpose | type == "string") and .purpose == "release-candidate"
                and (.source_commit | type == "string" and (contains("\n") | not) and test("^[a-f0-9]{40}$"))
                and ($commit == "" or .source_commit == $commit)
                and (.archives | type == "object" and length > 0)
                and (.archives | to_entries | all(
                    (.key | (contains("\n") | not) and test("^[A-Za-z0-9._-]+$") and (startswith(".") | not) and (contains("..") | not))
                    and (.value | type == "string" and (contains("\n") | not) and test("^[a-f0-9]{64}$"))
                ))
                and .archives[$arch] == $sha
            ))
            ' "$metadata_file" >/dev/null || die 'Signed RELEASE.json validation failed.' 1
        return
    fi

    die 'python3 or jq is required to verify signed RELEASE.json metadata.' 1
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
    # each allowlisted regular file directly with hard per-file and aggregate size caps.
    local max_file_bytes=134217728
    local max_total_bytes=268435456
    local cap_bytes=$((max_file_bytes + 1))
    local verbose_list plain_list entry seen_entries='|' count=0 total_bytes=0 file_bytes=0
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
            tar -xOf "$archive_path" -- "$name" | head -c "$cap_bytes" > "$dest_dir/$name"
        ) || die "Failed to extract $name from release archive." 1
        file_bytes="$(wc -c < "$dest_dir/$name" | tr -d '[:space:]')"
        if [[ "$file_bytes" -gt "$max_file_bytes" ]]; then
            die "Archive entry $name exceeds maximum allowed size." 1
        fi
        total_bytes=$((total_bytes + file_bytes))
        if [[ "$total_bytes" -gt "$max_total_bytes" ]]; then
            die 'Archive exceeds maximum allowed extracted size.' 1
        fi
    done
    chmod 0755 "$dest_dir/lit"
    chmod 0644 "$dest_dir/LICENSE" "$dest_dir/NOTICE.md" "$dest_dir/THIRD_PARTY_NOTICES.txt"
}

from_release=0
version_arg=''
root_dir=''
release_base_url=''
minisign_pubkey=''
source_commit=''
target_arg=''
seen_root=0
seen_base_url=0
seen_pubkey=0
seen_commit=0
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
        --source-commit)
            [[ "$seen_commit" -eq 0 && $# -ge 2 && -n "$2" ]] || { usage; exit 2; }
            source_commit="$2"
            seen_commit=1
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
    if [[ "$seen_base_url" -ne 0 || "$seen_pubkey" -ne 0 || "$seen_commit" -ne 0 || "$seen_target" -ne 0 ]]; then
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

if [[ -n "$source_commit" ]]; then
    validate_commit_sha "$source_commit"
fi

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

# Reject whitespace, control characters, query/fragment, userinfo, backslashes, curl globs, and traversal segments.
bad_chars_re='[[:space:][:cntrl:]\\?#@{}]'
if [[ "$base_url" =~ $bad_chars_re ]]; then
    die "Invalid release base URL: $base_url" 2
fi
base_url_lower="$(printf '%s' "$base_url" | tr '[:upper:]' '[:lower:]')"
case "$base_url_lower" in
    *"/../"*|*/..|*"/./"*|*/.|*"%2e"*|*"%2f"*|*"%5c"*)
        die "Release base URL must not contain path traversal or encoded separators: $base_url" 2
        ;;
esac

# Strip trailing slashes so file joining is canonical.
while [[ "$base_url" == */ ]]; do
    base_url="${base_url%/}"
done

https_re='^https://[A-Za-z0-9.-]+(:[0-9]+)?(/[^[:space:]]*)?$'
loopback_http_re='^http://(127\.0\.0\.1|localhost|\[::1\])(:[0-9]+)?(/[^[:space:]]*)?$'
file_url_re='^file:///[^[:space:]]*$'

# Reject bracket characters outside the exact literal IPv6 loopback host [::1].
if [[ "${base_url:0:12}" == 'http://[::1]' ]]; then
    url_no_ipv6_loopback="${base_url:12}"
else
    url_no_ipv6_loopback="$base_url"
fi
case "$url_no_ipv6_loopback" in
    *'['*|*']'*)
        die "Release base URL must not contain curl glob brackets: $base_url" 2
        ;;
esac

if [[ "$base_url" =~ $https_re ]]; then
    curl_proto_args=(--proto '=https' --proto-redir '=https' --tlsv1.2 --location --max-redirs 5)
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
archive_sig_name="${archive_name}.minisig"
sums_name='SHA256SUMS'
sums_sig_name='SHA256SUMS.minisig'
release_name='RELEASE.json'
release_sig_name='RELEASE.json.minisig'

tmpdir="$(mktemp -d "${TMPDIR:-/tmp}/openlit-release.XXXXXX")"
chmod 700 "$tmpdir"
staged_files=()
cleanup() {
    local f
    if [[ ${#staged_files[@]} -gt 0 ]]; then
        for f in "${staged_files[@]}"; do
            rm -f -- "$f"
        done
    fi
    rm -rf -- "$tmpdir"
}
trap cleanup EXIT INT TERM HUP

download_asset() {
    local name="$1"
    local dest="$tmpdir/$name"
    local url="${base_url}/${name}"
    # -q must be first to ignore ambient .curlrc; --globoff disables curl URL expansion.
    curl -q --globoff "${curl_proto_args[@]}" --fail --silent --show-error \
        --connect-timeout 15 --max-time 120 --max-filesize 268435456 \
        --output "$dest" -- "$url"
    check_regular_nonempty_file "$dest" "Downloaded $name"
}

download_asset "$archive_name"
download_asset "$archive_sig_name"
download_asset "$sums_name"
download_asset "$sums_sig_name"
download_asset "$release_name"
download_asset "$release_sig_name"

archive_path="$tmpdir/$archive_name"
archive_sig_path="$tmpdir/$archive_sig_name"
sums_path="$tmpdir/$sums_name"
sums_sig_path="$tmpdir/$sums_sig_name"
release_path="$tmpdir/$release_name"
release_sig_path="$tmpdir/$release_sig_name"

# 1. Authenticate archive, SHA256SUMS, and RELEASE.json BEFORE parsing metadata or extracting.
if ! minisign -V -H -q -p "$pubkey_path" -x "$archive_sig_path" -m "$archive_path"; then
    die "Minisign signature verification failed for $archive_name." 1
fi
if ! minisign -V -H -q -p "$pubkey_path" -x "$sums_sig_path" -m "$sums_path"; then
    die "Minisign signature verification failed for $sums_name." 1
fi
if ! minisign -V -H -q -p "$pubkey_path" -x "$release_sig_path" -m "$release_path"; then
    die "Minisign signature verification failed for $release_name." 1
fi

# 2. Verify SHA-256 digest and signed release metadata bind the archive to the requested version.
actual_sha="$(compute_sha256 "$archive_path")"
verify_sha256sums "$sums_path" "$archive_name" "$actual_sha"
verify_release_metadata "$release_path" "$version" "$archive_name" "$actual_sha" "$source_commit"

# 3. Validate every archive entry and extract into an isolated temporary directory.
extract_dir="$tmpdir/extract"
mkdir -m 700 -- "$extract_dir"
extract_verified_archive "$archive_path" "$extract_dir"

for expected_file in lit LICENSE NOTICE.md THIRD_PARTY_NOTICES.txt; do
    check_regular_nonempty_file "$extract_dir/$expected_file" "Extracted $expected_file"
done

# 4. Validate the install root and every path component (no symlinks),
#    preflight all targets, stage every file, then publish notices before lit.
INSTALL_ROOT_RESOLVED=''
prepare_safe_install_root "$install_root"
install_root="$INSTALL_ROOT_RESOLVED"
bin_dir="$install_root/bin"
share_dir="$install_root/share"
doc_parent="$share_dir/doc"
doc_dir="$doc_parent/openlit"
ensure_real_directory "$bin_dir"
ensure_real_directory "$share_dir"
ensure_real_directory "$doc_parent"
ensure_real_directory "$doc_dir"

stage_install_file() {
    local src="$1"
    local dir="$2"
    local name="$3"
    local mode="$4"
    local dest="$dir/$name"
    [[ ! -d "$dest" ]] || die "Refusing to replace directory with file: $dest" 1
    local tmp
    tmp="$(mktemp "$dir/.${name}.tmp.XXXXXX")"
    staged_files+=("$tmp")
    install -m "$mode" -- "$src" "$tmp"
    STAGED_TMP="$tmp"
}

STAGED_TMP=''
stage_install_file "$extract_dir/LICENSE" "$doc_dir" 'LICENSE' '0644'
staged_license="$STAGED_TMP"
stage_install_file "$extract_dir/NOTICE.md" "$doc_dir" 'NOTICE.md' '0644'
staged_notice="$STAGED_TMP"
stage_install_file "$extract_dir/THIRD_PARTY_NOTICES.txt" "$doc_dir" 'THIRD_PARTY_NOTICES.txt' '0644'
staged_third_party="$STAGED_TMP"
stage_install_file "$extract_dir/lit" "$bin_dir" 'lit' '0755'
staged_lit="$STAGED_TMP"

mv -f -- "$staged_license" "$doc_dir/LICENSE"
mv -f -- "$staged_notice" "$doc_dir/NOTICE.md"
mv -f -- "$staged_third_party" "$doc_dir/THIRD_PARTY_NOTICES.txt"
mv -f -- "$staged_lit" "$bin_dir/lit"

echo "Verified and installed OpenLit $version ($target) to $bin_dir/lit"
echo "License and notices installed to $doc_dir"
echo 'Run lit --version from that directory. See docs/INSTALL.md for setup details.'
