#!/usr/bin/env bash
# The Minisign 0.12 macOS binary distribution is arm64 only. Build the
# Intel runner's test tool outside the package tree using the pinned sources.
# Both dependencies are ISC licensed. Neither is shipped in OpenLit archives.
set -euo pipefail
work=$(mktemp -d "${RUNNER_TEMP:?}/minisign-build.XXXXXX")
cd "$work"
prefix="$work/install"
curl --fail --silent --show-error --location --retry 3 --max-time 120 \
  https://github.com/jedisct1/libsodium/releases/download/1.0.22-RELEASE/libsodium-1.0.22.tar.gz \
  -o libsodium-1.0.22.tar.gz
curl --fail --silent --show-error --location --retry 3 --max-time 120 \
  https://github.com/jedisct1/minisign/archive/refs/tags/0.12.tar.gz \
  -o minisign.tar.gz

# Pins independently match the corresponding Homebrew source formulae.
shasum -a 256 -c - <<'SUMS'
adbdd8f16149e81ac6078a03aca6fc03b592b89ef7b5ed83841c086191be3349  libsodium-1.0.22.tar.gz
796dce1376f9bcb1a19ece729c075c47054364355fe0c0c1ebe5104d508c7db0  minisign.tar.gz
SUMS
tar -xzf libsodium-1.0.22.tar.gz
tar -xzf minisign.tar.gz
(
  cd libsodium-1.0.22
  ./configure --prefix="$prefix" --disable-shared
  make -j4
  make install
)
cmake -S minisign-0.12 -B build -DCMAKE_BUILD_TYPE=Release \
  -DCMAKE_INSTALL_PREFIX="$prefix" -DSODIUM_INCLUDE_DIR="$prefix/include" \
  -DSODIUM_LIBRARY="$prefix/lib/libsodium.a"
cmake --build build -j4
cmake --install build
"$prefix/bin/minisign" -v | grep -Fx 'minisign 0.12'
echo "$prefix/bin" >> "${GITHUB_PATH:?}"
