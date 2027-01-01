#!/usr/bin/env bash
# Builds nvattest (NVIDIA attestation SDK CLI) for macos_arm64 or macos_x86_64.
#
# The NVIDIA dependencies (OpenSSL, curl, libxml2, xmlsec, zlib) come from
# vcpkg and are linked statically: the result depends only on libraries and
# frameworks shipped with macOS, so delocate has nothing to vendor. The binary
# is then given an ad-hoc code signature (required to run on Apple Silicon;
# applied to x86_64 too so that both targets ship the same kind of binary).
#
# Usage: build-nvattest.sh <nvidia-source-dir> <build-dir> <macos_arm64|macos_x86_64>
#   <nvidia-source-dir>: NVIDIA/attestation-sdk at the pinned commit, with
#   ../patches/0001-*.patch and ../patches/0002-windows-port.patch applied
#   (0002 also carries the encode_base64 fix and the static-build CMake fix;
#   its Windows-specific parts are guarded and inert on macOS).
# Requires: VCPKG_ROOT (vcpkg checkout at vcpkg.json's builtin-baseline),
# Xcode command line tools, CMake, Ninja, autotools (for vcpkg ports), and the
# pinned Rust toolchain on PATH (regorus, a dependency of the NVIDIA SDK).
# Written for bash 3.2 (the macOS system bash).

set -euo pipefail

if [ $# -ne 3 ]; then
  echo "Usage: $0 <nvidia-source-dir> <build-dir> <macos_arm64|macos_x86_64>" >&2
  exit 2
fi
SRC=$1
OUT=$2
TARGET=$3
HERE=$(cd "$(dirname "$0")" && pwd)
: "${VCPKG_ROOT:?VCPKG_ROOT is not set}"

case "$TARGET" in
  macos_arm64)
    TRIPLET=arm64-osx-nvat
    ARCH=arm64
    MIN_MACOS=11.0
    ;;
  macos_x86_64)
    TRIPLET=x64-osx-nvat
    ARCH=x86_64
    MIN_MACOS=10.15
    ;;
  *)
    echo "unsupported target: $TARGET" >&2
    exit 2
    ;;
esac
# Applies to the C/C++ compiler and to cargo (regorus) alike.
export MACOSX_DEPLOYMENT_TARGET=$MIN_MACOS

INSTALLED="$OUT/vcpkg_installed"
"$VCPKG_ROOT/vcpkg" install \
  --triplet "$TRIPLET" \
  --overlay-triplets="$HERE/triplets" \
  --x-manifest-root="$HERE" \
  --x-install-root="$INSTALLED"

export PKG_CONFIG_PATH="$INSTALLED/$TRIPLET/lib/pkgconfig"

# --compile-no-warning-as-error: NVIDIA's CLI turns warnings into errors, and
# Apple's clang may warn where the compiler NVIDIA tests with does not.
cmake -S "$SRC/nv-attestation-cli" -B "$OUT" -G Ninja \
  --compile-no-warning-as-error \
  -DCMAKE_BUILD_TYPE=Release \
  -DCMAKE_TOOLCHAIN_FILE="$VCPKG_ROOT/scripts/buildsystems/vcpkg.cmake" \
  -DVCPKG_TARGET_TRIPLET="$TRIPLET" \
  -DVCPKG_OVERLAY_TRIPLETS="$HERE/triplets" \
  -DVCPKG_INSTALLED_DIR="$INSTALLED" \
  -DVCPKG_MANIFEST_MODE=OFF \
  -DPKG_CONFIG_EXECUTABLE="$INSTALLED/$TRIPLET/tools/pkgconf/pkgconf" \
  -DUSE_SYSTEM_DEPS=ON \
  -DBUILD_SHARED_LIBS=OFF \
  -DBUILD_TESTING=OFF \
  -DCMAKE_OSX_ARCHITECTURES="$ARCH" \
  -DCMAKE_OSX_DEPLOYMENT_TARGET="$MIN_MACOS"

# regorus ships no Cargo.lock: without this pinned one, cargo would link the
# newest crate versions of the day instead of the reviewed set listed in
# NATIVE_LIBRARY_NOTICES.txt. The build must not change it.
REGORUS_LOCK="$HERE/../regorus/Cargo.lock"
REGORUS_FFI="$OUT/_deps/regorus-src/bindings/ffi"
test -f "$REGORUS_FFI/Cargo.toml"
cp "$REGORUS_LOCK" "$REGORUS_FFI/Cargo.lock"

cmake --build "$OUT" --target nvattest
cmp -s "$REGORUS_LOCK" "$REGORUS_FFI/Cargo.lock" || { echo "regorus Cargo.lock changed during the build" >&2; exit 1; }

# Ad-hoc signature, replacing the linker's: macos_nvattest_finalize.py
# fingerprints the binary AFTER this step, so the sealed SHA-256 covers it.
codesign --force --sign - "$OUT/nvattest"
codesign --verify --strict "$OUT/nvattest"

"$OUT/nvattest" version
