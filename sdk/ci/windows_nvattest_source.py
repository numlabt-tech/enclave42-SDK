# SPDX-License-Identifier: Apache-2.0
"""CI-only: prepare the pinned NVIDIA attestation-sdk source for the Windows
(nvattest.exe), macOS and Linux (nvattest) builds (never imported by the
installed enclave42 package). Every platform builds the same source with the
same patches and the same vcpkg baseline.

Usage:
  python ci/windows_nvattest_source.py pins
      Print NVIDIA_COMMIT=<sha> and VCPKG_COMMIT=<sha> (for $GITHUB_OUTPUT).
      Both come from files already in the repository: EXPECTED["source_commit"]
      in packaged_nvattest.py and builtin-baseline in nvat_runtime/windows/vcpkg.json,
      which nvat_runtime/macos/vcpkg.json and nvat_runtime/linux/vcpkg.json
      must repeat exactly.
  python ci/windows_nvattest_source.py apply <nvidia-source-dir>
      Check that <nvidia-source-dir> is a clean checkout of the pinned commit,
      check each patch against its pinned SHA-256, then apply them in order.

Patches are hashed with LF line endings: a Windows checkout with
core.autocrlf=true gives CRLF files, which is not a different patch.
"""

from __future__ import annotations

import hashlib
import json
import re
import subprocess
import sys
import tempfile
from pathlib import Path

from windows_nvattest_finalize import BACKEND, SOURCE, FinalizeError, pinned_metadata, require

PATCH_DIR = BACKEND / "nvat_runtime" / "patches"
VCPKG_MANIFEST = BACKEND / "nvat_runtime" / "windows" / "vcpkg.json"
MACOS_VCPKG_MANIFEST = BACKEND / "nvat_runtime" / "macos" / "vcpkg.json"
LINUX_VCPKG_MANIFEST = BACKEND / "nvat_runtime" / "linux" / "vcpkg.json"

# Applied in this order on every platform. 0001 bounds the RIM/OCSP HTTP
# retries and timeouts and adds in-process RIM/OCSP caches; 0002 is the
# portability patch on top of it (Windows port, plus the encode_base64 fix
# and the static-build CMake fix that the macOS and Linux builds also need).
PATCHES = (
    (
        "0001-enclave42-bounded-http-and-caches.patch",
        "d472ed6d889fc11643913efb95e4ea35a79d329b41bb951abb1a33108a20a667",
    ),
    (
        "0002-windows-port.patch",
        "e5641cabdd37120d5651052d011c30050296e536f825701b6d4af73223842a81",
    ),
)

_SHA1 = re.compile(r"[0-9a-f]{40}")


def pins(
    source_path: Path = SOURCE,
    vcpkg_manifest: Path = VCPKG_MANIFEST,
    macos_vcpkg_manifest: Path = MACOS_VCPKG_MANIFEST,
    linux_vcpkg_manifest: Path = LINUX_VCPKG_MANIFEST,
) -> dict:
    nvidia_commit = pinned_metadata(source_path.read_text("utf-8"))["source_commit"]
    vcpkg_commit = json.loads(vcpkg_manifest.read_text("utf-8")).get("builtin-baseline", "")
    macos_commit = json.loads(macos_vcpkg_manifest.read_text("utf-8")).get("builtin-baseline", "")
    linux_commit = json.loads(linux_vcpkg_manifest.read_text("utf-8")).get("builtin-baseline", "")
    require(_SHA1.fullmatch(nvidia_commit) is not None, f"NVIDIA source_commit is not a full commit id: {nvidia_commit!r}")
    require(_SHA1.fullmatch(vcpkg_commit) is not None, f"vcpkg builtin-baseline is not a full commit id: {vcpkg_commit!r}")
    require(
        macos_commit == vcpkg_commit,
        f"macOS vcpkg builtin-baseline {macos_commit!r} differs from the Windows one {vcpkg_commit!r}",
    )
    require(
        linux_commit == vcpkg_commit,
        f"Linux vcpkg builtin-baseline {linux_commit!r} differs from the Windows one {vcpkg_commit!r}",
    )
    return {"NVIDIA_COMMIT": nvidia_commit, "VCPKG_COMMIT": vcpkg_commit}


def normalized_patch(path: Path, expected_sha256: str) -> bytes:
    data = path.read_bytes().replace(b"\r\n", b"\n")
    actual = hashlib.sha256(data).hexdigest()
    require(actual == expected_sha256, f"{path.name}: sha256 {actual}, pinned {expected_sha256}")
    return data


def _git(source_dir: Path, *args: str) -> str:
    result = subprocess.run(
        ["git", "-C", str(source_dir), *args], capture_output=True, text=True, check=False
    )
    require(result.returncode == 0, f"git {' '.join(args)} failed: {result.stdout}{result.stderr}".strip())
    return result.stdout


def apply(source_dir: Path, patch_dir: Path = PATCH_DIR, source_path: Path = SOURCE) -> None:
    commit = pinned_metadata(source_path.read_text("utf-8"))["source_commit"]
    head = _git(source_dir, "rev-parse", "HEAD").strip()
    require(head == commit, f"NVIDIA source is at {head}, pinned {commit}")
    require(_git(source_dir, "status", "--porcelain") == "", "NVIDIA source checkout is not clean")

    patches = [(name, normalized_patch(patch_dir / name, sha)) for name, sha in PATCHES]
    with tempfile.TemporaryDirectory(prefix="enclave42-nvat-patches-") as tmp:
        for name, data in patches:
            patch_file = Path(tmp) / name
            patch_file.write_bytes(data)
            _git(source_dir, "apply", "--check", str(patch_file))
            _git(source_dir, "apply", str(patch_file))
            print(f"applied {name}")


def main(argv: list) -> int:
    try:
        if len(argv) == 2 and argv[1] == "pins":
            for key, value in pins().items():
                print(f"{key}={value}")
            return 0
        if len(argv) == 3 and argv[1] == "apply":
            apply(Path(argv[2]))
            return 0
    except (FinalizeError, OSError, ValueError) as exc:
        print(f"::error::{exc}")
        return 1
    print("usage: windows_nvattest_source.py pins | apply <nvidia-source-dir>", file=sys.stderr)
    return 2


if __name__ == "__main__":
    sys.exit(main(sys.argv))
