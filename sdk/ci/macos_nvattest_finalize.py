#!/usr/bin/env python3
"""Stage and seal the CI-built nvattest into a macOS wheel source.

Usage: python ci/macos_nvattest_finalize.py <path/to/nvattest> <macos_arm64|macos_x86_64>

Run from sdk/ BEFORE the wheel is built, on the macOS runner that built the
binary. In order, it:
  1. checks the file is a thin 64-bit Mach-O executable for the target's
     architecture (never a universal/fat binary: one runtime per wheel);
  2. checks every library it loads ships with macOS (/usr/lib/ or
     /System/Library/): the NVIDIA dependencies are linked statically;
  3. checks its minimum macOS version is not above the target's floor
     (11.0 for arm64, 10.15 for x86_64);
  4. checks it carries a code signature (required to run on Apple Silicon)
     and, on a macOS host, that `codesign --verify --strict` accepts it;
  5. checks `nvattest version` reports the NVIDIA version pinned in
     packaged_nvattest.py (on a macOS host of the same architecture);
  6. copies it to confidential/providers/backend_01/native/<target>/ with
     the nvat_manifest.json packaged_nvattest.py expects;
  7. seals its SHA-256 into packaged_nvattest.py by replacing the single
     `MACOS_NVATTEST_SHA256 = None  # MACOS_FINALIZE` marker.

Fails closed (exit 1, nothing half-written is trusted) on any mismatch.
Prints the SHA-256, and appends it to $GITHUB_STEP_SUMMARY when set.
"""
from __future__ import annotations

import hashlib
import json
import os
from pathlib import Path
import platform
import struct
import subprocess
import sys

from windows_nvattest_finalize import BACKEND, SOURCE, FinalizeError, pinned_metadata

NATIVE_ROOT = BACKEND / "native"
MARKER = "MACOS_NVATTEST_SHA256 = None  # MACOS_FINALIZE"
SEALED = 'MACOS_NVATTEST_SHA256 = "{}"  # MACOS_FINALIZE (sealed by sdk/ci/macos_nvattest_finalize.py)'

MH_MAGIC_64 = 0xFEEDFACF
FAT_MAGICS = (0xCAFEBABE, 0xBEBAFECA, 0xCAFEBABF, 0xBFBAFECA)
MH_EXECUTE = 0x2
CPU_TYPE_X86_64 = 0x01000007
CPU_TYPE_ARM64 = 0x0100000C
PLATFORM_MACOS = 1

LC_REQ_DYLD = 0x80000000
LC_LOAD_DYLIB = 0xC
LC_LOAD_WEAK_DYLIB = 0x18 | LC_REQ_DYLD
LC_REEXPORT_DYLIB = 0x1F | LC_REQ_DYLD
LC_LAZY_LOAD_DYLIB = 0x20
LC_LOAD_UPWARD_DYLIB = 0x23 | LC_REQ_DYLD
LC_CODE_SIGNATURE = 0x1D
LC_VERSION_MIN_MACOSX = 0x24
LC_BUILD_VERSION = 0x32
DYLIB_COMMANDS = (LC_LOAD_DYLIB, LC_LOAD_WEAK_DYLIB, LC_REEXPORT_DYLIB, LC_LAZY_LOAD_DYLIB, LC_LOAD_UPWARD_DYLIB)

# Target -> (Mach-O CPU type, `uname -m` value, highest accepted minimum macOS).
TARGETS = {
    "macos_arm64": (CPU_TYPE_ARM64, "arm64", (11, 0)),
    "macos_x86_64": (CPU_TYPE_X86_64, "x86_64", (10, 15)),
}

# Libraries that ship with every supported macOS version. Anything else
# (Homebrew, @rpath, @loader_path, a vendored dylib) would have to be
# installed or bundled, which this build forbids.
SYSTEM_LIBRARY_PREFIXES = ("/usr/lib/", "/System/Library/")


def require(ok: bool, message: str) -> None:
    if not ok:
        raise FinalizeError("MACOS_NVATTEST_SEAL_BLOCKED: " + message)


def _version(encoded: int) -> tuple:
    """Mach-O versions are encoded as xxxx.yy.zz in nibbles."""
    return (encoded >> 16, (encoded >> 8) & 0xFF)


def macho_info(data: bytes) -> dict:
    """CPU type, loaded libraries, minimum macOS version and signature
    presence of a thin 64-bit Mach-O executable. Raises FinalizeError on
    anything else (fat/universal, 32-bit, not an executable, malformed)."""
    require(len(data) >= 32, "file too short for a Mach-O header")
    magic = struct.unpack_from("<I", data, 0)[0]
    require(magic not in FAT_MAGICS, "universal (fat) binary: each wheel bundles exactly one architecture")
    require(magic == MH_MAGIC_64, f"not a 64-bit little-endian Mach-O file (magic {magic:#x})")
    cputype, _, filetype, ncmds, sizeofcmds, _, _ = struct.unpack_from("<iIIIIII", data, 4)
    require(filetype == MH_EXECUTE, f"not an executable (Mach-O filetype {filetype:#x})")
    require(32 + sizeofcmds <= len(data), "load commands extend past the end of the file")

    libraries, minimum, signed = [], None, False
    offset = 32
    for _ in range(ncmds):
        require(offset + 8 <= 32 + sizeofcmds, "truncated load command")
        cmd, cmdsize = struct.unpack_from("<II", data, offset)
        require(cmdsize >= 8 and offset + cmdsize <= 32 + sizeofcmds, f"malformed load command {cmd:#x}")
        if cmd in DYLIB_COMMANDS:
            name_offset = struct.unpack_from("<I", data, offset + 8)[0]
            require(8 <= name_offset < cmdsize, "malformed dylib load command")
            raw = data[offset + name_offset:offset + cmdsize]
            libraries.append(raw.split(b"\0", 1)[0].decode("utf-8"))
        elif cmd == LC_BUILD_VERSION:
            build_platform, minos = struct.unpack_from("<II", data, offset + 8)
            require(build_platform == PLATFORM_MACOS, f"built for platform {build_platform}, not macOS")
            minimum = _version(minos)
        elif cmd == LC_VERSION_MIN_MACOSX:
            minimum = _version(struct.unpack_from("<I", data, offset + 8)[0])
        elif cmd == LC_CODE_SIGNATURE:
            signed = True
        offset += cmdsize
    require(minimum is not None, "no minimum macOS version recorded (LC_BUILD_VERSION)")
    return {"cputype": cputype, "libraries": libraries, "minimum_macos": minimum, "signed": signed}


def is_system_library(path: str) -> bool:
    return path.startswith(SYSTEM_LIBRARY_PREFIXES)


def _on_macos_host(machine: str) -> bool:
    return platform.system() == "Darwin" and platform.machine() == machine


def check_signature(binary: Path, machine: str) -> None:
    if platform.system() != "Darwin":
        print("codesign check skipped (not a macOS host)")
        return
    result = subprocess.run(
        ["codesign", "--verify", "--strict", str(binary)], capture_output=True, text=True, timeout=60, check=False
    )
    require(result.returncode == 0, f"codesign rejects the binary: {(result.stdout + result.stderr).strip()}")


def check_version(binary: Path, nvidia_version: str, machine: str) -> None:
    if not _on_macos_host(machine):
        print("nvattest version check skipped (not a macOS host of this architecture)")
        return
    result = subprocess.run([str(binary), "version"], capture_output=True, text=True, timeout=60, check=False)
    output = (result.stdout + result.stderr).strip()
    print(f"nvattest version: {output}")
    require(result.returncode == 0, f"`nvattest version` exited {result.returncode}")
    require(
        output.startswith(f"nvattest {nvidia_version} (Darwin/"),
        f"expected nvattest {nvidia_version}, got {output!r}",
    )


def finalize(binary: Path, target: str, source_path: Path = SOURCE, native_root: Path = NATIVE_ROOT) -> str:
    require(target in TARGETS, f"unknown macOS target {target!r}")
    cputype, machine, max_minimum = TARGETS[target]
    require(binary.is_file() and not binary.is_symlink(), f"{binary} is not a regular file")
    data = binary.read_bytes()

    info = macho_info(data)
    require(info["cputype"] == cputype, f"architecture {info['cputype']:#x} does not match {target}")
    print("linked libraries: " + ", ".join(info["libraries"]))
    foreign = sorted(lib for lib in info["libraries"] if not is_system_library(lib))
    require(not foreign, "links non-system libraries: " + ", ".join(foreign))
    minimum = info["minimum_macos"]
    print(f"minimum macOS: {minimum[0]}.{minimum[1]}")
    require(minimum <= max_minimum, f"requires macOS {minimum[0]}.{minimum[1]}, above the {target} floor")
    require(info["signed"], "no code signature (LC_CODE_SIGNATURE): build-nvattest.sh signs every target ad hoc")
    check_signature(binary, machine)

    source = source_path.read_text("utf-8")
    require(source.count(MARKER) == 1, "packaged_nvattest.py must contain the unsealed marker exactly once")
    metadata = pinned_metadata(source)
    check_version(binary, metadata["nvidia_version"], machine)

    sha256 = hashlib.sha256(data).hexdigest()
    manifest = {
        "platform": target,
        "nvidia_version": metadata["nvidia_version"],
        "source_commit": metadata["source_commit"],
        "sha256": {"nvattest": sha256},
    }
    native_dir = native_root / target
    native_dir.mkdir(parents=True, exist_ok=True)
    staged = native_dir / "nvattest"
    staged.write_bytes(data)
    os.chmod(staged, 0o755)
    (native_dir / "nvat_manifest.json").write_text(json.dumps(manifest, indent=2) + "\n", "utf-8")
    source_path.write_text(source.replace(MARKER, SEALED.format(sha256)), "utf-8")

    # Re-read everything that was written: never trust the write itself.
    require(hashlib.sha256(staged.read_bytes()).hexdigest() == sha256, "staged copy differs")
    require(json.loads((native_dir / "nvat_manifest.json").read_text("utf-8")) == manifest, "manifest differs")
    require(source_path.read_text("utf-8").count(SEALED.format(sha256)) == 1, "seal not written")
    return sha256


def main(argv: list) -> int:
    if len(argv) != 3:
        print(__doc__.strip().splitlines()[2], file=sys.stderr)
        return 2
    try:
        sha256 = finalize(Path(argv[1]), argv[2])
    except (FinalizeError, OSError, ValueError, UnicodeDecodeError, struct.error, subprocess.TimeoutExpired) as exc:
        print(f"::error::{exc}")
        return 1
    print(f"MACOS_NVATTEST_SHA256={sha256}")
    summary = os.environ.get("GITHUB_STEP_SUMMARY")
    if summary:
        with open(summary, "a", encoding="utf-8") as f:
            f.write(f"### nvattest ({argv[2]})\n\nSHA-256: `{sha256}`\n")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
