#!/usr/bin/env python3
"""Stage and seal the CI-built nvattest.exe into the windows_x86_64 wheel source.

Usage: python ci/windows_nvattest_finalize.py <path/to/nvattest.exe>

Run from sdk/ BEFORE the wheel is built, on the Windows runner that built the
binary. In order, it:
  1. checks the file is an x86-64 Windows executable (PE32+, AMD64);
  2. checks every DLL it imports is a Windows system DLL (the build is fully
     static: no Visual C++ runtime, no vendored library);
  3. checks `nvattest.exe version` reports the NVIDIA version pinned in
     packaged_nvattest.py (when the host can run it);
  4. copies it to confidential/providers/backend_01/native/windows_x86_64/
     with the nvat_manifest.json packaged_nvattest.py expects;
  5. seals its SHA-256 into packaged_nvattest.py by replacing the single
     `WINDOWS_NVATTEST_SHA256 = None  # WINDOWS_FINALIZE` marker.

Fails closed (exit 1, nothing half-written is trusted) on any mismatch.
Prints the SHA-256, and appends it to $GITHUB_STEP_SUMMARY when set.
"""
from __future__ import annotations

import ast
import hashlib
import json
import os
from pathlib import Path
import struct
import subprocess
import sys

SDK = Path(__file__).resolve().parents[1]
BACKEND = SDK / "confidential" / "providers" / "backend_01"
SOURCE = BACKEND / "packaged_nvattest.py"
NATIVE_DIR = BACKEND / "native" / "windows_x86_64"
MARKER = "WINDOWS_NVATTEST_SHA256 = None  # WINDOWS_FINALIZE"
SEALED = 'WINDOWS_NVATTEST_SHA256 = "{}"  # WINDOWS_FINALIZE (sealed by sdk/ci/windows_nvattest_finalize.py)'

# DLLs that ship with every supported Windows version. Anything else (the
# Visual C++ runtime, the UCRT redistributable, a third-party DLL) would have
# to be installed or vendored next to the binary, which this build forbids.
SYSTEM_DLLS = frozenset(
    name.lower()
    for name in (
        "advapi32.dll",
        "bcrypt.dll",
        "bcryptprimitives.dll",
        "crypt32.dll",
        "gdi32.dll",
        "iphlpapi.dll",
        "kernel32.dll",
        "normaliz.dll",
        "ntdll.dll",
        "ole32.dll",
        "oleaut32.dll",
        "rpcrt4.dll",
        "secur32.dll",
        "shell32.dll",
        "user32.dll",
        "userenv.dll",
        "wldap32.dll",
        "ws2_32.dll",
    )
)

# Windows API sets (api-ms-win-core-*) are OS contracts resolved by the loader
# itself. api-ms-win-crt-* (the C runtime) are NOT accepted: a static build
# never imports them.
SYSTEM_API_SET_PREFIX = "api-ms-win-core-"


def is_system_dll(name: str) -> bool:
    lowered = name.lower()
    return lowered in SYSTEM_DLLS or lowered.startswith(SYSTEM_API_SET_PREFIX)


IMAGE_FILE_MACHINE_AMD64 = 0x8664
PE32_PLUS_MAGIC = 0x20B


class FinalizeError(Exception):
    pass


def require(ok: bool, message: str) -> None:
    if not ok:
        raise FinalizeError("WINDOWS_NVATTEST_SEAL_BLOCKED: " + message)


def _rva_to_offset(rva: int, sections: list) -> int:
    for virtual_address, virtual_size, raw_pointer, raw_size in sections:
        if virtual_address <= rva < virtual_address + max(virtual_size, raw_size):
            return raw_pointer + (rva - virtual_address)
    raise FinalizeError(f"WINDOWS_NVATTEST_SEAL_BLOCKED: RVA {rva:#x} outside every section")


def _c_string(data: bytes, offset: int) -> str:
    end = data.index(b"\0", offset)
    return data[offset:end].decode("ascii")


def pe_imported_dlls(data: bytes) -> list:
    """Names of the DLLs an x86-64 PE image imports (normal and delay-load).
    Raises FinalizeError if the image is not a PE32+ AMD64 executable."""
    require(len(data) > 0x40 and data[:2] == b"MZ", "not a Windows executable (no MZ header)")
    pe = struct.unpack_from("<I", data, 0x3C)[0]
    require(data[pe:pe + 4] == b"PE\0\0", "not a Windows executable (no PE signature)")
    machine, section_count = struct.unpack_from("<HH", data, pe + 4)
    optional_size = struct.unpack_from("<H", data, pe + 20)[0]
    require(machine == IMAGE_FILE_MACHINE_AMD64, f"not an x86-64 executable (machine {machine:#x})")
    optional = pe + 24
    require(struct.unpack_from("<H", data, optional)[0] == PE32_PLUS_MAGIC, "not a PE32+ image")

    sections = []
    table = optional + optional_size
    for i in range(section_count):
        virtual_size, virtual_address, raw_size, raw_pointer = struct.unpack_from(
            "<IIII", data, table + 40 * i + 8
        )
        sections.append((virtual_address, virtual_size, raw_pointer, raw_size))

    directories = optional + 112  # PE32+ data directories

    def directory(index):
        return struct.unpack_from("<II", data, directories + 8 * index)

    names = []
    import_rva, _ = directory(1)
    if import_rva:
        offset = _rva_to_offset(import_rva, sections)
        while True:
            descriptor = struct.unpack_from("<IIIII", data, offset)
            if not any(descriptor):
                break
            names.append(_c_string(data, _rva_to_offset(descriptor[3], sections)))
            offset += 20
    delay_rva, _ = directory(13)
    if delay_rva:
        offset = _rva_to_offset(delay_rva, sections)
        while True:
            descriptor = struct.unpack_from("<IIIIIIII", data, offset)
            if not any(descriptor):
                break
            names.append(_c_string(data, _rva_to_offset(descriptor[1], sections)))
            offset += 32
    return names


def pinned_metadata(source: str) -> dict:
    """EXPECTED["nvidia_version"] / ["source_commit"] from packaged_nvattest.py,
    read with ast (never imported, so nothing in the SDK runs here)."""
    for node in ast.parse(source).body:
        if isinstance(node, ast.Assign) and any(
            isinstance(t, ast.Name) and t.id == "EXPECTED" for t in node.targets
        ):
            expected = ast.literal_eval(node.value)
            return {k: expected[k] for k in ("nvidia_version", "source_commit")}
    raise FinalizeError("WINDOWS_NVATTEST_SEAL_BLOCKED: EXPECTED not found in packaged_nvattest.py")


def check_version(binary: Path, nvidia_version: str) -> None:
    if os.name != "nt":
        print("nvattest version check skipped (not a Windows host)")
        return
    result = subprocess.run(
        [str(binary), "version"], capture_output=True, text=True, timeout=60, check=False
    )
    output = (result.stdout + result.stderr).strip()
    print(f"nvattest version: {output}")
    require(result.returncode == 0, f"`nvattest.exe version` exited {result.returncode}")
    require(
        output.startswith(f"nvattest {nvidia_version} (Windows/"),
        f"expected nvattest {nvidia_version}, got {output!r}",
    )


def finalize(binary: Path, source_path: Path = SOURCE, native_dir: Path = NATIVE_DIR) -> str:
    require(binary.is_file() and not binary.is_symlink(), f"{binary} is not a regular file")
    data = binary.read_bytes()

    imported = pe_imported_dlls(data)
    print("imported DLLs: " + ", ".join(sorted(imported, key=str.lower)))
    foreign = sorted({name for name in imported if not is_system_dll(name)}, key=str.lower)
    require(not foreign, "imports non-system DLLs: " + ", ".join(foreign))

    source = source_path.read_text("utf-8")
    require(source.count(MARKER) == 1, "packaged_nvattest.py must contain the unsealed marker exactly once")
    metadata = pinned_metadata(source)
    check_version(binary, metadata["nvidia_version"])

    sha256 = hashlib.sha256(data).hexdigest()
    manifest = {
        "platform": "windows_x86_64",
        "nvidia_version": metadata["nvidia_version"],
        "source_commit": metadata["source_commit"],
        "sha256": {"nvattest.exe": sha256},
    }
    native_dir.mkdir(parents=True, exist_ok=True)
    (native_dir / "nvattest.exe").write_bytes(data)
    (native_dir / "nvat_manifest.json").write_text(json.dumps(manifest, indent=2) + "\n", "utf-8")
    source_path.write_text(source.replace(MARKER, SEALED.format(sha256)), "utf-8")

    # Re-read everything that was written: never trust the write itself.
    require(hashlib.sha256((native_dir / "nvattest.exe").read_bytes()).hexdigest() == sha256, "staged copy differs")
    require(json.loads((native_dir / "nvat_manifest.json").read_text("utf-8")) == manifest, "manifest differs")
    require(source_path.read_text("utf-8").count(SEALED.format(sha256)) == 1, "seal not written")
    return sha256


def main(argv: list) -> int:
    if len(argv) != 2:
        print(__doc__.strip().splitlines()[2], file=sys.stderr)
        return 2
    try:
        sha256 = finalize(Path(argv[1]))
    except (FinalizeError, OSError, ValueError, subprocess.TimeoutExpired) as exc:
        print(f"::error::{exc}")
        return 1
    print(f"WINDOWS_NVATTEST_SHA256={sha256}")
    summary = os.environ.get("GITHUB_STEP_SUMMARY")
    if summary:
        with open(summary, "a", encoding="utf-8") as f:
            f.write(f"### nvattest.exe (windows_x86_64)\n\nSHA-256: `{sha256}`\n")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
