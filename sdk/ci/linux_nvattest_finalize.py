#!/usr/bin/env python3
"""Stage and seal the CI-built nvattest into the linux_x86_64 wheel source.

Usage: python ci/linux_nvattest_finalize.py <path/to/nvattest>

Run from sdk/ BEFORE the wheel is built, on the Linux runner that built the
binary. In order, it:
  1. checks the file is a dynamically linked 64-bit little-endian x86-64
     ELF executable using the standard glibc loader;
  2. checks every library it loads is part of glibc (or libgcc_s): the
     NVIDIA dependencies and libstdc++ are linked statically, and no RPATH
     or RUNPATH may point the loader anywhere else;
  3. checks the newest glibc symbol version it needs is not above
     MAX_GLIBC, so the binary runs on every system the manylinux wheel tag
     admits;
  4. checks no distribution-specific CA bundle path is compiled in (curl
     must use OpenSSL's default /etc/ssl locations, found on every
     distribution);
  5. checks `nvattest version` reports the NVIDIA version pinned in
     packaged_nvattest.py (on a Linux x86_64 host);
  6. copies it to confidential/providers/backend_01/native/linux_x86_64/
     with the nvat_manifest.json packaged_nvattest.py expects;
  7. seals its SHA-256 into packaged_nvattest.py by replacing the single
     `LINUX_NVATTEST_SHA256 = None  # LINUX_FINALIZE` marker.

Fails closed (exit 1, nothing half-written is trusted) on any mismatch.
Prints the SHA-256, and appends it to $GITHUB_STEP_SUMMARY when set.
"""
from __future__ import annotations

import hashlib
import json
import os
from pathlib import Path
import platform
import re
import struct
import subprocess
import sys

from windows_nvattest_finalize import BACKEND, SOURCE, FinalizeError, pinned_metadata

TARGET = "linux_x86_64"
NATIVE_DIR = BACKEND / "native" / TARGET
MARKER = "LINUX_NVATTEST_SHA256 = None  # LINUX_FINALIZE"
SEALED = 'LINUX_NVATTEST_SHA256 = "{}"  # LINUX_FINALIZE (sealed by sdk/ci/linux_nvattest_finalize.py)'

# The Linux wheel is tagged manylinux_2_34 (glibc 2.34: Ubuntu 22.04,
# Debian 12, RHEL 9 and later). nvattest must not need anything newer.
MAX_GLIBC = (2, 34)

INTERPRETER = "/lib64/ld-linux-x86-64.so.2"

# CA bundle locations that exist on some distributions only. The build
# (triplets/x64-linux-nvat.cmake) compiles no CA path into curl, so it falls
# back to OpenSSL's defaults under /etc/ssl, present everywhere.
DISTRIBUTION_CA_PATHS = (
    b"/etc/ssl/certs/ca-certificates.crt",
    b"/etc/pki/tls/certs/ca-bundle.crt",
    b"/etc/ssl/ca-bundle.pem",
    b"/etc/pki/tls/cacert.pem",
)

# glibc's own libraries, plus libgcc_s (the unwinder the Rust code linked
# into the NVIDIA SDK needs). All of them are part of every glibc-based
# distribution and of the manylinux policy. libstdc++ is NOT accepted: the
# build links it statically, so the binary does not depend on the C++
# runtime version of the host.
SYSTEM_LIBRARIES = frozenset(
    (
        "ld-linux-x86-64.so.2",
        "libc.so.6",
        "libdl.so.2",
        "libgcc_s.so.1",
        "libm.so.6",
        "libpthread.so.0",
        "libresolv.so.2",
        "librt.so.1",
        "libutil.so.1",
    )
)

ET_EXEC, ET_DYN = 2, 3
EM_X86_64 = 62
PT_LOAD, PT_DYNAMIC, PT_INTERP = 1, 2, 3
DT_NULL, DT_NEEDED, DT_STRTAB, DT_STRSZ, DT_RPATH, DT_RUNPATH = 0, 1, 5, 10, 15, 29
DT_VERNEED, DT_VERNEEDNUM = 0x6FFFFFFE, 0x6FFFFFFF

_GLIBC_VERSION = re.compile(r"GLIBC_(\d+)\.(\d+)(?:\.(\d+))?$")


def require(ok: bool, message: str) -> None:
    if not ok:
        raise FinalizeError("LINUX_NVATTEST_SEAL_BLOCKED: " + message)


def _c_string(data: bytes, offset: int) -> str:
    require(0 <= offset < len(data), "string offset outside the file")
    end = data.find(b"\0", offset)
    require(end != -1, "unterminated string")
    return data[offset:end].decode("utf-8")


def elf_info(data: bytes) -> dict:
    """ELF type, interpreter, needed libraries, RPATH/RUNPATH and needed
    symbol versions of a 64-bit little-endian x86-64 ELF file. Read from
    the program headers only, so a stripped binary is handled the same way.
    Raises FinalizeError on anything else or on a malformed file."""
    require(len(data) >= 64 and data[:4] == b"\x7fELF", "not an ELF file")
    require(data[4] == 2, "not a 64-bit ELF file")
    require(data[5] == 1, "not a little-endian ELF file")
    (e_type, e_machine, _, _, e_phoff, _, _, _, e_phentsize, e_phnum, _, _, _) = struct.unpack_from(
        "<HHIQQQIHHHHHH", data, 16
    )
    require(e_machine == EM_X86_64, f"not an x86-64 binary (e_machine {e_machine})")
    require(e_type in (ET_EXEC, ET_DYN), f"not an executable (e_type {e_type})")
    require(e_phentsize == 56 and e_phoff + e_phnum * 56 <= len(data), "malformed program header table")

    loads, dynamic, interpreter = [], None, None
    for i in range(e_phnum):
        p_type, _, p_offset, p_vaddr, _, p_filesz, _, _ = struct.unpack_from("<IIQQQQQQ", data, e_phoff + i * 56)
        require(p_offset + p_filesz <= len(data), f"segment {i} extends past the end of the file")
        if p_type == PT_LOAD:
            loads.append((p_vaddr, p_offset, p_filesz))
        elif p_type == PT_DYNAMIC:
            require(dynamic is None, "more than one PT_DYNAMIC segment")
            dynamic = (p_offset, p_filesz)
        elif p_type == PT_INTERP:
            interpreter = data[p_offset:p_offset + p_filesz].split(b"\0", 1)[0].decode("utf-8")

    # A static glibc executable cannot reliably dlopen() the NVIDIA driver
    # libraries, and a PIE without an interpreter is a shared library.
    require(dynamic is not None and interpreter is not None, "not a dynamically linked executable")

    def file_offset(vaddr: int) -> int:
        for start, offset, size in loads:
            if start <= vaddr < start + size:
                return offset + (vaddr - start)
        raise FinalizeError(f"LINUX_NVATTEST_SEAL_BLOCKED: address {vaddr:#x} is not in a loaded segment")

    entries = []
    offset, size = dynamic
    for pos in range(offset, offset + size - 15, 16):
        tag, value = struct.unpack_from("<qQ", data, pos)
        if tag == DT_NULL:
            break
        entries.append((tag, value))
    tags = {}
    for tag, value in entries:
        tags.setdefault(tag, []).append(value)
    require(DT_STRTAB in tags, "no dynamic string table")
    strtab = file_offset(tags[DT_STRTAB][0])

    def dynstr(index: int) -> str:
        return _c_string(data, strtab + index)

    needed = [dynstr(v) for v in tags.get(DT_NEEDED, [])]
    search_paths = [dynstr(v) for v in tags.get(DT_RPATH, []) + tags.get(DT_RUNPATH, [])]

    versions = {}
    if DT_VERNEED in tags:
        pos = file_offset(tags[DT_VERNEED][0])
        count = tags.get(DT_VERNEEDNUM, [0])[0]
        require(count > 0, "DT_VERNEED without DT_VERNEEDNUM")
        for _ in range(count):
            _, vn_cnt, vn_file, vn_aux, vn_next = struct.unpack_from("<HHIII", data, pos)
            names = versions.setdefault(dynstr(vn_file), set())
            aux = pos + vn_aux
            for _ in range(vn_cnt):
                _, _, _, vna_name, vna_next = struct.unpack_from("<IHHII", data, aux)
                names.add(dynstr(vna_name))
                if vna_next == 0:
                    break
                aux += vna_next
            if vn_next == 0:
                break
            pos += vn_next

    return {
        "type": e_type,
        "interpreter": interpreter,
        "needed": needed,
        "search_paths": search_paths,
        "versions": versions,
    }


def newest_glibc(versions: dict) -> tuple:
    """Highest GLIBC_x.y[.z] symbol version needed from any library."""
    newest = (0, 0)
    for names in versions.values():
        for name in names:
            match = _GLIBC_VERSION.match(name)
            if match:
                newest = max(newest, tuple(int(part) for part in match.groups() if part is not None))
    return newest


def check_version(binary: Path, nvidia_version: str) -> None:
    if platform.system() != "Linux" or platform.machine() != "x86_64":
        print("nvattest version check skipped (not a Linux x86_64 host)")
        return
    result = subprocess.run([str(binary), "version"], capture_output=True, text=True, timeout=60, check=False)
    output = (result.stdout + result.stderr).strip()
    print(f"nvattest version: {output}")
    require(result.returncode == 0, f"`nvattest version` exited {result.returncode}")
    require(
        output.startswith(f"nvattest {nvidia_version} (Linux/"),
        f"expected nvattest {nvidia_version}, got {output!r}",
    )


def finalize(binary: Path, source_path: Path = SOURCE, native_dir: Path = NATIVE_DIR) -> str:
    require(binary.is_file() and not binary.is_symlink(), f"{binary} is not a regular file")
    data = binary.read_bytes()

    info = elf_info(data)
    require(info["interpreter"] == INTERPRETER, f"unexpected program interpreter {info['interpreter']!r}")
    print("needed libraries: " + ", ".join(info["needed"]))
    foreign = sorted(lib for lib in info["needed"] if lib not in SYSTEM_LIBRARIES)
    require(not foreign, "links non-system libraries: " + ", ".join(foreign))
    require(not info["search_paths"], "has an RPATH/RUNPATH: " + ", ".join(info["search_paths"]))
    unexpected = sorted(set(info["versions"]) - SYSTEM_LIBRARIES)
    require(not unexpected, "needs symbol versions from non-system libraries: " + ", ".join(unexpected))
    glibc = newest_glibc(info["versions"])
    print("newest glibc symbol version: " + ".".join(str(part) for part in glibc))
    require(
        glibc[:2] <= MAX_GLIBC,
        f"needs glibc {'.'.join(str(p) for p in glibc)}, above the manylinux floor "
        f"{MAX_GLIBC[0]}.{MAX_GLIBC[1]}: build on an older distribution",
    )

    compiled_ca = [path.decode() for path in DISTRIBUTION_CA_PATHS if path in data]
    require(not compiled_ca, "a distribution-specific CA bundle path is compiled in: " + ", ".join(compiled_ca))

    source = source_path.read_text("utf-8")
    require(source.count(MARKER) == 1, "packaged_nvattest.py must contain the unsealed marker exactly once")
    metadata = pinned_metadata(source)
    check_version(binary, metadata["nvidia_version"])

    sha256 = hashlib.sha256(data).hexdigest()
    manifest = {
        "platform": TARGET,
        "nvidia_version": metadata["nvidia_version"],
        "source_commit": metadata["source_commit"],
        "sha256": {"nvattest": sha256},
    }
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
    if len(argv) != 2:
        print(__doc__.strip().splitlines()[2], file=sys.stderr)
        return 2
    try:
        sha256 = finalize(Path(argv[1]))
    except (FinalizeError, OSError, ValueError, UnicodeDecodeError, struct.error, subprocess.TimeoutExpired) as exc:
        print(f"::error::{exc}")
        return 1
    print(f"LINUX_NVATTEST_SHA256={sha256}")
    summary = os.environ.get("GITHUB_STEP_SUMMARY")
    if summary:
        with open(summary, "a", encoding="utf-8") as f:
            f.write(f"### nvattest ({TARGET})\n\nSHA-256: `{sha256}`\n")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
