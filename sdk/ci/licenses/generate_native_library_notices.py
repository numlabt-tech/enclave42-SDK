#!/usr/bin/env python3
"""Generate sdk/NATIVE_LIBRARY_NOTICES.txt from a real nvattest build.

Usage:
  python ci/licenses/generate_native_library_notices.py \\
      <nvidia-source-dir> <nvattest-build-dir> <vcpkg-triplet> <output>

Collects, from the build that produced the bundled nvattest binary, the
license text of everything linked into it:
  - the NVIDIA Attestation SDK itself (<nvidia-source-dir>/LICENSE);
  - the vcpkg libraries (<build>/vcpkg_installed/<triplet>/share/<port>/copyright),
    excluding build-only tools;
  - the libraries CMake fetched into <build>/_deps (CLI11, fmt, nlohmann/json,
    jwt-cpp, spdlog, regorus), excluding build-only tools (corrosion);
  - the Rust crates linked into regorus' C FFI library, taken from
    `cargo metadata --locked --offline` (normal dependencies only, proc-macro
    and build-time crates excluded) and their license files in the local
    cargo registry.
Every wheel bundles nvattest built from the same NVIDIA commit, patches and
vcpkg baseline, so one file covers every platform. Exits 1 if any expected
component or license file is missing: a notice is never silently dropped.
"""
from __future__ import annotations

import json
import os
from pathlib import Path
import re
import subprocess
import sys

# vcpkg ports that are linked into nvattest. pkgconf is a build tool only.
VCPKG_LINKED_PORTS = ("curl", "libxml2", "openssl", "xmlsec", "zlib")
# CMake FetchContent dependencies linked into nvattest. corrosion only drives
# cargo at build time.
FETCHED_LINKED = ("cli11", "fmt", "json", "jwt-cpp", "spdlog", "regorus")
REGORUS_FFI = Path("bindings") / "ffi"
# Rust targets of the four wheels: the crate list is the union over them.
WHEEL_RUST_TARGETS = (
    "x86_64-unknown-linux-gnu",
    "x86_64-pc-windows-msvc",
    "x86_64-apple-darwin",
    "aarch64-apple-darwin",
)
_LICENSE_FILE = re.compile(r"^(LICEN[CS]E|COPYING|NOTICE|UNLICENSE)([-._].*)?$", re.IGNORECASE)

GCC_RUNTIME_NOTE = """\
On linux_x86_64, nvattest also links the GCC runtime libraries (libstdc++
and libgcc) statically. They are licensed under the GNU General Public
License version 3 with the GCC Runtime Library Exception version 3.1, which
permits distributing the resulting binary under terms of one's choice. The
texts are available at https://www.gnu.org/licenses/gpl-3.0.html and
https://www.gnu.org/licenses/gcc-exception-3.1.html. glibc is not bundled:
the binary uses the system's C library."""


class NoticeError(Exception):
    pass


def require(ok: bool, message: str) -> None:
    if not ok:
        raise NoticeError("NATIVE_NOTICES_BLOCKED: " + message)


def license_files(directory: Path) -> list:
    files = sorted(p for p in directory.iterdir() if p.is_file() and _LICENSE_FILE.match(p.name))
    require(files, f"no license file in {directory}")
    return files


def read_text(path: Path) -> str:
    text = path.read_bytes().decode("utf-8", errors="replace").replace("\r\n", "\n")
    return text.rstrip() + "\n"


def _normalized(text: str) -> str:
    # Copies of one license differ only in whitespace and line wrapping.
    return " ".join(text.split())


def section(title: str, body: str) -> str:
    return "=" * 75 + "\n" + title + "\n" + "-" * 75 + "\n\n" + body.rstrip() + "\n\n"


def linked_crates(ffi_dir: Path) -> list:
    crates = {}
    for target in WHEEL_RUST_TARGETS:
        for crate in _linked_crates_for(ffi_dir, target):
            crates[crate[:2]] = crate
    return sorted(crates.values())


def _linked_crates_for(ffi_dir: Path, target: str) -> list:
    """(name, version, license expression, manifest dir) of every crate the
    regorus FFI library links: the normal-dependency closure of the root
    package for the resolved features, without proc-macro crates (and so
    without their dependencies, which run only at compile time)."""
    result = subprocess.run(
        ["cargo", "metadata", "--locked", "--offline", "--format-version", "1", "--filter-platform", target],
        cwd=ffi_dir, capture_output=True, text=True, check=False,
    )
    require(result.returncode == 0, "cargo metadata failed: " + result.stderr.strip()[-500:])
    meta = json.loads(result.stdout)
    packages = {p["id"]: p for p in meta["packages"]}
    nodes = {n["id"]: n for n in meta["resolve"]["nodes"]}
    root = meta["resolve"]["root"]
    require(root is not None, "no root package in the regorus FFI workspace")

    def is_proc_macro(package_id):
        return any("proc-macro" in t["kind"] for t in packages[package_id]["targets"])

    seen, stack = set(), [root]
    while stack:
        current = stack.pop()
        for dep in nodes[current]["deps"]:
            if not any(k["kind"] is None for k in dep["dep_kinds"]):
                continue  # dev or build dependency only
            if dep["pkg"] in seen or is_proc_macro(dep["pkg"]):
                continue
            seen.add(dep["pkg"])
            stack.append(dep["pkg"])
    crates = []
    for package_id in seen:
        p = packages[package_id]
        crates.append((p["name"], p["version"], p.get("license") or "", Path(p["manifest_path"]).parent))
    return sorted(crates)


def generate(nvidia: Path, build: Path, triplet: str) -> str:
    parts = [
        "Enclave42 SDK -- Native Library Notices\n" + "=" * 75 + "\n\n"
        "Every enclave42 wheel bundles nvattest, the command-line tool of the\n"
        "NVIDIA Attestation SDK, built from the pinned NVIDIA source with the\n"
        "patches in confidential/providers/backend_01/nvat_runtime/patches/ and\n"
        "its dependencies linked statically. This file reproduces the license\n"
        "of each component linked into it. It is generated from a real build by\n"
        "sdk/ci/licenses/generate_native_library_notices.py; do not edit it by\n"
        "hand.\n\n"
        "The Rust crates of the dcap_runtime verifier are listed separately in\n"
        "THIRD_PARTY_NOTICES.txt.\n\n"
    ]
    require((nvidia / "LICENSE").is_file(), f"{nvidia / 'LICENSE'} not found")
    parts.append(section("NVIDIA Attestation SDK (nvattest, libnvat)", read_text(nvidia / "LICENSE")))

    share = build / "vcpkg_installed" / triplet / "share"
    info = build / "vcpkg_installed" / "vcpkg" / "info"
    versions = {}
    if info.is_dir():
        for entry in info.iterdir():
            match = re.match(r"^([a-z0-9-]+)_([^_]+)_", entry.name)
            if match:
                versions[match.group(1)] = match.group(2)
    for port in VCPKG_LINKED_PORTS:
        copyright_file = share / port / "copyright"
        require(copyright_file.is_file(), f"{copyright_file} not found")
        title = f"{port} {versions.get(port, '')}".strip() + " (vcpkg)"
        parts.append(section(title, read_text(copyright_file)))

    for name in FETCHED_LINKED:
        source = build / "_deps" / f"{name}-src"
        require(source.is_dir(), f"{source} not found")
        body = "\n".join(read_text(f) for f in license_files(source))
        parts.append(section(name, body))

    crates = linked_crates(build / "_deps" / "regorus-src" / REGORUS_FFI)
    require(crates, "no crate found for the regorus FFI library")
    listing = "\n".join(f"{n} {v}: {lic or 'see license files below'}" for n, v, lic, _ in crates)
    parts.append(section(f"Rust crates linked into regorus ({len(crates)})", listing))
    # Each distinct license text once, followed by the crates it covers
    # (most crates carry identical MIT / Apache-2.0 texts).
    by_text = {}
    for name, version, lic, directory in crates:
        files = [p for p in sorted(directory.iterdir()) if p.is_file() and _LICENSE_FILE.match(p.name)]
        if files:
            texts = [read_text(f) for f in files]
        else:
            require(lic, f"crate {name} {version} has neither a license file nor a license expression")
            texts = [f"SPDX: {lic} (the published crate ships no license file)\n"]
        for text in texts:
            by_text.setdefault(_normalized(text), (text, []))[1].append(f"{name} {version}")
    for index, (text, users) in enumerate(sorted(by_text.values(), key=lambda item: item[1]), 1):
        parts.append(section(f"Rust crate license text {index}, used by: " + ", ".join(users), text))

    parts.append(section("GCC runtime libraries (linux_x86_64 only)", GCC_RUNTIME_NOTE))
    return "".join(parts).rstrip() + "\n"


def main(argv: list) -> int:
    if len(argv) != 5:
        print(__doc__.strip().splitlines()[2], file=sys.stderr)
        return 2
    try:
        text = generate(Path(argv[1]), Path(argv[2]), argv[3])
    except (NoticeError, OSError, ValueError, KeyError) as exc:
        print(f"::error::{exc}")
        return 1
    Path(argv[4]).write_text(text, "utf-8", newline="\n")
    print(f"wrote {argv[4]} ({len(text)} bytes)")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
