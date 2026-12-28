"""sdk/ci/linux_nvattest_finalize.py: ELF checks and sealing.

Uses synthetic ELF files built below (only the parts the finalize script
reads: ELF header, program headers, dynamic section, dynamic string table
and version-needed records), so it runs on every host.
"""

from __future__ import annotations

import hashlib
import json
from pathlib import Path
import struct
import sys

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent))

import linux_nvattest_finalize as lf  # noqa: E402
from windows_nvattest_finalize import FinalizeError  # noqa: E402

GLIBC_ONLY = {"libc.so.6": ["GLIBC_2.2.5", "GLIBC_2.34"], "libm.so.6": ["GLIBC_2.29"]}


def make_elf(
    *,
    needed=("libc.so.6", "libm.so.6", "libgcc_s.so.1"),
    versions=None,
    rpath=None,
    runpath=None,
    interpreter=lf.INTERPRETER,
    machine=lf.EM_X86_64,
    elf_type=lf.ET_DYN,
    elf_class=2,
    endianness=1,
    dynamic=True,
):
    versions = GLIBC_ONLY if versions is None else versions
    phnum = 3 if dynamic else 1
    header_size = 64 + 56 * phnum

    strings = bytearray(b"\0")

    def add_string(text):
        offset = len(strings)
        strings.extend(text.encode() + b"\0")
        return offset

    needed_offsets = [add_string(name) for name in needed]
    rpath_offset = add_string(rpath) if rpath else None
    runpath_offset = add_string(runpath) if runpath else None
    verneed_records = [(add_string(lib), [add_string(v) for v in names]) for lib, names in versions.items()]

    interp = interpreter.encode() + b"\0" if interpreter else b""
    interp_offset = header_size
    strtab_offset = interp_offset + len(interp)
    verneed_offset = strtab_offset + len(strings)

    verneed = bytearray()
    for index, (file_offset, names) in enumerate(verneed_records):
        vn_next = 16 + 16 * len(names) if index + 1 < len(verneed_records) else 0
        verneed += struct.pack("<HHIII", 1, len(names), file_offset, 16, vn_next)
        for position, name_offset in enumerate(names):
            vna_next = 16 if position + 1 < len(names) else 0
            verneed += struct.pack("<IHHII", 0, 0, 0, name_offset, vna_next)

    dynamic_offset = verneed_offset + len(verneed)
    entries = [(lf.DT_NEEDED, offset) for offset in needed_offsets]
    entries.append((lf.DT_STRTAB, strtab_offset))
    entries.append((lf.DT_STRSZ, len(strings)))
    if rpath_offset is not None:
        entries.append((lf.DT_RPATH, rpath_offset))
    if runpath_offset is not None:
        entries.append((lf.DT_RUNPATH, runpath_offset))
    if verneed_records:
        entries.append((lf.DT_VERNEED, verneed_offset))
        entries.append((lf.DT_VERNEEDNUM, len(verneed_records)))
    entries.append((lf.DT_NULL, 0))
    dynamic_blob = b"".join(struct.pack("<qQ", tag, value) for tag, value in entries)

    total = dynamic_offset + len(dynamic_blob)
    ident = b"\x7fELF" + bytes([elf_class, endianness, 1]) + b"\0" * 9
    header = ident + struct.pack("<HHIQQQIHHHHHH", elf_type, machine, 1, 0, 64, 0, 0, 64, 56, phnum, 64, 0, 0)
    phdrs = struct.pack("<IIQQQQQQ", lf.PT_LOAD, 5, 0, 0, 0, total, total, 0x1000)
    if dynamic:
        phdrs += struct.pack("<IIQQQQQQ", lf.PT_INTERP, 4, interp_offset, interp_offset, 0, len(interp), len(interp), 1)
        phdrs += struct.pack(
            "<IIQQQQQQ", lf.PT_DYNAMIC, 6, dynamic_offset, dynamic_offset, 0, len(dynamic_blob), len(dynamic_blob), 8
        )
    body = header + phdrs + interp + bytes(strings) + bytes(verneed) + dynamic_blob
    assert len(body) == total
    return body


@pytest.fixture
def staged(tmp_path):
    source = tmp_path / "packaged_nvattest.py"
    source.write_text(
        'EXPECTED = {"nvidia_version": "1.2.2", "source_commit": "' + "a" * 40 + '"}\n' + lf.MARKER + "\n",
        "utf-8",
    )
    return source, tmp_path / "native" / "linux_x86_64"


def _finalize(tmp_path, staged, data):
    binary = tmp_path / "nvattest"
    binary.write_bytes(data)
    source, native_dir = staged
    return lf.finalize(binary, source_path=source, native_dir=native_dir)


def test_elf_info_reads_libraries_interpreter_and_versions():
    info = lf.elf_info(make_elf())
    assert info["interpreter"] == lf.INTERPRETER
    assert info["needed"] == ["libc.so.6", "libm.so.6", "libgcc_s.so.1"]
    assert info["search_paths"] == []
    assert info["versions"] == {"libc.so.6": {"GLIBC_2.2.5", "GLIBC_2.34"}, "libm.so.6": {"GLIBC_2.29"}}
    assert lf.newest_glibc(info["versions"]) == (2, 34)


def test_newest_glibc_compares_numerically_and_ignores_other_version_names():
    versions = {"libc.so.6": {"GLIBC_2.9", "GLIBC_2.17", "GLIBC_PRIVATE"}, "libgcc_s.so.1": {"GCC_4.2.0"}}
    assert lf.newest_glibc(versions) == (2, 17)


def test_finalize_stages_the_binary_and_seals_its_hash(tmp_path, staged):
    data = make_elf()
    sha256 = _finalize(tmp_path, staged, data)
    source, native_dir = staged

    assert sha256 == hashlib.sha256(data).hexdigest()
    assert (native_dir / "nvattest").read_bytes() == data
    assert json.loads((native_dir / "nvat_manifest.json").read_text("utf-8")) == {
        "platform": "linux_x86_64",
        "nvidia_version": "1.2.2",
        "source_commit": "a" * 40,
        "sha256": {"nvattest": sha256},
    }
    text = source.read_text("utf-8")
    assert lf.MARKER not in text
    assert text.count(lf.SEALED.format(sha256)) == 1


def test_finalize_refuses_to_seal_twice(tmp_path, staged):
    _finalize(tmp_path, staged, make_elf())
    with pytest.raises(FinalizeError, match="marker exactly once"):
        _finalize(tmp_path, staged, make_elf(needed=("libc.so.6",)))


@pytest.mark.parametrize(
    "kwargs, message",
    [
        ({"needed": ("libc.so.6", "libstdc++.so.6")}, "non-system libraries: libstdc\\+\\+.so.6"),
        ({"needed": ("libc.so.6", "libssl.so.3")}, "non-system libraries: libssl.so.3"),
        ({"needed": ("libc.so.6", "libnvat.so.1")}, "non-system libraries: libnvat.so.1"),
        ({"rpath": "$ORIGIN/../lib"}, "RPATH/RUNPATH"),
        ({"runpath": "/opt/lib"}, "RPATH/RUNPATH"),
        ({"versions": {"libc.so.6": ["GLIBC_2.38"]}}, "needs glibc 2.38"),
        ({"versions": {"libc.so.6": ["GLIBC_2.35"]}}, "needs glibc 2.35"),
        ({"versions": {"libstdc++.so.6": ["GLIBCXX_3.4.32"]}}, "non-system libraries: libstdc"),
        ({"interpreter": "/lib/ld-musl-x86_64.so.1"}, "unexpected program interpreter"),
        ({"machine": 183}, "not an x86-64 binary"),
        ({"elf_type": 1}, "not an executable"),
        ({"elf_class": 1}, "not a 64-bit ELF file"),
        ({"endianness": 2}, "not a little-endian ELF file"),
        ({"dynamic": False}, "not a dynamically linked executable"),
    ],
    ids=[
        "shared-libstdcxx",
        "openssl",
        "libnvat",
        "rpath",
        "runpath",
        "glibc-2.38",
        "glibc-2.35",
        "glibcxx-versions",
        "musl",
        "aarch64",
        "relocatable",
        "elf32",
        "big-endian",
        "static",
    ],
)
def test_finalize_rejects(tmp_path, staged, kwargs, message):
    with pytest.raises(FinalizeError, match="LINUX_NVATTEST_SEAL_BLOCKED: .*" + message):
        _finalize(tmp_path, staged, make_elf(**kwargs))
    source, native_dir = staged
    assert lf.MARKER in source.read_text("utf-8")
    assert not native_dir.exists()


@pytest.mark.parametrize("path", [p.decode() for p in lf.DISTRIBUTION_CA_PATHS])
def test_finalize_rejects_a_compiled_in_distribution_ca_path(tmp_path, staged, path):
    with pytest.raises(FinalizeError, match="CA bundle path is compiled in: " + path):
        _finalize(tmp_path, staged, make_elf() + path.encode() + b"\0")


def test_finalize_rejects_a_file_that_is_not_elf(tmp_path, staged):
    with pytest.raises(FinalizeError, match="not an ELF file"):
        _finalize(tmp_path, staged, b"MZ" + b"\0" * 100)


def test_finalize_rejects_a_truncated_program_header_table(tmp_path, staged):
    with pytest.raises(FinalizeError, match="malformed program header table|extends past"):
        _finalize(tmp_path, staged, make_elf()[:150])


def test_finalize_rejects_a_symlink(tmp_path, staged):
    if sys.platform == "win32":
        pytest.skip("creating symlinks needs extra privileges on Windows")
    real = tmp_path / "real"
    real.write_bytes(make_elf())
    link = tmp_path / "nvattest"
    link.symlink_to(real)
    source, native_dir = staged
    with pytest.raises(FinalizeError, match="not a regular file"):
        lf.finalize(link, source_path=source, native_dir=native_dir)


def test_main_reports_usage_and_errors(tmp_path, capsys):
    assert lf.main(["linux_nvattest_finalize.py"]) == 2
    assert lf.main(["linux_nvattest_finalize.py", str(tmp_path / "missing")]) == 1
    assert "::error::LINUX_NVATTEST_SEAL_BLOCKED" in capsys.readouterr().out


def test_the_repository_source_carries_the_unsealed_marker_once():
    assert lf.SOURCE.read_text("utf-8").count(lf.MARKER) == 1


def test_the_glibc_floor_matches_the_wheel_tag_the_workflow_enforces():
    workflow = (Path(__file__).resolve().parents[2] / ".github" / "workflows" / "enclave42-sdk-wheels.yml").read_text(
        "utf-8"
    )
    assert f"manylinux_{lf.MAX_GLIBC[0]}_{lf.MAX_GLIBC[1]}_x86_64" in workflow
