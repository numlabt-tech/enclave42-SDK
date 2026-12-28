"""Tests for sdk/ci/windows_nvattest_finalize.py. Host-independent: the PE
images are synthetic, built below, and nothing is executed."""

from __future__ import annotations

import hashlib
import json
from pathlib import Path
import struct
import sys

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent))
import windows_nvattest_finalize as wf  # noqa: E402

REAL_SOURCE = Path(__file__).resolve().parents[1] / "confidential" / "providers" / "backend_01" / "packaged_nvattest.py"


def make_pe(dlls, machine=wf.IMAGE_FILE_MACHINE_AMD64, magic=wf.PE32_PLUS_MAGIC):
    """Minimal PE image: one section holding an import directory for `dlls`."""
    data = bytearray(0x400)
    data[0:2] = b"MZ"
    struct.pack_into("<I", data, 0x3C, 0x40)
    pe = 0x40
    data[pe:pe + 4] = b"PE\0\0"
    optional_size = 112 + 16 * 8
    struct.pack_into("<HH", data, pe + 4, machine, 1)
    struct.pack_into("<H", data, pe + 20, optional_size)
    optional = pe + 24
    struct.pack_into("<H", data, optional, magic)
    struct.pack_into("<I", data, optional + 108, 16)

    section_rva, section_raw = 0x1000, 0x200
    names_offset = 20 * (len(dlls) + 1)
    struct.pack_into("<II", data, optional + 112 + 8 * 1, section_rva, names_offset)

    table = optional + optional_size
    data[table:table + 8] = b".idata\0\0"
    struct.pack_into("<IIII", data, table + 8, 0x200, section_rva, 0x200, section_raw)

    cursor = names_offset
    for i, name in enumerate(dlls):
        struct.pack_into("<IIIII", data, section_raw + 20 * i, 0, 0, 0, section_rva + cursor, 0)
        encoded = name.encode("ascii") + b"\0"
        data[section_raw + cursor:section_raw + cursor + len(encoded)] = encoded
        cursor += len(encoded)
    return bytes(data)


@pytest.fixture
def staged(tmp_path, monkeypatch):
    source = tmp_path / "packaged_nvattest.py"
    source.write_text(REAL_SOURCE.read_text("utf-8"), "utf-8")
    native = tmp_path / "native" / "windows_x86_64"
    monkeypatch.setattr(wf, "check_version", lambda binary, version: None)
    return source, native


def test_real_source_carries_the_unsealed_marker_exactly_once():
    assert REAL_SOURCE.read_text("utf-8").count(wf.MARKER) == 1


def test_pe_import_names_are_read():
    image = make_pe(["KERNEL32.dll", "WS2_32.dll"])
    assert wf.pe_imported_dlls(image) == ["KERNEL32.dll", "WS2_32.dll"]


@pytest.mark.parametrize(
    "image",
    [b"not an executable" * 8, make_pe(["KERNEL32.dll"], machine=0x14C), make_pe(["KERNEL32.dll"], magic=0x10B)],
    ids=["no-mz", "x86", "pe32"],
)
def test_non_x64_images_are_rejected(image):
    with pytest.raises(wf.FinalizeError):
        wf.pe_imported_dlls(image)


def test_finalize_stages_and_seals(tmp_path, staged):
    source, native = staged
    binary = tmp_path / "nvattest.exe"
    image = make_pe(["KERNEL32.dll", "api-ms-win-core-synch-l1-2-0.dll", "CRYPT32.dll"])
    binary.write_bytes(image)

    sha256 = wf.finalize(binary, source, native)

    assert sha256 == hashlib.sha256(image).hexdigest()
    assert (native / "nvattest.exe").read_bytes() == image
    manifest = json.loads((native / "nvat_manifest.json").read_text("utf-8"))
    assert manifest == {
        "platform": "windows_x86_64",
        "nvidia_version": "1.2.2",
        "source_commit": "9d12801cea8a198ea0f29640dfaf8a4017c841c5",
        "sha256": {"nvattest.exe": sha256},
    }
    sealed = source.read_text("utf-8")
    assert wf.MARKER not in sealed
    assert f'WINDOWS_NVATTEST_SHA256 = "{sha256}"' in sealed
    compile(sealed, str(source), "exec")


@pytest.mark.parametrize("dll", ["VCRUNTIME140.dll", "MSVCP140.dll", "api-ms-win-crt-runtime-l1-1-0.dll", "libcurl.dll"])
def test_finalize_refuses_a_binary_needing_a_non_system_dll(tmp_path, staged, dll):
    source, native = staged
    before = source.read_text("utf-8")
    binary = tmp_path / "nvattest.exe"
    binary.write_bytes(make_pe(["KERNEL32.dll", dll]))

    with pytest.raises(wf.FinalizeError, match="non-system"):
        wf.finalize(binary, source, native)

    assert source.read_text("utf-8") == before
    assert not native.exists()


def test_finalize_refuses_an_already_sealed_source(tmp_path, staged):
    source, native = staged
    binary = tmp_path / "nvattest.exe"
    binary.write_bytes(make_pe(["KERNEL32.dll"]))
    wf.finalize(binary, source, native)

    with pytest.raises(wf.FinalizeError, match="marker"):
        wf.finalize(binary, source, native)
