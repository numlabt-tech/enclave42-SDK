"""Tests for sdk/ci/macos_nvattest_finalize.py. Host-independent: the Mach-O
images are synthetic, built below, and nothing is executed."""

from __future__ import annotations

import hashlib
import json
from pathlib import Path
import struct
import sys

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent))
import macos_nvattest_finalize as mf  # noqa: E402
import windows_nvattest_finalize as wf  # noqa: E402

REAL_SOURCE = Path(__file__).resolve().parents[1] / "confidential" / "providers" / "backend_01" / "packaged_nvattest.py"

SYSTEM_LIBS = ("/usr/lib/libSystem.B.dylib", "/usr/lib/libc++.1.dylib", "/System/Library/Frameworks/Security.framework/Versions/A/Security")


def _version(major, minor):
    return (major << 16) | (minor << 8)


def make_macho(
    libraries=SYSTEM_LIBS,
    cputype=mf.CPU_TYPE_ARM64,
    filetype=mf.MH_EXECUTE,
    minos=(11, 0),
    signed=True,
    build_platform=mf.PLATFORM_MACOS,
    weak=(),
):
    """Minimal thin Mach-O 64 image: dylib, build-version and signature load commands."""
    commands = []
    for cmd, name in [(mf.LC_LOAD_DYLIB, lib) for lib in libraries] + [(mf.LC_LOAD_WEAK_DYLIB, lib) for lib in weak]:
        encoded = name.encode("utf-8") + b"\0"
        size = (24 + len(encoded) + 7) // 8 * 8
        body = struct.pack("<IIIIII", cmd, size, 24, 0, 0, 0) + encoded
        commands.append(body.ljust(size, b"\0"))
    if minos is not None:
        commands.append(struct.pack("<IIIIII", mf.LC_BUILD_VERSION, 24, build_platform, _version(*minos), 0, 0))
    if signed:
        commands.append(struct.pack("<IIII", mf.LC_CODE_SIGNATURE, 16, 0, 0))
    blob = b"".join(commands)
    header = struct.pack("<IiIIIIII", mf.MH_MAGIC_64, cputype, 0, filetype, len(commands), len(blob), 0, 0)
    return header + blob + b"\0" * 64


@pytest.fixture
def staged(tmp_path, monkeypatch):
    source = tmp_path / "packaged_nvattest.py"
    source.write_text(REAL_SOURCE.read_text("utf-8"), "utf-8")
    monkeypatch.setattr(mf, "check_signature", lambda binary, machine: None)
    monkeypatch.setattr(mf, "check_version", lambda binary, version, machine: None)
    return source, tmp_path / "native"


def write(tmp_path, data, name="nvattest"):
    path = tmp_path / name
    path.write_bytes(data)
    return path


def test_real_source_carries_the_unsealed_marker_exactly_once():
    assert REAL_SOURCE.read_text("utf-8").count(mf.MARKER) == 1


def test_parses_a_thin_arm64_executable():
    info = mf.macho_info(make_macho())
    assert info["cputype"] == mf.CPU_TYPE_ARM64
    assert info["libraries"] == list(SYSTEM_LIBS)
    assert info["minimum_macos"] == (11, 0)
    assert info["signed"] is True


def test_weak_libraries_are_listed_too():
    info = mf.macho_info(make_macho(weak=("/opt/homebrew/lib/libfoo.dylib",)))
    assert "/opt/homebrew/lib/libfoo.dylib" in info["libraries"]


@pytest.mark.parametrize(
    "data, message",
    [
        (b"\xca\xfe\xba\xbe" + b"\0" * 60, "universal"),
        (b"\xce\xfa\xed\xfe" + b"\0" * 60, "not a 64-bit"),
        (b"\x7fELF" + b"\0" * 60, "not a 64-bit"),
        (b"\xcf\xfa", "too short"),
    ],
)
def test_rejects_non_thin_macho_files(data, message):
    with pytest.raises(wf.FinalizeError, match=message):
        mf.macho_info(data)


def test_rejects_a_dylib():
    with pytest.raises(wf.FinalizeError, match="not an executable"):
        mf.macho_info(make_macho(filetype=0x6))


def test_rejects_a_binary_without_a_minimum_version():
    with pytest.raises(wf.FinalizeError, match="no minimum macOS version"):
        mf.macho_info(make_macho(minos=None))


def test_rejects_a_binary_for_another_apple_platform():
    with pytest.raises(wf.FinalizeError, match="not macOS"):
        mf.macho_info(make_macho(build_platform=2))


def test_rejects_truncated_load_commands():
    data = bytearray(make_macho())
    struct.pack_into("<I", data, 20, len(data) * 2)
    with pytest.raises(wf.FinalizeError, match="past the end"):
        mf.macho_info(bytes(data))


def test_finalize_stages_manifest_and_seals(tmp_path, staged):
    source, native = staged
    data = make_macho()
    sha = mf.finalize(write(tmp_path, data), "macos_arm64", source, native)
    assert sha == hashlib.sha256(data).hexdigest()
    assert (native / "macos_arm64" / "nvattest").read_bytes() == data
    manifest = json.loads((native / "macos_arm64" / "nvat_manifest.json").read_text("utf-8"))
    pinned = wf.pinned_metadata(REAL_SOURCE.read_text("utf-8"))
    assert manifest == {
        "platform": "macos_arm64",
        "nvidia_version": pinned["nvidia_version"],
        "source_commit": pinned["source_commit"],
        "sha256": {"nvattest": sha},
    }
    sealed = source.read_text("utf-8")
    assert mf.MARKER not in sealed
    assert mf.SEALED.format(sha) in sealed
    assert "WINDOWS_NVATTEST_SHA256 = None  # WINDOWS_FINALIZE" in sealed


def test_finalize_accepts_x86_64_down_to_10_15(tmp_path, staged):
    source, native = staged
    data = make_macho(cputype=mf.CPU_TYPE_X86_64, minos=(10, 15))
    mf.finalize(write(tmp_path, data), "macos_x86_64", source, native)
    assert (native / "macos_x86_64" / "nvattest").read_bytes() == data


def test_finalize_refuses_a_second_seal(tmp_path, staged):
    source, native = staged
    binary = write(tmp_path, make_macho())
    mf.finalize(binary, "macos_arm64", source, native)
    with pytest.raises(wf.FinalizeError, match="exactly once"):
        mf.finalize(binary, "macos_arm64", source, native)


@pytest.mark.parametrize(
    "target, data, message",
    [
        ("macos_x86_64", make_macho(), "does not match"),
        ("macos_arm64", make_macho(cputype=mf.CPU_TYPE_X86_64, minos=(10, 15)), "does not match"),
        ("macos_arm64", make_macho(libraries=SYSTEM_LIBS + ("/opt/homebrew/opt/openssl@3/lib/libssl.3.dylib",)), "non-system"),
        ("macos_arm64", make_macho(libraries=("@rpath/libcurl.4.dylib",)), "non-system"),
        ("macos_arm64", make_macho(weak=("/usr/local/lib/libxml2.2.dylib",)), "non-system"),
        ("macos_arm64", make_macho(minos=(12, 0)), "above the macos_arm64 floor"),
        ("macos_x86_64", make_macho(cputype=mf.CPU_TYPE_X86_64, minos=(11, 0)), "above the macos_x86_64 floor"),
        ("macos_arm64", make_macho(signed=False), "no code signature"),
        ("linux_x86_64", make_macho(), "unknown macOS target"),
    ],
)
def test_finalize_refuses_and_writes_nothing(tmp_path, staged, target, data, message):
    source, native = staged
    before = source.read_text("utf-8")
    with pytest.raises(wf.FinalizeError, match=message):
        mf.finalize(write(tmp_path, data), target, source, native)
    assert source.read_text("utf-8") == before
    assert not native.exists()


def test_finalize_refuses_a_symlink(tmp_path, staged):
    source, native = staged
    target = write(tmp_path, make_macho(), "real")
    link = tmp_path / "nvattest"
    try:
        link.symlink_to(target)
    except OSError:
        pytest.skip("symlinks unavailable on this host")
    with pytest.raises(wf.FinalizeError, match="not a regular file"):
        mf.finalize(link, "macos_arm64", source, native)


def test_version_check_is_skipped_off_macos(tmp_path, monkeypatch, capsys):
    monkeypatch.setattr(mf.platform, "system", lambda: "Linux")
    mf.check_version(tmp_path / "missing", "1.2.2", "arm64")
    mf.check_signature(tmp_path / "missing", "arm64")
    assert "skipped" in capsys.readouterr().out


def test_main_rejects_wrong_usage(capsys):
    assert mf.main(["macos_nvattest_finalize.py"]) == 2
