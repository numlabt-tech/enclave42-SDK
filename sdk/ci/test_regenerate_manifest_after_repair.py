"""Tests for regenerate_manifest_after_repair.py -- the CI-only tool
that re-binds a wheel's native_manifest.json to whatever binary bytes
actually end up inside the FINAL wheel after a platform repair tool
(auditwheel/delocate/delvewheel) has run, and repacks the wheel via the
standard `wheel pack` tool so RECORD stays correct. Never imported by
the installed enclave42 package; this file is not part of
confidential/tests/ for that same reason.

Fixture wheels are built with a REAL, valid RECORD from the start (hand
-computed, same approach test_validate_wheel_record.py uses) -- this
tool's own contract assumes it receives a wheel whose RECORD is already
self-consistent (the repair tool's own responsibility, which real
tools honor), and these tests simulate "what a repair tool changed" by
going through the SAME `wheel unpack`/`wheel pack` round-trip a real
repair tool would use internally, not by corrupting a wheel's RECORD
directly (that scenario is deliberately a NON-goal of this tool; see
test_validate_wheel_record.py for the separate stale-RECORD-tamper
scenario).
"""

from __future__ import annotations

import base64
import hashlib
import json
import subprocess
import sys
import zipfile
from pathlib import Path

TOOL = Path(__file__).parent / "regenerate_manifest_after_repair.py"
VALIDATOR = Path(__file__).parent / "validate_wheel_record.py"
PREFIX = "confidential/providers/backend_01/native"


def _b64(data: bytes) -> str:
    return base64.urlsafe_b64encode(hashlib.sha256(data).digest()).rstrip(b"=").decode("ascii")


def _make_wheel(path, target, binary_bytes, binary_filename="dcap_runtime", manifest_sha256=None):
    manifest = {
        "platform": target,
        "binary_filename": binary_filename,
        "sha256": manifest_sha256 if manifest_sha256 is not None else hashlib.sha256(binary_bytes).hexdigest(),
    }
    manifest_bytes = json.dumps(manifest, indent=2).encode("utf-8")
    dist_info = "enclave42-0.1.3.dist-info"
    files = {
        f"{PREFIX}/{target}/{binary_filename}": binary_bytes,
        f"{PREFIX}/{target}/native_manifest.json": manifest_bytes,
        "enclave42/__init__.py": b"",
        f"{dist_info}/METADATA": b"Metadata-Version: 2.1\nName: enclave42\nVersion: 0.1.3\n",
        f"{dist_info}/WHEEL": b"Wheel-Version: 1.0\nGenerator: test\nRoot-Is-Purelib: false\nTag: py3-none-linux_x86_64\n",
    }
    record_name = f"{dist_info}/RECORD"
    lines = [f"{name},sha256={_b64(data)},{len(data)}" for name, data in files.items()]
    lines.append(f"{record_name},,")
    record_bytes = ("\n".join(lines) + "\n").encode("utf-8")

    with zipfile.ZipFile(path, "w") as z:
        for name, data in files.items():
            z.writestr(name, data)
        z.writestr(record_name, record_bytes)


def _simulate_real_repair_tool_changing_the_binary(wheel_path, target, new_binary_bytes, binary_filename="dcap_runtime", tmp_path=None):
    """Stands in for auditwheel/delocate/delvewheel: unpacks via the
    real `wheel` tool (which validates the wheel's OWN pre-existing
    RECORD as a side effect -- confirming the fixture wheel this test
    built is genuinely valid, not just assumed), edits the binary on
    disk, and repacks via the real `wheel pack` tool -- which recomputes
    RECORD correctly for whatever changed, exactly as a real repair
    tool does. This is what regenerate_manifest_after_repair.py's own
    input contract actually assumes: RECORD-valid in, with only the
    manifest's semantic sha256 FIELD left stale."""
    unpack_dir = tmp_path / "repair_unpack"
    subprocess.run(
        [sys.executable, "-m", "wheel", "unpack", str(wheel_path), "--dest", str(unpack_dir)],
        check=True,
        capture_output=True,
    )
    (extracted,) = [p for p in unpack_dir.iterdir() if p.is_dir()]
    (extracted / PREFIX / target / binary_filename).write_bytes(new_binary_bytes)
    repack_dir = tmp_path / "repair_repack"
    repack_dir.mkdir()
    subprocess.run(
        [sys.executable, "-m", "wheel", "pack", str(extracted), "--dest-dir", str(repack_dir)],
        check=True,
        capture_output=True,
    )
    (repacked,) = list(repack_dir.glob("*.whl"))
    wheel_path.write_bytes(repacked.read_bytes())


def _read_manifest(path, target):
    with zipfile.ZipFile(path) as z:
        return json.loads(z.read(f"{PREFIX}/{target}/native_manifest.json").decode("utf-8"))


def _read_binary(path, target, binary_filename="dcap_runtime"):
    with zipfile.ZipFile(path) as z:
        return z.read(f"{PREFIX}/{target}/{binary_filename}")


def _run_tool(wheel_path, target):
    return subprocess.run([sys.executable, str(TOOL), str(wheel_path), target], capture_output=True, text=True)


def _run_validator(wheel_path):
    return subprocess.run([sys.executable, str(VALIDATOR), str(wheel_path)], capture_output=True, text=True)


def test_manifest_unchanged_when_binary_unchanged_and_record_stays_valid(tmp_path):
    wheel = tmp_path / "enclave42-0.1.3-py3-none-linux_x86_64.whl"
    original = b"#!/bin/sh\necho unchanged\n"
    _make_wheel(wheel, "linux_x86_64", original)
    before = _read_manifest(wheel, "linux_x86_64")

    result = _run_tool(wheel, "linux_x86_64")
    assert result.returncode == 0, result.stdout + result.stderr
    assert "MANIFEST_BINARY_CHANGED_DURING_REPAIR=NO" in result.stdout

    after = _read_manifest(wheel, "linux_x86_64")
    assert after["sha256"] == before["sha256"] == hashlib.sha256(original).hexdigest()
    assert _run_validator(wheel).returncode == 0


def test_manifest_regenerated_and_record_stays_valid_when_a_real_repair_tool_changed_the_binary(tmp_path):
    wheel = tmp_path / "enclave42-0.1.3-py3-none-linux_x86_64.whl"
    original = b"#!/bin/sh\necho pre-repair\n"
    _make_wheel(wheel, "linux_x86_64", original)

    repaired_bytes = b"#!/bin/sh\necho post-repair-patched-rpath\n"
    _simulate_real_repair_tool_changing_the_binary(wheel, "linux_x86_64", repaired_bytes, tmp_path=tmp_path)

    # Confirm the premise: the simulated repair tool's own repack left
    # RECORD self-consistent (real tools do this), but the MANIFEST's
    # own semantic sha256 field is stale relative to the new binary.
    assert _run_validator(wheel).returncode == 0, "premise: repair tool's own RECORD must already be valid"
    stale_manifest = _read_manifest(wheel, "linux_x86_64")
    assert stale_manifest["sha256"] != hashlib.sha256(repaired_bytes).hexdigest()

    result = _run_tool(wheel, "linux_x86_64")
    assert result.returncode == 0, result.stdout + result.stderr
    assert "MANIFEST_BINARY_CHANGED_DURING_REPAIR=YES" in result.stdout

    after = _read_manifest(wheel, "linux_x86_64")
    assert after["sha256"] == hashlib.sha256(repaired_bytes).hexdigest()
    assert _read_binary(wheel, "linux_x86_64") == repaired_bytes

    # The final RECORD is regenerated and binds both the final manifest
    # and the final binary: the whole point of this tool.
    assert _run_validator(wheel).returncode == 0


def test_unrelated_wheel_content_preserved_byte_for_byte(tmp_path):
    wheel = tmp_path / "enclave42-0.1.3-py3-none-linux_x86_64.whl"
    _make_wheel(wheel, "linux_x86_64", b"some-binary")
    with zipfile.ZipFile(wheel) as z:
        before_init = z.read("enclave42/__init__.py")

    _run_tool(wheel, "linux_x86_64")

    with zipfile.ZipFile(wheel) as z:
        after_init = z.read("enclave42/__init__.py")
    assert before_init == after_init == b""


def test_filename_and_wheel_tag_preserved(tmp_path):
    """The repack must not change the wheel's internal Tag: metadata
    line, so the filename tag keeps matching the WHEEL metadata."""
    wheel = tmp_path / "enclave42-0.1.3-py3-none-linux_x86_64.whl"
    _make_wheel(wheel, "linux_x86_64", b"some-binary")
    with zipfile.ZipFile(wheel) as z:
        before_wheel_meta = z.read("enclave42-0.1.3.dist-info/WHEEL").decode()

    _run_tool(wheel, "linux_x86_64")

    with zipfile.ZipFile(wheel) as z:
        after_wheel_meta = z.read("enclave42-0.1.3.dist-info/WHEEL").decode()
    before_tag = [l for l in before_wheel_meta.splitlines() if l.startswith("Tag")]
    after_tag = [l for l in after_wheel_meta.splitlines() if l.startswith("Tag")]
    assert before_tag == after_tag


def test_missing_manifest_fails_the_ci_job_not_silently(tmp_path):
    wheel = tmp_path / "enclave42-0.1.3-py3-none-linux_x86_64.whl"
    dist_info = "enclave42-0.1.3.dist-info"
    files = {
        "enclave42/__init__.py": b"",
        f"{dist_info}/METADATA": b"Metadata-Version: 2.1\nName: enclave42\nVersion: 0.1.3\n",
        f"{dist_info}/WHEEL": b"Wheel-Version: 1.0\nGenerator: test\nRoot-Is-Purelib: false\nTag: py3-none-any\n",
    }
    record_name = f"{dist_info}/RECORD"
    lines = [f"{name},sha256={_b64(data)},{len(data)}" for name, data in files.items()]
    lines.append(f"{record_name},,")
    with zipfile.ZipFile(wheel, "w") as z:
        for name, data in files.items():
            z.writestr(name, data)
        z.writestr(record_name, ("\n".join(lines) + "\n").encode())

    result = _run_tool(wheel, "linux_x86_64")
    assert result.returncode != 0


def test_missing_binary_named_by_manifest_fails_the_ci_job(tmp_path):
    wheel = tmp_path / "enclave42-0.1.3-py3-none-linux_x86_64.whl"
    dist_info = "enclave42-0.1.3.dist-info"
    manifest = {"platform": "linux_x86_64", "binary_filename": "dcap_runtime", "sha256": "0" * 64}
    manifest_bytes = json.dumps(manifest).encode()
    files = {
        f"{PREFIX}/linux_x86_64/native_manifest.json": manifest_bytes,
        "enclave42/__init__.py": b"",
        f"{dist_info}/METADATA": b"Metadata-Version: 2.1\nName: enclave42\nVersion: 0.1.3\n",
        f"{dist_info}/WHEEL": b"Wheel-Version: 1.0\nGenerator: test\nRoot-Is-Purelib: false\nTag: py3-none-any\n",
    }
    record_name = f"{dist_info}/RECORD"
    lines = [f"{name},sha256={_b64(data)},{len(data)}" for name, data in files.items()]
    lines.append(f"{record_name},,")
    with zipfile.ZipFile(wheel, "w") as z:
        for name, data in files.items():
            z.writestr(name, data)
        z.writestr(record_name, ("\n".join(lines) + "\n").encode())

    result = _run_tool(wheel, "linux_x86_64")
    assert result.returncode != 0


def test_wheel_with_already_stale_record_is_rejected_not_silently_trusted(tmp_path):
    """If the incoming wheel's OWN RECORD is already broken (a repair
    tool malfunctioned, or something tampered with it before this tool
    ever ran), this tool must refuse rather than build on top of
    untrusted state -- `wheel unpack`'s own validation enforces this
    for free."""
    wheel = tmp_path / "enclave42-0.1.3-py3-none-linux_x86_64.whl"
    _make_wheel(wheel, "linux_x86_64", b"original")
    with zipfile.ZipFile(wheel) as z:
        items = {i.filename: z.read(i.filename) for i in z.infolist()}
    items[f"{PREFIX}/linux_x86_64/dcap_runtime"] = b"corrupted-without-updating-record"
    with zipfile.ZipFile(wheel, "w") as z:
        for name, data in items.items():
            z.writestr(name, data)

    result = _run_tool(wheel, "linux_x86_64")
    assert result.returncode != 0
    assert "hash mismatch" in (result.stdout + result.stderr).lower() or "unpack" in (result.stdout + result.stderr).lower()
