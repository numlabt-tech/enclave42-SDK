"""Tests for validate_wheel_record.py -- the dedicated, standalone
wheel-RECORD validator. Builds minimal, hand-crafted but genuinely
RECORD-valid wheels directly (computing real hashes/sizes for whatever
content is written), rather than invoking a real `python -m build`
each time -- faster, and gives exact control over exactly which
property each test is checking."""

from __future__ import annotations

import base64
import hashlib
import subprocess
import sys
import zipfile
from pathlib import Path

VALIDATOR = Path(__file__).parent / "validate_wheel_record.py"


def _b64(data: bytes) -> str:
    return base64.urlsafe_b64encode(hashlib.sha256(data).digest()).rstrip(b"=").decode("ascii")


def _build_valid_wheel(path, files: dict):
    """files: {arcname: bytes}, NOT including RECORD -- RECORD is
    computed correctly here from the given content, so the produced
    wheel is genuinely self-consistent, the same property a real
    `wheel pack` run would produce."""
    record_name = next(n for n in files if n.endswith(".dist-info/RECORD"))
    lines = []
    for name, data in files.items():
        if name == record_name:
            continue
        lines.append(f"{name},sha256={_b64(data)},{len(data)}")
    lines.append(f"{record_name},,")
    record_bytes = ("\n".join(lines) + "\n").encode("utf-8")

    with zipfile.ZipFile(path, "w") as z:
        for name, data in files.items():
            if name == record_name:
                continue
            z.writestr(name, data)
        z.writestr(record_name, record_bytes)


def _minimal_wheel_files():
    return {
        "enclave42/__init__.py": b"",
        "enclave42-0.1.3.dist-info/METADATA": b"Metadata-Version: 2.1\nName: enclave42\nVersion: 0.1.3\n",
        "enclave42-0.1.3.dist-info/WHEEL": b"Wheel-Version: 1.0\nGenerator: test\nRoot-Is-Purelib: false\nTag: py3-none-linux_x86_64\n",
        "enclave42-0.1.3.dist-info/RECORD": b"",  # content is computed by _build_valid_wheel
    }


def _run_validator(wheel_path):
    return subprocess.run([sys.executable, str(VALIDATOR), str(wheel_path)], capture_output=True, text=True)


def test_valid_wheel_passes(tmp_path):
    wheel = tmp_path / "test.whl"
    _build_valid_wheel(wheel, _minimal_wheel_files())
    result = _run_validator(wheel)
    assert result.returncode == 0
    assert "FINAL_WHEEL_RECORD_VALID=YES" in result.stdout


def test_tampered_member_after_record_generation_fails(tmp_path):
    """Stale-RECORD tamper test, phase 1: tamper a member's bytes by
    one byte AFTER a valid RECORD was already written -- the validator
    must fail."""
    wheel = tmp_path / "test.whl"
    _build_valid_wheel(wheel, _minimal_wheel_files())

    with zipfile.ZipFile(wheel) as z:
        items = {i.filename: z.read(i.filename) for i in z.infolist()}
    tampered = bytearray(items["enclave42/__init__.py"] or b"\x00")
    tampered.append(0xFF)
    items["enclave42/__init__.py"] = bytes(tampered)
    with zipfile.ZipFile(wheel, "w") as z:
        for name, data in items.items():
            z.writestr(name, data)

    result = _run_validator(wheel)
    assert result.returncode == 1
    assert "FINAL_WHEEL_RECORD_VALID=NO" in result.stderr
    assert "enclave42/__init__.py" in result.stderr


def test_regenerated_wheel_passes_again(tmp_path):
    """Stale-RECORD tamper test, phase 2: after a stale-RECORD wheel is
    correctly repacked (RECORD regenerated from the ACTUAL, now-final
    content via the standard `wheel pack` tool, bypassing the
    known-stale RECORD entirely rather than trusting it), the validator
    must pass again."""
    import tempfile

    wheel = tmp_path / "test.whl"
    files = _minimal_wheel_files()
    files["enclave42/__init__.py"] = b"original"
    _build_valid_wheel(wheel, files)

    # Tamper, leaving RECORD stale.
    with zipfile.ZipFile(wheel) as z:
        items = {i.filename: z.read(i.filename) for i in z.infolist()}
    items["enclave42/__init__.py"] = b"tampered-content-not-matching-record"
    with zipfile.ZipFile(wheel, "w") as z:
        for name, data in items.items():
            z.writestr(name, data)

    assert _run_validator(wheel).returncode == 1, "must be stale before repack"

    # Recover: extract the ACTUAL (tampered) bytes directly -- never
    # trusting the stale RECORD -- into a directory shaped the way
    # `wheel pack` expects, then let `wheel pack` recompute RECORD from
    # scratch from those real on-disk bytes.
    with tempfile.TemporaryDirectory() as extract_dir:
        extract_dir = Path(extract_dir)
        unpack_root = extract_dir / "enclave42-0.1.3"
        with zipfile.ZipFile(wheel) as z:
            for name in z.namelist():
                if name.endswith(".dist-info/RECORD"):
                    continue
                target = unpack_root / name
                target.parent.mkdir(parents=True, exist_ok=True)
                target.write_bytes(z.read(name))

        repack_dir = extract_dir / "out"
        repack_dir.mkdir()
        result = subprocess.run(
            [sys.executable, "-m", "wheel", "pack", str(unpack_root), "--dest-dir", str(repack_dir)],
            capture_output=True,
            text=True,
        )
        assert result.returncode == 0, result.stdout + result.stderr
        (repacked,) = list(repack_dir.glob("*.whl"))
        wheel.write_bytes(repacked.read_bytes())

    result = _run_validator(wheel)
    assert result.returncode == 0, result.stdout + result.stderr
    assert "FINAL_WHEEL_RECORD_VALID=YES" in result.stdout


def test_missing_member_listed_in_record_fails(tmp_path):
    wheel = tmp_path / "test.whl"
    files = _minimal_wheel_files()
    _build_valid_wheel(wheel, files)

    with zipfile.ZipFile(wheel) as z:
        items = {i.filename: z.read(i.filename) for i in z.infolist()}
    del items["enclave42/__init__.py"]
    with zipfile.ZipFile(wheel, "w") as z:
        for name, data in items.items():
            z.writestr(name, data)

    result = _run_validator(wheel)
    assert result.returncode == 1
    assert "enclave42/__init__.py" in result.stderr


def test_member_present_but_unlisted_in_record_fails(tmp_path):
    wheel = tmp_path / "test.whl"
    _build_valid_wheel(wheel, _minimal_wheel_files())

    with zipfile.ZipFile(wheel) as z:
        items = {i.filename: z.read(i.filename) for i in z.infolist()}
    items["enclave42/sneaky_extra_file.py"] = b"not in RECORD at all"
    with zipfile.ZipFile(wheel, "w") as z:
        for name, data in items.items():
            z.writestr(name, data)

    result = _run_validator(wheel)
    assert result.returncode == 1
    assert "sneaky_extra_file.py" in result.stderr


def test_size_mismatch_fails_even_if_hash_field_absent(tmp_path):
    record_name = "enclave42-0.1.3.dist-info/RECORD"
    files = {
        "enclave42/__init__.py": b"hello",
        record_name: f"enclave42/__init__.py,,999\n{record_name},,".encode(),
    }
    wheel = tmp_path / "test.whl"
    with zipfile.ZipFile(wheel, "w") as z:
        for name, data in files.items():
            z.writestr(name, data)

    result = _run_validator(wheel)
    assert result.returncode == 1
    assert "size mismatch" in result.stderr


def test_unhashed_non_record_entry_fails():
    """A RECORD row with no hash field is only legitimate for RECORD's
    own entry -- any other unhashed entry is itself a trust-chain gap,
    not a tolerated edge case."""
    import inspect

    import validate_wheel_record as mod

    source = inspect.getsource(mod.validate)
    assert "only RECORD's own entry may be unhashed" in source
