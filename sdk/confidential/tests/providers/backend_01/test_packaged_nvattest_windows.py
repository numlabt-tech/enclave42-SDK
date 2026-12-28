"""Windows x86_64 path of packaged_nvattest.materialized_nvattest().

Runs on every host: the platform is simulated for packaged_nvattest only,
and the packaged resources are replaced by a temporary directory.
"""

from __future__ import annotations

import hashlib
import json
import os
import types

import pytest

from confidential.providers.backend_01 import packaged_nvattest as pn

FAKE_EXE = b"MZ fake nvattest.exe for tests"
FAKE_SHA256 = hashlib.sha256(FAKE_EXE).hexdigest()


def _windows_host(monkeypatch, machine="AMD64"):
    monkeypatch.setattr(
        pn,
        "platform",
        types.SimpleNamespace(system=lambda: "Windows", machine=lambda: machine),
    )


def _stage(tmp_path, monkeypatch, *, exe=FAKE_EXE, sealed=FAKE_SHA256, manifest=None):
    root = tmp_path / "windows_x86_64"
    root.mkdir()
    (root / "nvattest.exe").write_bytes(exe)
    if manifest is None:
        manifest = {
            "platform": "windows_x86_64",
            "nvidia_version": pn.EXPECTED["nvidia_version"],
            "source_commit": pn.EXPECTED["source_commit"],
            "sha256": {"nvattest.exe": sealed},
        }
    (root / "nvat_manifest.json").write_text(json.dumps(manifest), "utf-8")
    monkeypatch.setattr(pn, "_WINDOWS_NATIVE_DIR", root)
    monkeypatch.setattr(pn, "WINDOWS_NVATTEST_SHA256", sealed)
    return root


def test_windows_runtime_is_materialized_privately_and_removed_afterwards(tmp_path, monkeypatch):
    _windows_host(monkeypatch)
    root = _stage(tmp_path, monkeypatch)

    with pn.materialized_nvattest() as (binary, directory):
        assert os.path.basename(binary) == "nvattest.exe"
        assert os.path.dirname(binary) == directory
        assert not directory.startswith(str(root))
        with open(binary, "rb") as f:
            assert f.read() == FAKE_EXE

    assert not os.path.exists(directory)


def test_windows_runtime_is_unavailable_until_its_hash_is_sealed(tmp_path, monkeypatch):
    _windows_host(monkeypatch)
    _stage(tmp_path, monkeypatch, sealed=None)

    with pytest.raises(pn.NvattestRuntimeUnavailable, match="not sealed"):
        with pn.materialized_nvattest():
            pass


def test_windows_runtime_rejects_a_tampered_binary(tmp_path, monkeypatch):
    _windows_host(monkeypatch)
    _stage(tmp_path, monkeypatch, exe=FAKE_EXE + b"tampered")

    with pytest.raises(pn.NvattestRuntimeUnavailable, match="integrity"):
        with pn.materialized_nvattest():
            pass


def test_windows_runtime_rejects_a_manifest_for_another_platform(tmp_path, monkeypatch):
    _windows_host(monkeypatch)
    _stage(
        tmp_path,
        monkeypatch,
        manifest={
            "platform": "linux_x86_64",
            "nvidia_version": pn.EXPECTED["nvidia_version"],
            "source_commit": pn.EXPECTED["source_commit"],
            "sha256": {"nvattest.exe": FAKE_SHA256},
        },
    )

    with pytest.raises(pn.NvattestRuntimeUnavailable, match="provenance"):
        with pn.materialized_nvattest():
            pass


def test_windows_runtime_rejects_a_manifest_from_another_nvidia_source(tmp_path, monkeypatch):
    _windows_host(monkeypatch)
    _stage(
        tmp_path,
        monkeypatch,
        manifest={
            "platform": "windows_x86_64",
            "nvidia_version": "2.1.0",
            "source_commit": pn.EXPECTED["source_commit"],
            "sha256": {"nvattest.exe": FAKE_SHA256},
        },
    )

    with pytest.raises(pn.NvattestRuntimeUnavailable, match="provenance"):
        with pn.materialized_nvattest():
            pass


def test_windows_runtime_missing_is_reported_as_unavailable(tmp_path, monkeypatch):
    _windows_host(monkeypatch)
    root = _stage(tmp_path, monkeypatch)
    (root / "nvattest.exe").unlink()

    with pytest.raises(pn.NvattestRuntimeUnavailable):
        with pn.materialized_nvattest():
            pass


def test_windows_arm64_is_not_supported(monkeypatch):
    _windows_host(monkeypatch, machine="ARM64")

    with pytest.raises(pn.NvattestRuntimeUnavailable, match="only"):
        with pn.materialized_nvattest():
            pass
