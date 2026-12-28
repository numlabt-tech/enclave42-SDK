"""macOS arm64 / x86_64 path of packaged_nvattest.materialized_nvattest().

Runs on every host: the platform is simulated for packaged_nvattest only,
and the packaged resources are replaced by a temporary directory.
"""

from __future__ import annotations

import hashlib
import json
import os
import stat
import sys
import types

import pytest

from confidential.providers.backend_01 import packaged_nvattest as pn

FAKE_BINARY = b"\xcf\xfa\xed\xfe fake nvattest for tests"
FAKE_SHA256 = hashlib.sha256(FAKE_BINARY).hexdigest()


def _macos_host(monkeypatch, machine="arm64"):
    monkeypatch.setattr(
        pn,
        "platform",
        types.SimpleNamespace(system=lambda: "Darwin", machine=lambda: machine),
    )


def _stage(tmp_path, monkeypatch, *, target="macos_arm64", binary=FAKE_BINARY, sealed=FAKE_SHA256, manifest=None):
    root = tmp_path / target
    root.mkdir()
    (root / "nvattest").write_bytes(binary)
    if manifest is None:
        manifest = {
            "platform": target,
            "nvidia_version": pn.EXPECTED["nvidia_version"],
            "source_commit": pn.EXPECTED["source_commit"],
            "sha256": {"nvattest": sealed},
        }
    (root / "nvat_manifest.json").write_text(json.dumps(manifest), "utf-8")
    monkeypatch.setattr(pn, "_MACOS_NATIVE_ROOT", tmp_path)
    monkeypatch.setattr(pn, "MACOS_NVATTEST_SHA256", sealed)
    return root


@pytest.mark.parametrize("machine, target", [("arm64", "macos_arm64"), ("x86_64", "macos_x86_64")])
def test_macos_runtime_is_materialized_privately_and_removed_afterwards(tmp_path, monkeypatch, machine, target):
    _macos_host(monkeypatch, machine)
    root = _stage(tmp_path, monkeypatch, target=target)

    with pn.materialized_nvattest() as (binary, directory):
        assert os.path.basename(binary) == "nvattest"
        assert os.path.dirname(binary) == directory
        assert not directory.startswith(str(root))
        with open(binary, "rb") as f:
            assert f.read() == FAKE_BINARY
        if sys.platform != "win32":
            assert stat.S_IMODE(os.stat(binary).st_mode) == 0o700
            assert stat.S_IMODE(os.stat(directory).st_mode) == 0o700

    assert not os.path.exists(directory)


def test_macos_runtime_is_unavailable_until_its_hash_is_sealed(tmp_path, monkeypatch):
    _macos_host(monkeypatch)
    _stage(tmp_path, monkeypatch, sealed=None)

    with pytest.raises(pn.NvattestRuntimeUnavailable, match="not sealed"):
        with pn.materialized_nvattest():
            pass


def test_macos_runtime_rejects_a_tampered_binary(tmp_path, monkeypatch):
    _macos_host(monkeypatch)
    _stage(tmp_path, monkeypatch, binary=FAKE_BINARY + b"tampered")

    with pytest.raises(pn.NvattestRuntimeUnavailable, match="integrity"):
        with pn.materialized_nvattest():
            pass


def test_macos_runtime_rejects_the_other_architecture(tmp_path, monkeypatch):
    # An x86_64 Python (for example under Rosetta) must not run a binary
    # staged for arm64, even with a valid hash.
    _macos_host(monkeypatch, machine="x86_64")
    _stage(tmp_path, monkeypatch, target="macos_arm64")

    with pytest.raises(pn.NvattestRuntimeUnavailable, match="unavailable or malformed"):
        with pn.materialized_nvattest():
            pass


def test_macos_runtime_rejects_a_manifest_for_another_platform(tmp_path, monkeypatch):
    _macos_host(monkeypatch)
    _stage(
        tmp_path,
        monkeypatch,
        manifest={
            "platform": "macos_x86_64",
            "nvidia_version": pn.EXPECTED["nvidia_version"],
            "source_commit": pn.EXPECTED["source_commit"],
            "sha256": {"nvattest": FAKE_SHA256},
        },
    )

    with pytest.raises(pn.NvattestRuntimeUnavailable, match="provenance"):
        with pn.materialized_nvattest():
            pass


def test_macos_runtime_rejects_a_manifest_from_another_nvidia_source(tmp_path, monkeypatch):
    _macos_host(monkeypatch)
    _stage(
        tmp_path,
        monkeypatch,
        manifest={
            "platform": "macos_arm64",
            "nvidia_version": pn.EXPECTED["nvidia_version"],
            "source_commit": "0" * 40,
            "sha256": {"nvattest": FAKE_SHA256},
        },
    )

    with pytest.raises(pn.NvattestRuntimeUnavailable, match="provenance"):
        with pn.materialized_nvattest():
            pass


def test_macos_runtime_missing_is_reported_as_unavailable(tmp_path, monkeypatch):
    _macos_host(monkeypatch)
    root = _stage(tmp_path, monkeypatch)
    (root / "nvattest").unlink()

    with pytest.raises(pn.NvattestRuntimeUnavailable):
        with pn.materialized_nvattest():
            pass


def test_macos_other_architectures_are_not_supported(monkeypatch):
    _macos_host(monkeypatch, machine="ppc64")

    with pytest.raises(pn.NvattestRuntimeUnavailable, match="only"):
        with pn.materialized_nvattest():
            pass
