"""Linux x86_64 path of packaged_nvattest.materialized_nvattest().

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

FAKE_BINARY = b"\x7fELF fake nvattest for tests"
FAKE_SHA256 = hashlib.sha256(FAKE_BINARY).hexdigest()


def _linux_host(monkeypatch, machine="x86_64"):
    monkeypatch.setattr(
        pn,
        "platform",
        types.SimpleNamespace(system=lambda: "Linux", machine=lambda: machine),
    )


def _manifest(**overrides):
    manifest = {
        "platform": "linux_x86_64",
        "nvidia_version": pn.EXPECTED["nvidia_version"],
        "source_commit": pn.EXPECTED["source_commit"],
        "sha256": {"nvattest": FAKE_SHA256},
    }
    manifest.update(overrides)
    return manifest


def _stage(tmp_path, monkeypatch, *, binary=FAKE_BINARY, sealed=FAKE_SHA256, manifest=None):
    root = tmp_path / "linux_x86_64"
    root.mkdir()
    (root / "nvattest").write_bytes(binary)
    (root / "nvat_manifest.json").write_text(json.dumps(manifest or _manifest()), "utf-8")
    monkeypatch.setattr(pn, "_LINUX_NATIVE_DIR", root)
    monkeypatch.setattr(pn, "LINUX_NVATTEST_SHA256", sealed)
    return root


@pytest.mark.parametrize("machine", ["x86_64", "AMD64"])
def test_linux_runtime_is_materialized_privately_and_removed_afterwards(tmp_path, monkeypatch, machine):
    _linux_host(monkeypatch, machine)
    root = _stage(tmp_path, monkeypatch)

    with pn.materialized_nvattest() as (binary, directory):
        assert os.path.basename(binary) == "nvattest"
        assert os.path.dirname(binary) == directory
        assert not directory.startswith(str(root))
        # Only the binary is materialized: nothing to vendor, no symlink.
        assert os.listdir(directory) == ["nvattest"]
        with open(binary, "rb") as f:
            assert f.read() == FAKE_BINARY
        if sys.platform != "win32":
            assert stat.S_IMODE(os.stat(binary).st_mode) == 0o700
            assert stat.S_IMODE(os.stat(directory).st_mode) == 0o700

    assert not os.path.exists(directory)


def test_linux_runtime_is_unavailable_until_its_hash_is_sealed(tmp_path, monkeypatch):
    _linux_host(monkeypatch)
    _stage(tmp_path, monkeypatch, sealed=None)

    with pytest.raises(pn.NvattestRuntimeUnavailable, match="not sealed"):
        with pn.materialized_nvattest():
            pass


def test_linux_runtime_rejects_a_tampered_binary(tmp_path, monkeypatch):
    _linux_host(monkeypatch)
    _stage(tmp_path, monkeypatch, binary=FAKE_BINARY + b"tampered")

    with pytest.raises(pn.NvattestRuntimeUnavailable, match="integrity"):
        with pn.materialized_nvattest():
            pass


@pytest.mark.parametrize(
    "manifest",
    [
        _manifest(platform="windows_x86_64"),
        _manifest(source_commit="0" * 40),
        _manifest(nvidia_version="1.2.1"),
        _manifest(sha256={"nvattest": "0" * 64}),
        _manifest(sha256={"nvattest": FAKE_SHA256, "libnvat.so.1.2.2": "0" * 64}),
    ],
    ids=["other-platform", "other-source", "other-version", "other-hash", "extra-library"],
)
def test_linux_runtime_rejects_a_manifest_that_does_not_match_the_seal(tmp_path, monkeypatch, manifest):
    _linux_host(monkeypatch)
    _stage(tmp_path, monkeypatch, manifest=manifest)

    with pytest.raises(pn.NvattestRuntimeUnavailable, match="provenance"):
        with pn.materialized_nvattest():
            pass


def test_linux_runtime_rejects_a_symlinked_binary(tmp_path, monkeypatch):
    if sys.platform == "win32":
        pytest.skip("creating symlinks needs extra privileges on Windows")
    _linux_host(monkeypatch)
    root = _stage(tmp_path, monkeypatch)
    real = tmp_path / "elsewhere"
    real.write_bytes(FAKE_BINARY)
    (root / "nvattest").unlink()
    (root / "nvattest").symlink_to(real)

    with pytest.raises(pn.NvattestRuntimeUnavailable, match="Invalid NVIDIA runtime file"):
        with pn.materialized_nvattest():
            pass


def test_linux_runtime_missing_is_reported_as_unavailable(tmp_path, monkeypatch):
    _linux_host(monkeypatch)
    root = _stage(tmp_path, monkeypatch)
    (root / "nvattest").unlink()

    with pytest.raises(pn.NvattestRuntimeUnavailable):
        with pn.materialized_nvattest():
            pass


@pytest.mark.parametrize("machine", ["aarch64", "i686"])
def test_other_linux_architectures_are_not_supported(monkeypatch, machine):
    _linux_host(monkeypatch, machine)

    with pytest.raises(pn.NvattestRuntimeUnavailable, match="only"):
        with pn.materialized_nvattest():
            pass
