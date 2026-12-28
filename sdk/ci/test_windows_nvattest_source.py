"""Tests for sdk/ci/windows_nvattest_source.py. Offline: the "NVIDIA source"
is a throwaway local git repository and the patches are synthetic."""

from __future__ import annotations

import hashlib
import json
from pathlib import Path
import subprocess
import sys

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent))
import windows_nvattest_finalize as wf  # noqa: E402
import windows_nvattest_source as ws  # noqa: E402

PATCH = (
    "--- a/hello.txt\n"
    "+++ b/hello.txt\n"
    "@@ -1 +1 @@\n"
    "-hello\n"
    "+hello windows\n"
)


def git(repo: Path, *args: str) -> str:
    return subprocess.run(
        ["git", "-C", str(repo), "-c", "user.name=ci", "-c", "user.email=ci@invalid", "-c", "core.autocrlf=false", *args],
        check=True, capture_output=True, text=True,
    ).stdout


@pytest.fixture
def fake_source(tmp_path):
    repo = tmp_path / "nvidia"
    repo.mkdir()
    git(repo, "init", "-q")
    git(repo, "config", "core.autocrlf", "false")
    (repo / "hello.txt").write_bytes(b"hello\n")
    git(repo, "add", "hello.txt")
    git(repo, "commit", "-q", "-m", "base")
    commit = git(repo, "rev-parse", "HEAD").strip()

    packaged = tmp_path / "packaged_nvattest.py"
    packaged.write_text(f'EXPECTED = {{"nvidia_version": "1.2.2", "source_commit": "{commit}"}}\n', "utf-8")
    patch_dir = tmp_path / "patches"
    patch_dir.mkdir()
    (patch_dir / "only.patch").write_bytes(PATCH.encode())
    return repo, packaged, patch_dir


def use_patches(monkeypatch, patch_text: str) -> None:
    sha = hashlib.sha256(patch_text.encode()).hexdigest()
    monkeypatch.setattr(ws, "PATCHES", (("only.patch", sha),))


def test_real_pins_are_full_commit_ids_from_the_repository():
    pins = ws.pins()
    assert pins["NVIDIA_COMMIT"] == "9d12801cea8a198ea0f29640dfaf8a4017c841c5"
    vcpkg = json.loads(ws.VCPKG_MANIFEST.read_text("utf-8"))
    assert pins["VCPKG_COMMIT"] == vcpkg["builtin-baseline"]
    macos = json.loads(ws.MACOS_VCPKG_MANIFEST.read_text("utf-8"))
    assert macos["builtin-baseline"] == vcpkg["builtin-baseline"]
    assert macos["dependencies"] == vcpkg["dependencies"]
    linux = json.loads(ws.LINUX_VCPKG_MANIFEST.read_text("utf-8"))
    assert linux["builtin-baseline"] == vcpkg["builtin-baseline"]
    assert linux["dependencies"] == vcpkg["dependencies"]


def test_pins_refuses_a_macos_baseline_that_differs(tmp_path):
    windows = json.loads(ws.VCPKG_MANIFEST.read_text("utf-8"))
    other = dict(windows, **{"builtin-baseline": "0" * 40})
    macos_manifest = tmp_path / "vcpkg.json"
    macos_manifest.write_text(json.dumps(other), "utf-8")
    with pytest.raises(wf.FinalizeError, match="macOS vcpkg builtin-baseline"):
        ws.pins(macos_vcpkg_manifest=macos_manifest)


def test_pins_refuses_a_linux_baseline_that_differs(tmp_path):
    windows = json.loads(ws.VCPKG_MANIFEST.read_text("utf-8"))
    other = dict(windows, **{"builtin-baseline": "0" * 40})
    linux_manifest = tmp_path / "vcpkg.json"
    linux_manifest.write_text(json.dumps(other), "utf-8")
    with pytest.raises(wf.FinalizeError, match="Linux vcpkg builtin-baseline"):
        ws.pins(linux_vcpkg_manifest=linux_manifest)


def test_real_patches_match_their_pinned_hashes():
    for name, sha in ws.PATCHES:
        ws.normalized_patch(ws.PATCH_DIR / name, sha)


def test_crlf_copy_of_a_patch_has_the_same_hash(tmp_path):
    crlf = tmp_path / "crlf.patch"
    crlf.write_bytes(PATCH.replace("\n", "\r\n").encode())
    ws.normalized_patch(crlf, hashlib.sha256(PATCH.encode()).hexdigest())


def test_modified_patch_is_refused(tmp_path):
    changed = tmp_path / "changed.patch"
    changed.write_bytes(PATCH.replace("windows", "other").encode())
    with pytest.raises(wf.FinalizeError, match="sha256"):
        ws.normalized_patch(changed, hashlib.sha256(PATCH.encode()).hexdigest())


def test_apply_patches_the_pinned_commit(fake_source, monkeypatch):
    repo, packaged, patch_dir = fake_source
    use_patches(monkeypatch, PATCH)
    ws.apply(repo, patch_dir=patch_dir, source_path=packaged)
    assert (repo / "hello.txt").read_bytes() == b"hello windows\n"


def test_apply_refuses_another_commit(fake_source, monkeypatch):
    repo, packaged, patch_dir = fake_source
    use_patches(monkeypatch, PATCH)
    (repo / "hello.txt").write_bytes(b"hello\nnewer\n")
    git(repo, "commit", "-q", "-am", "newer")
    with pytest.raises(wf.FinalizeError, match="pinned"):
        ws.apply(repo, patch_dir=patch_dir, source_path=packaged)


def test_apply_refuses_a_dirty_checkout(fake_source, monkeypatch):
    repo, packaged, patch_dir = fake_source
    use_patches(monkeypatch, PATCH)
    (repo / "stray.txt").write_text("x")
    with pytest.raises(wf.FinalizeError, match="not clean"):
        ws.apply(repo, patch_dir=patch_dir, source_path=packaged)


def test_apply_fails_when_a_patch_does_not_apply(fake_source, monkeypatch):
    repo, packaged, patch_dir = fake_source
    stale = PATCH.replace("-hello\n", "-bonjour\n")
    (patch_dir / "only.patch").write_bytes(stale.encode())
    use_patches(monkeypatch, stale)
    with pytest.raises(wf.FinalizeError, match="git apply"):
        ws.apply(repo, patch_dir=patch_dir, source_path=packaged)
    assert (repo / "hello.txt").read_bytes() == b"hello\n"
