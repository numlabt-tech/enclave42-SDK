"""sdk/ci/scan_forbidden_identities.py, with made-up tokens only."""

from __future__ import annotations

from pathlib import Path
import subprocess
import sys

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent))

import scan_forbidden_identities as sfi  # noqa: E402

SCANNER = Path(__file__).resolve().parent / "scan_forbidden_identities.py"
TOKEN = "zzexampletokenzz"


def _run(root, token_file=None, strict=False):
    env = {k: v for k, v in __import__("os").environ.items() if k not in (sfi.TOKEN_FILE_ENV, sfi.STRICT_ENV)}
    if token_file is not None:
        env[sfi.TOKEN_FILE_ENV] = str(token_file)
    if strict:
        env[sfi.STRICT_ENV] = "1"
    return subprocess.run([sys.executable, str(SCANNER), str(root)], capture_output=True, text=True, env=env, timeout=60)


@pytest.fixture
def tokens(tmp_path):
    path = tmp_path / "tokens.txt"
    path.write_text(f"\n  {TOKEN}  \n\n", "utf-8")
    return path


def test_clean_tree_passes(tmp_path, tokens):
    root = tmp_path / "tree"
    root.mkdir()
    (root / "a.txt").write_text("nothing to see\n", "utf-8")
    result = _run(root, tokens)
    assert result.returncode == 0
    assert "TOTAL_MATCHES=0" in result.stdout


def test_content_match_is_case_insensitive_in_text_and_binary_and_never_prints_the_token(tmp_path, tokens):
    root = tmp_path / "tree"
    root.mkdir()
    (root / "a.txt").write_text("line one\nsee ZZExampleTokenZZ here\n", "utf-8")
    (root / "b.bin").write_bytes(b"\x00\xff" + TOKEN.upper().encode() + b"\x00")
    result = _run(root, tokens)
    assert result.returncode == 1
    assert "MATCH content a.txt:2" in result.stdout
    assert "MATCH content b.bin:1" in result.stdout
    assert "CONTENT_MATCHES=2" in result.stdout
    assert TOKEN not in (result.stdout + result.stderr).lower()


def test_path_components_are_checked(tmp_path, tokens):
    root = tmp_path / "tree"
    (root / f"dir-{TOKEN}").mkdir(parents=True)
    (root / f"dir-{TOKEN}" / "x.txt").write_text("ok\n", "utf-8")
    (root / f"{TOKEN.upper()}.txt").write_text("ok\n", "utf-8")
    result = _run(root, tokens)
    assert result.returncode == 1
    assert "PATH_MATCHES=2" in result.stdout


def test_build_and_vcs_directories_are_skipped(tmp_path, tokens):
    root = tmp_path / "tree"
    for name in sorted(sfi.EXCLUDED_DIRS):
        (root / name).mkdir(parents=True)
        (root / name / "f").write_text(TOKEN, "utf-8")
    result = _run(root, tokens)
    assert result.returncode == 0, result.stdout


def test_unconfigured_scanner_exits_0_locally_and_1_in_strict_mode(tmp_path):
    root = tmp_path / "tree"
    root.mkdir()
    assert _run(root).returncode == 0
    assert _run(root, strict=True).returncode == 1
    empty = tmp_path / "empty.txt"
    empty.write_text("\n\n", "utf-8")
    assert _run(root, empty).returncode == 0
    assert _run(root, empty, strict=True).returncode == 1
    assert _run(root, tmp_path / "missing.txt", strict=True).returncode == 1


def test_a_match_fails_even_without_strict_mode(tmp_path, tokens):
    root = tmp_path / "tree"
    root.mkdir()
    (root / "a.txt").write_text(TOKEN, "utf-8")
    assert _run(root, tokens, strict=False).returncode == 1


def test_scanner_source_holds_no_token_list():
    text = SCANNER.read_text("utf-8")
    assert "TOKENS = [" not in text and "TOKENS = (" not in text
