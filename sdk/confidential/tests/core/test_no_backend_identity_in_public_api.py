"""Mechanical enforcement, mirroring the provider-neutrality test in the
Enclave42 gateway's own test suite: no CODE (comments excluded) under
confidential/core/ may reference a backend-specific (or any other single
provider's) concept, and core/ may never import from providers/."""

import os
import pathlib
import re

# ENCLAVE42_TEST_REPO_ROOT (test-only): see test_public_client.py for
# why this file cannot always infer the confidential/core/ directory
# from its own __file__ nesting depth once the installed-wheel CI
# step copies it.
_raw_test_repo_root = os.environ.get("ENCLAVE42_TEST_REPO_ROOT")
if _raw_test_repo_root:
    CORE_DIR = pathlib.Path(_raw_test_repo_root).resolve() / "sdk" / "confidential" / "core"
else:
    CORE_DIR = pathlib.Path(__file__).resolve().parents[2] / "core"

# Only neutral transport-identifier/route patterns and unrelated
# third-party-library-name checks are listed here; provider identities
# are checked by a separate repository-wide scan.
FORBIDDEN_PATTERNS = [
    re.compile(r"instance_id", re.I),
    re.compile(r"instanceId"),
    re.compile(r"e2e_pubkey", re.I),
    re.compile(r"e2ePubkey"),
    re.compile(r"X-Instance-Id", re.I),
    re.compile(r"X-E2E-Nonce", re.I),
    re.compile(r"/e2e/invoke"),
    re.compile(r"/e2e/instances"),
    re.compile(r"\bnv_attestation_sdk\b"),
    re.compile(r"\bdcap_qvl\b"),
    re.compile(r"\btd_attributes\b"),
]


def _strip_comments_and_docstrings(source: str) -> str:
    # Deliberately simple, mirroring the gateway-side test's documented
    # simplifying assumption: strips '#' line comments and triple-quoted
    # strings (docstrings). Sanity-checked below by its own companion
    # test.
    no_triple_double = re.sub(r'"""[\s\S]*?"""', "", source)
    no_triple_single = re.sub(r"'''[\s\S]*?'''", "", no_triple_double)
    lines = []
    for line in no_triple_single.split("\n"):
        idx = line.find("#")
        lines.append(line if idx == -1 else line[:idx])
    return "\n".join(lines)


def _core_files():
    return sorted(CORE_DIR.glob("*.py"))


def test_sanity_strip_comments_and_docstrings_does_not_remove_real_code():
    sample = 'x = 1  # a comment\n"""a docstring"""\ny = 2\n'
    stripped = _strip_comments_and_docstrings(sample)
    assert "x = 1" in stripped
    assert "y = 2" in stripped
    assert "a docstring" not in stripped
    assert "a comment" not in stripped


def test_core_files_exist():
    files = _core_files()
    assert len(files) >= 5, "sanity check: expected several core/*.py modules"


def test_no_code_in_core_references_a_backend_specific_concept():
    for path in _core_files():
        source = path.read_text()
        code = _strip_comments_and_docstrings(source)
        for pattern in FORBIDDEN_PATTERNS:
            assert not pattern.search(code), f"{path.name} contains forbidden pattern {pattern.pattern} in code"


def test_no_code_in_core_imports_from_providers():
    forbidden_import = re.compile(r"from\s+\.\.\.?providers")
    for path in _core_files():
        source = path.read_text()
        assert not forbidden_import.search(source), f"{path.name} imports from providers/"
