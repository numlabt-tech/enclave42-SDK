"""Regression coverage for the ENCLAVE42_TEST_REPO_ROOT contract.

sdk/enclave42/tests/test_public_client.py once mis-resolved the
repository root in CI: the installed-wheel CI step copies its tests/
directory to a flattened sibling location (installed-enclave42-tests/),
so Path(__file__).resolve().parents[3] no longer meant repository root
once the file's nesting depth changed. Several files under
sdk/confidential/tests/ had the same problem (each inferring the
repository/package/core root the same way, for a path outside its own
copied tests/ tree). All of them now read ENCLAVE42_TEST_REPO_ROOT when the
installed-wheel CI step sets it, falling back to their original
parents[N] inference for plain in-repo runs where the variable is
absent.

test_public_client.py gets full dynamic-import-based behavioral
coverage below (items 1-4). The other files get source-pattern coverage
here, a permanent guard against the contract being quietly reverted;
their runtime behavior under the copy-and-flatten layout is exercised
by running pytest on copies of both test trees with
ENCLAVE42_TEST_REPO_ROOT set, as the installed-wheel CI step does.
"""

from __future__ import annotations

import importlib.util
import os
import sys
import uuid
from pathlib import Path

import pytest

SDK_ROOT = Path(__file__).resolve().parent.parent
REPO_ROOT = SDK_ROOT.parent


def _load_module(relpath: str, env_repo_root: str | None):
    """Load the real file at sdk/<relpath> fresh, under a controlled
    ENCLAVE42_TEST_REPO_ROOT, with sdk/ guaranteed importable -- the
    two conditions (env var present/absent) a real CI run and a real
    local developer run respectively put these files under."""
    path = SDK_ROOT / relpath
    modname = f"_enclave42_contract_check_{uuid.uuid4().hex}"

    original_env = os.environ.get("ENCLAVE42_TEST_REPO_ROOT")
    original_sys_path = list(sys.path)
    if env_repo_root is None:
        os.environ.pop("ENCLAVE42_TEST_REPO_ROOT", None)
    else:
        os.environ["ENCLAVE42_TEST_REPO_ROOT"] = env_repo_root
    if str(SDK_ROOT) not in sys.path:
        sys.path.insert(0, str(SDK_ROOT))
    try:
        spec = importlib.util.spec_from_file_location(modname, path)
        mod = importlib.util.module_from_spec(spec)
        sys.modules[modname] = mod
        spec.loader.exec_module(mod)
        return mod
    finally:
        sys.path[:] = original_sys_path
        if original_env is None:
            os.environ.pop("ENCLAVE42_TEST_REPO_ROOT", None)
        else:
            os.environ["ENCLAVE42_TEST_REPO_ROOT"] = original_env
        sys.modules.pop(modname, None)


# ---------------------------------------------------------------------
# test_public_client.py -- behavioral coverage, items 1-4.
# ---------------------------------------------------------------------


def test_public_client_fallback_still_resolves_real_example_without_env_var():
    """Ordinary local/in-repo execution (no ENCLAVE42_TEST_REPO_ROOT)
    must keep working exactly as before -- the fallback parents[3]
    inference is unchanged."""
    mod = _load_module("enclave42/tests/test_public_client.py", env_repo_root=None)
    assert mod.REPO_ROOT == REPO_ROOT
    assert mod.EXAMPLE_PATH == REPO_ROOT / "sdk" / "examples" / "confidential_demo.py"
    assert mod.EXAMPLE_PATH.is_file()


def test_public_client_explicit_root_resolves_example_regardless_of_file_nesting():
    """Items 1+2: pointed at a root via the env var -- standing in for
    the CI-only copied-tree location where parents[3] no longer means
    repository root -- REPO_ROOT/EXAMPLE_PATH still resolve correctly,
    proving this no longer depends on this test file's own copied
    __file__ nesting depth."""
    mod = _load_module("enclave42/tests/test_public_client.py", env_repo_root=str(REPO_ROOT))
    assert mod.REPO_ROOT == REPO_ROOT
    assert mod.EXAMPLE_PATH == REPO_ROOT / "sdk" / "examples" / "confidential_demo.py"
    assert mod.EXAMPLE_PATH.is_file()


def test_public_client_example_hygiene_test_still_present():
    """Item 3: the actual security/product test must not have been
    skipped, xfailed, deleted, renamed, or weakened while fixing the
    path bug."""
    mod = _load_module("enclave42/tests/test_public_client.py", env_repo_root=None)
    assert hasattr(mod, "test_example_file_contains_no_internal_identifiers")
    func = mod.test_example_file_contains_no_internal_identifiers
    marks = getattr(func, "pytestmark", [])
    assert not any(getattr(m, "name", "") in ("skip", "xfail") for m in marks)


def test_public_client_forbidden_internal_strings_unchanged():
    """Item 4: the actual forbidden-internal-identifier set the public
    example is checked against must still be the real, intact set --
    not quietly narrowed while fixing the path bug."""
    mod = _load_module("enclave42/tests/test_public_client.py", env_repo_root=None)
    for name in (
        "backend_01",
        "CANARY_VERIFICATION_POLICY",
        "VerifierRegistry",
        "CryptoDriverRegistry",
        "ReferenceUrllibTransport",
        "provider_id",
        "confidential=True",
    ):
        assert name in mod.FORBIDDEN_INTERNAL_STRINGS


# ---------------------------------------------------------------------
# The other files with the same root-inference problem.
# Source-pattern coverage: a permanent guard against the contract being
# quietly reverted. Their runtime behavior under the copy-and-flatten
# layout is exercised by the copied-tree pytest run (see module
# docstring).
# ---------------------------------------------------------------------

_OTHER_FIXED_FILES = [
    "confidential/tests/test_gateway_session_schema_compatibility.py",
    "confidential/tests/core/test_stream.py",
    "confidential/tests/providers/backend_01/test_gpu_verifier.py",
    "confidential/tests/test_no_litellm_dependency.py",
    "confidential/tests/core/test_no_backend_identity_in_public_api.py",
]


@pytest.mark.parametrize("relpath", _OTHER_FIXED_FILES)
def test_sibling_file_reads_explicit_test_repo_root_with_fallback_preserved(relpath):
    text = (SDK_ROOT / relpath).read_text()
    assert 'os.environ.get("ENCLAVE42_TEST_REPO_ROOT")' in text
    assert ".parents[" in text, "original fallback inference must be preserved for plain in-repo runs"


def test_no_litellm_dependency_self_exclusion_is_by_basename_not_identity():
    """A copied-tree run showed that the OLD
    `path == pathlib.Path(__file__)` self-exclusion silently re-trips on this test's own docstring once the CI copy
    step makes __file__ (the copy) and the file this scan finds under
    the real, unmoved CONFIDENTIAL_ROOT (this file's own original) two
    different on-disk paths with identical content. The fix excludes
    by basename instead."""
    text = (SDK_ROOT / "confidential" / "tests" / "test_no_litellm_dependency.py").read_text()
    assert "path.name == own_name" in text
    assert "path == pathlib.Path(__file__)" not in text


def test_no_production_sdk_code_reads_the_test_only_env_var():
    """ENCLAVE42_TEST_REPO_ROOT is test-only by design -- production
    SDK code must never depend on it."""
    production_dirs = [SDK_ROOT / "enclave42", SDK_ROOT / "confidential"]
    for production_dir in production_dirs:
        for py_file in production_dir.rglob("*.py"):
            if "tests" in py_file.relative_to(SDK_ROOT).parts:
                continue
            assert "ENCLAVE42_TEST_REPO_ROOT" not in py_file.read_text()
