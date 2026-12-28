"""INSTALLED_WHEEL_TEST / SOURCE_REPOSITORY_TEST classification for
every test file under sdk/enclave42/tests and sdk/confidential/tests.

CI runs the test suite twice: once against repository source, and once
against a clean install of the built wheel, with no repository source
importable (only file fixtures stay on disk). A test whose subject ships
in the wheel is INSTALLED_WHEEL_TEST. A test that audits repository
source beyond what the wheel ships is SOURCE_REPOSITORY_TEST: it carries
the source_only marker (registered in sdk/conftest.py) and the
installed-wheel CI step removes it from the copied test tree.

Every real test_*.py file must appear in exactly one list.
"""

from __future__ import annotations

from pathlib import Path

import pytest

SDK_ROOT = Path(__file__).resolve().parent.parent

SOURCE_REPOSITORY_TEST_FILES = (
    # Whole-tree audit that nothing under sdk/confidential/ mentions
    # LiteLLM: it scans repository source, so it runs against the source.
    "confidential/tests/test_no_litellm_dependency.py",
)

# Some of these read a repository-stored fixture through a plain file
# path (never an import), documented per file below.
INSTALLED_WHEEL_TEST_FILES = (
    "enclave42/tests/test_public_client.py",
    # fixture: enclave42/tests/fixtures/security_receipt_golden_vectors.json (static read)
    "enclave42/tests/test_security_receipt_golden_vectors.py",  # fixture: sdk/examples/confidential_demo.py (static read, not import)
    "confidential/tests/compat/test_openai_like_client.py",
    "confidential/tests/core/test_challenge.py",
    "confidential/tests/core/test_crypto_driver_registry.py",
    # reads confidential/core/*.py as raw text; that source is shipped.
    "confidential/tests/core/test_no_backend_identity_in_public_api.py",
    "confidential/tests/core/test_policy.py",
    "confidential/tests/core/test_session_state_machine.py",
    "confidential/tests/core/test_stream.py",  # fixture: confidential/tests/fixtures/*.json (static read)
    "confidential/tests/core/test_verifier_registry.py",
    "confidential/tests/providers/backend_01/test_confidential_backend_crypto_driver.py",
    "confidential/tests/providers/backend_01/test_confidential_backend_verifier_orchestration.py",
    "confidential/tests/providers/backend_01/test_dcap_runtime_subprocess.py",
    # tested subject (gpu_verifier.py) is shipped; it imports only
    # .nvat_network_policy and ...core.types.
    "confidential/tests/providers/backend_01/test_gpu_verifier.py",
    "confidential/tests/providers/backend_01/test_native_runtime_resolver.py",
    "confidential/tests/providers/backend_01/test_native_targets.py",
    "confidential/tests/providers/backend_01/test_nvat_network_policy.py",
    # fixture: none (resources are staged in tmp_path); tested subject
    # (packaged_nvattest.py) IS shipped.
    "confidential/tests/providers/backend_01/test_packaged_nvattest_linux.py",
    "confidential/tests/providers/backend_01/test_packaged_nvattest_macos.py",
    "confidential/tests/providers/backend_01/test_packaged_nvattest_windows.py",
    # fixture: tests/providers/backend_01/fixtures/*.bin+*.json (test-local, within the copied tree)
    "confidential/tests/providers/backend_01/test_real_dcap_qvl_verification_against_offline_fixture.py",
    "confidential/tests/providers/backend_01/test_report_data_binding.py",
    "confidential/tests/providers/backend_01/test_tdx_verifier.py",
    "confidential/tests/test_gateway_session_schema_compatibility.py",  # fixture: confidential/tests/fixtures/*.json
)


def _all_real_test_files() -> set[str]:
    found = set()
    for root in ("enclave42/tests", "confidential/tests"):
        for path in (SDK_ROOT / root).rglob("test_*.py"):
            found.add(str(path.relative_to(SDK_ROOT)).replace("\\", "/"))
    return found


def test_classification_lists_have_no_duplicates_and_no_overlap():
    assert len(SOURCE_REPOSITORY_TEST_FILES) == len(set(SOURCE_REPOSITORY_TEST_FILES))
    assert len(INSTALLED_WHEEL_TEST_FILES) == len(set(INSTALLED_WHEEL_TEST_FILES))
    overlap = set(SOURCE_REPOSITORY_TEST_FILES) & set(INSTALLED_WHEEL_TEST_FILES)
    assert overlap == set(), f"files classified as both: {overlap}"


def test_every_real_test_file_is_classified_exactly_once():
    real = _all_real_test_files()
    classified = set(SOURCE_REPOSITORY_TEST_FILES) | set(INSTALLED_WHEEL_TEST_FILES)
    missing = real - classified
    stale = classified - real
    assert missing == set(), f"UNCLASSIFIED test files found: {missing}"
    assert stale == set(), f"classified files that no longer exist: {stale}"


def _module_has_source_only_marker(relpath: str) -> bool:
    text = (SDK_ROOT / relpath).read_text()
    return "pytest.mark.source_only" in text


@pytest.mark.parametrize("relpath", SOURCE_REPOSITORY_TEST_FILES)
def test_source_repository_file_carries_the_marker(relpath):
    assert _module_has_source_only_marker(relpath), (
        f"{relpath} is classified SOURCE_REPOSITORY_TEST but has no "
        "pytestmark = pytest.mark.source_only"
    )


@pytest.mark.parametrize("relpath", INSTALLED_WHEEL_TEST_FILES)
def test_installed_wheel_file_does_not_carry_the_marker(relpath):
    assert not _module_has_source_only_marker(relpath), (
        f"{relpath} is classified INSTALLED_WHEEL_TEST but carries "
        "pytest.mark.source_only -- it would be silently excluded from "
        "the installed-wheel suite"
    )


def test_no_litellm_dependency_scans_the_whole_confidential_tree():
    text = (SDK_ROOT / "confidential/tests/test_no_litellm_dependency.py").read_text()
    assert 'CONFIDENTIAL_ROOT.rglob("*.py")' in text
