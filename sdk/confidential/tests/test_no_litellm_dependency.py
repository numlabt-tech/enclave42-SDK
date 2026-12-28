"""Whole-tree proof that nothing under sdk/confidential/ (excluding this
test file itself) mentions LiteLLM in any form. The client SDK talks only
to Enclave42's confidential endpoints and the backend's evidence/invoke
endpoints, never to LiteLLM, which is used only on the server side."""

import os
import pathlib

import pytest

# SOURCE_ONLY: by design, this test's whole-tree scan covers files
# setup.py's own _EXCLUDED_PATH_FRAGMENTS deliberately excludes from
# the public wheel (nvat_runtime/) -- narrowing it
# to only the wheel's content would silently stop checking the
# excluded tooling for the same hygiene property. Runs only
# against repository source (see sdk/conftest.py and
# sdk/ci/test_installed_wheel_classification.py, the authoritative
# classification table).
pytestmark = pytest.mark.source_only

# ENCLAVE42_TEST_REPO_ROOT (test-only): see test_public_client.py for
# why this file cannot always infer the confidential/ directory from
# its own __file__ nesting depth once the installed-wheel CI step
# copies it.
_raw_test_repo_root = os.environ.get("ENCLAVE42_TEST_REPO_ROOT")
if _raw_test_repo_root:
    CONFIDENTIAL_ROOT = pathlib.Path(_raw_test_repo_root).resolve() / "sdk" / "confidential"
else:
    CONFIDENTIAL_ROOT = pathlib.Path(__file__).resolve().parents[1]


def test_no_file_mentions_litellm():
    # Excluded by basename, not by path identity: the installed-wheel CI
    # step copies this test tree to a second on-disk location before
    # running pytest, so __file__ (the copy) and the matching file this
    # scan finds under the real, unmoved CONFIDENTIAL_ROOT source tree
    # (this file's own original) are two different paths with identical
    # content -- a path-identity comparison would never exclude either
    # one, re-tripping this test on its own docstring every time.
    own_name = pathlib.Path(__file__).name
    offenders = []
    for path in CONFIDENTIAL_ROOT.rglob("*.py"):
        if path.name == own_name:
            continue
        text = path.read_text().lower()
        if "litellm" in text:
            offenders.append(str(path))
    assert offenders == []
