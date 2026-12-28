"""Registers this test tree's own pytest markers.

Running the installed-wheel test trees with PYTHONPATH=sdk is not valid
evidence of installed-wheel compatibility: it makes repository source
importable even for modules setup.py deliberately excludes from the
customer wheel (the nvattest build inputs under nvat_runtime/),
hiding exactly the ModuleNotFoundError a clean install produces. Every
test file under sdk/enclave42/tests and sdk/confidential/tests is
therefore classified into two classes -- see
sdk/ci/test_installed_wheel_classification.py for the enumerated table
and the full rationale.

source_only: this test module's tested subject is deliberately
excluded from the public/customer wheel (setup.py's
_EXCLUDED_PATH_FRAGMENTS), or the module's own purpose is a whole-
repository-tree audit that must keep covering excluded source. It can
only run meaningfully against real repository source (PYTHONPATH=sdk
is legitimate and required there) -- never against a clean installed
wheel, where the underlying import would correctly fail.
"""

from __future__ import annotations


def pytest_configure(config):
    config.addinivalue_line(
        "markers",
        "source_only: tested subject is deliberately excluded from the "
        "public wheel (or audits the whole repository tree, excluded "
        "source included) -- runs only against repository source, never "
        "against an installed wheel.",
    )
