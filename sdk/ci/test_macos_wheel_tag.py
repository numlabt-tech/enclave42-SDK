"""Tests for setup.py's macOS wheel-tag architecture correction
(_corrected_macos_platform_tag) -- proves the single-arch tag contract
on any host, with no macOS build or Rust toolchain needed: the function
under test is pure string/tuple logic with no platform dependency.

Background (the bug this fixes): GitHub's macOS Python
interpreters report a universal2-capable platform tag (e.g.
macosx_10_9_universal2) regardless of which single-architecture
Enclave42 target (macos_x86_64 or macos_arm64) the wheel is actually
being built for -- bdist_wheel's default get_tag() blindly propagated
that, so BOTH macOS wheels ended up claiming universal2 while each
only ever bundles ONE architecture's dcap_runtime binary. delocate
correctly rejected both wheels in CI ("Failed to find any binary with
required architecture: ...").

setup.py is loaded here the same way it loads native_targets.py
internally: by direct file path via importlib.util, with sys.argv
forced to a harmless command (`--version`) so module-level execution
never attempts a real build.
"""

from __future__ import annotations

import importlib.util
import sys
from pathlib import Path

import pytest

SETUP_PY = Path(__file__).parent.parent / "setup.py"


@pytest.fixture(scope="module")
def setup_module():
    original_argv = sys.argv
    sys.argv = ["setup.py", "--version"]
    try:
        spec = importlib.util.spec_from_file_location("enclave42_setup_under_test", SETUP_PY)
        mod = importlib.util.module_from_spec(spec)
        try:
            spec.loader.exec_module(mod)
        except SystemExit:
            pass  # `--version` exits after printing; module-level code already ran.
        return mod
    finally:
        sys.argv = original_argv


def test_macos_x86_64_universal2_corrected_to_x86_64(setup_module):
    target = setup_module._native_targets.target_by_name("macos_x86_64")
    tag = setup_module._corrected_macos_platform_tag("macosx_10_9_universal2", target)
    assert tag.endswith("_x86_64")
    assert "universal2" not in tag
    assert tag == "macosx_10_9_x86_64"  # version preserved -- x86_64 has no architectural floor issue


def test_macos_arm64_universal2_corrected_to_arm64(setup_module):
    target = setup_module._native_targets.target_by_name("macos_arm64")
    tag = setup_module._corrected_macos_platform_tag("macosx_10_9_universal2", target)
    assert tag.endswith("_arm64")
    assert "universal2" not in tag


def test_macos_arm64_never_claims_a_pre_11_deployment_target(setup_module):
    """No guessing of macOS version compatibility: arm64 Mac hardware
    does not exist before macOS 11 -- reusing a pre-11 Intel-oriented
    version component (as the interpreter's own universal2 tag
    reports) for an arm64-only wheel would be an affirmatively false
    claim, not merely imprecise."""
    target = setup_module._native_targets.target_by_name("macos_arm64")
    tag = setup_module._corrected_macos_platform_tag("macosx_10_9_universal2", target)
    major, minor = (int(p) for p in tag.split("_")[1:3])
    assert (major, minor) >= (11, 0)


def test_macos_arm64_does_not_downgrade_an_already_correct_higher_version(setup_module):
    """If the interpreter already reports a version at or above the
    arm64 floor, that real value is preserved, not overwritten with
    the floor itself."""
    target = setup_module._native_targets.target_by_name("macos_arm64")
    tag = setup_module._corrected_macos_platform_tag("macosx_12_0_arm64", target)
    assert tag == "macosx_12_0_arm64"


def test_linux_tag_unchanged(setup_module):
    target = setup_module._native_targets.target_by_name("linux_x86_64")
    assert setup_module._corrected_macos_platform_tag("linux_x86_64", target) == "linux_x86_64"


def test_windows_tag_unchanged(setup_module):
    target = setup_module._native_targets.target_by_name("windows_x86_64")
    assert setup_module._corrected_macos_platform_tag("win_amd64", target) == "win_amd64"


def test_unresolved_target_leaves_tag_unchanged(setup_module):
    """Best-effort fallback: an unsupported/unresolved build host must
    never crash tag computation -- it leaves whatever bdist_wheel's
    own default already reported, deferring the real failure to
    _build_dcap_runtime_and_bundle()'s own hard resolve_target() call
    at actual build time."""
    assert setup_module._corrected_macos_platform_tag("macosx_10_9_universal2", None) == "macosx_10_9_universal2"


def test_macos_x86_64_and_arm64_are_resolved_as_genuinely_separate_targets(setup_module):
    x86 = setup_module._native_targets.target_by_name("macos_x86_64")
    arm = setup_module._native_targets.target_by_name("macos_arm64")
    assert x86.name != arm.name
    assert setup_module._MACOS_TARGET_ARCH[x86.name] != setup_module._MACOS_TARGET_ARCH[arm.name]
