"""Tests for native_targets.py -- the single authoritative target
matrix consumed by both native_runtime_resolver.py (runtime) and
setup.py (build time). No native binary, no network, nothing platform-
dependent: pure, deterministic normalization logic."""

from __future__ import annotations

import pytest

from confidential.providers.backend_01 import native_targets as nt


def test_exactly_four_targets_implemented():
    assert nt.SUPPORTED_TARGET_NAMES == (
        "linux_x86_64",
        "windows_x86_64",
        "macos_x86_64",
        "macos_arm64",
    )


@pytest.mark.parametrize(
    "sys_platform,machine,expected",
    [
        ("linux", "x86_64", "linux_x86_64"),
        ("linux", "X86_64", "linux_x86_64"),
        ("linux", "amd64", "linux_x86_64"),
        ("win32", "AMD64", "windows_x86_64"),
        ("win32", "x86_64", "windows_x86_64"),
        ("darwin", "x86_64", "macos_x86_64"),
        ("darwin", "arm64", "macos_arm64"),
        ("darwin", "aarch64", "macos_arm64"),
    ],
)
def test_resolve_target_matrix(sys_platform, machine, expected):
    assert nt.resolve_target(sys_platform, machine).name == expected


@pytest.mark.parametrize(
    "sys_platform,machine",
    [
        ("linux", "aarch64"),  # Linux ARM64 -- deliberately not implemented
        ("linux", "arm64"),
        ("freebsd", "x86_64"),
        ("win32", "arm64"),  # Windows on ARM -- not implemented
        ("darwin", "ppc"),
    ],
)
def test_resolve_target_fails_closed_for_unimplemented_combinations(sys_platform, machine):
    with pytest.raises(nt.UnsupportedTargetError):
        nt.resolve_target(sys_platform, machine)


def test_each_target_has_the_canonically_specified_binary_filename():
    assert nt.target_by_name("linux_x86_64").binary_filename == "dcap_runtime"
    assert nt.target_by_name("windows_x86_64").binary_filename == "dcap_runtime.exe"
    assert nt.target_by_name("macos_x86_64").binary_filename == "dcap_runtime"
    assert nt.target_by_name("macos_arm64").binary_filename == "dcap_runtime"


def test_macos_targets_are_distinct_not_shared():
    x86 = nt.target_by_name("macos_x86_64")
    arm = nt.target_by_name("macos_arm64")
    assert x86.name != arm.name
    assert x86.machine_values != arm.machine_values


def test_target_by_name_unknown_returns_none_not_a_guess():
    assert nt.target_by_name("linux_arm64") is None
    assert nt.target_by_name("totally-made-up") is None
