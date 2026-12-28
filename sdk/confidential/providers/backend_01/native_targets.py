"""The single, authoritative target matrix for the dcap_runtime native
verifier -- consumed by native_runtime_resolver.py (runtime lookup),
setup.py (build-time packaging), and this package's own tests. No other
module may duplicate this mapping; adding or changing a supported
target means editing exactly this file.

Four targets are implemented in source today: linux_x86_64,
windows_x86_64, macos_x86_64, macos_arm64. Implemented in source is NOT
the same claim as release-validated -- a target only becomes
release-supported once its own real CI-built artifact has passed every
platform-specific test (see .github/workflows/enclave42-sdk-wheels.yml
and this package's own tests/providers/backend_01/test_native_targets.py
for what "passed" means). Nothing in this module, or in
native_runtime_resolver.py, claims otherwise.

Linux ARM64 is deliberately NOT included: it was never implemented or
tested, and it must not be added until that happens separately.
"""

from __future__ import annotations

import dataclasses
from typing import Optional


@dataclasses.dataclass(frozen=True)
class NativeTarget:
    name: str
    binary_filename: str
    # The real Python values (sys.platform, platform.machine()) this
    # target normalizes from. machine values are matched case-
    # insensitively by resolve_target() below.
    sys_platform: str
    machine_values: tuple


TARGETS = (
    NativeTarget(
        name="linux_x86_64",
        binary_filename="dcap_runtime",
        sys_platform="linux",
        machine_values=("x86_64", "amd64"),
    ),
    NativeTarget(
        name="windows_x86_64",
        binary_filename="dcap_runtime.exe",
        sys_platform="win32",
        machine_values=("amd64", "x86_64"),
    ),
    NativeTarget(
        name="macos_x86_64",
        binary_filename="dcap_runtime",
        sys_platform="darwin",
        machine_values=("x86_64",),
    ),
    NativeTarget(
        name="macos_arm64",
        binary_filename="dcap_runtime",
        sys_platform="darwin",
        machine_values=("arm64", "aarch64"),
    ),
)

TARGETS_BY_NAME = {t.name: t for t in TARGETS}
SUPPORTED_TARGET_NAMES = tuple(t.name for t in TARGETS)


class UnsupportedTargetError(Exception):
    """Raised by resolve_target() for any (sys_platform, machine)
    combination not in TARGETS above. No fallback target exists --
    callers fail closed."""


def resolve_target(sys_platform: str, machine: str) -> NativeTarget:
    """Pure normalization: given real (or, for tests only, overridden)
    sys.platform / platform.machine() values, returns the one matching
    NativeTarget. Raises UnsupportedTargetError for anything else --
    deliberately does NOT special-case Linux ARM64 or any other
    not-yet-implemented combination."""
    normalized_platform = sys_platform.lower()
    normalized_machine = machine.lower()
    for target in TARGETS:
        if normalized_platform == target.sys_platform and normalized_machine in target.machine_values:
            return target
    raise UnsupportedTargetError(
        f"no implemented dcap_runtime target for sys_platform={sys_platform!r}, machine={machine!r}; "
        f"supported targets are {SUPPORTED_TARGET_NAMES}"
    )


def target_by_name(name: str) -> Optional[NativeTarget]:
    return TARGETS_BY_NAME.get(name)
