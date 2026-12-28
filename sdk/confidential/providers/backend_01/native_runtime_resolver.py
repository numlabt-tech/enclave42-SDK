"""Zero-touch, packaged-resource resolver for the dcap_runtime verifier
binary -- cross-platform.

A customer who runs `pip install enclave42` and nothing else must get a
real, working dcap_runtime verifier with no further action, on every
target this SDK implements: no environment variable, no PATH entry, no
repository clone, no manual binary placement, on Linux, Windows, or
macOS alike. This module is the ONLY thing that knows how to find that
binary, and it only ever looks inside the installed enclave42 package's
own bundled resources (via importlib.resources) -- never on PATH, never
in the current working directory, never at a caller-supplied path
(that remains a SEPARATE, internal-only test seam -- see
dcap_runtime_subprocess.run_dcap_runtime()'s own `binary_path`
parameter, which bypasses this module entirely and is never used by
real customer code).

Target identification (which platform/binary filename/resource
subdirectory applies) is never decided here: it comes from
native_targets.py, the single authoritative matrix this module and
setup.py's build hook both consume, so there is exactly one place that
knows "darwin + arm64 -> macos_arm64 -> dcap_runtime" or any other
mapping.

The binary is never executed from inside site-packages directly: it is
read into memory, its SHA-256 is checked against a manifest bundled
alongside it (also inside the package, and required to name the SAME
target this resolution run already determined -- a manifest for the
wrong platform is a fail-closed condition, not merely ignored), and
only then materialized into a private temporary location for the
single subprocess invocation that needs it. On POSIX platforms
(Linux/macOS) that location is a mode-0700 directory (created via
tempfile.mkdtemp(), never a predictable shared-/tmp filename) holding a
mode-0700 copy of the binary. On Windows, POSIX permission bits have no
real meaning (os.chmod there only toggles a read-only attribute, not an
ACL) -- tempfile.mkdtemp() already places the directory under the
current user's own per-user temp folder, which standard Windows ACLs
already restrict from other users by default, so no chmod call is made
there; no permission check is weakened by this, it is simply the
correct primitive for that platform instead of a POSIX one. The
temporary directory and its binary are removed immediately afterward,
success or failure, regardless of what the caller does with the
yielded path.

Unsupported targets, a missing packaged binary/manifest, a
platform/manifest mismatch, or a SHA-256 integrity mismatch all raise a
dedicated exception -- never a silent fallback to some other verifier,
and never a crash of the whole process: callers
(dcap_runtime_subprocess.run_dcap_runtime()) catch these and translate
them into the existing DcapRuntimeOutcome(verified=False,
unavailable_reason=...) fail-closed shape.
"""

from __future__ import annotations

import contextlib
import hashlib
import importlib.resources
import json
import os
import platform
import tempfile
from typing import Iterator, Optional

from .native_targets import UnsupportedTargetError, resolve_target

NATIVE_PACKAGE = "confidential.providers.backend_01.native"
MANIFEST_FILENAME = "native_manifest.json"
REQUIRED_MANIFEST_FIELDS = ("platform", "binary_filename", "sha256")


class UnsupportedPlatformError(Exception):
    """Raised when the current system/machine has no implemented
    dcap_runtime target. There is no fallback -- this is a fail-closed
    condition, translated by the caller into an UNVERIFIED outcome."""


class PackagedRuntimeMissingError(Exception):
    """Raised when the resolved target's manifest or binary resource is
    absent or malformed inside the installed package."""


class PackagedRuntimeManifestMismatchError(Exception):
    """Raised when a manifest IS present and well-formed but its own
    declared `platform` field does not match the target this
    resolution run actually resolved to. A manifest for the wrong
    platform is never trusted just because it happens to be reachable
    -- this is distinct from PackagedRuntimeMissingError specifically
    so the two failure modes stay individually testable and
    reportable."""


class PackagedRuntimeIntegrityError(Exception):
    """Raised when the packaged binary's actual SHA-256 does not match
    its own bundled manifest. Never executed in this case."""


def resolve_platform_tag(
    system: Optional[str] = None,
    machine: Optional[str] = None,
) -> str:
    """Strict, cross-platform normalization via the single authoritative
    native_targets.py matrix. `system`/`machine` are optional overrides
    for testing only (e.g. simulating Windows/macOS/an unimplemented
    architecture); real callers never pass them, so this always
    reflects the real host via platform.system()/platform.machine().

    `system` here is platform.system()'s own value ("Linux", "Windows",
    "Darwin", ...) for backward-compatible call convenience; it is
    normalized internally to the sys.platform-style values
    native_targets.py's matrix actually keys on ("linux", "win32",
    "darwin")."""
    system = system if system is not None else platform.system()
    machine = machine if machine is not None else platform.machine()
    sys_platform = _system_to_sys_platform(system)
    try:
        target = resolve_target(sys_platform, machine)
    except UnsupportedTargetError as exc:
        raise UnsupportedPlatformError(str(exc)) from exc
    return target.name


def _system_to_sys_platform(system: str) -> str:
    normalized = system.lower()
    if normalized == "linux":
        return "linux"
    if normalized == "windows":
        return "win32"
    if normalized == "darwin":
        return "darwin"
    # Anything else (an unknown platform.system() value) is passed
    # through as-is -- resolve_target() will correctly reject it as
    # unsupported rather than this function guessing a mapping for it.
    return normalized


def _native_root(package_name: str):
    try:
        return importlib.resources.files(package_name)
    except (ModuleNotFoundError, TypeError) as exc:
        raise PackagedRuntimeMissingError(f"native resource package {package_name!r} is not importable: {exc}") from exc


def load_manifest(platform_tag: str, package_name: str = NATIVE_PACKAGE) -> dict:
    """Reads and validates native_manifest.json for `platform_tag` from
    the installed package's own bundled resources. Never reads from the
    filesystem outside this package's own resource tree. Enforces
    MANIFEST_PLATFORM_BINDING: the manifest's own declared `platform`
    field must equal `platform_tag`, or this raises
    PackagedRuntimeManifestMismatchError -- a manifest is never trusted
    merely because it was reachable at the expected resource path."""
    manifest_resource = _native_root(package_name).joinpath(platform_tag, MANIFEST_FILENAME)
    try:
        manifest_text = manifest_resource.read_text("utf-8")
    except (FileNotFoundError, NotADirectoryError, IsADirectoryError) as exc:
        raise PackagedRuntimeMissingError(
            f"no packaged dcap_runtime manifest for platform {platform_tag!r} "
            f"(this build of enclave42 does not bundle a verifier for it)"
        ) from exc

    try:
        manifest = json.loads(manifest_text)
    except json.JSONDecodeError as exc:
        raise PackagedRuntimeMissingError(f"packaged dcap_runtime manifest for {platform_tag!r} is not valid JSON: {exc}") from exc

    if not isinstance(manifest, dict):
        raise PackagedRuntimeMissingError(f"packaged dcap_runtime manifest for {platform_tag!r} is not a JSON object")

    missing = [field for field in REQUIRED_MANIFEST_FIELDS if field not in manifest]
    if missing:
        raise PackagedRuntimeMissingError(
            f"packaged dcap_runtime manifest for {platform_tag!r} is missing required field(s): {missing}"
        )

    if manifest["platform"] != platform_tag:
        raise PackagedRuntimeManifestMismatchError(
            f"packaged dcap_runtime manifest at {platform_tag!r}'s own resource path declares "
            f"platform {manifest['platform']!r} -- refusing to trust a mismatched manifest"
        )

    return manifest


def _load_binary_bytes(platform_tag: str, manifest: dict, package_name: str) -> bytes:
    binary_resource = _native_root(package_name).joinpath(platform_tag, manifest["binary_filename"])
    try:
        return binary_resource.read_bytes()
    except (FileNotFoundError, IsADirectoryError) as exc:
        raise PackagedRuntimeMissingError(
            f"packaged dcap_runtime manifest for {platform_tag!r} names binary "
            f"{manifest['binary_filename']!r}, but it is not present in this installation"
        ) from exc


@contextlib.contextmanager
def materialized_dcap_runtime(
    package_name: str = NATIVE_PACKAGE,
    system: Optional[str] = None,
    machine: Optional[str] = None,
) -> Iterator[str]:
    """Resolves, integrity-checks, and materializes the packaged
    dcap_runtime binary for the current (or, for tests only,
    overridden) platform, yielding the path to a private temporary
    copy -- mode 0700 directory+file on POSIX, the platform-appropriate
    default elsewhere (see module docstring). Always removes that copy
    and its containing directory on exit, whether the caller succeeded
    or raised.

    Raises UnsupportedPlatformError / PackagedRuntimeMissingError /
    PackagedRuntimeManifestMismatchError / PackagedRuntimeIntegrityError
    on failure -- never yields a path to an unverified, mismatched, or
    absent binary, never falls back to PATH or any other location.
    """
    platform_tag = resolve_platform_tag(system=system, machine=machine)
    manifest = load_manifest(platform_tag, package_name=package_name)
    binary_bytes = _load_binary_bytes(platform_tag, manifest, package_name)

    actual_sha256 = hashlib.sha256(binary_bytes).hexdigest()
    expected_sha256 = manifest["sha256"]
    if actual_sha256 != expected_sha256:
        raise PackagedRuntimeIntegrityError(
            f"packaged dcap_runtime binary for {platform_tag!r} does not match its own manifest "
            f"SHA-256 -- refusing to execute an unverified binary"
        )

    temp_dir = tempfile.mkdtemp(prefix="enclave42-dcap-runtime-")
    binary_path = os.path.join(temp_dir, manifest["binary_filename"])
    try:
        _apply_private_permissions(temp_dir, is_directory=True)
        fd = os.open(binary_path, os.O_WRONLY | os.O_CREAT | os.O_EXCL)
        try:
            with os.fdopen(fd, "wb") as f:
                f.write(binary_bytes)
        finally:
            _apply_private_permissions(binary_path, is_directory=False)
        yield binary_path
    finally:
        try:
            os.remove(binary_path)
        except OSError:
            pass
        try:
            os.rmdir(temp_dir)
        except OSError:
            pass


def _apply_private_permissions(path: str, is_directory: bool) -> None:
    """POSIX (Linux/macOS): chmod 0700 -- a real, enforced access
    restriction. Windows: no-op -- os.chmod() there only toggles the
    read-only attribute bit, which is not an access-control primitive
    and would misleadingly suggest the same protection POSIX 0700
    actually provides; tempfile.mkdtemp()'s own placement under the
    current user's per-user temp directory is the correct, already-
    adequate primitive on that platform instead."""
    if os.name == "posix":
        os.chmod(path, 0o700)
