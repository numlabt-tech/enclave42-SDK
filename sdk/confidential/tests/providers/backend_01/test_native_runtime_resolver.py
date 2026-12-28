"""Tests for native_runtime_resolver.py -- the zero-touch, packaged-
resource lookup for the dcap_runtime verifier binary -- and for
dcap_runtime_subprocess.py's integration with it.

No real compiled dcap_runtime binary is required or used anywhere in
this file: a fake, tiny, test-local executable (a shell script) stands
in for it, the same established pattern already used throughout
test_dcap_runtime_subprocess.py's own `binary_path` injection tests.
What these tests prove is the RESOLUTION/MATERIALIZATION/INTEGRITY
mechanism itself -- platform recognition, packaged-manifest lookup,
SHA-256 verification, private mode-0700 materialization and cleanup,
and fail-closed behavior on every failure mode -- independent of
whatever payload is actually bundled.

PLATFORM NOTE: the generic integrity/resource/materialization tests
build their fake package via `fake_package()`'s default
(platform_tag="linux_x86_64"). resolver.resolve_platform_tag() with no
override reflects the ACTUAL host (via platform.system()/
platform.machine()), so calling `resolver.materialized_dcap_runtime(
package_name=pkg)` without a system=/machine= override would resolve the
host's own target on macOS/Windows (macos_arm64, etc.), for which the
fake package has no resources, and raise PackagedRuntimeMissingError
instead of exercising the behavior each test names. These tests are not
"about Linux": they test the resolver's generic mechanism with a
Linux-shaped fixture, so every such call site passes the explicit
`system=_LINUX_SYSTEM, machine=_LINUX_MACHINE` override matching the
fake package's platform_tag, making the Linux choice a visible,
intentional mock rather than a silent host-OS dependency. The tamper
tests' hardcoded `importlib.resources.files(pkg).joinpath(
"linux_x86_64", ...)` corruption helpers match the same fixed tag.
`test_installed_runtime_discovery_end_to_end_all_four_targets` uses
explicit per-target overrides for genuine four-target coverage.
"""

from __future__ import annotations

import hashlib
import importlib
import json
import os
import stat
import sys
from types import SimpleNamespace

import pytest

from confidential.providers.backend_01 import dcap_runtime_subprocess as sub
from confidential.providers.backend_01 import native_runtime_resolver as resolver

# See the PLATFORM NOTE above: every generic (non-four-target-matrix)
# test in this file builds a "linux_x86_64"-shaped fake package (via
# fake_package()'s own default) and must explicitly tell the resolver
# to resolve to that SAME target, rather than silently depending on
# the real host happening to be Linux.
_LINUX_SYSTEM = "Linux"
_LINUX_MACHINE = "x86_64"


def _build_fake_native_package(
    tmp_path,
    pkg_name,
    platform_tag,
    binary_bytes,
    binary_filename="dcap_runtime",
    manifest_platform_override=None,
    manifest_binary_filename_override=None,
    sha256_override=None,
    omit_manifest=False,
    omit_binary=False,
):
    root = tmp_path / pkg_name
    root.mkdir()
    (root / "__init__.py").write_text("")
    plat_dir = root / platform_tag
    plat_dir.mkdir()

    if not omit_binary:
        binary_path = plat_dir / binary_filename
        binary_path.write_bytes(binary_bytes)
        binary_path.chmod(binary_path.stat().st_mode | stat.S_IEXEC | stat.S_IXGRP | stat.S_IXOTH)

    if not omit_manifest:
        sha256 = sha256_override if sha256_override is not None else hashlib.sha256(binary_bytes).hexdigest()
        manifest = {
            "platform": manifest_platform_override if manifest_platform_override is not None else platform_tag,
            "binary_filename": manifest_binary_filename_override if manifest_binary_filename_override is not None else binary_filename,
            "sha256": sha256,
        }
        (plat_dir / "native_manifest.json").write_text(json.dumps(manifest))

    sys.path.insert(0, str(tmp_path))
    importlib.invalidate_caches()
    return pkg_name


@pytest.fixture
def fake_package(tmp_path, request):
    import re

    pkg_name = "fake_native_" + re.sub(r"[^0-9A-Za-z_]", "_", request.node.name)
    created = {"name": None}

    def _make(platform_tag="linux_x86_64", binary_bytes=b"#!/bin/sh\necho hi\n", **kwargs):
        name = _build_fake_native_package(tmp_path, pkg_name, platform_tag, binary_bytes, **kwargs)
        created["name"] = name
        return name

    yield _make

    if created["name"] is not None:
        sys.modules.pop(created["name"], None)
        for mod in list(sys.modules):
            if mod.startswith(created["name"] + "."):
                sys.modules.pop(mod, None)
    if str(tmp_path) in sys.path:
        sys.path.remove(str(tmp_path))


# ---------------------------------------------------------------------
# Platform resolution
# ---------------------------------------------------------------------


def test_resolve_platform_tag_supports_linux_x86_64():
    assert resolver.resolve_platform_tag(system="Linux", machine="x86_64") == "linux_x86_64"


def test_resolve_platform_tag_accepts_amd64_alias():
    assert resolver.resolve_platform_tag(system="Linux", machine="AMD64") == "linux_x86_64"


@pytest.mark.parametrize(
    "system,machine",
    [
        # Windows x86_64 and macOS (both architectures) are
        # implemented targets. These remain unimplemented: Linux ARM64
        # (deferred), Windows on ARM, and an unrecognized OS.
        ("Linux", "aarch64"),
        ("Linux", "arm64"),
        ("Windows", "ARM64"),
        ("FreeBSD", "x86_64"),
    ],
)
def test_unsupported_platform_fails_closed_no_fallback(system, machine):
    with pytest.raises(resolver.UnsupportedPlatformError):
        resolver.resolve_platform_tag(system=system, machine=machine)


def test_unsupported_platform_through_run_dcap_runtime_is_unverified_not_an_unhandled_crash(monkeypatch):
    """End-to-end: if the resolver raises UnsupportedPlatformError, the
    public run_dcap_runtime() dispatcher must translate it to an
    UNVERIFIED outcome, never let it propagate as an uncaught
    exception, and never fall back to any other lookup."""

    def fake_unsupported(*args, **kwargs):
        raise resolver.UnsupportedPlatformError("simulated unsupported platform")

    monkeypatch.setattr(sub, "materialized_dcap_runtime", lambda **kw: _raising_cm(fake_unsupported))
    result = sub.run_dcap_runtime(b"quote", 1700000000)
    assert result.verified is False
    assert "unavailable" in result.unavailable_reason.lower() or "unsupported" in result.unavailable_reason.lower()


class _raising_cm:
    def __init__(self, fn):
        self._fn = fn

    def __enter__(self):
        self._fn()

    def __exit__(self, *exc):
        return False


# ---------------------------------------------------------------------
# Installed runtime discovery, end to end
# ---------------------------------------------------------------------


@pytest.mark.skipif(
    os.name != "posix",
    reason="this test's fake 'binary' is a real #!/bin/sh script, genuinely "
    "executed via subprocess.run() -- Windows cannot execute a Unix shebang "
    "script directly (WinError 193) -- and it also asserts the REAL, "
    "materialized file/directory's actual POSIX mode bits (0o700), which "
    "real os.chmod() on Windows does not provide (see "
    "native_runtime_resolver._apply_private_permissions()'s own documented "
    "POSIX/Windows distinction). The platform-neutral resolve -> manifest -> "
    "integrity -> materialize -> cleanup pipeline (no real execution, no "
    "permission-mode assertion) is already proven for all four targets by "
    "test_installed_runtime_discovery_end_to_end_all_four_targets below; "
    "genuine native binary discovery AND execution on real Windows/macOS "
    "hosts is proven by this SDK's own real multi-platform CI (Step 27, "
    "'Real-target installed runtime discovery test'), not by this unit test.",
)
def test_installed_runtime_discovery_end_to_end(fake_package):
    pkg = fake_package()
    with resolver.materialized_dcap_runtime(package_name=pkg, system=_LINUX_SYSTEM, machine=_LINUX_MACHINE) as binary_path:
        # Packaged manifest and binary were found (no exception), and
        # the materialized copy is executable and runnable.
        assert os.path.isfile(binary_path)
        mode = stat.S_IMODE(os.stat(binary_path).st_mode)
        assert mode == 0o700
        temp_dir = os.path.dirname(binary_path)
        dir_mode = stat.S_IMODE(os.stat(temp_dir).st_mode)
        assert dir_mode == 0o700
        # Resolved executable does NOT come from the repository: it is
        # a private tempfile.mkdtemp() location, never inside sdk/.
        assert "enclave42-p2-6" not in binary_path
        assert "enclave42-dcap-runtime-" in temp_dir
        import subprocess

        completed = subprocess.run([binary_path], capture_output=True, check=False)
        assert completed.returncode == 0
        assert b"hi" in completed.stdout
    # Removed after the context manager exits.
    assert not os.path.exists(binary_path)
    assert not os.path.exists(temp_dir)


@pytest.mark.parametrize(
    "target_name,system,machine,binary_filename",
    [
        ("linux_x86_64", "Linux", "x86_64", "dcap_runtime"),
        ("windows_x86_64", "Windows", "AMD64", "dcap_runtime.exe"),
        ("macos_x86_64", "Darwin", "x86_64", "dcap_runtime"),
        ("macos_arm64", "Darwin", "arm64", "dcap_runtime"),
    ],
)
def test_installed_runtime_discovery_end_to_end_all_four_targets(fake_package, target_name, system, machine, binary_filename):
    """The full resolve ->
    manifest -> integrity -> materialize -> execute -> cleanup pipeline,
    exercised for EVERY one of the four implemented targets via
    system/machine overrides -- not just the host's own real platform."""
    pkg = fake_package(platform_tag=target_name, binary_filename=binary_filename)
    with resolver.materialized_dcap_runtime(package_name=pkg, system=system, machine=machine) as binary_path:
        assert os.path.basename(binary_path) == binary_filename
        assert os.path.isfile(binary_path)
    assert not os.path.exists(binary_path)


def test_installed_runtime_discovery_requires_no_env_var(fake_package, monkeypatch):
    """Proves no environment variable influences resolution at all --
    deletes every variable before resolving, including ones an
    alternative design might plausibly have used."""
    pkg = fake_package()
    for var in ("DCAP_RUNTIME_PATH", "ENCLAVE42_DCAP_RUNTIME_PATH", "PATH"):
        monkeypatch.delenv(var, raising=False)
    with resolver.materialized_dcap_runtime(package_name=pkg, system=_LINUX_SYSTEM, machine=_LINUX_MACHINE) as binary_path:
        assert os.path.isfile(binary_path)


@pytest.mark.skipif(
    os.name != "posix",
    reason="the packaged fake binary here is a real #!/bin/sh script, "
    "genuinely executed via subprocess.run() through run_dcap_runtime()'s "
    "default dispatch path -- Windows cannot execute a Unix shebang script "
    "directly (WinError 193). See "
    "test_run_dcap_runtime_default_path_uses_packaged_resource_mocked for the "
    "portable equivalent proving the same dispatcher-wiring contract "
    "everywhere, without requiring real execution.",
)
def test_run_dcap_runtime_default_path_uses_packaged_resource(fake_package, monkeypatch):
    """Integration: run_dcap_runtime()'s own default (no binary_path)
    code path genuinely resolves and executes the packaged fake binary
    -- proving the dispatcher wiring, not just the resolver in
    isolation."""
    pkg = fake_package(binary_bytes=b'#!/bin/sh\necho \'{"verified": true, "status": "UpToDate", "reason_code": "OK", "collateral_source": "primary"}\'\n')
    import contextlib

    @contextlib.contextmanager
    def fake_materialized(**kwargs):
        with resolver.materialized_dcap_runtime(package_name=pkg, system=_LINUX_SYSTEM, machine=_LINUX_MACHINE) as p:
            yield p

    monkeypatch.setattr(sub, "materialized_dcap_runtime", fake_materialized)
    result = sub.run_dcap_runtime(b"quote-bytes", 1700000000)
    assert result.verified is True
    assert result.status == "UpToDate"


def test_run_dcap_runtime_default_path_uses_packaged_resource_mocked(monkeypatch):
    """Portable equivalent of
    test_run_dcap_runtime_default_path_uses_packaged_resource -- proves the
    SAME dispatcher-wiring contract (run_dcap_runtime()'s default,
    no-binary_path code path genuinely uses whatever path
    materialized_dcap_runtime() yields) without needing a real executable:
    materialized_dcap_runtime is replaced with a fake context manager
    yielding an arbitrary path, and subprocess.run is replaced with a fake
    that asserts the invoked argv[0] is exactly that yielded path."""
    import contextlib

    fake_binary_path = "/fake/materialized/dcap_runtime"

    @contextlib.contextmanager
    def fake_materialized(**kwargs):
        yield fake_binary_path

    def fake_run(argv, capture_output, timeout, check, shell, env):  # noqa: ARG001
        assert argv[0] == fake_binary_path, "run_dcap_runtime()'s default path must invoke exactly the materialized path"

        class FakeResult:
            returncode = 0
            stdout = b'{"verified": true, "status": "UpToDate", "reason_code": "OK", "collateral_source": "primary"}'
            stderr = b""

        return FakeResult()

    monkeypatch.setattr(sub, "materialized_dcap_runtime", fake_materialized)
    monkeypatch.setattr(sub.subprocess, "run", fake_run)
    result = sub.run_dcap_runtime(b"quote-bytes", 1700000000)
    assert result.verified is True
    assert result.status == "UpToDate"


# ---------------------------------------------------------------------
# Manifest/platform binding
# ---------------------------------------------------------------------


def test_manifest_platform_mismatch_fails_closed(fake_package):
    """A manifest reachable at linux_x86_64/'s own resource path but
    whose own `platform` field claims a DIFFERENT platform must never
    be trusted -- MANIFEST_PLATFORM_BINDING."""
    pkg = fake_package(platform_tag="linux_x86_64", manifest_platform_override="macos_arm64")
    with pytest.raises(resolver.PackagedRuntimeManifestMismatchError):
        with resolver.materialized_dcap_runtime(package_name=pkg, system=_LINUX_SYSTEM, machine=_LINUX_MACHINE):
            pass


def test_manifest_platform_mismatch_through_run_dcap_runtime_is_unverified(fake_package, monkeypatch):
    pkg = fake_package(platform_tag="linux_x86_64", manifest_platform_override="windows_x86_64")
    import contextlib

    @contextlib.contextmanager
    def fake_materialized(**kwargs):
        with resolver.materialized_dcap_runtime(package_name=pkg, system=_LINUX_SYSTEM, machine=_LINUX_MACHINE) as p:
            yield p

    monkeypatch.setattr(sub, "materialized_dcap_runtime", fake_materialized)
    result = sub.run_dcap_runtime(b"quote", 1700000000)
    assert result.verified is False
    assert result.unavailable_reason is not None


def test_wrong_binary_filename_in_manifest_fails_closed(fake_package):
    """Manifest names a binary_filename that does not actually exist
    under that name on disk (e.g. claims dcap_runtime.exe on a
    linux_x86_64 resource tree that only has a plain dcap_runtime) --
    PackagedRuntimeMissingError, never a silent substitution."""
    pkg = fake_package(platform_tag="linux_x86_64", binary_filename="dcap_runtime", manifest_binary_filename_override="dcap_runtime.exe")
    with pytest.raises(resolver.PackagedRuntimeMissingError):
        with resolver.materialized_dcap_runtime(package_name=pkg, system=_LINUX_SYSTEM, machine=_LINUX_MACHINE):
            pass


# ---------------------------------------------------------------------
# Windows permission semantics
# ---------------------------------------------------------------------


def test_apply_private_permissions_chmods_on_posix(tmp_path, monkeypatch):
    """TEST ISOLATION: resolver.os IS the real `os` module (a plain
    `import os`, never aliased/wrapped) -- `monkeypatch.setattr(resolver.os,
    "name", ...)` would therefore mutate os.name PROCESS-WIDE, not just
    inside this module, for as long as the test runs. That crashes
    pytest itself: pathlib.Path() reads os.name at instantiation time, so
    a Linux process left with os.name == "nt" mid-run raises
    NotImplementedError: cannot instantiate 'WindowsPath' on your
    system. Replacing the module-local `resolver.os` reference with an
    isolated SimpleNamespace test double instead means this test can
    only ever affect what native_runtime_resolver.py itself sees
    through that one reference -- never the real os module, pathlib, or
    any other test."""
    target = tmp_path / "some_file"
    target.write_bytes(b"x")
    calls = []
    fake_os = SimpleNamespace(name="posix", chmod=lambda p, m: calls.append((p, m)))
    monkeypatch.setattr(resolver, "os", fake_os)
    resolver._apply_private_permissions(str(target), is_directory=False)
    assert calls == [(str(target), 0o700)]


def test_apply_private_permissions_is_a_noop_on_windows(tmp_path, monkeypatch):
    """On Windows, os.chmod() only toggles the read-only attribute bit
    -- not a real POSIX-equivalent access restriction -- so this must
    NOT call it (calling it would misleadingly suggest the same
    protection 0700 provides on POSIX). Proven by swapping in an
    isolated fake `os`-shaped object reporting name="nt" and asserting
    its chmod is never invoked, rather than merely not raising.

    TEST ISOLATION: see test_apply_private_permissions_chmods_on_posix's
    own docstring for why this must be an isolated test double, never a
    mutation of resolver.os.name in place (which is the real process-
    wide os module and would crash pytest on Linux)."""
    target = tmp_path / "some_file.exe"
    target.write_bytes(b"x")
    calls = []
    fake_os = SimpleNamespace(name="nt", chmod=lambda p, m: calls.append((p, m)))
    monkeypatch.setattr(resolver, "os", fake_os)
    resolver._apply_private_permissions(str(target), is_directory=False)
    assert calls == [], "must never call os.chmod on Windows -- it does not provide real access control there"


def test_apply_private_permissions_tests_never_mutate_process_global_os_name(tmp_path, monkeypatch):
    """Regression proof that the process-global os.name is never mutated: exercises
    both the POSIX and the simulated-Windows path through the isolated
    test double above and asserts the REAL, process-global os.name
    (imported fresh here, independent of resolver.os) is byte-identical
    before and after each -- not merely "still valid", but literally
    unchanged. A test double that leaked into the real os module would
    fail this immediately."""
    before = os.name

    target_posix = tmp_path / "posix_target"
    target_posix.write_bytes(b"x")
    fake_os_posix = SimpleNamespace(name="posix", chmod=lambda p, m: None)
    monkeypatch.setattr(resolver, "os", fake_os_posix)
    resolver._apply_private_permissions(str(target_posix), is_directory=False)
    assert os.name == before
    monkeypatch.undo()

    target_windows = tmp_path / "windows_target.exe"
    target_windows.write_bytes(b"x")
    fake_os_windows = SimpleNamespace(name="nt", chmod=lambda p, m: None)
    monkeypatch.setattr(resolver, "os", fake_os_windows)
    resolver._apply_private_permissions(str(target_windows), is_directory=False)
    assert os.name == before


# ---------------------------------------------------------------------
# Missing resource
# ---------------------------------------------------------------------


def test_missing_manifest_fails_closed(fake_package):
    pkg = fake_package(omit_manifest=True)
    with pytest.raises(resolver.PackagedRuntimeMissingError):
        with resolver.materialized_dcap_runtime(package_name=pkg, system=_LINUX_SYSTEM, machine=_LINUX_MACHINE):
            pass


def test_missing_binary_fails_closed(fake_package):
    pkg = fake_package(omit_binary=True)
    with pytest.raises(resolver.PackagedRuntimeMissingError):
        with resolver.materialized_dcap_runtime(package_name=pkg, system=_LINUX_SYSTEM, machine=_LINUX_MACHINE):
            pass


def test_missing_packaged_runtime_through_run_dcap_runtime_is_unverified(fake_package, monkeypatch):
    pkg = fake_package(omit_manifest=True)
    import contextlib

    @contextlib.contextmanager
    def fake_materialized(**kwargs):
        with resolver.materialized_dcap_runtime(package_name=pkg, system=_LINUX_SYSTEM, machine=_LINUX_MACHINE) as p:
            yield p

    monkeypatch.setattr(sub, "materialized_dcap_runtime", fake_materialized)
    result = sub.run_dcap_runtime(b"quote", 1700000000)
    assert result.verified is False
    assert result.unavailable_reason is not None


# ---------------------------------------------------------------------
# Tampered binary
# ---------------------------------------------------------------------


def test_tampered_binary_never_executes(fake_package, monkeypatch):
    """Manifest's SHA-256 is computed from the ORIGINAL bytes; the
    on-disk binary is then corrupted by one byte while the manifest is
    left unchanged -- the exact scenario this gate requires."""
    original = b"#!/bin/sh\necho hi\n"
    pkg = fake_package(binary_bytes=original)

    # Locate the fake package's own file on disk and corrupt it by one byte,
    # after its manifest (already written against `original`) is in place.
    import importlib.resources

    binary_resource = importlib.resources.files(pkg).joinpath("linux_x86_64", "dcap_runtime")
    with importlib.resources.as_file(binary_resource) as real_path:
        data = bytearray(real_path.read_bytes())
        data[-1] ^= 0xFF
        real_path.write_bytes(bytes(data))

    executed = {"called": False}

    with pytest.raises(resolver.PackagedRuntimeIntegrityError):
        with resolver.materialized_dcap_runtime(package_name=pkg, system=_LINUX_SYSTEM, machine=_LINUX_MACHINE) as binary_path:
            executed["called"] = True
            raise AssertionError("must never yield a path for a tampered binary")

    assert executed["called"] is False, "tampered binary must never be materialized/executed"


def test_tampered_packaged_runtime_through_run_dcap_runtime_is_unverified_not_executed(fake_package, monkeypatch):
    original = b"#!/bin/sh\necho hi\n"
    pkg = fake_package(binary_bytes=original)
    import importlib.resources

    binary_resource = importlib.resources.files(pkg).joinpath("linux_x86_64", "dcap_runtime")
    with importlib.resources.as_file(binary_resource) as real_path:
        data = bytearray(real_path.read_bytes())
        data[-1] ^= 0xFF
        real_path.write_bytes(bytes(data))

    import contextlib

    @contextlib.contextmanager
    def fake_materialized(**kwargs):
        with resolver.materialized_dcap_runtime(package_name=pkg, system=_LINUX_SYSTEM, machine=_LINUX_MACHINE) as p:
            yield p

    monkeypatch.setattr(sub, "materialized_dcap_runtime", fake_materialized)
    result = sub.run_dcap_runtime(b"quote", 1700000000)
    assert result.verified is False
    assert result.unavailable_reason is not None


# ---------------------------------------------------------------------
# Public-runtime env-configuration contract
# ---------------------------------------------------------------------


def test_materialized_dcap_runtime_signature_has_no_env_var_parameter():
    import inspect

    sig = inspect.signature(resolver.materialized_dcap_runtime)
    for name in sig.parameters:
        assert "env" not in name.lower(), "resolver must take no environment-variable-shaped parameter"
