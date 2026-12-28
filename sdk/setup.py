"""Beyond pyproject.toml's declarative metadata/dependencies, this file
does exactly two things, each because pyproject.toml has no declarative
way to express it:

1. Keeps the nvattest build recipe out of the built wheel: setuptools'
   `exclude-package-data` filters package *data* files, not the .py
   modules an included package's directory happens to contain, and
   confidential/providers/backend_01/nvat_runtime/ holds CI build inputs
   (vcpkg manifests, triplets, scripts, patches), never runtime code.

2. Builds the real dcap_runtime verifier binary with the repository's
   own pinned Cargo.lock and bundles it into the wheel, so a customer's
   `pip install enclave42` needs no Rust, no Cargo, no manual binary
   placement, and no environment variable (see
   native_runtime_resolver.py for how the installed package then finds
   it). Which target this build host corresponds to, and what the
   binary should be named, comes from native_targets.py -- the SAME
   single authoritative matrix the runtime resolver consumes, imported
   directly from source here (not from an installed package: this
   module has zero third-party dependencies, so a plain path-based
   import of the in-repo source is exact and safe). This step runs
   automatically as part of building the WHEEL (hooked into
   build_py.run(), which bdist_wheel invokes but a plain sdist build
   does not) and NEVER silently produces a wheel without the verifier:
   if the current host's target isn't one of the four implemented
   today, if `cargo` is not on PATH, or the build itself fails, the
   whole wheel build fails closed (SystemExit), matching this SDK's own
   fail-closed verification philosophy at the packaging level, not just
   at runtime.

   This builds for the CURRENT build host's own target only -- Rust
   cross-compilation is deliberately not used; each of the four
   supported wheels is built natively on its own matching OS/
   architecture (see .github/workflows/enclave42-sdk-wheels.yml's
   per-target jobs).
"""

import hashlib
import json
import os
import platform
import shutil
import subprocess
from pathlib import Path

from setuptools import setup
from setuptools.command.build_py import build_py as _build_py
from setuptools.dist import Distribution

_EXCLUDED_PATH_FRAGMENTS = ("/nvat_runtime/",)

_HERE = Path(__file__).resolve().parent
_DCAP_RUNTIME_CRATE_DIR = _HERE / "confidential" / "providers" / "backend_01" / "dcap_runtime"
_NATIVE_RESOURCE_ROOT = _HERE / "confidential" / "providers" / "backend_01" / "native"


def _load_native_targets_module():
    """Loads native_targets.py directly by file path, NOT via the
    normal `confidential.providers.backend_01.native_targets` package
    import path. That path would run
    confidential/providers/backend_01/__init__.py first (Python always
    initializes parent packages), which eagerly imports crypto_driver.py
    -- requiring the `cryptography`/`pqcrypto` RUNTIME dependencies to
    be installed just to build-time-resolve a target name, even though
    native_targets.py itself has zero dependencies. A direct file-path
    import has no such side effect: it loads exactly this one module,
    nothing else."""
    import importlib.util
    import sys

    module_path = _HERE / "confidential" / "providers" / "backend_01" / "native_targets.py"
    module_name = "_enclave42_build_native_targets"
    spec = importlib.util.spec_from_file_location(module_name, module_path)
    module = importlib.util.module_from_spec(spec)
    # Must be registered in sys.modules BEFORE exec_module(): the
    # @dataclasses.dataclass(frozen=True) decorator on NativeTarget
    # resolves its own module via sys.modules[cls.__module__] while
    # executing, and raises if that lookup is still absent -- this is
    # the standard, documented importlib.util pattern for exactly this
    # reason, not an optional nicety.
    sys.modules[module_name] = module
    spec.loader.exec_module(module)
    return module


_native_targets = _load_native_targets_module()
UnsupportedTargetError = _native_targets.UnsupportedTargetError
resolve_target = _native_targets.resolve_target


def _is_excluded(module_file: str) -> bool:
    normalized = module_file.replace("\\", "/")
    return any(fragment in normalized for fragment in _EXCLUDED_PATH_FRAGMENTS)


def _current_sys_platform() -> str:
    # Mirrors native_runtime_resolver._system_to_sys_platform()'s own
    # mapping -- kept independent (no import of that module here) since
    # this file must stay a zero-dependency, build-time-only script,
    # but expressing the SAME three cases from the SAME platform.system()
    # input, matched against native_targets.py's own sys_platform keys.
    system = platform.system().lower()
    if system == "linux":
        return "linux"
    if system == "windows":
        return "win32"
    if system == "darwin":
        return "darwin"
    return system


def _resolve_current_target_best_effort():
    """Like resolve_target(), but never raises: used only to decide
    the WHEEL TAG's own architecture component (see
    _corrected_macos_platform_tag() below), which must not turn an
    unrelated command (e.g. `setup.py --version`, or a future command
    this file doesn't anticipate) into a hard failure. The actual
    wheel BUILD still fails closed on an unsupported platform via
    _build_dcap_runtime_and_bundle()'s own resolve_target() call,
    unchanged."""
    try:
        return resolve_target(_current_sys_platform(), platform.machine())
    except UnsupportedTargetError:
        return None


_CURRENT_TARGET = _resolve_current_target_best_effort()

_MACOS_TARGET_ARCH = {"macos_x86_64": "x86_64", "macos_arm64": "arm64"}

# Known-correct minimum macOS version floor for Apple Silicon (arm64)
# wheels: arm64 Mac hardware does not exist before macOS 11 (Big Sur)
# at all -- a hardware fact, not a guess about this build's
# compatibility range. It matters because GitHub's macOS Python
# interpreter reports a universal2-oriented tag whose version component
# (e.g. 10_9) predates Apple Silicon by over a decade; reusing it for an
# arm64-only wheel would be a false claim. This is only the raw,
# pre-repair wheel's best-effort tag: delocate remains the authority and
# still validates/corrects the final wheel's tag against the actual
# Mach-O binary.
_MACOS_ARM64_MIN_VERSION = (11, 0)


def _corrected_macos_platform_tag(plat_tag: str, target) -> str:
    """Replaces a universal2 (or any other) architecture component in
    a macOS platform tag with the ACTUAL architecture of the Enclave42
    native target this build is for -- never derived from the Python
    interpreter's own (possibly universal2) capability. Non-macOS tags
    (linux_x86_64, win_amd64) and an unresolved target are returned
    unchanged."""
    if target is None or not plat_tag.startswith("macosx_"):
        return plat_tag
    arch = _MACOS_TARGET_ARCH.get(target.name)
    if arch is None:
        return plat_tag
    parts = plat_tag.split("_")
    major, minor = int(parts[1]), int(parts[2])
    if target.name == "macos_arm64" and (major, minor) < _MACOS_ARM64_MIN_VERSION:
        major, minor = _MACOS_ARM64_MIN_VERSION
    return f"macosx_{major}_{minor}_{arch}"


def _build_dcap_runtime_and_bundle() -> None:
    try:
        target = resolve_target(_current_sys_platform(), platform.machine())
    except UnsupportedTargetError as exc:
        raise SystemExit(
            f"enclave42: {exc} -- refusing to produce a wheel without a verifier for an "
            "unimplemented platform."
        ) from exc

    cargo = shutil.which("cargo")
    if cargo is None:
        raise SystemExit(
            "enclave42: `cargo` was not found on PATH. Building the enclave42 wheel "
            "requires the pinned Rust toolchain (see "
            ".github/workflows/enclave42-sdk-wheels.yml for the exact, "
            "reproducible, per-target CI build) so the dcap_runtime verifier binary "
            "can be bundled -- this build will NEVER silently produce a wheel without it."
        )

    subprocess.run(
        [cargo, "build", "--release", "--locked"],
        cwd=str(_DCAP_RUNTIME_CRATE_DIR),
        check=True,
    )

    built_binary = _DCAP_RUNTIME_CRATE_DIR / "target" / "release" / target.binary_filename
    if not built_binary.is_file():
        raise SystemExit(
            f"enclave42: `cargo build --release --locked` reported success but "
            f"{built_binary} does not exist -- refusing to produce a wheel."
        )

    dest_dir = _NATIVE_RESOURCE_ROOT / target.name
    dest_dir.mkdir(parents=True, exist_ok=True)
    gitkeep = dest_dir / ".gitkeep"
    if gitkeep.exists():
        gitkeep.unlink()

    dest_binary = dest_dir / target.binary_filename
    shutil.copyfile(built_binary, dest_binary)
    if os.name == "posix":
        os.chmod(dest_binary, 0o755)

    sha256 = hashlib.sha256(dest_binary.read_bytes()).hexdigest()
    manifest = {"platform": target.name, "binary_filename": target.binary_filename, "sha256": sha256}
    (dest_dir / "native_manifest.json").write_text(json.dumps(manifest, indent=2) + "\n")


class build_py(_build_py):
    def run(self):
        _build_dcap_runtime_and_bundle()
        super().run()

    def find_all_modules(self):
        return [m for m in super().find_all_modules() if not _is_excluded(m[2])]

    def find_package_modules(self, package, package_dir):
        return [
            m for m in super().find_package_modules(package, package_dir) if not _is_excluded(m[2])
        ]


class BinaryDistribution(Distribution):
    """Tells setuptools/wheel this distribution contains a
    platform-specific native binary, so bdist_wheel tags the wheel
    accordingly (e.g. linux_x86_64) instead of the default
    py3-none-any -- required so the wheel is never falsely marked pure
    once dcap_runtime is bundled. has_ext_modules() is the standard,
    documented hook for this; this distribution has no actual
    ext_modules (the binary is a plain subprocess helper, not a Python
    C extension) -- this override exists purely to make that one
    tagging decision honest."""

    def has_ext_modules(self):
        return True


def _bdist_wheel_cmdclass():
    """has_ext_modules()=True alone makes bdist_wheel tag the wheel
    with the BUILDING interpreter's own CPython ABI (e.g.
    cp312-cp312-linux_x86_64) -- correct for an actual compiled C
    extension, but needlessly narrow here: dcap_runtime is invoked as
    an external subprocess (see dcap_runtime_subprocess.py), with zero
    Python-ABI coupling of any kind. The honest tag is
    py3-none-<platform> -- works on any Python 3.9+, tied only to the
    platform the binary was built for. Returns the wheel package's own
    bdist_wheel command, subclassed to force exactly that; falls back
    to the default (ABI-tagged) behavior if the `wheel` package's
    internal structure ever changes enough that this override can't
    apply cleanly, rather than breaking the build."""
    try:
        from wheel.bdist_wheel import bdist_wheel as _bdist_wheel
    except ImportError:
        return None

    class bdist_wheel(_bdist_wheel):
        def get_tag(self):
            _python_tag, _abi_tag, plat_tag = super().get_tag()
            # The raw macOS wheel must not be tagged universal2: the
            # interpreter's get_tag() reports a universal2-capable tag on GitHub's
            # macOS runners regardless of which single-architecture
            # Enclave42 target this build is actually for -- corrected
            # here to the real target's own architecture, never left
            # to silently propagate universal2 (or claim arm64 support
            # on a pre-11 deployment target).
            plat_tag = _corrected_macos_platform_tag(plat_tag, _CURRENT_TARGET)
            return "py3", "none", plat_tag

    return bdist_wheel


_cmdclass = {"build_py": build_py}
_bdist_wheel = _bdist_wheel_cmdclass()
if _bdist_wheel is not None:
    _cmdclass["bdist_wheel"] = _bdist_wheel

setup(cmdclass=_cmdclass, distclass=BinaryDistribution)
