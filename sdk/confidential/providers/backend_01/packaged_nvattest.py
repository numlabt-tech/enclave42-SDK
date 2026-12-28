"""Pinned, integrity-checked NVIDIA runtime for Linux x86_64, Windows x86_64,
macOS arm64 and macOS x86_64."""

from contextlib import contextmanager
import hashlib
import hmac
import json
import os
from pathlib import Path
import platform
import shutil
import tempfile
import time


class NvattestRuntimeUnavailable(RuntimeError):
    pass


# NVIDIA attestation SDK release every packaged nvattest is built from,
# with the patches under nvat_runtime/patches/ applied. Each wheel's
# nvat_manifest.json must repeat these values exactly.
EXPECTED = {
    "nvidia_version": "1.2.2",
    "source_commit": "9d12801cea8a198ea0f29640dfaf8a4017c841c5",
}


def _read_verified(path, expected_hash):
    if (
        not isinstance(expected_hash, str)
        or len(expected_hash) != 64
        or any(c not in "0123456789abcdef" for c in expected_hash)
    ):
        raise NvattestRuntimeUnavailable("Invalid NVIDIA hash metadata")

    if path.is_symlink() or not path.is_file():
        raise NvattestRuntimeUnavailable("Invalid NVIDIA runtime file")

    data = path.read_bytes()
    digest = hashlib.sha256(data).hexdigest()

    if not hmac.compare_digest(digest, expected_hash):
        raise NvattestRuntimeUnavailable(
            "NVIDIA runtime integrity verification failed"
        )

    return data


# Windows x86_64: one statically linked nvattest.exe (libnvat and its
# dependencies are linked in, so there is nothing to vendor or relink),
# built from the pinned NVIDIA source with the Enclave42 patches. Its SHA-256 is sealed by the
# Windows release build; until it is, the runtime is unavailable (fail
# closed), never trusted on the manifest's word alone.
WINDOWS_NVATTEST_SHA256 = None  # WINDOWS_FINALIZE
_WINDOWS_NATIVE_DIR = Path(__file__).resolve().parent / "native" / "windows_x86_64"


def _expected_windows_manifest():
    return {
        "platform": "windows_x86_64",
        "nvidia_version": EXPECTED["nvidia_version"],
        "source_commit": EXPECTED["source_commit"],
        "sha256": {"nvattest.exe": WINDOWS_NVATTEST_SHA256},
    }


def _remove_tree(directory):
    # A just-exited process or an antivirus scan can hold the file for a
    # moment on Windows; a leftover copy is the verified binary itself.
    for _ in range(10):
        try:
            shutil.rmtree(directory)
            return
        except FileNotFoundError:
            return
        except OSError:
            time.sleep(0.1)
    shutil.rmtree(directory, ignore_errors=True)


@contextmanager
def _materialized_windows_nvattest():
    root = _WINDOWS_NATIVE_DIR
    if WINDOWS_NVATTEST_SHA256 is None:
        raise NvattestRuntimeUnavailable(
            "NVIDIA Windows runtime hash is not sealed"
        )
    try:
        manifest = json.loads(
            (root / "nvat_manifest.json").read_text("utf-8")
        )
        if manifest != _expected_windows_manifest():
            raise NvattestRuntimeUnavailable(
                "NVIDIA runtime provenance mismatch"
            )
        payload = _read_verified(
            root / "nvattest.exe", WINDOWS_NVATTEST_SHA256
        )
    except (OSError, ValueError, TypeError, KeyError) as exc:
        raise NvattestRuntimeUnavailable(
            "NVIDIA packaged runtime unavailable or malformed"
        ) from exc

    # mkdtemp() creates the directory in the current user's own temp
    # folder, which default Windows ACLs keep other users out of; POSIX
    # mode bits have no effect there (see native_runtime_resolver.py).
    directory = tempfile.mkdtemp(prefix="enclave42-nvat-")
    try:
        binary = Path(directory) / "nvattest.exe"
        binary.write_bytes(payload)
        yield str(binary), directory
    finally:
        _remove_tree(directory)


# macOS arm64 / x86_64: one statically linked, ad-hoc signed nvattest
# per wheel (each wheel carries the architecture it is tagged for; only
# libraries that ship with macOS are linked dynamically). Same pinned
# NVIDIA source and patches as Windows. Its SHA-256 is sealed by the macOS
# release build of that wheel; until it is, the runtime is unavailable
# (fail closed).
MACOS_NVATTEST_SHA256 = None  # MACOS_FINALIZE
_MACOS_NATIVE_ROOT = Path(__file__).resolve().parent / "native"
_MACOS_TARGETS = {"arm64": "macos_arm64", "x86_64": "macos_x86_64"}


def _expected_macos_manifest(target):
    return {
        "platform": target,
        "nvidia_version": EXPECTED["nvidia_version"],
        "source_commit": EXPECTED["source_commit"],
        "sha256": {"nvattest": MACOS_NVATTEST_SHA256},
    }


@contextmanager
def _materialized_macos_nvattest(target):
    root = _MACOS_NATIVE_ROOT / target
    if MACOS_NVATTEST_SHA256 is None:
        raise NvattestRuntimeUnavailable(
            "NVIDIA macOS runtime hash is not sealed"
        )
    try:
        manifest = json.loads(
            (root / "nvat_manifest.json").read_text("utf-8")
        )
        if manifest != _expected_macos_manifest(target):
            raise NvattestRuntimeUnavailable(
                "NVIDIA runtime provenance mismatch"
            )
        payload = _read_verified(root / "nvattest", MACOS_NVATTEST_SHA256)
    except (OSError, ValueError, TypeError, KeyError) as exc:
        raise NvattestRuntimeUnavailable(
            "NVIDIA packaged runtime unavailable or malformed"
        ) from exc

    # mkdtemp() creates the directory with mode 0700, private to this user.
    # The copy keeps the embedded code signature: nothing is relinked.
    directory = tempfile.mkdtemp(prefix="enclave42-nvat-")
    try:
        binary = Path(directory) / "nvattest"
        binary.write_bytes(payload)
        os.chmod(binary, 0o700)
        yield str(binary), directory
    finally:
        _remove_tree(directory)


# Linux x86_64: one nvattest with libnvat and its dependencies (OpenSSL,
# curl, libxml2, xmlsec, zlib, libstdc++) linked statically. It loads only
# glibc libraries, so nothing is vendored or relinked. Same pinned NVIDIA
# source and patches as Windows and macOS. Its SHA-256 is sealed by the
# Linux release build; until it is, the runtime is unavailable (fail
# closed).
LINUX_NVATTEST_SHA256 = None  # LINUX_FINALIZE
_LINUX_NATIVE_DIR = Path(__file__).resolve().parent / "native" / "linux_x86_64"


def _expected_linux_manifest():
    return {
        "platform": "linux_x86_64",
        "nvidia_version": EXPECTED["nvidia_version"],
        "source_commit": EXPECTED["source_commit"],
        "sha256": {"nvattest": LINUX_NVATTEST_SHA256},
    }


@contextmanager
def _materialized_linux_nvattest():
    root = _LINUX_NATIVE_DIR
    if LINUX_NVATTEST_SHA256 is None:
        raise NvattestRuntimeUnavailable(
            "NVIDIA Linux runtime hash is not sealed"
        )
    try:
        manifest = json.loads(
            (root / "nvat_manifest.json").read_text("utf-8")
        )
        if manifest != _expected_linux_manifest():
            raise NvattestRuntimeUnavailable(
                "NVIDIA runtime provenance mismatch"
            )
        payload = _read_verified(root / "nvattest", LINUX_NVATTEST_SHA256)
    except (OSError, ValueError, TypeError, KeyError) as exc:
        raise NvattestRuntimeUnavailable(
            "NVIDIA packaged runtime unavailable or malformed"
        ) from exc

    # mkdtemp() creates the directory with mode 0700, private to this user.
    directory = tempfile.mkdtemp(prefix="enclave42-nvat-")
    try:
        binary = Path(directory) / "nvattest"
        binary.write_bytes(payload)
        os.chmod(binary, 0o700)
        yield str(binary), directory
    finally:
        _remove_tree(directory)


@contextmanager
def materialized_nvattest():
    """Validate and privately materialize the pinned NVIDIA runtime."""

    if (
        platform.system() == "Windows"
        and platform.machine().lower() in ("x86_64", "amd64")
    ):
        with _materialized_windows_nvattest() as runtime:
            yield runtime
        return

    if platform.system() == "Darwin":
        target = _MACOS_TARGETS.get(platform.machine().lower())
        if target is None:
            raise NvattestRuntimeUnavailable(
                "Packaged NVIDIA runtime supports macOS arm64 and x86_64 only"
            )
        with _materialized_macos_nvattest(target) as runtime:
            yield runtime
        return

    if (
        platform.system() != "Linux"
        or platform.machine().lower() not in ("x86_64", "amd64")
    ):
        raise NvattestRuntimeUnavailable(
            "Packaged NVIDIA runtime supports Linux x86_64, Windows x86_64"
            " and macOS arm64/x86_64 only"
        )

    with _materialized_linux_nvattest() as runtime:
        yield runtime
