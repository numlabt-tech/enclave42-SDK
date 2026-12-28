"""Controlled subprocess wrapper for the `dcap_runtime`
Rust helper binary (sdk/confidential/providers/backend_01/dcap_runtime/).

This is the ONLY runtime path by which Enclave42's client-side
TDX verifier obtains network-fetched Intel DCAP collateral -- see
tdx_verifier.py's fetch_and_verify_quote_authenticity(). An earlier
Python-only path (calling dcap_qvl.get_collateral() directly) was
REMOVED, not left as a parallel/fallback mechanism: dcap-qvl's Python
bindings expose no way to disable redirect-following or proxy
inheritance on that path, so it could never be made safe. dcap_qvl remains a direct Python dependency
only for OFFLINE, non-network parsing (tdx_verifier.py's
parse_quote_structurally()) -- never for network collateral retrieval.

Zero-touch binary discovery: the real customer-facing default (no
`binary_path` supplied) locates the binary via
native_runtime_resolver.materialized_dcap_runtime() -- a packaged
resource lookup inside the installed enclave42 wheel itself, with its
own SHA-256 integrity check, never PATH, never the current working
directory, never an environment variable. `binary_path` remains a
SEPARATE, internal-only test-injection seam (used throughout this
module's own test suite with small test-local scripts standing in for
the real binary) -- real customer code never sets it.

Same discipline as gpu_verifier.py's NvattestCliBackend (the existing,
already-reviewed precedent this module deliberately mirrors):
  - explicit argv LIST, never shell=True, never string concatenation
  - explicit, minimal, from-scratch subprocess environment -- PATH/HOME
    only; deliberately NEVER forwards HTTP_PROXY/HTTPS_PROXY/ALL_PROXY/
    NO_PROXY or any credential-shaped environment variable (the Rust
    binary ALSO disables proxy inheritance itself via reqwest's
    .no_proxy() -- this is defense in depth, not the only control)
  - the raw quote is written to a private temp file, chmod 0600, and
    always removed in a `finally` block -- never left on disk, never
    logged by path or content
  - bounded subprocess timeout
  - strict JSON parsing of stdout; malformed/absent output -> UNVERIFIED
  - non-zero exit code -> UNVERIFIED (corroborated against, never
    substituted for, the JSON body's own `verified` field -- same
    "trust neither signal alone" discipline as NvattestCliBackend's own
    `result.returncode == 0 and parsed.get("result_code") == 0` check)
  - timeout -> UNVERIFIED
"""

from __future__ import annotations

import dataclasses
import json
import os
import subprocess
import sys
import tempfile
from typing import Optional

from .native_runtime_resolver import (
    PackagedRuntimeIntegrityError,
    PackagedRuntimeManifestMismatchError,
    PackagedRuntimeMissingError,
    UnsupportedPlatformError,
    materialized_dcap_runtime,
)

_RESOLUTION_ERRORS = (
    UnsupportedPlatformError,
    PackagedRuntimeMissingError,
    PackagedRuntimeManifestMismatchError,
    PackagedRuntimeIntegrityError,
)

# Generous, not tight: a single `fetch()` (one of PRIMARY or FALLBACK)
# can issue up to ~5 sequential HTTP GETs (pckcrl, tcb, qe/identity,
# root-ca-crl-or-its-cert-embedded-CRL-fallback, and -- only for
# cert_type 2/3 quotes -- pckcert), each independently bounded at 30s
# inside the Rust binary (REQUEST_TIMEOUT_SECS). A cold-failing PRIMARY
# followed by a cold-failing FALLBACK is therefore bounded well above a
# typical few-hundred-millisecond real response time; this wrapper's
# own timeout must exceed that worst case, not match the common case.
DCAP_RUNTIME_SUBPROCESS_TIMEOUT_SECONDS = 90


def is_dcap_runtime_binary_available() -> bool:
    """True iff the installed enclave42 package bundles a dcap_runtime
    binary (with a valid, integrity-matching manifest) for the current
    platform. Checks the SAME packaged-resource path run_dcap_runtime()
    itself uses -- not PATH, never PATH."""
    try:
        with materialized_dcap_runtime():
            return True
    except _RESOLUTION_ERRORS:
        return False


def _controlled_dcap_runtime_env() -> dict:
    if sys.platform == "win32":
        # Windows: SYSTEMROOT is required by Winsock -- without it every
        # collateral request (PCCS / Intel PCS) fails with "error sending
        # request" and TDX verification degrades to UNVERIFIED. The binary
        # reads no HOME there. Still no proxy/credential variable forwarded.
        return {
            "PATH": os.environ.get("PATH", ""),
            "SYSTEMROOT": os.environ.get("SYSTEMROOT", "C:\\Windows"),
        }
    return {
        "PATH": os.environ.get("PATH", "/usr/local/bin:/usr/bin:/bin"),
        "HOME": os.environ.get("HOME", "/tmp"),
    }


@dataclasses.dataclass
class DcapRuntimeOutcome:
    verified: bool
    status: Optional[str] = None
    reason_code: Optional[str] = None
    detail: Optional[str] = None
    collateral_source: Optional[str] = None
    unavailable_reason: Optional[str] = None
    # Authenticated TD fields, read by dcap_runtime from the SAME
    # successful verification its `verified` verdict comes from (never a
    # second parse). Kept only when verified and well-formed, else None.
    report_data_hex: Optional[str] = None
    td_attributes_hex: Optional[str] = None


def _authenticated_hex(value, length: int) -> Optional[str]:
    """Accepts only an exact-length lowercase hex string -- anything
    else is dropped (None), never coerced, so a malformed field can only
    make a dimension UNVERIFIED, never VERIFIED."""
    if isinstance(value, str) and len(value) == length and all(c in "0123456789abcdef" for c in value):
        return value
    return None


def run_dcap_runtime(
    raw_quote: bytes,
    now_secs: int,
    timeout_seconds: int = DCAP_RUNTIME_SUBPROCESS_TIMEOUT_SECONDS,
    binary_path: Optional[str] = None,
) -> DcapRuntimeOutcome:
    """Invokes the dcap_runtime binary once, synchronously, and parses
    its single-line JSON verdict. NEVER returns verified=True unless
    BOTH the process exit code is 0 AND the parsed JSON body's own
    `verified` field is true -- see module docstring.

    `binary_path`, when given, is an internal-only test seam: it is
    used as-is, bypassing packaged-resource resolution entirely. Real
    customer code (the default, `binary_path=None`) always goes
    through native_runtime_resolver.materialized_dcap_runtime() --
    zero-touch, packaged, integrity-checked, never PATH."""
    if binary_path is not None:
        return _invoke_dcap_runtime_binary(binary_path, raw_quote, now_secs, timeout_seconds)

    try:
        with materialized_dcap_runtime() as resolved_binary_path:
            return _invoke_dcap_runtime_binary(resolved_binary_path, raw_quote, now_secs, timeout_seconds)
    except _RESOLUTION_ERRORS as exc:
        return DcapRuntimeOutcome(
            verified=False,
            unavailable_reason=f"packaged dcap_runtime verifier unavailable: {exc}",
        )


def _invoke_dcap_runtime_binary(
    binary: str,
    raw_quote: bytes,
    now_secs: int,
    timeout_seconds: int,
) -> DcapRuntimeOutcome:
    """The actual subprocess invocation, unchanged from before this
    module gained packaged-resource resolution: explicit argv list,
    shell=False, minimal environment, private 0600 quote tempfile
    always removed, bounded timeout, strict JSON parsing, exit code
    corroborated against (never substituted for) the JSON body's own
    `verified` field."""
    fd, quote_path = tempfile.mkstemp(prefix="dcap-runtime-quote-", suffix=".bin")
    try:
        with os.fdopen(fd, "wb") as f:
            f.write(raw_quote)
        os.chmod(quote_path, 0o600)
        argv = [binary, "--quote-file", quote_path, "--now-secs", str(now_secs)]
        try:
            result = subprocess.run(
                argv,
                capture_output=True,
                timeout=timeout_seconds,
                check=False,
                shell=False,
                env=_controlled_dcap_runtime_env(),
            )
        except (OSError, subprocess.TimeoutExpired) as exc:
            return DcapRuntimeOutcome(verified=False, unavailable_reason=f"dcap_runtime invocation failed: {exc}")
    finally:
        try:
            os.remove(quote_path)
        except OSError:
            pass

    try:
        parsed = json.loads(result.stdout.decode("utf-8")) if result.stdout else None
    except (json.JSONDecodeError, UnicodeDecodeError):
        parsed = None

    if not isinstance(parsed, dict):
        return DcapRuntimeOutcome(
            verified=False,
            unavailable_reason=f"dcap_runtime produced no parseable JSON output (exit code {result.returncode})",
        )

    verified = bool(parsed.get("verified")) and result.returncode == 0
    return DcapRuntimeOutcome(
        verified=verified,
        status=parsed.get("status"),
        reason_code=parsed.get("reason_code"),
        detail=parsed.get("detail"),
        collateral_source=parsed.get("collateral_source"),
        report_data_hex=_authenticated_hex(parsed.get("report_data_hex"), 128) if verified else None,
        td_attributes_hex=_authenticated_hex(parsed.get("td_attributes_hex"), 16) if verified else None,
    )
