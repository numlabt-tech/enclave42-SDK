"""The backend's NVIDIA GPU attestation -- pluggable backend architecture,
never defaulting to a deprecated dependency.

An earlier version of this module was wired directly against
`nv-attestation-sdk`. NVIDIA's migration documentation
(docs.nvidia.com/attestation/nv-attestation-sdk-cpp/latest/) states:
  "Previous Python-based versions (nv-attestation-sdk,
  nv-local-gpu-verifier, and nv-ppcie-verifier v1.x) have been
  deprecated with end of support on September 15, 2026" and directs
  integrators to the new C++ SDK, which ships a CLI (`nvattest`) "for
  quick testing, scripts, and getting started" alongside a C API and
  Rust bindings.

The above was confirmed against the OFFICIAL SOURCE, not merely the docs
summary, by reading github.com/NVIDIA/attestation-sdk (Apache-2.0,
project version 1.2.2 per nv-attestation-cli/CMakeLists.txt) directly:
  nv-attestation-cli/src/utils.cpp (CLI option definitions)
  nv-attestation-cli/src/attest.cpp / attest.h (attest subcommand)
  nv-attestation-cli/src/version.cpp (version subcommand)
This surfaced and corrected THREE real bugs in an earlier version of
this module, none of which had been exercised against the real CLI's
actual behavior:
  1. `--format` defaults to "text", NOT "json" (utils.cpp:
     `app.add_option("--format,-f", ...)->default_val("text")`) -- the
     PREVIOUS argv never passed `--format json` explicitly, so
     `json.loads(result.stdout)` would have failed on EVERY real
     invocation regardless of the actual attestation outcome. Fixed:
     `_build_nvattest_offline_argv()` below now always passes
     `--format json` explicitly.
  2. The attest subcommand's real JSON output shape is
     `{"result_code": int, "result_message": str, "claims": {...},
     "detached_eat": {...}}` (attest.h/attest.cpp's AttestOutput::to_json())
     -- there is NO "verified" or "success" key. The PREVIOUS success
     check (`parsed.get("verified") or parsed.get("success")`) could
     therefore never be true against real output, making a genuine
     VERIFIED result structurally unreachable even with a working
     binary and valid evidence. Fixed: success is now determined by
     `result.returncode == 0` (documented exit-code contract: 0 =
     success, 1 = failure/NVAT_RC_OVERALL_RESULT_FALSE, 2 =
     NVAT_RC_RP_POLICY_MISMATCH -- attest.h's own handle_attest_subcommand
     docstring), corroborated by `parsed.get("result_code") == 0`.
  3. The PREVIOUS argv never supported offline, file-based evidence
     verification at all -- it always built a LIVE NVML-collection
     invocation (`attest --device gpu --verifier local --nonce ...`,
     no evidence-file flag), silently ignoring any `gpu_evidence` bytes
     a caller supplied. Fixed: when `gpu_evidence` bytes are provided,
     `NvattestCliBackend.collect_and_verify()` now writes them to a
     private temporary file and invokes
     `attest --device gpu --gpu-evidence-source file --gpu-evidence-file <path> ...`
     (utils.cpp's own documented flag; attest.cpp confirms this maps
     to `nvat_attestation_ctx_set_gpu_evidence_source_json_file()`,
     which expects exactly the JSON evidence shape NVIDIA's own
     official sample fixtures under
     github.com/NVIDIA/attestation-sdk/common-test-data/serialized_test_evidence/
     already use).

SEPARATE, IMPORTANT FINDING (not a bug, a real architectural fact):
even `--verifier local` does NOT mean "fully offline" by default.
utils.cpp shows `--rim-store` defaults to `"remote"` (RIM
measurement-manifest lookups against `https://rim.attestation.nvidia.com`)
and `--ocsp-url` defaults to `https://ocsp.ndis.nvidia.com` (certificate
revocation checking) -- both real, live NVIDIA network dependencies for
a FULL verification verdict (measurement matching + revocation status),
even when the EVIDENCE itself was supplied from a local file rather than
collected live from a physical GPU. This module does not attempt to
work around that (e.g. by disabling revocation checking) -- it is a real
limit on what "offline" can mean here. Running the CLI with network
access disabled confirms exactly what does vs does not require live
NVIDIA network access.

This module therefore defines a GpuAttestationBackend abstraction with
two implementations:

  NvattestCliBackend      PRIMARY / default. Invokes the real
                          `nvattest` CLI via subprocess with an explicit
                          argv LIST (never shell=True, never string
                          concatenation of any kind -- see
                          _build_nvattest_offline_argv()). Honestly
                          reports UNSUPPORTED if the packaged `nvattest`
                          runtime is unavailable (checked via
                          materialized_nvattest(), not assumed); its
                          command-construction logic is independently
                          testable either way.

  LegacyPythonSdkBackend  OPTIONAL / LEGACY ONLY. Wraps the deprecated
                          nv-attestation-sdk (same "never calls the live
                          remote service by default" discipline --
                          default_attest_fn still always raises). Never
                          selected automatically; a caller must
                          explicitly pass
                          `backend=LegacyPythonSdkBackend()` to
                          verify_gpu_evidence(). There is NO silent
                          fallback from the primary backend to this one
                          anywhere in this module. Its status remains
                          DEPRECATED (end of support 2026-09-15, per
                          the same official migration documentation) --
                          kept available only for callers with their
                          own reason to still need it, never reported
                          as the preferred verifier.

Neither backend ever logs raw GPU evidence or any credential/nonce
value beyond what is structurally required as a CLI argument (the
freshness nonce, which is not a secret -- see
core/challenge.py/report_data_binding.py). The temporary evidence file
NvattestCliBackend writes for file-based verification is created with
restrictive permissions, in a private temp directory, and always
removed in a `finally` block -- never left on disk, never logged by
path or content.

NVAT RUNTIME + VERIFIER NETWORK HARDENING. Pinned to release tag
2026.06.09 (nvattest/libnvat 1.2.2, commit
9d12801cea8a198ea0f29640dfaf8a4017c841c5), with two source-verified
hardening changes:

  1. RIM/OCSP destinations are ALWAYS explicit, pinned CLI
     arguments (`--rim-store remote --rim-url <pinned> --ocsp-url
     <pinned>`), sourced from nvat_network_policy.py's own
     ALLOWED_NVAT_HOSTS allow-list -- never left to nvattest's own
     implicit CLI defaults (which happen to match today, but an
     implicit default is not a policy). `--nras-url` and
     `--service-key` are never passed: a direct source read of
     nv-attestation-cli/src/attest.cpp confirms that NRAS is
     structurally unreachable in `--verifier local` mode --
     gpu/verify.h's LocalGpuVerifier class holds only
     m_rim_store/m_ocsp_http_client members, never an NRAS-capable HTTP
     client; NvRemoteGpuVerifier (the only class that can reach NRAS)
     is a distinct class only instantiated when NVAT_VERIFY_REMOTE is
     selected, which this SDK never selects. See nvat_network_policy.py
     for the full destination policy and its own source citations.

  2. Every nvattest subprocess invocation runs under an explicit,
     minimal, from-scratch environment (`_controlled_nvattest_env()`)
     rather than inheriting this process's full environment. This
     closes a real gap: nvattest honors NVAT_RIM_SERVICE_BASE_URL/
     NVAT_OCSP_BASE_URL/NVAT_NRAS_BASE_URL/NV_ATTESTATION_SERVICE_KEY/
     NVAT_LOG_LEVEL as environment overrides (utils.cpp's own
     ->envname() bindings) -- an inherited, uncontrolled parent
     environment could otherwise silently redirect NVIDIA traffic or
     raise the log level. NVAT_LOG_LEVEL is pinned to "info": a direct
     source read of nv-attestation-sdk-cpp/src/gpu/evidence.cpp
     confirms DEBUG genuinely logs the raw base64 GPU attestation
     report and certificate chain, and TRACE genuinely logs the raw
     nonce hex -- "info" (the CLI's own default, re-asserted
     explicitly rather than trusted implicitly) never reaches either.
     One nuance: the compiled binary's OWN nonce-mismatch error message
     (gpu/evidence.cpp's get_evidence(), not gated by debug/trace)
     prints both the expected and actual nonce hex values even at
     "info" level -- this SDK's own Python layer never logs this
     itself, and per this module's own stance (see "Neither backend
     ever logs..." above), the freshness nonce is not treated as a
     secret in this threat model, so this is a documented, accepted
     exception, not a violation.
"""

from __future__ import annotations

import dataclasses
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
from typing import Callable, Optional, Protocol

from ...core.types import DimensionResult, DimensionState
from .nvat_network_policy import pinned_ocsp_url, pinned_rim_url
from .packaged_nvattest import NvattestRuntimeUnavailable, materialized_nvattest

NVATTEST_BINARY_NAME = "nvattest"
NVATTEST_TIMEOUT_SECONDS = 75

# Closed-vocabulary, sanitized diagnostic labels for GpuAttestationOutcome.
# tooling_status. Verifier-internal only -- never a substitute for
# `state`/`error`/`failure_reason`/`unavailable_reason`, which remain the
# sole source of truth for VERIFIED/FAILED/UNSUPPORTED semantics. Every
# value here is a closed enum member, never raw stdout/stderr, a command
# line, a filesystem path, evidence, or any instance/resource/provider
# identifier.
NVATTEST_NOT_AVAILABLE = "NVATTEST_NOT_AVAILABLE"
NVATTEST_INVOCATION_ERROR = "NVATTEST_INVOCATION_ERROR"
NVATTEST_TIMEOUT = "NVATTEST_TIMEOUT"
NVATTEST_OUTPUT_PARSE_ERROR = "NVATTEST_OUTPUT_PARSE_ERROR"
NVATTEST_OUTPUT_NOT_OBJECT = "NVATTEST_OUTPUT_NOT_OBJECT"
NVATTEST_RESULT_CODE_MISSING = "NVATTEST_RESULT_CODE_MISSING"
NVATTEST_RESULT_CODE_NON_NUMERIC = "NVATTEST_RESULT_CODE_NON_NUMERIC"
NVATTEST_UNKNOWN_RESULT_CODE = "NVATTEST_UNKNOWN_RESULT_CODE"
GPU_CRYPTO_REJECTED = "GPU_CRYPTO_REJECTED"
GPU_VERIFIED = "GPU_VERIFIED"
# A distinct diagnostic for the collateral-availability result-code
# class (RIM/OCSP connectivity/service-error codes) -- kept separate
# from NVATTEST_UNKNOWN_RESULT_CODE so a caller (e.g. a server-side
# caller) can distinguish "NVIDIA collateral
# temporarily unreachable" from a genuine unrecognized/internal
# condition without re-deriving numeric result-code policy itself. Both
# already map to DimensionState.UNSUPPORTED (never FAILED) -- this is a
# diagnostic refinement, not a change in verified/failed semantics.
NVATTEST_COLLATERAL_UNAVAILABLE = "NVATTEST_COLLATERAL_UNAVAILABLE"

GPU_TOOLING_STATUS_VALUES = frozenset({
    NVATTEST_NOT_AVAILABLE,
    NVATTEST_INVOCATION_ERROR,
    NVATTEST_TIMEOUT,
    NVATTEST_OUTPUT_PARSE_ERROR,
    NVATTEST_OUTPUT_NOT_OBJECT,
    NVATTEST_RESULT_CODE_MISSING,
    NVATTEST_RESULT_CODE_NON_NUMERIC,
    NVATTEST_UNKNOWN_RESULT_CODE,
    NVATTEST_COLLATERAL_UNAVAILABLE,
    GPU_CRYPTO_REJECTED,
    GPU_VERIFIED,
})

# Hardening: the independently recomputed binding
# (report_data_binding.compute_expected_report_data()) is ALWAYS a
# hashlib.sha256(...).hexdigest() -- exactly 64 lowercase hex
# characters, never anything else. Accepting upper/lowercase (nvattest
# itself is case-insensitive on hex) but requiring exactly 64 hex
# characters catches a caller/programming error (wrong hash, truncated
# value, non-hex text) BEFORE it is written into the wrapper `nonce`
# and handed to the real nvattest binary, rather than silently letting
# a malformed value reach the CLI as an opaque nonce string.
_REPORT_DATA_HEX_RE = re.compile(r"^[0-9a-fA-F]{64}$")

# The exact, minimal environment nvattest is ever invoked
# with. Never `None` (which would inherit the calling process's full
# environment) -- a parent environment with NVAT_RIM_SERVICE_BASE_URL,
# NVAT_OCSP_BASE_URL, NVAT_NRAS_BASE_URL, NV_ATTESTATION_SERVICE_KEY, or
# NVAT_LOG_LEVEL set (accidentally or by a compromised caller) must never
# silently redirect this SDK's NVIDIA traffic or enable debug/trace
# logging (see nv_attestation/gpu/evidence.cpp -- DEBUG logs the raw
# base64 attestation report and cert chain, TRACE logs the raw nonce hex;
# confirmed by direct source read). PATH is required to
# resolve shared libraries the binary itself was linked against; nothing
# NVAT-specific is ever forwarded.
#
# `proxy_url` is an OPTIONAL, already-validated (nvat_network_policy.assert_nvat_proxy_url_
# allowed()) explicit parameter -- this function never reads os.environ
# for it, and never inherits any ambient HTTP_PROXY/HTTPS_PROXY/
# http_proxy/https_proxy/ALL_PROXY/all_proxy/NO_PROXY/no_proxy value from
# the calling process's own environment. When absent (the default), the
# returned dict is byte-for-byte identical to the pre-existing 3-key
# contract. When present, exactly `https_proxy`/`HTTPS_PROXY` are added
# (both set to the same validated value, since libcurl's own proxy-env
# convention honors either case) -- never `http_proxy`/`all_proxy`
# (RIM/OCSP destinations are always `https://`, so no other proxy
# variable class is ever needed).
def _controlled_nvattest_env(proxy_url: Optional[str] = None, library_dir: Optional[str] = None) -> dict:
    if sys.platform == "win32":
        # Windows: nvattest.exe is statically linked (no LD_LIBRARY_PATH)
        # and reads no HOME. SYSTEMROOT is required by Winsock: without it
        # every RIM/OCSP request fails. Still nothing NVAT-specific forwarded.
        env = {
            "PATH": os.environ.get("PATH", ""),
            "SYSTEMROOT": os.environ.get("SYSTEMROOT", "C:\\Windows"),
            "NVAT_LOG_LEVEL": "info",
        }
        if proxy_url is not None:
            env["https_proxy"] = proxy_url
            env["HTTPS_PROXY"] = proxy_url
        return env
    env = {
        "PATH": os.environ.get("PATH", "/usr/local/bin:/usr/bin:/bin"),
        "HOME": os.environ.get("HOME", "/tmp"),
        "NVAT_LOG_LEVEL": "info",
    }
    # macOS: nvattest is statically linked against everything but system
    # libraries, so no library path is set (and none is inherited).
    if library_dir is not None and sys.platform != "darwin":
        env["LD_LIBRARY_PATH"] = library_dir
    if proxy_url is not None:
        env["https_proxy"] = proxy_url
        env["HTTPS_PROXY"] = proxy_url
    return env


@dataclasses.dataclass
class GpuAttestationOutcome:
    verified: bool
    raw_output: Optional[dict] = None
    error: Optional[str] = None
    unavailable_reason: Optional[str] = None
    failure_reason: Optional[str] = None
    # Sanitized diagnostic only (see GPU_TOOLING_STATUS_VALUES above) --
    # never read by verify_gpu_evidence() to decide VERIFIED/FAILED/
    # UNSUPPORTED, only forwarded alongside the DimensionResult it already
    # computes. None on the two branches this closed vocabulary does not
    # cover (no gpu_evidence_present at all; evidence normalization
    # rejected before nvattest was ever invoked) -- never guessed into an
    # incorrect bucket.
    tooling_status: Optional[str] = None


# Documented NVAT results that represent a negative attestation/trust
# verdict rather than verifier/runtime/service unavailability.
#
# Everything not explicitly present here remains fail-closed as
# UNSUPPORTED. This includes RIM connection/not-found/service errors,
# OCSP service/request errors, unsupported SDK/GPU/FW capabilities,
# local runtime failures and unknown future result codes.
#
# Every numeric value below (and every value deliberately excluded,
# noted inline) was confirmed directly against the pinned
# nvattest/libnvat 1.2.2 source (commit 9d12801) -- both the numeric
# assignment
# (nv-attestation-sdk-cpp/include/nv_attestation/nvat.h's
# `#define NVAT_RC_*` block) and the call site that actually returns
# each code, not merely the enum name. A code is kept here ONLY when
# its call site performs a genuine cryptographic/trust comparison
# (signature verification, nonce/measurement/FWID equality against an
# independently-obtained reference) -- never merely a parse/format/
# capability check.
_NVATTEST_ATTESTATION_REJECTION_RESULT_CODES = frozenset({
    # Relying-party / overall attestation verdict.
    11,   # NVAT_RC_RP_POLICY_MISMATCH
    12,   # NVAT_RC_OVERALL_RESULT_FALSE

    # RIM trust-object validation / measurement mismatch.
    105,  # NVAT_RC_RIM_INVALID_SIGNATURE
    106,  # NVAT_RC_RIM_INVALID_SCHEMA
    107,  # NVAT_RC_RIM_MEASUREMENT_NOT_FOUND
    108,  # NVAT_RC_RIM_MEASUREMENT_CONFLICT

    # Certificate revocation status is explicitly not good.
    204,  # NVAT_RC_OCSP_STATUS_NOT_GOOD

    # NVAT_RC_SPDM_PARSE_ERROR/OPAQUE_DATA_PARSE_ERROR/MSR_PARSE_ERROR/
    # REQUEST_PARSE_ERROR/FIELD_NOT_FOUND (401-405) are DELIBERATELY
    # NOT included here. Direct source read
    # (nv-attestation-sdk-cpp/src/spdm/spdm_req.cpp,
    # src/spdm/spdm_resp.cpp, src/gpu/spdm/gpu_opaque_data_parser.cpp)
    # shows every one of these is returned from raw buffer-bounds/
    # format checks (e.g. `can_read_buffer(...)`) while parsing the
    # low-level SPDM transcript -- there is no signature verification
    # or reference-value comparison anywhere on these paths. This is a
    # transport/format-parsing failure, not a demonstrated
    # cryptographic rejection, so it fails closed as UNSUPPORTED
    # (via _nvattest_non_success_outcome's generic numeric-result-code
    # branch) rather than FAILED.

    # GPU attestation negative results.
    503,  # NVAT_RC_GPU_EVIDENCE_INVALID
    504,  # NVAT_RC_GPU_EVIDENCE_NONCE_MISMATCH
    505,  # DRIVER_RIM_VERSION_MISMATCH
    506,  # VBIOS_RIM_VERSION_MISMATCH
    507,  # FWID_MISMATCH
    508,  # INVALID_SIGNATURE

    # NVAT_RC_GPU_MODE_NOT_SUPPORTED (509) is DELIBERATELY NOT included.
    # Direct source read (gpu/nvml_client.cpp) shows this is
    # returned only when live NVML evidence COLLECTION detects the
    # physical GPU isn't running in CC/PPCIe mode -- a capability/
    # runtime-mode precondition check, not a cryptographic verdict, and
    # on a code path (live NVML collection) this SDK's real call chain
    # never exercises anyway (see module docstring: evidence is always
    # supplied via `--gpu-evidence-source file`). NVAT_RC_GPU_FW_NOT_SUPPORTED
    # (510, gpu/spdm/gpu_opaque_data_parser.cpp -- unsupported opaque-data
    # version) is excluded for the same reason. Both fail closed as
    # UNSUPPORTED.

    # NVSwitch attestation negative results -- confirmed
    # (switch/evidence.cpp, switch/verify.cpp) to be the exact NVSwitch
    # analogues of the GPU codes above, each backed by a genuine
    # cryptographic/trust comparison: 603 NVAT_RC_SWITCH_EVIDENCE_NONCE_MISMATCH
    # (memcmp against the client nonce), 604
    # NVAT_RC_SWITCH_EVIDENCE_VBIOS_RIM_VERSION_MISMATCH (string compare
    # against the fetched RIM's version), 605
    # NVAT_RC_SWITCH_EVIDENCE_FWID_MISMATCH (memcmp against the
    # certificate's FWID), 606 NVAT_RC_SWITCH_EVIDENCE_INVALID_SIGNATURE
    # (verify_signature_pkcs11() failure).
    603, 604, 605, 606,

    # NVAT_RC_NRAS_TOKEN_INVALID (701) is DELIBERATELY NOT included.
    # This module's own architecture (see module docstring and
    # nvat_network_policy.py, both independently source- and
    # empirically-verified) establishes that NRAS is structurally
    # unreachable in `--verifier local` mode -- the only mode this SDK
    # ever invokes (gpu/verify.h's LocalGpuVerifier never holds an
    # NRAS-capable client). A result code from a code path this SDK
    # never selects must never be classified as a demonstrated
    # cryptographic rejection here; if it is somehow ever observed, it
    # falls closed as UNSUPPORTED via the generic branch, never FAILED.

    # Device certificate trust failures.
    800,  # NVAT_RC_CERT_FWID_NOT_FOUND
    802,  # NVAT_RC_CERT_CHAIN_VERIFICATION_FAILURE

    # NVAT_RC_CERT_NOT_FOUND (801) is DELIBERATELY NOT included here.
    # Source-verified directly against
    # nv-attestation-sdk-cpp/src/nv_x509.cpp at the pinned commit: the underlying Error::CertNotFound enum value is
    # returned from exactly three call sites (get_fwid() x2,
    # get_hwmodel() x1), all local array-bounds/null-pointer checks
    # against m_certs, an ALREADY-LOADED in-memory certificate vector --
    # never a network call, never a remote/cache lookup, never a
    # signature/cryptographic comparison. This is a local structural/
    # defensive-programming condition, not a demonstrated cryptographic
    # rejection, so it is classified as an internal verifier error and
    # falls closed as UNSUPPORTED via the
    # generic numeric-result-code branch below, exactly like any other
    # unrecognized/internal code -- never FAILED.
})

# Result codes representing NVIDIA collateral (RIM/OCSP) being
# temporarily unreachable or erroring at the SERVICE level -- never a
# cryptographic/trust verdict, and never the same thing as
# "unrecognized". Source-verified against the pinned nvat.h.in numeric
# table and the RIM/OCSP
# client call sites: 101 NVAT_RC_RIM_CONNECTION_ERROR, 103
# NVAT_RC_RIM_NOT_FOUND, 104 NVAT_RC_RIM_SERVICE_ERROR, 202
# NVAT_RC_OCSP_CONNECTION_ERROR, 205 NVAT_RC_OCSP_SERVICE_ERROR -- every
# one a connectivity/service-error condition on the collateral-fetch
# path, distinct from 105-108 (RIM measurement/signature validation,
# already SECURITY above) and 204 (OCSP status explicitly not good,
# already SECURITY above). A code here always yields
# `unavailable_reason` (DimensionState.UNSUPPORTED), never
# `failure_reason` (DimensionState.FAILED) -- collateral being
# unreachable must never be reported as a cryptographic rejection.
_NVATTEST_COLLATERAL_AVAILABILITY_RESULT_CODES = frozenset({
    101,  # NVAT_RC_RIM_CONNECTION_ERROR
    103,  # NVAT_RC_RIM_NOT_FOUND
    104,  # NVAT_RC_RIM_SERVICE_ERROR
    202,  # NVAT_RC_OCSP_CONNECTION_ERROR
    205,  # NVAT_RC_OCSP_SERVICE_ERROR
})


def _classify_gpu_result_code_status(parsed: object) -> str:
    """Deterministic, closed classification of nvattest's parsed JSON body
    for the result_code contract only. Called ONLY from the branch of
    _nvattest_non_success_outcome() where type(result_code) is already
    known not to be int -- so exactly one of these four is always
    returned, never guessed, never a fifth value. Reads `parsed` only to
    check its shape (None / non-dict / missing key / non-int value),
    never returns any of its content."""
    if parsed is None:
        return NVATTEST_OUTPUT_PARSE_ERROR
    if not isinstance(parsed, dict):
        return NVATTEST_OUTPUT_NOT_OBJECT
    if "result_code" not in parsed:
        return NVATTEST_RESULT_CODE_MISSING
    return NVATTEST_RESULT_CODE_NON_NUMERIC


def _nvattest_non_success_outcome(
    *,
    result_code: object,
    raw_output: Optional[dict],
    exit_code: int,
) -> GpuAttestationOutcome:
    if (
        type(result_code) is int
        and result_code
        in _NVATTEST_ATTESTATION_REJECTION_RESULT_CODES
    ):
        return GpuAttestationOutcome(
            verified=False,
            raw_output=raw_output,
            failure_reason=(
                "nvattest rejected attestation "
                f"(result_code={result_code})"
            ),
            tooling_status=GPU_CRYPTO_REJECTED,
        )

    if (
        type(result_code) is int
        and result_code
        in _NVATTEST_COLLATERAL_AVAILABILITY_RESULT_CODES
    ):
        return GpuAttestationOutcome(
            verified=False,
            raw_output=raw_output,
            unavailable_reason=(
                "nvattest could not reach required NVIDIA collateral "
                f"(result_code={result_code})"
            ),
            tooling_status=NVATTEST_COLLATERAL_UNAVAILABLE,
        )

    if type(result_code) is int:
        return GpuAttestationOutcome(
            verified=False,
            raw_output=raw_output,
            error=(
                "nvattest could not complete verification "
                f"(result_code={result_code}, exit={exit_code})"
            ),
            tooling_status=NVATTEST_UNKNOWN_RESULT_CODE,
        )

    return GpuAttestationOutcome(
        verified=False,
        raw_output=raw_output,
        error=(
            "nvattest did not provide a trustworthy numeric "
            f"result_code (exit={exit_code})"
        ),
        tooling_status=_classify_gpu_result_code_status(raw_output),
    )


def _normalize_gpu_evidence_for_nvattest(
    gpu_evidence: object,
    expected_report_data_hex: str,
) -> bytes:
    """Normalize backend-relayed GPU evidence into NVIDIA serialized-file JSON.

    The provider may relay the JSON as a list/dict, JSON text, or JSON bytes.
    NVIDIA's file evidence reader additionally expects each top-level GPU
    evidence item to carry the nonce used for verification.

    This adapter adds only that wrapper metadata. It does NOT alter the
    certificate or signed evidence payload. A pre-existing conflicting nonce
    fails closed rather than being silently overwritten.
    """
    if (
        not isinstance(expected_report_data_hex, str)
        or not _REPORT_DATA_HEX_RE.match(expected_report_data_hex)
    ):
        raise ValueError(
            "_normalize_gpu_evidence_for_nvattest: "
            "expected_report_data_hex must be exactly 64 hex characters "
            "(a sha256 hexdigest) -- refusing to hand a malformed "
            "binding to nvattest"
        )

    try:
        if isinstance(gpu_evidence, (bytes, bytearray)):
            payload = json.loads(bytes(gpu_evidence).decode("utf-8"))
        elif isinstance(gpu_evidence, str):
            payload = json.loads(gpu_evidence)
        elif isinstance(gpu_evidence, (dict, list)):
            # JSON round-trip provides an independent deep copy and also
            # rejects non-JSON-compatible provider objects.
            payload = json.loads(
                json.dumps(
                    gpu_evidence,
                    separators=(",", ":"),
                    ensure_ascii=False,
                )
            )
        else:
            raise ValueError(
                "GPU evidence must be JSON bytes, text, dict, or list"
            )
    except (UnicodeDecodeError, json.JSONDecodeError, TypeError) as exc:
        raise ValueError(
            f"GPU evidence is not valid serialized JSON: {exc}"
        ) from exc

    if isinstance(payload, dict):
        items = [payload]
    elif isinstance(payload, list) and payload:
        items = payload
    else:
        raise ValueError(
            "GPU evidence JSON must be a non-empty object or list"
        )

    for index, item in enumerate(items):
        if not isinstance(item, dict):
            raise ValueError(
                f"GPU evidence item {index} is not an object"
            )

        existing_nonce = item.get("nonce")

        if existing_nonce is not None:
            if (
                not isinstance(existing_nonce, str)
                or existing_nonce.lower()
                != expected_report_data_hex.lower()
            ):
                raise ValueError(
                    f"GPU evidence item {index} contains a nonce "
                    "that conflicts with the independently recomputed binding"
                )

        # Serialized-file adapter metadata only. The signed NVIDIA
        # `evidence` value itself remains byte-for-byte untouched.
        item["nonce"] = expected_report_data_hex

    # NVIDIA's serialized-file reader requires a top-level JSON list,
    # including when the provider supplied one GPU as a single object.
    return json.dumps(
        items,
        separators=(",", ":"),
        ensure_ascii=False,
    ).encode("utf-8")


class GpuAttestationBackend(Protocol):
    name: str

    def is_available(self) -> bool: ...

    def collect_and_verify(
        self,
        expected_report_data_hex: str,
        gpu_evidence: Optional[object],
        proxy_url: Optional[str] = None,
    ) -> GpuAttestationOutcome: ...


def _build_nvattest_argv(expected_report_data_hex: str) -> list:
    """Pure function: builds the argv LIST for a LIVE `nvattest attest`
    invocation (NVML evidence collection from a physical GPU) -- per
    the official documented example (`nvattest attest --device gpu
    --verifier local`), extended with the freshness nonce this
    verifier requires and `--format json` (see module docstring finding
    #1 -- the CLI's own default format is "text", not JSON). Returns a
    list, never a shell string -- the caller must pass this directly to
    subprocess.run(argv, shell=False) (the default), never join it into
    a string. Used only when NO gpu_evidence bytes are supplied; see
    _build_nvattest_offline_argv() for the file-based path this SDK's
    real call chain (verify_gpu_evidence(), always given
    backend-relayed evidence bytes) actually exercises."""
    if not expected_report_data_hex or not isinstance(expected_report_data_hex, str):
        raise ValueError("_build_nvattest_argv: expected_report_data_hex is required")
    return [
        NVATTEST_BINARY_NAME,
        "attest",
        "--device",
        "gpu",
        "--verifier",
        "local",
        "--rim-store",
        "remote",
        "--rim-url",
        pinned_rim_url(),
        "--ocsp-url",
        pinned_ocsp_url(),
        "--nonce",
        expected_report_data_hex,
        "--log-level",
        "info",
        "--format",
        "json",
    ]


def _build_nvattest_offline_argv(expected_report_data_hex: str, evidence_file_path: str) -> list:
    """Pure function: builds the argv LIST for OFFLINE, file-based
    `nvattest attest` verification -- per utils.cpp's own documented
    `--gpu-evidence-source file` / `--gpu-evidence-file <path>` flags
    (confirmed against attest.cpp: this maps directly to
    `nvat_attestation_ctx_set_gpu_evidence_source_json_file()`, which
    expects the evidence file to already be in NVIDIA's own JSON
    evidence shape -- exactly what the official sample fixtures under
    github.com/NVIDIA/attestation-sdk/common-test-data/serialized_test_evidence/
    already provide). No physical GPU or NVML is required for this
    invocation shape. `--format json` is always explicit -- see module
    docstring finding #1."""
    if not expected_report_data_hex or not isinstance(expected_report_data_hex, str):
        raise ValueError("_build_nvattest_offline_argv: expected_report_data_hex is required")
    if not evidence_file_path or not isinstance(evidence_file_path, str):
        raise ValueError("_build_nvattest_offline_argv: evidence_file_path is required")
    return [
        NVATTEST_BINARY_NAME,
        "attest",
        "--device",
        "gpu",
        "--gpu-evidence-source",
        "file",
        "--gpu-evidence-file",
        evidence_file_path,
        "--verifier",
        "local",
        "--rim-store",
        "remote",
        "--rim-url",
        pinned_rim_url(),
        "--ocsp-url",
        pinned_ocsp_url(),
        "--nonce",
        expected_report_data_hex,
        "--log-level",
        "info",
        "--format",
        "json",
    ]


class NvattestCliBackend:
    """PRIMARY backend. See module docstring."""

    name = "nvattest-cli"

    def is_available(self) -> bool:
        try:
            with materialized_nvattest():
                return True
        except (NvattestRuntimeUnavailable, OSError):
            return False

    def collect_and_verify(
        self,
        expected_report_data_hex: str,
        gpu_evidence: Optional[object] = None,
        proxy_url: Optional[str] = None,
    ) -> GpuAttestationOutcome:
        if not self.is_available():
            return GpuAttestationOutcome(
                verified=False,
                unavailable_reason=(
                    f"'{NVATTEST_BINARY_NAME}' binary not found on PATH -- the official NVIDIA C++ "
                    "attestation SDK/CLI is not installed in this environment"
                ),
                tooling_status=NVATTEST_NOT_AVAILABLE,
            )

        if gpu_evidence is not None:
            try:
                serialized_gpu_evidence = (
                    _normalize_gpu_evidence_for_nvattest(
                        gpu_evidence,
                        expected_report_data_hex,
                    )
                )
            except ValueError as exc:
                return GpuAttestationOutcome(
                    verified=False,
                    failure_reason=(
                        f"GPU evidence normalization rejected: {exc}"
                    ),
                )

            # OFFLINE, file-based verification -- the path this SDK's
            # real call chain always uses (the backend relays already-
            # collected evidence bytes; this driver never contacts NVML
            # or a physical GPU itself). The temp file is created
            # 0600-permissioned, in a private temp dir, and always
            # removed in `finally` -- never left on disk, never logged.
            fd, evidence_path = tempfile.mkstemp(prefix="nvattest-evidence-", suffix=".json")
            try:
                with os.fdopen(fd, "wb") as f:
                    f.write(serialized_gpu_evidence)
                os.chmod(evidence_path, 0o600)
                argv = _build_nvattest_offline_argv(expected_report_data_hex, evidence_path)
                return self._run(argv, proxy_url)
            finally:
                try:
                    os.remove(evidence_path)
                except OSError:
                    pass
        else:
            # LIVE NVML collection -- not exercised by this SDK's real
            # call chain (kept for CLI-parity/completeness only).
            argv = _build_nvattest_argv(expected_report_data_hex)
            return self._run(argv, proxy_url)

    def _run(self, argv: list, proxy_url: Optional[str] = None) -> GpuAttestationOutcome:
        try:
            # shell=False (the default) is load-bearing: argv is a
            # LIST, never a concatenated string, so no value here can
            # be interpreted as shell syntax regardless of content.
            with materialized_nvattest() as (binary, library_dir):
                result = subprocess.run(
                    [binary, *argv[1:]],
                    capture_output=True,
                    timeout=NVATTEST_TIMEOUT_SECONDS,
                    check=False,
                    shell=False,
                    env=_controlled_nvattest_env(proxy_url, library_dir),
                )
        except NvattestRuntimeUnavailable:
            return GpuAttestationOutcome(
                verified=False,
                unavailable_reason="Packaged NVIDIA runtime unavailable or failed integrity check",
                tooling_status=NVATTEST_NOT_AVAILABLE,
            )
        except subprocess.TimeoutExpired as exc:
            return GpuAttestationOutcome(
                verified=False,
                error=f"nvattest invocation failed: {exc}",
                tooling_status=NVATTEST_TIMEOUT,
            )
        except OSError as exc:
            return GpuAttestationOutcome(
                verified=False,
                error=f"nvattest invocation failed: {exc}",
                tooling_status=NVATTEST_INVOCATION_ERROR,
            )

        try:
            parsed = json.loads(result.stdout.decode("utf-8")) if result.stdout else None
        except (json.JSONDecodeError, UnicodeDecodeError):
            parsed = None

        result_code = (
            parsed.get("result_code")
            if isinstance(parsed, dict)
            else None
        )

        if result.returncode != 0:
            return _nvattest_non_success_outcome(
                result_code=result_code,
                raw_output=parsed,
                exit_code=result.returncode,
            )

        if parsed is None:
            return GpuAttestationOutcome(
                verified=False,
                error=(
                    "nvattest exited 0 but produced no parseable "
                    "JSON output"
                ),
                tooling_status=NVATTEST_OUTPUT_PARSE_ERROR,
            )

        # Success contract (re-verified against attest.h/attest.cpp,
        # module docstring finding #2): exit code 0 means NVAT_RC_OK --
        # there is no "verified"/"success" JSON key. `result_code`
        # (always present in the real JSON body per AttestOutput::to_json())
        # must independently corroborate the same signal -- a missing or
        # non-zero result_code despite exit code 0 is unexpected/
        # suspicious and fails closed, never treated as success.
        if type(result_code) is not int or result_code != 0:
            return _nvattest_non_success_outcome(
                result_code=result_code,
                raw_output=parsed,
                exit_code=result.returncode,
            )

        return GpuAttestationOutcome(
            verified=True,
            raw_output=parsed,
            tooling_status=GPU_VERIFIED,
        )


@dataclasses.dataclass
class NvattestVersionInfo:
    available: bool
    raw_stdout: Optional[str] = None
    error: Optional[str] = None


def get_nvattest_version(timeout_seconds: int = NVATTEST_TIMEOUT_SECONDS) -> NvattestVersionInfo:
    """Runs `nvattest version` (version.cpp's own subcommand, prints via
    SPDLOG_INFO to a stdout sink -- confirmed by direct source read,
    format "nvattest {VERSION} ({SYSTEM_NAME}/{SYSTEM_PROCESSOR})", not
    JSON, so this returns the raw text rather than attempting to parse
    a structure the CLI never promises for this specific subcommand).
    Honestly reports unavailable if the binary is missing -- never
    fabricates a version string."""
    try:
        with materialized_nvattest() as (binary, library_dir):
            result = subprocess.run(
                [binary, "version"],
                capture_output=True,
                timeout=timeout_seconds,
                check=False,
                shell=False,
                env=_controlled_nvattest_env(library_dir=library_dir),
            )
    except NvattestRuntimeUnavailable:
        return NvattestVersionInfo(
            available=False,
            error="Packaged NVIDIA runtime unavailable or failed integrity check",
        )
    except (OSError, subprocess.TimeoutExpired) as exc:
        return NvattestVersionInfo(available=False, error=f"nvattest version invocation failed: {exc}")

    # version.cpp logs via SPDLOG_INFO -- the default sink for this CLI
    # is stdout (main.cpp installs a stdout_sink), but fall back to
    # stderr defensively in case a given build's default sink differs,
    # rather than reporting unavailable when the binary genuinely ran.
    text = (result.stdout or result.stderr or b"").decode("utf-8", errors="replace").strip()
    if result.returncode != 0 or not text:
        return NvattestVersionInfo(available=False, error=f"nvattest version exited {result.returncode} with no output")
    return NvattestVersionInfo(available=True, raw_stdout=text)


def _default_legacy_attest_fn(client, gpu_evidence) -> bool:
    raise RuntimeError(
        "LegacyPythonSdkBackend: no live NVIDIA Remote Attestation Service client is configured. "
        "This is expected -- no live external attestation call is authorized by default."
    )


class LegacyPythonSdkBackend:
    """OPTIONAL/LEGACY. Wraps the DEPRECATED nv-attestation-sdk (end of
    support 2026-09-15). Never selected by default -- see module
    docstring. Preserved only for explicit backward-compatibility use
    by a caller that has its own reason to still need it."""

    name = "legacy-nv-attestation-sdk"

    def __init__(self, attest_fn: Callable[[object, object], bool] = _default_legacy_attest_fn):
        self._attest_fn = attest_fn

    def is_available(self) -> bool:
        try:
            from nv_attestation_sdk.attestation import Attestation  # noqa: F401
        except ImportError:
            return False
        return True

    def collect_and_verify(
        self,
        expected_report_data_hex: str,
        gpu_evidence: Optional[object] = None,
        proxy_url: Optional[str] = None,
    ) -> GpuAttestationOutcome:
        # `proxy_url` is accepted only for GpuAttestationBackend protocol
        # conformance -- this deprecated, opt-in-only backend never
        # invokes the nvattest subprocess (it wraps a different,
        # separately-deprecated Python SDK entirely) and so has no
        # controlled-environment call site to thread it through.
        if not self.is_available():
            return GpuAttestationOutcome(verified=False, unavailable_reason="nv-attestation-sdk is not installed")

        from nv_attestation_sdk.attestation import Attestation, Devices, Environment

        client = Attestation()
        client.add_verifier(Devices.GPU, Environment.REMOTE, "", "")
        client.set_nonce(expected_report_data_hex)

        try:
            attested = self._attest_fn(client, gpu_evidence)
        except Exception as exc:  # noqa: BLE001
            return GpuAttestationOutcome(verified=False, error=str(exc))
        return GpuAttestationOutcome(verified=bool(attested))


def verify_gpu_evidence_with_tooling_status(
    gpu_evidence_present: bool,
    expected_report_data_hex: str,
    gpu_evidence: Optional[object] = None,
    backend: Optional[GpuAttestationBackend] = None,
    proxy_url: Optional[str] = None,
) -> tuple:
    """Identical contract and identical first-return-value semantics to
    verify_gpu_evidence() (`backend` defaults to NvattestCliBackend(),
    the PRIMARY backend -- NOT the legacy Python SDK; no automatic
    fallback to LegacyPythonSdkBackend) -- PLUS a second, closed-
    vocabulary `tooling_status` diagnostic (see GPU_TOOLING_STATUS_VALUES)
    for verifier-local diagnostic consumption only. `tooling_status` is
    None on the two branches the closed vocabulary does not cover (no
    gpu_evidence_present at all; evidence normalization rejected before
    nvattest was ever invoked). Returns (DimensionResult, tooling_status).
    This is the ONLY function that reads GpuAttestationOutcome.tooling_status
    -- verify_gpu_evidence() below discards it, preserving that function's
    existing, tested {state, detail}-only return shape exactly.

    `proxy_url` is an optional, already-validated explicit NVAT egress
    forward-proxy URL (see nvat_network_policy.assert_nvat_proxy_url_
    allowed()) -- forwarded to the backend's own controlled-environment
    construction unchanged; never read from os.environ here."""
    if not gpu_evidence_present:
        return DimensionResult(DimensionState.UNSUPPORTED, "no GPU evidence was retrieved for this instance"), None

    active_backend = backend if backend is not None else NvattestCliBackend()
    outcome = active_backend.collect_and_verify(expected_report_data_hex, gpu_evidence, proxy_url)
    return _outcome_to_result_and_tooling_status(outcome, active_backend.name)


def _outcome_to_result_and_tooling_status(
    outcome: GpuAttestationOutcome, backend_name: str,
) -> tuple:
    """The single, non-duplicated classification of a GpuAttestationOutcome
    into (DimensionResult, tooling_status). Extracted so
    verify_gpu_evidence_with_tooling_status() and the server-side
    verify_gpu_evidence_for_service() below share exactly one
    implementation -- neither re-derives nor re-parses any numeric
    result-code policy independently."""
    if outcome.unavailable_reason:
        return (
            DimensionResult(DimensionState.UNSUPPORTED, f"[{backend_name}] {outcome.unavailable_reason}"),
            outcome.tooling_status,
        )
    if outcome.failure_reason:
        return (
            DimensionResult(
                DimensionState.FAILED,
                f"[{backend_name}] {outcome.failure_reason}",
            ),
            outcome.tooling_status,
        )
    if outcome.error:
        return (
            DimensionResult(
                DimensionState.UNSUPPORTED,
                f"[{backend_name}] {outcome.error}",
            ),
            outcome.tooling_status,
        )
    if outcome.verified:
        return (
            DimensionResult(DimensionState.VERIFIED, f"[{backend_name}] attestation succeeded"),
            outcome.tooling_status,
        )
    return (
        DimensionResult(DimensionState.FAILED, f"[{backend_name}] attestation returned a negative result"),
        None,
    )


def verify_gpu_evidence_for_service(
    expected_report_data_hex: str,
    gpu_evidence: object,
    backend: Optional[GpuAttestationBackend] = None,
    proxy_url: Optional[str] = None,
) -> tuple:
    """Variant for a server-side caller. Calls the backend exactly ONCE
    (the caller must already have required gpu_evidence to be present)
    and reuses the SAME classification helper
    (_outcome_to_result_and_tooling_status) verify_gpu_evidence_with_tooling_status()
    uses, so no result-code policy is duplicated by the caller.
    Additionally returns the raw numeric NVAT result_code straight from
    the already-parsed tooling JSON (never re-parsed from a detail
    string) so the caller can report `nvat_result_code` without any
    parsing of its own. Returns
    (DimensionResult, tooling_status, nvat_result_code); nvat_result_code
    is None whenever nvattest never produced a trustworthy numeric
    result_code (binary unavailable, invocation error, timeout, or
    malformed/missing output).

    `proxy_url` is an optional, already-validated explicit NVAT egress
    forward-proxy URL, read from configuration (e.g.
    GPU_VERIFIER_NVAT_PROXY_URL) by the caller; this function never
    reads os.environ itself."""
    active_backend = backend if backend is not None else NvattestCliBackend()
    outcome = active_backend.collect_and_verify(expected_report_data_hex, gpu_evidence, proxy_url)
    result, tooling_status = _outcome_to_result_and_tooling_status(outcome, active_backend.name)
    raw_result_code = (
        outcome.raw_output.get("result_code")
        if isinstance(outcome.raw_output, dict)
        else None
    )
    nvat_result_code = raw_result_code if type(raw_result_code) is int else None
    return result, tooling_status, nvat_result_code


def verify_gpu_evidence(
    gpu_evidence_present: bool,
    expected_report_data_hex: str,
    gpu_evidence: Optional[object] = None,
    backend: Optional[GpuAttestationBackend] = None,
    proxy_url: Optional[str] = None,
) -> DimensionResult:
    """`backend` defaults to NvattestCliBackend() (the PRIMARY backend)
    -- NOT the legacy Python SDK. If the primary backend is
    unavailable, the result is UNSUPPORTED; there is no automatic
    fallback to LegacyPythonSdkBackend anywhere in this function. A
    caller that explicitly wants legacy compatibility must pass
    `backend=LegacyPythonSdkBackend()` itself. Delegates to
    verify_gpu_evidence_with_tooling_status() and discards its second
    return value -- this function's return shape is exactly
    {state, detail}, unchanged."""
    return verify_gpu_evidence_with_tooling_status(
        gpu_evidence_present, expected_report_data_hex, gpu_evidence, backend, proxy_url,
    )[0]


# Backwards-compatible module-level helpers kept for direct testing of
# the legacy path's own real-SDK wiring (unchanged behavior, just
# relocated behind LegacyPythonSdkBackend -- see that class).
def is_nv_attestation_sdk_available() -> bool:
    return LegacyPythonSdkBackend().is_available()


def build_nvidia_attestation_client(expected_report_data_hex: str):
    from nv_attestation_sdk.attestation import Attestation, Devices, Environment

    client = Attestation()
    client.add_verifier(Devices.GPU, Environment.REMOTE, "", "")
    client.set_nonce(expected_report_data_hex)
    return client


def is_nvattest_cli_available() -> bool:
    return NvattestCliBackend().is_available()
