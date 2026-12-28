"""The strict, NVIDIA-specific egress destination policy for
the client-side NVAT/nvattest GPU attestation verifier.

Scope boundary (see module docstring of gpu_verifier.py for the wider
architecture): this file is deliberately NVIDIA-specific and lives under
providers/backend_01/, never under core/ -- the provider-neutral canary policy
(core/policy.py, providers/backend_01/canary_policy.py) must never know an
NVIDIA hostname exists. This module is the single source of truth for
which NVIDIA network destinations the local verifier is allowed to reach,
derived directly from the real NVAT 1.2.2 CLI source
(nv-attestation-cli/src/utils.cpp, nv-attestation-cli/src/attest.cpp,
nv-attestation-sdk-cpp/include/nv_attestation/gpu/verify.h):

  - RIM retrieval (--rim-store remote, the default): rim.attestation.nvidia.com
  - OCSP certificate revocation checking: ocsp.ndis.nvidia.com -- used for
    BOTH the GPU attestation report's own on-die certificate chain AND
    (when reached) each RIM document's signing certificate chain when
    --verify-rim-cert-chain is true (the default). Empirically confirmed
    to run BEFORE the RIM fetch in practice: a
    live, network-instrumented run against a genuine NVIDIA sample
    fixture showed 3 real OCSP requests completing before the single RIM
    request was even attempted.
  - NRAS (nras.attestation.nvidia.com) is NEVER contacted in `--verifier
    local` mode -- confirmed TWO ways: structurally
    (gpu/verify.h's LocalGpuVerifier class holds only
    m_rim_store/m_ocsp_http_client members; NvRemoteGpuVerifier, the only
    class holding an NRAS-reaching HTTP client, is a separate class only
    instantiated when NVAT_VERIFY_REMOTE is selected) AND empirically (a
    live DNS+TCP capture during a full-network run recorded queries for
    exactly two hostnames -- ocsp.ndis.nvidia.com and
    rim.attestation.nvidia.com -- and zero for nras.attestation.nvidia.com).
    This module therefore never allow-lists nras.attestation.nvidia.com.

Every destination this module allows is HTTPS, port 443, exact hostname
match only -- no wildcard, no IP literal, no localhost/private address,
no destination sourced from an arbitrary environment variable at call
time. Redirect targets are a non-issue by construction, not merely by
policy: a direct source read of nv-attestation-sdk-cpp/src/nv_http.cpp
(every curl_easy_setopt call enumerated) found no
CURLOPT_FOLLOWLOCATION call anywhere -- libcurl's default behavior
(never follow a 3xx redirect unless that option is explicitly set)
is left untouched, so a compromised or malicious RIM/OCSP server
returning a redirect cannot cause this client to fetch a second,
unapproved destination; the redirect response is simply returned
as-is and handled (or rejected) as ordinary response data. What this
module itself guarantees is narrower and fully enforceable in-process:
the CLI is never invoked with a --rim-url/--ocsp-url/--nras-url/
--service-key value this module did not itself select.
"""

from __future__ import annotations

import dataclasses
import ipaddress
from typing import Optional
from urllib.parse import urlparse

ALLOWED_RIM_HOST = "rim.attestation.nvidia.com"
ALLOWED_OCSP_HOST = "ocsp.ndis.nvidia.com"

# NRAS is deliberately absent -- see module docstring. Never add it here
# to support `--verifier local`; a caller that genuinely needs remote
# verification must go through a separate, explicitly-named policy, not
# this one.
ALLOWED_NVAT_HOSTS = frozenset({ALLOWED_RIM_HOST, ALLOWED_OCSP_HOST})

ALLOWED_SCHEME = "https"
ALLOWED_PORT = 443

RIM_URL = f"{ALLOWED_SCHEME}://{ALLOWED_RIM_HOST}"
OCSP_URL = f"{ALLOWED_SCHEME}://{ALLOWED_OCSP_HOST}"


@dataclasses.dataclass(frozen=True)
class DestinationPolicyResult:
    allowed: bool
    reason: str


def _is_ip_literal(hostname: str) -> bool:
    try:
        ipaddress.ip_address(hostname)
        return True
    except ValueError:
        return False


def _is_private_or_loopback(hostname: str) -> bool:
    try:
        addr = ipaddress.ip_address(hostname)
    except ValueError:
        return hostname in ("localhost",)
    return addr.is_private or addr.is_loopback or addr.is_link_local or addr.is_reserved


def validate_nvat_destination(url: str) -> DestinationPolicyResult:
    """Validates a single destination URL against the strict NVAT egress
    policy. Pure function, no network access. Used to gate every URL this
    SDK ever configures nvattest to use -- never to validate a live
    redirect target (see module docstring)."""
    if not url or not isinstance(url, str):
        return DestinationPolicyResult(False, "empty or non-string URL")

    parsed = urlparse(url)

    if parsed.scheme != ALLOWED_SCHEME:
        return DestinationPolicyResult(False, f"scheme {parsed.scheme!r} is not https")

    hostname = parsed.hostname
    if not hostname:
        return DestinationPolicyResult(False, "URL has no hostname")

    if _is_ip_literal(hostname):
        return DestinationPolicyResult(False, f"IP literal destinations are never allowed: {hostname}")

    if _is_private_or_loopback(hostname):
        return DestinationPolicyResult(False, f"localhost/private destinations are never allowed: {hostname}")

    port = parsed.port if parsed.port is not None else ALLOWED_PORT
    if port != ALLOWED_PORT:
        return DestinationPolicyResult(False, f"port {port} is not {ALLOWED_PORT}")

    if hostname not in ALLOWED_NVAT_HOSTS:
        return DestinationPolicyResult(False, f"hostname {hostname!r} is not on the NVAT destination allow-list")

    return DestinationPolicyResult(True, f"{hostname} is an approved NVAT destination")


def assert_nvat_destination_allowed(url: str) -> None:
    """Raises ValueError if `url` is not an approved NVAT destination.
    Called before this SDK ever passes a URL to the nvattest CLI -- fails
    closed, never silently substitutes a different destination."""
    result = validate_nvat_destination(url)
    if not result.allowed:
        raise ValueError(f"nvat_network_policy: rejected destination {url!r}: {result.reason}")


def pinned_rim_url() -> str:
    assert_nvat_destination_allowed(RIM_URL)
    return RIM_URL


def pinned_ocsp_url() -> str:
    assert_nvat_destination_allowed(OCSP_URL)
    return OCSP_URL


# ---------------------------------------------------------------------------
# NVAT egress forward-proxy URL policy. A separate policy from
# validate_nvat_destination() above: this validates the OPTIONAL, explicit
# GPU_VERIFIER_NVAT_PROXY_URL configuration value of a server-side caller
# itself (an `http://` forward-proxy address the verifier is allowed
# to route RIM/OCSP traffic through), never a live RIM/OCSP destination.
#
# Reason codes are a small, closed, sanitized vocabulary -- NEVER the raw
# configured value or any substring of it. A malformed proxy URL may itself
# carry accidental credentials (e.g. `http://user:password@host:3128`);
# reproducing it in an error message, log line, or raised exception would
# leak that value through exactly the channel meant to reject it.
_PROXY_REASON_ABSENT = "PROXY_URL_ABSENT"
_PROXY_REASON_INVALID_TYPE = "PROXY_URL_INVALID_TYPE"
_PROXY_REASON_EMPTY = "PROXY_URL_EMPTY"
_PROXY_REASON_MALFORMED = "PROXY_URL_MALFORMED"
_PROXY_REASON_INVALID_SCHEME = "PROXY_URL_INVALID_SCHEME"
_PROXY_REASON_CONTAINS_USERINFO = "PROXY_URL_CONTAINS_USERINFO"
_PROXY_REASON_MISSING_HOSTNAME = "PROXY_URL_MISSING_HOSTNAME"
_PROXY_REASON_MISSING_PORT = "PROXY_URL_MISSING_PORT"
_PROXY_REASON_CONTAINS_QUERY = "PROXY_URL_CONTAINS_QUERY"
_PROXY_REASON_CONTAINS_FRAGMENT = "PROXY_URL_CONTAINS_FRAGMENT"
_PROXY_REASON_INVALID_PATH = "PROXY_URL_INVALID_PATH"
_PROXY_REASON_IP_LITERAL_HOST = "PROXY_URL_IP_LITERAL_HOST"
_PROXY_REASON_LOCALHOST_HOST = "PROXY_URL_LOCALHOST_HOST"
_PROXY_REASON_TARGETS_NVAT_DESTINATION = "PROXY_URL_TARGETS_NVAT_DESTINATION"
_PROXY_REASON_VALID = "PROXY_URL_VALID"


@dataclasses.dataclass(frozen=True)
class ProxyUrlPolicyResult:
    # `absent` is True ONLY when the caller passed `None` -- proxy support
    # was not requested at all, which is not an error. Every other
    # rejection (empty string, malformed URL, disallowed shape) is
    # `absent=False, allowed=False`: a value was clearly configured, and
    # it was rejected.
    absent: bool
    allowed: bool
    reason: str


def validate_nvat_proxy_url(value: object) -> ProxyUrlPolicyResult:
    """Validates an optional, explicit NVAT egress forward-proxy URL
    (GPU_VERIFIER_NVAT_PROXY_URL). Pure function, no network access.

    `None` is the only value treated as "proxy support not requested"
    (`absent=True`). A present value must be a non-empty string, scheme
    exactly `http`, no userinfo, explicit hostname, explicit port, no
    query, no fragment, path empty or exactly `/`, hostname not an IP
    literal, not `localhost`, and not one of this module's own
    ALLOWED_NVAT_HOSTS (a proxy address pointing at RIM/OCSP themselves
    cannot function as a forward proxy and is rejected as a
    misconfiguration rather than left to fail opaquely at connect time).
    """
    if value is None:
        return ProxyUrlPolicyResult(True, False, _PROXY_REASON_ABSENT)

    if not isinstance(value, str):
        return ProxyUrlPolicyResult(False, False, _PROXY_REASON_INVALID_TYPE)

    if not value:
        return ProxyUrlPolicyResult(False, False, _PROXY_REASON_EMPTY)

    try:
        parsed = urlparse(value)
        port = parsed.port
    except ValueError:
        return ProxyUrlPolicyResult(False, False, _PROXY_REASON_MALFORMED)

    if parsed.scheme != "http":
        return ProxyUrlPolicyResult(False, False, _PROXY_REASON_INVALID_SCHEME)

    if parsed.username is not None or parsed.password is not None:
        return ProxyUrlPolicyResult(False, False, _PROXY_REASON_CONTAINS_USERINFO)

    hostname = parsed.hostname
    if not hostname:
        return ProxyUrlPolicyResult(False, False, _PROXY_REASON_MISSING_HOSTNAME)

    if port is None:
        return ProxyUrlPolicyResult(False, False, _PROXY_REASON_MISSING_PORT)

    if parsed.query:
        return ProxyUrlPolicyResult(False, False, _PROXY_REASON_CONTAINS_QUERY)

    if parsed.fragment:
        return ProxyUrlPolicyResult(False, False, _PROXY_REASON_CONTAINS_FRAGMENT)

    if parsed.path not in ("", "/"):
        return ProxyUrlPolicyResult(False, False, _PROXY_REASON_INVALID_PATH)

    if _is_ip_literal(hostname):
        return ProxyUrlPolicyResult(False, False, _PROXY_REASON_IP_LITERAL_HOST)

    if hostname == "localhost":
        return ProxyUrlPolicyResult(False, False, _PROXY_REASON_LOCALHOST_HOST)

    if hostname in ALLOWED_NVAT_HOSTS:
        return ProxyUrlPolicyResult(False, False, _PROXY_REASON_TARGETS_NVAT_DESTINATION)

    return ProxyUrlPolicyResult(False, True, _PROXY_REASON_VALID)


def assert_nvat_proxy_url_allowed(value: object) -> Optional[str]:
    """Fails closed on a present-but-invalid proxy URL. Returns `None`
    when `value` is `None` (proxy support not requested -- not an
    error). Returns `value` unchanged when present and valid. The raised
    exception message NEVER includes the raw configured value -- only
    the closed, sanitized reason code from ProxyUrlPolicyResult -- so a
    caller may safely log/print this exception's text even when the
    rejected value itself carried accidental credentials."""
    result = validate_nvat_proxy_url(value)
    if result.absent:
        return None
    if not result.allowed:
        raise ValueError(
            f"nvat_network_policy: rejected NVAT proxy configuration: {result.reason}"
        )
    return value
