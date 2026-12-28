"""Client-side, INDEPENDENT recomputation of the underlying confidential backend report_data
public-key binding.

SOURCE: the backend's own published TEE-verification documentation,
whose Python example states:
    expected_report_data = hashlib.sha256((nonce + e2e_pubkey).encode()).hexdigest().lower()
  i.e. STRING concatenation of the nonce (hex TEXT) and e2e_pubkey
  (base64 TEXT) -- neither decoded to bytes -- UTF-8 encoded, SHA-256,
  lowercase hex.

WHY THIS DUPLICATES THE ENCLAVE42 GATEWAY'S OWN BINDING LOGIC RATHER
THAN TRUSTING IT: the gateway is a DIFFERENT trust boundary. The whole
point of client-side verification is that the CLIENT computes this
independently, using ONLY values the client itself controls (the
challenge it generated, the public_key_material it received) -- never
trusting the gateway's own precomputed `expected_binding_hex` /
`expectedBindingHex` field as sufficient proof by itself. That
gateway-computed value may still be surfaced to a caller as
diagnostic/reference metadata (see EvidenceBundle.expected_binding_hex),
but this module's `compute_expected_report_data()` is the value actually
used by tdx_verifier.py's comparison.
"""

from __future__ import annotations

import hashlib
import hmac
import re

_HEX_RE = re.compile(r"^[0-9a-fA-F]+$")


def compute_expected_report_data(nonce_hex: str, e2e_pubkey_base64: str) -> str:
    if not isinstance(nonce_hex, str) or not _HEX_RE.match(nonce_hex):
        raise ValueError("compute_expected_report_data: nonce_hex must be a hex string")
    if not isinstance(e2e_pubkey_base64, str) or len(e2e_pubkey_base64) == 0:
        raise ValueError("compute_expected_report_data: e2e_pubkey_base64 must be a non-empty string")

    # Deliberately NOT bytes.fromhex(nonce_hex) / base64.b64decode(e2e_pubkey_base64)
    # -- per the official formula, both stay as their TEXT representations.
    preimage = (nonce_hex + e2e_pubkey_base64).encode("utf-8")
    return hashlib.sha256(preimage).hexdigest().lower()


def report_data_matches(actual_report_data_hex: str, expected_report_data_hex: str) -> bool:
    """Constant-time comparison -- avoids a timing side-channel on a
    security-critical byte comparison, even though the values here are
    both public hex hashes rather than secrets (defense in depth, cheap
    to do correctly)."""
    if not isinstance(actual_report_data_hex, str) or not isinstance(expected_report_data_hex, str):
        return False
    # hmac.compare_digest requires equal-length arguments of the same
    # type; a length mismatch is simply "not equal", never an error.
    if len(actual_report_data_hex) != len(expected_report_data_hex):
        return False
    return hmac.compare_digest(actual_report_data_hex.lower(), expected_report_data_hex.lower())
