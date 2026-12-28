"""Client-side attestation freshness challenge generation.

Generation MUST happen client-side, using a cryptographically secure
source -- `secrets`, never `random`. The client remembers which
challenge it generated (the caller is responsible for holding onto the
returned AttestationChallenge and passing it to verification); a
server-echoed nonce is never trusted as proof of freshness by itself
-- see providers/backend_01/report_data_binding.py and tdx_verifier.py for
where that distinction actually matters.
"""

from __future__ import annotations

import re
import secrets
import time

from .types import AttestationChallenge

DEFAULT_CHALLENGE_BYTE_LENGTH = 32  # 64 hex chars -- matches the backend's
# own documented nonce length, but this generator itself has no
# backend-specific knowledge; a future
# provider requiring a different length can pass byte_length explicitly.

_HEX_RE = re.compile(r"^[0-9a-fA-F]+$")


def generate_attestation_challenge(byte_length: int = DEFAULT_CHALLENGE_BYTE_LENGTH) -> AttestationChallenge:
    if not isinstance(byte_length, int) or byte_length < 16:
        raise ValueError("generate_attestation_challenge: byte_length must be an int >= 16")
    raw = secrets.token_bytes(byte_length)
    return AttestationChallenge(
        nonce_hex=raw.hex(),
        byte_length=byte_length,
        created_at=time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
    )


def assert_valid_challenge(challenge: AttestationChallenge, expected_byte_length: int | None = None) -> AttestationChallenge:
    """Validates a challenge BEFORE it is ever sent anywhere or used in
    a security computation -- malformed input is rejected locally."""
    if challenge is None or not isinstance(challenge.nonce_hex, str):
        raise ValueError("assert_valid_challenge: challenge.nonce_hex must be a string")
    if not _HEX_RE.match(challenge.nonce_hex):
        raise ValueError("assert_valid_challenge: nonce_hex must be lowercase/uppercase hex only")
    if len(challenge.nonce_hex) % 2 != 0:
        raise ValueError("assert_valid_challenge: nonce_hex must have an even length")
    actual_byte_length = len(challenge.nonce_hex) // 2
    if challenge.byte_length != actual_byte_length:
        raise ValueError("assert_valid_challenge: byte_length does not match nonce_hex's actual length")
    if expected_byte_length is not None and actual_byte_length != expected_byte_length:
        raise ValueError(
            f"assert_valid_challenge: expected a {expected_byte_length}-byte challenge, got {actual_byte_length}"
        )
    return challenge
