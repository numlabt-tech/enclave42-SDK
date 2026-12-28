#!/usr/bin/env python3
"""ENCLAVE42 -- Security Receipt V1 canonical serialization.

Implemented INDEPENDENTLY from the Enclave42 gateway's (Node.js)
canonicalization -- same contract, deliberately a separate
implementation (not a port/transliteration) so the two act as genuine
cross-checks of each other, not a single implementation copied twice.
The contract is restated here so this module is self-contained and
auditable on its own.

CANONICAL VALUE DOMAIN (V1) -- exactly four kinds:
  - plain dict (str keys -> canonical values; no lists, no None)
  - str (any valid Unicode text)
  - non-negative int (0 <= n <= MAX_CANONICAL_INTEGER)
  - bool

KEY ORDERING: object keys are sorted by their own UTF-8 BYTE sequence
(Python's native `str.encode("utf-8")` + tuple/bytes comparison is
already exactly this -- no special handling needed on this side, unlike
JS, which must explicitly re-encode before sorting since its native
string comparison is UTF-16-code-unit-based).

STRING ESCAPING: only `"`, `\\`, and C0 control characters
(U+0000-U+001F) are ever escaped (using the six short forms \\b \\f \\n
\\r \\t \\" \\\\ where one exists, else \\u00XX) -- every other
codepoint, including every non-ASCII character, is emitted as its
literal UTF-8 bytes. This module NEVER calls `json.dumps()` for this --
that stdlib default (`ensure_ascii=True`) would \\u-escape all non-ASCII
text, silently disagreeing with the Node side.

DOMAIN SEPARATION / SIGNING INPUT:
    SIGNING_INPUT = DOMAIN_SEPARATOR_BYTES + b"\\x00" + CANONICAL_PAYLOAD_BYTES

HASH: "sha256:" + lowercase hex of SHA-256(CANONICAL_PAYLOAD_BYTES) --
over the canonical payload bytes only, never the signing input, never
recursively over "integrity".

SIGNATURE ENCODING: base64url, no padding.
"""

from __future__ import annotations

import base64
import hashlib

DOMAIN_SEPARATOR = "ENCLAVE42-SECURITY-RECEIPT-V1"
MAX_CANONICAL_INTEGER = 10_000_000_000


class CanonicalizationError(ValueError):
    pass


def _escape_canonical_string(value: str) -> str:
    out = ['"']
    for ch in value:
        cp = ord(ch)
        if ch == '"':
            out.append('\\"')
        elif ch == "\\":
            out.append("\\\\")
        elif cp == 0x08:
            out.append("\\b")
        elif cp == 0x0C:
            out.append("\\f")
        elif cp == 0x0A:
            out.append("\\n")
        elif cp == 0x0D:
            out.append("\\r")
        elif cp == 0x09:
            out.append("\\t")
        elif cp < 0x20:
            out.append("\\u%04x" % cp)
        else:
            out.append(ch)  # literal UTF-8 bytes, including every non-ASCII codepoint.
    out.append('"')
    return "".join(out)


def canonicalize_value(value) -> str:
    """Recursively serializes `value` into its canonical text form.
    Matches the gateway's canonicalization exactly, field-for-field, as
    an independent implementation."""
    if isinstance(value, bool):
        return "true" if value else "false"
    if isinstance(value, str):
        return _escape_canonical_string(value)
    if isinstance(value, int):
        if value < 0:
            raise CanonicalizationError("Security Receipt canonical domain forbids negative numbers.")
        if value > MAX_CANONICAL_INTEGER:
            raise CanonicalizationError(f"Security Receipt canonical domain forbids integers above {MAX_CANONICAL_INTEGER}.")
        return str(value)
    if isinstance(value, float):
        raise CanonicalizationError("Security Receipt canonical domain forbids floating-point numbers (monetary amounts must be decimal strings).")
    if value is None:
        raise CanonicalizationError("Security Receipt canonical domain forbids null -- omit the field instead.")
    if isinstance(value, (list, tuple)):
        raise CanonicalizationError("Security Receipt canonical domain forbids arrays.")
    if isinstance(value, dict):
        keys = sorted(value.keys(), key=lambda k: k.encode("utf-8"))
        entries = [f"{_escape_canonical_string(k)}:{canonicalize_value(value[k])}" for k in keys]
        return "{" + ",".join(entries) + "}"
    raise CanonicalizationError(f"Security Receipt canonical domain forbids values of type {type(value).__name__}.")


def canonical_payload_bytes(value) -> bytes:
    return canonicalize_value(value).encode("utf-8")


def compute_payload_hash(canonical_bytes: bytes) -> str:
    return "sha256:" + hashlib.sha256(canonical_bytes).hexdigest()


def build_signing_input(canonical_bytes: bytes) -> bytes:
    return DOMAIN_SEPARATOR.encode("ascii") + b"\x00" + canonical_bytes


def b64url_encode_nopad(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")


def b64url_decode_nopad(text: str) -> bytes:
    padding = "=" * (-len(text) % 4)
    return base64.urlsafe_b64decode(text + padding)
