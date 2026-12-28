#!/usr/bin/env python3
"""ENCLAVE42 -- standalone, OFFLINE Security Receipt V1 verifier.

No network required. No Enclave42 API required. No database required.
Reads ONLY a receipt JSON (file or stdin) and a public key (raw base64url
string, or a public-key-manifest JSON via --manifest), reconstructs the
canonical bytes and domain-separated signing input INDEPENDENTLY of the
Node/Gateway side (see canonicalize.py's own header for why this is a
deliberately separate implementation, not a port), recomputes the SHA-256
payload hash, and verifies the Ed25519 signature. Produces a
deterministic PASS/FAIL on stdout and a matching process exit code (0 =
PASS, 1 = FAIL) -- suitable for scripting.

Uses only the already-pinned `cryptography` package (see
sdk/confidential/requirements-confidential-crypto.txt) -- no new
dependency.

VERIFICATION LEVELS:

  Level 1 (IMPLEMENTED here, by this file): schema shape (the required
  `receipt.attestation` block -- mandatory-VERIFIED product dimensions,
  provider-neutral informational dimensions, explicit session_ref ==
  execution.session_ref cross-check, public_key_fingerprint/
  evidence_digest SHAPE only) + Ed25519 signature verification over the
  domain-separated signing input. This proves the receipt content,
  attestation included, has not been altered since Enclave42 signed it.

  Evidence-manifest binding (NOT part of this file): cross-checking an
  Evidence Manifest V1 object against a receipt's attestation block
  field-for-field, recomputing its canonical digest against
  attestation.evidence_digest, and checking a preserved raw evidence
  envelope against the manifest's raw_evidence_envelope_hash. That
  proves a given raw evidence blob is the exact one a receipt's
  evidence_digest transitively committed to -- but it is still NOT
  hardware verification (below): it never inspects the TDX quote or
  GPU evidence CONTENT, only that hash values match what was declared.

  Level 2 (NOT implemented in this repository): independent
  re-verification of the RAW Intel TDX / NVIDIA GPU hardware evidence
  extracted from a preserved raw evidence envelope. The byte contract
  for WHAT gets hashed is the entire raw envelope, before JSON parsing,
  for both TDX and GPU evidence alike.

  No TDX/GPU evidence bytes are independently re-verified by any code
  in this repository; a valid Level-1 result is not hardware
  verification.

  Gateway minting trust model: a Security Receipt must never be minted
  by trusting a client-supplied VerificationResult as authoritative.
  A Level-1 PASS proves only that Enclave42 signed this exact content.

Usage:
    python3 verify_receipt.py --receipt receipt.json --public-key <base64url>
    python3 verify_receipt.py --receipt receipt.json --manifest keys.json
    cat receipt.json | python3 verify_receipt.py --public-key <base64url>
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from .canonicalize import build_signing_input, canonical_payload_bytes, compute_payload_hash, b64url_decode_nopad
from .schema import validate_receipt_envelope, SecurityReceiptValidationError

try:
    from cryptography.exceptions import InvalidSignature
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
except ImportError as exc:  # pragma: no cover -- environment misconfiguration, not a verification outcome.
    sys.stderr.write(
        "verify_receipt.py: the 'cryptography' package is required and was not found. "
        "This tool adds no new dependency beyond what sdk/confidential already pins "
        "(see requirements-confidential-crypto.txt) -- install THAT, do not add a new one.\n"
    )
    raise SystemExit(2) from exc


class ManifestError(ValueError):
    pass


def load_manifest_public_key(manifest_path: str, key_id: str) -> str:
    """Minimal, read-only manifest lookup -- mirrors the gateway's
    public-key manifest fail-closed policy (a revoked/retired key is
    refused). Intentionally does not implement not_before/not_after
    time-window checks here (this CLI has no reliable notion of "the
    time the receipt claims to represent" beyond the receipt's own,
    unauthenticated issued_at field) -- status=active/revoked/retired is
    still enforced."""
    with open(manifest_path, "r", encoding="utf-8") as f:
        manifest = json.load(f)
    entries = [k for k in manifest.get("keys", []) if k.get("key_id") == key_id]
    if not entries:
        raise ManifestError(f'no manifest entry for key_id "{key_id}".')
    entry = entries[0]
    if entry.get("status") != "active":
        raise ManifestError(f'key_id "{key_id}" has status "{entry.get("status")}" -- refusing to treat as valid.')
    return entry["public_key"]


def verify_envelope(envelope: dict, public_key_b64url: str) -> tuple[bool, str]:
    """Returns (valid, reason). Never raises for an ordinarily-invalid/
    tampered receipt -- mirrors the gateway-side envelope verification
    contract."""
    try:
        validate_receipt_envelope(envelope)
    except SecurityReceiptValidationError as exc:
        return False, f"schema: {exc}"

    try:
        raw_public_key = b64url_decode_nopad(public_key_b64url)
    except Exception:
        return False, "malformed public key encoding."
    if len(raw_public_key) != 32:
        return False, f"malformed public key length: expected 32 raw bytes, got {len(raw_public_key)}."

    try:
        public_key = Ed25519PublicKey.from_public_bytes(raw_public_key)
    except Exception as exc:
        return False, f"not a valid Ed25519 public key: {exc}"

    payload = {"receipt_version": envelope["receipt_version"], "receipt": envelope["receipt"]}
    canonical_bytes = canonical_payload_bytes(payload)
    expected_hash = compute_payload_hash(canonical_bytes)
    if expected_hash != envelope["integrity"]["payload_hash"]:
        return False, "payload_hash mismatch -- receipt content does not match its own declared hash."

    try:
        signature_bytes = b64url_decode_nopad(envelope["integrity"]["signature"])
    except Exception:
        return False, "malformed signature encoding."
    if len(signature_bytes) != 64:
        return False, "malformed signature length."

    signing_input = build_signing_input(canonical_bytes)
    try:
        public_key.verify(signature_bytes, signing_input)
    except InvalidSignature:
        return False, "signature does not verify against the supplied public key."
    except Exception as exc:
        return False, f"signature verification error: {exc}"

    return True, ""


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--receipt", default=None, help="Path to the receipt JSON file. Defaults to stdin.")
    key_group = parser.add_mutually_exclusive_group(required=True)
    key_group.add_argument("--public-key", default=None, help="Raw 32-byte Ed25519 public key, base64url, no padding.")
    key_group.add_argument("--manifest", default=None, help="Path to a public-key manifest JSON (looked up by the receipt's own integrity.key_id).")
    args = parser.parse_args(argv)

    if args.receipt:
        raw = Path(args.receipt).read_text(encoding="utf-8")
    else:
        raw = sys.stdin.read()

    try:
        envelope = json.loads(raw)
    except json.JSONDecodeError as exc:
        print(f"FAIL: malformed JSON: {exc}")
        return 1

    if not isinstance(envelope, dict) or "integrity" not in envelope or not isinstance(envelope.get("integrity"), dict):
        print("FAIL: not a well-formed receipt envelope.")
        return 1

    if args.manifest:
        key_id = envelope["integrity"].get("key_id")
        try:
            public_key_b64url = load_manifest_public_key(args.manifest, key_id)
        except (ManifestError, FileNotFoundError, json.JSONDecodeError, KeyError) as exc:
            print(f"FAIL: manifest lookup failed: {exc}")
            return 1
    else:
        public_key_b64url = args.public_key

    valid, reason = verify_envelope(envelope, public_key_b64url)
    if valid:
        print("PASS")
        return 0
    print(f"FAIL: {reason}")
    return 1


if __name__ == "__main__":
    raise SystemExit(main())
