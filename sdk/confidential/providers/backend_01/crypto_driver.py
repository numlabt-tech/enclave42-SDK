"""ConfidentialBackendCryptoDriver -- BYTE-COMPATIBLE reimplementation of the
backend's own official reference E2EE transport wire protocol, implementing
core.crypto_driver.ConfidentialCryptoDriver.

An earlier version of this driver invented its own wire framing (a
2-byte length prefix before the KEM ciphertext) that was never confirmed
to match the backend's real protocol. That was wrong and has been
replaced.

PRIMARY SOURCE: the backend's official reference implementation, read
directly from its installed source (not from a summary). Its parity
tests live in a separate conformance harness, not in this repository.
This module's logic mirrors the reference function-by-function.
Constants and byte layout below are copied verbatim, not re-derived:

    MLKEM_CT_SIZE = 1088
    TAG_SIZE = 16
    INFO_REQ = b"e2e-req-v1"
    INFO_RESP = b"e2e-resp-v1"
    INFO_STREAM = b"e2e-stream-v1"

    derive_key(shared_secret, mlkem_ct, info) =
        HKDF(SHA256, length=32, salt=mlkem_ct[:16], info=info).derive(shared_secret)

    REQUEST build:
      1. response_pk, response_sk = ML-KEM-768.generate_keypair()  -- a
         FRESH, per-request keypair, used ONLY for decrypting the
         eventual response (this is a real two-way KEM exchange, not
         one shared secret reused in both directions with different
         HKDF info strings -- the earlier driver got this
         structurally wrong along with the framing).
      2. mlkem_ct, shared_secret = ML-KEM-768.encapsulate(instance_pubkey)
      3. sym_key = derive_key(shared_secret, mlkem_ct, INFO_REQ)
      4. payload["e2e_response_pk"] = base64(response_pk)  -- inserted
         into the JSON payload BEFORE compression.
      5. compressed = gzip.compress(json.dumps(payload).encode())
      6. nonce = os.urandom(12); ciphertext, tag = ChaCha20-Poly1305(sym_key).encrypt(...)
      7. blob = mlkem_ct + nonce + ciphertext + tag  -- NO LENGTH PREFIX,
         anywhere, of any field. mlkem_ct's length is always exactly
         MLKEM_CT_SIZE (1088) so no prefix is needed to parse it back.

    RESPONSE parse (response_blob, response_sk):
      mlkem_ct  = response_blob[:1088]
      nonce     = response_blob[1088:1100]
      ciphertext= response_blob[1100:-16]
      tag       = response_blob[-16:]
      shared_secret = ML-KEM-768.decapsulate(response_sk, mlkem_ct)  --
        a FRESH decapsulation against a NEW mlkem_ct the server
        produced by encapsulating against response_pk -- NOT a reuse of
        the request's own shared secret.
      sym_key = derive_key(shared_secret, mlkem_ct, INFO_RESP)
      plaintext = gzip.decompress(ChaCha20-Poly1305(sym_key).decrypt(nonce, ciphertext, tag))

    STREAMING:
      e2e_init: base64 mlkem_ct -> decapsulate with response_sk ->
        derive_key(..., INFO_STREAM) -> stream_key.
      e2e chunk: base64(nonce[12] + ciphertext + tag[16]) -> decrypt
        with stream_key.

DEPENDENCY NOTE: the real reference package (and therefore this
driver, to stay genuinely cross-decryption-compatible with it in the
SAME test process in the separate parity tests) requires a pqcrypto version
whose ml_kem_768 module exposes `generate_keypair`/`encrypt`/`decrypt`
(pqcrypto 0.3.4), NOT the newer `keygen`/`encaps`/`decaps` naming the
earlier driver used (pqcrypto>=1.0).
This is purely a local wrapper-function-naming difference between
pqcrypto releases -- both correctly implement the same standardized
ML-KEM-768 (FIPS 203) algorithm -- but pinning to the SAME version the
real package needs is what makes genuine same-process parity testing
possible at all.

WHY THIS DOESN'T IMPORT THE REFERENCE PACKAGE DIRECTLY AS A RUNTIME DEPENDENCY:
Enclave42's own crypto driver must not have a hard runtime dependency
on a confidential backend-controlled package (supply-chain boundary, and mirrors the
gateway side's own discipline of implementing the documented protocol
independently rather than importing the backend's code). The reference
package is used ONLY as a test-time reference oracle, never imported by
this file.
"""

from __future__ import annotations

import base64
import gzip
import json
import os

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers.aead import ChaCha20Poly1305
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from pqcrypto.kem.ml_kem_768 import decrypt as _mlkem_decapsulate
from pqcrypto.kem.ml_kem_768 import encrypt as _mlkem_encapsulate
from pqcrypto.kem.ml_kem_768 import generate_keypair as _mlkem_generate_keypair

from ...core.crypto_driver import EncryptedPayload, SessionKeyMaterial

CRYPTO_SUITE_ID = "ml-kem-768-hkdf-sha256-chacha20-poly1305-v1"
PROTOCOL_PROFILE_ID = "confidential-e2ee-v1"

MLKEM_CT_SIZE = 1088
TAG_SIZE = 16
NONCE_SIZE = 12

INFO_REQ = b"e2e-req-v1"
INFO_RESP = b"e2e-resp-v1"
INFO_STREAM = b"e2e-stream-v1"


def _derive_key(shared_secret: bytes, mlkem_ct: bytes, info: bytes) -> bytes:
    return HKDF(algorithm=hashes.SHA256(), length=32, salt=mlkem_ct[:16], info=info).derive(shared_secret)


def _chacha_encrypt(key: bytes, nonce: bytes, plaintext: bytes) -> tuple[bytes, bytes]:
    ct_tag = ChaCha20Poly1305(key).encrypt(nonce, plaintext, None)
    return ct_tag[:-TAG_SIZE], ct_tag[-TAG_SIZE:]


def _chacha_decrypt(key: bytes, nonce: bytes, ciphertext: bytes, tag: bytes) -> bytes:
    return ChaCha20Poly1305(key).decrypt(nonce, ciphertext + tag, None)


class ConfidentialBackendCryptoDriver:
    crypto_suite = CRYPTO_SUITE_ID
    protocol_profile = PROTOCOL_PROFILE_ID

    def encrypt(self, public_key_material_b64: str, plaintext: bytes):
        """`plaintext` MUST be UTF-8-encoded JSON bytes representing the
        request payload object -- the real protocol inserts
        "e2e_response_pk" as a JSON key into it before compression (see
        module header). This driver parses that JSON ONLY to add that
        one non-sensitive field; it never inspects, logs, or otherwise
        acts on any other field (prompt/messages/etc. stay opaque to
        this code path, matching the plaintext-field guard the Enclave42
        gateway enforces on its side -- there is no equivalent check
        needed here since this driver never
        reads those fields at all, only re-serializes the dict
        untouched except for the one insertion)."""
        if not isinstance(plaintext, (bytes, bytearray)):
            raise TypeError("ConfidentialBackendCryptoDriver.encrypt: plaintext must be bytes")
        try:
            payload = json.loads(plaintext)
        except (json.JSONDecodeError, UnicodeDecodeError) as exc:
            raise ValueError(
                "ConfidentialBackendCryptoDriver.encrypt: plaintext must be UTF-8 JSON bytes -- "
                "the underlying confidential backend protocol requires a JSON payload object to insert e2e_response_pk into"
            ) from exc
        if not isinstance(payload, dict):
            raise ValueError("ConfidentialBackendCryptoDriver.encrypt: JSON payload must be an object")

        instance_pubkey = base64.b64decode(public_key_material_b64)
        response_pk, response_sk = _mlkem_generate_keypair()
        mlkem_ct, shared_secret = _mlkem_encapsulate(instance_pubkey)
        sym_key = _derive_key(shared_secret, mlkem_ct, INFO_REQ)

        payload_with_pk = {**payload, "e2e_response_pk": base64.b64encode(response_pk).decode()}
        compressed = gzip.compress(json.dumps(payload_with_pk).encode())

        nonce = os.urandom(NONCE_SIZE)
        ciphertext, tag = _chacha_encrypt(sym_key, nonce, compressed)
        # Exact official layout. NO length prefix anywhere -- mlkem_ct
        # is always exactly MLKEM_CT_SIZE bytes, tag is always exactly
        # TAG_SIZE bytes, so both ends are self-describing by fixed
        # length alone.
        blob = mlkem_ct + nonce + ciphertext + tag

        payload_out = EncryptedPayload(ciphertext=blob, encoding=self.crypto_suite)
        # response_sk (the ML-KEM-768 SECRET key) is what must survive
        # to decrypt the response -- NOT a derived symmetric key (the
        # response uses a completely fresh KEM exchange, see module
        # header). This is the one piece of client-local secret state
        # this driver needs across the encrypt() -> decrypt_response()
        # pair.
        key_material = SessionKeyMaterial(protocol_profile=PROTOCOL_PROFILE_ID, opaque_material=response_sk)
        return payload_out, key_material

    def decrypt_stream_init(self, session_key_material: SessionKeyMaterial, payload: EncryptedPayload) -> bytes:
        """Instance-method wrapper (delegates to the
        module-level decrypt_stream_init() below) so
        core/stream.py's generic consumer can call this polymorphically
        without knowing it is talking to a confidential backend driver. Returns the
        derived stream symmetric key as opaque bytes -- the caller
        (core/stream.py) holds it only in local memory for the
        remainder of this one stream, exactly like SessionKeyMaterial's
        own opaque_material.

        `payload.ciphertext` is RAW bytes (core/stream.py's generic SSE
        parser already base64-decoded Enclave42's own
        `ciphertext_base64` wire field before constructing this
        EncryptedPayload -- the SAME convention decrypt_response() above
        already uses) -- re-encoded to base64 TEXT here because the
        module-level decrypt_stream_init() (and the official backend wire
        protocol it mirrors) expects that exact base64 string form, not
        raw bytes."""
        if session_key_material.protocol_profile != PROTOCOL_PROFILE_ID:
            raise ValueError(
                f"ConfidentialBackendCryptoDriver.decrypt_stream_init: session_key_material belongs to protocol_profile "
                f'"{session_key_material.protocol_profile}", not "{PROTOCOL_PROFILE_ID}"'
            )
        mlkem_ct_b64 = base64.b64encode(payload.ciphertext).decode("ascii")
        return decrypt_stream_init(session_key_material.opaque_material, mlkem_ct_b64)

    def decrypt_stream_chunk(self, stream_key: bytes, payload: EncryptedPayload) -> bytes:
        """Instance-method wrapper, see decrypt_stream_init()
        above for the same raw-bytes-in/base64-re-encoded-for-the-
        official-function reasoning."""
        enc_chunk_b64 = base64.b64encode(payload.ciphertext).decode("ascii")
        return decrypt_stream_chunk(enc_chunk_b64, stream_key)

    def decrypt_response(self, session_key_material: SessionKeyMaterial, payload: EncryptedPayload) -> bytes:
        if session_key_material.protocol_profile != PROTOCOL_PROFILE_ID:
            raise ValueError(
                f"ConfidentialBackendCryptoDriver.decrypt_response: session_key_material belongs to protocol_profile "
                f'"{session_key_material.protocol_profile}", not "{PROTOCOL_PROFILE_ID}"'
            )
        response_sk = session_key_material.opaque_material
        blob = payload.ciphertext
        if len(blob) < MLKEM_CT_SIZE + NONCE_SIZE + TAG_SIZE:
            raise ValueError("ConfidentialBackendCryptoDriver.decrypt_response: response blob too short to be well-formed")

        mlkem_ct = blob[:MLKEM_CT_SIZE]
        nonce = blob[MLKEM_CT_SIZE : MLKEM_CT_SIZE + NONCE_SIZE]
        ciphertext = blob[MLKEM_CT_SIZE + NONCE_SIZE : -TAG_SIZE]
        tag = blob[-TAG_SIZE:]

        shared_secret = _mlkem_decapsulate(response_sk, mlkem_ct)
        sym_key = _derive_key(shared_secret, mlkem_ct, INFO_RESP)
        # Returns the decompressed JSON BYTES, deliberately NOT
        # json.loads()'d here -- this driver's public contract
        # (core.crypto_driver.ConfidentialCryptoDriver) returns opaque
        # bytes, never a parsed object; a caller that wants the parsed
        # JSON does that itself, one layer up.
        return gzip.decompress(_chacha_decrypt(sym_key, nonce, ciphertext, tag))


def decrypt_stream_init(response_sk: bytes, mlkem_ct_b64: str) -> bytes:
    """Decrypts the e2e_init streaming event to derive the stream
    symmetric key -- exact official layout (module header)."""
    mlkem_ct = base64.b64decode(mlkem_ct_b64)
    shared_secret = _mlkem_decapsulate(response_sk, mlkem_ct)
    return _derive_key(shared_secret, mlkem_ct, INFO_STREAM)


def decrypt_stream_chunk(enc_chunk_b64: str, stream_key: bytes) -> bytes:
    """Decrypts a single E2EE streaming chunk -- exact official layout:
    base64(nonce[12] || ciphertext || tag[16])."""
    raw = base64.b64decode(enc_chunk_b64)
    nonce = raw[:NONCE_SIZE]
    ciphertext = raw[NONCE_SIZE:-TAG_SIZE]
    tag = raw[-TAG_SIZE:]
    return _chacha_decrypt(stream_key, nonce, ciphertext, tag)


def is_confidential_backend_crypto_driver_available() -> bool:
    try:
        import cryptography  # noqa: F401
        import pqcrypto  # noqa: F401
    except ImportError:
        return False
    return True
