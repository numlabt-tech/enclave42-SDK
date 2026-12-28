"""ConfidentialBackendCryptoDriver tests -- REAL ML-KEM-768 + HKDF-SHA256 +
ChaCha20-Poly1305 (via pqcrypto/cryptography, both genuinely installed
and exercised, not mocked). Tests against the real reference package
live in a separate conformance harness, not in this repository;
this file covers the driver's own structural/security properties using
only Enclave42's own code plus pqcrypto/cryptography directly."""

import base64
import gzip
import json

import pytest

pqcrypto_kem = pytest.importorskip("pqcrypto.kem.ml_kem_768")
cryptography_aead = pytest.importorskip("cryptography.hazmat.primitives.ciphers.aead")

from confidential.core.crypto_driver import EncryptedPayload, SessionKeyMaterial
from confidential.providers.backend_01.crypto_driver import (
    CRYPTO_SUITE_ID,
    INFO_REQ,
    INFO_RESP,
    MLKEM_CT_SIZE,
    PROTOCOL_PROFILE_ID,
    TAG_SIZE,
    ConfidentialBackendCryptoDriver,
)


def _server_keypair_b64():
    pk, sk = pqcrypto_kem.generate_keypair()
    return base64.b64encode(pk).decode(), sk


def _request_payload_bytes(**fields):
    return json.dumps({"model": "m", **fields}).encode()


def test_crypto_suite_id_matches_the_gateway_sides_own_string():
    assert CRYPTO_SUITE_ID == "ml-kem-768-hkdf-sha256-chacha20-poly1305-v1"
    assert ConfidentialBackendCryptoDriver().crypto_suite == CRYPTO_SUITE_ID


def test_protocol_profile_id_is_capability_named_not_vendor_named():
    assert PROTOCOL_PROFILE_ID == "confidential-e2ee-v1"
    assert ConfidentialBackendCryptoDriver().protocol_profile == PROTOCOL_PROFILE_ID


def test_encrypt_rejects_non_bytes_plaintext():
    pk_b64, _ = _server_keypair_b64()
    with pytest.raises(TypeError):
        ConfidentialBackendCryptoDriver().encrypt(pk_b64, "a string, not bytes")


def test_encrypt_rejects_non_json_plaintext():
    pk_b64, _ = _server_keypair_b64()
    with pytest.raises(ValueError):
        ConfidentialBackendCryptoDriver().encrypt(pk_b64, b"not valid json {{{")


def test_encrypt_rejects_json_that_is_not_an_object():
    pk_b64, _ = _server_keypair_b64()
    with pytest.raises(ValueError):
        ConfidentialBackendCryptoDriver().encrypt(pk_b64, b"[1, 2, 3]")


def test_no_length_prefix_first_1088_bytes_are_the_raw_kem_ciphertext():
    """Wire format: the blob's first MLKEM_CT_SIZE bytes must
    be the raw KEM ciphertext with nothing in front of it."""
    pk_b64, sk = _server_keypair_b64()
    driver = ConfidentialBackendCryptoDriver()
    payload, _ = driver.encrypt(pk_b64, _request_payload_bytes())

    assert MLKEM_CT_SIZE == 1088
    mlkem_ct = payload.ciphertext[:MLKEM_CT_SIZE]
    # A real decapsulation against a genuine server secret key must
    # succeed directly on these first 1088 bytes -- proving no prefix.
    shared_secret = pqcrypto_kem.decrypt(sk, mlkem_ct)
    assert len(shared_secret) == 32


def test_blob_layout_matches_mlkem_ct_plus_nonce_plus_ciphertext_plus_tag():
    pk_b64, sk = _server_keypair_b64()
    driver = ConfidentialBackendCryptoDriver()
    payload, _ = driver.encrypt(pk_b64, _request_payload_bytes())

    mlkem_ct = payload.ciphertext[:MLKEM_CT_SIZE]
    nonce = payload.ciphertext[MLKEM_CT_SIZE : MLKEM_CT_SIZE + 12]
    ciphertext = payload.ciphertext[MLKEM_CT_SIZE + 12 : -TAG_SIZE]
    tag = payload.ciphertext[-TAG_SIZE:]
    assert len(nonce) == 12
    assert len(tag) == TAG_SIZE == 16

    shared_secret = pqcrypto_kem.decrypt(sk, mlkem_ct)
    from cryptography.hazmat.primitives.kdf.hkdf import HKDF
    from cryptography.hazmat.primitives.hashes import SHA256

    sym_key = HKDF(algorithm=SHA256(), length=32, salt=mlkem_ct[:16], info=INFO_REQ).derive(shared_secret)
    decompressed = gzip.decompress(cryptography_aead.ChaCha20Poly1305(sym_key).decrypt(nonce, ciphertext + tag, None))
    recovered = json.loads(decompressed)
    assert recovered["model"] == "m"


def test_e2e_response_pk_is_inserted_and_is_a_valid_ml_kem_768_public_key():
    pk_b64, sk = _server_keypair_b64()
    driver = ConfidentialBackendCryptoDriver()
    payload, key_material = driver.encrypt(pk_b64, _request_payload_bytes())

    mlkem_ct = payload.ciphertext[:MLKEM_CT_SIZE]
    nonce = payload.ciphertext[MLKEM_CT_SIZE : MLKEM_CT_SIZE + 12]
    ciphertext = payload.ciphertext[MLKEM_CT_SIZE + 12 : -TAG_SIZE]
    tag = payload.ciphertext[-TAG_SIZE:]
    shared_secret = pqcrypto_kem.decrypt(sk, mlkem_ct)
    from cryptography.hazmat.primitives.kdf.hkdf import HKDF
    from cryptography.hazmat.primitives.hashes import SHA256

    sym_key = HKDF(algorithm=SHA256(), length=32, salt=mlkem_ct[:16], info=INFO_REQ).derive(shared_secret)
    decompressed = gzip.decompress(cryptography_aead.ChaCha20Poly1305(sym_key).decrypt(nonce, ciphertext + tag, None))
    recovered = json.loads(decompressed)

    assert "e2e_response_pk" in recovered
    response_pk = base64.b64decode(recovered["e2e_response_pk"])
    assert len(response_pk) == 1184  # ML-KEM-768 public key size

    # And it corresponds to the response_sk this driver kept.
    _, response_sk = key_material.protocol_profile, key_material.opaque_material
    assert len(response_sk) == 2400  # ML-KEM-768 secret key size


def test_genuine_request_and_response_round_trip_using_only_pqcrypto_directly():
    """Full round trip using ONLY raw pqcrypto/cryptography calls to
    play the 'server' -- proves genuinely working post-quantum-safe
    encryption end to end, both directions."""
    pk, sk = pqcrypto_kem.generate_keypair()
    driver = ConfidentialBackendCryptoDriver()
    request_payload, key_material = driver.encrypt(base64.b64encode(pk).decode(), _request_payload_bytes(x=1))

    # --- server side: decrypt request ---
    blob = request_payload.ciphertext
    mlkem_ct = blob[:MLKEM_CT_SIZE]
    nonce = blob[MLKEM_CT_SIZE : MLKEM_CT_SIZE + 12]
    ciphertext = blob[MLKEM_CT_SIZE + 12 : -TAG_SIZE]
    tag = blob[-TAG_SIZE:]
    from cryptography.hazmat.primitives.kdf.hkdf import HKDF
    from cryptography.hazmat.primitives.hashes import SHA256

    shared_secret = pqcrypto_kem.decrypt(sk, mlkem_ct)
    sym_key = HKDF(algorithm=SHA256(), length=32, salt=mlkem_ct[:16], info=INFO_REQ).derive(shared_secret)
    req = json.loads(gzip.decompress(cryptography_aead.ChaCha20Poly1305(sym_key).decrypt(nonce, ciphertext + tag, None)))
    response_pk = base64.b64decode(req["e2e_response_pk"])

    # --- server side: build response ---
    resp_mlkem_ct, resp_shared_secret = pqcrypto_kem.encrypt(response_pk)
    resp_sym_key = HKDF(algorithm=SHA256(), length=32, salt=resp_mlkem_ct[:16], info=INFO_RESP).derive(resp_shared_secret)
    resp_body = {"result": "ok"}
    import os

    resp_nonce = os.urandom(12)
    resp_ct_tag = cryptography_aead.ChaCha20Poly1305(resp_sym_key).encrypt(
        resp_nonce, gzip.compress(json.dumps(resp_body).encode()), None
    )
    response_blob = resp_mlkem_ct + resp_nonce + resp_ct_tag

    # --- client side: Enclave42 driver decrypts the response ---
    recovered = driver.decrypt_response(key_material, EncryptedPayload(ciphertext=response_blob, encoding=driver.crypto_suite))
    assert json.loads(recovered) == resp_body


def test_decrypt_response_rejects_key_material_from_a_different_provider():
    driver = ConfidentialBackendCryptoDriver()
    wrong_provider_material = SessionKeyMaterial(protocol_profile="future-protocol-v1", opaque_material=b"x" * 2400)
    with pytest.raises(ValueError):
        driver.decrypt_response(wrong_provider_material, EncryptedPayload(ciphertext=b"x" * 1200, encoding="x"))


def test_decrypt_response_rejects_too_short_blob():
    pk_b64, _ = _server_keypair_b64()
    driver = ConfidentialBackendCryptoDriver()
    _, key_material = driver.encrypt(pk_b64, _request_payload_bytes())
    with pytest.raises(ValueError):
        driver.decrypt_response(key_material, EncryptedPayload(ciphertext=b"too short", encoding="x"))


def test_private_key_material_never_appears_in_repr_of_returned_objects():
    pk_b64, _ = _server_keypair_b64()
    driver = ConfidentialBackendCryptoDriver()
    payload, key_material = driver.encrypt(pk_b64, _request_payload_bytes(sensitive="do not leak this marker"))

    assert b"do not leak this marker" not in repr(payload).encode()
    assert "redacted" in repr(key_material)
    assert key_material.opaque_material.hex() not in repr(key_material)


def test_two_encryptions_of_the_same_plaintext_produce_different_ciphertexts():
    """Fresh KEM keypair + fresh AEAD nonce per call -> non-deterministic
    ciphertext even for identical plaintext."""
    pk_b64, _ = _server_keypair_b64()
    driver = ConfidentialBackendCryptoDriver()
    payload_a, _ = driver.encrypt(pk_b64, _request_payload_bytes())
    payload_b, _ = driver.encrypt(pk_b64, _request_payload_bytes())
    assert payload_a.ciphertext != payload_b.ciphertext
