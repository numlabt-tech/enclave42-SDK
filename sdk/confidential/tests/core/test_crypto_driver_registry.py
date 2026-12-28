import pytest

from confidential.core.crypto_driver import CryptoDriverRegistry, CryptoDriverRegistryError, EncryptedPayload, SessionKeyMaterial


def _fake_driver(protocol_profile: str, crypto_suite: str = "fake-suite-v1"):
    class FakeDriver:
        pass

    d = FakeDriver()
    d.protocol_profile = protocol_profile
    d.crypto_suite = crypto_suite

    def encrypt(public_key_material_b64, plaintext):
        return EncryptedPayload(ciphertext=plaintext, encoding=crypto_suite), SessionKeyMaterial(
            protocol_profile=protocol_profile, opaque_material=b"secret"
        )

    def decrypt_response(session_key_material, payload):
        return payload.ciphertext

    d.encrypt = encrypt
    d.decrypt_response = decrypt_response
    return d


def test_register_and_get_round_trip():
    registry = CryptoDriverRegistry()
    driver = _fake_driver("confidential-e2ee-v1")
    registry.register(driver)
    assert registry.get("confidential-e2ee-v1") is driver


def test_duplicate_registration_raises():
    registry = CryptoDriverRegistry()
    registry.register(_fake_driver("confidential-e2ee-v1"))
    with pytest.raises(CryptoDriverRegistryError):
        registry.register(_fake_driver("confidential-e2ee-v1"))


def test_unregistered_lookup_raises_with_code():
    registry = CryptoDriverRegistry()
    with pytest.raises(CryptoDriverRegistryError) as exc_info:
        registry.get("nonexistent")
    assert exc_info.value.code == "confidential_crypto_driver_not_registered"


def test_register_rejects_driver_without_protocol_profile():
    class Bad:
        crypto_suite = "suite-v1"

    with pytest.raises(CryptoDriverRegistryError):
        CryptoDriverRegistry().register(Bad())


def test_register_rejects_driver_without_crypto_suite():
    class Bad:
        protocol_profile = "confidential-e2ee-v1"

    with pytest.raises(CryptoDriverRegistryError):
        CryptoDriverRegistry().register(Bad())


def test_registry_is_keyed_by_protocol_profile_not_crypto_suite():
    """Two drivers sharing the same crypto_suite but different
    protocol_profile must be independently registerable, which proves the
    registry key really is protocol_profile."""
    registry = CryptoDriverRegistry()
    registry.register(_fake_driver("confidential-e2ee-v1", crypto_suite="shared-suite"))
    registry.register(_fake_driver("future-protocol-v1", crypto_suite="shared-suite"))
    assert registry.get("confidential-e2ee-v1") is not registry.get("future-protocol-v1")


def test_session_key_material_repr_never_includes_opaque_material():
    material = SessionKeyMaterial(protocol_profile="confidential-e2ee-v1", opaque_material=b"top-secret-key-bytes")
    assert b"top-secret-key-bytes" not in repr(material).encode()
    assert "top-secret" not in str(material)
    assert "redacted" in repr(material)
