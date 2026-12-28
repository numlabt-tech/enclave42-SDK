"""Provider-neutral crypto driver contract + registry.

Deliberately separate from verification. A crypto driver's only job is
turning plaintext into
an opaque EncryptedPayload against a session's public_key_material, and
decrypting a response -- it never touches attestation evidence at all.
The public surface here exposes only generic `crypto_suite` (algorithm
combination) and `protocol_profile` (wire-framing convention) string
ids; "the backend" never appears in this file.

The registry keys drivers by `protocol_profile`, not by `crypto_suite`:
keying by `crypto_suite` alone would conflate "which algorithms" with
"which driver to select" -- two different providers could plausibly use
the exact same algorithm combination (crypto_suite) while differing in
wire framing (protocol_profile), or vice versa. The key matches
`ConfidentialSessionInfo.protocol_profile` (see types.py) -- an
application never supplies a provider name to select a driver.
"""

from __future__ import annotations

import dataclasses
from typing import Dict, Protocol, Tuple


@dataclasses.dataclass(frozen=True)
class EncryptedPayload:
    """Opaque to everything except the matching crypto driver. Never
    contains plaintext, never contains a private key or shared secret."""

    ciphertext: bytes
    encoding: str  # crypto_suite id, e.g. "ml-kem-768-hkdf-sha256-chacha20-poly1305-v1"


class ConfidentialCryptoDriver(Protocol):
    crypto_suite: str
    protocol_profile: str  # registry lookup key -- see module docstring.

    def encrypt(self, public_key_material_b64: str, plaintext: bytes) -> Tuple[EncryptedPayload, "SessionKeyMaterial"]:
        """Generates fresh, client-local key material (KEM
        encapsulation randomness, derived symmetric key) and returns it
        to the CALLER as a SessionKeyMaterial value ONLY -- the driver
        itself is stateless and retains nothing internally between
        calls. The caller (core/session.py) is responsible for holding
        that value in local memory only, for exactly as long as it
        takes to decrypt the matching response, and never persisting,
        logging, or transmitting it -- see SessionKeyMaterial's own
        docstring for the enforcement of that (a __repr__/__str__ that
        never includes the raw material)."""
        ...

    def decrypt_response(self, session_key_material: "SessionKeyMaterial", payload: EncryptedPayload) -> bytes:
        """Decrypts a provider's response using key material this
        driver itself produced during encrypt() (see SessionKeyMaterial
        below) -- never material supplied by anything else."""
        ...


@dataclasses.dataclass
class SessionKeyMaterial:
    """Holds the ONE PIECE of client-local secret state a crypto driver
    needs across an encrypt() -> decrypt_response() pair (e.g. an
    ML-KEM-768 secret key, or a derived symmetric key -- whatever the
    concrete protocol actually requires; core code never inspects
    `opaque_material`). Deliberately a SEPARATE object from
    EncryptedPayload and from VerificationResult -- it is never
    serialized by to_serializable() anywhere in this SDK, never logged
    (see providers/backend_01/crypto_driver.py's own tests for the
    enforcement of that), and callers are responsible for letting it go
    out of scope once a request/response pair completes; nothing in
    this SDK persists it by default."""

    protocol_profile: str  # An internal consistency guard
    # (decrypt_response() checks this
    # matches its own driver's protocol_profile before touching
    # opaque_material), never a value shown to the application.
    opaque_material: bytes

    def __repr__(self) -> str:  # pragma: no cover - defensive only
        # Deliberately never includes `opaque_material` -- a stray
        # print(session_key_material) or an uncaught exception's repr
        # in a log line must not leak key material.
        return f"SessionKeyMaterial(protocol_profile={self.protocol_profile!r}, opaque_material=<redacted>)"

    def __str__(self) -> str:  # pragma: no cover - defensive only
        return self.__repr__()


class CryptoDriverRegistryError(Exception):
    def __init__(self, message: str, code: str):
        super().__init__(message)
        self.code = code


class CryptoDriverRegistry:
    def __init__(self) -> None:
        self._drivers: Dict[str, ConfidentialCryptoDriver] = {}

    def register(self, driver: ConfidentialCryptoDriver) -> ConfidentialCryptoDriver:
        protocol_profile = getattr(driver, "protocol_profile", None)
        if not protocol_profile or not isinstance(protocol_profile, str):
            raise CryptoDriverRegistryError(
                "CryptoDriverRegistry.register: driver must expose a non-empty string protocol_profile",
                code="confidential_crypto_driver_invalid",
            )
        if not getattr(driver, "crypto_suite", None):
            raise CryptoDriverRegistryError(
                "CryptoDriverRegistry.register: driver must expose a non-empty string crypto_suite",
                code="confidential_crypto_driver_invalid",
            )
        if protocol_profile in self._drivers:
            raise CryptoDriverRegistryError(
                f'Crypto driver "{protocol_profile}" is already registered.',
                code="confidential_crypto_driver_already_registered",
            )
        self._drivers[protocol_profile] = driver
        return driver

    def get(self, protocol_profile: str) -> ConfidentialCryptoDriver:
        driver = self._drivers.get(protocol_profile)
        if driver is None:
            raise CryptoDriverRegistryError(
                f'No confidential crypto driver registered for protocol_profile "{protocol_profile}".',
                code="confidential_crypto_driver_not_registered",
            )
        return driver

    def has(self, protocol_profile: str) -> bool:
        return protocol_profile in self._drivers

    def list(self):
        return list(self._drivers.keys())
