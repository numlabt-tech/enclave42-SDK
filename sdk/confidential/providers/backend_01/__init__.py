"""backend-specific confidential verifier + crypto driver plugin.

Convenience factory functions for registering both with the
provider-neutral core registries."""

from __future__ import annotations

from ...core.crypto_driver import CryptoDriverRegistry
from ...core.verifier import VerifierRegistry
from .crypto_driver import ConfidentialBackendCryptoDriver
from .verifier import ConfidentialBackendVerifier


def register_backend(verifier_registry: VerifierRegistry, crypto_driver_registry: CryptoDriverRegistry) -> None:
    verifier_registry.register(ConfidentialBackendVerifier())
    crypto_driver_registry.register(ConfidentialBackendCryptoDriver())
