"""Provider-neutral verifier contract + registry.

Mirrors the gateway's provider registry pattern on the client side:
core code reaches a concrete verifier ONLY through
VerifierRegistry.get(verification_profile), never by importing a
provider's verifier module directly. This is what makes "swap the
backend for a different provider" a registration-time change, not a
core-code change.

The registry deliberately does not key verifiers by a `provider_id`
(a vendor-identity string): that would leak a vendor identity into a
value core/session.py had to be told (via a constructor argument) in
order to work at all -- an application-level provider dependency. The
registry keys by `verification_profile`: a capability/protocol-describing string (e.g.
"tdx-gpu-attestation-v1") that a future provider could legitimately
reuse if it implements the SAME attestation mechanism, or replace with
its own. `ConfidentialSessionInfo.verification_profile` (see types.py)
is what actually drives the lookup -- an application never
supplies a provider name anywhere in the public workflow."""

from __future__ import annotations

from typing import Dict, Mapping, Protocol

from .types import AttestationChallenge, ConfidentialSessionInfo, Dimension, DimensionResult, EvidenceBundle


class ConfidentialVerifier(Protocol):
    """A provider plugin must implement exactly this shape. `verify()`
    returns per-dimension results ONLY -- assembling the full
    VerificationResult (session_id, timestamp, policy application) is
    core/session.py's job, not the verifier's, so a verifier can never
    accidentally fabricate a policy_passed value."""

    verification_profile: str

    def verify(
        self,
        session: ConfidentialSessionInfo,
        evidence: EvidenceBundle,
        challenge: AttestationChallenge,
    ) -> Mapping[Dimension, DimensionResult]:
        ...


class VerifierRegistryError(Exception):
    def __init__(self, message: str, code: str):
        super().__init__(message)
        self.code = code


class VerifierRegistry:
    def __init__(self) -> None:
        self._verifiers: Dict[str, ConfidentialVerifier] = {}

    def register(self, verifier: ConfidentialVerifier) -> ConfidentialVerifier:
        verification_profile = getattr(verifier, "verification_profile", None)
        if not verification_profile or not isinstance(verification_profile, str):
            raise VerifierRegistryError(
                "VerifierRegistry.register: verifier must expose a non-empty string verification_profile",
                code="confidential_verifier_invalid",
            )
        if not hasattr(verifier, "verify") or not callable(getattr(verifier, "verify")):
            raise VerifierRegistryError(
                f'VerifierRegistry.register: verifier "{verification_profile}" must implement verify()',
                code="confidential_verifier_invalid",
            )
        if verification_profile in self._verifiers:
            raise VerifierRegistryError(
                f'Verifier "{verification_profile}" is already registered.',
                code="confidential_verifier_already_registered",
            )
        self._verifiers[verification_profile] = verifier
        return verifier

    def get(self, verification_profile: str) -> ConfidentialVerifier:
        verifier = self._verifiers.get(verification_profile)
        if verifier is None:
            raise VerifierRegistryError(
                f'No confidential verifier registered for verification_profile "{verification_profile}".',
                code="confidential_verifier_not_registered",
            )
        return verifier

    def has(self, verification_profile: str) -> bool:
        return verification_profile in self._verifiers

    def list(self):
        return list(self._verifiers.keys())
