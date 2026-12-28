"""Client-side confidential session state machine.

Enforces, in code (not just documentation), the required ordering:

    SESSION_RECEIVED
      -> EVIDENCE_REQUESTED
      -> EVIDENCE_RETRIEVED
      -> LOCAL_VERIFICATION
      -> VERIFIED_FOR_POLICY -> ENCRYPTION_ALLOWED
         (or)
      -> VERIFICATION_FAILED -> ENCRYPTION_FORBIDDEN

`encrypt()` checks `self._state is _State.ENCRYPTION_ALLOWED` as its
very first line and raises otherwise -- there is no other path to
ciphertext in this class. Low-level crypto primitives remain directly
testable via providers/backend_01/crypto_driver.py for deterministic unit
tests; THIS class is what a normal caller is expected to use, and it
makes the unsafe order structurally awkward to reach (you would have to
reach past this class into a provider's internal driver yourself).

PROVIDER-INDEPENDENCE: the constructor deliberately takes no
`provider_id` argument. Requiring the APPLICATION to know which backend
it talks to would make "swap the confidential provider" an
application-code change, defeating the point of a provider-neutral
SDK. `ConfidentialSessionClient` takes ONLY the session info;
`session.protocol_profile` selects the crypto driver and
`session.verification_profile` selects the verifier, both read
directly off whatever Enclave42's confidential-session response
supplied (see types.py's ConfidentialSessionInfo docstring for the
full field rationale). An application switching from a model served by
one confidential backend to one served by another changes ZERO lines
of its own code --
only the registered plugins and the profile values in the session
response differ.

Both profile lookups are wrapped so that an UNKNOWN profile fails
CLOSED, structurally, exactly like every other verification failure in
this class -- never a silent bypass to encryption.
"""

from __future__ import annotations

import enum
from typing import Callable, Optional

from .crypto_driver import CryptoDriverRegistry, CryptoDriverRegistryError, EncryptedPayload, SessionKeyMaterial
from .policy import evaluate_policy
from .types import (
    AttestationChallenge,
    ConfidentialSessionInfo,
    EvidenceBundle,
    PolicyEvaluation,
    VerificationPolicy,
    VerificationResult,
)
from .verifier import VerifierRegistry, VerifierRegistryError


class SessionState(str, enum.Enum):
    SESSION_RECEIVED = "SESSION_RECEIVED"
    EVIDENCE_REQUESTED = "EVIDENCE_REQUESTED"
    EVIDENCE_RETRIEVED = "EVIDENCE_RETRIEVED"
    LOCAL_VERIFICATION = "LOCAL_VERIFICATION"
    VERIFIED_FOR_POLICY = "VERIFIED_FOR_POLICY"
    ENCRYPTION_ALLOWED = "ENCRYPTION_ALLOWED"
    VERIFICATION_FAILED = "VERIFICATION_FAILED"
    ENCRYPTION_FORBIDDEN = "ENCRYPTION_FORBIDDEN"


class ConfidentialSessionError(Exception):
    def __init__(self, message: str, code: str):
        super().__init__(message)
        self.code = code


class ConfidentialSessionClient:
    def __init__(
        self,
        session: ConfidentialSessionInfo,
        verifier_registry: VerifierRegistry,
        crypto_driver_registry: CryptoDriverRegistry,
    ) -> None:
        # No provider_id parameter -- see module docstring. Profile
        # selection reads self.session.protocol_profile /
        # self.session.verification_profile directly, every time,
        # never cached onto a separate attribute a caller could pass
        # inconsistently.
        self.session = session
        self._verifier_registry = verifier_registry
        self._crypto_driver_registry = crypto_driver_registry
        self._state = SessionState.SESSION_RECEIVED
        self._challenge: Optional[AttestationChallenge] = None
        self._evidence: Optional[EvidenceBundle] = None
        self._last_result: Optional[VerificationResult] = None
        self._session_key_material: Optional[SessionKeyMaterial] = None

    @property
    def state(self) -> SessionState:
        return self._state

    @property
    def last_result(self) -> Optional[VerificationResult]:
        return self._last_result

    def generate_verification_challenge(self, byte_length: int = 32) -> AttestationChallenge:
        """Convenience wrapper for the public workflow
        (`session.generate_verification_challenge()`) --
        delegates to core/challenge.py's generator, which is real
        cryptographically-secure randomness (`secrets.token_bytes`)."""
        from .challenge import generate_attestation_challenge

        return generate_attestation_challenge(byte_length)

    def request_evidence(
        self, challenge: AttestationChallenge, fetch_evidence: Callable[[AttestationChallenge], EvidenceBundle]
    ) -> EvidenceBundle:
        """Single evidence lifecycle: the Gateway performs exactly ONE
        provider evidence acquisition per session, using a challenge IT
        generates (never a caller-supplied one). A client-invented
        `challenge` is therefore not the one that actually reached the
        provider, so it cannot be trusted as the freshness anchor on its
        own.

        Precedence: when `self.session.session_attestation_challenge` is
        present (a Gateway that supports the single evidence lifecycle), THAT is the
        effective challenge used for both the fetch_evidence() call and
        the freshness-equality check below -- the caller-supplied
        `challenge` argument is accepted (this method's signature is
        unchanged, so every existing caller keeps working) but is
        DISCARDED in favor of the Gateway's own authoritative value.
        Only when the session carries no such field at all (an older
        Gateway response, or a hand-built test fixture) does this fall
        back to the caller-supplied `challenge`. Either way, "the client must remember which
        challenge is authoritative and reject evidence for another one"
        is still enforced here, structurally; only the SOURCE of that
        authoritative value differs.
        """
        if self._state is not SessionState.SESSION_RECEIVED:
            raise ConfidentialSessionError(
                f"request_evidence() requires state SESSION_RECEIVED, currently {self._state.value}",
                code="confidential_session_wrong_state",
            )
        self._state = SessionState.EVIDENCE_REQUESTED
        effective_challenge = self.session.session_attestation_challenge or challenge
        self._challenge = effective_challenge
        evidence = fetch_evidence(effective_challenge)
        if evidence.freshness_challenge_hex != effective_challenge.nonce_hex:
            self._state = SessionState.VERIFICATION_FAILED
            raise ConfidentialSessionError(
                "Evidence's freshness_challenge_hex does not match the session's authoritative "
                "challenge -- server-echoed values are not proof of freshness on their own.",
                code="confidential_evidence_challenge_mismatch",
            )
        self._evidence = evidence
        self._state = SessionState.EVIDENCE_RETRIEVED
        return evidence

    def verify(self, policy: VerificationPolicy) -> VerificationResult:
        if self._state is not SessionState.EVIDENCE_RETRIEVED:
            raise ConfidentialSessionError(
                f"verify() requires state EVIDENCE_RETRIEVED, currently {self._state.value}",
                code="confidential_session_wrong_state",
            )
        self._state = SessionState.LOCAL_VERIFICATION

        try:
            verifier = self._verifier_registry.get(self.session.verification_profile)
        except VerifierRegistryError as exc:
            # Unknown verification_profile -> fail CLOSED, same
            # terminal states as a failed verification, never a silent
            # skip-to-ENCRYPTION_ALLOWED.
            self._state = SessionState.VERIFICATION_FAILED
            self._state = SessionState.ENCRYPTION_FORBIDDEN
            raise ConfidentialSessionError(
                f'Unknown verification_profile "{self.session.verification_profile}": {exc}',
                code="confidential_unknown_verification_profile",
            ) from exc

        dimensions = verifier.verify(self.session, self._evidence, self._challenge)

        evaluation: PolicyEvaluation = evaluate_policy(policy, dimensions)
        result = VerificationResult(
            session_id=self.session.session_id,
            verified_at=VerificationResult.now_iso(),
            challenge_reference=self._challenge.nonce_hex,
            crypto_suite=self.session.crypto_suite,
            verification_profile=self.session.verification_profile,
            dimensions=dimensions,
            policy_name=evaluation.policy_name,
            policy_passed=evaluation.passed,
        )
        self._last_result = result

        if evaluation.passed:
            self._state = SessionState.VERIFIED_FOR_POLICY
            self._state = SessionState.ENCRYPTION_ALLOWED
        else:
            self._state = SessionState.VERIFICATION_FAILED
            self._state = SessionState.ENCRYPTION_FORBIDDEN
        return result

    def encrypt(self, plaintext: bytes) -> EncryptedPayload:
        # THE gate. First line, unconditional, no bypass.
        if self._state is not SessionState.ENCRYPTION_ALLOWED:
            raise ConfidentialSessionError(
                "encrypt() is forbidden: session has not passed required verification policy "
                f"(state={self._state.value}). Call request_evidence() then verify() first.",
                code="confidential_encryption_forbidden",
            )
        try:
            driver = self._crypto_driver_registry.get(self.session.protocol_profile)
        except CryptoDriverRegistryError as exc:
            # Unknown protocol_profile -> fail CLOSED. Reachable in
            # practice only if verification passed for a profile this
            # client has no matching crypto driver for -- a
            # misconfiguration, but still never silently encrypts with
            # the wrong (or no) driver.
            self._state = SessionState.ENCRYPTION_FORBIDDEN
            raise ConfidentialSessionError(
                f'Unknown protocol_profile "{self.session.protocol_profile}": {exc}',
                code="confidential_unknown_protocol_profile",
            ) from exc
        payload, key_material = driver.encrypt(self.session.public_key_material, plaintext)
        # Held in local memory ONLY, for exactly as long as it takes to
        # decrypt the matching response (see decrypt_response() below)
        # -- never returned from this method, never logged (see
        # SessionKeyMaterial.__repr__), never persisted by default.
        self._session_key_material = key_material
        return payload

    def decrypt_response(self, payload: EncryptedPayload) -> bytes:
        if self._session_key_material is None:
            raise ConfidentialSessionError(
                "decrypt_response() called before encrypt() produced session key material for this session.",
                code="confidential_decrypt_before_encrypt",
            )
        driver = self._crypto_driver_registry.get(self.session.protocol_profile)
        plaintext = driver.decrypt_response(self._session_key_material, payload)
        return plaintext

    def invoke(self, plaintext: bytes, transport: Callable[[bytes], bytes]) -> bytes:
        """Minimal, transport-agnostic Confidential Invoke.

        Encrypts `plaintext` locally (via encrypt() -- its
        ENCRYPTION_ALLOWED gate applies exactly as it always does; a
        session that has not passed verification cannot invoke, full
        stop), hands the resulting ciphertext bytes to the caller's
        `transport` callable, and decrypts whatever ciphertext bytes
        `transport` returns.

        `transport` receives and returns ONLY opaque bytes -- this
        method never inspects, logs, or stores them, and never gives
        `transport` access to plaintext or to `self._session_key_material`
        (the response secret key, which stays in this process only, see
        encrypt()'s own comment). This class deliberately has no
        HTTP/network dependency of its own and knows nothing about
        provider/resource identifiers, account ids, or how the actual
        confidential invoke endpoint authenticates a request -- exactly
        as it already knows nothing about which provider backs the
        session (see module docstring). The caller's `transport`
        implementation owns all of that.
        """
        request_payload = self.encrypt(plaintext)
        response_ciphertext = transport(request_payload.ciphertext)
        if not isinstance(response_ciphertext, (bytes, bytearray)):
            raise ConfidentialSessionError(
                "invoke(): transport() must return raw ciphertext bytes.",
                code="confidential_invoke_transport_invalid_response",
            )
        response_payload = EncryptedPayload(ciphertext=bytes(response_ciphertext), encoding=self.session.crypto_suite)
        return self.decrypt_response(response_payload)
