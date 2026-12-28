"""Tests core/session.py's state machine using FAKE verifiers and crypto
drivers only -- this file proves ORCHESTRATION (state transitions,
fail-closed gating, provider-neutral profile resolution), NOT real
cryptographic verification. See tests/providers/backend_01/ for the
real-crypto-integration tests.

ConfidentialSessionClient takes no provider_id constructor argument;
these tests specifically prove that."""

import dataclasses
import inspect

import pytest

from confidential.core.challenge import generate_attestation_challenge
from confidential.core.crypto_driver import CryptoDriverRegistry, EncryptedPayload, SessionKeyMaterial
from confidential.core.session import ConfidentialSessionClient, ConfidentialSessionError, SessionState
from confidential.core.types import (
    ConfidentialSessionInfo,
    Dimension,
    DimensionResult,
    DimensionState,
    EvidenceBundle,
    VerificationPolicy,
)
from confidential.core.verifier import VerifierRegistry

REQUIRED_POLICY = VerificationPolicy(
    name="strict",
    required=(Dimension.FRESHNESS, Dimension.HARDWARE_TEE, Dimension.DEBUG_DISABLED, Dimension.PUBLIC_KEY_BINDING),
    optional=(Dimension.GPU_ATTESTATION,),
    informational=(Dimension.WORKLOAD_BINDING, Dimension.MODEL_REVISION_BINDING),
)


def _session_info(protocol_profile="fake-protocol-v1", verification_profile="fake-verification-v1"):
    return ConfidentialSessionInfo(
        session_id="cs_1",
        model="m",
        crypto_suite="fake-suite-v1",
        protocol_profile=protocol_profile,
        verification_profile=verification_profile,
        public_key_material="pk_b64",
        expires_at="later",
    )


def _evidence_for(challenge, provider_id="fake"):
    return EvidenceBundle(
        evidence_id="ev_1",
        provider_id=provider_id,
        provider_instance_ref="inst_1",
        freshness_challenge_hex=challenge.nonce_hex,
        hardware_quote_present=True,
        gpu_evidence_present=True,
        expected_binding_hex=None,
        public_key_material_used="pk_b64",
        retrieved_at="now",
        verification_status="UNVERIFIED",
    )


def _fake_all_verified_verifier(verification_profile="fake-verification-v1"):
    class V:
        pass

    v = V()
    v.verification_profile = verification_profile
    v.verify = lambda session, evidence, challenge: {d: DimensionResult(DimensionState.VERIFIED) for d in Dimension}
    return v


def _fake_failing_verifier(verification_profile="fake-verification-v1"):
    class V:
        pass

    v = V()
    v.verification_profile = verification_profile
    v.verify = lambda session, evidence, challenge: {
        d: (DimensionResult(DimensionState.FAILED) if d is Dimension.HARDWARE_TEE else DimensionResult(DimensionState.VERIFIED))
        for d in Dimension
    }
    return v


def _fake_crypto_driver(protocol_profile="fake-protocol-v1", suite="fake-suite-v1"):
    class D:
        pass

    d = D()
    d.protocol_profile = protocol_profile
    d.crypto_suite = suite

    def encrypt(public_key_material_b64, plaintext):
        payload = EncryptedPayload(ciphertext=b"ENC(" + plaintext + b")", encoding=suite)
        key_material = SessionKeyMaterial(protocol_profile=protocol_profile, opaque_material=b"derived-key")
        return payload, key_material

    def decrypt_response(session_key_material, payload):
        assert session_key_material.opaque_material == b"derived-key"
        return payload.ciphertext.replace(b"ENC(", b"").replace(b")", b"")

    d.encrypt = encrypt
    d.decrypt_response = decrypt_response
    return d


def _client(verifier, session_info=None, driver=None):
    verifier_registry = VerifierRegistry()
    verifier_registry.register(verifier)
    crypto_registry = CryptoDriverRegistry()
    crypto_registry.register(driver or _fake_crypto_driver())
    return ConfidentialSessionClient(session_info or _session_info(), verifier_registry, crypto_registry)


# ---------------------------------------------------------------------
# Public constructor requires NO provider_id.
# ---------------------------------------------------------------------


def test_constructor_signature_has_no_provider_id_parameter():
    params = list(inspect.signature(ConfidentialSessionClient.__init__).parameters.keys())
    assert "provider_id" not in params
    assert params == ["self", "session", "verifier_registry", "crypto_driver_registry"]


def test_constructor_accepts_only_session_info_and_registries():
    """Proves the client can be built from session_info alone (plus the
    two registries an application wires up once, application-wide) --
    no per-call provider hint required."""
    client = _client(_fake_all_verified_verifier())
    assert client.session.protocol_profile == "fake-protocol-v1"
    assert client.session.verification_profile == "fake-verification-v1"


def test_provider_name_absent_from_serialized_verification_result():
    """Dynamic proof, not merely a fixture check: a SYNTHETIC
    vendor-shaped provider_id is injected into the raw EvidenceBundle
    (exactly the kind of raw provider-side field that could carry
    vendor identity in real life) and proven absent from
    VerificationResult.to_serializable()'s neutral public shape --
    demonstrating the actual filtering behavior, not just a fixture's
    incidental cleanliness."""
    synthetic_vendor_shaped_provider_id = "synthetic-vendor-co"
    client = _client(_fake_all_verified_verifier())
    challenge = generate_attestation_challenge()
    client.request_evidence(challenge, lambda c: _evidence_for(c, provider_id=synthetic_vendor_shaped_provider_id))
    result = client.verify(REQUIRED_POLICY)

    serialized = result.to_serializable()
    assert "provider_id" not in serialized
    serialized_text = repr(serialized)
    assert synthetic_vendor_shaped_provider_id not in serialized_text
    assert serialized["verification_profile"] == "fake-verification-v1"


def test_provider_swap_requires_no_application_code_change():
    """The APPLICATION code below (everything from `client = ...` to
    `client.encrypt(...)`) is verbatim-identical for two totally
    different registered profiles -- only the session_info's
    protocol_profile/verification_profile values differ, standing in
    for "a different provider backs this session". This is the concrete
    proof of application-level provider independence."""

    def run_full_workflow(session_info, verifier, driver):
        verifier_registry = VerifierRegistry()
        verifier_registry.register(verifier)
        crypto_registry = CryptoDriverRegistry()
        crypto_registry.register(driver)

        client = ConfidentialSessionClient(session_info, verifier_registry, crypto_registry)
        challenge = generate_attestation_challenge()
        client.request_evidence(challenge, lambda c: _evidence_for(c))
        result = client.verify(REQUIRED_POLICY)
        assert result.policy_passed is True
        return client.encrypt(b"identical application code, different provider")

    payload_backend_like = run_full_workflow(
        _session_info("confidential-e2ee-v1", "tdx-gpu-attestation-v1"),
        _fake_all_verified_verifier("tdx-gpu-attestation-v1"),
        _fake_crypto_driver("confidential-e2ee-v1"),
    )
    payload_future_provider = run_full_workflow(
        _session_info("future-protocol-v1", "future-verification-v1"),
        _fake_all_verified_verifier("future-verification-v1"),
        _fake_crypto_driver("future-protocol-v1"),
    )
    assert payload_backend_like.ciphertext.startswith(b"ENC(")
    assert payload_future_provider.ciphertext.startswith(b"ENC(")


def test_unknown_verification_profile_fails_closed():
    session_info = _session_info(verification_profile="totally-unregistered-profile")
    client = _client(_fake_all_verified_verifier(), session_info=session_info)
    challenge = generate_attestation_challenge()
    client.request_evidence(challenge, lambda c: _evidence_for(c))

    with pytest.raises(ConfidentialSessionError) as exc_info:
        client.verify(REQUIRED_POLICY)
    assert exc_info.value.code == "confidential_unknown_verification_profile"
    assert client.state is SessionState.ENCRYPTION_FORBIDDEN

    with pytest.raises(ConfidentialSessionError) as exc_info2:
        client.encrypt(b"should never reach here")
    assert exc_info2.value.code == "confidential_encryption_forbidden"


def test_unknown_protocol_profile_fails_closed():
    """Verification passes for a registered verification_profile, but
    NO crypto driver is registered for the session's protocol_profile
    -- encrypt() must still refuse, never encrypt with the wrong/no
    driver."""
    session_info = _session_info(protocol_profile="totally-unregistered-protocol")
    verifier_registry = VerifierRegistry()
    verifier_registry.register(_fake_all_verified_verifier())
    crypto_registry = CryptoDriverRegistry()
    crypto_registry.register(_fake_crypto_driver(protocol_profile="some-other-protocol"))
    client = ConfidentialSessionClient(session_info, verifier_registry, crypto_registry)

    challenge = generate_attestation_challenge()
    client.request_evidence(challenge, lambda c: _evidence_for(c))
    result = client.verify(REQUIRED_POLICY)
    assert result.policy_passed is True
    assert client.state is SessionState.ENCRYPTION_ALLOWED

    with pytest.raises(ConfidentialSessionError) as exc_info:
        client.encrypt(b"should never be encrypted")
    assert exc_info.value.code == "confidential_unknown_protocol_profile"
    assert client.state is SessionState.ENCRYPTION_FORBIDDEN


# ---------------------------------------------------------------------
# Verify-before-encrypt, stale challenge, etc.
# ---------------------------------------------------------------------


def test_encrypt_forbidden_before_verification_runs_at_all():
    client = _client(_fake_all_verified_verifier())
    with pytest.raises(ConfidentialSessionError) as exc_info:
        client.encrypt(b"sensitive plaintext")
    assert exc_info.value.code == "confidential_encryption_forbidden"


def test_full_happy_path_reaches_encryption_allowed_and_encrypts():
    client = _client(_fake_all_verified_verifier())
    challenge = generate_attestation_challenge()

    client.request_evidence(challenge, lambda c: _evidence_for(c))
    assert client.state is SessionState.EVIDENCE_RETRIEVED

    result = client.verify(REQUIRED_POLICY)
    assert result.policy_passed is True
    assert client.state is SessionState.ENCRYPTION_ALLOWED

    payload = client.encrypt(b"sensitive plaintext")
    assert payload.ciphertext == b"ENC(sensitive plaintext)"


def test_failed_required_dimension_forbids_encryption():
    client = _client(_fake_failing_verifier())
    challenge = generate_attestation_challenge()
    client.request_evidence(challenge, lambda c: _evidence_for(c))

    result = client.verify(REQUIRED_POLICY)
    assert result.policy_passed is False
    assert client.state is SessionState.ENCRYPTION_FORBIDDEN

    with pytest.raises(ConfidentialSessionError) as exc_info:
        client.encrypt(b"sensitive plaintext")
    assert exc_info.value.code == "confidential_encryption_forbidden"


def test_stale_wrong_challenge_evidence_is_rejected_before_verification():
    """The client must remember which challenge it generated and reject
    evidence for another challenge -- server-echoed values are not
    proof."""
    client = _client(_fake_all_verified_verifier())
    real_challenge = generate_attestation_challenge()
    wrong_challenge = generate_attestation_challenge()

    with pytest.raises(ConfidentialSessionError) as exc_info:
        client.request_evidence(real_challenge, lambda c: _evidence_for(wrong_challenge))
    assert exc_info.value.code == "confidential_evidence_challenge_mismatch"
    assert client.state is SessionState.VERIFICATION_FAILED


def test_p5b3_session_attestation_challenge_takes_precedence_over_a_caller_supplied_challenge():
    """Single evidence lifecycle: the Gateway performs exactly one
    provider evidence acquisition per session (using its OWN challenge,
    minted at session creation), so a client-invented challenge can no
    longer be the one that actually reached the provider. When session.session_attestation_challenge is
    present, it must be used as the effective challenge -- overriding
    whatever the caller passes positionally -- for BOTH the
    fetch_evidence() call and the freshness-equality check."""
    gateway_challenge = generate_attestation_challenge()
    caller_invented_challenge = generate_attestation_challenge()
    session_info = _session_info()
    session_info = dataclasses.replace(session_info, session_attestation_challenge=gateway_challenge)
    client = _client(_fake_all_verified_verifier(), session_info=session_info)

    seen_challenges = []

    def fetch_evidence(challenge):
        seen_challenges.append(challenge)
        return _evidence_for(challenge)

    evidence = client.request_evidence(caller_invented_challenge, fetch_evidence)

    assert seen_challenges == [gateway_challenge], "fetch_evidence() must be called with the Gateway's session_attestation_challenge, not the caller-supplied one"
    assert evidence.freshness_challenge_hex == gateway_challenge.nonce_hex
    assert client.state is SessionState.EVIDENCE_RETRIEVED


def test_p5b3_a_caller_supplied_challenge_disagreeing_with_a_stale_evidence_response_still_fails_closed():
    """Even with the new precedence rule, evidence that does not match
    the effective (Gateway) challenge is still rejected -- the
    structural freshness check itself is preserved, only its anchor
    changed."""
    gateway_challenge = generate_attestation_challenge()
    stale_challenge = generate_attestation_challenge()
    session_info = _session_info()
    session_info = dataclasses.replace(session_info, session_attestation_challenge=gateway_challenge)
    client = _client(_fake_all_verified_verifier(), session_info=session_info)

    with pytest.raises(ConfidentialSessionError) as exc_info:
        client.request_evidence(gateway_challenge, lambda c: _evidence_for(stale_challenge))
    assert exc_info.value.code == "confidential_evidence_challenge_mismatch"
    assert client.state is SessionState.VERIFICATION_FAILED


def test_p5b3_session_without_session_attestation_challenge_falls_back_to_the_caller_supplied_one():
    """Backward compatibility: a session response without
    session_attestation_challenge (absent/None) must behave
    EXACTLY as before -- the caller-supplied challenge remains
    authoritative. This is also what every pre-existing test in this
    file already exercises via _session_info()'s own default."""
    session_info = _session_info()
    assert session_info.session_attestation_challenge is None
    client = _client(_fake_all_verified_verifier(), session_info=session_info)
    challenge = generate_attestation_challenge()

    evidence = client.request_evidence(challenge, lambda c: _evidence_for(c))

    assert evidence.freshness_challenge_hex == challenge.nonce_hex


def test_verify_before_evidence_retrieved_raises():
    client = _client(_fake_all_verified_verifier())
    with pytest.raises(ConfidentialSessionError):
        client.verify(REQUIRED_POLICY)


def test_request_evidence_twice_raises_wrong_state():
    client = _client(_fake_all_verified_verifier())
    challenge = generate_attestation_challenge()
    client.request_evidence(challenge, lambda c: _evidence_for(c))
    with pytest.raises(ConfidentialSessionError):
        client.request_evidence(challenge, lambda c: _evidence_for(c))


def test_generate_verification_challenge_produces_a_real_32_byte_challenge():
    client = _client(_fake_all_verified_verifier())
    challenge = client.generate_verification_challenge()
    assert challenge.byte_length == 32
    assert len(challenge.nonce_hex) == 64


def test_decrypt_response_round_trips_through_the_fake_driver():
    client = _client(_fake_all_verified_verifier())
    challenge = generate_attestation_challenge()
    client.request_evidence(challenge, lambda c: _evidence_for(c))
    client.verify(REQUIRED_POLICY)
    client.encrypt(b"request plaintext")

    response_payload = EncryptedPayload(ciphertext=b"ENC(response plaintext)", encoding="fake-suite-v1")
    recovered = client.decrypt_response(response_payload)
    assert recovered == b"response plaintext"


def test_decrypt_response_before_encrypt_raises():
    client = _client(_fake_all_verified_verifier())
    challenge = generate_attestation_challenge()
    client.request_evidence(challenge, lambda c: _evidence_for(c))
    client.verify(REQUIRED_POLICY)

    with pytest.raises(ConfidentialSessionError) as exc_info:
        client.decrypt_response(EncryptedPayload(ciphertext=b"x", encoding="fake-suite-v1"))
    assert exc_info.value.code == "confidential_decrypt_before_encrypt"


# ---------------------------------------------------------------------
# invoke() -- minimal transport-agnostic Confidential Invoke.
# ---------------------------------------------------------------------


def _verified_client(verifier=None, session_info=None, driver=None):
    client = _client(verifier or _fake_all_verified_verifier(), session_info=session_info, driver=driver)
    challenge = generate_attestation_challenge()
    client.request_evidence(challenge, lambda c: _evidence_for(c))
    result = client.verify(REQUIRED_POLICY)
    assert result.policy_passed is True
    assert client.state is SessionState.ENCRYPTION_ALLOWED
    return client


def test_invoke_requires_verified_session_before_any_transport_call():
    """A session that never passed verification cannot invoke -- the
    SAME gate encrypt() already enforces, since invoke() calls
    encrypt() as its first action. transport must never be called."""
    client = _client(_fake_all_verified_verifier())
    transport_calls = []

    def transport(ciphertext):
        transport_calls.append(ciphertext)
        return b"should never be reached"

    with pytest.raises(ConfidentialSessionError) as exc_info:
        client.invoke(b"sensitive prompt", transport)
    assert exc_info.value.code == "confidential_encryption_forbidden"
    assert transport_calls == []


def test_invoke_failed_verification_cannot_invoke():
    client = _client(_fake_failing_verifier())
    challenge = generate_attestation_challenge()
    client.request_evidence(challenge, lambda c: _evidence_for(c))
    client.verify(REQUIRED_POLICY)
    assert client.state is SessionState.ENCRYPTION_FORBIDDEN

    def transport(ciphertext):
        raise AssertionError("transport must never be called for a FAILED session")

    with pytest.raises(ConfidentialSessionError) as exc_info:
        client.invoke(b"sensitive prompt", transport)
    assert exc_info.value.code == "confidential_encryption_forbidden"


def test_invoke_unknown_verification_profile_cannot_invoke():
    """UNSUPPORTED/unresolvable verification profile -> ENCRYPTION_FORBIDDEN,
    same fail-closed path as encrypt() -- invoke() adds no bypass."""
    session_info = _session_info(verification_profile="totally-unregistered-profile")
    client = _client(_fake_all_verified_verifier(), session_info=session_info)
    challenge = generate_attestation_challenge()
    client.request_evidence(challenge, lambda c: _evidence_for(c))
    with pytest.raises(ConfidentialSessionError):
        client.verify(REQUIRED_POLICY)
    assert client.state is SessionState.ENCRYPTION_FORBIDDEN

    def transport(ciphertext):
        raise AssertionError("transport must never be called for an UNSUPPORTED/unresolved verification profile")

    with pytest.raises(ConfidentialSessionError) as exc_info:
        client.invoke(b"sensitive prompt", transport)
    assert exc_info.value.code == "confidential_encryption_forbidden"


def test_invoke_sends_only_ciphertext_to_transport_and_decrypts_its_response():
    client = _verified_client()
    seen = {}

    def transport(request_ciphertext):
        seen["request_ciphertext"] = request_ciphertext
        # Simulate the real wire round trip using the SAME fake driver's
        # own convention (ENC(...)) -- transport here stands in for
        # "whatever gets this ciphertext to the confidential invoke
        # endpoint and back", never anything session/driver-internal.
        assert request_ciphertext == b"ENC(the actual prompt)"
        return b"ENC(the actual response)"

    result = client.invoke(b"the actual prompt", transport)
    assert result == b"the actual response"
    assert seen["request_ciphertext"] == b"ENC(the actual prompt)"


def test_invoke_never_gives_transport_the_plaintext_argument_directly_or_the_response_secret_key():
    """transport() is called with encrypt()'s OUTPUT
    (request_payload.ciphertext), never the raw `plaintext` argument
    invoke() itself received, and never `self._session_key_material`
    (the response secret key stays a private client attribute --
    transport's signature structurally cannot receive it, see
    session.py's own signature: transport: Callable[[bytes], bytes])."""
    client = _verified_client()
    plaintext = b"top secret plaintext"
    seen = {}

    def transport(request_ciphertext):
        seen["request_ciphertext"] = request_ciphertext
        assert request_ciphertext is not plaintext
        assert request_ciphertext != plaintext
        return b"ENC(reply)"

    result = client.invoke(plaintext, transport)
    assert result == b"reply"
    # The fake driver's own marker convention -- proves transport really
    # was called with encrypt()'s ciphertext output, not the bare
    # plaintext or anything client-internal like session_key_material.
    assert seen["request_ciphertext"] == b"ENC(top secret plaintext)"
    assert client._session_key_material.opaque_material == b"derived-key"


def test_invoke_transport_returning_non_bytes_fails_closed():
    client = _verified_client()

    def transport(request_ciphertext):
        return {"not": "bytes"}

    with pytest.raises(ConfidentialSessionError) as exc_info:
        client.invoke(b"prompt", transport)
    assert exc_info.value.code == "confidential_invoke_transport_invalid_response"


def test_invoke_wrong_response_key_fails_closed():
    """A response encrypted/keyed for a DIFFERENT invocation must not
    decrypt -- the fake driver's decrypt_response() asserts the exact
    opaque_material it was given at encrypt() time; a mismatched
    session_key_material must raise, never silently accept."""

    class WrongKeyDriver:
        protocol_profile = "fake-protocol-v1"
        crypto_suite = "fake-suite-v1"

        def encrypt(self, public_key_material_b64, plaintext):
            payload = EncryptedPayload(ciphertext=b"ENC(" + plaintext + b")", encoding=self.crypto_suite)
            key_material = SessionKeyMaterial(protocol_profile=self.protocol_profile, opaque_material=b"derived-key")
            return payload, key_material

        def decrypt_response(self, session_key_material, payload):
            if session_key_material.opaque_material != b"derived-key":
                raise ConfidentialSessionError("wrong response key", code="confidential_wrong_response_key")
            return payload.ciphertext.replace(b"ENC(", b"").replace(b")", b"")

    client = _verified_client(driver=WrongKeyDriver())
    # Force a mismatched key onto the client's private state to prove
    # the driver's own key check (not just app-level trust) is what
    # invoke()/decrypt_response() rely on for this guarantee.
    request_payload = client.encrypt(b"prompt")
    assert request_payload.ciphertext == b"ENC(prompt)"
    client._session_key_material = SessionKeyMaterial(protocol_profile="fake-protocol-v1", opaque_material=b"WRONG-key")

    with pytest.raises(ConfidentialSessionError) as exc_info:
        client.decrypt_response(EncryptedPayload(ciphertext=b"ENC(reply)", encoding="fake-suite-v1"))
    assert exc_info.value.code == "confidential_wrong_response_key"


def test_invoke_mutated_ciphertext_fails_closed():
    """A driver that detects tampering (mirroring the real AEAD tag
    check) must propagate the failure through invoke(), never return a
    silently-corrupted plaintext."""

    class TamperDetectingDriver:
        protocol_profile = "fake-protocol-v1"
        crypto_suite = "fake-suite-v1"

        def encrypt(self, public_key_material_b64, plaintext):
            payload = EncryptedPayload(ciphertext=b"ENC(" + plaintext + b")", encoding=self.crypto_suite)
            key_material = SessionKeyMaterial(protocol_profile=self.protocol_profile, opaque_material=b"derived-key")
            return payload, key_material

        def decrypt_response(self, session_key_material, payload):
            if not payload.ciphertext.startswith(b"ENC(") or not payload.ciphertext.endswith(b")"):
                raise ConfidentialSessionError("authentication tag mismatch", code="confidential_invalid_ciphertext")
            return payload.ciphertext[len(b"ENC(") : -1]

    client = _verified_client(driver=TamperDetectingDriver())

    def transport(request_ciphertext):
        return b"MUTATED-NOT-A-VALID-ENVELOPE"

    with pytest.raises(ConfidentialSessionError) as exc_info:
        client.invoke(b"prompt", transport)
    assert exc_info.value.code == "confidential_invalid_ciphertext"


def test_invoke_provider_swap_requires_no_application_code_change():
    """Same spirit as test_provider_swap_requires_no_application_code_change,
    extended through invoke(): identical application code, only the
    session_info/verifier/driver profile values differ."""

    def run(session_info, verifier, driver):
        client = ConfidentialSessionClient(
            session_info,
            (lambda vr: (vr.register(verifier), vr)[1])(VerifierRegistry()),
            (lambda cr: (cr.register(driver), cr)[1])(CryptoDriverRegistry()),
        )
        challenge = generate_attestation_challenge()
        client.request_evidence(challenge, lambda c: _evidence_for(c))
        client.verify(REQUIRED_POLICY)
        return client.invoke(b"identical prompt", lambda ct: b"ENC(identical prompt)")

    assert run(
        _session_info("confidential-e2ee-v1", "tdx-gpu-attestation-v1"),
        _fake_all_verified_verifier("tdx-gpu-attestation-v1"),
        _fake_crypto_driver("confidential-e2ee-v1"),
    ) == b"identical prompt"
    assert run(
        _session_info("future-protocol-v1", "future-verification-v1"),
        _fake_all_verified_verifier("future-verification-v1"),
        _fake_crypto_driver("future-protocol-v1"),
    ) == b"identical prompt"


def test_verification_result_serialization_excludes_private_key_material():
    client = _client(_fake_all_verified_verifier())
    challenge = generate_attestation_challenge()
    client.request_evidence(challenge, lambda c: _evidence_for(c))
    result = client.verify(REQUIRED_POLICY)
    client.encrypt(b"plaintext")

    serialized = result.to_serializable()
    serialized_text = repr(serialized)
    assert "derived-key" not in serialized_text
    assert "plaintext" not in serialized_text
    assert "session_key_material" not in serialized
