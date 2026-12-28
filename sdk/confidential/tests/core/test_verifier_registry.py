import pytest

from confidential.core.types import (
    AttestationChallenge,
    ConfidentialSessionInfo,
    Dimension,
    DimensionResult,
    DimensionState,
    EvidenceBundle,
)
from confidential.core.verifier import VerifierRegistry, VerifierRegistryError


def _fake_verifier(verification_profile: str):
    class FakeVerifier:
        pass

    v = FakeVerifier()
    v.verification_profile = verification_profile

    def verify(session, evidence, challenge):
        return {d: DimensionResult(DimensionState.VERIFIED) for d in Dimension}

    v.verify = verify
    return v


def test_register_and_get_round_trip():
    registry = VerifierRegistry()
    verifier = _fake_verifier("acme-tee-attestation-v1")
    registry.register(verifier)
    assert registry.get("acme-tee-attestation-v1") is verifier
    assert registry.list() == ["acme-tee-attestation-v1"]


def test_registering_duplicate_verification_profile_raises():
    registry = VerifierRegistry()
    registry.register(_fake_verifier("acme-tee-attestation-v1"))
    with pytest.raises(VerifierRegistryError):
        registry.register(_fake_verifier("acme-tee-attestation-v1"))


def test_get_unregistered_raises_with_code():
    registry = VerifierRegistry()
    with pytest.raises(VerifierRegistryError) as exc_info:
        registry.get("nonexistent")
    assert exc_info.value.code == "confidential_verifier_not_registered"


def test_register_rejects_verifier_without_verification_profile():
    class Bad:
        def verify(self, *a):
            return {}

    with pytest.raises(VerifierRegistryError):
        VerifierRegistry().register(Bad())


def test_register_rejects_verifier_without_verify_method():
    class Bad:
        verification_profile = "bad"

    with pytest.raises(VerifierRegistryError):
        VerifierRegistry().register(Bad())


def test_verification_profile_round_trips_as_an_opaque_capability_string():
    """Profile identifiers must describe capabilities/protocols,
    not vendors -- the registry treats verification_profile as an
    OPAQUE string key with no special-cased vendor channel, so even a
    vendor-shaped value would round-trip through it exactly like any
    other string, never validated or rewritten. Proven here with a
    synthetic vendor-shaped marker: the registry itself performs no
    identity-aware behavior at all -- neutrality is an application-
    level naming discipline, not a runtime filter."""
    registry = VerifierRegistry()
    synthetic_vendor_shaped_profile = "synthetic-vendor-co-attestation-v1"
    verifier = _fake_verifier(synthetic_vendor_shaped_profile)
    registry.register(verifier)
    assert registry.get(synthetic_vendor_shaped_profile) is verifier


def test_future_provider_verifier_swap_produces_identically_shaped_results():
    """PROVIDER SWAP SIMULATION (mirrors the equivalent test in the
    gateway's own test suite): two unrelated fake
    verifiers registered under different verification_profiles must
    produce identically-shaped VerificationResult dimension maps when
    driven through the exact same call shape -- core code never has to
    know which one it's talking to."""
    registry = VerifierRegistry()
    registry.register(_fake_verifier("tdx-gpu-attestation-v1"))
    registry.register(_fake_verifier("future-uae-attestation-v1"))

    session = ConfidentialSessionInfo(
        session_id="cs_1",
        model="m",
        crypto_suite="suite-v1",
        protocol_profile="confidential-e2ee-v1",
        verification_profile="tdx-gpu-attestation-v1",
        public_key_material="pk",
        expires_at="later",
    )
    evidence = EvidenceBundle(
        evidence_id="ev_1",
        provider_id="irrelevant",
        provider_instance_ref="inst_1",
        freshness_challenge_hex="aa" * 32,
        hardware_quote_present=True,
        gpu_evidence_present=True,
        expected_binding_hex=None,
        public_key_material_used=None,
        retrieved_at="now",
        verification_status="UNVERIFIED",
    )
    challenge = AttestationChallenge(nonce_hex="aa" * 32, byte_length=32, created_at="now")

    result_a = registry.get("tdx-gpu-attestation-v1").verify(session, evidence, challenge)
    result_b = registry.get("future-uae-attestation-v1").verify(session, evidence, challenge)

    assert set(result_a.keys()) == set(result_b.keys()) == set(Dimension)
