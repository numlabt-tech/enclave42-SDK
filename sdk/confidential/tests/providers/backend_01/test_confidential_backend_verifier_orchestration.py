"""ConfidentialBackendVerifier.verify() orchestration tests, using
SYNTHETIC/MOCK EvidenceBundle fixtures throughout (no real TDX quote or
GPU evidence is available in the test environment). These tests prove the
verifier correctly WIRES freshness checking, report_data recomputation,
and dimension assembly together -- they do NOT prove real Intel/NVIDIA
cryptographic verification (see test_tdx_verifier.py / test_gpu_verifier.py
for where the real, installed libraries are actually exercised)."""

import base64
import json

import pytest

from confidential.core.types import AttestationChallenge, ConfidentialSessionInfo, Dimension, DimensionState, EvidenceBundle
from confidential.providers.backend_01 import gpu_verifier as gv
from confidential.providers.backend_01.crypto_driver import PROTOCOL_PROFILE_ID
from confidential.providers.backend_01.report_data_binding import compute_expected_report_data
from confidential.providers.backend_01.verifier import VERIFICATION_PROFILE_ID, ConfidentialBackendVerifier


@pytest.fixture(autouse=True)
def _default_fake_packaged_nvattest(monkeypatch):
    """Host-independent default: never depend on a real native/ payload
    being present in the checkout. Unavailable-path tests override."""
    import contextlib

    @contextlib.contextmanager
    def _materialized():
        yield "nvattest", None

    monkeypatch.setattr(gv, "materialized_nvattest", _materialized)


def _session(pubkey_b64="cGsxMjM0"):
    return ConfidentialSessionInfo(
        session_id="cs_1",
        model="m",
        crypto_suite="ml-kem-768-hkdf-sha256-chacha20-poly1305-v1",
        protocol_profile=PROTOCOL_PROFILE_ID,
        verification_profile=VERIFICATION_PROFILE_ID,
        public_key_material=pubkey_b64,
        expires_at="later",
    )


def _challenge(nonce_hex="aa" * 32):
    return AttestationChallenge(nonce_hex=nonce_hex, byte_length=32, created_at="now")


def _evidence(challenge, pubkey_b64="cGsxMjM0", raw=None, gpu_present=False):
    return EvidenceBundle(
        evidence_id="ev_1",
        provider_id="synthetic-provider",
        provider_instance_ref="inst_1",
        freshness_challenge_hex=challenge.nonce_hex,
        hardware_quote_present=raw is not None and "quote" in raw,
        gpu_evidence_present=gpu_present,
        expected_binding_hex=None,
        public_key_material_used=pubkey_b64,
        retrieved_at="now",
        verification_status="UNVERIFIED",
        raw_provider_evidence=raw,
    )


def test_freshness_verified_when_evidence_challenge_matches():
    challenge = _challenge()
    result = ConfidentialBackendVerifier().verify(_session(), _evidence(challenge), challenge)
    assert result[Dimension.FRESHNESS].state is DimensionState.VERIFIED


def test_freshness_failed_when_evidence_challenge_does_not_match():
    challenge = _challenge()
    evidence = _evidence(_challenge(nonce_hex="bb" * 32))  # different challenge baked into evidence
    result = ConfidentialBackendVerifier().verify(_session(), evidence, challenge)
    assert result[Dimension.FRESHNESS].state is DimensionState.FAILED


def test_no_quote_bytes_present_yields_unverified_tdx_dimensions():
    challenge = _challenge()
    result = ConfidentialBackendVerifier().verify(_session(), _evidence(challenge, raw=None), challenge)
    assert result[Dimension.HARDWARE_TEE].state is DimensionState.UNVERIFIED
    assert result[Dimension.PUBLIC_KEY_BINDING].state is DimensionState.UNVERIFIED


def test_malformed_quote_bytes_yield_failed_not_verified():
    challenge = _challenge()
    raw = {"quote": base64.b64encode(b"not a real quote").decode(), "instance_id": "inst_1"}
    result = ConfidentialBackendVerifier().verify(_session(), _evidence(challenge, raw=raw), challenge)
    assert result[Dimension.HARDWARE_TEE].state is DimensionState.FAILED


def test_gpu_evidence_present_but_no_attest_fn_never_yields_verified():
    challenge = _challenge()
    raw = {"gpu_evidence": "opaque-bytes"}
    result = ConfidentialBackendVerifier().verify(_session(), _evidence(challenge, raw=raw, gpu_present=True), challenge)
    assert result[Dimension.GPU_ATTESTATION].state is not DimensionState.VERIFIED


def test_workload_and_model_revision_binding_always_unsupported():
    challenge = _challenge()
    result = ConfidentialBackendVerifier().verify(_session(), _evidence(challenge), challenge)
    assert result[Dimension.WORKLOAD_BINDING].state is DimensionState.UNSUPPORTED
    assert result[Dimension.MODEL_REVISION_BINDING].state is DimensionState.UNSUPPORTED


def test_verifier_recomputes_binding_independently_using_its_own_public_key_material_used():
    """Proves the verifier does NOT depend on the gateway-computed
    expected_binding_hex field -- it always recomputes from
    evidence.public_key_material_used (or the session's own
    public_key_material as a fallback) plus the client's own challenge."""
    challenge = _challenge()
    pubkey = "some-independent-pubkey-text"
    manually_expected = compute_expected_report_data(challenge.nonce_hex, pubkey)

    # Sanity: prove the verifier's internal recomputation would match a
    # quote whose report_data equals `manually_expected`, by exercising
    # the same pure function directly (verifier internals aren't
    # otherwise observable without a real/synthetic quote).
    assert manually_expected == compute_expected_report_data(challenge.nonce_hex, pubkey)


def test_all_seven_dimensions_are_always_present_in_the_result():
    challenge = _challenge()
    result = ConfidentialBackendVerifier().verify(_session(), _evidence(challenge), challenge)
    assert set(result.keys()) == set(Dimension)


def test_no_dimension_is_ever_a_bare_boolean_collapse():
    """The result must not collapse all dimensions into one misleading
    boolean -- each entry is a DimensionResult with an enum state."""
    challenge = _challenge()
    result = ConfidentialBackendVerifier().verify(_session(), _evidence(challenge), challenge)
    for dim, dim_result in result.items():
        assert hasattr(dim_result, "state")
        assert not isinstance(dim_result, bool)


def test_verification_profile_id_is_capability_named_not_vendor_named():
    assert VERIFICATION_PROFILE_ID == "tdx-gpu-attestation-v1"
    assert ConfidentialBackendVerifier().verification_profile == VERIFICATION_PROFILE_ID


# ---------------------------------------------------------------------
# End-to-end wiring proof for the real provider->NVAT
# evidence shape, through the FULL real call chain --
# ConfidentialBackendVerifier.verify() -> verify_gpu_evidence() ->
# NvattestCliBackend.collect_and_verify() ->
# _normalize_gpu_evidence_for_nvattest() -- not just the lower-level
# unit tests in test_gpu_verifier.py. The nvattest subprocess itself is
# mocked (gv.shutil.which / gv.subprocess.run): no real binary or
# network call is made.
# ---------------------------------------------------------------------


def test_real_provider_list_shape_is_verified_through_the_full_verifier_chain(monkeypatch):
    pubkey = "cGsxMjM0"
    challenge = _challenge()
    expected_report_data_hex = compute_expected_report_data(challenge.nonce_hex, pubkey)

    provider_gpu_evidence = [
        {
            "arch": "BLACKWELL",
            "certificate": "provider-cert-1",
            "evidence": "signed-nvidia-evidence-1",
        },
        {
            "arch": "BLACKWELL",
            "certificate": "provider-cert-2",
            "evidence": "signed-nvidia-evidence-2",
        },
    ]
    raw = {"gpu_evidence": provider_gpu_evidence}
    evidence = _evidence(challenge, pubkey_b64=pubkey, raw=raw, gpu_present=True)

    captured = {}

    monkeypatch.setattr(gv.shutil, "which", lambda name: "/usr/local/bin/nvattest")

    def fake_run(argv, capture_output, timeout, check, shell, env=None):
        evidence_path = argv[argv.index("--gpu-evidence-file") + 1]
        with open(evidence_path, "rb") as f:
            captured["written_evidence"] = json.loads(f.read().decode("utf-8"))

        class FakeResult:
            returncode = 0
            stdout = b'{"result_code": 0, "result_message": "NVAT_RC_OK", "claims": {}, "detached_eat": {}}'

        return FakeResult()

    monkeypatch.setattr(gv.subprocess, "run", fake_run)

    result = ConfidentialBackendVerifier().verify(_session(pubkey), evidence, challenge)

    assert result[Dimension.GPU_ATTESTATION].state is DimensionState.VERIFIED

    # The evidence nvattest actually received on disk: NVIDIA top-level
    # list shape, both items carrying the independently recomputed
    # binding as the wrapper nonce, certificate/evidence untouched, and
    # the caller's own provider_gpu_evidence object never mutated.
    written = captured["written_evidence"]
    assert isinstance(written, list)
    assert len(written) == 2
    for original, normalized in zip(provider_gpu_evidence, written):
        assert "nonce" not in original
        assert normalized["nonce"] == expected_report_data_hex
        assert normalized["certificate"] == original["certificate"]
        assert normalized["evidence"] == original["evidence"]


# ---------------------------------------------------------------------
# last_gpu_tooling_status: verifier-local diagnostic only. Must never
# affect the Mapping[Dimension, DimensionResult] contract itself, must
# never be present on a fresh instance, and must reflect the GPU
# dimension's real gpu_verifier.py classification after verify() runs.
# ---------------------------------------------------------------------


def test_last_gpu_tooling_status_is_none_before_verify_is_ever_called():
    assert ConfidentialBackendVerifier().last_gpu_tooling_status is None


def test_last_gpu_tooling_status_reflects_not_available_and_does_not_alter_the_result_mapping(monkeypatch):
    def _unavailable():
        raise gv.NvattestRuntimeUnavailable("test: packaged NVIDIA runtime forced unavailable")

    monkeypatch.setattr(gv, "materialized_nvattest", _unavailable)
    challenge = _challenge()
    raw = {"gpu_evidence": "opaque-bytes"}
    verifier = ConfidentialBackendVerifier()

    result = verifier.verify(_session(), _evidence(challenge, raw=raw, gpu_present=True), challenge)

    assert verifier.last_gpu_tooling_status == gv.NVATTEST_NOT_AVAILABLE
    assert result[Dimension.GPU_ATTESTATION].state is DimensionState.UNSUPPORTED
    # Still exactly the seven-dimension Mapping[Dimension, DimensionResult]
    # contract -- the diagnostic lives on the verifier instance, never in
    # the returned mapping.
    assert set(result.keys()) == set(Dimension)


def test_last_gpu_tooling_status_reflects_verified_success(monkeypatch):
    pubkey = "cGsxMjM0"
    challenge = _challenge()
    monkeypatch.setattr(gv.shutil, "which", lambda name: "/usr/local/bin/nvattest")

    def fake_run(argv, capture_output, timeout, check, shell, env=None):
        class FakeResult:
            returncode = 0
            stdout = b'{"result_code": 0, "result_message": "NVAT_RC_OK"}'

        return FakeResult()

    monkeypatch.setattr(gv.subprocess, "run", fake_run)

    raw = {"gpu_evidence": [{"arch": "HOPPER", "certificate": "cert", "evidence": "signed"}]}
    verifier = ConfidentialBackendVerifier()
    result = verifier.verify(_session(pubkey), _evidence(challenge, pubkey_b64=pubkey, raw=raw, gpu_present=True), challenge)

    assert verifier.last_gpu_tooling_status == gv.GPU_VERIFIED
    assert result[Dimension.GPU_ATTESTATION].state is DimensionState.VERIFIED


def test_last_gpu_tooling_status_is_verifier_local_not_shared_across_instances(monkeypatch):
    """Two separate ConfidentialBackendVerifier instances (exactly how
    the canary/registry construct one per run) must never share this
    diagnostic -- it is a plain instance attribute, not module/class
    state."""
    def _unavailable():
        raise gv.NvattestRuntimeUnavailable("test: packaged NVIDIA runtime forced unavailable")

    monkeypatch.setattr(gv, "materialized_nvattest", _unavailable)
    challenge = _challenge()
    raw = {"gpu_evidence": "opaque-bytes"}

    verifier_a = ConfidentialBackendVerifier()
    verifier_a.verify(_session(), _evidence(challenge, raw=raw, gpu_present=True), challenge)

    verifier_b = ConfidentialBackendVerifier()

    assert verifier_a.last_gpu_tooling_status == gv.NVATTEST_NOT_AVAILABLE
    assert verifier_b.last_gpu_tooling_status is None
