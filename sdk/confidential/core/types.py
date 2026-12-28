"""Provider-neutral type contracts for the Enclave42 confidential client.

Mirrors, on the client side of the trust boundary, the same
provider-neutrality discipline the gateway's type contracts follow: no
field or enum value here may name a
specific provider. A verifier PLUGIN (providers/backend_01/...) may use
these generic dimensions/states to describe backend-specific findings,
but the vocabulary itself stays generic so a future provider can reuse
it unchanged.
"""

from __future__ import annotations

import dataclasses
import enum
import time
from typing import Any, Mapping, Optional, Sequence


class Dimension(str, enum.Enum):
    """Independent verification dimensions. A VerificationResult MUST
    report one state per dimension -- never collapsed into a single
    boolean (see VerificationResult's own docstring)."""

    FRESHNESS = "freshness"
    HARDWARE_TEE = "hardware_tee"
    DEBUG_DISABLED = "debug_disabled"
    PUBLIC_KEY_BINDING = "public_key_binding"
    GPU_ATTESTATION = "gpu_attestation"
    WORKLOAD_BINDING = "workload_binding"
    MODEL_REVISION_BINDING = "model_revision_binding"


class DimensionState(str, enum.Enum):
    """Per-dimension result. VERIFIED may ONLY be produced by code that
    actually performed the corresponding cryptographic check against
    real evidence -- never merely because evidence was present, and
    never by a mock/test double outside its own explicitly-labeled
    orchestration-only tests (see tests/ for the mock-vs-real
    boundary)."""

    VERIFIED = "VERIFIED"
    FAILED = "FAILED"
    UNVERIFIED = "UNVERIFIED"
    UNSUPPORTED = "UNSUPPORTED"
    UNKNOWN = "UNKNOWN"


# Terminal fail-closed states: none of these may ever satisfy a
# REQUIRED policy dimension. Only VERIFIED does.
NON_PASSING_STATES = frozenset(
    {DimensionState.FAILED, DimensionState.UNVERIFIED, DimensionState.UNSUPPORTED, DimensionState.UNKNOWN}
)


@dataclasses.dataclass(frozen=True)
class DimensionResult:
    state: DimensionState
    detail: Optional[str] = None


@dataclasses.dataclass(frozen=True)
class ConfidentialSessionInfo:
    """The provider-neutral session shape a client receives from
    Enclave42's confidential session endpoint. Field names deliberately
    match the gateway's confidential session response body -- no
    resource identifier/instance identifier/nonce field exists here, by
    the same rule that applies gateway-side.

    `protocol_profile` and `verification_profile` are what select the
    plugins, so the application never has to supply a `provider_id`.
    Neither value may ever be a vendor name --
    both describe a CAPABILITY/PROTOCOL, exactly like
    `crypto_suite` already did (crypto_suite describes an algorithm
    combination; protocol_profile describes the wire-framing
    conventions built on top of it -- e.g. the backend's specific
    gzip+e2e_response_pk+HKDF-salt conventions -- and
    verification_profile describes the attestation mechanism, e.g.
    "TDX quote + NVIDIA GPU evidence"). A future provider could
    legitimately reuse the SAME crypto_suite/protocol_profile/
    verification_profile values as the backend, or define entirely new
    ones -- core code never branches on which."""

    session_id: str
    model: str
    crypto_suite: str
    protocol_profile: str
    verification_profile: str
    public_key_material: str  # base64 text, as received -- never decoded here.
    expires_at: str
    capabilities: Mapping[str, Any] = dataclasses.field(default_factory=dict)
    # Single evidence lifecycle, additive field:
    # the ONE freshness challenge the Gateway itself generated and
    # committed to for this session, at session-creation time -- the
    # SAME challenge the Gateway's own (single) provider evidence
    # acquisition uses, and the SAME value the evidence endpoint later
    # reports back as freshness_challenge_hex. Optional/backward-
    # compatible (None for a Gateway response that predates this field,
    # or a caller-built fixture that never set it) -- see core/session.py's
    # own request_evidence() for how its presence is used: when set, it
    # takes precedence over whatever challenge the caller itself passes
    # in, so a caller-invented challenge can never silently substitute
    # for the Gateway's own authoritative one.
    session_attestation_challenge: Optional["AttestationChallenge"] = None
    # Execution model, additive field:
    # the provider-neutral model identifier the Confidential runtime
    # actually expects INSIDE the E2EE plaintext request -- never the
    # same value as `model` (the PUBLIC Enclave42 model id the customer
    # requested). Sourced by the Gateway's session route from the SAME
    # authoritative selector it already resolved `model` against; this
    # dataclass performs no mapping of its own, and none should ever be
    # added here or anywhere else in this SDK -- see
    # compat/openai_like_client.py's module docstring for the one place
    # this field is actually consumed (the OpenAI-like compatibility
    # layer's plaintext assembly). Optional/backward-compatible (None
    # for a Gateway response that predates this field, or a hand-built/
    # older fixture) -- this core, generic ConfidentialSessionClient
    # never requires it; only the compat layer does, and it fails
    # closed on its own when absent (see that module).
    execution_model: Optional[str] = None


@dataclasses.dataclass(frozen=True)
class AttestationChallenge:
    """A fresh, client-generated freshness value. See core/challenge.py
    for generation; this is just the carried value."""

    nonce_hex: str
    byte_length: int
    created_at: str


@dataclasses.dataclass(frozen=True)
class VerificationPolicy:
    """Generic, configurable policy -- NOT a hardcoded product default.
    A caller builds whatever policy fits; verify-before-encrypt (see
    core/session.py) always evaluates fail-closed regardless of which
    policy is supplied."""

    name: str
    required: Sequence[Dimension] = ()
    optional: Sequence[Dimension] = ()
    informational: Sequence[Dimension] = ()


@dataclasses.dataclass(frozen=True)
class PolicyEvaluation:
    passed: bool
    policy_name: str
    failed_required: Sequence[Dimension]
    missing_required: Sequence[Dimension]


@dataclasses.dataclass(frozen=True)
class VerificationResult:
    """Structured result a Security Receipt can render.
    Deliberately excludes: private keys, plaintext, raw prompt/output.
    Raw attestation evidence is NOT a field here -- callers that want
    it must retain it themselves, explicitly, outside this structure."""

    session_id: str
    verified_at: str
    challenge_reference: str  # the challenge's own hex text -- not a
    # secret, safe to surface as-is (see core/challenge.py).
    crypto_suite: str
    verification_profile: str  # Used instead of a `provider_id`
    # field -- describes the VERIFICATION MECHANISM used (e.g.
    # "tdx-gpu-attestation-v1"), never a vendor name. See
    # ConfidentialSessionInfo's own docstring for the full rationale.
    dimensions: Mapping[Dimension, DimensionResult]
    policy_name: str
    policy_passed: bool

    @staticmethod
    def now_iso() -> str:
        return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())

    def to_serializable(self) -> dict:
        """Explicit, allow-listed serialization -- never a blanket
        `dataclasses.asdict`, so a field added later can't silently
        leak into a persisted/transmitted receipt without a deliberate
        edit here."""
        return {
            "session_id": self.session_id,
            "verified_at": self.verified_at,
            "challenge_reference": self.challenge_reference,
            "crypto_suite": self.crypto_suite,
            "verification_profile": self.verification_profile,
            "dimensions": {d.value: {"state": r.state.value, "detail": r.detail} for d, r in self.dimensions.items()},
            "policy_name": self.policy_name,
            "policy_passed": self.policy_passed,
        }


@dataclasses.dataclass(frozen=True)
class EvidenceBundle:
    """What the client received from Enclave42's evidence endpoint --
    mirrors the gateway's own ConfidentialEvidence shape, consumed here
    on the client side of the trust boundary. Provider-specific raw
    material stays opaque in `raw_provider_evidence`."""

    evidence_id: str
    provider_id: str
    provider_instance_ref: str
    freshness_challenge_hex: str
    hardware_quote_present: bool
    gpu_evidence_present: bool
    expected_binding_hex: Optional[str]  # SERVER-COMPUTED, diagnostic
    # only -- see providers/backend_01/report_data_binding.py's own
    # docstring for why the client recomputes this independently rather
    # than trusting this field.
    public_key_material_used: Optional[str]
    retrieved_at: str
    verification_status: str  # RETRIEVED / UNVERIFIED / FAILED, per
    # the gateway's own EvidenceVerificationStatus -- never VERIFIED.
    raw_provider_evidence: Any = None
