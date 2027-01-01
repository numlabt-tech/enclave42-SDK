"""ConfidentialBackendVerifier -- implements core.verifier.ConfidentialVerifier.

This is the ONLY module (besides its sibling files in this same
providers/backend_01/ directory) allowed to know the backend's own evidence field
names (quote, gpu_evidence, td_attributes, etc.) or orchestrate the
backend-specific verification pipeline. Its public surface -- the
`verify()` method's signature and return shape -- is entirely defined
by core.verifier.ConfidentialVerifier and core.types.Dimension/
DimensionResult, so a future provider's verifier plugs into the exact
same core/session.py flow.
"""

from __future__ import annotations

import base64
import json
from concurrent.futures import ThreadPoolExecutor
from typing import Mapping

from ...core.types import (
    AttestationChallenge,
    ConfidentialSessionInfo,
    Dimension,
    DimensionResult,
    DimensionState,
    EvidenceBundle,
)
from .gpu_verifier import verify_gpu_evidence_with_tooling_status
from .report_data_binding import compute_expected_report_data, compute_expected_workload_report_data
from .tdx_verifier import verify_tdx_evidence


def _decode_quote_bytes(raw_provider_evidence) -> bytes | None:
    if not isinstance(raw_provider_evidence, dict):
        return None
    quote_b64 = raw_provider_evidence.get("quote")
    if not quote_b64:
        return None
    try:
        return base64.b64decode(quote_b64)
    except Exception:  # noqa: BLE001 - malformed base64 is a parse failure, not a crash
        return None


def _parse_workload(value):
    if isinstance(value, dict):
        return value
    if isinstance(value, str):
        try:
            parsed = json.loads(value)
        except ValueError:
            return None
        return parsed if isinstance(parsed, dict) else None
    return None


def _resolve_tdx_report_data(raw_provider_evidence, legacy_report_data_hex: str, nonce_hex: str, e2e_pubkey_base64: str):
    """Returns (expected_report_data_hex, error) for the layout the evidence
    uses. No `workload`: the legacy layout. `workload` present: the workload
    layout only. There is no fallback between the two, so evidence cannot
    pick whichever layout happens to match."""
    raw = raw_provider_evidence if isinstance(raw_provider_evidence, dict) else {}
    if raw.get("workload") is None:
        return legacy_report_data_hex, None
    workload = _parse_workload(raw.get("workload"))
    if workload is None:
        return None, "workload is present but malformed"
    try:
        return (
            compute_expected_workload_report_data(
                nonce_hex=nonce_hex,
                e2e_pubkey_base64=e2e_pubkey_base64,
                image_digest=workload.get("image_digest"),
                deployment_id=workload.get("deployment_id"),
                config_id=workload.get("config_id"),
                gpu_evidence_raw=raw.get("gpu_evidence_raw"),
                nvswitch_evidence_raw=raw.get("nvswitch_evidence_raw"),
            ),
            None,
        )
    except ValueError as exc:
        return None, f"workload report_data inputs are malformed: {exc}"


VERIFICATION_PROFILE_ID = "tdx-gpu-attestation-v1"


class ConfidentialBackendVerifier:
    # The registry key is a capability-describing profile id, never the
    # vendor name -- see core/verifier.py's own docstring.
    verification_profile = VERIFICATION_PROFILE_ID

    def __init__(self) -> None:
        # Verifier-local diagnostic only (see gpu_verifier.py's
        # GPU_TOOLING_STATUS_VALUES) -- never part of the
        # ConfidentialVerifier.verify() contract (Mapping[Dimension,
        # DimensionResult]), never read by core/session.py or
        # core/policy.py, last-call-wins. Set at the end of verify().
        self.last_gpu_tooling_status: str | None = None

    def verify(
        self,
        session: ConfidentialSessionInfo,
        evidence: EvidenceBundle,
        challenge: AttestationChallenge,
    ) -> Mapping[Dimension, DimensionResult]:
        # Freshness: core/session.py's request_evidence() already
        # rejects a challenge mismatch before verify() is ever reached,
        # but this verifier re-checks independently -- defense in
        # depth, never assumes a caller upstream got it right.
        if evidence.freshness_challenge_hex != challenge.nonce_hex:
            freshness = DimensionResult(DimensionState.FAILED, "evidence's challenge does not match the client's own")
        else:
            freshness = DimensionResult(DimensionState.VERIFIED, "evidence matches the client-generated challenge")

        # Independently recomputed -- NEVER trusts
        # evidence.expected_binding_hex (the gateway's own precomputed
        # value) as sufficient proof; that field, if present, is only
        # ever used here as an optional cross-check for operator
        # debugging, never as the actual comparison input.
        e2e_pubkey_base64 = evidence.public_key_material_used or session.public_key_material
        expected_report_data_hex = compute_expected_report_data(
            nonce_hex=challenge.nonce_hex,
            e2e_pubkey_base64=e2e_pubkey_base64,
        )
        # The GPU nonce is always the legacy value above. The TDX quote uses
        # the layout the evidence declares (see _resolve_tdx_report_data).
        tdx_report_data_hex, tdx_binding_error = _resolve_tdx_report_data(
            evidence.raw_provider_evidence, expected_report_data_hex, challenge.nonce_hex, e2e_pubkey_base64
        )

        # TDX DCAP and NVIDIA NVAT consume the same immutable session binding
        # but verify distinct evidence. Run concurrently to avoid wasting the
        # provider's short nonce/session TTL. Both results are mandatory.
        # The context manager joins both workers before returning/raising;
        # no inferred or skipped dimension can become VERIFIED.
        quote_bytes = _decode_quote_bytes(evidence.raw_provider_evidence)
        gpu_evidence_raw = (
            evidence.raw_provider_evidence.get("gpu_evidence")
            if isinstance(evidence.raw_provider_evidence, dict)
            else None
        )
        with ThreadPoolExecutor(max_workers=2, thread_name_prefix="enclave42-attest") as pool:
            tdx_future = pool.submit(verify_tdx_evidence, quote_bytes, tdx_report_data_hex or expected_report_data_hex)
            gpu_future = pool.submit(
                verify_gpu_evidence_with_tooling_status,
                gpu_evidence_present=evidence.gpu_evidence_present,
                expected_report_data_hex=expected_report_data_hex,
                gpu_evidence=gpu_evidence_raw,
            )
            tdx_dimensions = tdx_future.result()
            gpu_attestation, gpu_tooling_status = gpu_future.result()
        self.last_gpu_tooling_status = gpu_tooling_status
        if tdx_binding_error is not None:
            tdx_dimensions = dict(tdx_dimensions)
            tdx_dimensions[Dimension.PUBLIC_KEY_BINDING] = DimensionResult(DimensionState.FAILED, tdx_binding_error)

        # UNSUPPORTED, never UNVERIFIED (UNVERIFIED would imply "we could
        # check but didn't"). With the workload layout the attested image,
        # deployment and config ids are hashed into report_data, but the client
        # has no trusted expected value to compare them to yet.
        workload_binding = DimensionResult(
            DimensionState.UNSUPPORTED, "the client has no trusted expected workload identity to compare the attested one to"
        )
        model_revision_binding = DimensionResult(
            DimensionState.UNSUPPORTED, "no model-revision binding exists in the underlying confidential backend attestation protocol"
        )

        return {
            Dimension.FRESHNESS: freshness,
            Dimension.HARDWARE_TEE: tdx_dimensions[Dimension.HARDWARE_TEE],
            Dimension.DEBUG_DISABLED: tdx_dimensions[Dimension.DEBUG_DISABLED],
            Dimension.PUBLIC_KEY_BINDING: tdx_dimensions[Dimension.PUBLIC_KEY_BINDING],
            Dimension.GPU_ATTESTATION: gpu_attestation,
            Dimension.WORKLOAD_BINDING: workload_binding,
            Dimension.MODEL_REVISION_BINDING: model_revision_binding,
        }
