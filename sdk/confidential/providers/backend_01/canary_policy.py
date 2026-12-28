"""The exact client verification policy the confidential backend's
evidence MUST pass BEFORE any encryption is permitted.

Required dimensions (all must reach DimensionState.VERIFIED, per
core/policy.py's own fail-closed evaluate_policy() -- FAILED,
UNVERIFIED, UNKNOWN, and UNSUPPORTED are all equally non-passing for a
REQUIRED dimension, never "warn and continue"):
  - FRESHNESS
  - HARDWARE_TEE
  - DEBUG_DISABLED
  - PUBLIC_KEY_BINDING
  - GPU_ATTESTATION

Deliberately NOT required: WORKLOAD_BINDING and MODEL_REVISION_BINDING.
providers/backend_01/verifier.py's own ConfidentialBackendVerifier already
reports both as UNSUPPORTED -- honestly, not UNVERIFIED -- because no
such binding exists in the underlying confidential backend attestation protocol at all (see that
module's own comment). Requiring them here would make this policy
permanently unsatisfiable by ANY real backend evidence, which would not
be a safety improvement -- it would just be a broken policy. They are
listed as `informational` instead: recorded in every VerificationResult
for visibility, never silently dropped, but never gating.
"""

from __future__ import annotations

from ...core.types import Dimension, VerificationPolicy

CANARY_VERIFICATION_POLICY = VerificationPolicy(
    name="confidential-backend-canary-v1",
    required=(
        Dimension.FRESHNESS,
        Dimension.HARDWARE_TEE,
        Dimension.DEBUG_DISABLED,
        Dimension.PUBLIC_KEY_BINDING,
        Dimension.GPU_ATTESTATION,
    ),
    optional=(),
    informational=(
        Dimension.WORKLOAD_BINDING,
        Dimension.MODEL_REVISION_BINDING,
    ),
)
