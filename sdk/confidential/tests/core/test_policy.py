import pytest

from confidential.core.policy import evaluate_policy
from confidential.core.types import Dimension, DimensionResult, DimensionState, VerificationPolicy

REQUIRED_POLICY = VerificationPolicy(
    name="test-required-policy",
    required=(Dimension.HARDWARE_TEE, Dimension.DEBUG_DISABLED, Dimension.PUBLIC_KEY_BINDING),
    optional=(Dimension.GPU_ATTESTATION,),
    informational=(Dimension.WORKLOAD_BINDING, Dimension.MODEL_REVISION_BINDING),
)


def _dims(**overrides):
    base = {d: DimensionResult(DimensionState.VERIFIED) for d in Dimension}
    for k, v in overrides.items():
        base[Dimension[k.upper()]] = DimensionResult(v)
    return base


def test_all_required_verified_passes():
    result = evaluate_policy(REQUIRED_POLICY, _dims())
    assert result.passed is True
    assert result.failed_required == ()
    assert result.missing_required == ()


@pytest.mark.parametrize("state", [DimensionState.FAILED, DimensionState.UNVERIFIED, DimensionState.UNKNOWN, DimensionState.UNSUPPORTED])
def test_required_dimension_in_any_non_verified_state_fails_closed(state):
    dims = _dims(hardware_tee=state)
    result = evaluate_policy(REQUIRED_POLICY, dims)
    assert result.passed is False
    assert Dimension.HARDWARE_TEE in result.failed_required


def test_required_dimension_missing_entirely_fails_closed():
    dims = _dims()
    del dims[Dimension.DEBUG_DISABLED]
    result = evaluate_policy(REQUIRED_POLICY, dims)
    assert result.passed is False
    assert Dimension.DEBUG_DISABLED in result.missing_required


def test_optional_dimension_failing_does_not_fail_the_policy():
    dims = _dims(gpu_attestation=DimensionState.UNSUPPORTED)
    result = evaluate_policy(REQUIRED_POLICY, dims)
    assert result.passed is True


def test_informational_dimension_unverified_does_not_fail_the_policy():
    dims = _dims(workload_binding=DimensionState.UNSUPPORTED, model_revision_binding=DimensionState.UNSUPPORTED)
    result = evaluate_policy(REQUIRED_POLICY, dims)
    assert result.passed is True


def test_no_warn_and_continue_default_multiple_required_failures_all_reported():
    dims = _dims(hardware_tee=DimensionState.FAILED, debug_disabled=DimensionState.UNVERIFIED)
    result = evaluate_policy(REQUIRED_POLICY, dims)
    assert result.passed is False
    assert Dimension.HARDWARE_TEE in result.failed_required
    assert Dimension.DEBUG_DISABLED in result.failed_required
