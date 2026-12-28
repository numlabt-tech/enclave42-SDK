"""Fail-closed verification policy evaluation.

The single hard rule this module exists to enforce: a REQUIRED
dimension that is FAILED, UNVERIFIED, UNKNOWN, or UNSUPPORTED means the
policy does not pass -- there is no "warn and continue" path. This
function is the ONLY place `PolicyEvaluation.passed` is computed;
core/session.py's encryption gate (see session.py) trusts nothing else.
"""

from __future__ import annotations

from typing import Mapping

from .types import Dimension, DimensionResult, DimensionState, NON_PASSING_STATES, PolicyEvaluation, VerificationPolicy


def evaluate_policy(
    policy: VerificationPolicy, dimensions: Mapping[Dimension, DimensionResult]
) -> PolicyEvaluation:
    failed_required = []
    missing_required = []

    for dimension in policy.required:
        result = dimensions.get(dimension)
        if result is None:
            # A required dimension the verifier didn't even report is
            # treated identically to UNKNOWN -- never silently ignored.
            missing_required.append(dimension)
            continue
        if result.state in NON_PASSING_STATES:
            failed_required.append(dimension)
        elif result.state is not DimensionState.VERIFIED:
            # Defensive: any state that is neither VERIFIED nor one of
            # the enumerated non-passing states is still NOT a pass --
            # fail closed on unrecognized states too.
            failed_required.append(dimension)

    passed = not failed_required and not missing_required
    return PolicyEvaluation(
        passed=passed,
        policy_name=policy.name,
        failed_required=tuple(failed_required),
        missing_required=tuple(missing_required),
    )
