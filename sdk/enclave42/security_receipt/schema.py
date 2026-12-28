#!/usr/bin/env python3
"""ENCLAVE42 -- Security Receipt V1 strict allowlisted schema, Python
side, implemented INDEPENDENTLY from the Enclave42 gateway's schema.

Design points: a strict allowlist (unknown fields are rejected);
usage.trust is a closed single-value enum; attestation is required, with
mandatory-VERIFIED product dimensions plus provider-neutral
informational dimensions; no instance-binding claim; no `detail` free
text; an explicit session_ref cross-object binding; and a
public_key_fingerprint.
"""

from __future__ import annotations

import re
from datetime import datetime, timezone


class SecurityReceiptValidationError(ValueError):
    pass


def _fail(message: str):
    raise SecurityReceiptValidationError(message)


def _assert_plain_object(value, path):
    if not isinstance(value, dict):
        _fail(f"{path}: expected a plain object.")


def _assert_exact_keys(value, path, required_keys, optional_keys=()):
    _assert_plain_object(value, path)
    allowed = set(required_keys) | set(optional_keys)
    for key in value.keys():
        if key not in allowed:
            _fail(f'{path}: unknown/forbidden field "{key}".')
    for key in required_keys:
        if key not in value:
            _fail(f'{path}: missing required field "{key}".')


def _assert_const_string(value, path, expected):
    if not isinstance(value, str) or value != expected:
        _fail(f'{path}: expected the exact constant string "{expected}".')


def _assert_pattern_string(value, path, pattern, min_length=1, max_length=4096):
    if not isinstance(value, str):
        _fail(f"{path}: expected a string.")
    if len(value) < min_length or len(value) > max_length:
        _fail(f"{path}: length out of bounds.")
    if not pattern.match(value):
        _fail(f"{path}: does not match the required pattern.")


def _assert_non_negative_integer(value, path, max_value=2**53 - 1):
    # bool is a subclass of int in Python -- explicitly excluded so a
    # JSON `true`/`false` can never silently pass an integer check.
    if isinstance(value, bool) or not isinstance(value, int) or value < 0 or value > max_value:
        _fail(f"{path}: expected a non-negative integer.")


def _assert_const_boolean(value, path, expected):
    if not isinstance(value, bool) or value is not expected:
        _fail(f"{path}: expected the exact constant boolean {expected}.")


def _assert_dimension_result(value, path, required_state):
    """One attestation dimension: {"state": ...} ONLY -- no `detail`.
    The schema never signs the SDK's optional free-text detail field:
    a signed receipt carries only closed-vocabulary values."""
    _assert_exact_keys(value, path, ["state"])
    _assert_const_string(value["state"], f"{path}.state", required_state)


DIMENSION_STATES = ("VERIFIED", "FAILED", "UNVERIFIED", "UNSUPPORTED", "UNKNOWN")


def _assert_dimension_result_any_state(value, path):
    """Informational dimension: {"state": ...} where state is ANY member
    of the closed DimensionState vocabulary, not a fixed constant."""
    _assert_exact_keys(value, path, ["state"])
    if not isinstance(value["state"], str) or value["state"] not in DIMENSION_STATES:
        _fail(f'{path}.state: expected one of {", ".join(DIMENSION_STATES)}.')


RECEIPT_ID_PATTERN = re.compile(r"^rcpt_[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$")
SESSION_REF_PATTERN = re.compile(r"^cs_[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$")
TIMESTAMP_PATTERN = re.compile(r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}\.\d{3}Z$")
MODEL_ID_PATTERN = re.compile(r"^[A-Za-z0-9._/-]+$")
TRANSPORT_PROTOCOL_PATTERN = re.compile(r"^[a-z0-9]+(-[a-z0-9]+)*$")
CHARGED_USD_PATTERN = re.compile(r"^\d{1,18}\.\d{8}$")
KEY_ID_PATTERN = re.compile(r"^[A-Za-z0-9._-]{1,128}$")
PAYLOAD_HASH_PATTERN = re.compile(r"^sha256:[0-9a-f]{64}$")
VERIFICATION_PROFILE_PATTERN = re.compile(r"^[a-z0-9]+(-[a-z0-9]+)*$")
POLICY_NAME_PATTERN = re.compile(r"^[a-z0-9]+(-[a-z0-9]+)*$")
CHALLENGE_REFERENCE_PATTERN = re.compile(r"^([0-9a-f]{2}){16,64}$")
EVIDENCE_DIGEST_PATTERN = re.compile(r"^sha256:[0-9a-f]{64}$")
SHA256_DIGEST_PATTERN = re.compile(r"^sha256:[0-9a-f]{64}$")
SIGNATURE_PATTERN = re.compile(r"^[A-Za-z0-9_-]{86}$")

SUPPORTED_RECEIPT_VERSIONS = ("1.0",)
SUPPORTED_SIGNATURE_ALGORITHMS = ("Ed25519",)


def _assert_valid_timestamp(value, path):
    _assert_pattern_string(value, path, TIMESTAMP_PATTERN, min_length=24, max_length=24)
    try:
        parsed = datetime.strptime(value, "%Y-%m-%dT%H:%M:%S.%fZ").replace(tzinfo=timezone.utc)
    except ValueError:
        _fail(f"{path}: not a valid, canonically-formatted UTC timestamp.")
        return
    reformatted = parsed.strftime("%Y-%m-%dT%H:%M:%S.") + f"{parsed.microsecond // 1000:03d}Z"
    if reformatted != value:
        _fail(f"{path}: not a valid, canonically-formatted UTC timestamp.")


def validate_receipt_payload(payload):
    """Validates the SIGNED portion of a receipt envelope:
    { receipt_version, receipt }. Raises SecurityReceiptValidationError
    on any violation."""
    _assert_exact_keys(payload, "$", ["receipt_version", "receipt"])

    if not isinstance(payload.get("receipt_version"), str) or payload["receipt_version"] not in SUPPORTED_RECEIPT_VERSIONS:
        _fail(f'$.receipt_version: unsupported receipt version "{payload.get("receipt_version")}".')

    receipt = payload["receipt"]
    _assert_exact_keys(receipt, "$.receipt", ["receipt_id", "issued_at", "execution", "confidentiality", "attestation", "usage", "billing"])

    _assert_pattern_string(receipt["receipt_id"], "$.receipt.receipt_id", RECEIPT_ID_PATTERN, 41, 41)
    _assert_valid_timestamp(receipt["issued_at"], "$.receipt.issued_at")

    execution = receipt["execution"]
    _assert_exact_keys(execution, "$.receipt.execution", ["session_ref", "model", "dispatch_started_at", "completed_at", "outcome"])
    _assert_pattern_string(execution["session_ref"], "$.receipt.execution.session_ref", SESSION_REF_PATTERN, 39, 39)
    _assert_pattern_string(execution["model"], "$.receipt.execution.model", MODEL_ID_PATTERN, 1, 256)
    _assert_valid_timestamp(execution["dispatch_started_at"], "$.receipt.execution.dispatch_started_at")
    _assert_valid_timestamp(execution["completed_at"], "$.receipt.execution.completed_at")
    _assert_const_string(execution["outcome"], "$.receipt.execution.outcome", "COMPLETED")
    if execution["completed_at"] < execution["dispatch_started_at"]:
        _fail("$.receipt.execution: completed_at precedes dispatch_started_at.")

    confidentiality = receipt["confidentiality"]
    _assert_exact_keys(confidentiality, "$.receipt.confidentiality", ["transport_protocol", "session_state_at_issuance"])
    _assert_pattern_string(confidentiality["transport_protocol"], "$.receipt.confidentiality.transport_protocol", TRANSPORT_PROTOCOL_PATTERN, 1, 128)
    _assert_const_string(confidentiality["session_state_at_issuance"], "$.receipt.confidentiality.session_state_at_issuance", "CONSUMED")

    attestation = receipt["attestation"]
    _assert_exact_keys(
        attestation,
        "$.receipt.attestation",
        [
            "session_ref",
            "verification_profile",
            "verified_at",
            "challenge_reference",
            "policy_name",
            "policy_passed",
            "public_key_fingerprint",
            "evidence_digest",
            "dimensions",
        ],
    )
    _assert_pattern_string(attestation["session_ref"], "$.receipt.attestation.session_ref", SESSION_REF_PATTERN, 39, 39)
    # Explicit cross-object invariant: the attestation must refer to
    # the exact session the execution ran under.
    if attestation["session_ref"] != execution["session_ref"]:
        _fail("$.receipt.attestation.session_ref: must equal $.receipt.execution.session_ref exactly.")
    _assert_pattern_string(attestation["verification_profile"], "$.receipt.attestation.verification_profile", VERIFICATION_PROFILE_PATTERN, 1, 128)
    _assert_valid_timestamp(attestation["verified_at"], "$.receipt.attestation.verified_at")
    _assert_pattern_string(attestation["challenge_reference"], "$.receipt.attestation.challenge_reference", CHALLENGE_REFERENCE_PATTERN, 32, 128)
    _assert_pattern_string(attestation["policy_name"], "$.receipt.attestation.policy_name", POLICY_NAME_PATTERN, 1, 128)
    # V1 is success-only: a receipt is only issued for a passed policy.
    _assert_const_boolean(attestation["policy_passed"], "$.receipt.attestation.policy_passed", True)
    _assert_pattern_string(attestation["public_key_fingerprint"], "$.receipt.attestation.public_key_fingerprint", SHA256_DIGEST_PATTERN, 71, 71)
    _assert_pattern_string(attestation["evidence_digest"], "$.receipt.attestation.evidence_digest", EVIDENCE_DIGEST_PATTERN, 71, 71)

    dimensions = attestation["dimensions"]
    _assert_exact_keys(
        dimensions,
        "$.receipt.attestation.dimensions",
        ["freshness", "hardware_tee", "debug_disabled", "public_key_binding", "gpu_attestation", "workload_binding", "model_revision_binding"],
    )
    _assert_dimension_result(dimensions["freshness"], "$.receipt.attestation.dimensions.freshness", "VERIFIED")
    _assert_dimension_result(dimensions["hardware_tee"], "$.receipt.attestation.dimensions.hardware_tee", "VERIFIED")
    _assert_dimension_result(dimensions["debug_disabled"], "$.receipt.attestation.dimensions.debug_disabled", "VERIFIED")
    _assert_dimension_result(dimensions["public_key_binding"], "$.receipt.attestation.dimensions.public_key_binding", "VERIFIED")
    _assert_dimension_result(dimensions["gpu_attestation"], "$.receipt.attestation.dimensions.gpu_attestation", "VERIFIED")
    # Informational, provider-neutral -- ANY closed-vocabulary state is
    # schema-valid. A provider-
    # specific fixture asserting backend_01 stays UNSUPPORTED today
    # belongs in that provider's own tests, not this generic schema.
    _assert_dimension_result_any_state(dimensions["workload_binding"], "$.receipt.attestation.dimensions.workload_binding")
    _assert_dimension_result_any_state(dimensions["model_revision_binding"], "$.receipt.attestation.dimensions.model_revision_binding")

    usage = receipt["usage"]
    _assert_exact_keys(usage, "$.receipt.usage", ["input_tokens", "output_tokens", "total_tokens", "trust"])
    _assert_non_negative_integer(usage["input_tokens"], "$.receipt.usage.input_tokens", 10_000_000_000)
    _assert_non_negative_integer(usage["output_tokens"], "$.receipt.usage.output_tokens", 10_000_000_000)
    _assert_non_negative_integer(usage["total_tokens"], "$.receipt.usage.total_tokens", 20_000_000_000)
    if usage["total_tokens"] != usage["input_tokens"] + usage["output_tokens"]:
        _fail("$.receipt.usage: total_tokens must equal input_tokens + output_tokens.")
    _assert_const_string(usage["trust"], "$.receipt.usage.trust", "PROVIDER_REPORTED")

    billing = receipt["billing"]
    _assert_exact_keys(billing, "$.receipt.billing", ["settlement_state"], ["charged_usd"])
    _assert_const_string(billing["settlement_state"], "$.receipt.billing.settlement_state", "settled")
    if "charged_usd" in billing:
        _assert_pattern_string(billing["charged_usd"], "$.receipt.billing.charged_usd", CHARGED_USD_PATTERN, 10, 27)


def validate_integrity_envelope(integrity):
    _assert_exact_keys(integrity, "$.integrity", ["algorithm", "key_id", "payload_hash", "signature"])
    if not isinstance(integrity.get("algorithm"), str) or integrity["algorithm"] not in SUPPORTED_SIGNATURE_ALGORITHMS:
        _fail(f'$.integrity.algorithm: unsupported signature algorithm "{integrity.get("algorithm")}".')
    _assert_pattern_string(integrity["key_id"], "$.integrity.key_id", KEY_ID_PATTERN, 1, 128)
    _assert_pattern_string(integrity["payload_hash"], "$.integrity.payload_hash", PAYLOAD_HASH_PATTERN, 71, 71)
    _assert_pattern_string(integrity["signature"], "$.integrity.signature", SIGNATURE_PATTERN, 86, 86)


def validate_receipt_envelope(envelope):
    _assert_exact_keys(envelope, "$", ["receipt_version", "receipt", "integrity"])
    validate_receipt_payload({"receipt_version": envelope["receipt_version"], "receipt": envelope["receipt"]})
    validate_integrity_envelope(envelope["integrity"])
