"""SDK contract compatibility test, Python side. Reads the canonical
gateway session response fixture
(confidential/tests/fixtures/confidential_session_response.canonical.json),
which the gateway's own test suite also consumes, so the two schemas
cannot silently diverge without a test catching it.
"""

import json
import os
import pathlib

import pytest

from confidential.core.types import ConfidentialSessionInfo

# ENCLAVE42_TEST_REPO_ROOT (test-only): see test_public_client.py for
# why this file cannot always infer the repository root from its own
# __file__ nesting depth once the installed-wheel CI step copies it.
_raw_test_repo_root = os.environ.get("ENCLAVE42_TEST_REPO_ROOT")
if _raw_test_repo_root:
    REPO_ROOT = pathlib.Path(_raw_test_repo_root).resolve()
else:
    REPO_ROOT = pathlib.Path(__file__).resolve().parents[3]

FIXTURE_PATH = (
    REPO_ROOT
    / "sdk"
    / "confidential"
    / "tests"
    / "fixtures"
    / "confidential_session_response.canonical.json"
)


def _load_fixture():
    with open(FIXTURE_PATH) as f:
        raw = json.load(f)
    raw.pop("_comment", None)
    return raw


def test_fixture_file_is_reachable_from_the_sdk_side():
    assert FIXTURE_PATH.exists(), f"canonical fixture not found at {FIXTURE_PATH}"


def test_every_required_field_maps_onto_confidentialsessioninfo_with_no_provider_id():
    fixture = _load_fixture()

    # Every field ConfidentialSessionInfo requires must be present in
    # the fixture, under the EXACT same name -- a direct, unmapped
    # construction call (no translation layer) is the strongest
    # possible proof of compatibility.
    session_info = ConfidentialSessionInfo(
        session_id=fixture["session_id"],
        model=fixture["model"],
        crypto_suite=fixture["crypto_suite"],
        protocol_profile=fixture["protocol_profile"],
        verification_profile=fixture["verification_profile"],
        public_key_material=fixture["public_key_material"],
        expires_at=fixture["expires_at"],
        capabilities=fixture["capabilities"],
    )

    assert session_info.session_id == fixture["session_id"]
    assert session_info.protocol_profile == "confidential-e2ee-v1"
    assert session_info.verification_profile == "tdx-gpu-attestation-v1"
    assert session_info.capabilities == fixture["capabilities"]


def test_session_attestation_challenge_is_optional_and_additive():
    """The canonical fixture (shared with the gateway's own test suite,
    for a route that does not mint this field) deliberately omits
    session_attestation_challenge, proving the field is genuinely
    OPTIONAL, not silently required. A Gateway response that DOES include
    it (the production session-creation path) must still map cleanly
    onto ConfidentialSessionInfo."""
    fixture = _load_fixture()
    assert "session_attestation_challenge" not in fixture

    session_info = ConfidentialSessionInfo(
        session_id=fixture["session_id"],
        model=fixture["model"],
        crypto_suite=fixture["crypto_suite"],
        protocol_profile=fixture["protocol_profile"],
        verification_profile=fixture["verification_profile"],
        public_key_material=fixture["public_key_material"],
        expires_at=fixture["expires_at"],
        capabilities=fixture["capabilities"],
    )
    assert session_info.session_attestation_challenge is None

    from confidential.core.types import AttestationChallenge

    with_challenge = ConfidentialSessionInfo(
        session_id=fixture["session_id"],
        model=fixture["model"],
        crypto_suite=fixture["crypto_suite"],
        protocol_profile=fixture["protocol_profile"],
        verification_profile=fixture["verification_profile"],
        public_key_material=fixture["public_key_material"],
        expires_at=fixture["expires_at"],
        capabilities=fixture["capabilities"],
        session_attestation_challenge=AttestationChallenge(nonce_hex="aa" * 32, byte_length=32, created_at="now"),
    )
    assert with_challenge.session_attestation_challenge.nonce_hex == "aa" * 32


def test_fixture_requires_no_provider_id_field_and_construction_does_not_either():
    """ConfidentialSessionInfo has no provider_id field at all (dataclass
    field introspection) -- and the fixture doesn't supply one either."""
    import dataclasses

    field_names = {f.name for f in dataclasses.fields(ConfidentialSessionInfo)}
    assert "provider_id" not in field_names
    assert "provider" not in field_names

    fixture = _load_fixture()
    assert "provider_id" not in fixture
    assert "provider" not in fixture
