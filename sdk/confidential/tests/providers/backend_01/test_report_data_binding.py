"""Deterministic test vectors for the underlying confidential backend report_data binding
formula -- same vectors used by the Enclave42 gateway's own test suite,
recomputed here independently in
Python via hashlib directly (not merely re-calling the module under
test), so a bug in this module's own hashing would actually be caught."""

import hashlib

import pytest

from confidential.providers.backend_01.report_data_binding import compute_expected_report_data, report_data_matches


def _independent_expected_hash(nonce_hex: str, pubkey_b64: str) -> str:
    return hashlib.sha256((nonce_hex + pubkey_b64).encode("utf-8")).hexdigest()


@pytest.mark.parametrize(
    "nonce_hex,pubkey_b64",
    [
        ("00" * 32, "AAAAAAAAAAAAAAAAAAAAAA=="),
        ("abcdef0123456789" * 4, "bXktdGVzdC1wdWJrZXktdmFsdWU="),
        ("ff" * 32, "x"),
    ],
)
def test_matches_independently_computed_sha256(nonce_hex, pubkey_b64):
    result = compute_expected_report_data(nonce_hex, pubkey_b64)
    assert len(result) == 64
    assert result == _independent_expected_hash(nonce_hex, pubkey_b64)


def test_fixed_regression_vector_matches_the_javascript_side():
    """Same nonce/pubkey pair as the gateway test suite's fixed vector --
    cross-language consistency check."""
    result = compute_expected_report_data("00" * 32, "AAAAAAAAAAAAAAAAAAAAAA==")
    assert result == "b1c3c53d2658379a6fb9810024d66df331ccb9e54ccd9ae22b517fab243b3b46"


def test_hex_decoding_the_nonce_first_would_produce_a_different_hash():
    nonce_hex = "00" * 32
    pubkey_b64 = "AAAAAAAAAAAAAAAAAAAAAA=="
    result = compute_expected_report_data(nonce_hex, pubkey_b64)

    wrong_preimage = bytes.fromhex(nonce_hex) + __import__("base64").b64decode(pubkey_b64)
    wrong_hash = hashlib.sha256(wrong_preimage).hexdigest()
    assert result != wrong_hash


def test_rejects_non_hex_nonce():
    with pytest.raises(ValueError):
        compute_expected_report_data("not-hex!", "abc")


def test_rejects_empty_pubkey():
    with pytest.raises(ValueError):
        compute_expected_report_data("aa", "")


def test_modified_public_key_fails_to_match():
    expected = compute_expected_report_data("aa" * 32, "original-pubkey")
    modified = compute_expected_report_data("aa" * 32, "modified-pubkey")
    assert not report_data_matches(modified, expected)


def test_modified_challenge_fails_to_match():
    expected = compute_expected_report_data("aa" * 32, "same-pubkey")
    modified = compute_expected_report_data("bb" * 32, "same-pubkey")
    assert not report_data_matches(modified, expected)


def test_modified_report_data_fails_to_match():
    expected = compute_expected_report_data("aa" * 32, "same-pubkey")
    tampered_report_data = "0" * 64
    assert not report_data_matches(tampered_report_data, expected)


def test_report_data_matches_is_case_insensitive_but_exact_otherwise():
    expected = compute_expected_report_data("aa" * 32, "same-pubkey")
    assert report_data_matches(expected.upper(), expected)
    assert not report_data_matches(expected[:-1] + ("0" if expected[-1] != "0" else "1"), expected)


# --- Workload layout (newer backend images) ---

from confidential.providers.backend_01.report_data_binding import compute_expected_workload_report_data  # noqa: E402

WORKLOAD_VECTOR = dict(
    nonce_hex="ab" * 32,
    e2e_pubkey_base64="dGVzdC1lMmUtcHVia2V5LXZhbHVl",
    image_digest="sha256:" + "0f" * 32,
    deployment_id="3c1b6a4e-8a2f-4d8e-9b1a-2f6c7d8e9a01",
    config_id="cfg-7f3a",
    gpu_evidence_raw='{"gpus":[1]}',
    nvswitch_evidence_raw=None,
)


def test_workload_vector_with_null_nvswitch_matches_the_javascript_side():
    assert compute_expected_workload_report_data(**WORKLOAD_VECTOR) == (
        "fde635bcb5873c2bf48c8390d6317ce483ab3b9ba594a9c9805290429376ea81"
    )


def test_workload_vector_with_nvswitch_matches_the_javascript_side():
    vector = {**WORKLOAD_VECTOR, "nvswitch_evidence_raw": '{"nvswitch":[]}'}
    assert compute_expected_workload_report_data(**vector) == (
        "059e035c5041e7c4ec1a2223db3a0fc58b9b1ad5729261d6b2f409a7e963c846"
    )


def test_workload_formula_matches_an_independent_recomputation():
    v = WORKLOAD_VECTOR
    n = hashlib.sha256((v["nonce_hex"] + v["e2e_pubkey_base64"]).encode()).digest()
    h = lambda s: hashlib.sha256(s.encode()).digest()  # noqa: E731
    preimage = n + bytes.fromhex("0f" * 32) + h(v["deployment_id"]) + h(v["config_id"]) + h(v["gpu_evidence_raw"]) + h("")
    assert compute_expected_workload_report_data(**v) == hashlib.sha256(preimage).hexdigest()


def test_workload_layout_differs_from_the_legacy_layout():
    legacy = compute_expected_report_data(WORKLOAD_VECTOR["nonce_hex"], WORKLOAD_VECTOR["e2e_pubkey_base64"])
    assert compute_expected_workload_report_data(**WORKLOAD_VECTOR) != legacy


@pytest.mark.parametrize(
    "override",
    [
        {"image_digest": "0f" * 32},
        {"image_digest": "sha256:" + "0F" * 32},
        {"image_digest": "sha256:abc"},
        {"image_digest": None},
        {"deployment_id": ""},
        {"config_id": None},
        {"gpu_evidence_raw": None},
        {"nvswitch_evidence_raw": 42},
        {"nonce_hex": "zz"},
        {"e2e_pubkey_base64": ""},
    ],
)
def test_workload_formula_rejects_malformed_inputs(override):
    with pytest.raises(ValueError):
        compute_expected_workload_report_data(**{**WORKLOAD_VECTOR, **override})


@pytest.mark.parametrize("field", ["deployment_id", "config_id", "gpu_evidence_raw", "image_digest"])
def test_changing_any_workload_field_changes_the_binding(field):
    changed = {"image_digest": "sha256:" + "1f" * 32}.get(field, WORKLOAD_VECTOR[field] + "x")
    assert compute_expected_workload_report_data(**{**WORKLOAD_VECTOR, field: changed}) != (
        compute_expected_workload_report_data(**WORKLOAD_VECTOR)
    )
