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
