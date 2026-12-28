import pytest

from confidential.core.challenge import (
    DEFAULT_CHALLENGE_BYTE_LENGTH,
    assert_valid_challenge,
    generate_attestation_challenge,
)
from confidential.core.types import AttestationChallenge


def test_default_challenge_is_32_bytes_64_hex_chars():
    challenge = generate_attestation_challenge()
    assert challenge.byte_length == 32 == DEFAULT_CHALLENGE_BYTE_LENGTH
    assert len(challenge.nonce_hex) == 64


def test_challenge_is_fresh_each_call():
    a = generate_attestation_challenge()
    b = generate_attestation_challenge()
    assert a.nonce_hex != b.nonce_hex


def test_rejects_byte_length_below_16():
    with pytest.raises(ValueError):
        generate_attestation_challenge(8)


def test_assert_valid_challenge_accepts_well_formed():
    challenge = generate_attestation_challenge()
    assert assert_valid_challenge(challenge) is challenge


@pytest.mark.parametrize(
    "bad",
    [
        AttestationChallenge(nonce_hex="not-hex!!", byte_length=32, created_at="x"),
        AttestationChallenge(nonce_hex="abc", byte_length=2, created_at="x"),  # odd length
        AttestationChallenge(nonce_hex="aa" * 32, byte_length=16, created_at="x"),  # length mismatch
    ],
)
def test_assert_valid_challenge_rejects_malformed(bad):
    with pytest.raises(ValueError):
        assert_valid_challenge(bad)


def test_assert_valid_challenge_enforces_expected_byte_length():
    challenge = generate_attestation_challenge(32)
    with pytest.raises(ValueError):
        assert_valid_challenge(challenge, expected_byte_length=48)
