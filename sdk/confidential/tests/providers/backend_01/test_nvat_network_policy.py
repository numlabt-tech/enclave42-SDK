"""Tests for the strict NVAT egress destination policy.
Pure function tests only -- no network access anywhere in this file."""

from __future__ import annotations

import pytest

from confidential.providers.backend_01 import nvat_network_policy as pol


def test_allowed_hosts_are_exactly_rim_and_ocsp_never_nras():
    assert pol.ALLOWED_NVAT_HOSTS == {"rim.attestation.nvidia.com", "ocsp.ndis.nvidia.com"}
    assert "nras.attestation.nvidia.com" not in pol.ALLOWED_NVAT_HOSTS


def test_valid_rim_and_ocsp_urls_are_allowed():
    assert pol.validate_nvat_destination("https://rim.attestation.nvidia.com").allowed is True
    assert pol.validate_nvat_destination("https://ocsp.ndis.nvidia.com").allowed is True
    assert pol.validate_nvat_destination("https://rim.attestation.nvidia.com:443/path").allowed is True


def test_nras_is_rejected():
    result = pol.validate_nvat_destination("https://nras.attestation.nvidia.com")
    assert result.allowed is False


def test_unknown_hostname_is_rejected():
    result = pol.validate_nvat_destination("https://attacker.example.com")
    assert result.allowed is False


def test_http_scheme_is_rejected():
    result = pol.validate_nvat_destination("http://rim.attestation.nvidia.com")
    assert result.allowed is False
    assert "https" in result.reason


def test_non_443_port_is_rejected():
    result = pol.validate_nvat_destination("https://rim.attestation.nvidia.com:8443")
    assert result.allowed is False


def test_ip_literal_destination_is_rejected():
    for literal in ("https://1.2.3.4", "https://8.8.8.8", "https://[::1]"):
        result = pol.validate_nvat_destination(literal)
        assert result.allowed is False, f"{literal} must be rejected"


def test_localhost_and_private_destinations_are_rejected():
    for candidate in (
        "https://localhost",
        "https://127.0.0.1",
        "https://10.0.0.5",
        "https://192.168.1.1",
        "https://169.254.169.254",  # cloud metadata endpoint -- must never be an approved NVAT destination
    ):
        result = pol.validate_nvat_destination(candidate)
        assert result.allowed is False, f"{candidate} must be rejected"


def test_empty_or_non_string_input_is_rejected():
    assert pol.validate_nvat_destination("").allowed is False
    assert pol.validate_nvat_destination(None).allowed is False  # type: ignore[arg-type]


def test_assert_nvat_destination_allowed_raises_on_rejection():
    import pytest

    with pytest.raises(ValueError):
        pol.assert_nvat_destination_allowed("https://attacker.example.com")
    # Does not raise for an approved destination.
    pol.assert_nvat_destination_allowed("https://rim.attestation.nvidia.com")


def test_pinned_rim_and_ocsp_url_helpers_return_approved_destinations():
    assert pol.validate_nvat_destination(pol.pinned_rim_url()).allowed is True
    assert pol.validate_nvat_destination(pol.pinned_ocsp_url()).allowed is True


# ---------------------------------------------------------------------------
# NVAT proxy URL policy: validate_nvat_proxy_url() /
# assert_nvat_proxy_url_allowed(). Pure function tests only -- no network
# access anywhere in this file.
# ---------------------------------------------------------------------------


def test_proxy_url_absent_is_distinguishable_from_invalid():
    result = pol.validate_nvat_proxy_url(None)
    assert result.absent is True
    assert result.allowed is False

    assert pol.assert_nvat_proxy_url_allowed(None) is None


@pytest.mark.parametrize(
    "valid_url",
    [
        "http://gpu-verifier-proxy:3128",
        "http://proxy-internal:8080/",
    ],
)
def test_proxy_url_valid_shapes_are_allowed(valid_url):
    result = pol.validate_nvat_proxy_url(valid_url)
    assert result.absent is False
    assert result.allowed is True, result.reason

    assert pol.assert_nvat_proxy_url_allowed(valid_url) == valid_url


@pytest.mark.parametrize(
    "invalid_url",
    [
        "https://gpu-verifier-proxy:3128",
        "http://gpu-verifier-proxy",
        "http://user@gpu-verifier-proxy:3128",
        "http://user:password@gpu-verifier-proxy:3128",
        "http://gpu-verifier-proxy:3128/path",
        "http://gpu-verifier-proxy:3128?x=1",
        "http://gpu-verifier-proxy:3128#fragment",
        "http://127.0.0.1:3128",
        "http://[::1]:3128",
        "http://localhost:3128",
        "http://rim.attestation.nvidia.com:3128",
        "http://ocsp.ndis.nvidia.com:3128",
    ],
)
def test_proxy_url_invalid_shapes_are_rejected(invalid_url):
    result = pol.validate_nvat_proxy_url(invalid_url)
    assert result.absent is False
    assert result.allowed is False, f"{invalid_url} must be rejected"

    with pytest.raises(ValueError):
        pol.assert_nvat_proxy_url_allowed(invalid_url)


@pytest.mark.parametrize(
    "malformed",
    [
        "",
        123,
        1.5,
        [],
        {},
    ],
)
def test_proxy_url_malformed_non_string_or_empty_input_is_rejected(malformed):
    result = pol.validate_nvat_proxy_url(malformed)
    assert result.absent is False
    assert result.allowed is False

    with pytest.raises(ValueError):
        pol.assert_nvat_proxy_url_allowed(malformed)


def test_proxy_url_error_never_reproduces_the_raw_configured_value():
    """A malformed proxy URL may itself carry accidental credentials.
    The rejection reason (both the ProxyUrlPolicyResult.reason and the
    raised ValueError's own message) must be a fixed, sanitized code --
    never the raw URL, username, or password substring."""
    malicious = "http://attacker-user:super-secret-password@gpu-verifier-proxy:3128"

    result = pol.validate_nvat_proxy_url(malicious)
    assert result.allowed is False
    assert "attacker-user" not in result.reason
    assert "super-secret-password" not in result.reason
    assert malicious not in result.reason

    try:
        pol.assert_nvat_proxy_url_allowed(malicious)
        raise AssertionError("expected ValueError")
    except ValueError as exc:
        message = str(exc)
        assert "attacker-user" not in message
        assert "super-secret-password" not in message
        assert malicious not in message


def test_proxy_url_reason_codes_are_closed_vocabulary_and_never_free_text():
    """Every reason this policy can ever emit is a fixed, upper-case,
    underscore-separated code -- never interpolated free text derived
    from the input value."""
    samples = [
        None,
        "",
        123,
        "https://gpu-verifier-proxy:3128",
        "http://user:pw@gpu-verifier-proxy:3128",
        "http://gpu-verifier-proxy",
        "http://gpu-verifier-proxy:3128?x=1",
        "http://gpu-verifier-proxy:3128#frag",
        "http://gpu-verifier-proxy:3128/some/path",
        "http://127.0.0.1:3128",
        "http://localhost:3128",
        "http://rim.attestation.nvidia.com:3128",
        "http://gpu-verifier-proxy:3128",
    ]
    for sample in samples:
        result = pol.validate_nvat_proxy_url(sample)
        assert result.reason == result.reason.upper()
        assert result.reason.startswith("PROXY_URL_")
        if isinstance(sample, str) and sample:
            assert sample not in result.reason
