"""Offline tests for the public sdk/enclave42/ facade.

Entirely offline: no urllib/network/provider access anywhere in this
file. Every test either (a) exercises only Enclave42.__init__/error
paths that never construct a transport request, or (b) replaces the
real, internal `_chat_client` with a fake stand-in exposing the same
`.chat.completions.create(**kwargs)` shape, so the facade's own logic
(argument validation, text extraction, receipt handling, error mapping)
is proven without ever touching sdk/confidential/*'s real session/
evidence/verification/encryption/transport code.
"""

import os
import pathlib

import pytest

from enclave42 import ConfidentialResult, Enclave42, Enclave42Error
from enclave42.client import (
    CONFIDENTIAL_EXECUTION_FAILED,
    CONFIDENTIAL_VERIFICATION_FAILED,
    INVALID_ARGUMENTS,
    MISSING_API_KEY,
    SECURITY_RECEIPT_UNAVAILABLE,
)

from confidential.compat.openai_like_client import ChatCompletionAggregate, ConfidentialCompatError, ReceiptCorrelation
from confidential.core.session import ConfidentialSessionError
from confidential.core.stream import NormalizedStreamUsage

# ENCLAVE42_TEST_REPO_ROOT (test-only; never read by production SDK
# code): the installed-wheel CI step copies this file to a flattened
# installed-enclave42-tests/ directory before running pytest, which
# changes how many parents() climbs from __file__ actually reach the
# real repository root -- so CI sets this explicitly to
# ${{ github.workspace }} instead of relying on this file's own
# nesting depth. Normal in-repo test runs (no CI copy) keep using the
# original parents[3] inference as a fallback.
_raw_test_repo_root = os.environ.get("ENCLAVE42_TEST_REPO_ROOT")
if _raw_test_repo_root:
    REPO_ROOT = pathlib.Path(_raw_test_repo_root).resolve()
else:
    REPO_ROOT = pathlib.Path(__file__).resolve().parents[3]
EXAMPLE_PATH = REPO_ROOT / "sdk" / "examples" / "confidential_demo.py"

FORBIDDEN_INTERNAL_STRINGS = (
    "backend_01",
    "CANARY_VERIFICATION_POLICY",
    "VerifierRegistry",
    "CryptoDriverRegistry",
    "ReferenceUrllibTransport",
    "provider_id",
    "confidential=True",
)


class _FakeChatCompletions:
    def __init__(self, aggregate=None, exc=None):
        self._aggregate = aggregate
        self._exc = exc
        self.calls = []

    def create(self, **kwargs):
        self.calls.append(kwargs)
        if self._exc is not None:
            raise self._exc
        return self._aggregate


class _FakeChat:
    def __init__(self, completions):
        self.completions = completions


class _FakeChatClient:
    """Stands in for the real ConfidentialChatClient -- same
    `.chat.completions.create(**kwargs)` shape, no real session/
    evidence/verification/encryption/transport."""

    def __init__(self, aggregate=None, exc=None):
        self.completions = _FakeChatCompletions(aggregate=aggregate, exc=exc)
        self.chat = _FakeChat(self.completions)


def _make_client(api_key="sk_test_offline", aggregate=None, exc=None):
    client = Enclave42(api_key=api_key)
    fake = _FakeChatClient(aggregate=aggregate, exc=exc)
    client._chat_client = fake  # noqa: SLF001 -- intentional, offline test seam
    return client, fake


def _aggregate(chunks, receipt_id="rcpt_offline_1", available=True, usage=None):
    return ChatCompletionAggregate(
        chunks=chunks,
        session_id="cs_offline_1",
        usage=usage,
        receipt_correlation=ReceiptCorrelation(
            available=available,
            session_id="cs_offline_1",
            receipt_id=receipt_id if available else None,
            reason=None if available else "no receipt_id on terminal event",
        ),
    )


# --- A. PUBLIC IMPORT --------------------------------------------------

def test_public_import_surface():
    assert Enclave42.__module__ == "enclave42.client"
    assert ConfidentialResult.__module__ == "enclave42.client"
    assert Enclave42Error.__module__ == "enclave42.client"


# --- B. API KEY ---------------------------------------------------------

def test_explicit_api_key_works():
    client, _ = _make_client(api_key="sk_explicit")
    assert isinstance(client, Enclave42)


def test_env_var_fallback_works(monkeypatch):
    monkeypatch.setenv("ENCLAVE42_API_KEY", "sk_from_env")
    client = Enclave42()
    assert isinstance(client, Enclave42)


def test_missing_api_key_fails_with_missing_api_key_code(monkeypatch):
    monkeypatch.delenv("ENCLAVE42_API_KEY", raising=False)
    with pytest.raises(Enclave42Error) as excinfo:
        Enclave42()
    assert excinfo.value.code == MISSING_API_KEY


def test_api_key_never_appears_in_repr(monkeypatch):
    monkeypatch.delenv("ENCLAVE42_API_KEY", raising=False)
    client = Enclave42(api_key="sk_super_secret_value_12345")
    assert "sk_super_secret_value_12345" not in repr(client)


def test_api_key_never_appears_in_exception_str(monkeypatch):
    monkeypatch.setenv("ENCLAVE42_API_KEY", "sk_should_not_leak")
    client, _ = _make_client(api_key="sk_should_not_leak")
    with pytest.raises(Enclave42Error) as excinfo:
        client.confidential.chat(model="m")  # neither prompt nor messages
    assert "sk_should_not_leak" not in str(excinfo.value)
    assert "sk_should_not_leak" not in repr(excinfo.value)


# --- C. INPUT -------------------------------------------------------------

def test_prompt_works():
    client, fake = _make_client(aggregate=_aggregate([{"choices": [{"delta": {"content": "hi"}}]}]))
    result = client.confidential.chat(model="m", prompt="hello")
    assert fake.completions.calls[0]["messages"] == [{"role": "user", "content": "hello"}]
    assert isinstance(result, ConfidentialResult)


def test_messages_works():
    client, fake = _make_client(aggregate=_aggregate([{"choices": [{"delta": {"content": "hi"}}]}]))
    messages = [{"role": "user", "content": "hello"}, {"role": "assistant", "content": "hi"}]
    client.confidential.chat(model="m", messages=messages)
    assert fake.completions.calls[0]["messages"] == messages


def test_both_prompt_and_messages_is_invalid_arguments():
    client, _ = _make_client()
    with pytest.raises(Enclave42Error) as excinfo:
        client.confidential.chat(model="m", prompt="hi", messages=[{"role": "user", "content": "hi"}])
    assert excinfo.value.code == INVALID_ARGUMENTS


def test_neither_prompt_nor_messages_is_invalid_arguments():
    client, _ = _make_client()
    with pytest.raises(Enclave42Error) as excinfo:
        client.confidential.chat(model="m")
    assert excinfo.value.code == INVALID_ARGUMENTS


# --- D. INTERNAL HIDING -----------------------------------------------

def test_example_file_contains_no_internal_identifiers():
    assert EXAMPLE_PATH.exists(), f"expected {EXAMPLE_PATH} to exist"
    text = EXAMPLE_PATH.read_text()
    for forbidden in FORBIDDEN_INTERNAL_STRINGS:
        assert forbidden not in text, f"{EXAMPLE_PATH} must not contain {forbidden!r}"


def test_public_package_exports_only_intended_objects():
    import enclave42

    assert set(enclave42.__all__) == {"Enclave42", "ConfidentialResult", "Enclave42Error"}


# --- E. CALL CONTRACT ---------------------------------------------------

def test_exactly_one_underlying_create_call_with_stream_false():
    client, fake = _make_client(aggregate=_aggregate([{"choices": [{"delta": {"content": "hi"}}]}]))
    client.confidential.chat(model="glm-5-1-tee", prompt="hello")
    assert len(fake.completions.calls) == 1
    assert fake.completions.calls[0]["stream"] is False
    assert fake.completions.calls[0]["model"] == "glm-5-1-tee"


def test_no_retry_on_failure():
    exc = ConfidentialCompatError("attestation failed", code="confidential_compat_attestation_failed")
    client, fake = _make_client(exc=exc)
    with pytest.raises(Enclave42Error):
        client.confidential.chat(model="m", prompt="hi")
    assert len(fake.completions.calls) == 1


# --- F. RECEIPT -----------------------------------------------------------

def test_real_receipt_id_returned_unchanged():
    client, _ = _make_client(aggregate=_aggregate([{"choices": [{"delta": {"content": "hi"}}]}], receipt_id="rcpt_real_abc123"))
    result = client.confidential.chat(model="m", prompt="hi")
    assert result.receipt_id == "rcpt_real_abc123"


def test_missing_receipt_correlation_fails_closed():
    client, _ = _make_client(aggregate=_aggregate([{"choices": [{"delta": {"content": "hi"}}]}], available=False))
    with pytest.raises(Enclave42Error) as excinfo:
        client.confidential.chat(model="m", prompt="hi")
    assert excinfo.value.code == SECURITY_RECEIPT_UNAVAILABLE


def test_no_secondary_receipt_lookup_occurs():
    # The fake chat client has no receipts endpoint/lookup method at all --
    # if the facade ever tried a secondary lookup it would raise
    # AttributeError, not silently succeed. Its absence here is itself
    # the proof no such call path exists.
    client, fake = _make_client(aggregate=_aggregate([{"choices": [{"delta": {"content": "hi"}}]}]))
    client.confidential.chat(model="m", prompt="hi")
    assert not hasattr(fake, "receipts")
    assert not hasattr(fake, "get_receipt")


# --- G. TEXT --------------------------------------------------------------

def test_text_concatenation_from_openai_style_chunks():
    chunks = [
        {"choices": [{"delta": {"content": "Hello"}}]},
        {"choices": [{"delta": {"content": " world"}}]},
    ]
    client, _ = _make_client(aggregate=_aggregate(chunks))
    result = client.confidential.chat(model="m", prompt="hi")
    assert result.text == "Hello world"


def test_structured_tool_chunks_preserved_in_raw_chunks_not_lost():
    chunks = [
        {"choices": [{"delta": {"content": "partial"}}]},
        {"choices": [{"delta": {"tool_calls": [{"id": "call_1", "function": {"name": "lookup"}}]}}]},
    ]
    client, _ = _make_client(aggregate=_aggregate(chunks))
    result = client.confidential.chat(model="m", prompt="hi")
    assert result.text == "partial"
    assert result.raw_chunks == chunks


def test_no_textual_content_yields_empty_string_not_fabricated():
    chunks = [{"choices": [{"delta": {"tool_calls": [{"id": "call_1"}]}}]}]
    client, _ = _make_client(aggregate=_aggregate(chunks))
    result = client.confidential.chat(model="m", prompt="hi")
    assert result.text == ""


def test_usage_passed_through_unmodified():
    usage = NormalizedStreamUsage(input_tokens=10, output_tokens=5, total_tokens=15, cached_input_tokens=0)
    client, _ = _make_client(aggregate=_aggregate([{"choices": [{"delta": {"content": "hi"}}]}], usage=usage))
    result = client.confidential.chat(model="m", prompt="hi")
    assert result.usage is usage


# --- H. ERROR SANITIZATION -----------------------------------------------

def test_attestation_failure_maps_to_confidential_verification_failed_without_leaking_internal_text():
    exc = ConfidentialCompatError(
        'Confidential attestation policy "confidential-backend-canary-v1" did not pass for session '
        "cs_abc -- encryption is forbidden, no request was sent.",
        code="confidential_compat_attestation_failed",
    )
    client, _ = _make_client(exc=exc)
    with pytest.raises(Enclave42Error) as excinfo:
        client.confidential.chat(model="m", prompt="hi")
    assert excinfo.value.code == CONFIDENTIAL_VERIFICATION_FAILED
    assert "confidential-backend-canary-v1" not in str(excinfo.value)
    assert "cs_abc" not in str(excinfo.value)


def test_session_error_maps_to_confidential_execution_failed_without_leaking_internal_text():
    exc = ConfidentialSessionError(
        "request_evidence() requires state SESSION_RECEIVED, currently EVIDENCE_REQUESTED (backend_01 internal state)",
        code="confidential_session_wrong_state",
    )
    client, _ = _make_client(exc=exc)
    with pytest.raises(Enclave42Error) as excinfo:
        client.confidential.chat(model="m", prompt="hi")
    assert excinfo.value.code == CONFIDENTIAL_EXECUTION_FAILED
    assert "backend_01" not in str(excinfo.value)
    assert "EVIDENCE_REQUESTED" not in str(excinfo.value)


def test_unexpected_exception_still_fails_closed_and_sanitized():
    exc = RuntimeError("connection refused to internal-gateway-01.backend_01.internal")
    client, _ = _make_client(exc=exc)
    with pytest.raises(Enclave42Error) as excinfo:
        client.confidential.chat(model="m", prompt="hi")
    assert excinfo.value.code == CONFIDENTIAL_EXECUTION_FAILED
    assert "backend_01" not in str(excinfo.value)
    assert "internal-gateway-01" not in str(excinfo.value)


def test_exception_chaining_preserved_internally():
    exc = ConfidentialCompatError("x", code="confidential_compat_attestation_failed")
    client, _ = _make_client(exc=exc)
    with pytest.raises(Enclave42Error) as excinfo:
        client.confidential.chat(model="m", prompt="hi")
    assert excinfo.value.__cause__ is exc


# --- I. NO NETWORK ----------------------------------------------------

def test_construction_performs_no_network_io(monkeypatch):
    def _fail(*args, **kwargs):
        raise AssertionError("no network call should occur during construction")

    import urllib.request

    monkeypatch.setattr(urllib.request, "urlopen", _fail)
    client = Enclave42(api_key="sk_offline_construction_test")
    assert isinstance(client, Enclave42)
