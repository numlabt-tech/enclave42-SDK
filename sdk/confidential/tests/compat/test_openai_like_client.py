"""Tests for compat/openai_like_client.py. Same discipline as
tests/core/test_session_state_machine.py: FAKE verifier/crypto-driver
only (orchestration proof, not real cryptography -- real crypto has its
own dedicated tests in tests/providers/backend_01/ and
tests/core/test_stream.py). No network: the fake transport below never
opens a socket.
"""

import base64
import json

import pytest

from confidential.compat.openai_like_client import (
    ChatCompletionAggregate,
    ChatCompletionResult,
    ConfidentialChatClient,
    ConfidentialChatStream,
    ConfidentialCompatError,
    ConfidentialTransport,
    ReceiptCorrelation,
    _InnerConfidentialStreamDecoder,
    _iter_sse_pairs,
    _parse_completed_stream_application_payload,
)
from confidential.core.crypto_driver import CryptoDriverRegistry, EncryptedPayload, SessionKeyMaterial
from confidential.core.types import (
    ConfidentialSessionInfo,
    Dimension,
    DimensionResult,
    DimensionState,
    EvidenceBundle,
    VerificationPolicy,
)
from confidential.core.verifier import VerifierRegistry

PROTOCOL_PROFILE = "fake-protocol-v1"
VERIFICATION_PROFILE = "fake-verification-v1"
SUITE = "fake-suite-v1"

PASSING_POLICY = VerificationPolicy(
    name="strict",
    required=(Dimension.FRESHNESS, Dimension.HARDWARE_TEE),
    optional=(),
    informational=(),
)


def _session_info(execution_model="fake-provider-served-model"):
    # execution_model defaults to a non-empty value here so compat-layer
    # tests that do not care about this field pass the compat layer's
    # fail-closed gate unchanged -- pass execution_model=None/""
    # explicitly to exercise that gate itself
    # (see test_execution_model_missing_fails_closed_before_any_evidence_verify_or_encrypt below).
    return ConfidentialSessionInfo(
        session_id="cs_test_1",
        model="fake-tee-model",
        crypto_suite=SUITE,
        protocol_profile=PROTOCOL_PROFILE,
        verification_profile=VERIFICATION_PROFILE,
        public_key_material="pk_b64",
        expires_at="later",
        execution_model=execution_model,
    )


def _all_verified_verifier():
    class V:
        pass

    v = V()
    v.verification_profile = VERIFICATION_PROFILE
    v.verify = lambda session, evidence, challenge: {d: DimensionResult(DimensionState.VERIFIED) for d in Dimension}
    return v


def _failing_verifier():
    class V:
        pass

    v = V()
    v.verification_profile = VERIFICATION_PROFILE
    v.verify = lambda session, evidence, challenge: {
        d: (DimensionResult(DimensionState.FAILED) if d is Dimension.HARDWARE_TEE else DimensionResult(DimensionState.VERIFIED))
        for d in Dimension
    }
    return v


def _fake_crypto_driver():
    class D:
        pass

    d = D()
    d.protocol_profile = PROTOCOL_PROFILE
    d.crypto_suite = SUITE

    def encrypt(public_key_material_b64, plaintext):
        payload = EncryptedPayload(ciphertext=b"ENC(" + plaintext + b")", encoding=SUITE)
        key_material = SessionKeyMaterial(protocol_profile=PROTOCOL_PROFILE, opaque_material=b"derived-key")
        return payload, key_material

    def decrypt_response(key_material, payload):
        return payload.ciphertext.replace(b"ENC(", b"").replace(b")", b"")

    def decrypt_stream_init(key_material, payload):
        assert key_material.opaque_material == b"derived-key"
        return b"stream-key"

    def decrypt_stream_chunk(stream_key, payload):
        assert stream_key == b"stream-key"
        return payload.ciphertext.replace(b"CHUNK(", b"").replace(b")", b"")

    d.encrypt = encrypt
    d.decrypt_response = decrypt_response
    d.decrypt_stream_init = decrypt_stream_init
    d.decrypt_stream_chunk = decrypt_stream_chunk
    return d


def _registries():
    verifier_registry = VerifierRegistry()
    verifier_registry.register(_all_verified_verifier())
    crypto_registry = CryptoDriverRegistry()
    crypto_registry.register(_fake_crypto_driver())
    return verifier_registry, crypto_registry


def _evidence_for(challenge):
    return EvidenceBundle(
        evidence_id="ev_1",
        provider_id="",
        provider_instance_ref="inst_1",
        freshness_challenge_hex=challenge.nonce_hex,
        hardware_quote_present=True,
        gpu_evidence_present=True,
        expected_binding_hex=None,
        public_key_material_used="pk_b64",
        retrieved_at="now",
        verification_status="UNVERIFIED",
    )


class FakeTransport(ConfidentialTransport):
    """Records calls so tests can assert what was/was not attempted --
    never opens a socket."""

    def __init__(self, sse_events=None, session_info=None):
        self.session_calls = 0
        self.evidence_calls = 0
        self.invoke_stream_calls = 0
        self.create_session_model_args = []
        self._sse_events = sse_events or []
        # Overridable so tests can inject a session lacking execution_model (see
        # test_execution_model_missing_fails_closed_before_any_evidence_verify_or_encrypt).
        self._session_info = session_info if session_info is not None else _session_info()

    def create_session(self, model, stream):
        self.session_calls += 1
        self.create_session_model_args.append(model)
        assert stream is True
        return self._session_info

    def fetch_evidence(self, session_id, challenge):
        self.evidence_calls += 1
        assert session_id == "cs_test_1"
        return _evidence_for(challenge)

    def invoke_stream(self, session_id, ciphertext):
        self.invoke_stream_calls += 1
        assert session_id == "cs_test_1"
        assert ciphertext.startswith(b"ENC(")
        yield from self._sse_events


def _sse_event(kind, data_obj):
    return (kind, json.dumps(data_obj))


def _chunk_event(plaintext_obj):
    # The decrypted plaintext
    # a real provider dispatch produces is an SSE `data: <json>` line
    # (see core/stream.py's own header comment on the backend's
    # single-line `data: {...}` convention) -- NEVER a raw JSON object,
    # and NOT necessarily a whole SSE event by itself either (see
    # _InnerConfidentialStreamDecoder's own docstring in
    # compat/openai_like_client.py for why arbitrary fragmentation must
    # also be tolerated). This helper produces the special case where
    # one encrypted chunk happens to align exactly with one complete SSE
    # event -- still a legitimate, common shape the stateful decoder
    # must also handle correctly; the fragmentation-specific tests below
    # use _raw_chunk_event() to exercise arbitrary byte-level splits.
    sse_line = f"data: {json.dumps(plaintext_obj)}\n\n".encode("utf-8")
    ct = b"CHUNK(" + sse_line + b")"
    return _sse_event("chunk", {"ciphertext_base64": base64.b64encode(ct).decode("ascii"), "encoding": SUITE})


def _raw_chunk_event(plaintext_bytes):
    """Like _chunk_event() but takes already-encoded plaintext bytes
    directly (no JSON wrapping) -- used by tests that need to exercise
    a specific decrypted SSE line shape (CRLF, malformed JSON, invalid
    UTF-8, [DONE], multiple data: lines, ...)."""
    ct = b"CHUNK(" + plaintext_bytes + b")"
    return _sse_event("chunk", {"ciphertext_base64": base64.b64encode(ct).decode("ascii"), "encoding": SUITE})


def _init_event():
    return _sse_event("init", {"ciphertext_base64": base64.b64encode(b"INIT").decode("ascii"), "encoding": SUITE})


def _done_event():
    return ("done", "{}")


def _done_event_with_receipt(receipt_id):
    return _sse_event("done", {"receipt_id": receipt_id})


def _usage_event(input_tokens, output_tokens, total_tokens=None, cached_input_tokens=0):
    return _sse_event(
        "usage",
        {
            "input_tokens": input_tokens,
            "output_tokens": output_tokens,
            "total_tokens": total_tokens if total_tokens is not None else input_tokens + output_tokens,
            "cached_input_tokens": cached_input_tokens,
        },
    )


def test_constructor_requires_both_registries():
    with pytest.raises(ConfidentialCompatError) as exc:
        ConfidentialChatClient(transport=FakeTransport(), verifier_registry=None, crypto_driver_registry=None)
    assert exc.value.code == "confidential_compat_missing_registry"


# ---------------------------------------------------------------------
# stream=False (SDK-side stream-then-buffer).
# ---------------------------------------------------------------------


def test_A_stream_false_performs_exactly_one_streaming_dispatch():
    events = [_init_event(), _chunk_event({"delta": "hello"}), _usage_event(5, 7), _done_event_with_receipt("rcpt_buf_1")]
    transport = FakeTransport(sse_events=events)
    verifier_registry, crypto_registry = _registries()
    client = ConfidentialChatClient(transport, verifier_registry, crypto_registry)

    result = client.create(model="fake-tee-model", messages=[{"role": "user", "content": "hi"}], stream=False, policy=PASSING_POLICY)

    assert isinstance(result, ChatCompletionAggregate)
    assert transport.session_calls == 1
    assert transport.evidence_calls == 1
    assert transport.invoke_stream_calls == 1, "exactly one dispatch -- the same streaming path stream=True uses, never a second one"


def test_B_all_decrypted_chunks_buffered_in_order():
    events = [
        _init_event(),
        _chunk_event({"delta": "one"}),
        _chunk_event({"delta": "two"}),
        _chunk_event({"delta": "three"}),
        _usage_event(3, 9),
        _done_event_with_receipt("rcpt_buf_2"),
    ]
    transport = FakeTransport(sse_events=events)
    verifier_registry, crypto_registry = _registries()
    client = ConfidentialChatClient(transport, verifier_registry, crypto_registry)

    result = client.create(model="fake-tee-model", messages=[{"role": "user", "content": "hi"}], stream=False, policy=PASSING_POLICY)

    assert result.chunks == [{"delta": "one"}, {"delta": "two"}, {"delta": "three"}]
    assert result.session_id == "cs_test_1"


def test_C_usage_sourced_from_real_stream_usage_event_for_both_modes():
    events = [_init_event(), _chunk_event({"delta": "hi"}), _usage_event(11, 22, total_tokens=33, cached_input_tokens=2), _done_event_with_receipt("rcpt_buf_3")]

    # stream=False
    transport_buffered = FakeTransport(sse_events=events)
    verifier_registry, crypto_registry = _registries()
    client_buffered = ConfidentialChatClient(transport_buffered, verifier_registry, crypto_registry)
    result = client_buffered.create(model="m", messages=[{"role": "user", "content": "hi"}], stream=False, policy=PASSING_POLICY)
    assert result.usage.input_tokens == 11
    assert result.usage.output_tokens == 22
    assert result.usage.total_tokens == 33
    assert result.usage.cached_input_tokens == 2

    # stream=True -- the SAME event, same extraction mechanism
    transport_streamed = FakeTransport(sse_events=events)
    verifier_registry2, crypto_registry2 = _registries()
    client_streamed = ConfidentialChatClient(transport_streamed, verifier_registry2, crypto_registry2)
    stream = client_streamed.create(model="m", messages=[{"role": "user", "content": "hi"}], stream=True, policy=PASSING_POLICY)
    assert stream.usage is None, "unknown before consumption"
    list(stream)
    assert stream.usage.input_tokens == 11
    assert stream.usage.total_tokens == 33


def test_D_receipt_correlation_available_before_stream_false_create_returns():
    events = [_init_event(), _chunk_event({"delta": "hi"}), _usage_event(1, 1), _done_event_with_receipt("rcpt_buf_4")]
    transport = FakeTransport(sse_events=events)
    verifier_registry, crypto_registry = _registries()
    client = ConfidentialChatClient(transport, verifier_registry, crypto_registry)

    result = client.create(model="m", messages=[{"role": "user", "content": "hi"}], stream=False, policy=PASSING_POLICY)

    # No further iteration/draining step is needed -- available immediately.
    assert result.receipt_correlation.available is True
    assert result.receipt_correlation.receipt_id == "rcpt_buf_4"


def test_E_mid_stream_failure_raises_and_returns_no_partial_result():
    class ExplodingMidStreamTransport(FakeTransport):
        def invoke_stream(self, session_id, ciphertext):
            self.invoke_stream_calls += 1
            yield _init_event()
            yield _chunk_event({"delta": "partial"})
            raise RuntimeError("simulated transport failure mid-stream")

    transport = ExplodingMidStreamTransport()
    verifier_registry, crypto_registry = _registries()
    client = ConfidentialChatClient(transport, verifier_registry, crypto_registry)

    with pytest.raises(RuntimeError, match="simulated transport failure mid-stream"):
        client.create(model="m", messages=[{"role": "user", "content": "hi"}], stream=False, policy=PASSING_POLICY)
    # No ChatCompletionAggregate was ever constructed -- nothing to assert
    # on beyond the raise itself; there is no partial-result object.


def test_F_attestation_failure_occurs_before_encryption_and_dispatch_for_stream_false():
    verifier_registry = VerifierRegistry()
    verifier_registry.register(_failing_verifier())
    crypto_registry = CryptoDriverRegistry()
    crypto_registry.register(_fake_crypto_driver())
    transport = FakeTransport(sse_events=[_init_event(), _done_event()])
    client = ConfidentialChatClient(transport, verifier_registry, crypto_registry)

    with pytest.raises(ConfidentialCompatError) as exc:
        client.create(model="m", messages=[{"role": "user", "content": "hi"}], stream=False, policy=PASSING_POLICY)
    assert exc.value.code == "confidential_compat_attestation_failed"
    assert transport.invoke_stream_calls == 0, "no dispatch after a failed attestation policy"


def test_G_idempotency_not_duplicated_for_stream_false():
    """One create_session + one evidence fetch + one invoke_stream call
    -- ReferenceUrllibTransport generates exactly one Idempotency-Key
    per invoke_stream() call by construction, so one dispatch call
    proves one idempotency key, without needing a live HTTP client
    here."""
    events = [_init_event(), _chunk_event({"delta": "hi"}), _done_event_with_receipt("rcpt_buf_5")]
    transport = FakeTransport(sse_events=events)
    verifier_registry, crypto_registry = _registries()
    client = ConfidentialChatClient(transport, verifier_registry, crypto_registry)

    client.create(model="m", messages=[{"role": "user", "content": "hi"}], stream=False, policy=PASSING_POLICY)

    assert transport.session_calls == 1
    assert transport.evidence_calls == 1
    assert transport.invoke_stream_calls == 1


def test_I_tools_and_tool_choice_serialized_unchanged_for_stream_false_without_claiming_support():
    captured = {}

    class CapturingDriver:
        protocol_profile = PROTOCOL_PROFILE
        crypto_suite = SUITE

        def encrypt(self, public_key_material_b64, plaintext):
            captured["plaintext"] = json.loads(plaintext)
            payload = EncryptedPayload(ciphertext=b"ENC(" + plaintext + b")", encoding=SUITE)
            key_material = SessionKeyMaterial(protocol_profile=PROTOCOL_PROFILE, opaque_material=b"derived-key")
            return payload, key_material

        def decrypt_response(self, key_material, payload):
            return payload.ciphertext.replace(b"ENC(", b"").replace(b")", b"")

        def decrypt_stream_init(self, key_material, payload):
            return b"stream-key"

        def decrypt_stream_chunk(self, stream_key, payload):
            return payload.ciphertext.replace(b"CHUNK(", b"").replace(b")", b"")

    verifier_registry, _ = _registries()
    crypto_registry = CryptoDriverRegistry()
    crypto_registry.register(CapturingDriver())
    transport = FakeTransport(sse_events=[_init_event(), _chunk_event({"delta": "hi"}), _done_event()])
    client = ConfidentialChatClient(transport, verifier_registry, crypto_registry)

    tools = [{"type": "function", "function": {"name": "get_time", "parameters": {"type": "object", "properties": {}}}}]
    result = client.create(
        model="m",
        messages=[{"role": "user", "content": "what time is it"}],
        stream=False,
        policy=PASSING_POLICY,
        tools=tools,
        tool_choice="auto",
    )

    assert captured["plaintext"]["tools"] == tools
    assert captured["plaintext"]["tool_choice"] == "auto"
    # This test proves passthrough only -- it makes no assertion, and
    # this module makes no claim, about whether the provider honors
    # these fields (PROVIDER_EXECUTION stays UNKNOWN; see the module
    # docstring).
    assert isinstance(result, ChatCompletionAggregate)


def test_J_chat_completions_namespace_delegates_without_duplicating_logic():
    events = [_init_event(), _chunk_event({"delta": "hi"}), _done_event_with_receipt("rcpt_ns_1")]
    transport = FakeTransport(sse_events=events)
    verifier_registry, crypto_registry = _registries()
    client = ConfidentialChatClient(transport, verifier_registry, crypto_registry)

    result = client.chat.completions.create(
        model="fake-tee-model", messages=[{"role": "user", "content": "hi"}], stream=False, policy=PASSING_POLICY
    )

    assert isinstance(result, ChatCompletionAggregate)
    assert result.chunks == [{"delta": "hi"}]
    assert result.receipt_correlation.receipt_id == "rcpt_ns_1"
    # Delegation, not duplication: the namespace object holds no state
    # of its own beyond a reference to the same client.
    assert client.chat.completions._client is client


def test_stream_true_happy_path_decrypts_chunks():
    events = [_init_event(), _chunk_event({"delta": "hello"}), _chunk_event({"delta": " world"}), _done_event()]
    transport = FakeTransport(sse_events=events)
    verifier_registry, crypto_registry = _registries()
    client = ConfidentialChatClient(transport, verifier_registry, crypto_registry)

    stream = client.create(model="fake-tee-model", messages=[{"role": "user", "content": "hi"}], stream=True, policy=PASSING_POLICY)
    assert isinstance(stream, ConfidentialChatStream)
    results = list(stream)

    assert transport.session_calls == 1
    assert transport.evidence_calls == 1
    assert transport.invoke_stream_calls == 1
    assert [r.raw for r in results] == [{"delta": "hello"}, {"delta": " world"}]
    for r in results:
        assert isinstance(r, ChatCompletionResult)
        assert r.session_id == "cs_test_1"


def test_receipt_correlation_unavailable_before_stream_consumed():
    """The Gateway cannot know
    the receipt id until after the last content chunk -- reading
    .receipt_correlation before fully consuming the stream must report
    unavailable, never a guess."""
    events = [_init_event(), _chunk_event({"delta": "hello"}), _done_event_with_receipt("rcpt_abc123")]
    transport = FakeTransport(sse_events=events)
    verifier_registry, crypto_registry = _registries()
    client = ConfidentialChatClient(transport, verifier_registry, crypto_registry)

    stream = client.create(model="fake-tee-model", messages=[{"role": "user", "content": "hi"}], stream=True, policy=PASSING_POLICY)
    assert stream.receipt_correlation.available is False

    next(stream)  # consume exactly one chunk, not the whole stream
    assert stream.receipt_correlation.available is False, "must still be unavailable mid-stream"


def test_receipt_correlation_available_with_exact_id_after_full_consumption():
    """available=True
    only when an exact receipt id exists (never a guess, never
    'most recent')."""
    events = [_init_event(), _chunk_event({"delta": "hello"}), _chunk_event({"delta": " world"}), _done_event_with_receipt("rcpt_exact_9f8e")]
    transport = FakeTransport(sse_events=events)
    verifier_registry, crypto_registry = _registries()
    client = ConfidentialChatClient(transport, verifier_registry, crypto_registry)

    stream = client.create(model="fake-tee-model", messages=[{"role": "user", "content": "hi"}], stream=True, policy=PASSING_POLICY)
    list(stream)  # fully consume

    correlation = stream.receipt_correlation
    assert isinstance(correlation, ReceiptCorrelation)
    assert correlation.available is True
    assert correlation.receipt_id == "rcpt_exact_9f8e"
    assert correlation.session_id == "cs_test_1"
    assert correlation.reason is None


def test_receipt_correlation_stays_unavailable_when_done_event_carries_no_receipt_id():
    """A Gateway response with no receipt_id on "done" (e.g. an older
    Gateway, or a test double that never mints) must never be
    upgraded to available=True."""
    events = [_init_event(), _chunk_event({"delta": "hello"}), _done_event()]
    transport = FakeTransport(sse_events=events)
    verifier_registry, crypto_registry = _registries()
    client = ConfidentialChatClient(transport, verifier_registry, crypto_registry)

    stream = client.create(model="fake-tee-model", messages=[{"role": "user", "content": "hi"}], stream=True, policy=PASSING_POLICY)
    list(stream)

    correlation = stream.receipt_correlation
    assert correlation.available is False
    assert correlation.receipt_id is None
    assert correlation.reason is not None


def test_failed_attestation_policy_blocks_encryption_and_invoke():
    verifier_registry = VerifierRegistry()
    verifier_registry.register(_failing_verifier())
    crypto_registry = CryptoDriverRegistry()
    crypto_registry.register(_fake_crypto_driver())
    transport = FakeTransport(sse_events=[_init_event(), _done_event()])
    client = ConfidentialChatClient(transport, verifier_registry, crypto_registry)

    with pytest.raises(ConfidentialCompatError) as exc:
        client.create(model="m", messages=[{"role": "user", "content": "hi"}], stream=True, policy=PASSING_POLICY)
    assert exc.value.code == "confidential_compat_attestation_failed"
    assert transport.invoke_stream_calls == 0


def test_plaintext_payload_carries_openai_shaped_fields_and_extras():
    """Proves the plaintext this wrapper builds matches the same
    {model, stream, messages, ...} shape a real client sends -- captured
    via the fake driver's encrypt().

    The plaintext `model` is the session's execution_model (the model id
    the provider actually serves), not the session's public model id:
    the encrypted request must name the served model."""
    captured = {}

    class CapturingTransport(FakeTransport):
        pass

    verifier_registry, crypto_registry = _registries()

    class CapturingDriver:
        protocol_profile = PROTOCOL_PROFILE
        crypto_suite = SUITE

        def encrypt(self, public_key_material_b64, plaintext):
            captured["plaintext"] = json.loads(plaintext)
            payload = EncryptedPayload(ciphertext=b"ENC(" + plaintext + b")", encoding=SUITE)
            key_material = SessionKeyMaterial(protocol_profile=PROTOCOL_PROFILE, opaque_material=b"derived-key")
            return payload, key_material

        def decrypt_response(self, key_material, payload):
            return payload.ciphertext.replace(b"ENC(", b"").replace(b")", b"")

        def decrypt_stream_init(self, key_material, payload):
            return b"stream-key"

        def decrypt_stream_chunk(self, stream_key, payload):
            return payload.ciphertext.replace(b"CHUNK(", b"").replace(b")", b"")

    crypto_registry2 = CryptoDriverRegistry()
    crypto_registry2.register(CapturingDriver())
    transport = CapturingTransport(sse_events=[_init_event(), _done_event()])
    client = ConfidentialChatClient(transport, verifier_registry, crypto_registry2)

    list(
        client.create(
            model="fake-tee-model",
            messages=[{"role": "user", "content": "hi"}],
            stream=True,
            policy=PASSING_POLICY,
            max_tokens=64,
            tools=[{"type": "function", "function": {"name": "noop"}}],
        )
    )

    assert captured["plaintext"] == {
        "model": "fake-provider-served-model",
        "stream": True,
        "messages": [{"role": "user", "content": "hi"}],
        "tools": [{"type": "function", "function": {"name": "noop"}}],
        "max_tokens": 64,
    }


# ---------------------------------------------------------------------
# execution_model mapping: 2 (SDK transport parsing), 3 (exact encrypted
# request model), 4 (fail closed), 5 (tools/tool_choice regression),
# 6 (stream=False regression).
# ---------------------------------------------------------------------


class _FakeJsonResponse:
    """Minimal context-manager/.read() stand-in for an http.client
    response, for ReferenceUrllibTransport.create_session()'s own
    `with self._urlopen(req) as resp: json.loads(resp.read())` usage."""

    def __init__(self, payload: dict):
        self._body = json.dumps(payload).encode("utf-8")

    def read(self):
        return self._body

    def __enter__(self):
        return self

    def __exit__(self, *exc_info):
        return False


def _gateway_session_response(**overrides):
    body = {
        "session_id": "cs_real_1",
        "model": "public-test-model",
        "crypto_suite": SUITE,
        "protocol_profile": PROTOCOL_PROFILE,
        "verification_profile": VERIFICATION_PROFILE,
        "public_key_material": "pk_b64",
        "expires_at": "later",
        "capabilities": {},
    }
    body.update(overrides)
    return body


def test_TEST2_reference_transport_parses_execution_model_from_the_real_session_response_shape():
    """TEST 2: a Gateway response carrying model=public-test-model and
    execution_model=provider-served-test-model must produce a
    ConfidentialSessionInfo with both fields set accordingly -- parsed
    by ReferenceUrllibTransport.create_session(), the real wire-shape
    parser (not a hand-rolled substitute)."""
    from confidential.compat.openai_like_client import ReferenceUrllibTransport

    payload = _gateway_session_response(execution_model="provider-served-test-model")

    def fake_urlopen(req):
        return _FakeJsonResponse(payload)

    transport = ReferenceUrllibTransport(base_url="https://gw.example", bearer_token="tok", urlopen=fake_urlopen)
    session_info = transport.create_session(model="public-test-model", stream=True)

    assert session_info.model == "public-test-model"
    assert session_info.execution_model == "provider-served-test-model"


def test_reference_transport_leaves_execution_model_none_when_absent_from_response():
    """An older/predates-this-fix Gateway response with no execution_model
    key at all must parse to None, never an empty string, never a
    silent fallback to `model`."""
    from confidential.compat.openai_like_client import ReferenceUrllibTransport

    payload = _gateway_session_response()  # no execution_model key

    def fake_urlopen(req):
        return _FakeJsonResponse(payload)

    transport = ReferenceUrllibTransport(base_url="https://gw.example", bearer_token="tok", urlopen=fake_urlopen)
    session_info = transport.create_session(model="public-test-model", stream=True)

    assert session_info.execution_model is None


def test_TEST12_reference_transport_invoke_stream_now_targets_v1_chat_completions():
    """The SDK's real encrypted-inference transport
    (ReferenceUrllibTransport.invoke_stream(), used by stream=True and,
    via _create_stream(), stream=False) now targets POST
    /v1/chat/completions -- the OpenAI standard endpoint convergence --
    carrying the exact SAME octet-stream + X-Confidential-Session-Id +
    Idempotency-Key wire contract as before. The legacy Gateway route
    (/v1/confidential/invoke:stream) remains server-side operational
    for backward compatibility in the Enclave42 gateway, but is no
    longer this SDK's normal dispatch target."""
    from confidential.compat.openai_like_client import ReferenceUrllibTransport

    captured_requests = []

    def fake_urlopen(req):
        captured_requests.append(req)
        return _FakeSseResponse([b"event: done\n", b"data: {}\n"])

    transport = ReferenceUrllibTransport(base_url="https://gw.example", bearer_token="tok", urlopen=fake_urlopen)
    list(transport.invoke_stream("cs_real_1", b"ciphertext-bytes"))

    assert len(captured_requests) == 1
    req = captured_requests[0]
    assert req.full_url == "https://gw.example/v1/chat/completions"
    assert req.get_header("Content-type") == "application/octet-stream"
    assert req.get_header("X-confidential-session-id") == "cs_real_1"
    assert req.get_header("Idempotency-key") is not None
    assert req.data == b"ciphertext-bytes"


def test_TEST13_reference_transport_invoke_stream_no_longer_targets_legacy_invoke_stream_path():
    """The legacy literal must not appear anywhere in the URL this
    transport's normal compatibility path actually dispatches to."""
    from confidential.compat.openai_like_client import ReferenceUrllibTransport

    captured_requests = []

    def fake_urlopen(req):
        captured_requests.append(req)
        return _FakeSseResponse([b"event: done\n", b"data: {}\n"])

    transport = ReferenceUrllibTransport(base_url="https://gw.example", bearer_token="tok", urlopen=fake_urlopen)
    list(transport.invoke_stream("cs_real_2", b"ciphertext-bytes"))

    assert "/v1/confidential/invoke:stream" not in captured_requests[0].full_url


def _capturing_driver_and_dict():
    captured = {}

    class CapturingDriver:
        protocol_profile = PROTOCOL_PROFILE
        crypto_suite = SUITE

        def __init__(self):
            self.encrypt_calls = 0

        def encrypt(self, public_key_material_b64, plaintext):
            self.encrypt_calls += 1
            captured["plaintext"] = json.loads(plaintext)
            payload = EncryptedPayload(ciphertext=b"ENC(" + plaintext + b")", encoding=SUITE)
            key_material = SessionKeyMaterial(protocol_profile=PROTOCOL_PROFILE, opaque_material=b"derived-key")
            return payload, key_material

        def decrypt_response(self, key_material, payload):
            return payload.ciphertext.replace(b"ENC(", b"").replace(b")", b"")

        def decrypt_stream_init(self, key_material, payload):
            return b"stream-key"

        def decrypt_stream_chunk(self, stream_key, payload):
            return payload.ciphertext.replace(b"CHUNK(", b"").replace(b")", b"")

    return CapturingDriver(), captured


def test_TEST3_session_create_uses_public_model_while_encrypted_plaintext_uses_execution_model_exactly_once():
    """TEST 3: capture the plaintext immediately before crypto via this
    file's own existing CapturingDriver test boundary (no second crypto
    implementation). Proves SESSION_CREATE_MODEL stays the public model
    id and ENCRYPTED_PLAINTEXT_MODEL is the Gateway's execution_model,
    across exactly one prepare/encrypt sequence."""
    driver, captured = _capturing_driver_and_dict()
    crypto_registry = CryptoDriverRegistry()
    crypto_registry.register(driver)
    verifier_registry, _ = _registries()

    session_info = ConfidentialSessionInfo(
        session_id="cs_test_1",  # FakeTransport.fetch_evidence() hardcodes this session id
        model="public-test-model",
        crypto_suite=SUITE,
        protocol_profile=PROTOCOL_PROFILE,
        verification_profile=VERIFICATION_PROFILE,
        public_key_material="pk_b64",
        expires_at="later",
        execution_model="provider-served-test-model",
    )
    transport = FakeTransport(sse_events=[_init_event(), _chunk_event({"delta": "hi"}), _done_event()], session_info=session_info)
    client = ConfidentialChatClient(transport, verifier_registry, crypto_registry)

    result = client.create(model="public-test-model", messages=[{"role": "user", "content": "hi"}], stream=False, policy=PASSING_POLICY)

    assert isinstance(result, ChatCompletionAggregate)
    assert transport.create_session_model_args == ["public-test-model"], "SESSION_CREATE_MODEL must be the public model id"
    assert captured["plaintext"]["model"] == "provider-served-test-model", "ENCRYPTED_PLAINTEXT_MODEL must be the execution_model"
    assert driver.encrypt_calls == 1, "exactly one prepare/encrypt sequence"
    assert transport.session_calls == 1
    assert transport.invoke_stream_calls == 1


def test_TEST4_missing_execution_model_fails_closed_before_evidence_verify_and_encrypt():
    """TEST 4: no execution_model on the session response -> no
    encryption, no invoke_stream, ConfidentialCompatError with code
    confidential_execution_model_missing. Also proves it fails BEFORE
    even requesting evidence -- the gate is the first thing checked
    after session creation."""
    session_info = _session_info(execution_model=None)
    transport = FakeTransport(sse_events=[_init_event(), _done_event()], session_info=session_info)
    verifier_registry, crypto_registry = _registries()
    client = ConfidentialChatClient(transport, verifier_registry, crypto_registry)

    with pytest.raises(ConfidentialCompatError) as exc:
        client.create(model="m", messages=[{"role": "user", "content": "hi"}], stream=True, policy=PASSING_POLICY)

    assert exc.value.code == "confidential_execution_model_missing"
    assert transport.session_calls == 1, "session creation itself still happens -- the gate is on its response"
    assert transport.evidence_calls == 0, "no evidence request"
    assert transport.invoke_stream_calls == 0, "no dispatch"


def test_TEST4_empty_string_execution_model_also_fails_closed_for_stream_false():
    """Empty string must be treated the same as missing -- never
    silently accepted as a valid (if odd) model id, and proven for the
    stream=False path too, not only stream=True."""
    session_info = _session_info(execution_model="")
    transport = FakeTransport(sse_events=[], session_info=session_info)
    verifier_registry, crypto_registry = _registries()
    client = ConfidentialChatClient(transport, verifier_registry, crypto_registry)

    with pytest.raises(ConfidentialCompatError) as exc:
        client.create(model="m", messages=[{"role": "user", "content": "hi"}], stream=False, policy=PASSING_POLICY)

    assert exc.value.code == "confidential_execution_model_missing"
    assert transport.evidence_calls == 0
    assert transport.invoke_stream_calls == 0


def test_TEST5_tools_and_tool_choice_pass_through_byte_for_byte_only_model_is_swapped():
    """TEST 5: with execution_model correctly provided, tools/tool_choice
    remain byte-for-byte in the plaintext dict and ONLY `model` is
    replaced by execution_model."""
    driver, captured = _capturing_driver_and_dict()
    crypto_registry = CryptoDriverRegistry()
    crypto_registry.register(driver)
    verifier_registry, _ = _registries()

    tools = [{"type": "function", "function": {"name": "get_weather", "parameters": {"type": "object", "properties": {}}}}]
    transport = FakeTransport(sse_events=[_init_event(), _chunk_event({"delta": "hi"}), _done_event()])
    client = ConfidentialChatClient(transport, verifier_registry, crypto_registry)

    client.create(
        model="fake-tee-model",
        messages=[{"role": "user", "content": "weather?"}],
        stream=False,
        policy=PASSING_POLICY,
        tools=tools,
        tool_choice="auto",
    )

    assert captured["plaintext"]["tools"] == tools
    assert captured["plaintext"]["tool_choice"] == "auto"
    assert captured["plaintext"]["messages"] == [{"role": "user", "content": "weather?"}]
    assert captured["plaintext"]["model"] == "fake-provider-served-model", "only `model` is swapped for execution_model"


def test_TEST6_stream_false_uses_execution_model_with_exactly_one_session_one_encryption_one_dispatch():
    """TEST 6: the SDK-side stream-then-buffer path (stream=False) uses
    the SAME execution_model as stream=True, and still exactly one
    session / one encryption / one dispatch (fake)."""
    driver, captured = _capturing_driver_and_dict()
    crypto_registry = CryptoDriverRegistry()
    crypto_registry.register(driver)
    verifier_registry, _ = _registries()

    events = [_init_event(), _chunk_event({"delta": "hello"}), _done_event_with_receipt("rcpt_exec_1")]
    transport = FakeTransport(sse_events=events)
    client = ConfidentialChatClient(transport, verifier_registry, crypto_registry)

    result = client.create(model="fake-tee-model", messages=[{"role": "user", "content": "hi"}], stream=False, policy=PASSING_POLICY)

    assert isinstance(result, ChatCompletionAggregate)
    assert captured["plaintext"]["model"] == "fake-provider-served-model"
    assert driver.encrypt_calls == 1
    assert transport.session_calls == 1
    assert transport.evidence_calls == 1
    assert transport.invoke_stream_calls == 1


# ---------------------------------------------------------------------
# Decrypted stream chunk boundaries.
#
# Neither of these assumptions holds against a real provider dispatch:
#   1. "one DecryptedChunk == one raw JSON object" (fails with
#      JSONDecodeError)
#   2. "one DecryptedChunk == one complete SSE event" (fails with
#      confidential_decrypted_stream_event_invalid)
# The upstream backend runtime encrypts each
# response.body_iterator chunk independently, and that iterator's own
# chunk boundary is ARBITRARY. _InnerConfidentialStreamDecoder replaces
# both assumptions with genuine incremental byte-stream reassembly --
# see that class's own docstring in compat/openai_like_client.py.
# ---------------------------------------------------------------------


def _run_full_stream(fragment_bytes_list, receipt_id="rcpt_fragment_test"):
    """Runs the REAL stream=True compatibility path end to end (session
    creation -> evidence -> local verification -> encryption -> exactly
    ONE fake invoke_stream dispatch) with the given sequence of raw,
    already-decrypted-shaped chunk plaintext byte fragments (each one
    becomes one _raw_chunk_event(), i.e. one DecryptedChunk with an
    arbitrary boundary), followed by the Gateway's OWN outer terminal
    done event. Returns (list_of_raw_dicts, the ConfidentialChatStream,
    the FakeTransport) -- whatever the real pipeline raises (e.g.
    ConfidentialCompatError) propagates out of this call unmodified,
    never swallowed."""
    events = [_init_event()] + [_raw_chunk_event(b) for b in fragment_bytes_list] + [_done_event_with_receipt(receipt_id)]
    transport = FakeTransport(sse_events=events)
    verifier_registry, crypto_registry = _registries()
    client = ConfidentialChatClient(transport, verifier_registry, crypto_registry)
    stream = client.create(model="fake-tee-model", messages=[{"role": "user", "content": "hi"}], stream=True, policy=PASSING_POLICY)
    results = list(stream)
    return [r.raw for r in results], stream, transport


def test_TEST1_one_complete_event_in_one_chunk():
    raw, _, transport = _run_full_stream([b'data: {"id":"1","choices":[{"index":0,"delta":{"content":"hi"}}]}\n\n'])
    assert raw == [{"id": "1", "choices": [{"index": 0, "delta": {"content": "hi"}}]}]
    assert transport.invoke_stream_calls == 1


def test_TEST2_split_before_data_keyword():
    full = b'data: {"id":"2","choices":[]}\n\n'
    raw, _, _ = _run_full_stream([b"", full])
    assert raw == [{"id": "2", "choices": []}]


def test_TEST3_split_inside_data_keyword():
    full = b'data: {"id":"3","choices":[]}\n\n'
    idx = 2  # splits "da" | "ta: {...}\n\n"
    raw, _, _ = _run_full_stream([full[:idx], full[idx:]])
    assert raw == [{"id": "3", "choices": []}]


def test_TEST4_split_between_data_colon_space_and_json():
    prefix = b"data: "
    json_part = b'{"id":"4","choices":[]}\n\n'
    raw, _, _ = _run_full_stream([prefix, json_part])
    assert raw == [{"id": "4", "choices": []}]


def test_TEST5_split_in_middle_of_json_syntax():
    full = b'data: {"id":"5","choices":[{"index":0}]}\n\n'
    idx = full.index(b'"choices"')
    raw, _, _ = _run_full_stream([full[:idx], full[idx:]])
    assert raw == [{"id": "5", "choices": [{"index": 0}]}]


def test_TEST6_split_in_middle_of_json_string():
    full = b'data: {"id":"6","choices":[{"delta":{"content":"hello world"}}]}\n\n'
    idx = full.index(b"hello world") + 5  # splits "hello" | " world" inside the JSON string
    raw, _, _ = _run_full_stream([full[:idx], full[idx:]])
    assert raw == [{"id": "6", "choices": [{"delta": {"content": "hello world"}}]}]


def test_TEST7_split_in_middle_of_multibyte_utf8_character():
    obj = {"id": "7", "choices": [{"delta": {"content": "café ☕"}}]}
    full = ("data: " + json.dumps(obj, ensure_ascii=False) + "\n\n").encode("utf-8")
    marker = "☕".encode("utf-8")  # HOT BEVERAGE, U+2615 -- 3 bytes in UTF-8
    assert len(marker) == 3
    idx = full.index(marker) + 1  # splits inside the 3-byte sequence, after its first byte
    raw, _, _ = _run_full_stream([full[:idx], full[idx:]])
    assert raw == [obj]


def test_TEST8_split_crlf_across_chunks():
    full = b'data: {"id":"8","choices":[]}\r\n\r\n'
    idx = full.index(b"\r\n") + 1  # splits the FIRST \r\n pair: "...}\r" | "\n\r\n"
    raw, _, _ = _run_full_stream([full[:idx], full[idx:]])
    assert raw == [{"id": "8", "choices": []}]


def test_TEST9_split_blank_line_delimiter_across_chunks():
    full = b'data: {"id":"9","choices":[]}\n\n'
    idx = full.rindex(b"\n\n") + 1  # splits the blank-line terminator itself: "...\n" | "\n"
    raw, _, _ = _run_full_stream([full[:idx], full[idx:]])
    assert raw == [{"id": "9", "choices": []}]


def test_TEST10_two_complete_events_in_one_chunk():
    full = b'data: {"id":"10a","choices":[]}\n\ndata: {"id":"10b","choices":[]}\n\n'
    raw, _, _ = _run_full_stream([full])
    assert raw == [{"id": "10a", "choices": []}, {"id": "10b", "choices": []}]


def test_TEST11_one_complete_event_plus_half_of_next_in_same_chunk():
    part1 = b'data: {"id":"11a","choices":[]}\n\ndata: {"id"'
    part2 = b':"11b","choices":[]}\n\n'
    raw, _, _ = _run_full_stream([part1, part2])
    assert raw == [{"id": "11a", "choices": []}, {"id": "11b", "choices": []}]


def test_TEST12_three_events_across_arbitrary_fragment_sizes():
    full = b'data: {"id":"12a","choices":[]}\n\n' b'data: {"id":"12b","choices":[]}\n\n' b'data: {"id":"12c","choices":[]}\n\n'
    fragments = [full[i : i + 7] for i in range(0, len(full), 7)]  # deliberately hostile, arbitrary 7-byte stride
    assert b"".join(fragments) == full
    raw, _, _ = _run_full_stream(fragments)
    assert raw == [{"id": "12a", "choices": []}, {"id": "12b", "choices": []}, {"id": "12c", "choices": []}]


def test_TEST13_comment_line_followed_by_data():
    full = b': this is a comment, never interpreted as JSON\ndata: {"id":"13","choices":[]}\n\n'
    raw, _, _ = _run_full_stream([full])
    assert raw == [{"id": "13", "choices": []}]


def test_TEST14_event_id_retry_fields_before_data():
    full = b'event: message\nid: evt-14\nretry: 3000\ndata: {"id":"14","choices":[]}\n\n'
    raw, _, _ = _run_full_stream([full])
    assert raw == [{"id": "14", "choices": []}]


def test_TEST15_multiple_data_lines_joined_with_newline():
    # "data:" line 1 value = '{"id":"15",' ; line 2 value = '"choices":[]}' ;
    # joined with "\n" -> '{"id":"15",\n"choices":[]}' -- valid JSON (a raw
    # newline between tokens outside a string is ordinary whitespace).
    full = b'data: {"id":"15",\ndata: "choices":[]}\n\n'
    raw, _, _ = _run_full_stream([full])
    assert raw == [{"id": "15", "choices": []}]


def test_TEST16_done_marker_produces_no_chat_completion_result():
    raw, _, transport = _run_full_stream([b"data: [DONE]\n\n"])
    assert raw == []
    assert transport.invoke_stream_calls == 1


def test_TEST17_malformed_completed_json_fails_closed():
    with pytest.raises(ConfidentialCompatError) as exc:
        _run_full_stream([b"data: {not-json}\n\n"])
    assert exc.value.code == "confidential_decrypted_stream_event_invalid"


def test_TEST18_valid_json_non_dict_fails_closed():
    with pytest.raises(ConfidentialCompatError) as exc:
        _run_full_stream([b"data: [1,2,3]\n\n"])
    assert exc.value.code == "confidential_decrypted_stream_event_invalid"


def test_TEST19_invalid_completed_utf8_fails_closed():
    with pytest.raises(ConfidentialCompatError) as exc:
        _run_full_stream([b"data: \xff\xfe bad utf8\n\n"])
    assert exc.value.code == "confidential_decrypted_stream_event_invalid"


def test_TEST20_outer_terminates_with_incomplete_inner_event_fails_closed():
    with pytest.raises(ConfidentialCompatError) as exc:
        # No trailing blank line is EVER sent -- the outer Gateway stream
        # reaches its own terminal "done" event while this inner SSE
        # event is still open.
        _run_full_stream([b'data: {"id":"20","choices":[]}'])
    assert exc.value.code == "confidential_decrypted_stream_incomplete"


def test_TEST21_source_no_longer_calls_json_loads_on_item_plaintext_directly():
    import inspect

    from confidential.compat import openai_like_client

    source = inspect.getsource(openai_like_client.ConfidentialChatClient._consume_stream)
    assert "decoded = json.loads(item.plaintext)" not in source
    assert "inner_decoder.feed(item.plaintext)" in source


def test_TEST22_source_no_longer_assumes_one_chunk_equals_one_sse_event():
    import inspect

    from confidential.compat import openai_like_client

    source = inspect.getsource(openai_like_client)
    # The old, now-removed per-chunk-is-one-independently-parseable-event
    # helper must be fully gone, not merely unused.
    assert "_parse_decrypted_stream_event_plaintext" not in source
    # The replacement is explicitly stateful/incremental ACROSS feed()
    # calls -- proof this is genuine reassembly, not a single-shot
    # per-fragment parse dressed up differently.
    assert "class _InnerConfidentialStreamDecoder" in source
    assert "_text_buffer" in source
    assert "_event_started" in source


def test_TEST23_real_crypto_boundary_fragmented_across_arbitrary_offsets_reconstructs_exact_events():
    """Reuses the REAL ConfidentialBackendCryptoDriver (genuine
    ML-KEM-768 + HKDF-SHA256 + ChaCha20-Poly1305), same technique as
    tests/providers/backend_01/test_confidential_backend_crypto_driver.py's
    own test_genuine_request_and_response_round_trip_using_only_pqcrypto_directly(),
    extended to MULTIPLE independently-encrypted stream chunks. A
    complete, valid SSE byte stream is split at a deliberately hostile,
    arbitrary byte stride, each fragment is encrypted INDEPENDENTLY
    (its own fresh nonce -- exactly the 'each response.body_iterator
    chunk encrypted independently' contract), then
    each is decrypted with the REAL driver and fed sequentially through
    the REAL decoder and the REAL payload parser -- no mocked final
    parser output anywhere in this test."""
    pqcrypto_kem = pytest.importorskip("pqcrypto.kem.ml_kem_768")
    cryptography_aead = pytest.importorskip("cryptography.hazmat.primitives.ciphers.aead")
    import gzip
    import os as _os

    from cryptography.hazmat.primitives.hashes import SHA256
    from cryptography.hazmat.primitives.kdf.hkdf import HKDF

    from confidential.core.crypto_driver import EncryptedPayload, SessionKeyMaterial
    from confidential.providers.backend_01.crypto_driver import (
        INFO_REQ,
        INFO_STREAM,
        MLKEM_CT_SIZE,
        NONCE_SIZE,
        PROTOCOL_PROFILE_ID,
        TAG_SIZE,
        ConfidentialBackendCryptoDriver,
    )

    # --- client: real session encrypt() (exactly like core/session.py's own encrypt()) ---
    instance_pk, instance_sk = pqcrypto_kem.generate_keypair()
    driver = ConfidentialBackendCryptoDriver()
    request_payload, key_material = driver.encrypt(base64.b64encode(instance_pk).decode(), json.dumps({"model": "m"}).encode())

    # --- "server": decrypt the request to recover the client's response_pk ---
    blob = request_payload.ciphertext
    mlkem_ct_req = blob[:MLKEM_CT_SIZE]
    nonce_req = blob[MLKEM_CT_SIZE : MLKEM_CT_SIZE + NONCE_SIZE]
    ciphertext_req = blob[MLKEM_CT_SIZE + NONCE_SIZE : -TAG_SIZE]
    tag_req = blob[-TAG_SIZE:]
    shared_secret_req = pqcrypto_kem.decrypt(instance_sk, mlkem_ct_req)
    sym_key_req = HKDF(algorithm=SHA256(), length=32, salt=mlkem_ct_req[:16], info=INFO_REQ).derive(shared_secret_req)
    req = json.loads(gzip.decompress(cryptography_aead.ChaCha20Poly1305(sym_key_req).decrypt(nonce_req, ciphertext_req + tag_req, None)))
    response_pk = base64.b64decode(req["e2e_response_pk"])

    # --- "server": open a stream -- encapsulate against response_pk, derive stream_key ---
    stream_mlkem_ct, stream_shared_secret = pqcrypto_kem.encrypt(response_pk)
    stream_key_server = HKDF(algorithm=SHA256(), length=32, salt=stream_mlkem_ct[:16], info=INFO_STREAM).derive(stream_shared_secret)

    # --- the ORIGINAL byte stream, BEFORE the E2EE runtime's own arbitrary chunking ---
    original_stream = b'data: {"id":"1","choices":[{"index":0,"delta":{"content":"a"}}]}\n\n' b'data: {"id":"2","choices":[{"index":0,"delta":{"content":"b"}}]}\n\n' b"data: [DONE]\n\n"

    # --- split at a deliberately hostile, arbitrary byte stride -- never
    # aligned to any JSON/SSE/UTF-8 boundary on purpose ---
    STRIDE = 11
    fragments = [original_stream[i : i + STRIDE] for i in range(0, len(original_stream), STRIDE)]
    assert b"".join(fragments) == original_stream, "sanity: fragments must reconstruct the exact original bytes"

    # --- "server": encrypt EACH fragment independently, own fresh nonce per chunk ---
    encrypted_fragments = []
    for fragment in fragments:
        nonce = _os.urandom(NONCE_SIZE)
        ct_tag = cryptography_aead.ChaCha20Poly1305(stream_key_server).encrypt(nonce, fragment, None)
        encrypted_fragments.append(nonce + ct_tag)

    # --- client side: the REAL Enclave42 driver decrypts init, then EACH chunk independently ---
    session_key_material = SessionKeyMaterial(protocol_profile=PROTOCOL_PROFILE_ID, opaque_material=key_material.opaque_material)
    stream_key_client = driver.decrypt_stream_init(
        session_key_material, EncryptedPayload(ciphertext=stream_mlkem_ct, encoding=driver.crypto_suite)
    )

    decoder = _InnerConfidentialStreamDecoder()
    completed_payloads = []
    for enc_fragment in encrypted_fragments:
        plaintext_fragment = driver.decrypt_stream_chunk(
            stream_key_client, EncryptedPayload(ciphertext=enc_fragment, encoding=driver.crypto_suite)
        )
        completed_payloads.extend(decoder.feed(plaintext_fragment))
    decoder.finalize()

    results = [r for r in (_parse_completed_stream_application_payload(p) for p in completed_payloads) if r is not None]

    assert results == [
        {"id": "1", "choices": [{"index": 0, "delta": {"content": "a"}}]},
        {"id": "2", "choices": [{"index": 0, "delta": {"content": "b"}}]},
    ], "the [DONE] marker correctly produced no application result, using REAL crypto and REAL parsing throughout"


def test_TEST24_stream_true_full_compatibility_path():
    raw, _, transport = _run_full_stream(
        [b'data: {"id":"24a","choices":[]}\n\n', b'data: {"id":"24b","choices":[]}\n\n']
    )
    assert raw == [{"id": "24a", "choices": []}, {"id": "24b", "choices": []}]
    assert transport.session_calls == 1
    assert transport.evidence_calls == 1
    assert transport.invoke_stream_calls == 1


def test_TEST25_stream_false_full_buffering_path():
    events = [_init_event(), _raw_chunk_event(b'data: {"id":"25","choices":[]}\n\n'), _done_event_with_receipt("rcpt_25")]
    transport = FakeTransport(sse_events=events)
    verifier_registry, crypto_registry = _registries()
    client = ConfidentialChatClient(transport, verifier_registry, crypto_registry)

    result = client.create(model="fake-tee-model", messages=[{"role": "user", "content": "hi"}], stream=False, policy=PASSING_POLICY)

    assert isinstance(result, ChatCompletionAggregate)
    assert result.chunks == [{"id": "25", "choices": []}]
    assert transport.session_calls == 1
    assert transport.evidence_calls == 1
    assert transport.invoke_stream_calls == 1
    assert result.receipt_correlation.receipt_id == "rcpt_25"


def test_TEST26_tools_and_tool_choice_request_passthrough_unchanged():
    driver, captured = _capturing_driver_and_dict()
    crypto_registry = CryptoDriverRegistry()
    crypto_registry.register(driver)
    verifier_registry, _ = _registries()
    tools = [{"type": "function", "function": {"name": "get_time"}}]
    events = [_init_event(), _raw_chunk_event(b'data: {"id":"26","choices":[]}\n\n'), _done_event()]
    transport = FakeTransport(sse_events=events)
    client = ConfidentialChatClient(transport, verifier_registry, crypto_registry)

    list(
        client.create(
            model="fake-tee-model",
            messages=[{"role": "user", "content": "hi"}],
            stream=True,
            policy=PASSING_POLICY,
            tools=tools,
            tool_choice="auto",
        )
    )

    assert captured["plaintext"]["tools"] == tools
    assert captured["plaintext"]["tool_choice"] == "auto"


def test_TEST27_usage_capture_unchanged():
    events = [_init_event(), _raw_chunk_event(b'data: {"id":"27","choices":[]}\n\n'), _usage_event(5, 7), _done_event()]
    transport = FakeTransport(sse_events=events)
    verifier_registry, crypto_registry = _registries()
    client = ConfidentialChatClient(transport, verifier_registry, crypto_registry)

    stream = client.create(model="fake-tee-model", messages=[{"role": "user", "content": "hi"}], stream=True, policy=PASSING_POLICY)
    list(stream)

    assert stream.usage.input_tokens == 5
    assert stream.usage.output_tokens == 7


def test_TEST28_receipt_correlation_unchanged():
    events = [_init_event(), _raw_chunk_event(b'data: {"id":"28","choices":[]}\n\n'), _done_event_with_receipt("rcpt_28")]
    transport = FakeTransport(sse_events=events)
    verifier_registry, crypto_registry = _registries()
    client = ConfidentialChatClient(transport, verifier_registry, crypto_registry)

    stream = client.create(model="fake-tee-model", messages=[{"role": "user", "content": "hi"}], stream=True, policy=PASSING_POLICY)
    list(stream)

    assert stream.receipt_correlation.available is True
    assert stream.receipt_correlation.receipt_id == "rcpt_28"


def test_TEST29_exactly_one_fake_dispatch_even_under_heavy_fragmentation():
    full = b'data: {"id":"29","choices":[]}\n\ndata: [DONE]\n\n'
    fragments = [full[i : i + 3] for i in range(0, len(full), 3)]  # heavy, hostile 3-byte stride
    raw, _, transport = _run_full_stream(fragments)
    assert raw == [{"id": "29", "choices": []}]
    assert transport.invoke_stream_calls == 1
    assert transport.session_calls == 1


class _FakeSseResponse:
    """Minimal iterable-of-lines stand-in for an http.client response
    object, matching what _iter_sse_pairs() actually iterates over.
    Also supports the context-manager protocol (__enter__/__exit__) for
    ReferenceUrllibTransport.invoke_stream()'s own
    `with self._urlopen(req) as resp:` usage."""

    def __init__(self, lines):
        self._lines = lines

    def __iter__(self):
        return iter(self._lines)

    def __enter__(self):
        return self

    def __exit__(self, *exc_info):
        return False


def test_iter_sse_pairs_parses_gateway_event_data_line_pairs():
    lines = [
        b"event: init\n",
        b'data: {"a":1}\n',
        b"\n",
        b"event: chunk\n",
        b'data: {"b":2}\n',
        b"\n",
        b"event: done\n",
        b"data: {}\n",
    ]
    pairs = list(_iter_sse_pairs(_FakeSseResponse(lines)))
    assert pairs == [("init", '{"a":1}'), ("chunk", '{"b":2}'), ("done", "{}")]
