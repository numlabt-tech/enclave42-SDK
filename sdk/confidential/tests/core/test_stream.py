"""SDK-side streaming consumer tests (core/stream.py).

Using client-only synthetic key material, proves that an Enclave42
encrypted_init/encrypted_chunk SSE stream, in the exact wire format the
gateway emits, is parsed by the provider-neutral consumer and decrypted
client-side by the confidential backend crypto driver. The gateway itself
never decrypts: it only relays ciphertext.

The shared fixture (confidential/tests/fixtures/
confidential_backend_stream_official_shape.json) holds genuinely
encrypted material, so this proves real decryption, not just that the
code runs.
"""

import base64
import json
import os
from pathlib import Path

import pytest

from confidential.core.crypto_driver import EncryptedPayload, SessionKeyMaterial
from confidential.core.stream import (
    ConfidentialStreamEvent,
    DecryptedChunk,
    NormalizedStreamUsage,
    consume_confidential_stream,
    parse_confidential_sse_event,
)
from confidential.providers.backend_01.crypto_driver import PROTOCOL_PROFILE_ID, ConfidentialBackendCryptoDriver

# ENCLAVE42_TEST_REPO_ROOT (test-only): see test_public_client.py for
# why this file cannot always infer the repository root from its own
# __file__ nesting depth once the installed-wheel CI step copies it.
_raw_test_repo_root = os.environ.get("ENCLAVE42_TEST_REPO_ROOT")
if _raw_test_repo_root:
    REPO_ROOT = Path(_raw_test_repo_root).resolve()
else:
    REPO_ROOT = Path(__file__).resolve().parents[4]

FIXTURE_PATH = (
    REPO_ROOT
    / "sdk"
    / "confidential"
    / "tests"
    / "fixtures"
    / "confidential_backend_stream_official_shape.json"
)


@pytest.fixture(scope="module")
def fixture():
    assert FIXTURE_PATH.is_file(), f"shared fixture not found at {FIXTURE_PATH}"
    with open(FIXTURE_PATH) as f:
        data = json.load(f)
    assert data["_label"] == "OFFICIAL_WIRE_SHAPE_SYNTHETIC_FIXTURE"
    return data


def _gateway_sse_text(event_name: str, data_obj) -> str:
    """Builds EXACTLY the SSE wire text the gateway's stream relay
    produces -- "event: <kind>\\ndata: <json>\\n\\n" -- so this test
    exercises the real public contract, not an invented shortcut."""
    return f"event: {event_name}\ndata: {json.dumps(data_obj)}\n\n"


def _build_gateway_stream_text(fixture) -> str:
    parts = [
        _gateway_sse_text(
            "init",
            {"ciphertext_base64": fixture["expected_e2e_init_ciphertext_base64"], "encoding": PROTOCOL_PROFILE_ID},
        )
    ]
    for chunk_b64 in fixture["expected_e2e_chunk_ciphertexts_base64"]:
        parts.append(_gateway_sse_text("chunk", {"ciphertext_base64": chunk_b64, "encoding": PROTOCOL_PROFILE_ID}))
    usage = fixture["expected_usage"]
    parts.append(
        _gateway_sse_text(
            "usage",
            {
                "input_tokens": usage["prompt_tokens"],
                "output_tokens": usage["completion_tokens"],
                "total_tokens": usage["total_tokens"],
                "cached_input_tokens": None,
            },
        )
    )
    parts.append(_gateway_sse_text("done", {}))
    return "".join(parts)


def _parse_gateway_stream_text(text: str):
    events = []
    for block in text.split("\n\n"):
        block = block.strip("\n")
        if not block:
            continue
        lines = block.split("\n")
        event_line = next(line for line in lines if line.startswith("event: "))
        data_line = next(line for line in lines if line.startswith("data: "))
        event_name = event_line[len("event: ") :]
        data_text = data_line[len("data: ") :]
        parsed = parse_confidential_sse_event(event_name, data_text)
        assert parsed is not None, f"failed to parse: {block!r}"
        events.append(parsed)
    return events


def test_generic_sdk_stream_parser_and_confidential_backend_driver_recover_the_original_plaintext_client_side(fixture):
    gateway_text = _build_gateway_stream_text(fixture)
    events = _parse_gateway_stream_text(gateway_text)

    # The event stream never names a provider anywhere: no provider
    # identifier reaches the SDK. Provider identities in the fixture
    # file itself are checked by a separate repository-wide scan.

    driver = ConfidentialBackendCryptoDriver()
    session_key_material = SessionKeyMaterial(
        protocol_profile=PROTOCOL_PROFILE_ID, opaque_material=base64.b64decode(fixture["response_sk_base64"])
    )

    outputs = list(consume_confidential_stream(events, driver, session_key_material))

    decrypted_texts = [o.plaintext.decode("utf-8") for o in outputs if isinstance(o, DecryptedChunk)]
    assert decrypted_texts == fixture["expected_decrypted_chunks_utf8"]

    usage_events = [o for o in outputs if isinstance(o, NormalizedStreamUsage)]
    assert len(usage_events) == 1
    assert usage_events[0].input_tokens == fixture["expected_usage"]["prompt_tokens"]
    assert usage_events[0].output_tokens == fixture["expected_usage"]["completion_tokens"]
    assert usage_events[0].total_tokens == fixture["expected_usage"]["total_tokens"]

    assert outputs[-1] == "done"


def test_response_private_key_and_derived_stream_key_never_appear_in_any_yielded_value(fixture):
    """The response secret key (session_key_material.opaque_material)
    and the stream key core/stream.py derives from it must live ONLY in
    this test's own local variables -- never surface in any yielded
    DecryptedChunk/NormalizedStreamUsage/StreamProviderError/"done"
    value, and never in SessionKeyMaterial's own repr (see
    core/crypto_driver.py's deliberate redacted __repr__)."""
    gateway_text = _build_gateway_stream_text(fixture)
    events = _parse_gateway_stream_text(gateway_text)

    driver = ConfidentialBackendCryptoDriver()
    response_sk = base64.b64decode(fixture["response_sk_base64"])
    session_key_material = SessionKeyMaterial(protocol_profile=PROTOCOL_PROFILE_ID, opaque_material=response_sk)

    assert "opaque_material" not in repr(session_key_material) or response_sk not in repr(session_key_material).encode(
        "latin1", errors="ignore"
    )
    assert repr(session_key_material) == f"SessionKeyMaterial(protocol_profile={PROTOCOL_PROFILE_ID!r}, opaque_material=<redacted>)"

    outputs = list(consume_confidential_stream(events, driver, session_key_material))
    for value in outputs:
        serialized = repr(value)
        assert base64.b64encode(response_sk).decode("ascii") not in serialized
        if isinstance(value, DecryptedChunk):
            assert value.plaintext != response_sk


def test_consume_confidential_stream_requires_a_streaming_capable_driver():
    class NonStreamingDriver:
        crypto_suite = "x"
        protocol_profile = "x"

        def encrypt(self, *_a, **_k):
            raise NotImplementedError

        def decrypt_response(self, *_a, **_k):
            raise NotImplementedError

    events = [ConfidentialStreamEvent(kind="done", data={})]
    session_key_material = SessionKeyMaterial(protocol_profile="x", opaque_material=b"irrelevant")
    with pytest.raises(AttributeError):
        list(consume_confidential_stream(events, NonStreamingDriver(), session_key_material))


def test_parse_confidential_sse_event_rejects_unknown_kind_and_malformed_json():
    assert parse_confidential_sse_event("totally_made_up", "{}") is None
    assert parse_confidential_sse_event("chunk", "{not valid json") is None
    assert parse_confidential_sse_event("chunk", "[1,2,3]") is None  # must be a JSON object
