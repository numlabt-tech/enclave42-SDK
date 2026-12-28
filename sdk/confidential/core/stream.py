"""Generic, provider-neutral Confidential streaming consumer.

Consumes Enclave42's OWN public SSE wire contract (produced by the
gateway's stream relay) -- NEVER a raw provider (backend) event. This
module has no knowledge of the backend, resource
ids, instance ids, or the X-E2EE-Usage-Passthrough header; it only
knows the generic event kinds "init"/"chunk"/"usage"/"error"/"done" and
delegates decryption to whichever ConfidentialCryptoDriver the
session's own protocol_profile selected (core/crypto_driver.py's
registry -- the SAME selection mechanism the non-streaming path
already uses).

CRITICAL: the crypto driver's session_key_material (holding the
response secret key / derived stream key) NEVER leaves this process.
Nothing in this module serializes, logs, or transmits it -- it is held
in a local Python variable for exactly the lifetime of one stream
consumption call and then goes out of scope.
"""

from __future__ import annotations

import dataclasses
import json
from typing import Any, Dict, Iterable, Iterator, Optional

from .crypto_driver import ConfidentialCryptoDriver, EncryptedPayload, SessionKeyMaterial


@dataclasses.dataclass(frozen=True)
class ConfidentialStreamEvent:
    """One already-classified generic Enclave42 stream event -- the
    SAME vocabulary the gateway's stream events use. `data` is whatever
    the gateway's stream relay put in the SSE `data:` line for this
    event, already JSON-decoded."""

    kind: str  # "init" | "chunk" | "usage" | "error" | "done"
    data: Dict[str, Any] = dataclasses.field(default_factory=dict)


def parse_confidential_sse_event(event_name: str, data_text: str) -> Optional[ConfidentialStreamEvent]:
    """Parses ONE Enclave42-format SSE event/data line pair (as split by
    an ordinary SSE client library) into a ConfidentialStreamEvent.
    Enclave42's own wire format is `event: <kind>\\ndata: <json>` --
    structurally different from, and never exposing, the backend's own
    single-line `data: {...}`
    convention; this function never sees a confidential backend field name.
    """
    kind = (event_name or "").strip()
    if kind not in ("init", "chunk", "usage", "error", "done"):
        return None
    raw = (data_text or "").strip()
    if not raw:
        return ConfidentialStreamEvent(kind=kind, data={})
    try:
        data = json.loads(raw)
    except json.JSONDecodeError:
        return None
    if not isinstance(data, dict):
        return None
    return ConfidentialStreamEvent(kind=kind, data=data)


@dataclasses.dataclass(frozen=True)
class DecryptedChunk:
    plaintext: bytes


@dataclasses.dataclass(frozen=True)
class NormalizedStreamUsage:
    input_tokens: Optional[int]
    output_tokens: Optional[int]
    total_tokens: Optional[int]
    cached_input_tokens: Optional[int]


@dataclasses.dataclass(frozen=True)
class StreamProviderError:
    code: Optional[str]
    message: Optional[str]


def consume_confidential_stream(
    events: Iterable[ConfidentialStreamEvent],
    crypto_driver: ConfidentialCryptoDriver,
    session_key_material: SessionKeyMaterial,
) -> Iterator[Any]:
    """Consumes generic Enclave42 stream events, decrypting "init"/
    "chunk" events CLIENT-SIDE via the given crypto_driver, and yields:
      - DecryptedChunk(plaintext=...) for each decrypted "chunk"
      - NormalizedStreamUsage(...) for each "usage" event
      - StreamProviderError(...) for an "error" event
      - the string "done" for the terminal event

    `session_key_material` is the SAME SessionKeyMaterial the matching
    (non-streaming) crypto_driver.encrypt() call for this request
    already produced -- the caller obtained and holds it locally
    exactly as core/session.py's own non-streaming path already
    requires; this function never derives, fabricates, or receives it
    from anywhere else (never from the gateway, never from a stream
    event itself).

    Requires the driver to implement decrypt_stream_init()/
    decrypt_stream_chunk() (see providers/backend_01/crypto_driver.py) --
    raises AttributeError immediately, before consuming anything, if it
    does not (a driver that never advertises streaming support should
    never be handed a stream to consume at all -- mirrors the gateway's
    own metering gate).

    The derived stream symmetric key lives ONLY in this generator's own
    local `stream_key` variable -- never returned, never logged, never
    part of any yielded value.
    """
    if not hasattr(crypto_driver, "decrypt_stream_init") or not hasattr(crypto_driver, "decrypt_stream_chunk"):
        raise AttributeError(
            f"consume_confidential_stream: crypto driver for protocol_profile "
            f'"{session_key_material.protocol_profile}" does not support streaming '
            f"(missing decrypt_stream_init/decrypt_stream_chunk)"
        )

    stream_key: Optional[bytes] = None

    for event in events:
        if event.kind == "init":
            ciphertext_b64 = event.data.get("ciphertext_base64")
            encoding = event.data.get("encoding")
            if not isinstance(ciphertext_b64, str):
                raise ValueError("consume_confidential_stream: 'init' event missing ciphertext_base64")
            import base64 as _base64

            payload = EncryptedPayload(ciphertext=_base64.b64decode(ciphertext_b64), encoding=encoding or "")
            stream_key = crypto_driver.decrypt_stream_init(session_key_material, payload)
            continue

        if event.kind == "chunk":
            if stream_key is None:
                raise RuntimeError("consume_confidential_stream: received a 'chunk' event before 'init'")
            ciphertext_b64 = event.data.get("ciphertext_base64")
            encoding = event.data.get("encoding")
            if not isinstance(ciphertext_b64, str):
                raise ValueError("consume_confidential_stream: 'chunk' event missing ciphertext_base64")
            import base64 as _base64

            payload = EncryptedPayload(ciphertext=_base64.b64decode(ciphertext_b64), encoding=encoding or "")
            plaintext = crypto_driver.decrypt_stream_chunk(stream_key, payload)
            yield DecryptedChunk(plaintext=plaintext)
            continue

        if event.kind == "usage":
            yield NormalizedStreamUsage(
                input_tokens=event.data.get("input_tokens"),
                output_tokens=event.data.get("output_tokens"),
                total_tokens=event.data.get("total_tokens"),
                cached_input_tokens=event.data.get("cached_input_tokens"),
            )
            continue

        if event.kind == "error":
            yield StreamProviderError(code=event.data.get("code"), message=event.data.get("message"))
            continue

        if event.kind == "done":
            yield "done"
            continue
