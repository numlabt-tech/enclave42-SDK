"""Minimum usable OpenAI-like compatibility layer, built entirely on the
existing core (core/session.py's ConfidentialSessionClient, core/stream.py's
SSE consumer). No new cryptography, no new attestation logic, no new
network client is implemented here -- see the "What this file does NOT
do" section below.

WHY THE PLAINTEXT SHAPE IS OPENAI-LIKE: the Confidential pipeline
already carries an OpenAI-chat-completions-shaped plaintext as the thing
it encrypts: `{"model": ..., "stream": ..., "max_tokens": ...,
"messages": [...]}`, JSON-encoded and handed to `client.encrypt()`. This
module turns that shape into a reusable call surface.

CUSTOMER-FACING ROUTES ONLY: this client talks to the Bearer-token
authenticated customer routes (POST /v1/confidential/session, POST
/v1/confidential/session/{id}/evidence, POST /v1/confidential/invoke,
POST /v1/chat/completions with Content-Type: application/octet-stream and
an X-Confidential-Session-Id header), never to any internal
service-to-service boundary of the gateway.

OPENAI STANDARD ENDPOINT: the encrypted inference dispatch below targets
POST /v1/chat/completions (the SAME octet-stream +
X-Confidential-Session-Id wire contract as the legacy POST
/v1/confidential/invoke:stream route, which the Gateway keeps
operational for backward compatibility). ReferenceUrllibTransport is
the ONLY place the URL is hardcoded; every other class in this module
(ConfidentialChatClient, ConfidentialSessionClient, _consume_stream(), the
inner SSE decoder) has no knowledge of the URL at all.

NON-STREAMING: the Gateway's wire-level, true non-streaming
`/v1/confidential/invoke` route is not usable for metered inference: the
confidential backend never returns usage for non-streaming requests, so
the Gateway rejects every such call before dispatch. This cannot be
fixed on the Gateway side either: streamed chunks are encrypted under a
different KDF domain (INFO_STREAM) than a single non-stream envelope
(INFO_RESP) would use, so the Gateway could not "re-encrypt" a buffered
stream into a non-stream ciphertext -- doing so would require a
server-side key, which by design does not exist.

`create(stream=False)` therefore does NOT attempt the Gateway's
non-streaming wire route at all. It internally drives the exact same
session -> evidence -> verify -> encrypt -> ONE POST /v1/chat/completions
(encrypted, streaming) sequence stream=True already uses (see _prepare_encrypted_request()/
_create_stream() below -- one shared implementation, never a second
one), and buffers the already-legitimately-decrypted plaintext chunks
CLIENT-SIDE, inside this SDK, before returning control to the caller.
This happens entirely within the customer's own trust boundary, after
decryption has already legitimately occurred there -- it changes
nothing about the Gateway, the wire protocol, E2EE, attestation,
billing, or Security Receipt minting: there is still exactly one real
dispatch, one real Idempotency-Key, one real receipt. Only the SDK's
own return-timing changes. A mid-stream failure (transport error,
attestation failure, provider error event) raises out of
create(stream=False) exactly as it would out of iterating the
stream=True path -- no partial ChatCompletionAggregate is ever
constructed, and no usage/receipt_correlation is ever fabricated for a
failed or incomplete stream.

PER-INFERENCE RECEIPT CORRELATION: the streaming route's terminal "done"
SSE event carries the exact minted receipt id. The Gateway emits it only
after billing/completion/minting have committed in the same
transaction, and adds `receipt_id` to the "done" event's data only when
present (`data: "{}"` otherwise). `create()` returns a
ConfidentialChatStream; its `.receipt_correlation` property is
unavailable (`available=False`) until the stream has been fully consumed
(the Gateway cannot know the receipt id until after the last content
chunk -- there is no way to attach it to an already-yielded chunk), then
reports the real `receipt_id`. Never a "most recent receipt" guess,
never a timestamp heuristic -- only the Gateway's own value, or
unavailable. The non-streaming invoke route reports the same id in an
`X-Security-Receipt-Id` response header. This wrapper never reaches that
header (create(stream=False) never opens the true non-stream wire route,
see above), but a customer calling the invoke route directly through a
low-level ReferenceUrllibTransport response would still see it.

RESPONSE SHAPE / TOOLS-TOOL_CHOICE PROVIDER SUPPORT -- NOT CLAIMED: this
module does not know, and does not claim, whether the decrypted response
plaintext is OpenAI-chat-completion-shaped, or whether the TEE-hosted
model server honors `tools`/`tool_choice` at all. The request side is
guaranteed (the plaintext this module builds and encrypts carries these
fields verbatim, unexamined, exactly like `messages`); whether the
provider executes them is not. ChatCompletionResult/
ChatCompletionAggregate below therefore expose the raw decrypted
dict(s) verbatim rather than reshaping them into an assumed OpenAI
response object.

WHAT THIS FILE DOES NOT DO:
- No new crypto: every encrypt/decrypt/verify call is a direct call
  into core/session.py's ConfidentialSessionClient, unmodified.
- No new attestation policy: the caller supplies a VerificationPolicy
  (core/types.py) exactly as core/session.py already requires; this
  module invents no default.
- No bundled HTTP client: `transport` is caller-supplied, mirroring
  ConfidentialSessionClient.invoke()'s own transport-agnostic design
  (core/session.py) -- this keeps the class trivially testable
  with a fake transport, exactly like the rest of this SDK's test
  suite already does, and avoids introducing a new HTTP dependency.
  `ReferenceUrllibTransport` below is one concrete implementation,
  built from the standard library only, faithful to the Gateway's
  session, evidence, invoke and stream-invoke wire shapes -- provided
  for convenience, not wired as a default.
"""

from __future__ import annotations

import codecs
import dataclasses
import json
from typing import Any, Callable, Dict, Iterator, List, Optional

from ..core.challenge import generate_attestation_challenge
from ..core.crypto_driver import CryptoDriverRegistry, EncryptedPayload
from ..core.session import ConfidentialSessionClient, ConfidentialSessionError
from ..core.stream import NormalizedStreamUsage, consume_confidential_stream, parse_confidential_sse_event
from ..core.types import AttestationChallenge, ConfidentialSessionInfo, EvidenceBundle, VerificationPolicy
from ..core.verifier import VerifierRegistry

DEFAULT_MAX_TOKENS_UNSET = object()

# The sentinel the reference upstream E2EE transport uses to terminate
# an OpenAI-shaped SSE stream INSIDE the encrypted plaintext -- distinct
# from, and never observed by, the Gateway's own outer "done" event
# (consumed separately by core/stream.py's
# parse_confidential_sse_event()/consume_confidential_stream()).
# A decrypted chunk carrying this marker is a normal, expected terminal
# marker from the underlying provider protocol, never itself surfaced
# as a ChatCompletionResult.
_DECRYPTED_STREAM_DONE_MARKER = "[DONE]"


class ConfidentialCompatError(Exception):
    """Raised for a wrapper-level condition (not a core/session.py
    ConfidentialSessionError, which this module lets propagate
    unchanged -- see the module docstring's fail-closed discussion)."""

    def __init__(self, message: str, code: str):
        super().__init__(message)
        self.code = code


class _InnerConfidentialStreamDecoder:
    """Reassembles the INNER, already-decrypted response byte stream
    from an arbitrary sequence of DecryptedChunk.plaintext fragments.

    Two tempting assumptions about where a DecryptedChunk's boundary
    falls are both WRONG against a real provider dispatch:
      1. "one DecryptedChunk == one raw JSON object" (fails with
         JSONDecodeError).
      2. "one DecryptedChunk == one complete, independently-parseable
         SSE event" (fails with
         confidential_decrypted_stream_event_invalid).
    The upstream runtime encrypts each response.body_iterator
    chunk independently, and that iterator's own chunk boundary is
    ARBITRARY -- not a JSON, SSE-line, SSE-event, or UTF-8 boundary.
    This class therefore owns NO assumption about where a fragment ends;
    it is a genuine incremental byte-stream reassembler, correct for
    fragment boundaries falling anywhere at all, including mid-UTF-8-
    character, mid-line-terminator, or mid-JSON-token.

    Owned by exactly ONE _consume_stream() invocation -- no shared or
    global state; a fresh instance is constructed per stream.

    Responsibilities, and ONLY these:
      - correct incremental UTF-8 decoding across fragment boundaries
        (via Python's own codecs incremental UTF-8 decoder -- a
        multi-byte character split across two fragments is buffered
        internally and decoded correctly once complete, never
        mis-decoded or dropped)
      - correct SSE line splitting (LF, CRLF, or a lone trailing CR,
        each possibly itself split across fragments)
      - correct SSE event framing per the standard text/event-stream
        contract: `event:`/`id:`/`retry:` fields and `: comment` lines
        are recognized and ignored (never interpreted as JSON); `data:`
        line(s) are collected; a blank line dispatches the event
      - concatenating multiple `data:` lines within one event with
        "\\n", per the SSE spec

    Deliberately does NOT parse JSON and does NOT interpret [DONE] --
    feed() returns each COMPLETED event's raw data-field text (str),
    unparsed; the caller (_consume_stream()) applies
    _parse_completed_stream_application_payload() to each
    (`completed_payloads = decoder.feed(...); for payload in
    completed_payloads: ...`). An event with no `data:` field at all
    produces no output (per SSE spec -- not every event carries an
    application payload; e.g. a bare `event: ping` line followed by a
    blank line).

    Never includes decrypted plaintext in any exception message or log
    line, at any point.
    """

    def __init__(self) -> None:
        self._utf8_decoder = codecs.getincrementaldecoder("utf-8")(errors="strict")
        self._text_buffer = ""
        self._data_lines: List[str] = []
        # True from the first non-blank line of an event until that
        # event's own terminating blank line arrives -- lets finalize()
        # detect "the outer stream ended mid-event" (a required
        # fail-closed case) even when that event never
        # produced a data: field at all.
        self._event_started = False

    def _decode_bytes(self, chunk: bytes, final: bool) -> str:
        try:
            return self._utf8_decoder.decode(chunk, final)
        except UnicodeDecodeError as exc:
            raise ConfidentialCompatError(
                "Decrypted stream contains invalid UTF-8 -- refusing to parse "
                "(the plaintext itself is never included in this message or logged).",
                code="confidential_decrypted_stream_event_invalid",
            ) from exc

    def _extract_lines(self) -> List[str]:
        """Pulls every COMPLETE line out of the text buffer, leaving any
        trailing partial line -- including an ambiguous trailing lone
        '\\r' that might still turn into '\\r\\n' on the next feed() --
        buffered for later. Supports LF, CRLF, and a bare CR, each
        possibly arriving in separate feed() calls."""
        buf = self._text_buffer
        n = len(buf)
        lines: List[str] = []
        start = 0
        i = 0
        while i < n:
            ch = buf[i]
            if ch == "\n":
                lines.append(buf[start:i])
                i += 1
                start = i
            elif ch == "\r":
                if i + 1 < n:
                    if buf[i + 1] == "\n":
                        lines.append(buf[start:i])
                        i += 2
                    else:
                        lines.append(buf[start:i])
                        i += 1
                    start = i
                else:
                    # Trailing lone '\r' -- could still become '\r\n' on
                    # the very next feed(); hold it back rather than
                    # guessing.
                    break
            else:
                i += 1
        self._text_buffer = buf[start:]
        return lines

    def _process_line(self, line: str, completed_payloads: List[str]) -> None:
        if line == "":
            # Blank line: dispatch the event (per SSE spec, only if it
            # actually carried a data: field -- otherwise it produced no
            # application payload at all, which is normal, not an error).
            if self._data_lines:
                completed_payloads.append("\n".join(self._data_lines))
            self._data_lines = []
            self._event_started = False
            return
        self._event_started = True
        if line.startswith(":"):
            return  # comment line -- ignored, never interpreted.
        if ":" in line:
            field, _, value = line.partition(":")
            if value.startswith(" "):
                value = value[1:]  # SSE spec: strip exactly one leading space, not all whitespace.
        else:
            field, value = line, ""
        if field == "data":
            self._data_lines.append(value)
        # event:/id:/retry:/any other field name -- deliberately ignored;
        # never interpreted as JSON, never affects data reassembly.

    def feed(self, plaintext: bytes) -> List[str]:
        """Feeds ONE more arbitrary-boundary decrypted fragment. Returns
        the raw (unparsed) data-field text of every SSE event fully
        completed by this call -- zero, one, or several, depending on
        how the fragment boundaries happen to fall."""
        if not isinstance(plaintext, (bytes, bytearray)):
            raise ConfidentialCompatError(
                "Decrypted stream fragment must be bytes.",
                code="confidential_decrypted_stream_event_invalid",
            )
        text = self._decode_bytes(bytes(plaintext), final=False)
        self._text_buffer += text
        completed_payloads: List[str] = []
        for line in self._extract_lines():
            self._process_line(line, completed_payloads)
        return completed_payloads

    def finalize(self) -> None:
        """Called exactly once, after the OUTER Enclave42 stream's own
        terminal event -- flushes the UTF-8 decoder (raising, wrapped,
        if it was left holding genuinely incomplete/invalid trailing
        bytes) and verifies the inner stream ended in a clean, fully
        -terminated state: no buffered partial line, and no event
        started but never closed by its own blank line. Never silently
        discards partial UTF-8/line/event state -- a correctly completed
        stream (last event closed, buffer fully drained) passes with no
        error and no return value."""
        tail_text = self._decode_bytes(b"", final=True)
        if tail_text:
            self._text_buffer += tail_text
        if self._text_buffer or self._event_started:
            raise ConfidentialCompatError(
                "Decrypted stream ended with an incomplete SSE line or event -- refusing to treat it as "
                "complete (the plaintext itself is never included in this message or logged).",
                code="confidential_decrypted_stream_incomplete",
            )


def _parse_completed_stream_application_payload(data_payload: str) -> Optional[Dict[str, Any]]:
    """Given ONE fully reconstructed SSE event's data-field text
    (already assembled across
    arbitrary-boundary decrypted fragments by
    _InnerConfidentialStreamDecoder -- see that class's own docstring),
    decides whether it is the provider's `[DONE]` terminal marker
    (returns None, never JSON-decoded, never fabricated into a
    ChatCompletionResult) or an application JSON object (returns the
    parsed dict exactly as decoded -- no OpenAI-response reshaping, no
    inferred fields). Malformed JSON, or JSON that is not an object,
    fails closed with ConfidentialCompatError
    (code="confidential_decrypted_stream_event_invalid"); the plaintext
    is never included in the raised message."""
    if data_payload == _DECRYPTED_STREAM_DONE_MARKER:
        return None
    try:
        parsed = json.loads(data_payload)
    except json.JSONDecodeError as exc:
        raise ConfidentialCompatError(
            "Decrypted stream event's SSE data payload is not valid JSON -- refusing to parse "
            "(the plaintext itself is never included in this message or logged).",
            code="confidential_decrypted_stream_event_invalid",
        ) from exc
    if not isinstance(parsed, dict):
        raise ConfidentialCompatError(
            "Decrypted stream event's SSE data payload must be a JSON object.",
            code="confidential_decrypted_stream_event_invalid",
        )
    return parsed


@dataclasses.dataclass(frozen=True)
class ReceiptCorrelation:
    """`receipt_id` is the exact identifier the Gateway's terminal SSE
    `done` event carries -- set by the Gateway always AFTER the receipt
    has actually been minted and persisted, never before. `available`
    is True if and only if `receipt_id` is a
    real, non-empty string obtained from that event -- never guessed,
    never a "most recent receipt" fallback. It is unavoidably only
    knowable once the WHOLE stream has been consumed (the Gateway does
    not mint a receipt, and therefore cannot know its id, until after
    the last content chunk) -- see ConfidentialChatStream, which is
    where this actually becomes available; a mid-stream chunk simply
    has no correlation to report yet, which is correct, not a bug."""

    available: bool
    session_id: str
    receipt_id: Optional[str] = None
    reason: Optional[str] = None


@dataclasses.dataclass(frozen=True)
class ChatCompletionResult:
    """The decrypted, JSON-decoded plaintext response, as-is. This
    wrapper does NOT reshape it into a specific OpenAI response schema
    -- see the module docstring's "RESPONSE SHAPE" section: no fixture
    or test in this repository proves what the decrypted response plaintext
    actually contains, so reshaping it here would be inventing a
    contract this module cannot verify. `raw` is exactly
    json.loads(decrypted_plaintext). No receipt_correlation on this
    per-chunk type -- see ConfidentialChatStream.receipt_correlation,
    which is the one place this is actually knowable (only after the
    stream ends)."""

    raw: Dict[str, Any]
    session_id: str


@dataclasses.dataclass(frozen=True)
class ChatCompletionAggregate:
    """Returned by ConfidentialChatClient.create(stream=False) -- the
    SDK-side stream-then-buffer result (see the module docstring's
    "NON-STREAMING" section). NOT
    claimed to be a single OpenAI non-streaming response object: this
    module has no local proof of the decrypted plaintext's shape (see
    the module docstring's "RESPONSE SHAPE" section), so merging
    multiple decrypted chunks into one assumed `choices`/`message`
    structure would be inventing a contract this module cannot verify.
    `chunks` is therefore the exact, ordered list of decrypted plaintext
    dicts the internal stream produced -- unexamined and unmerged, so
    the actual decrypted JSON content is preserved as-is."""

    chunks: List[Dict[str, Any]]
    session_id: str
    usage: Optional[NormalizedStreamUsage]
    receipt_correlation: ReceiptCorrelation


class ConfidentialChatStream:
    """Iterable of ChatCompletionResult content chunks, returned by
    ConfidentialChatClient.create(stream=True) (and driven internally,
    then fully consumed, by create(stream=False) -- see
    ConfidentialChatClient._create_buffered()). `receipt_correlation`
    and `usage` both start unavailable/None and become populated only
    once iteration reaches the Gateway's terminal event -- i.e. only
    after the caller has fully consumed this iterator (a `for chunk in
    stream: ...` loop that runs to completion, or an explicit drain).
    Reading either before that point (or after an early
    `break`/exception) correctly reports unavailable/None -- no receipt
    exists, and no final usage is known, for a stream that has not
    actually finished."""

    def __init__(self, chunk_iterator: Iterator[ChatCompletionResult], session_id: str):
        self._chunk_iterator = chunk_iterator
        self._receipt_correlation = ReceiptCorrelation(
            available=False,
            session_id=session_id,
            receipt_id=None,
            reason="Stream not yet fully consumed -- the Gateway mints the receipt only after the terminal event.",
        )
        self._usage: Optional[NormalizedStreamUsage] = None
        self.session_id = session_id

    def __iter__(self) -> "ConfidentialChatStream":
        return self

    def __next__(self) -> ChatCompletionResult:
        return next(self._chunk_iterator)

    @property
    def receipt_correlation(self) -> ReceiptCorrelation:
        return self._receipt_correlation

    @property
    def usage(self) -> Optional[NormalizedStreamUsage]:
        """The SAME NormalizedStreamUsage object core/stream.py's
        consume_confidential_stream() already yields for the real
        provider "usage" SSE event -- never re-derived, re-estimated,
        or fabricated. None until the stream has produced that event
        (ordinarily just before the terminal "done")."""
        return self._usage


class ConfidentialChatClient:
    """OpenAI-like call surface: `client.create(model=..., messages=...,
    stream=True|False, policy=...)`. Every crypto/attestation/
    session-state operation is a direct, unmodified call into
    core/session.py -- this class only assembles the OpenAI-shaped
    plaintext, drives the session lifecycle in the required order, and
    unwraps the transport responses. See the module docstring for what
    is deliberately out of scope.

    stream=True and stream=False share ONE implementation of the
    session/evidence/verify/encrypt sequence (_prepare_encrypted_request())
    and ONE implementation of stream construction/consumption
    (_create_stream()/_consume_stream()) -- stream=False
    (_create_buffered()) calls _create_stream() internally and fully
    drains it; it never opens a second dispatch and never reimplements
    any of the session/attestation/encryption logic.
    """

    def __init__(
        self,
        transport: "ConfidentialTransport",
        verifier_registry: Optional[VerifierRegistry] = None,
        crypto_driver_registry: Optional[CryptoDriverRegistry] = None,
    ) -> None:
        if verifier_registry is None or crypto_driver_registry is None:
            raise ConfidentialCompatError(
                "ConfidentialChatClient requires verifier_registry and crypto_driver_registry "
                "(e.g. providers/backend_01's register_backend()) -- this class registers no "
                "provider plugin itself, matching the rest of this SDK's provider-neutral core.",
                code="confidential_compat_missing_registry",
            )
        self._transport = transport
        self._verifier_registry = verifier_registry
        self._crypto_driver_registry = crypto_driver_registry
        # Ergonomics-only namespace -- see ChatNamespace/ChatCompletionsNamespace
        # below. client.chat.completions.create(...) delegates straight
        # to this same create() method; no business logic lives there.
        self.chat = ChatNamespace(self)

    def create(
        self,
        *,
        model: str,
        messages: list,
        stream: bool,
        policy: VerificationPolicy,
        max_tokens: Any = DEFAULT_MAX_TOKENS_UNSET,
        **extra_fields: Any,
    ):
        """For stream=True, returns a ConfidentialChatStream: an
        iterable of ChatCompletionResult content chunks whose
        `.receipt_correlation`/`.usage` properties become available
        only once the stream is fully consumed (see
        ConfidentialChatStream's own docstring).

        For stream=False, internally drives the exact same stream=True sequence to
        completion (one real dispatch) and returns a
        ChatCompletionAggregate -- see the module docstring's
        "NON-STREAMING" section and _create_buffered() below. A
        mid-stream failure raises out of this call; no partial
        ChatCompletionAggregate is ever returned.

        `extra_fields` (e.g. tools/tool_choice) are included verbatim in
        the encrypted plaintext, unexamined, for both modes -- see the
        module docstring's "RESPONSE SHAPE / TOOLS" section: whether the
        confidential backend actually honors them is UNKNOWN, not
        something this wrapper claims either way.
        """
        if stream:
            return self._create_stream(model=model, messages=messages, policy=policy, max_tokens=max_tokens, extra_fields=extra_fields)
        return self._create_buffered(model=model, messages=messages, policy=policy, max_tokens=max_tokens, extra_fields=extra_fields)

    def _prepare_encrypted_request(
        self,
        *,
        model: str,
        messages: list,
        policy: VerificationPolicy,
        max_tokens: Any,
        extra_fields: Dict[str, Any],
    ):
        """Shared by stream=True and stream=False -- session, evidence,
        local verification, plaintext assembly, encryption. Exactly ONE
        call per create() invocation either way (stream=False calls this
        exactly once, via _create_stream(), never twice) -- one session,
        one attestation check, one encrypt() call, matching "exactly one
        provider dispatch" downstream. Raises ConfidentialCompatError
        (attestation policy failure) BEFORE any dispatch is attempted,
        for both modes identically.
        """
        session_info = self._transport.create_session(model=model, stream=True)
        # Execution-model gate: this compatibility layer's own hard
        # gate, checked BEFORE any
        # evidence request, verification, or encryption is attempted --
        # never a silent fallback to the public `model` id. The core,
        # generic ConfidentialSessionClient below has no opinion on this
        # field (a hand-built/older fixture that never set it still
        # works with core session.py directly); only THIS OpenAI-like
        # layer requires it, because only this layer builds a plaintext
        # `model` field on the caller's behalf.
        if not session_info.execution_model:
            raise ConfidentialCompatError(
                f'Confidential session for model "{model}" (session {session_info.session_id}) did not '
                "carry execution_model -- refusing to build a plaintext request without the Confidential "
                "runtime's own served-model id. No evidence request, no verification, no encryption, and "
                "no dispatch were attempted.",
                code="confidential_execution_model_missing",
            )
        session = ConfidentialSessionClient(
            session=session_info,
            verifier_registry=self._verifier_registry,
            crypto_driver_registry=self._crypto_driver_registry,
        )
        challenge = session.generate_verification_challenge()

        def fetch_evidence(chal: AttestationChallenge) -> EvidenceBundle:
            return self._transport.fetch_evidence(session_info.session_id, chal)

        session.request_evidence(challenge, fetch_evidence)
        result = session.verify(policy)
        if not result.policy_passed:
            raise ConfidentialCompatError(
                f'Confidential attestation policy "{policy.name}" did not pass for session '
                f"{session_info.session_id} -- encryption is forbidden, no request was sent.",
                code="confidential_compat_attestation_failed",
            )

        # The plaintext that actually reaches the TEE-hosted model
        # server must name the model the Confidential runtime serves
        # (session_info.execution_model), NOT the public Enclave42 model
        # id the caller passed to create_session() above -- see the
        # module docstring's WHY THE PLAINTEXT SHAPE IS OPENAI-LIKE
        # section. Every other field (messages, tools, tool_choice, ...)
        # is untouched, passed through byte-for-byte via **extra_fields.
        plaintext: Dict[str, Any] = {"model": session_info.execution_model, "stream": True, "messages": messages, **extra_fields}
        if max_tokens is not DEFAULT_MAX_TOKENS_UNSET:
            plaintext["max_tokens"] = max_tokens

        encrypted = session.encrypt(json.dumps(plaintext).encode("utf-8"))
        return session, session_info, encrypted

    def _create_stream(
        self,
        *,
        model: str,
        messages: list,
        policy: VerificationPolicy,
        max_tokens: Any,
        extra_fields: Dict[str, Any],
    ) -> "ConfidentialChatStream":
        session, session_info, encrypted = self._prepare_encrypted_request(
            model=model, messages=messages, policy=policy, max_tokens=max_tokens, extra_fields=extra_fields
        )
        # ConfidentialChatStream is constructed with a placeholder
        # iterator, then given its real one immediately below --
        # _consume_stream() needs the ConfidentialChatStream instance
        # itself (to update .receipt_correlation/.usage once the
        # relevant events arrive, see its own comments), and that
        # instance can only exist after this call returns, so a
        # two-step construction is the simplest way to let the
        # generator's closure hold a reference to it. Nothing observes
        # the placeholder: no code calls next() on `result_stream` until
        # the caller (or _create_buffered(), for stream=False) starts
        # iterating it, by which point `_chunk_iterator` is already the
        # real generator below.
        result_stream = ConfidentialChatStream(iter(()), session_info.session_id)
        result_stream._chunk_iterator = self._consume_stream(session, session_info, encrypted, result_stream)
        return result_stream

    def _create_buffered(
        self,
        *,
        model: str,
        messages: list,
        policy: VerificationPolicy,
        max_tokens: Any,
        extra_fields: Dict[str, Any],
    ) -> "ChatCompletionAggregate":
        """SDK-side stream-then-buffer (see the module docstring's "NON-STREAMING"
        section). Internally calls _create_stream() -- the SAME
        implementation stream=True uses, one real dispatch -- and fully
        drains it HERE, inside this SDK, before returning. A failure at
        any point (attestation, transport, mid-stream provider error)
        raises out of this method via ordinary Python exception
        propagation; `chunks` is a local variable that is simply never
        returned on that path -- no partial ChatCompletionAggregate is
        ever constructed, and no ReceiptCorrelation/usage is ever
        fabricated for an incomplete stream.
        """
        stream = self._create_stream(model=model, messages=messages, policy=policy, max_tokens=max_tokens, extra_fields=extra_fields)
        chunks: List[Dict[str, Any]] = [chunk.raw for chunk in stream]
        # By the time the loop above completes without raising, the
        # stream has been fully consumed -- receipt_correlation/usage
        # are therefore already populated (see ConfidentialChatStream's
        # own docstring), available to the caller IMMEDIATELY, with no
        # separate "wait for it" step, unlike stream=True where the
        # caller's own consumption loop is what drives that.
        return ChatCompletionAggregate(
            chunks=chunks,
            session_id=stream.session_id,
            usage=stream.usage,
            receipt_correlation=stream.receipt_correlation,
        )

    def _consume_stream(
        self,
        session: ConfidentialSessionClient,
        session_info: ConfidentialSessionInfo,
        encrypted: EncryptedPayload,
        result_stream: "ConfidentialChatStream",
    ) -> Iterator[ChatCompletionResult]:
        sse_events = self._transport.invoke_stream(session_info.session_id, encrypted.ciphertext)

        def parsed_events() -> Iterator[Any]:
            for name, data in sse_events:
                evt = parse_confidential_sse_event(name, data)
                if evt is None:
                    continue
                if evt.kind == "done":
                    # The ONE place this wrapper learns the real
                    # receipt id -- evt.data is whatever JSON the
                    # Gateway put on the "done" event's data
                    # line, exactly as core/stream.py's
                    # parse_confidential_sse_event() already decodes it.
                    # consume_confidential_stream() itself discards this
                    # data (it only yields the bare string "done" for
                    # this kind, see core/stream.py) -- captured here,
                    # before handing the event onward, so nothing about
                    # consume_confidential_stream()'s own decryption
                    # logic needs to change.
                    receipt_id = (evt.data or {}).get("receipt_id")
                    result_stream._receipt_correlation = ReceiptCorrelation(
                        available=bool(receipt_id),
                        session_id=session_info.session_id,
                        receipt_id=receipt_id,
                        reason=None
                        if receipt_id
                        else (
                            "Stream ended without a receipt_id on the terminal event -- either "
                            "minting did not happen for this request, or this Gateway predates "
                            "the receipt-correlation response contract."
                        ),
                    )
                yield evt

        # session.encrypt() has already produced session._session_key_material
        # internally (see core/session.py) -- consume_confidential_stream()
        # needs it directly, not re-derived, so the SAME driver/key session.py
        # already holds is used here via the same accessor pattern
        # core/session.py's own decrypt_response() uses.
        driver = self._crypto_driver_registry.get(session_info.protocol_profile)
        session_key_material = session._session_key_material  # noqa: SLF001 -- see comment above; no public accessor exists for this by design (core/session.py never exposes key material on the instance).
        # Owned by this ONE _consume_stream() invocation only -- a fresh decoder per
        # stream, no shared/global state. See _InnerConfidentialStreamDecoder's
        # own docstring for why a stateful, incremental reassembler is
        # required here (a DecryptedChunk's boundary is the arbitrary
        # upstream response.body_iterator chunk boundary, never a JSON/
        # SSE-line/SSE-event/UTF-8 boundary).
        inner_decoder = _InnerConfidentialStreamDecoder()
        for item in consume_confidential_stream(parsed_events(), driver, session_key_material):
            if type(item).__name__ == "DecryptedChunk":
                # Never json.loads(item.plaintext) directly, and never
                # assume item.plaintext alone is one complete SSE event
                # -- both assumptions are wrong in practice (see
                # _InnerConfidentialStreamDecoder's own docstring).
                # item.plaintext is just the next arbitrary-boundary
                # fragment of the inner byte stream.
                for data_payload in inner_decoder.feed(item.plaintext):
                    decoded = _parse_completed_stream_application_payload(data_payload)
                    if decoded is None:
                        # The provider's own data: [DONE] terminal marker --
                        # not a chunk, not JSON, no ChatCompletionResult, no
                        # second dispatch, no receipt_correlation change (that
                        # contract is driven exclusively by the Gateway's OWN
                        # outer "done" event, handled separately above in
                        # parsed_events()).
                        continue
                    yield ChatCompletionResult(raw=decoded, session_id=session_info.session_id)
            elif type(item).__name__ == "NormalizedStreamUsage":
                # The SAME real provider usage event core/stream.py's
                # consume_confidential_stream() already normalizes from
                # the plaintext "usage" SSE event (see core/stream.py --
                # this is NOT decrypted; usage travels as a plaintext
                # metering side-channel, separate from the E2EE content,
                # by the wire protocol's own design) -- captured
                # unmodified, never re-derived from chunk content, never
                # estimated.
                result_stream._usage = item
        # The outer Enclave42 stream has now reached its own terminal event (the
        # for loop above only exits once consume_confidential_stream()
        # is exhausted) -- verify the inner, already-decrypted byte
        # stream also ended cleanly, never silently discarding a
        # partial UTF-8 sequence / line / SSE event.
        inner_decoder.finalize()


class ChatCompletionsNamespace:
    """Ergonomics only -- client.chat.completions.create(...) delegates
    straight to ConfidentialChatClient.create(), the one real
    implementation (see its own docstring). No business logic lives
    here; this class exists purely so the call surface reads like
    `client.chat.completions.create(...)`."""

    def __init__(self, client: "ConfidentialChatClient"):
        self._client = client

    def create(self, **kwargs: Any):
        return self._client.create(**kwargs)


class ChatNamespace:
    """Ergonomics only -- see ChatCompletionsNamespace."""

    def __init__(self, client: "ConfidentialChatClient"):
        self.completions = ChatCompletionsNamespace(client)


class ConfidentialTransport:
    """Documents the transport contract this module requires -- not a
    base class to inherit from (duck-typed, matching this SDK's existing
    style, e.g. core/session.py's own `transport: Callable[[bytes], bytes]`
    parameter). Implement these four methods against whatever HTTP
    client the caller already uses, or use ReferenceUrllibTransport
    below.
    """

    def create_session(self, model: str, stream: bool) -> ConfidentialSessionInfo:
        raise NotImplementedError

    def fetch_evidence(self, session_id: str, challenge: AttestationChallenge) -> EvidenceBundle:
        raise NotImplementedError

    def invoke_stream(self, session_id: str, ciphertext: bytes):
        """Returns an iterable of (event_name, data_text) pairs -- an
        ordinary SSE client's own (event, data) split, unparsed."""
        raise NotImplementedError


class ReferenceUrllibTransport(ConfidentialTransport):
    """Standard-library-only reference implementation of
    ConfidentialTransport, against the customer-facing routes' wire
    shapes (see module docstring). Provided for convenience; NOT
    exercised against a live Gateway by this module's own tests (that
    would be a live network call) -- its request/response field names
    match the Gateway's session and evidence response bodies, and it is
    exercised in this module's own tests with a fake urlopen.
    """

    def __init__(self, base_url: str, bearer_token: str, urlopen: Callable = None, idempotency_key_factory: Callable[[], str] = None):
        import urllib.request as _urllib_request

        self._base_url = base_url.rstrip("/")
        self._bearer_token = bearer_token
        self._urlopen = urlopen or _urllib_request.urlopen
        self._urllib_request = _urllib_request
        self._idempotency_key_factory = idempotency_key_factory or (lambda: __import__("uuid").uuid4().hex)

    def _headers(self, extra: Optional[Dict[str, str]] = None) -> Dict[str, str]:
        headers = {"Authorization": f"Bearer {self._bearer_token}"}
        headers.update(extra or {})
        return headers

    def create_session(self, model: str, stream: bool) -> ConfidentialSessionInfo:
        body = json.dumps({"model": model, "stream": stream}).encode("utf-8")
        req = self._urllib_request.Request(
            f"{self._base_url}/v1/confidential/session",
            data=body,
            method="POST",
            headers=self._headers({"Content-Type": "application/json"}),
        )
        with self._urlopen(req) as resp:
            parsed = json.loads(resp.read())
        session_attestation_challenge = None
        raw_challenge = parsed.get("session_attestation_challenge")
        if raw_challenge:
            session_attestation_challenge = AttestationChallenge(
                nonce_hex=raw_challenge["nonce_hex"],
                byte_length=raw_challenge["byte_length"],
                created_at=raw_challenge["created_at"],
            )
        return ConfidentialSessionInfo(
            session_id=parsed["session_id"],
            model=parsed["model"],
            crypto_suite=parsed["crypto_suite"],
            protocol_profile=parsed["protocol_profile"],
            verification_profile=parsed["verification_profile"],
            public_key_material=parsed["public_key_material"],
            expires_at=parsed["expires_at"],
            capabilities=parsed.get("capabilities", {}),
            session_attestation_challenge=session_attestation_challenge,
            # Parsed verbatim, no local mapping/guessing -- absent/empty on the
            # wire simply becomes None here (Optional field), same as
            # every other additive field this transport reads. Whether
            # None is acceptable is the compat layer's own fail-closed
            # decision (see openai_like_client.py's _prepare_encrypted_request()),
            # never this transport's.
            execution_model=parsed.get("execution_model") or None,
        )

    def fetch_evidence(self, session_id: str, challenge: AttestationChallenge) -> EvidenceBundle:
        body = json.dumps({"challenge": challenge.nonce_hex}).encode("utf-8")
        req = self._urllib_request.Request(
            f"{self._base_url}/v1/confidential/session/{session_id}/evidence",
            data=body,
            method="POST",
            headers=self._headers({"Content-Type": "application/json"}),
        )
        with self._urlopen(req) as resp:
            parsed = json.loads(resp.read())
        expected_binding = parsed.get("expected_binding") or {}
        return EvidenceBundle(
            evidence_id=parsed["evidence_id"],
            provider_id="",
            provider_instance_ref=parsed.get("provider_instance_ref", ""),
            freshness_challenge_hex=parsed["freshness_challenge"],
            hardware_quote_present=parsed["hardware_quote_present"],
            gpu_evidence_present=parsed["gpu_evidence_present"],
            expected_binding_hex=expected_binding.get("expected_binding_hex"),
            public_key_material_used=parsed.get("public_key_material_used"),
            retrieved_at=parsed["retrieved_at"],
            verification_status=parsed["verification_status"],
            raw_provider_evidence=parsed.get("provider_evidence"),
        )

    def invoke_stream(self, session_id: str, ciphertext: bytes):
        # The standard OpenAI endpoint carries the
        # encrypted dispatch -- same octet-stream + X-Confidential-Session-Id
        # wire contract as the legacy /v1/confidential/invoke:stream route,
        # which the Gateway keeps operational server-side for backward
        # compatibility (see this module's own header comment). No other
        # part of this request (headers, body, SSE response parsing) changes.
        req = self._urllib_request.Request(
            f"{self._base_url}/v1/chat/completions",
            data=ciphertext,
            method="POST",
            headers=self._headers(
                {
                    "Content-Type": "application/octet-stream",
                    "X-Confidential-Session-Id": session_id,
                    "Idempotency-Key": self._idempotency_key_factory(),
                }
            ),
        )
        with self._urlopen(req) as resp:
            yield from _iter_sse_pairs(resp)


def _iter_sse_pairs(response) -> Iterator[tuple]:
    """Minimal SSE line-pair reader: `event: <kind>` then `data: <json>`,
    matching the Gateway's SSE output exactly (see core/stream.py's own
    parse_confidential_sse_event() docstring). Not a general-purpose SSE
    parser -- only handles the fixed two-line-per-event shape this
    Gateway emits."""
    event_name = None
    for raw_line in response:
        line = raw_line.decode("utf-8").rstrip("\n").rstrip("\r")
        if line.startswith("event:"):
            event_name = line[len("event:"):].strip()
        elif line.startswith("data:"):
            data_text = line[len("data:"):].strip()
            if event_name is not None:
                yield (event_name, data_text)
            event_name = None
