# Thin public facade over the Confidential SDK (sdk/confidential/).
# This module wires together the
# existing session/evidence/verification/encryption/decryption pipeline
# (sdk/confidential/compat/openai_like_client.py's ConfidentialChatClient,
# sdk/confidential/core/*, sdk/confidential/providers/backend_01's
# verifier/crypto-driver plugin) and calls it EXACTLY ONCE per
# client.confidential.chat(...) call. It adds no new cryptography, no new
# attestation logic, no new network client, and no new Gateway route --
# see the module-level imports below for the exact existing pieces reused
# unmodified. Everything imported from `confidential.*` here is an
# internal implementation detail: it must never appear in a public class
# name, a public docstring, a customer-facing error message, or this
# package's example.

from __future__ import annotations

import dataclasses
import os
from typing import Any, Dict, List, Optional

from confidential.compat.openai_like_client import (
    ChatCompletionAggregate,
    ConfidentialChatClient,
    ConfidentialCompatError,
    ReferenceUrllibTransport,
)
from confidential.core.crypto_driver import CryptoDriverRegistry
from confidential.core.session import ConfidentialSessionError
from confidential.core.verifier import VerifierRegistry
from confidential.providers.backend_01 import register_backend
from confidential.providers.backend_01.canary_policy import CANARY_VERIFICATION_POLICY

DEFAULT_BASE_URL = "https://api.enclave42.com"

# Public error codes. Keep this list in sync with the module docstring/
# README-style guidance in __init__.py.
MISSING_API_KEY = "missing_api_key"
INVALID_ARGUMENTS = "invalid_arguments"
CONFIDENTIAL_VERIFICATION_FAILED = "confidential_verification_failed"
CONFIDENTIAL_EXECUTION_FAILED = "confidential_execution_failed"
SECURITY_RECEIPT_UNAVAILABLE = "security_receipt_unavailable"

# Internal (never-raised-as-public-code) -> public code, and a fixed,
# sanitized public message per code. The underlying exception's own
# message/args are NEVER copied into the public message -- only this
# fixed vocabulary is ever shown to a caller, so an internal identifier
# (backend name, policy name, transport detail) can never leak through
# str(Enclave42Error).
_VERIFICATION_FAILURE_CODES = {
    "confidential_compat_attestation_failed",
    "confidential_encryption_forbidden",
}
_PUBLIC_MESSAGES = {
    MISSING_API_KEY: "An Enclave42 API key is required. Pass api_key= or set the ENCLAVE42_API_KEY environment variable.",
    INVALID_ARGUMENTS: "Provide either 'prompt' or 'messages' (not both, not neither).",
    CONFIDENTIAL_VERIFICATION_FAILED: "Confidential attestation verification did not pass. No request was encrypted or sent.",
    CONFIDENTIAL_EXECUTION_FAILED: "Confidential execution failed before a usable response was produced.",
    SECURITY_RECEIPT_UNAVAILABLE: "Confidential execution completed but no Security Receipt correlation was returned.",
}


class Enclave42Error(Exception):
    """Raised for every Enclave42 client-facing error.

    `code` is one of: missing_api_key, invalid_arguments,
    confidential_verification_failed, confidential_execution_failed,
    security_receipt_unavailable.
    """

    def __init__(self, code: str) -> None:
        super().__init__(_PUBLIC_MESSAGES[code])
        self.code = code

    def __repr__(self) -> str:
        return f"Enclave42Error(code={self.code!r})"


@dataclasses.dataclass(frozen=True)
class ConfidentialResult:
    """The result of a completed Confidential inference request.

    text: the concatenated assistant text content, or "" if the response
      carried no plain text content (e.g. tool-call-only responses).
    receipt_id: the real Security Receipt id for this request. Always a
      non-empty string -- Enclave42Error(security_receipt_unavailable) is
      raised instead of ever returning a result with no real receipt.
    session_id: the Confidential session id this request executed under.
    usage: token usage for this request, or None if the provider did not
      report it.
    raw_chunks: every decrypted response chunk, unmerged and unmodified,
      for callers who need more than the `text` projection (e.g. tool
      calls or other structured fields).
    """

    text: str
    receipt_id: str
    session_id: str
    usage: Any
    raw_chunks: List[Dict[str, Any]]


def _extract_text(chunks: List[Dict[str, Any]]) -> str:
    """Concatenates the first choice's delta.content string from each
    chunk, in order. Never fabricates text: a chunk with no textual
    content simply contributes nothing. Structured/tool-call fields are
    left untouched in raw_chunks -- this is a convenience projection
    only, never a replacement for the full decrypted chunk list."""
    parts: List[str] = []
    for chunk in chunks:
        if not isinstance(chunk, dict):
            continue
        choices = chunk.get("choices")
        if not isinstance(choices, list) or not choices:
            continue
        first_choice = choices[0]
        if not isinstance(first_choice, dict):
            continue
        delta = first_choice.get("delta")
        if not isinstance(delta, dict):
            continue
        content = delta.get("content")
        if isinstance(content, str):
            parts.append(content)
    return "".join(parts)


def _public_code_for(exc: BaseException) -> str:
    """Maps an internal exception to a public Enclave42Error code. The
    internal exception's own message/args are never copied into the
    public error -- Enclave42Error's fixed message vocabulary is the only
    thing a caller ever sees."""
    internal_code = getattr(exc, "code", None)
    if internal_code in _VERIFICATION_FAILURE_CODES:
        return CONFIDENTIAL_VERIFICATION_FAILED
    return CONFIDENTIAL_EXECUTION_FAILED


class _ConfidentialNamespace:
    """Exposes `client.confidential.chat(...)`. Holds no state of its
    own beyond a reference to the owning Enclave42 client."""

    def __init__(self, owner: "Enclave42") -> None:
        self._owner = owner

    def chat(
        self,
        *,
        model: str,
        prompt: Optional[str] = None,
        messages: Optional[List[Dict[str, Any]]] = None,
        max_tokens: Optional[int] = None,
    ) -> ConfidentialResult:
        """Runs exactly one Confidential inference request and returns
        once it has fully completed (session, evidence, local
        verification, local encryption, encrypted dispatch, local
        decryption, and Security Receipt correlation have all already
        happened by the time this returns). Streaming is not exposed
        through this method; a mid-request failure raises Enclave42Error
        and never falls back to an unencrypted request.

        Provide exactly one of `prompt` (a single user message) or
        `messages` (a full OpenAI-style message list).
        """
        if (prompt is None) == (messages is None):
            raise Enclave42Error(INVALID_ARGUMENTS)
        if prompt is not None:
            resolved_messages: List[Dict[str, Any]] = [{"role": "user", "content": prompt}]
        else:
            resolved_messages = messages  # type: ignore[assignment]

        kwargs: Dict[str, Any] = {
            "model": model,
            "messages": resolved_messages,
            "stream": False,
            "policy": CANARY_VERIFICATION_POLICY,
        }
        if max_tokens is not None:
            kwargs["max_tokens"] = max_tokens

        try:
            aggregate: ChatCompletionAggregate = self._owner._chat_client.chat.completions.create(**kwargs)
        except (ConfidentialCompatError, ConfidentialSessionError) as exc:
            raise Enclave42Error(_public_code_for(exc)) from exc
        except Exception as exc:  # noqa: BLE001 -- deliberate catch-all: any other
            # failure (transport error, malformed response, etc.) must still
            # fail closed as a public, sanitized Enclave42Error, never a raw
            # internal exception/traceback reaching the caller.
            raise Enclave42Error(CONFIDENTIAL_EXECUTION_FAILED) from exc

        correlation = aggregate.receipt_correlation
        if not correlation.available or not correlation.receipt_id:
            # Never guessed, never a "most recent receipt" fallback -- the
            # real receipt_correlation the underlying client returned is
            # the only source of truth. A successful-but-uncorrelated
            # execution fails closed here rather than returning a result
            # with a fabricated or missing receipt_id.
            raise Enclave42Error(SECURITY_RECEIPT_UNAVAILABLE)

        return ConfidentialResult(
            text=_extract_text(aggregate.chunks),
            receipt_id=correlation.receipt_id,
            session_id=aggregate.session_id,
            usage=aggregate.usage,
            raw_chunks=aggregate.chunks,
        )


class Enclave42:
    """Enclave42 API client.

    result = Enclave42(api_key="...").confidential.chat(
        model="...", prompt="...",
    )
    """

    def __init__(self, api_key: Optional[str] = None, base_url: str = DEFAULT_BASE_URL) -> None:
        resolved_key = api_key if api_key is not None else os.environ.get("ENCLAVE42_API_KEY")
        if not resolved_key:
            raise Enclave42Error(MISSING_API_KEY)

        # Private: never exposed via a public attribute, repr, or error.
        self.__api_key = resolved_key
        self._base_url = base_url

        verifier_registry = VerifierRegistry()
        crypto_driver_registry = CryptoDriverRegistry()
        register_backend(verifier_registry, crypto_driver_registry)
        transport = ReferenceUrllibTransport(base_url=base_url, bearer_token=resolved_key)
        self._chat_client = ConfidentialChatClient(transport, verifier_registry, crypto_driver_registry)

        self.confidential = _ConfidentialNamespace(self)

    def __repr__(self) -> str:
        return f"Enclave42(base_url={self._base_url!r})"
