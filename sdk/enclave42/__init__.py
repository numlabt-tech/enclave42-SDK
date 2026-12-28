"""Enclave42 public Confidential inference client.

    from enclave42 import Enclave42

    client = Enclave42(api_key="...")
    result = client.confidential.chat(
        model="...",
        prompt="...",
    )
    print(result.text)
    print(result.receipt_id)

See sdk/examples/confidential_demo.py for a complete example.

This is a small ergonomic facade: it hides session/evidence/verification/
encryption setup behind `client.confidential.chat(...)` and returns a
plain ConfidentialResult once a Confidential request has fully completed.
It performs exactly one underlying dispatch per call, never falls back to
an unencrypted request, and never returns a result without a real
Security Receipt correlation.
"""

from .client import Enclave42, ConfidentialResult, Enclave42Error

__all__ = ["Enclave42", "ConfidentialResult", "Enclave42Error"]
