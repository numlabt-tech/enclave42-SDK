"""Minimal Enclave42 Confidential inference example.

Requires:
    ENCLAVE42_API_KEY   your Enclave42 API key
    ENCLAVE42_MODEL     optional, defaults to gemma-4-31b-tee

Run:
    ENCLAVE42_API_KEY=... python confidential_demo.py
"""

import os

from enclave42 import Enclave42

client = Enclave42(api_key=os.environ["ENCLAVE42_API_KEY"])

result = client.confidential.chat(
    model=os.environ.get("ENCLAVE42_MODEL", "gemma-4-31b-tee"),
    prompt="Reply with one short sentence confirming confidential inference.",
)

print(result.text)
print(f"Security Receipt: {result.receipt_id}")
