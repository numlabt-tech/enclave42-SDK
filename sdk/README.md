# enclave42

Python client for [Enclave42](https://enclave42.com): confidential AI inference with
attestation verified on your machine.

```
pip install enclave42
```

Wheels are provided for Linux x86_64, Windows x86_64, macOS arm64 (11.0+) and
macOS x86_64 (10.15+), for Python 3.9 and later. Each wheel bundles the native
attestation verifiers it needs: there is nothing else to install.

## Quick start

```python
from enclave42 import Enclave42

client = Enclave42(api_key="...")
result = client.confidential.chat(
    model="gemma-4-31b-tee",
    prompt="Explain this in one sentence.",
)
print(result.text)
print(result.receipt_id)
```

You can also pass a full conversation and cap the response length:

```python
result = client.confidential.chat(
    model="gemma-4-31b-tee",
    messages=[
        {"role": "system", "content": "You are a concise assistant."},
        {"role": "user", "content": "Summarize confidential computing."},
    ],
    max_tokens=200,
)
```

Available model IDs are listed on the Models page of your Enclave42 dashboard.
See `examples/confidential_demo.py` in the source repository for a complete example.

## What `chat()` does

Each call:

1. opens a Confidential session;
2. retrieves the hardware attestation evidence (Intel TDX quote and NVIDIA GPU
   attestation) and verifies it **locally**: freshness, genuine TEE hardware,
   debug mode disabled, the encryption key bound to the attested environment,
   and GPU attestation;
3. encrypts the request locally, sends it, and decrypts the response locally;
4. returns a `ConfidentialResult` with the text and the ID of a signed
   Security Receipt.

If any check fails, the call raises `Enclave42Error` and nothing is sent. It never
falls back to an unencrypted request.

The `enclave42[verification]` extra is kept for compatibility; the verifiers are
already included in the wheels.
