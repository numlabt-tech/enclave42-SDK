# enclave42

Python client for [Enclave42](https://enclave42.com): confidential AI inference with
attestation verified on your machine.

```
pip install enclave42
```

Wheels are provided for Python 3.9 and later on:

| Platform | Minimum |
|---|---|
| Linux x86_64 | glibc 2.34 (Ubuntu 22.04, Debian 12, RHEL 9 or newer) |
| Windows x86_64 | Windows 10 |
| macOS Apple Silicon | macOS 11 |
| macOS Intel | macOS 10.15 |

Each wheel bundles the native attestation verifiers it needs: there is nothing
else to install. Linux on ARM and Windows on ARM are not supported yet.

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
See [`examples/confidential_demo.py`](https://github.com/numlabt-tech/enclave42-SDK/blob/main/sdk/examples/confidential_demo.py)
for a complete example.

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
