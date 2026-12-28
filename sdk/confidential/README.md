# Enclave42 confidential client SDK

Client-side, provider-neutral verification + encryption foundation for
Enclave42 confidential inference. Runs entirely in the **customer's**
environment — a separate trust boundary from the Enclave42 gateway.
Independent verification only means something if it does not run on
infrastructure Enclave42 or its providers control.

## Layout

- `core/` — provider-neutral: `VerifierRegistry` (keyed by
  `verification_profile`), `CryptoDriverRegistry` (keyed by
  `protocol_profile`), `VerificationPolicy` (fail-closed evaluation),
  `ConfidentialSessionClient` (the verify-before-encrypt state machine
  — constructed from session info alone, no provider argument), and
  attestation-challenge generation. No file here may reference a
  specific provider (enforced by
  `tests/core/test_no_backend_identity_in_public_api.py`).
- `providers/backend_01/` — the first verifier + crypto driver plugin.
  Every backend-specific identifier, byte offset, or dependency lives
  here only.

## Provider independence

The application never selects a vendor name. `ConfidentialSessionClient`
takes only a session's info; two profile fields on that info drive
plugin selection internally:

```
session_info.protocol_profile      -> CryptoDriverRegistry
session_info.verification_profile  -> VerifierRegistry
```

Both are capability/protocol-describing ids ("confidential-e2ee-v1",
"tdx-gpu-attestation-v1"), never a vendor name — see
`core/types.py`'s `ConfidentialSessionInfo` docstring. Swapping the
backend for a future provider changes zero lines of application code
(proven by `tests/core/test_session_state_machine.py::
test_provider_swap_requires_no_application_code_change`).

## Backend wire protocol

`providers/backend_01/crypto_driver.py` is byte-compatible with the
backend's official reference E2EE transport implementation, verified by
installing the reference package into an isolated venv and reading its
source directly. No custom wire framing (such as a length prefix) is
added on top of the reference protocol. Cross-implementation tests
against the reference package (as opposed to same-implementation round
trips) live in a separate conformance harness, not in this repository.

## Why Python

The backend's official TEE verification documentation references two
Python packages as reference verification tooling: `dcap-qvl` (Intel
DCAP/TDX) and `nv-attestation-sdk` (NVIDIA GPU, now deprecated — see
below). A browser/WASM verifier could not run either as-is. Rather than
fake verification to fit a different runtime, this SDK implements the
reference verifier where the real tooling actually runs: a
customer-controlled Python environment, genuinely independent of
Enclave42's or the backend provider's infrastructure. `core/`'s
interfaces are runtime-agnostic — a future Node SDK, CLI, or WASM
verifier can implement the same contracts without any server-side
change.

## GPU attestation backend

`nv-attestation-sdk` is deprecated upstream, end of support 2026-09-15;
NVIDIA's current migration guidance points to a C++ SDK with an
`nvattest` CLI. `providers/backend_01/gpu_verifier.py` therefore exposes
a `GpuAttestationBackend` abstraction:

- `NvattestCliBackend` — **primary/default**. Invokes the real
  `nvattest` CLI via `subprocess.run(argv_list, shell=False)` (never
  shell string concatenation). Its availability is checked with
  `shutil.which`; its command-construction logic is tested
  independently of whether the binary is installed.
- `LegacyPythonSdkBackend` — optional/legacy only, never selected
  automatically. A caller must explicitly pass
  `backend=LegacyPythonSdkBackend()`.

There is no silent fallback from the primary to the legacy backend.

## Intel TDX: real cryptographic verification

`tests/providers/backend_01/test_real_dcap_qvl_verification_against_offline_fixture.py`
exercises **genuine** Intel DCAP cryptographic verification against a
real, offline, MIT-licensed sample TDX quote + collateral copied from
`dcap-qvl`'s own test suite (see `tests/providers/backend_01/fixtures/README.md`).
`dcap_qvl.verify()` genuinely succeeds against this fixture at a
timestamp inside its collateral's validity window. This proves the
DCAP library performs real cryptographic verification — it does
**not** prove anything about a live backend instance (the backend was
never contacted; the fixture's report_data binds to whatever nonce/key its
original, unrelated generator used). These are two distinct claims:
the DCAP library's cryptography is exercised for real; a live backend
instance's TDX attestation is not.

## Running tests

```
python3 -m venv .venv && source .venv/bin/activate
pip install pytest
pip install -r requirements-confidential-crypto.txt         # real ML-KEM-768/HKDF/ChaCha20-Poly1305 tests
pip install -r requirements-confidential-verification.txt   # optional, real dcap-qvl / nv-attestation-sdk tests
cd sdk && python -m pytest confidential/tests -v
```

Cross-implementation parity tests against the reference package live in
a separate conformance harness, not in this repository.

`requirements-confidential-crypto.txt` pins `pqcrypto==0.3.4` deliberately —
the version whose API the reference package itself needs, which is what
makes same-process parity testing possible (see that file's comment).

Tests degrade gracefully (`pytest.mark.skipif`) when optional
dependencies are not installed — never silently treated as passing.
