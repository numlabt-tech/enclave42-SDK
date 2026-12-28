# enclave42-sdk

Python SDK for [Enclave42](https://enclave42.com): confidential AI inference
with the hardware attestation verified on your own machine.

```
pip install enclave42
```

Usage, supported platforms and what each call verifies are described in
[sdk/README.md](sdk/README.md), which is also the package description on PyPI.

## What is in this repository

| Path | Contents |
|---|---|
| `sdk/enclave42/` | Public client (`Enclave42`), Security Receipt verifier and its CLI (`enclave42-receipt-verify`) |
| `sdk/confidential/` | Confidential session protocol: end-to-end encryption, verifier policy, Intel TDX and NVIDIA GPU attestation checks |
| `sdk/confidential/providers/backend_01/dcap_runtime/` | Rust Intel DCAP quote verifier, built into every wheel |
| `sdk/confidential/providers/backend_01/nvat_runtime/` | Pinned build recipe of NVIDIA's `nvattest` CLI (vcpkg manifests, triplets, build scripts, patches) for Linux, Windows and macOS |
| `sdk/ci/` | Release tooling: binary sealing, wheel RECORD validation, license notices, the workflow contract tests |
| `.github/workflows/enclave42-sdk-wheels.yml` | Builds and tests the four wheels |

## Native components

Each wheel bundles two native verifiers, built in CI from pinned sources:

- `dcap_runtime`, built from this repository with the committed `Cargo.lock`;
- `nvattest`, NVIDIA Attestation SDK 1.2.2 (commit `9d12801c`) with the
  patches in `nvat_runtime/patches/`, its dependencies linked statically.

The SHA-256 of each `nvattest` binary is sealed into the wheel at build time
and checked again before every use; a missing or modified binary makes GPU
attestation fail closed.

## Running the tests

From `sdk/`, with Python 3.11 or later:

```
python -m pip install "cryptography>=43.0" "pqcrypto==1.0.0" pytest pyyaml
python -m pytest ci enclave42/tests confidential/tests
```

The Rust verifier has its own tests:

```
cd sdk/confidential/providers/backend_01/dcap_runtime
cargo test --locked
```

## Reporting a security issue

Please do not open a public issue for a vulnerability. Contact the Enclave42
team through [enclave42.com](https://enclave42.com).

## License

Apache-2.0, see [LICENSE](LICENSE). Third-party notices:
[sdk/THIRD_PARTY_NOTICES.txt](sdk/THIRD_PARTY_NOTICES.txt) (Rust crates) and
[sdk/NATIVE_LIBRARY_NOTICES.txt](sdk/NATIVE_LIBRARY_NOTICES.txt) (native
libraries).
