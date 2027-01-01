# Pinned regorus lockfile

`regorus` (a Rust dependency of the NVIDIA attestation SDK, fetched at
`regorus-v0.4.0`) ships no `Cargo.lock`. Without one, every build would link
the newest crate versions of the day. The three `build-nvattest` scripts copy
this `Cargo.lock` into `_deps/regorus-src/bindings/ffi` before the build and
fail if the build changes it, so every platform links the reviewed crate set
listed in `sdk/NATIVE_LIBRARY_NOTICES.txt`.

To update it (for example with a new `regorus` tag):

1. In `bindings/ffi` of the new `regorus` source, run
   `cargo generate-lockfile` with the CI Rust toolchain.
2. Review the crates that changed, then regenerate
   `sdk/NATIVE_LIBRARY_NOTICES.txt` with
   `ci/licenses/generate_native_library_notices.py`.
3. Commit both files together.
