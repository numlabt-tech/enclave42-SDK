"""Resource-only package: holds the bundled, per-target dcap_runtime
verifier binary and its integrity manifest once a CI wheel build has
placed them here (see .github/workflows/enclave42-sdk-wheels.yml
and setup.py's _build_dcap_runtime_and_bundle()). Contains no Python
logic of its own -- see native_runtime_resolver.py, one directory up,
for how these resources are located and used, and native_targets.py
for the single authoritative target matrix (linux_x86_64,
windows_x86_64, macos_x86_64, macos_arm64).

This source tree deliberately contains no binary: committing a fake or
placeholder executable here would be worse than committing nothing, so
each per-target subdirectory contains only a placeholder marker until a
real CI build -- running natively on that target's own OS/architecture
-- populates it. Each wheel bundles exactly one target's binary, never
all four.
"""
