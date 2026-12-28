"""Provider-neutral core. No file in this package may reference a
specific provider's identifiers, headers, endpoints, or vendor name in
executable code (comments explaining the exclusion are fine) -- see
tests/core/test_no_backend_identity_in_public_api.py, which enforces this
mechanically, mirroring the equivalent provider-neutrality check on the
gateway side.
"""
