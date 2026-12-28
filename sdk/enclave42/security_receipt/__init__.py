"""Enclave42 offline Security Receipt V1 Level-1 verifier.

Checks Ed25519 signature and signed receipt structure only. It does NOT
verify Intel TDX/NVIDIA GPU evidence or that an inference really happened.
Provide a trusted public key; never trust an arbitrary key from the receipt.
"""
from .verify_receipt import ManifestError, load_manifest_public_key, verify_envelope
__all__ = ["ManifestError", "load_manifest_public_key", "verify_envelope"]
