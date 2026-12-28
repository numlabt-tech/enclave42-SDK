"""Enclave42 confidential-inference client SDK.

Separate trust boundary from the Enclave42 gateway: this package runs
entirely in the CUSTOMER's own environment. Nothing here
is deployed, imported, or reachable by the Enclave42 gateway -- see
README.md for why that separation matters (independent verification
loses its meaning if it runs on infrastructure Enclave42 or its
providers control).
"""
