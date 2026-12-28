"""OpenAI-like compatibility layer, built entirely on top of the
provider-neutral core (core/session.py, core/stream.py) -- no new
crypto, no new attestation logic. See openai_like_client.py's own
module docstring for the full design rationale and known limitations.
"""
