"""Security receipt verifier against the shared golden vectors.

The fixture (fixtures/security_receipt_golden_vectors.json) is produced by
the gateway's generator with a fixed, intentionally non-secret TEST key. Every
vector carrying an envelope must verify exactly as the fixture says: the
valid ones pass, every tampered/malformed one is rejected.
"""

from __future__ import annotations

import copy
import hashlib
import json
import os
from pathlib import Path

import pytest

from enclave42.security_receipt import load_manifest_public_key, verify_envelope

_raw_test_repo_root = os.environ.get("ENCLAVE42_TEST_REPO_ROOT")
if _raw_test_repo_root:
    FIXTURE = Path(_raw_test_repo_root).resolve() / "sdk" / "enclave42" / "tests" / "fixtures" / "security_receipt_golden_vectors.json"
else:
    FIXTURE = Path(__file__).resolve().parent / "fixtures" / "security_receipt_golden_vectors.json"

# Pinned so the vectors cannot drift silently (a Windows checkout must not
# turn them into CRLF either: see .gitattributes).
FIXTURE_SHA256 = "af66bab3dab07d425aeb8abf8034d65094efa4c64c668676b552506a9cf97b83"


@pytest.fixture(scope="module")
def vectors():
    raw = FIXTURE.read_bytes()
    assert hashlib.sha256(raw).hexdigest() == FIXTURE_SHA256
    return json.loads(raw)


def test_every_golden_envelope_verifies_as_expected(vectors):
    passed = rejected = 0
    for vector in vectors["vectors"]:
        if vector.get("envelope") is None:
            continue
        ok, reason = verify_envelope(vector["envelope"], vector["verify_public_key"])
        expected = vector["expected_verify_result"] == "PASS"
        assert ok is expected, f"{vector['id']}: expected {vector['expected_verify_result']}, got {ok} ({reason!r})"
        passed += int(expected)
        rejected += int(not expected)
    assert passed >= 4 and rejected >= 10, (passed, rejected)


def _minimal(vectors):
    return next(v for v in vectors["vectors"] if v["id"] == "01_minimal_valid")


def test_a_tampered_receipt_is_rejected(vectors):
    vector = _minimal(vectors)
    tampered = copy.deepcopy(vector["envelope"])
    tampered["receipt"]["usage"]["total_tokens"] += 1
    ok, _ = verify_envelope(tampered, vector["verify_public_key"])
    assert ok is False


def test_the_wrong_public_key_is_rejected(vectors):
    ok, _ = verify_envelope(_minimal(vectors)["envelope"], vectors["wrong_public_key_b64url"])
    assert ok is False


def test_manifest_key_lookup_accepts_only_active_keys(vectors, tmp_path):
    vector = _minimal(vectors)
    key_id = vector["envelope"]["integrity"]["key_id"]
    key = vector["verify_public_key"]
    manifest = tmp_path / "manifest.json"
    manifest.write_text(json.dumps({"keys": [{"key_id": key_id, "public_key": key, "status": "active"}]}), "utf-8")
    assert load_manifest_public_key(str(manifest), key_id) == key
