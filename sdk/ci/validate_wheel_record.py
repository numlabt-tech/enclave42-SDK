"""CI-only tool (never imported by the installed enclave42 package or
run at customer install time): opens a wheel and mechanically verifies
every .dist-info/RECORD entry against the archive's own actual
content. It is a dedicated, independently testable gate, run as its
own CI step right after regenerate_manifest_after_repair.py and BEFORE
any security scan, install, or test treats the wheel as trusted.

This exists as a SEPARATE check from regenerate_manifest_after_repair.py
repacking the wheel via `wheel pack` (which already produces a correct
RECORD as a side effect): defense in depth -- verifying the thing a
tool just produced, rather than assuming that tool worked, and giving
CI one single, clear failure point and message if it did not.

Per the wheel spec (PEP 427 / packaging.wheel's own RECORD format):
each non-RECORD row is `path,algorithm=urlsafe-b64-nopad-digest,size`.
RECORD's own row is `path,,` (no hash, no size) and is correctly
skipped, not treated as a violation.

Usage: python validate_wheel_record.py <wheel_path>
Exits non-zero on ANY mismatch (missing member, unsupported algorithm,
digest mismatch, size mismatch) -- never a partial/soft failure.
"""

from __future__ import annotations

import base64
import csv
import hashlib
import io
import sys
import zipfile


def _b64_digest(data: bytes, algorithm: str) -> str:
    try:
        hasher = hashlib.new(algorithm)
    except ValueError as exc:
        raise ValueError(f"unsupported hash algorithm {algorithm!r}: {exc}") from exc
    hasher.update(data)
    return base64.urlsafe_b64encode(hasher.digest()).rstrip(b"=").decode("ascii")


def validate(wheel_path: str) -> list:
    """Returns a list of human-readable problem strings; empty means
    the wheel's RECORD is fully self-consistent."""
    problems = []
    with zipfile.ZipFile(wheel_path) as z:
        names = {info.filename for info in z.infolist() if not info.is_dir()}
        record_candidates = [n for n in names if n.endswith(".dist-info/RECORD")]
        if len(record_candidates) != 1:
            return [f"expected exactly one .dist-info/RECORD, found {len(record_candidates)}: {record_candidates}"]
        record_name = record_candidates[0]

        record_text = z.read(record_name).decode("utf-8")
        rows = list(csv.reader(io.StringIO(record_text)))

        seen_paths = set()
        for row in rows:
            if not row:
                continue
            if len(row) != 3:
                problems.append(f"malformed RECORD row (expected 3 fields): {row!r}")
                continue
            path, hash_field, size_field = row
            seen_paths.add(path)

            if path == record_name:
                # RECORD's own row is permitted to be unhashed, per spec.
                continue

            if path not in names:
                problems.append(f"RECORD lists {path!r} but it is not present in the wheel")
                continue

            actual_bytes = z.read(path)

            if size_field:
                try:
                    expected_size = int(size_field)
                except ValueError:
                    problems.append(f"RECORD size for {path!r} is not an integer: {size_field!r}")
                else:
                    if expected_size != len(actual_bytes):
                        problems.append(f"size mismatch for {path!r}: RECORD says {expected_size}, actual {len(actual_bytes)}")

            if hash_field:
                if "=" not in hash_field:
                    problems.append(f"malformed hash field for {path!r}: {hash_field!r}")
                    continue
                algorithm, _, expected_digest = hash_field.partition("=")
                try:
                    actual_digest = _b64_digest(actual_bytes, algorithm)
                except ValueError as exc:
                    problems.append(str(exc))
                    continue
                if actual_digest != expected_digest:
                    problems.append(f"hash mismatch for {path!r} (algorithm {algorithm})")
            elif path != record_name:
                problems.append(f"RECORD entry for {path!r} has no hash (only RECORD's own entry may be unhashed)")

        # Every actual wheel member (except RECORD itself) must appear
        # in RECORD -- an unlisted member is just as much a trust-chain
        # gap as a mismatched one.
        for name in names:
            if name == record_name:
                continue
            if name not in seen_paths:
                problems.append(f"wheel contains {name!r} which is not listed in RECORD at all")

    return problems


def main() -> int:
    if len(sys.argv) != 2:
        print("usage: validate_wheel_record.py <wheel_path>", file=sys.stderr)
        return 2

    problems = validate(sys.argv[1])
    if problems:
        print(f"FINAL_WHEEL_RECORD_VALID=NO ({len(problems)} problem(s))", file=sys.stderr)
        for p in problems:
            print(f"  - {p}", file=sys.stderr)
        return 1

    print("FINAL_WHEEL_RECORD_VALID=YES")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
