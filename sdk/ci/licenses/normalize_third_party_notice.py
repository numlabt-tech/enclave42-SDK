#!/usr/bin/env python3
"""Deterministic, narrowly-scoped line-ending canonicalizer for the
generated THIRD_PARTY_NOTICES artifact.

cargo-about's output on the windows_x86_64 runner uses CRLF line
endings, while linux_x86_64/macos_x86_64/macos_arm64 emit plain LF.
Once every CRLF is replaced with LF, the outputs of all four platforms
are byte-identical. A raw `diff -q` right after `cargo about generate`
would therefore always fail on Windows even when the notice content is
not stale: the difference is a host line-ending convention, not
content.

This module performs EXACTLY one transformation -- CRLF (\\r\\n) ->
LF (\\n) -- and nothing else: no whitespace trimming, no rewrapping, no
blank-line collapsing, no case changes, no alteration of any legal
wording. It operates on raw bytes (never decodes/re-encodes through a
text codec, which could itself silently alter byte content for
non-UTF-8-clean input) so the only bytes that can ever change are the
literal `\\r` bytes immediately preceding a `\\n`.
"""

from __future__ import annotations

import sys
from pathlib import Path

CRLF = b"\r\n"
LF = b"\n"
# A LF not preceded by CR is already canonical and untouched. A bare CR
# NOT followed by LF (old-style classic Mac line endings) is treated as
# malformed/unexpected for this artifact -- cargo-about's output has
# never been observed to produce one, and silently
# "fixing" it could hide a genuinely different problem rather than a
# known, narrow EOL convention difference.
LONE_CR = b"\r"


def normalize_crlf_to_lf(data: bytes) -> bytes:
    """Converts every CRLF (\\r\\n) byte pair in `data` to a bare LF
    (\\n). Already-LF-only input is returned unchanged (byte-identical
    object content, not merely equal) -- idempotent by construction:
    running this twice on its own output is a no-op, since the output
    never contains a CRLF pair to convert on a second pass.

    Raises ValueError if `data` contains a lone CR not immediately
    followed by LF -- an unexpected line-ending convention for this
    artifact that this function deliberately does not guess how to
    handle, rather than silently normalizing it some other way."""
    if LONE_CR in data:
        remaining = data
        pos = 0
        while True:
            idx = remaining.find(LONE_CR, pos)
            if idx == -1:
                break
            if remaining[idx : idx + 2] != CRLF:
                raise ValueError(
                    f"unexpected lone CR byte at offset {idx} (not part of a CRLF pair) -- "
                    "refusing to guess how to normalize it"
                )
            pos = idx + 2
    return data.replace(CRLF, LF)


def normalize_file(path: Path) -> bool:
    """Normalizes `path` in place. Returns True if the file's bytes
    were changed (and rewritten), False if it was already canonical
    (LF-only), in which case the file is not written."""
    original = path.read_bytes()
    normalized = normalize_crlf_to_lf(original)
    changed = normalized != original
    if changed:
        path.write_bytes(normalized)
    return changed


def main(argv: list[str]) -> int:
    if len(argv) != 2:
        print(f"usage: {argv[0]} <path>", file=sys.stderr)
        return 2
    path = Path(argv[1])
    try:
        changed = normalize_file(path)
    except ValueError as exc:
        print(f"::error::{path}: {exc}", file=sys.stderr)
        return 1
    print(f"NOTICE_EOL_NORMALIZED={'YES' if changed else 'ALREADY_CANONICAL'}", file=sys.stderr)
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv))
