#!/usr/bin/env python3
"""Provider-neutral forbidden-identity scanner (CI).

Usage:
  ENCLAVE42_FORBIDDEN_IDENTITIES_FILE=/path/to/tokens.txt \\
    python ci/scan_forbidden_identities.py <directory>

This file contains no forbidden identity of any kind: every token it
compares against is read at runtime from the file named by
ENCLAVE42_FORBIDDEN_IDENTITIES_FILE (one token per line, blank lines
ignored). In CI that file is written from a repository secret and deleted
right after the scan. The scanner never prints, logs or otherwise reproduces
a token: it prints only relative paths, line numbers and counts.

Matching is case-insensitive on raw bytes (ASCII letters only are folded),
so it works the same on text and binary files. Both file contents and path
components (directory and file names) are checked. Directories named .git,
node_modules, target and __pycache__ are skipped (version-control internals
and build outputs derived from the scanned sources).

Exit status: 1 on any match. Without ENCLAVE42_CI_STRICT=1, a missing or
empty token file means "scanner not configured" and exits 0 with a notice,
so an ordinary local run is never blocked. With ENCLAVE42_CI_STRICT=1 any
configuration problem (missing/empty token file, unreadable file) also
exits 1. A real match is never swallowed in either mode.
"""
from __future__ import annotations

import os
from pathlib import Path
import sys

TOKEN_FILE_ENV = "ENCLAVE42_FORBIDDEN_IDENTITIES_FILE"
STRICT_ENV = "ENCLAVE42_CI_STRICT"
EXCLUDED_DIRS = frozenset({".git", "node_modules", "target", "__pycache__"})

_ASCII_LOWER = bytes.maketrans(bytes(range(0x41, 0x5B)), bytes(range(0x61, 0x7B)))


class ConfigurationError(Exception):
    pass


def ascii_lower(data: bytes) -> bytes:
    return data.translate(_ASCII_LOWER)


def load_tokens(path) -> list:
    """Lowercased tokens as bytes. Raises ConfigurationError (never with a
    token in the message) when the file is missing, unreadable or empty."""
    if not path:
        raise ConfigurationError(f"{TOKEN_FILE_ENV} is not set")
    try:
        raw = Path(path).read_bytes()
    except OSError:
        raise ConfigurationError(f"{TOKEN_FILE_ENV} does not point to a readable file") from None
    tokens = [line.strip() for line in raw.decode("utf-8").splitlines()]
    tokens = [ascii_lower(t.encode("utf-8")) for t in tokens if t]
    if not tokens:
        raise ConfigurationError(f"{TOKEN_FILE_ENV} contains no valid tokens")
    return tokens


def _files(root: Path, warn):
    for directory, dirnames, filenames in os.walk(root, onerror=lambda e: warn(f"cannot list a directory: {e.filename}")):
        dirnames[:] = sorted(d for d in dirnames if d not in EXCLUDED_DIRS)
        for name in sorted(filenames):
            yield Path(directory) / name


def scan(root: Path, tokens: list, *, strict: bool = False, out=print) -> dict:
    report = {"files": 0, "content": 0, "path": 0}

    def warn(message):
        if strict:
            raise ConfigurationError(message)
        print(f"WARNING: {message}", file=sys.stderr)

    for path in _files(root, warn):
        relative = path.relative_to(root).as_posix()
        report["files"] += 1
        parts = [ascii_lower(p.encode("utf-8")) for p in relative.split("/")]
        for token in tokens:
            if token in parts[-1]:
                report["path"] += 1
                out(f"MATCH path (filename) {relative}")
            if any(token in part for part in parts[:-1]):
                report["path"] += 1
                out(f"MATCH path (directory) {relative}")
        try:
            data = path.read_bytes()
        except OSError:
            warn(f"cannot read a file, content not scanned: {relative}")
            continue
        lower = ascii_lower(data)
        for token in tokens:
            start = lower.find(token)
            while start != -1:
                report["content"] += 1
                line = data.count(b"\n", 0, start) + 1
                out(f"MATCH content {relative}:{line}")
                start = lower.find(token, start + 1)
    return report


def main(argv: list) -> int:
    strict = os.environ.get(STRICT_ENV) == "1"
    if len(argv) != 2:
        print(__doc__.strip().splitlines()[2], file=sys.stderr)
        return 2
    root = Path(argv[1])
    if not root.is_dir():
        print(f"ERROR: not a directory: {root}", file=sys.stderr)
        return 1
    try:
        tokens = load_tokens(os.environ.get(TOKEN_FILE_ENV))
    except ConfigurationError as exc:
        if strict:
            print(f"ERROR: {exc}", file=sys.stderr)
            return 1
        print(f"NOTICE: {exc} -- scanner not configured, exiting 0", file=sys.stderr)
        return 0
    try:
        report = scan(root, tokens, strict=strict)
    except ConfigurationError as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 1
    print(f"FILES_SCANNED={report['files']}")
    print(f"CONTENT_MATCHES={report['content']}")
    print(f"PATH_MATCHES={report['path']}")
    print(f"TOTAL_MATCHES={report['content'] + report['path']}")
    return 1 if report["content"] or report["path"] else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
