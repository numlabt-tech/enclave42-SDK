#!/usr/bin/env python3
"""Independent, cargo-free SPDX-expression cross-check for the
dcap_runtime crate's release dependency graph, built from the registry
data crates.io serves rather than hand-typed values. It needs no
Rust/cargo toolchain.

This script is NOT the generator of sdk/THIRD_PARTY_NOTICES.txt, in CI
or locally. That tracked file is cargo-about output: cargo-about
collects the actual license text and attribution from each
dependency's crate source, while this script only reports
registry-provided SPDX expressions. The CI "Cargo License Audit" step
does not invoke this script. It remains useful as an independent
second opinion on license-expression classification (informing the
review/exceptions reasoning in deny.toml and about.toml); its
`--out` render must never be copied over sdk/THIRD_PARTY_NOTICES.txt.
cargo-deny (pinned in .github/workflows/enclave42-sdk-wheels.yml) is
the separate tool that enforces the fail-closed license policy in CI
(`cargo deny check licenses`); this script's output can be
cross-referenced against sdk/ci/licenses/deny.toml's allow +
exceptions lists (cargo-deny >=0.16 denies every license by default
except through those two mechanisms and has no [licenses].deny list).

Mechanism:
  1. Parse Cargo.toml for the crate's own direct [dependencies] names
     (the release/runtime roots) -- separately from [dev-dependencies]
     (test-only roots).
  2. Parse Cargo.lock (TOML, stdlib tomllib, no cargo needed) for the
     complete resolved dependency graph: every [[package]] entry's own
     name/version/source plus its own `dependencies = [...]` edges.
  3. Compute the REAL graph-reachability closure from the release roots
     -- every package transitively required to build the dcap_runtime
     binary. Packages reachable ONLY from the dev-dependency roots (not
     from any release root) are dev/test-only and excluded from the
     release notice set.
  4. For every release-closure package, query crates.io's own public
     API (https://crates.io/api/v1/crates/<name>/<version>) for its
     registry-authoritative license field -- never guessed, never
     assumed to be MIT/Apache by Rust-ecosystem convention alone.
  5. Fail closed (record, do not silently pass) on: a missing/empty
     license field, an unparseable license expression, or a license
     not on the permissive allowlist below (which deliberately does
     NOT include any GPL/AGPL/LGPL/proprietary/custom license -- those
     are always flagged for explicit review, never auto-accepted).

KNOWN LIMITATION: Cargo.lock's dependency edges do not distinguish
target-specific (cfg(windows)/cfg(unix)) conditional compilation; that
information lives in each crate's Cargo.toml and is resolved
per-target by cargo. This script therefore computes the UNION closure
across all possible targets. It cannot prove which dependencies each
of the four release targets actually resolves the way a per-target
`cargo metadata --filter-platform <triple>` run can; that per-target
check is done by the CI gate.
"""

from __future__ import annotations

import json
import sys
import time
import tomllib
import urllib.error
import urllib.request
from pathlib import Path

CRATE_ROOT = Path(__file__).resolve().parent.parent.parent / "confidential/providers/backend_01/dcap_runtime"
CARGO_TOML = CRATE_ROOT / "Cargo.toml"
CARGO_LOCK = CRATE_ROOT / "Cargo.lock"

USER_AGENT = "enclave42-third-party-notices-generator"

# Deliberately permissive-only. No GPL/AGPL/LGPL/proprietary/custom
# license is ever auto-accepted here, regardless of how common it is
# in the Rust ecosystem -- anything not in this exact list is reported
# as REVIEW_REQUIRED, never silently passed.
PERMISSIVE_ALLOWLIST = {
    "MIT",
    "Apache-2.0",
    "BSD-2-Clause",
    "BSD-3-Clause",
    "ISC",
    "Zlib",
    "CC0-1.0",
    "Unlicense",
    "Unicode-3.0",
    "0BSD",
    "MPL-2.0",  # file-level weak copyleft; flagged for REVIEW below, not silently allowed either
}

# MPL-2.0 is permissive-compatible for binary distribution in the
# common case (no AGPL-style network clause, no viral requirement on
# the CONTAINING work) but is file-level copyleft -- this script still
# does NOT silently wave it through as equivalent to MIT/Apache; it is
# reported as REVIEW_REQUIRED explicitly, same as anything unknown.
REVIEW_REQUIRED_EVEN_IF_PARSEABLE = {"MPL-2.0"}

# Any SPDX identifier whose family is GPL/AGPL/LGPL. Used only to
# detect when a license expression's OR-alternatives include a
# copyleft term alongside an already-allowed permissive one (e.g.
# r-efi's crates.io license "MIT OR Apache-2.0 OR LGPL-2.1-or-later").
# Distribution does not require the copyleft term in that case, but
# claiming "no GPL/AGPL/LGPL appears anywhere in this data" would be
# false: the term is present in the registry expression. This is an
# informational annotation, distinct from REVIEW_REQUIRED (genuine
# ambiguity or non-standard compound expressions); a flagged entry is
# not a release blocker.
_COPYLEFT_FAMILY_PREFIXES = ("GPL-", "AGPL-", "LGPL-")


def _is_copyleft_family(license_id: str) -> bool:
    return license_id.startswith(_COPYLEFT_FAMILY_PREFIXES)


def _release_root_names() -> set[str]:
    data = tomllib.loads(CARGO_TOML.read_text())
    return set(data.get("dependencies", {}).keys())


def _dev_root_names() -> set[str]:
    data = tomllib.loads(CARGO_TOML.read_text())
    return set(data.get("dev-dependencies", {}).keys())


def _load_lock_graph():
    data = tomllib.loads(CARGO_LOCK.read_text())
    packages = {}
    for pkg in data["package"]:
        name = pkg["name"]
        # A name can resolve to multiple versions (semver conflicts) --
        # Cargo.lock disambiguates dependency edges by exact string
        # ("syn 3.0.4") when more than one version of the same crate is
        # present. Keyed by (name, version) to stay exact.
        packages[(name, pkg["version"])] = pkg
    return packages


def _resolve_dep_edge(edge: str, packages: dict) -> tuple[str, str] | None:
    """An edge in Cargo.lock's own `dependencies = [...]` list is either
    a bare name (unambiguous -- exactly one resolved version) or
    "name version" (disambiguated). Resolve to the real (name, version)
    key in `packages`."""
    parts = edge.split()
    name = parts[0]
    if len(parts) == 2:
        return (name, parts[1])
    candidates = [k for k in packages if k[0] == name]
    if len(candidates) == 1:
        return candidates[0]
    return None  # genuinely ambiguous / not found -- caller skips, does not guess


def _release_closure(packages: dict, root_names: set[str]) -> set[tuple[str, str]]:
    roots = {k for k in packages if k[0] in root_names}
    seen = set(roots)
    stack = list(roots)
    while stack:
        current = stack.pop()
        for edge in packages[current].get("dependencies", []):
            resolved = _resolve_dep_edge(edge, packages)
            if resolved and resolved not in seen:
                seen.add(resolved)
                stack.append(resolved)
    return seen


def _fetch_license(name: str, version: str) -> str | None:
    url = f"https://crates.io/api/v1/crates/{name}/{version}"
    req = urllib.request.Request(url, headers={"User-Agent": USER_AGENT})
    try:
        with urllib.request.urlopen(req, timeout=15) as resp:
            body = json.loads(resp.read())
    except urllib.error.HTTPError as exc:
        return f"__HTTP_ERROR_{exc.code}__"
    except Exception as exc:  # noqa: BLE001 - recorded, not swallowed
        return f"__FETCH_ERROR_{type(exc).__name__}__"
    return body.get("version", {}).get("license")


def _license_alternatives(license_expr: str) -> set[str]:
    """Splits a license expression into its set of alternative (OR'd)
    license identifiers -- handling BOTH the modern SPDX "A OR B" form
    and the legacy slash-separated "A/B" form crates.io still returns
    for some older crate publishes (e.g. "MIT/Apache-2.0"). An "AND"
    expression (e.g. ring's "Apache-2.0 AND ISC") is deliberately NOT
    split the same way -- both sides are REQUIRED simultaneously, not
    alternatives, so it is returned as a single compound token and
    always left for explicit review regardless of whether each half is
    individually permissive."""
    normalized = license_expr.replace("(", "").replace(")", "")
    if " AND " in normalized:
        return {normalized.strip()}
    if " OR " in normalized:
        return {part.strip() for part in normalized.split(" OR ")}
    if "/" in normalized:
        return {part.strip() for part in normalized.split("/")}
    return {normalized.strip()}


def audit(delay_seconds: float = 0.25, limit: int | None = None, cache_path: Path | None = None):
    release_roots = _release_root_names()
    dev_roots = _dev_root_names()
    packages = _load_lock_graph()

    release_closure = _release_closure(packages, release_roots)
    dev_only_closure = _release_closure(packages, dev_roots) - release_closure

    targets = sorted(release_closure)
    if limit is not None:
        targets = targets[:limit]

    cache = {}
    if cache_path and cache_path.is_file():
        cache = {(r["name"], r["version"]): r["license"] for r in json.loads(cache_path.read_text())}

    results = []
    for i, (name, version) in enumerate(targets):
        if (name, version) in cache:
            license_expr = cache[(name, version)]
        else:
            license_expr = _fetch_license(name, version)
            if delay_seconds and i < len(targets) - 1:
                time.sleep(delay_seconds)
        results.append({"name": name, "version": version, "license": license_expr})

    if cache_path:
        cache_path.write_text(json.dumps(results, indent=2, sort_keys=True))

    unknown = [r for r in results if not r["license"] or str(r["license"]).startswith("__")]
    review_required = []
    optional_copyleft_alternative = []
    for r in results:
        if r in unknown:
            continue
        alts = _license_alternatives(str(r["license"]))
        is_compound_and = " AND " in str(r["license"])
        if is_compound_and:
            review_required.append(r)  # always reviewed, regardless of each half's own permissiveness
        elif not (alts & PERMISSIVE_ALLOWLIST) or (alts & REVIEW_REQUIRED_EVEN_IF_PARSEABLE and len(alts) == 1):
            review_required.append(r)
        elif any(_is_copyleft_family(a) for a in alts):
            # Not review-required (a permissive OR-alternative already
            # satisfies the expression, e.g. r-efi's
            # "MIT OR Apache-2.0 OR LGPL-2.1-or-later"), but must still
            # be visible -- never silently indistinguishable from an
            # entry with no copyleft term in its expression at all.
            optional_copyleft_alternative.append(r)

    return {
        "release_closure_count": len(release_closure),
        "dev_only_count": len(dev_only_closure),
        "results": results,
        "unknown": unknown,
        "review_required": review_required,
        "optional_copyleft_alternative": optional_copyleft_alternative,
    }


def render_notices(audit_result: dict) -> str:
    lines = [
        "Enclave42 SDK -- Third-Party Notices",
        "=" * 60,
        "",
        "STATUS: INDEPENDENT CROSS-CHECK ONLY -- NOT A LEGAL-NOTICE ARTIFACT.",
        "This file lists only registry-reported SPDX license EXPRESSIONS",
        "for each release-linked dependency (via this script, a cargo-free,",
        "crates.io-API-based cross-check) -- it does NOT contain actual",
        "license text/copyright attribution collected from each crate's",
        "own real source, which the AUTHORITATIVE generator, cargo-about",
        "(sdk/ci/licenses/about.toml + about.hbs), produces.",
        "",
        "The tracked sdk/THIRD_PARTY_NOTICES.txt is real cargo-about",
        "output, checked by CI against a fresh cargo-about run --",
        "this script's own output is kept ONLY as a secondary, informal",
        "cross-check feeding the license-policy review in deny.toml/",
        "about.toml. Running this script and copying ITS output over",
        "sdk/THIRD_PARTY_NOTICES.txt would be a REGRESSION, not an update --",
        "do not do that; regenerate that tracked file only from a real",
        "cargo-about run (CI's own Cargo License Audit step, or a local",
        "run with a real Rust/cargo toolchain).",
        "",
        "This file lists the third-party Rust crates statically linked",
        "into the dcap_runtime verifier binary bundled with this package",
        "(one per supported platform: linux_x86_64, windows_x86_64,",
        "macos_x86_64, macos_arm64), together with their license",
        "expressions as reported by the crates.io registry.",
        "",
        "GENERATION NOTICE: THIS file (this script's own standalone",
        "output, only ever meaningful as a cross-check -- never the",
        "tracked sdk/THIRD_PARTY_NOTICES.txt) was generated by",
        "sdk/ci/licenses/generate_third_party_notices.py, a cargo-free,",
        "crates.io-API-based cross-check generator (see STATUS above for",
        "the tracked file's own, separate, real cargo-about generation",
        "mechanism and its own THIRD_PARTY_NOTICE_REPRODUCIBILITY_GATE).",
        "",
        f"Total release-linked dependencies audited: {audit_result['release_closure_count']}",
        f"Entries marked REVIEW REQUIRED below: {len(audit_result['review_required'])}",
        "(a compound AND-licensed or non-standard-but-permissive license",
        "expression that a human should confirm before relying on this",
        "notice set as final -- never silently treated as equivalent to",
        "a single simple permissive license)",
        "",
        f"Entries with an OPTIONAL COPYLEFT ALTERNATIVE below: {len(audit_result.get('optional_copyleft_alternative', []))}",
        "(the real registry license expression includes a GPL/AGPL/LGPL",
        "family identifier as one OR-alternative, but an already-allowed",
        "permissive alternative in the SAME expression independently",
        "satisfies it -- distribution never actually relies on the",
        "copyleft term. Flagged here only so this file never silently",
        "implies no such term appears anywhere in the underlying",
        "registry data; this is NOT a release blocker and is distinct",
        "from REVIEW REQUIRED above)",
        "",
        "-" * 60,
        "",
    ]
    review_required_keys = {(r["name"], r["version"]) for r in audit_result["review_required"]}
    optional_copyleft_keys = {(r["name"], r["version"]) for r in audit_result.get("optional_copyleft_alternative", [])}
    for r in sorted(audit_result["results"], key=lambda x: (x["name"], x["version"])):
        lines.append(f"{r['name']} {r['version']}")
        lines.append(f"License: {r['license']}")
        if (r["name"], r["version"]) in review_required_keys:
            lines.append("*** REVIEW REQUIRED: compound or non-standard license expression ***")
        if (r["name"], r["version"]) in optional_copyleft_keys:
            lines.append(
                "*** NOTE: expression includes an optional GPL/AGPL/LGPL-family "
                "alternative; satisfied here via an already-allowed permissive "
                "alternative in the same expression -- not a release blocker ***"
            )
        lines.append("")
    return "\n".join(lines) + "\n"


if __name__ == "__main__":
    import argparse

    parser = argparse.ArgumentParser()
    parser.add_argument("--out", type=Path, default=None)
    parser.add_argument("--limit", type=int, default=None, help="audit only the first N for a quick smoke test")
    parser.add_argument("--delay", type=float, default=0.25)
    parser.add_argument("--cache", type=Path, default=None, help="reuse/save raw crates.io results here to avoid re-querying on reruns")
    args = parser.parse_args()

    result = audit(delay_seconds=args.delay, limit=args.limit, cache_path=args.cache)
    print(f"RELEASE_CLOSURE_COUNT={result['release_closure_count']}", file=sys.stderr)
    print(f"DEV_ONLY_COUNT={result['dev_only_count']}", file=sys.stderr)
    print(f"UNKNOWN_LICENSES={len(result['unknown'])}", file=sys.stderr)
    print(f"REVIEW_REQUIRED_LICENSES={len(result['review_required'])}", file=sys.stderr)
    print(f"OPTIONAL_COPYLEFT_ALTERNATIVE_LICENSES={len(result['optional_copyleft_alternative'])}", file=sys.stderr)
    for r in result["unknown"]:
        print(f"  UNKNOWN: {r['name']} {r['version']} license={r['license']!r}", file=sys.stderr)
    for r in result["review_required"]:
        print(f"  REVIEW_REQUIRED: {r['name']} {r['version']} license={r['license']!r}", file=sys.stderr)
    for r in result["optional_copyleft_alternative"]:
        print(f"  OPTIONAL_COPYLEFT_ALTERNATIVE: {r['name']} {r['version']} license={r['license']!r}", file=sys.stderr)

    notices = render_notices(result)
    if args.out:
        args.out.write_text(notices)
    else:
        print(notices)
