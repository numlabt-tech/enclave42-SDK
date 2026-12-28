"""Unit tests for sdk/ci/licenses/generate_third_party_notices.py's own
pure classification logic -- deliberately network-free (synthetic
Cargo.lock-shaped data only), so this suite stays fast and reliable
for every local/CI run, while the real crates.io-backed audit itself
runs only inside the dedicated "Cargo License Audit" CI step (see
.github/workflows/enclave42-sdk-wheels.yml).
"""

from __future__ import annotations

import importlib.util
import sys
from pathlib import Path

import pytest
from pybars import Compiler

SDK_ROOT = Path(__file__).resolve().parent.parent
GENERATOR_PATH = SDK_ROOT / "ci" / "licenses" / "generate_third_party_notices.py"
ABOUT_HBS_PATH = SDK_ROOT / "ci" / "licenses" / "about.hbs"
NORMALIZER_PATH = SDK_ROOT / "ci" / "licenses" / "normalize_third_party_notice.py"


def _load_normalizer_module():
    spec = importlib.util.spec_from_file_location("_enclave42_notice_normalizer_under_test", NORMALIZER_PATH)
    mod = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = mod
    spec.loader.exec_module(mod)
    return mod


norm = _load_normalizer_module()


def _load_generator_module():
    spec = importlib.util.spec_from_file_location("_enclave42_notices_generator_under_test", GENERATOR_PATH)
    mod = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = mod
    spec.loader.exec_module(mod)
    return mod


gen = _load_generator_module()


def test_license_alternatives_handles_modern_spdx_or():
    assert gen._license_alternatives("MIT OR Apache-2.0") == {"MIT", "Apache-2.0"}


def test_license_alternatives_handles_legacy_slash_separated():
    """A crates.io-backed run found 14 dependencies using the OLDER
    "A/B" convention (e.g.
    "MIT/Apache-2.0") instead of modern SPDX "A OR B" -- a bug in an
    earlier version of this parser treated all 14 as REVIEW_REQUIRED
    false positives until this was fixed; this test pins the fix."""
    assert gen._license_alternatives("MIT/Apache-2.0") == {"MIT", "Apache-2.0"}
    assert gen._license_alternatives("Unlicense/MIT") == {"Unlicense", "MIT"}


def test_license_alternatives_and_expression_is_not_split_into_alternatives():
    """An "A AND B" expression means BOTH apply simultaneously, not a
    free choice -- must never be treated the same as "A OR B"."""
    result = gen._license_alternatives("Apache-2.0 AND ISC")
    assert result == {"Apache-2.0 AND ISC"}


def test_permissive_allowlist_never_includes_copyleft():
    forbidden_substrings = ("GPL", "AGPL", "LGPL")
    for license_id in gen.PERMISSIVE_ALLOWLIST:
        assert not any(bad in license_id for bad in forbidden_substrings), (
            f"{license_id!r} looks like a copyleft license and must never be on the permissive allowlist"
        )


def test_release_closure_reaches_transitive_release_dependencies():
    """Synthetic graph: root -> mid -> leaf (all via [dependencies]),
    plus an unrelated dev-only node -- proves real graph-reachability
    computation, not just direct-dependency listing."""
    packages = {
        ("root", "1.0.0"): {"dependencies": ["mid"]},
        ("mid", "2.0.0"): {"dependencies": ["leaf"]},
        ("leaf", "3.0.0"): {"dependencies": []},
        ("dev_only", "9.0.0"): {"dependencies": []},
    }
    closure = gen._release_closure(packages, {"root"})
    assert closure == {("root", "1.0.0"), ("mid", "2.0.0"), ("leaf", "3.0.0")}
    assert ("dev_only", "9.0.0") not in closure


def test_release_closure_resolves_disambiguated_edges():
    """Cargo.lock disambiguates a dependency edge as "name version"
    (not a bare name) exactly when more than one version of that crate
    is resolved in the same graph -- proves this exact real-world
    shape, not just the simple unambiguous case."""
    packages = {
        ("root", "1.0.0"): {"dependencies": ["syn 1.0.0"]},
        ("syn", "1.0.0"): {"dependencies": []},
        ("syn", "2.0.0"): {"dependencies": []},
    }
    closure = gen._release_closure(packages, {"root"})
    assert ("syn", "1.0.0") in closure
    assert ("syn", "2.0.0") not in closure


def test_resolve_dep_edge_returns_none_for_genuinely_ambiguous_edge():
    """A bare-name edge with more than one resolved version and no
    disambiguating version suffix is genuinely ambiguous -- the
    resolver must not guess."""
    packages = {
        ("ambiguous", "1.0.0"): {},
        ("ambiguous", "2.0.0"): {},
    }
    assert gen._resolve_dep_edge("ambiguous", packages) is None


def test_webpki_data_license_is_not_on_the_simple_allowlist():
    """CDLA-Permissive-2.0 (the real license the crates.io cross-check
    found for webpki-root-certs/webpki-roots) is a permissive DATA
    license, not a software license, and is deliberately absent from
    the simple PERMISSIVE_ALLOWLIST -- it must always surface as
    review-required via the deny.toml exceptions list, never silently
    pass as equivalent to MIT/Apache-2.0."""
    assert "CDLA-Permissive-2.0" not in gen.PERMISSIVE_ALLOWLIST


def test_is_copyleft_family_matches_gpl_agpl_lgpl_prefixes():
    for license_id in ("GPL-2.0-only", "AGPL-3.0-or-later", "LGPL-2.1-or-later"):
        assert gen._is_copyleft_family(license_id)
    for license_id in ("MIT", "Apache-2.0", "MPL-2.0", "CDLA-Permissive-2.0"):
        assert not gen._is_copyleft_family(license_id)


def test_audit_flags_optional_copyleft_alternative_without_review_required():
    """r-efi case: an OR expression with an already-allowed permissive
    alternative (e.g. real r-efi: "MIT OR Apache-2.0 OR
    LGPL-2.1-or-later") must be classified as a release-safe PASS (not
    REVIEW_REQUIRED -- it is not ambiguous, a permissive alternative
    already satisfies it) while still being flagged as visibly
    containing a copyleft-family term, so the generator can never
    silently claim no such term appears anywhere."""
    packages = {("root", "1.0.0"): {"dependencies": ["r_efi"]}, ("r_efi", "6.0.0"): {"dependencies": []}}
    import json
    import tempfile
    from pathlib import Path as _Path

    with tempfile.TemporaryDirectory() as d:
        cache_path = _Path(d) / "cache.json"
        cache_path.write_text(json.dumps([{"name": "r_efi", "version": "6.0.0", "license": "MIT OR Apache-2.0 OR LGPL-2.1-or-later"}]))

        import unittest.mock as mock

        with mock.patch.object(gen, "_release_root_names", return_value={"r_efi"}), mock.patch.object(
            gen, "_dev_root_names", return_value=set()
        ), mock.patch.object(gen, "_load_lock_graph", return_value=packages):
            result = gen.audit(cache_path=cache_path)

    assert len(result["review_required"]) == 0
    assert len(result["optional_copyleft_alternative"]) == 1
    assert result["optional_copyleft_alternative"][0]["name"] == "r_efi"


def test_render_notices_marks_optional_copyleft_alternative_inline_distinctly_from_review_required():
    audit_result = {
        "release_closure_count": 1,
        "review_required": [],
        "optional_copyleft_alternative": [{"name": "r-efi", "version": "6.0.0", "license": "MIT OR Apache-2.0 OR LGPL-2.1-or-later"}],
        "results": [{"name": "r-efi", "version": "6.0.0", "license": "MIT OR Apache-2.0 OR LGPL-2.1-or-later"}],
    }
    text = gen.render_notices(audit_result)
    assert "REVIEW REQUIRED" not in text.split("------------------------------------------------------------\n\n", 1)[1]
    assert "optional GPL/AGPL/LGPL-family" in text
    assert "LGPL-2.1-or-later" in text


def test_render_notices_marks_review_required_entries_inline():
    audit_result = {
        "release_closure_count": 2,
        "review_required": [{"name": "ring", "version": "0.17.14", "license": "Apache-2.0 AND ISC"}],
        "results": [
            {"name": "anyhow", "version": "1.0.0", "license": "MIT OR Apache-2.0"},
            {"name": "ring", "version": "0.17.14", "license": "Apache-2.0 AND ISC"},
        ],
    }
    text = gen.render_notices(audit_result)
    assert "anyhow 1.0.0" in text
    ring_section = text.split("ring 0.17.14")[1]
    assert "REVIEW REQUIRED" in ring_section.split("\n\n")[0]
    anyhow_section = text.split("anyhow 1.0.0")[1].split("ring 0.17.14")[0]
    assert "REVIEW REQUIRED" not in anyhow_section


# ---------------------------------------------------------------------
# Raw/unescaped rendering of actual license text in about.hbs.
#
# These tests do not need cargo-about or a Rust toolchain. pybars3 is
# used as a cross-check of the template's STRUCTURE and escaping
# behavior: it implements the same Handlebars escape-by-default /
# triple-brace-raw semantics as handlebars-rust (both implement the same
# template-language specification). This proves the TEMPLATE renders
# correctly; it is not a substitute for the cargo-about run in CI.
# ---------------------------------------------------------------------

_DANGEROUS_LICENSE_TEXT = 'Copyright (c) 2026 Example Corp <legal@example.com> & "Associates"\nPermission is hereby granted, \'as-is\', <no warranty>.'


def _render_about_hbs(licenses: list[dict], overview: list[dict] | None = None) -> str:
    compiler = Compiler()
    template = compiler.compile(ABOUT_HBS_PATH.read_text())
    data = {"overview": overview or [], "licenses": licenses}
    return str(template(data))


def test_about_hbs_license_text_survives_byte_faithfully_no_html_entities():
    rendered = _render_about_hbs(
        [
            {
                "id": "mit",
                "name": "MIT",
                "used_by": [{"crate": {"name": "examplecrate", "version": "1.0.0"}}],
                "text": _DANGEROUS_LICENSE_TEXT,
            }
        ]
    )
    assert _DANGEROUS_LICENSE_TEXT in rendered
    for entity in ("&lt;", "&gt;", "&amp;", "&quot;", "&#x27;", "&#39;"):
        assert entity not in rendered, f"license text was HTML-escaped ({entity!r} found) -- must render raw/unescaped"


def test_about_hbs_double_brace_fields_would_escape_proving_this_test_is_not_vacuous():
    """Sanity check that pybars3's escaping mechanism is actually
    active (so the raw-rendering tests above/below are real negative
    results, not trivially-true ones because nothing ever escapes).

    `name` itself is raw (`{{{name}}}`) at BOTH its render sites
    (overview and the `License:` heading; see the comment block in
    about.hbs for why), so it cannot serve as the double-brace
    example. `crate.name` remains the one genuinely double-brace
    field left in the template (deliberately -- crates.io's own real
    crate-name character set cannot contain these characters, so this
    is a synthetic-only check of the mechanism, not a real-world
    scenario) and is used here instead."""
    rendered = _render_about_hbs(
        [
            {
                "id": "weird",
                "name": "a perfectly ordinary license name",
                "used_by": [{"crate": {"name": '<weird> & "crate"', "version": "1.0.0"}}],
                "text": "plain text, no special characters",
            }
        ]
    )
    assert "&lt;weird&gt;" in rendered
    assert "&amp;" in rendered
    assert "&quot;" in rendered
    assert "&amp;" in rendered


def test_about_hbs_comment_block_never_appears_in_rendered_output():
    rendered = _render_about_hbs([{"id": "mit", "name": "MIT", "used_by": [], "text": "x"}])
    assert "ESCAPING NOTE" not in rendered
    assert "MISSION:" not in rendered


# ---------------------------------------------------------------------
# Regression tests for the cross-platform EOL difference: cargo-about's
# output on windows_x86_64 uses CRLF while linux_x86_64/macos_x86_64/
# macos_arm64 emit plain LF; after normalize_crlf_to_lf() all four are
# byte-identical. The raw CI artifacts are ephemeral build output and
# are not committed as fixtures, so the tests below cover the
# normalizer's general correctness contract (A-D) with small synthetic
# data instead.
# ---------------------------------------------------------------------


def test_normalize_eol_lf_only_input_is_byte_identical():
    """(A) LF input remains byte-identical -- not merely equal in
    value, the SAME bytes, confirmed via content equality (Python
    bytes comparison is already exact-content, never reference
    identity, which is the right notion of "unchanged" here)."""
    lf_only = b"line one\nline two\nline three\n"
    assert norm.normalize_crlf_to_lf(lf_only) == lf_only


def test_normalize_eol_crlf_input_becomes_lf():
    """(B) CRLF input becomes LF."""
    crlf = b"line one\r\nline two\r\nline three\r\n"
    expected = b"line one\nline two\nline three\n"
    assert norm.normalize_crlf_to_lf(crlf) == expected


def test_normalize_eol_is_idempotent():
    """(C) Re-running normalization is idempotent."""
    crlf = b"a\r\nb\r\nc\r\n"
    once = norm.normalize_crlf_to_lf(crlf)
    twice = norm.normalize_crlf_to_lf(once)
    assert once == twice


def test_normalize_eol_changes_no_non_eol_bytes():
    """(D) No non-EOL byte changes -- every byte in the output other
    than the removed \\r bytes is positionally identical to the input,
    checked by reconstructing the input from the output plus the
    known, narrow transformation rather than merely comparing lengths."""
    original = 'Copyright "Example" <foo@bar.com> & Co.\r\nSecond line, unchanged.\r\n'.encode("utf-8")
    normalized = norm.normalize_crlf_to_lf(original)
    reconstructed = normalized.replace(b"\n", b"\r\n")
    assert reconstructed == original


def test_normalize_eol_mixed_line_endings_only_crlf_pairs_converted():
    mixed = b"already-lf\nwindows-style\r\nalready-lf-again\n"
    expected = b"already-lf\nwindows-style\nalready-lf-again\n"
    assert norm.normalize_crlf_to_lf(mixed) == expected


def test_normalize_eol_rejects_lone_cr_without_guessing():
    with pytest.raises(ValueError):
        norm.normalize_crlf_to_lf(b"classic-mac-style\rline\r")


# ---------------------------------------------------------------------
# Raw rendering of a license's human-readable NAME (distinct from its
# body text, covered by
# test_about_hbs_license_text_survives_byte_faithfully_no_html_entities
# above), on both render sites (the overview list and each `License:`
# heading). cargo-about output once escaped this field (BSD-3-Clause's
# display name contains literal double quotes) before about.hbs was
# fixed.
# ---------------------------------------------------------------------

_DANGEROUS_LICENSE_NAME = 'BSD 3-Clause "New" or "Revised" <Weird> & License\''


def test_about_hbs_license_name_survives_byte_faithfully_in_overview_and_heading():
    rendered = _render_about_hbs(
        [
            {
                "id": "bsd3",
                "name": _DANGEROUS_LICENSE_NAME,
                "used_by": [{"crate": {"name": "examplecrate", "version": "1.0.0"}}],
                "text": "plain license body text, unrelated to this check",
            }
        ],
        overview=[{"id": "bsd3", "name": _DANGEROUS_LICENSE_NAME, "count": 1}],
    )
    overview_section = rendered.split("------------------------------------------------------------")[0]
    assert _DANGEROUS_LICENSE_NAME in overview_section, "overview rendering must preserve the name literally"

    heading_line = next(line for line in rendered.splitlines() if line.startswith("License: "))
    assert heading_line == f"License: {_DANGEROUS_LICENSE_NAME}", "License: heading must preserve the name literally"

    for entity in ("&quot;", "&lt;", "&gt;", "&amp;", "&#x27;", "&#39;"):
        assert entity not in rendered, f"license name was HTML-escaped ({entity!r} found)"


def test_normalize_file_reports_change_and_writes_in_place(tmp_path):
    p = tmp_path / "notice.txt"
    p.write_bytes(b"a\r\nb\r\n")
    changed = norm.normalize_file(p)
    assert changed is True
    assert p.read_bytes() == b"a\nb\n"
    # Second run: already canonical, no further change.
    changed_again = norm.normalize_file(p)
    assert changed_again is False
    assert p.read_bytes() == b"a\nb\n"
