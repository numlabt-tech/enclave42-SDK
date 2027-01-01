"""Regression guard for the Enclave42 SDK's public license,
third-party notices, and PyPI release metadata.

The SDK is Apache-2.0, Copyright (c) 2026 Num Lab Tech. The repository
root LICENSE is the same file as sdk/LICENSE. These tests check the
real tracked files and the real built wheel metadata.
"""

from __future__ import annotations

import subprocess
import sys
import tomllib
from pathlib import Path

import pytest

SDK_ROOT = Path(__file__).resolve().parent.parent
REPO_ROOT = SDK_ROOT.parent

SDK_LICENSE_PATH = SDK_ROOT / "LICENSE"
ROOT_LICENSE_PATH = REPO_ROOT / "LICENSE"
NOTICES_PATH = SDK_ROOT / "THIRD_PARTY_NOTICES.txt"
PYPROJECT_PATH = SDK_ROOT / "pyproject.toml"


def _pyproject() -> dict:
    return tomllib.loads(PYPROJECT_PATH.read_text())


# ---------------------------------------------------------------------
# sdk/LICENSE itself
# ---------------------------------------------------------------------


def test_sdk_license_exists():
    assert SDK_LICENSE_PATH.is_file()


def test_sdk_license_copyright_is_num_lab_tech_2026():
    text = SDK_LICENSE_PATH.read_text()
    assert text.splitlines()[0] == "Copyright (c) 2026 Num Lab Tech"


# SHA-256 of the canonical Apache-2.0 text (every line after the
# copyright line, joined with "\n"): proves the full, unmodified legal
# text is present, not a truncated or hand-edited copy.
APACHE_2_0_BODY_SHA256 = "44679c809b9c6b7ac302816845904c90cf5aac17f791c7e0eed6f82c58f2711a"


def test_sdk_license_is_the_complete_unmodified_apache_2_0_text():
    import hashlib

    body = "\n".join(SDK_LICENSE_PATH.read_text().splitlines()[1:])
    assert hashlib.sha256(body.encode()).hexdigest() == APACHE_2_0_BODY_SHA256


def test_sdk_license_copyright_is_num_lab_tech_2026():
    text = SDK_LICENSE_PATH.read_text()
    assert text.splitlines()[0] == "Copyright (c) 2026 Num Lab Tech"


def test_root_license_is_the_sdk_license():
    assert ROOT_LICENSE_PATH.read_text() == SDK_LICENSE_PATH.read_text()


# ---------------------------------------------------------------------
# sdk/THIRD_PARTY_NOTICES.txt
# ---------------------------------------------------------------------


def test_third_party_notices_file_exists():
    assert NOTICES_PATH.is_file()


def test_third_party_notices_has_no_provider_identity_leak():
    """Runs sdk/ci/scan_forbidden_identities.py over the notices
    file. The forbidden patterns are never written in this source;
    the test skips unless ENCLAVE42_FORBIDDEN_IDENTITIES_FILE is set."""
    import os
    import shutil
    import subprocess
    import tempfile

    if not os.environ.get("ENCLAVE42_FORBIDDEN_IDENTITIES_FILE"):
        pytest.skip("ENCLAVE42_FORBIDDEN_IDENTITIES_FILE not set -- real scanner secret not available in this environment")

    scanner = SDK_ROOT / "ci" / "scan_forbidden_identities.py"
    with tempfile.TemporaryDirectory() as scan_dir:
        shutil.copy(NOTICES_PATH, Path(scan_dir) / NOTICES_PATH.name)
        result = subprocess.run([sys.executable, str(scanner), scan_dir], capture_output=True, text=True, timeout=30)
        assert result.returncode == 0, f"forbidden identity found in {NOTICES_PATH.name}:\n{result.stdout}"


def test_third_party_notices_has_no_secret_shaped_content():
    import re

    text = NOTICES_PATH.read_text()
    assert not re.search(r"api[_-]?key\s*[=:]\s*[A-Za-z0-9]|BEGIN (RSA|EC|OPENSSH) PRIVATE KEY", text, re.IGNORECASE)


def test_third_party_notices_declares_its_own_generation_mechanism():
    """Every notices file must be traceable to a reviewable generator,
    never hand-typed. The tracked file is cargo-about output, not the
    SPDX-only cross-check script's render, so it must name cargo-about
    and its config."""
    text = NOTICES_PATH.read_text()
    assert "cargo-about" in text
    assert "about.toml" in text


def test_third_party_notices_shows_genuine_per_license_file_attribution():
    """cargo-about output reflects a compound-licensed crate's multiple
    distinct license files rather than one flattened SPDX string (or
    the cross-check script's inline "REVIEW REQUIRED" marker): ring's
    crate source bundles the ISC license for its Rust code, the
    inherited OpenSSL/BoringSSL text, and more, so ring must appear
    under more than one distinct `License:` section."""
    text = NOTICES_PATH.read_text()
    sections = text.split("------------------------------------------------------------")
    ring_sections = [s for s in sections if "ring 0.17.14" in s]
    assert len(ring_sections) > 1, "ring must be attributed under multiple distinct real license texts"


def test_third_party_notices_is_no_longer_marked_draft():
    """The tracked file is cargo-about output, not the old SPDX-only
    placeholder, and must never claim to be a draft."""
    text = NOTICES_PATH.read_text()
    assert "STATUS: DRAFT" not in text


def test_third_party_notices_license_names_have_no_html_entities():
    """A license's human-readable NAME (e.g. BSD-3-Clause's display
    name, which contains literal double quotes) was once HTML-escaped
    in cargo-about output; about.hbs renders it raw. This checks the
    tracked file itself, not just the template."""
    text = NOTICES_PATH.read_text()
    for entity in ("&quot;", "&lt;", "&gt;", "&amp;", "&#x27;", "&#39;"):
        assert entity not in text, f"{entity!r} found in the adopted notices file -- a human-readable field was HTML-escaped"
    assert 'BSD 3-Clause "New" or "Revised" License' in text


def test_third_party_notices_excludes_first_party_dcap_runtime():
    """sdk/THIRD_PARTY_NOTICES.txt is a THIRD-PARTY artifact -- the
    first-party dcap_runtime root (excluded via about.toml's
    `private.ignore = true`) must never appear in it AS A LISTED CRATE
    ENTRY.
    The header prose's own one-line description of what binary this
    file's notices apply to ("...the dcap_runtime verifier binary
    bundled with this package...") legitimately names the binary and
    is not a licensing entry -- checked precisely via the real
    "name version" entry format every other crate uses (e.g.
    "ring 0.17.14"), not a blunt whole-file substring search."""
    text = NOTICES_PATH.read_text()
    assert "dcap_runtime 0.1.0" not in text
    assert "Used by:\n  - dcap_runtime" not in text


def test_third_party_notices_excludes_unreachable_webpki_root_certs():
    """webpki-root-certs (DISTINCT from webpki-roots) is unreachable on
    all four release targets (see about.toml/deny.toml) and must not
    appear; webpki-roots must still be present."""
    text = NOTICES_PATH.read_text()
    assert "webpki-root-certs" not in text
    assert "webpki-roots 1.0.9" in text


def test_third_party_notices_contains_no_copyleft_license_body():
    """No GPL/AGPL/LGPL-family license body may appear in the notice:
    every release-linked dependency resolves via an allowed permissive
    license (see the deny.toml/about.toml policy)."""
    import re

    text = NOTICES_PATH.read_text()
    assert not re.search(r"\b(GPL|AGPL|LGPL)-\d", text)


def test_third_party_notices_contains_real_full_license_text_not_just_expressions():
    """The artifact must contain actual license BODY material (e.g. a real copyright holder's name
    from a real crate's bundled LICENSE file), not merely a one-line
    SPDX expression summary per crate -- stronger than a count-only
    check, this looks for genuine license-body prose."""
    text = NOTICES_PATH.read_text()
    assert "Redistribution and use in source and binary forms" in text
    assert "Permission is hereby granted" in text


# ---------------------------------------------------------------------
# sdk/pyproject.toml
# ---------------------------------------------------------------------


def test_pyproject_license_expression_is_apache_2_0():
    data = _pyproject()
    assert data["project"]["license"] == "Apache-2.0"


def test_pyproject_license_files_includes_sdk_license_and_notices():
    data = _pyproject()
    license_files = data["project"]["license-files"]
    assert "LICENSE" in license_files
    assert "THIRD_PARTY_NOTICES.txt" in license_files


def test_pyproject_license_files_does_not_reference_the_root_license():
    """The declared license-files globs must only ever be able to match
    files INSIDE the sdk/ build root (setuptools resolves license-files
    globs relative to the build root) -- never an escaping path like
    "../LICENSE"."""
    data = _pyproject()
    for pattern in data["project"]["license-files"]:
        assert not pattern.startswith("../"), f"license-files entry must not escape the build root: {pattern!r}"


def test_pyproject_author_and_maintainer_are_num_lab_tech():
    data = _pyproject()
    authors = data["project"].get("authors", [])
    maintainers = data["project"].get("maintainers", [])
    assert any(a.get("name") == "Num Lab Tech" for a in authors)
    assert any(m.get("name") == "Num Lab Tech" for m in maintainers)


def test_pyproject_homepage_is_enclave42_dot_com():
    data = _pyproject()
    assert data["project"]["urls"]["Homepage"] == "https://enclave42.com"


def test_pyproject_project_urls_are_exactly_the_real_ones():
    """Homepage, the public source repository and its issue tracker; no
    other URL is declared."""
    data = _pyproject()
    assert data["project"]["urls"] == {
        "Homepage": "https://enclave42.com",
        "Source": "https://github.com/numlabt-tech/enclave42-SDK",
        "Issues": "https://github.com/numlabt-tech/enclave42-SDK/issues",
    }


def test_pyproject_license_classifier_is_deliberately_absent():
    """setuptools==84.0.0 HARD-REJECTS the
    'License :: OSI Approved :: Apache Software License' classifier
    once a PEP 639 license expression is also declared -- this test
    guards against it being silently reintroduced, which would break
    the build (see the real-metadata test below), not just be
    redundant."""
    data = _pyproject()
    classifiers = data["project"].get("classifiers", [])
    assert not any(c.startswith("License ::") for c in classifiers)


def test_pyproject_required_classifiers_present():
    data = _pyproject()
    classifiers = set(data["project"].get("classifiers", []))
    required = {
        "Programming Language :: Python :: 3",
        "Programming Language :: Python :: 3 :: Only",
        "Operating System :: POSIX :: Linux",
        "Operating System :: Microsoft :: Windows",
        "Operating System :: MacOS",
        "Intended Audience :: Developers",
    }
    assert required <= classifiers


def test_pyproject_preserves_existing_release_metadata():
    """Pins the existing release metadata so license/metadata changes
    cannot alter it."""
    data = _pyproject()["project"]
    assert data["name"] == "enclave42"
    assert data["version"] == "0.1.4"
    assert data["readme"] == "README.md"
    assert data["requires-python"] == ">=3.9"
    assert "cryptography>=43.0" in data["dependencies"]
    assert "pqcrypto==1.0.0" in data["dependencies"]


def test_pyproject_package_discovery_rules_preserved():
    data = tomllib.loads(PYPROJECT_PATH.read_text())
    find_cfg = data["tool"]["setuptools"]["packages"]["find"]
    assert find_cfg["include"] == ["enclave42*", "confidential*"]
    assert find_cfg["exclude"] == ["*.tests", "*.tests.*"]
    package_data = data["tool"]["setuptools"]["package-data"]
    assert package_data["confidential.providers.backend_01.native"] == ["*/*"]


def test_build_system_setuptools_floor_is_at_least_the_real_pep639_minimum():
    """The public build-system declaration is a contract for EVERY future builder of
    this package, not merely a description of what this one CI
    pipeline happens to install -- `requires = ["setuptools>=68", ...]`
    would let someone build with, say, setuptools 70 and hit a real,
    confusing failure, because `project.license` as a plain SPDX string
    and `project.license-files` were BOTH only introduced in setuptools
    77.0.0 (setuptools NEWS.rst for that version: "Added initial
    support for license expression (PEP 639)"; "Store License-Files in
    .dist-info/licenses subfolder... (PEP 639)"). CI's separate
    setuptools==84.0.0 pin (.github/workflows/enclave42-sdk-wheels.yml)
    being newer does not excuse a floor below the real minimum. This
    test parses the requirement's version number -- it must never
    regress below 77, whatever exact value is chosen above that."""
    import re

    data = tomllib.loads(PYPROJECT_PATH.read_text())
    requires = data["build-system"]["requires"]
    setuptools_reqs = [r for r in requires if r.startswith("setuptools")]
    assert len(setuptools_reqs) == 1
    match = re.match(r"setuptools>=(\d+)", setuptools_reqs[0])
    assert match, f"expected a 'setuptools>=<N>' requirement, got {setuptools_reqs[0]!r}"
    assert int(match.group(1)) >= 77


def test_build_system_still_requires_wheel():
    data = tomllib.loads(PYPROJECT_PATH.read_text())
    assert "wheel" in data["build-system"]["requires"]


def test_pyproject_license_is_the_pep639_spdx_string_form_not_a_table():
    """setuptools 77.0.0 deprecated `project.license` as a TOML table
    in favor of a plain SPDX expression string -- this project must use
    the modern form, never regress to the deprecated table form."""
    data = _pyproject()
    assert isinstance(data["project"]["license"], str)
    assert data["project"]["license"] == "Apache-2.0"


# ---------------------------------------------------------------------
# Real wheel metadata generation (PEP 517, no Rust/cargo needed for
# this part of the build -- bundling the native binary is a SEPARATE
# step this test does not exercise).
# ---------------------------------------------------------------------


@pytest.fixture(scope="module")
def real_wheel_metadata(tmp_path_factory):
    """Copies sdk/ to a disposable location (never the tracked
    worktree -- setup.py's own build hooks must never run against
    tracked files) and runs the REAL setuptools.build_meta
    prepare_metadata_for_build_wheel() entry point -- the same call
    `pip`/`build` themselves make to produce .dist-info/METADATA and
    .dist-info/licenses/*, requiring no Rust/cargo at all."""
    import shutil

    build_copy = tmp_path_factory.mktemp("sdk_copy") / "sdk"
    shutil.copytree(SDK_ROOT, build_copy)
    out_dir = tmp_path_factory.mktemp("metadata_out")

    script = (
        "from setuptools.build_meta import prepare_metadata_for_build_wheel\n"
        f"print(prepare_metadata_for_build_wheel({str(out_dir)!r}))\n"
    )
    result = subprocess.run(
        [sys.executable, "-c", script],
        cwd=str(build_copy),
        capture_output=True,
        text=True,
        timeout=60,
    )
    assert result.returncode == 0, f"metadata generation failed:\n{result.stdout}\n{result.stderr}"

    dist_info_dirs = list(out_dir.glob("*.dist-info"))
    assert len(dist_info_dirs) == 1
    return dist_info_dirs[0]


def test_real_wheel_metadata_has_apache_license_expression(real_wheel_metadata):
    text = (real_wheel_metadata / "METADATA").read_text()
    assert "License-Expression: Apache-2.0" in text


def test_real_wheel_metadata_has_num_lab_tech_author(real_wheel_metadata):
    text = (real_wheel_metadata / "METADATA").read_text()
    assert "Author: Num Lab Tech" in text
    assert "Maintainer: Num Lab Tech" in text


def test_real_wheel_metadata_declares_both_license_files(real_wheel_metadata):
    text = (real_wheel_metadata / "METADATA").read_text()
    assert "License-File: LICENSE" in text
    assert "License-File: THIRD_PARTY_NOTICES.txt" in text


def test_real_wheel_materializes_the_sdk_license(real_wheel_metadata):
    """Checked against the materialized file content, not just the
    METADATA field name."""
    materialized = (real_wheel_metadata / "licenses" / "LICENSE").read_text()
    assert materialized.splitlines()[0] == "Copyright (c) 2026 Num Lab Tech"
    assert materialized == SDK_LICENSE_PATH.read_text()


def test_real_wheel_materializes_third_party_notices(real_wheel_metadata):
    materialized_path = real_wheel_metadata / "licenses" / "THIRD_PARTY_NOTICES.txt"
    assert materialized_path.is_file()
    assert materialized_path.read_text() == NOTICES_PATH.read_text()


def test_real_wheel_metadata_package_discovery_unaffected(real_wheel_metadata):
    """The public wheel content set (at least 26 Python files) must be
    unaffected by any metadata change."""
    sources_candidates = list(real_wheel_metadata.parent.glob("*.egg-info/SOURCES.txt"))
    assert len(sources_candidates) == 1
    sources = sources_candidates[0].read_text()
    assert sources.count(".py") >= 26
    assert "enclave42/client.py" in sources
    assert "confidential/providers/backend_01/native_runtime_resolver.py" in sources


# ---------------------------------------------------------------------
# cargo-deny once failed on all four targets with "error[unlicensed]:
# dcap_runtime = 0.1.0 is unlicensed" because dcap_runtime's [package]
# table had no `license` field. These tests check, by TOML parsing
# (never comment/string matching), that every first-party Cargo package
# manifest in this repository has explicit license metadata, and pin
# dcap_runtime's required fields so a first-party Rust crate missing
# `license` is caught before CI.
# ---------------------------------------------------------------------

DCAP_RUNTIME_CARGO_TOML = (
    REPO_ROOT / "sdk" / "confidential" / "providers" / "backend_01" / "dcap_runtime" / "Cargo.toml"
)


def _all_cargo_toml_paths() -> list[Path]:
    """Mechanically enumerates every Cargo.toml in the repository --
    never a hardcoded single path, so a second Rust crate added later
    is automatically covered by this same contract."""
    return sorted(REPO_ROOT.rglob("Cargo.toml"))


def test_exactly_one_cargo_toml_exists_in_the_repository():
    """Pins the scope of the checks above: if a second Cargo.toml is
    ever added, this test fails loudly rather than silently leaving it
    unaudited."""
    paths = _all_cargo_toml_paths()
    assert len(paths) == 1
    assert paths[0] == DCAP_RUNTIME_CARGO_TOML


def test_every_first_party_cargo_package_has_explicit_license_metadata():
    """Real TOML parse of every Cargo.toml this repository contains --
    each must declare [package].license explicitly. Never satisfied by
    a comment, a README mention, or inheritance from sdk/LICENSE /
    the repository root LICENSE -- Cargo/cargo-deny only ever look at
    this one real field."""
    for path in _all_cargo_toml_paths():
        data = tomllib.loads(path.read_text())
        pkg = data.get("package", {})
        assert "license" in pkg, f"{path} has no [package].license field"
        assert isinstance(pkg["license"], str) and pkg["license"], f"{path} has an empty/non-string license field"


def test_dcap_runtime_cargo_toml_package_metadata_is_correct():
    """Pins the required fields: name, license, and publish=false
    (first-party, never published to crates.io -- distinct from being
    unlicensed)."""
    data = tomllib.loads(DCAP_RUNTIME_CARGO_TOML.read_text())
    pkg = data["package"]
    assert pkg["name"] == "dcap_runtime"
    assert pkg["license"] == "Apache-2.0"
    assert pkg["publish"] is False


def test_dcap_runtime_license_is_not_a_license_file_substitute():
    """`license-file` must not substitute for `license` unless Cargo
    requires it (it does
    not, for a simple SPDX expression) -- real TOML parse confirms the
    plain `license` field is used, with no competing `license-file`
    field that could shadow or conflict with it."""
    data = tomllib.loads(DCAP_RUNTIME_CARGO_TOML.read_text())
    pkg = data["package"]
    assert "license-file" not in pkg
