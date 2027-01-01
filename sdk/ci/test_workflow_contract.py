"""Deterministic, static tests against the actual CI workflow YAML
file -- not a simulation of running it (this host has no Rust/Docker/
GitHub Actions runner), but a mechanical proof that the file itself
contains the controls the release process requires. Catches
a regression (someone loosening a control later) at review time,
before any real CI minute is spent.
"""

from __future__ import annotations

import re
from pathlib import Path

import pytest
import yaml

WORKFLOW_PATH = Path(__file__).parent.parent.parent / ".github" / "workflows" / "enclave42-sdk-wheels.yml"
REPO_ROOT = Path(__file__).parent.parent.parent
GITATTRIBUTES_PATH = REPO_ROOT / ".gitattributes"


@pytest.fixture(scope="module")
def workflow_text():
    return WORKFLOW_PATH.read_text("utf-8")


@pytest.fixture(scope="module")
def workflow_yaml(workflow_text):
    return yaml.safe_load(workflow_text)


def test_workflow_file_exists():
    assert WORKFLOW_PATH.is_file(), f"expected {WORKFLOW_PATH} to exist"


def test_target_matrix_contains_all_four_targets(workflow_yaml):
    job = workflow_yaml["jobs"]["build-and-test"]
    targets = {entry["target"] for entry in job["strategy"]["matrix"]["include"]}
    assert targets == {"linux_x86_64", "windows_x86_64", "macos_x86_64", "macos_arm64"}


def test_target_matrix_is_the_single_strategy_not_duplicated(workflow_yaml):
    """Exactly one job drives all four targets via one matrix, not four
    separate job definitions."""
    jobs = workflow_yaml["jobs"]
    assert len(jobs) == 1
    (job,) = jobs.values()
    assert "matrix" in job["strategy"]


def test_forbidden_identity_secret_is_mandatory_fail_closed(workflow_text):
    assert "ENCLAVE42_FORBIDDEN_IDENTITIES" in workflow_text
    # The old, unacceptable behavior (a warning that still lets the job
    # proceed) must be gone: the mandatory check step must use exit 1 /
    # ::error:: when the secret is absent, not ::warning::.
    mandatory_check = re.search(
        r"Mandatory forbidden-identities secret check.*?(?=\n\s*- name:|\Z)",
        workflow_text,
        re.DOTALL,
    )
    assert mandatory_check, "expected a dedicated mandatory secret-check step"
    block = mandatory_check.group(0)
    assert "::error::" in block
    assert "exit 1" in block
    assert "::warning::" not in block


def test_no_pypi_publication_anywhere(workflow_text):
    """Checks for actual publication USAGE, not the word "twine"/"pypi"
    appearing at all -- this file's own header comment legitimately
    documents their ABSENCE in prose, which must not trip this check."""
    lowered = workflow_text.lower()
    for forbidden_usage in (
        "pip install twine",
        "twine upload",
        "uses: pypa/gh-action-pypi-publish",
        "id-token: write",
    ):
        assert forbidden_usage not in lowered, f"found forbidden publication usage: {forbidden_usage!r}"
    assert "upload-artifact" in workflow_text, "expected the normal (non-publishing) artifact upload action"


def test_no_credential_or_token_literal(workflow_text):
    assert "api_key" not in workflow_text.lower() or "ENCLAVE42_API_KEY" not in workflow_text
    for forbidden in ("PYPI_API_TOKEN", "PYPI_TOKEN", "password:", "STRIPE_", "AUTH0_"):
        assert forbidden not in workflow_text


def test_no_mutable_external_action_refs(workflow_text):
    """Every `uses:` must pin a 40-character commit SHA, never @master,
    @main, or a bare floating tag like @v4."""
    uses_lines = re.findall(r"uses:\s*(\S+)@(\S+)", workflow_text)
    assert uses_lines, "expected at least one external action reference"
    for action, ref in uses_lines:
        assert ref not in ("master", "main"), f"{action}@{ref} is a mutable branch reference"
        assert re.fullmatch(r"[0-9a-f]{40}", ref), f"{action}@{ref} is not pinned to a full commit SHA"


def test_every_pinned_ref_has_a_human_readable_version_comment(workflow_text):
    for line in workflow_text.splitlines():
        if "uses:" in line and "@" in line:
            assert "#" in line, f"missing human-readable version comment on: {line.strip()}"


def test_linux_auditwheel_path_present(workflow_text):
    assert "auditwheel show" in workflow_text
    assert "auditwheel repair" in workflow_text
    assert "patchelf" in workflow_text


def test_macos_native_dependency_audit_present(workflow_text):
    assert "delocate" in workflow_text
    assert "otool" in workflow_text


def test_windows_native_dependency_audit_present(workflow_text):
    assert "delvewheel" in workflow_text
    assert "dumpbin" in workflow_text


def test_manifest_and_record_regenerated_and_validated_in_the_correct_trust_chain_order(workflow_text):
    """The final manifest binds the final binary, and the trust chain runs
    in order: BUILD -> PLATFORM REPAIR -> FINAL MANIFEST -> FINAL RECORD ->
    RECORD VALIDATION -> SECURITY SCAN -> ARTIFACT UPLOAD -> CLEAN
    INSTALL -> RUNTIME DISCOVERY -> TESTS, exactly once per job, not
    conditionally skipped for any platform. ARTIFACT UPLOAD sits
    immediately after the security scan, so the final wheel stays
    available even if the installed tests fail -- it still runs only
    after every integrity gate, just before the clean-install/test stage
    rather than after it, so a real installed-test failure no longer
    costs the already-verified artifact.
    regenerate_manifest_after_repair.py appears twice in the
    real text (once in the step's own name, once in the actual
    command) -- both occurrences must be inside the SAME single step,
    not duplicated across two steps."""
    assert workflow_text.count("regenerate_manifest_after_repair.py") == 2  # step name + command
    assert workflow_text.count("validate_wheel_record.py") == 1  # command only (step name references its own requirement tag, not the filename)

    build_pos = workflow_text.index("Build the enclave42 wheel")
    repair_pos = workflow_text.index("Platform repair (LINUX_REPAIR_TOOLS_PINNED")
    manifest_pos = workflow_text.index("Final manifest + final RECORD")
    record_validation_pos = workflow_text.index("RECORD validation (FINAL_WHEEL_RECORD_VALIDATOR_IMPLEMENTED")
    security_scan_pos = workflow_text.index("Provider-identity + secret scan of the full wheel contents")
    upload_pos = workflow_text.index("Upload wheel artifact")
    clean_install_pos = workflow_text.index("Clean venv + install ONLY the final wheel")
    discovery_pos = workflow_text.index("Real-target installed runtime discovery test")
    tests_pos = workflow_text.index("Run installed-package SDK + verifier + crypto tests")

    assert (
        build_pos
        < repair_pos
        < manifest_pos
        < record_validation_pos
        < security_scan_pos
        < upload_pos
        < clean_install_pos
        < discovery_pos
        < tests_pos
    )


def test_record_validator_runs_against_final_wheel_path_not_the_raw_build(workflow_text):
    record_validation_block = workflow_text[
        workflow_text.index("RECORD validation (FINAL_WHEEL_RECORD_VALIDATOR_IMPLEMENTED") :
    ][:300]
    assert "$FINAL_WHEEL_PATH" in record_validation_block


def _step_block(workflow_text: str, step_name: str, length: int = 1200) -> str:
    """Slices from a step's own "- name: <step_name>" line through the
    next `length` characters -- wide enough to cover these steps' real
    (short) bodies, narrow enough to not accidentally also capture the
    following step's own content."""
    return workflow_text[workflow_text.index(step_name) :][:length]


_CLEAN_VENV_STEP = "Clean venv + install ONLY the final wheel"
_CLEAN_IMPORT_STEP = "Clean import, outside the repository, no PYTHONPATH"
_RUNTIME_DISCOVERY_STEP = "Real-target installed runtime discovery test"
_INSTALLED_TEST_STEP = "Run installed-package SDK + verifier + crypto tests"


def test_clean_venv_step_creates_the_venv(workflow_text):
    block = _step_block(workflow_text, _CLEAN_VENV_STEP)
    assert "python -m venv clean-install-venv" in block


def test_venv_root_made_absolute_via_pwd(workflow_text):
    block = _step_block(workflow_text, _CLEAN_VENV_STEP)
    assert 'VENV_ROOT="$(cd clean-install-venv && pwd)"' in block


def test_windows_scripts_python_exe_branch_exists(workflow_text):
    block = _step_block(workflow_text, _CLEAN_VENV_STEP)
    assert '$VENV_ROOT/Scripts/python.exe' in block


def test_posix_bin_python_branch_exists(workflow_text):
    block = _step_block(workflow_text, _CLEAN_VENV_STEP)
    assert '$VENV_ROOT/bin/python' in block


def test_missing_venv_python_fails_closed(workflow_text):
    block = _step_block(workflow_text, _CLEAN_VENV_STEP)
    assert "::error::virtualenv Python executable not found" in block
    assert "exit 1" in block


def test_venv_python_written_to_github_env(workflow_text):
    block = _step_block(workflow_text, _CLEAN_VENV_STEP)
    assert 'printf \'VENV_PYTHON=%s\\n\' "$VENV_PYTHON" >> "$GITHUB_ENV"' in block


def test_pip_upgrade_uses_venv_python_module_form(workflow_text):
    block = _step_block(workflow_text, _CLEAN_VENV_STEP)
    assert '"$VENV_PYTHON" -m pip install --upgrade pip' in block


def test_final_wheel_install_uses_venv_python_module_form(workflow_text):
    block = _step_block(workflow_text, _CLEAN_VENV_STEP)
    assert '"$VENV_PYTHON" -m pip install "sdk/$FINAL_WHEEL_PATH"' in block


def test_no_direct_pip_executable_invocation_anywhere_in_clean_install_flow(workflow_text):
    """Windows refuses `pip.exe install --upgrade pip` (self-upgrade
    through the running executable's own locked file); pip itself says
    "To modify pip, please run ... python.exe -m pip install --upgrade
    pip". PIP_BIN must not exist anywhere as an assignment
    (only this file's own explanatory comment narrating the historical
    bug may mention the name)."""
    for step_name in (_CLEAN_VENV_STEP, _CLEAN_IMPORT_STEP, _RUNTIME_DISCOVERY_STEP, _INSTALLED_TEST_STEP):
        block = _step_block(workflow_text, step_name)
        assert "PIP_BIN=" not in block
        assert "pip.exe install" not in block
    assert re.search(r"^\s*PIP_BIN=", workflow_text, re.MULTILINE) is None


def test_no_relative_python_bin_rediscovery_anywhere(workflow_text):
    """PYTHON_BIN=$(ls ...) must not exist anywhere as an assignment
    (only this file's own explanatory comment narrating the historical
    bug may mention the name) -- every clean-environment Python
    invocation after venv creation must use the one persisted
    $VENV_PYTHON."""
    assert re.search(r"^\s*PYTHON_BIN=", workflow_text, re.MULTILINE) is None
    assert "ls clean-install-venv" not in workflow_text
    assert "ls ../clean-install-venv" not in workflow_text


def test_clean_import_uses_persisted_venv_python(workflow_text):
    block = _step_block(workflow_text, _CLEAN_IMPORT_STEP)
    assert '"$VENV_PYTHON" -c' in block
    assert "VENV_PYTHON=$(" not in block


def test_runtime_discovery_uses_persisted_venv_python(workflow_text):
    block = _step_block(workflow_text, _RUNTIME_DISCOVERY_STEP, length=2000)
    assert '"$VENV_PYTHON" - <<' in block
    assert "VENV_PYTHON=$(" not in block
    # Must not weaken any of the existing real assertions.
    for required in (
        'platform_tag == "${{ matrix.target }}"',
        "stat.S_IMODE(os.stat(binary_path).st_mode) == 0o700",
        "stat.S_IMODE(os.stat(os.path.dirname(binary_path)).st_mode) == 0o700",
        '"site-packages" not in binary_path',
        'actual == manifest["sha256"]',
    ):
        assert required in block


def test_installed_tests_use_venv_python_both_before_and_after_cd(workflow_text):
    """No venv path relative to the working directory may be used after
    the cd: a PYTHON_BIN computed relative to the pre-cd working
    directory breaks once `cd outside-repo` changes it. The SAME
    absolute $VENV_PYTHON is used on both sides of the cd."""
    block = _step_block(workflow_text, _INSTALLED_TEST_STEP, length=6500)
    assert '"$VENV_PYTHON" -m pip install pytest' in block
    cd_pos = block.index("cd outside-repo")
    before_cd = block[:cd_pos]
    after_cd = block[cd_pos:]
    assert "$VENV_PYTHON" in before_cd
    assert '"$VENV_PYTHON" -m pytest ../installed-enclave42-tests ../installed-confidential-tests -m "not source_only" --collect-only' in after_cd
    assert '"$VENV_PYTHON" -m pytest ../installed-enclave42-tests ../installed-confidential-tests -m "not source_only" -v' in after_cd
    assert "PYTHON_BIN" not in block
    assert "PIP_BIN" not in block


def test_installed_test_step_sets_explicit_test_repo_root_from_github_workspace(workflow_text):
    """The repository root is passed explicitly. Any test under
    sdk/enclave42/tests or sdk/confidential/tests that inferred the
    repository root from its own __file__ nesting depth would break once
    this step's `cp -r` flattens that nesting. GitHub's own workspace
    path is provided via env:, never via ../../ traversal."""
    block = _step_block(workflow_text, _INSTALLED_TEST_STEP, length=300)
    assert "env:" in block
    assert "ENCLAVE42_TEST_REPO_ROOT: ${{ github.workspace }}" in block
    assert "../.." not in block


def test_both_installed_suites_run_in_exactly_one_pytest_execution_invocation(workflow_text):
    """Both installed suites run in a single pytest execution. Running
    them as two sequential pytest invocations under `set -euo pipefail`
    lets the enclave42 suite's failure abort the step before the
    confidential suite ever runs -- hiding the second suite's failures
    behind the first one's exit code. Both run in ONE real EXECUTION
    invocation over both directories -- counted separately from the
    collect-only invocation (a `pytest --collect-only` gate runs
    immediately before this one; that is a second, deliberate, distinct
    `-m pytest` call, not a regression of this property)."""
    block = _step_block(workflow_text, _INSTALLED_TEST_STEP, length=6500)
    pytest_lines = [line for line in block.splitlines() if "-m pytest" in line]
    execution_lines = [line for line in pytest_lines if "--collect-only" not in line]
    assert len(execution_lines) == 1, f"expected exactly one real execution invocation, found {len(execution_lines)}: {execution_lines}"
    assert "../installed-enclave42-tests" in execution_lines[0]
    assert "../installed-confidential-tests" in execution_lines[0]
    assert execution_lines[0].rstrip().endswith("-v")


def test_installed_pytest_invocations_have_no_fail_fast_flags(workflow_text):
    """No fail-fast: no -x, no --maxfail=1, no `|| true` -- a
    single CI run must report every failure across both suites, not
    stop at the first one, and a real collection error must be allowed
    to fail the step (never silently swallowed)."""
    block = _step_block(workflow_text, _INSTALLED_TEST_STEP, length=6500)
    pytest_lines = [line for line in block.splitlines() if "-m pytest" in line]
    assert len(pytest_lines) == 2, f"expected exactly two pytest invocations (collect-only + execution), found {len(pytest_lines)}"
    for line in pytest_lines:
        assert " -x" not in line
        assert "--maxfail" not in line
        assert "|| true" not in line


def test_installed_import_provenance_gate_present(workflow_text):
    """Installed-import provenance gate: before trusting any
    installed-package test result, the step must prove enclave42/
    confidential actually resolve from the clean venv's installed
    wheel -- not repository source, not either just-copied test tree."""
    block = _step_block(workflow_text, _INSTALLED_TEST_STEP, length=6500)
    assert "import enclave42" in block
    assert "import confidential" in block
    assert "INSTALLED_IMPORT_PROVENANCE_GATE=PASS" in block
    pip_install_pos = block.index('"$VENV_PYTHON" -m pip install pytest')
    provenance_pos = block.index("INSTALLED_IMPORT_PROVENANCE_GATE")
    assert provenance_pos < pip_install_pos, "provenance gate must run before pytest is even installed"


def test_installed_import_provenance_gate_rejects_repository_and_copied_test_paths(workflow_text):
    """Hard-fails if either module resolves under $GITHUB_WORKSPACE/sdk
    (repository source) or under either just-copied test tree -- only
    the clean virtualenv's own installed-wheel location is acceptable."""
    block = _step_block(workflow_text, _INSTALLED_TEST_STEP, length=6500)
    for forbidden in (
        'os.path.join(workspace, "sdk")',
        'os.path.join(workspace, "installed-enclave42-tests")',
        'os.path.join(workspace, "installed-confidential-tests")',
    ):
        assert forbidden in block
    assert "assert not resolved.startswith(bad_prefix)" in block


def test_no_clean_install_step_depends_on_cwd_for_the_python_executable(workflow_text):
    """Every one of the four clean-install/test steps either defines
    $VENV_PYTHON (the first one) or consumes it as an environment
    variable already made absolute -- none re-derives it relative to
    wherever that step happens to start."""
    for step_name in (_CLEAN_IMPORT_STEP, _RUNTIME_DISCOVERY_STEP, _INSTALLED_TEST_STEP):
        block = _step_block(workflow_text, step_name, length=6500)
        assert "VENV_ROOT=" not in block
        assert "VENV_PYTHON=" not in block  # only read via ${{}}/env, never reassigned


def test_existing_governance_is_unchanged(workflow_yaml, workflow_text):
    """The four-target matrix, the Rust 1.99.0 pin, the three repair-tool
    gates, the security scanner, and the no-PyPI-publication posture
    must stay in place alongside the clean-install/test venv-path flow."""
    job = workflow_yaml["jobs"]["build-and-test"]
    targets = {entry["target"] for entry in job["strategy"]["matrix"]["include"]}
    assert targets == {"linux_x86_64", "windows_x86_64", "macos_x86_64", "macos_arm64"}
    assert workflow_yaml["env"]["CI_RUST_VERSION"] == "1.99.0"
    assert "auditwheel==6.8.2" in workflow_text
    assert "delocate==0.13.0" in workflow_text
    assert "delvewheel==1.13.1" in workflow_text
    assert "ci/scan_forbidden_identities.py" in workflow_text
    assert "pip install twine" not in workflow_text.lower()
    assert "uses: pypa/gh-action-pypi-publish" not in workflow_text.lower()


def test_repair_tools_pinned_to_real_versions(workflow_text):
    assert 'auditwheel==6.8.2' in workflow_text
    assert 'patchelf==0.19.1.0' in workflow_text
    assert 'delocate==0.13.0' in workflow_text
    assert 'delvewheel==1.13.1' in workflow_text
    # No unbounded (unpinned) install of any of the four -- i.e. the
    # bare tool name must never appear directly after "install "
    # without an immediately-following "==" version pin.
    for tool in ("auditwheel", "patchelf", "delocate", "delvewheel"):
        assert re.search(rf"install\s+[\"']?{tool}(?!==)\b", workflow_text) is None, f"found an unpinned install of {tool}"


def test_build_toolchain_pinned(workflow_text):
    assert 'build==1.6.1' in workflow_text
    assert 'wheel==0.48.0' in workflow_text
    assert 'setuptools==84.0.0' in workflow_text


def test_rust_toolchain_pinned_to_a_concrete_version(workflow_yaml):
    """The Rust toolchain must be a concrete, reproducible version --
    never "stable"/"latest" -- and currently must be 1.99.0 specifically
    (1.82.0 cannot parse the committed Cargo.lock's edition2024
    transitive crates)."""
    rust_version = workflow_yaml["env"]["CI_RUST_VERSION"]
    assert rust_version == "1.99.0"
    assert rust_version not in ("stable", "latest")


def test_wheel_scanner_path_resolves_from_its_own_working_directory(workflow_text):
    """The wheel scan runs from sdk/, so it calls ci/scan_forbidden_identities.py
    relative to it, in strict mode, and never a Node scanner."""
    scan_step = workflow_text[workflow_text.index("Provider-identity + secret scan of the full wheel contents") :][:2000]
    assert "working-directory: sdk" in scan_step
    assert "python ci/scan_forbidden_identities.py /tmp/wheel-inspect" in scan_step
    assert 'ENCLAVE42_CI_STRICT: "1"' in scan_step
    assert "node " not in workflow_text
    assert Path(__file__).parent.joinpath("scan_forbidden_identities.py").is_file()


def test_repository_checkout_is_scanned_in_strict_mode_before_any_build(workflow_yaml):
    steps = workflow_yaml["jobs"]["build-and-test"]["steps"]
    names = [step["name"] for step in steps]
    scan = names.index("Provider-identity scan of the repository checkout (counts only, never the token)")
    step = steps[scan]
    assert step["env"]["ENCLAVE42_CI_STRICT"] == "1"
    assert "python sdk/ci/scan_forbidden_identities.py ." in step["run"]
    assert scan < names.index("cargo build --release --locked (dcap_runtime)")


def test_windows_dumpbin_absence_is_non_fatal_but_real_failure_is_fatal(workflow_text):
    """A missing dumpbin lets the step continue; a real dumpbin failure
    fails it. The previous cmd.exe `where dumpbin >nul 2>nul && ... ||
    echo ...` chain exited 1 even on the intended "absent, continue" branch -- a
    workflow-control-flow bug, not a real dependency-audit failure.
    Rewritten in PowerShell with explicit $LASTEXITCODE handling."""
    dumpbin_step = workflow_text[workflow_text.index("Windows native dependency audit (dumpbin") :][:1500]
    assert "shell: pwsh" in dumpbin_step
    assert "Get-Command dumpbin -ErrorAction SilentlyContinue" in dumpbin_step
    assert "$LASTEXITCODE -ne 0" in dumpbin_step
    assert "throw" in dumpbin_step
    # The old fragile cmd.exe chain, as ACTUAL executable code (not
    # this file's own explanatory comment narrating the historical
    # bug, which legitimately quotes a shortened form of it) must be
    # gone: the real former line included the literal target path
    # interpolation, which only ever appeared in the removed `run:`
    # body, never in a comment.
    assert 'dumpbin /DEPENDENTS target\\release\\${{' not in workflow_text
    assert "shell: cmd" not in dumpbin_step


def test_delvewheel_remains_present_and_authoritative_for_windows(workflow_text):
    assert "delvewheel==1.13.1" in workflow_text
    assert "delvewheel repair" in workflow_text
    assert "authoritative dependency check" in workflow_text.lower() or "authoritative dependency analysis" in workflow_text.lower()


def test_macos_targets_remain_separate_and_universal2_is_rejected(workflow_text, workflow_yaml):
    job = workflow_yaml["jobs"]["build-and-test"]
    targets = {entry["target"] for entry in job["strategy"]["matrix"]["include"]}
    assert "macos_x86_64" in targets
    assert "macos_arm64" in targets
    gate_block = workflow_text[workflow_text.index("Pre-repair architecture binding gate (macOS)") :][:2000]
    assert "universal2" in gate_block
    assert "lipo -archs" in gate_block
    assert 'EXPECTED_ARCH=x86_64' in gate_block
    assert 'EXPECTED_ARCH=arm64' in gate_block


def test_delocate_remains_a_hard_gate_no_soft_failure(workflow_text):
    """delocate-wheel stays a hard gate: it must never be
    suffixed with `|| true` or similar -- if it fails after the
    architecture tag fix, that is a real, visible blocker. Anchored on
    the "Platform repair" step's own name (not the bare case-label
    "macOS)", which also appears earlier, inside the unrelated
    pre-repair architecture gate step's own NAME string) through to
    the start of the "Windows)" case branch."""
    repair_step_start = workflow_text.index("Platform repair (LINUX_REPAIR_TOOLS_PINNED")
    repair_block = workflow_text[repair_step_start:]
    macos_case_start = repair_block.index("macOS)")
    windows_case_start = repair_block.index("Windows)")
    macos_case_block = repair_block[macos_case_start:windows_case_start]

    assert "delocate-wheel -w repaired" in macos_case_block
    after_delocate_wheel = macos_case_block.split("delocate-wheel -w repaired", 1)[1]
    assert "|| true" not in after_delocate_wheel[:80]
    # delocate-listdeps is explicitly informational (|| true is fine
    # there -- it is a listing, not the repair gate itself).
    assert "delocate-listdeps" in macos_case_block


def test_all_artifact_uploads_are_test_artifacts_only(workflow_text):
    # Anchor on each upload-artifact step's OWN "- name:" line specifically
    # (not any earlier step in the file) through to the next "- name:"
    # or end of file, so each block is exactly one step.
    step_starts = [m.start() for m in re.finditer(r"^      - name:", workflow_text, re.MULTILINE)]
    step_starts.append(len(workflow_text))
    upload_blocks = []
    for start, end in zip(step_starts, step_starts[1:]):
        block = workflow_text[start:end]
        if "uses: actions/upload-artifact@" in block:
            upload_blocks.append(block)
    assert len(upload_blocks) >= 1
    for block in upload_blocks:
        assert "retention-days" in block, "expected an explicit, bounded retention period on every uploaded artifact"


def test_one_native_runtime_per_wheel_check_present(workflow_text):
    assert "ONE_NATIVE_RUNTIME_PER_WHEEL" in workflow_text


def test_runner_labels_are_the_documented_ones(workflow_yaml):
    """Confirms the runner labels in the workflow are exactly the ones
    verified against GitHub's runner documentation -- guards against
    someone later swapping in an invented or stale label (e.g. the
    retired "macos-13" Intel label) without re-verifying availability."""
    job = workflow_yaml["jobs"]["build-and-test"]
    labels = {entry["target"]: entry["os"] for entry in job["strategy"]["matrix"]["include"]}
    assert labels == {
        "linux_x86_64": "ubuntu-22.04",
        "windows_x86_64": "windows-2022",
        "macos_x86_64": "macos-15-intel",
        "macos_arm64": "macos-15",
    }


# ---------------------------------------------------------------------
# Source-only tests vs. installed-wheel tests. Running installed-wheel
# tests with PYTHONPATH=sdk is not evidence of installed-wheel
# compatibility -- it silently makes repository source importable, even
# for modules setup.py deliberately excludes from the wheel. These tests
# check for a dedicated source-only CI step for those modules, and that
# the installed-wheel step never tries to collect them.
# ---------------------------------------------------------------------

_SOURCE_ONLY_STEP = "Source-repository test suite"
_UPLOAD_STEP = "Upload wheel artifact (test artifact only -- never published)"


def test_source_only_step_exists_and_runs_against_repository_source(workflow_text):
    block = _step_block(workflow_text, _SOURCE_ONLY_STEP, length=1200)
    assert 'working-directory: sdk' in block
    assert 'PYTHONPATH="$PWD" python -m pytest enclave42/tests confidential/tests -m "source_only" -v' in block


def test_source_only_step_installs_its_own_runtime_dependencies(workflow_text):
    block = _step_block(workflow_text, _SOURCE_ONLY_STEP, length=1200)
    assert '"cryptography>=43.0"' in block
    assert '"pqcrypto==1.0.0"' in block
    assert "pip install" in block and "pytest" in block


def test_source_only_step_has_no_fail_fast_flags(workflow_text):
    block = _step_block(workflow_text, _SOURCE_ONLY_STEP, length=1200)
    pytest_line = next(line for line in block.splitlines() if "-m pytest" in line)
    assert " -x" not in pytest_line
    assert "--maxfail" not in pytest_line


def test_source_only_step_runs_before_the_wheel_is_built(workflow_yaml):
    """Cheapest-fail-first: needs neither Rust nor a built wheel, so it
    runs before both. Compares real step ORDER (not raw text position --
    "cargo build --release --locked" and this step's own name both also
    appear in earlier prose/comments elsewhere in the file, which would
    make a raw text-index comparison meaningless)."""
    steps = workflow_yaml["jobs"]["build-and-test"]["steps"]
    names = [s["name"] for s in steps]
    source_only_idx = next(i for i, n in enumerate(names) if _SOURCE_ONLY_STEP in n)
    cargo_build_idx = next(i for i, n in enumerate(names) if n == "cargo build --release --locked (dcap_runtime)")
    wheel_build_idx = next(i for i, n in enumerate(names) if n == "Build the enclave42 wheel")
    assert source_only_idx < cargo_build_idx
    assert source_only_idx < wheel_build_idx


def test_source_only_marker_registered_in_conftest():
    conftest = Path(__file__).parent.parent / "conftest.py"
    assert conftest.is_file()
    text = conftest.read_text()
    assert "source_only" in text
    assert "pytest_configure" in text


def test_installed_test_step_removes_every_classified_source_only_file(workflow_text):
    """A marker filter alone cannot prevent a collection error, so every
    file test_installed_wheel_classification.py classifies
    SOURCE_REPOSITORY_TEST must be physically removed from the copied
    installed-test trees before pytest runs there."""
    block = _step_block(workflow_text, _INSTALLED_TEST_STEP, length=6500)
    classification_module = Path(__file__).parent / "test_installed_wheel_classification.py"
    classification_text = classification_module.read_text()
    import ast

    tree = ast.parse(classification_text)
    source_only_files = []
    for node in ast.walk(tree):
        if isinstance(node, ast.Assign) and any(
            isinstance(t, ast.Name) and t.id == "SOURCE_REPOSITORY_TEST_FILES" for t in node.targets
        ):
            source_only_files.extend(elt.value for elt in node.value.elts)
    assert source_only_files, "classification lists no source-only file"
    for relpath in source_only_files:
        installed_relpath = relpath.replace("confidential/tests/", "installed-confidential-tests/").replace(
            "enclave42/tests/", "installed-enclave42-tests/"
        )
        assert f"rm -f {installed_relpath}" in block, f"missing explicit removal of {installed_relpath}"


def test_installed_test_step_removal_list_has_no_undocumented_ignore(workflow_text):
    """No ad-hoc --ignore list with undocumented rationale. No line of
    real shell (comments
    excluded -- this step's own explanatory comment deliberately
    mentions "--ignore" in prose, contrasting the chosen rm -f design
    against exactly that forbidden pattern) uses a --ignore flag
    anywhere in that step."""
    block = _step_block(workflow_text, _INSTALLED_TEST_STEP, length=6500)
    executable_lines = [line for line in block.splitlines() if line.strip() and not line.strip().startswith("#")]
    assert not any("--ignore" in line for line in executable_lines)
    assert "rm -f installed-" in block
    assert "fully-enumerated, documented list" in block


def test_installed_pytest_invocation_filters_source_only_as_defense_in_depth(workflow_text):
    block = _step_block(workflow_text, _INSTALLED_TEST_STEP, length=6500)
    assert '-m "not source_only"' in block


def test_explicit_collection_gate_documented(workflow_text):
    """The workflow must explain, in its
    own text, that a pytest collection error aborts a run regardless of
    -m marker filtering -- the reasoning that makes the rm -f removal
    (not marker filtering alone) the correct primary mechanism."""
    block = _step_block(workflow_text, _INSTALLED_TEST_STEP, length=6500)
    assert "collection error" in block.lower()
    assert "-m filter" in block.lower() or "-m expression" in block.lower()


def test_upload_artifact_step_runs_before_the_clean_install_test_section(workflow_text):
    """The upload runs first so a real installed-test failure never
    costs the already-built, already-verified final wheel artifact
    needed to debug it."""
    assert workflow_text.index(_UPLOAD_STEP) < workflow_text.index(_CLEAN_VENV_STEP)
    assert workflow_text.index("Provider-identity + secret scan of the full wheel contents") < workflow_text.index(_UPLOAD_STEP)


def test_upload_artifact_runs_only_after_every_integrity_gate(workflow_text):
    """Never uploaded if build, repair, manifest/RECORD, tag validation,
    content inspection, or the provider/secret scan failed -- `set -e`
    across sequential steps already enforces this; this test pins the
    ORDER so a future edit can't silently move the upload earlier than
    one of those gates."""
    gates = (
        "Build the enclave42 wheel",
        "Platform repair (LINUX_REPAIR_TOOLS_PINNED",
        "Final manifest + final RECORD",
        "RECORD validation (FINAL_WHEEL_RECORD_VALIDATOR_IMPLEMENTED",
        "Final wheel platform tag must not be falsely pure",
        "Inspect the built wheel contents",
        "Provider-identity + secret scan of the full wheel contents",
    )
    upload_pos = workflow_text.index(_UPLOAD_STEP)
    for gate in gates:
        assert workflow_text.index(gate) < upload_pos, f"{gate!r} must run before the artifact upload"


def test_upload_artifact_never_publishes(workflow_text):
    assert "pypi" not in _step_block(workflow_text, _UPLOAD_STEP, length=400).lower()


def test_installed_wheel_classification_module_exists_and_is_collected():
    module = Path(__file__).parent / "test_installed_wheel_classification.py"
    assert module.is_file()
    text = module.read_text()
    assert "SOURCE_REPOSITORY_TEST_FILES" in text
    assert "INSTALLED_WHEEL_TEST_FILES" in text


# ---------------------------------------------------------------------
# Collection gate and source-only dependency set. The installed-test
# step must run a real `pytest --collect-only` command (not just prose
# describing collection semantics), and the "Source-repository test
# suite" step's dependency set must stay exactly what it needs (no
# dcap-qvl). Checked directly against the real executable text.
# ---------------------------------------------------------------------


def test_installed_collect_only_invocation_present_and_uses_venv_python(workflow_text):
    block = _step_block(workflow_text, _INSTALLED_TEST_STEP, length=6500)
    pytest_lines = [line for line in block.splitlines() if "-m pytest" in line]
    collect_only_lines = [line for line in pytest_lines if "--collect-only" in line]
    assert len(collect_only_lines) == 1, f"expected exactly one collect-only invocation, found {len(collect_only_lines)}"
    collect_only_line = collect_only_lines[0]
    assert '"$VENV_PYTHON"' in collect_only_line


def test_installed_collect_only_runs_both_test_trees_with_source_only_filter(workflow_text):
    block = _step_block(workflow_text, _INSTALLED_TEST_STEP, length=6500)
    collect_only_line = next(line for line in block.splitlines() if "-m pytest" in line and "--collect-only" in line)
    assert "../installed-enclave42-tests" in collect_only_line
    assert "../installed-confidential-tests" in collect_only_line
    assert '-m "not source_only"' in collect_only_line


def test_installed_collect_only_precedes_real_execution(workflow_text):
    block = _step_block(workflow_text, _INSTALLED_TEST_STEP, length=6500)
    collect_only_pos = block.index("--collect-only")
    pytest_lines_with_pos = [
        (block.index(line), line) for line in block.splitlines() if "-m pytest" in line and "--collect-only" not in line
    ]
    assert pytest_lines_with_pos, "no real execution invocation found"
    execution_pos = pytest_lines_with_pos[0][0]
    assert collect_only_pos < execution_pos, "collect-only must run before the real test execution"


def test_installed_step_still_unsets_pythonpath_after_cd(workflow_text):
    block = _step_block(workflow_text, _INSTALLED_TEST_STEP, length=6500)
    cd_pos = block.index("cd outside-repo")
    after_cd = block[cd_pos:]
    assert "unset PYTHONPATH" in after_cd


def test_source_only_ci_dependencies_are_exactly_crypto_pqcrypto_pytest(workflow_text):
    """dcap-qvl is NOT added to the source-only CI step: the source-only
    suite does not need it (see the subprocess-per-file check in
    sdk/ci/test_installed_wheel_classification.py), so local runs should
    match CI's dependency set rather than CI gaining a new dependency."""
    block = _step_block(workflow_text, _SOURCE_ONLY_STEP, length=1200)
    install_line = next(line for line in block.splitlines() if "pip install" in line and "cryptography" in line)
    assert "dcap-qvl" not in install_line
    assert "dcap_qvl" not in install_line
    assert '"cryptography>=43.0"' in install_line
    assert '"pqcrypto==1.0.0"' in install_line
    assert "pytest" in install_line


def test_dcap_qvl_not_mentioned_anywhere_in_source_only_step(workflow_text):
    block = _step_block(workflow_text, _SOURCE_ONLY_STEP, length=1200)
    assert "dcap-qvl" not in block
    assert "dcap_qvl" not in block


# ---------------------------------------------------------------------
# The source-only step is a Linux source-validation gate, not a
# four-platform wheel gate: some of its tested subjects are Linux/GNU-
# only shell artifacts, unrelated to the installed wheel. These tests
# check that exactly that one step is restricted to exactly that one
# target, touching nothing else in the matrix or the installed-wheel
# flow.
# ---------------------------------------------------------------------


def test_source_only_step_runs_only_on_linux_x86_64(workflow_yaml):
    steps = workflow_yaml["jobs"]["build-and-test"]["steps"]
    source_only_steps = [s for s in steps if _SOURCE_ONLY_STEP in s["name"]]
    assert len(source_only_steps) == 1
    assert source_only_steps[0].get("if") == "matrix.target == 'linux_x86_64'"


def test_four_matrix_targets_still_exist_unconditionally(workflow_yaml):
    """The Linux-only condition lives on one step, never on the matrix
    itself."""
    job = workflow_yaml["jobs"]["build-and-test"]
    targets = {entry["target"] for entry in job["strategy"]["matrix"]["include"]}
    assert targets == {"linux_x86_64", "windows_x86_64", "macos_x86_64", "macos_arm64"}
    assert "if" not in job["strategy"]


def test_no_installed_wheel_step_carries_the_linux_only_condition(workflow_yaml):
    """The Linux-only restriction must never spread to the installed-
    wheel flow -- those steps run on every target, exactly as before."""
    steps = workflow_yaml["jobs"]["build-and-test"]["steps"]
    installed_wheel_step_names = (
        _CLEAN_VENV_STEP,
        _CLEAN_IMPORT_STEP,
        _RUNTIME_DISCOVERY_STEP,
        _INSTALLED_TEST_STEP,
    )
    for step in steps:
        if any(name in step["name"] for name in installed_wheel_step_names):
            assert step.get("if") is None, f"{step['name']!r} must not be target-restricted"


def test_native_build_and_repair_steps_remain_unconditionally_enabled(workflow_yaml):
    """Skipping on Windows/macOS applies ONLY to the source-only step --
    the real native build/repair
    steps that make each target's wheel must keep running on all four
    targets, unconditionally (pre-existing per-platform sub-steps like
    the Windows dumpbin audit or the macOS pre-repair gate keep their
    OWN, unrelated runner.os conditions -- this checks the steps that
    must run on every target have no condition at all)."""
    steps = workflow_yaml["jobs"]["build-and-test"]["steps"]
    always_on_step_names = (
        "cargo build --release --locked (dcap_runtime)",
        "Build the enclave42 wheel",
        "Platform repair (LINUX_REPAIR_TOOLS_PINNED",
    )
    for step in steps:
        if any(step["name"].startswith(name) for name in always_on_step_names):
            assert step.get("if") is None, f"{step['name']!r} must remain enabled on every target"


def test_source_only_coverage_not_removed_only_restricted(workflow_text):
    """Coverage is not removed: the step still runs the full
    source_only-marked suite (not narrowed/weakened) -- only WHERE it
    runs changed."""
    block = _step_block(workflow_text, _SOURCE_ONLY_STEP, length=1200)
    assert 'pytest enclave42/tests confidential/tests -m "source_only" -v' in block


# ---------------------------------------------------------------------
# License + third-party notice gate. Workflow display name (file path
# kept as-is -- preserves GitHub's own workflow identity/history) and
# the Cargo License Audit gate.
# ---------------------------------------------------------------------

_CARGO_LICENSE_AUDIT_STEP = "Cargo License Audit (cargo-deny policy gate + third-party notices reproducibility)"


def test_workflow_display_name_renamed(workflow_yaml):
    assert workflow_yaml["name"] == "Enclave42 SDK Release Validation"


def test_workflow_file_path_unchanged():
    assert WORKFLOW_PATH.name == "enclave42-sdk-wheels.yml"


def test_cargo_license_audit_step_exists_and_runs_on_every_target(workflow_yaml):
    steps = workflow_yaml["jobs"]["build-and-test"]["steps"]
    matches = [s for s in steps if _CARGO_LICENSE_AUDIT_STEP in s["name"]]
    assert len(matches) == 1
    # No `if:` restricting it to one target -- Cargo.lock's own graph
    # does not encode target-conditional compilation, so equivalence
    # across targets cannot be assumed: it must run for real on all
    # four, not just linux_x86_64.
    assert matches[0].get("if") is None


def test_cargo_license_audit_runs_before_the_wheel_is_built(workflow_yaml):
    steps = workflow_yaml["jobs"]["build-and-test"]["steps"]
    names = [s["name"] for s in steps]
    audit_idx = next(i for i, n in enumerate(names) if _CARGO_LICENSE_AUDIT_STEP in n)
    wheel_build_idx = next(i for i, n in enumerate(names) if n == "Build the enclave42 wheel")
    assert audit_idx < wheel_build_idx


def test_cargo_deny_version_is_pinned(workflow_yaml):
    assert workflow_yaml["env"]["CARGO_DENY_VERSION"] == "0.20.2"


def test_cargo_about_version_is_pinned(workflow_yaml):
    """cargo-about is the AUTHORITATIVE legal-notice generator -- pinned
    to a real crates.io release, same discipline as CARGO_DENY_VERSION
    above."""
    assert workflow_yaml["env"]["CARGO_ABOUT_VERSION"] == "0.9.2"


def test_cargo_license_audit_installs_the_pinned_cargo_deny_version(workflow_text):
    block = _step_block(workflow_text, _CARGO_LICENSE_AUDIT_STEP, length=3200)
    assert 'cargo install cargo-deny --version "$CARGO_DENY_VERSION" --locked' in block


def test_cargo_license_audit_runs_cargo_deny_against_the_pinned_config(workflow_text):
    block = _step_block(workflow_text, _CARGO_LICENSE_AUDIT_STEP, length=3200)
    assert "cargo deny" in block
    assert "deny.toml" in block
    assert "check licenses" in block


def test_cargo_license_audit_installs_the_pinned_cargo_about_version_with_cli_feature(workflow_text):
    """cargo-about's own real `cargo install` instructions (its own
    README) require `--features cli` -- without it, `cargo about` is
    not a usable CLI at all."""
    block = _step_block(workflow_text, _CARGO_LICENSE_AUDIT_STEP, length=3200)
    assert 'cargo install cargo-about --version "$CARGO_ABOUT_VERSION" --locked --features cli' in block


def test_cargo_license_audit_runs_cargo_about_against_the_pinned_config_and_template(workflow_text):
    block = _step_block(workflow_text, _CARGO_LICENSE_AUDIT_STEP, length=3200)
    assert "cargo about generate" in block
    assert "--fail" in block
    assert "about.toml" in block
    assert "about.hbs" in block


def test_cargo_license_audit_runs_the_reproducibility_gate(workflow_text):
    """Third-party notice reproducibility gate: a real
    regenerate-and-diff, never a trust-the-tracked-file-blindly step.
    Authoritative generator is cargo-about (collects real license text/
    attribution), not the local SPDX-only cross-check script."""
    block = _step_block(workflow_text, _CARGO_LICENSE_AUDIT_STEP, length=3200)
    assert "diff -q" in block
    assert "exit 1" in block
    assert "generate_third_party_notices.py" not in block, (
        "the authoritative reproducibility gate must regenerate via the real "
        "cargo-about tool, not the local SPDX-only cross-check script"
    )


def test_cargo_license_audit_step_has_no_continue_on_error(workflow_yaml):
    """A step with no `continue-on-error` and `set -euo pipefail` halts
    the whole job on any real failure -- the reason no wheel from a run
    with a failing license audit can ever be release-approved, checked
    here rather than merely asserted in a comment."""
    steps = workflow_yaml["jobs"]["build-and-test"]["steps"]
    step = next(s for s in steps if _CARGO_LICENSE_AUDIT_STEP in s["name"])
    assert step.get("continue-on-error") is None


def test_cargo_license_audit_error_message_describes_staleness_not_bootstrap(workflow_text):
    """The notice bootstrap is over (a real generated notice is
    tracked) -- the runtime error text must describe a future mismatch as ordinary
    staleness/regenerated-content drift, never re-claim "this is the
    first real run" or reference the old "STATUS: DRAFT" framing,
    since neither statement is true any more."""
    block = _step_block(workflow_text, _CARGO_LICENSE_AUDIT_STEP, length=3200)
    assert "tracked THIRD_PARTY_NOTICES is stale or generation changed" in block
    assert "first real run" not in block
    assert "STATUS: DRAFT" not in block
    assert "NOTICE_BOOTSTRAP:" not in block


def test_cargo_license_audit_normalizes_eol_before_diff_and_before_upload(workflow_text):
    """The normalizer must run on the
    SAME step's output, strictly between cargo-about's own generation
    and the reproducibility diff -- and therefore also before the
    separate, later upload step (which reads this same normalized
    file from disk, not a separate copy)."""
    block = _step_block(workflow_text, _CARGO_LICENSE_AUDIT_STEP, length=3200)
    assert "normalize_third_party_notice.py" in block
    about_idx = block.index("cargo about generate")
    normalize_idx = block.index("normalize_third_party_notice.py")
    diff_idx = block.index("diff -q")
    assert about_idx < normalize_idx < diff_idx


def test_workflow_comments_no_longer_claim_bootstrap_is_pending(workflow_text):
    """No remaining comment in this workflow may claim the next run is
    expected to fail as a first-time bootstrap -- that is false now that
    a real generated notice is tracked. This is a whole-file check, not scoped to one
    step, since a stale claim anywhere would mislead a future reader."""
    assert "NEXT_CI_PURPOSE=NOTICE_BOOTSTRAP:" not in workflow_text
    assert "EXPECTED and INTENDED to fail" not in workflow_text
    assert "FAIL_UNTIL_GENERATED_NOTICE_IS_COMMITTED" not in workflow_text


def test_upload_fresh_notices_artifact_runs_even_on_a_staleness_failure(workflow_yaml):
    """The notice bootstrap is over, but the artifact upload must still
    run on any future genuine staleness failure, so the freshly
    generated notice is available for diagnosis."""
    steps = workflow_yaml["jobs"]["build-and-test"]["steps"]
    step = next(s for s in steps if "Upload freshly generated THIRD_PARTY_NOTICES.txt" in s["name"])
    assert step.get("if") == "always()"


def test_cargo_license_audit_config_files_exist():
    deny_toml = Path(__file__).parent / "licenses" / "deny.toml"
    generator = Path(__file__).parent / "licenses" / "generate_third_party_notices.py"
    about_toml = Path(__file__).parent / "licenses" / "about.toml"
    about_hbs = Path(__file__).parent / "licenses" / "about.hbs"
    assert deny_toml.is_file()
    assert generator.is_file()
    assert about_toml.is_file()
    assert about_hbs.is_file()


def test_deny_toml_has_no_obsolete_0_16_plus_fields():
    """`[licenses].unlicensed`, `.deny`, `.copyleft`, `.allow-osi-fsf-free`,
    `.default`, and the top-level `.version` field were ALL REMOVED from
    cargo-deny's own [licenses] schema as of 0.16.0 (see cargo-deny's
    changelog). CARGO_DENY_VERSION (0.20.2, see the workflow's own env: block) is
    well past that removal, so retaining any of these fields would not
    silently no-op -- current cargo-deny emits a hard config error for a
    field it no longer recognizes. This test must never be weakened to
    re-permit them merely because an older draft of this config (or an
    older cargo-deny release) once used them."""
    import tomllib

    deny_toml = Path(__file__).parent / "licenses" / "deny.toml"
    data = tomllib.loads(deny_toml.read_text())
    licenses = data["licenses"]
    for obsolete_field in ("unlicensed", "deny", "copyleft", "allow-osi-fsf-free", "default", "version"):
        assert obsolete_field not in licenses, (
            f"[licenses].{obsolete_field} was removed from cargo-deny's own schema in 0.16.0 "
            f"and must not be present in a config pinned to CARGO_DENY_VERSION=0.20.2"
        )


def test_deny_toml_fails_closed_via_allow_only_default_deny_semantics():
    """Current cargo-deny denies every license NOT in `allow`/
    `exceptions` by default -- this config must rely on that real,
    current behavior (a non-empty `allow` list, no obsolete field
    reintroducing an explicit deny-list), not reimplement it."""
    import tomllib

    deny_toml = Path(__file__).parent / "licenses" / "deny.toml"
    data = tomllib.loads(deny_toml.read_text())
    assert len(data["licenses"]["allow"]) > 0


def test_deny_toml_allowlist_has_no_copyleft():
    import tomllib

    deny_toml = Path(__file__).parent / "licenses" / "deny.toml"
    data = tomllib.loads(deny_toml.read_text())
    for license_id in data["licenses"]["allow"]:
        assert not any(bad in license_id for bad in ("GPL", "AGPL", "LGPL"))


def test_deny_toml_exceptions_are_never_wildcards():
    import tomllib

    deny_toml = Path(__file__).parent / "licenses" / "deny.toml"
    data = tomllib.loads(deny_toml.read_text())
    exceptions = data["licenses"]["exceptions"]
    assert len(exceptions) > 0
    for exc in exceptions:
        assert exc.get("crate"), "every exception must name one specific crate, never a wildcard"
        assert len(exc.get("allow", [])) > 0
        for allowed in exc["allow"]:
            assert not any(bad in allowed for bad in ("GPL", "AGPL", "LGPL")), (
                f"exception for {exc['crate']!r} must never allow a copyleft license: {allowed!r}"
            )


_FOUR_RELEASE_TARGET_TRIPLES = {
    "x86_64-unknown-linux-gnu",  # linux_x86_64
    "x86_64-pc-windows-msvc",  # windows_x86_64
    "x86_64-apple-darwin",  # macos_x86_64
    "aarch64-apple-darwin",  # macos_arm64
}


def test_about_toml_targets_are_explicit_and_exactly_the_four_release_targets():
    """Proves (does not merely assert) that about.toml's own `targets` list is
    both EXPLICIT (present, not omitted/relying on a default) and
    exactly the four real triples this workflow's own matrix natively
    builds for -- no unsupported/extra architecture, never assumed
    equivalent to a single host's own build."""
    import tomllib

    about_toml = Path(__file__).parent / "licenses" / "about.toml"
    data = tomllib.loads(about_toml.read_text())
    assert "targets" in data
    assert set(data["targets"]) == _FOUR_RELEASE_TARGET_TRIPLES


def test_cargo_deny_and_about_target_scopes_are_identical():
    """The license POLICY gate (cargo-deny) and the NOTICE generation gate
    (cargo-about) must evaluate a provably identical release
    dependency universe -- never two independently drifting scopes.
    Both configs' own `targets` lists (deny.toml's [graph].targets,
    about.toml's top-level targets) must be exactly the same four real
    release triples, same set, mechanically compared here rather than
    assumed equal."""
    import tomllib

    deny_toml = Path(__file__).parent / "licenses" / "deny.toml"
    about_toml = Path(__file__).parent / "licenses" / "about.toml"
    deny_data = tomllib.loads(deny_toml.read_text())
    about_data = tomllib.loads(about_toml.read_text())
    assert "targets" in deny_data["graph"]
    deny_targets = set(deny_data["graph"]["targets"])
    about_targets = set(about_data["targets"])
    assert deny_targets == _FOUR_RELEASE_TARGET_TRIPLES
    assert deny_targets == about_targets


def test_about_toml_ignores_first_party_unpublished_root_via_private_config():
    """sdk/THIRD_PARTY_NOTICES.txt is a THIRD-PARTY notice artifact --
    dcap_runtime itself (first-party, publish = false) must never appear
    in it. In cargo-about, `private.ignore = true` achieves exactly this
    without affecting any other (real third-party) crate's own
    resolution -- see about.toml's own comment for details."""
    import tomllib

    about_toml = Path(__file__).parent / "licenses" / "about.toml"
    data = tomllib.loads(about_toml.read_text())
    assert data["private"]["ignore"] is True


def test_about_toml_does_not_reduce_third_party_dependency_coverage_to_achieve_first_party_exclusion():
    """`private.ignore` must be the ONLY mechanism used to exclude the
    first-party root -- `ignore-transitive-dependencies` must remain
    false, never repurposed as a blunter way to hide the root crate at
    the cost of also hiding real third-party dependencies."""
    import tomllib

    about_toml = Path(__file__).parent / "licenses" / "about.toml"
    data = tomllib.loads(about_toml.read_text())
    assert data["ignore-transitive-dependencies"] is False
    assert data["ignore-build-dependencies"] is False


def test_deny_toml_has_no_first_party_private_ignore_without_proven_need():
    """Do not hide a first-party license defect from cargo-deny by
    ignoring the crate -- fix the real metadata instead
    (see test_dcap_runtime_cargo_toml_package_metadata_is_correct in
    test_license_metadata.py) and let cargo-deny validate the real,
    now-present Apache-2.0 expression like any other resolved crate.
    No [licenses.private] table should exist in deny.toml at all."""
    import tomllib

    deny_toml = Path(__file__).parent / "licenses" / "deny.toml"
    data = tomllib.loads(deny_toml.read_text())
    assert "private" not in data["licenses"]


def test_about_toml_mirrors_deny_toml_global_allowlist():
    """Both real tools must enforce the same policy -- not two
    independently-drifting standards."""
    import tomllib

    deny_toml = Path(__file__).parent / "licenses" / "deny.toml"
    about_toml = Path(__file__).parent / "licenses" / "about.toml"
    deny_data = tomllib.loads(deny_toml.read_text())
    about_data = tomllib.loads(about_toml.read_text())
    assert set(deny_data["licenses"]["allow"]) == set(about_data["accepted"])


def test_about_toml_has_no_threshold_field():
    """`threshold` is a cargo-about CLI flag (`--threshold`), not a valid
    about.toml config field. A `threshold` key here would be
    silently ignored at best and should never be added back on the
    assumption it configures anything."""
    import tomllib

    about_toml = Path(__file__).parent / "licenses" / "about.toml"
    data = tomllib.loads(about_toml.read_text())
    assert "threshold" not in data


def test_about_hbs_has_no_literal_handlebars_delimiters_outside_its_own_comment_block():
    """Writing this tool's own tag delimiters in prose inside an HTML
    comment does NOT
    hide them from Handlebars -- it scans the raw template text for its
    own delimiters regardless of HTML comment markers, so such prose
    would be parsed as a real (and likely unmatched/broken) tag. Only
    content INSIDE a genuine Handlebars long-form comment block is
    safe; this test greps the file with that one block stripped out."""
    about_hbs = Path(__file__).parent / "licenses" / "about.hbs"
    text = about_hbs.read_text()
    assert text.count("{{!--") == 1 and text.count("--}}") == 1, (
        "expected exactly one real Handlebars long-form comment block"
    )
    comment_end = text.index("--}}") + len("--}}")
    live_template = text[comment_end:]
    assert "<!--" not in live_template and "-->" not in live_template


def test_about_hbs_uses_only_the_real_confirmed_field_model():
    """Every Handlebars field/helper referenced must be one of the
    exact, real fields cargo-about's own `generate` command supplies
    (as used by cargo-about's own about.hbs and resources/default.hbs)
    -- never an invented field name. Scanned only over the LIVE template,
    i.e. with this file's own leading Handlebars comment block
    stripped out first (that block's own prose, deliberately, spells
    out zero real tag delimiters at all -- see the test above -- so
    stripping it is purely to avoid this test second-guessing prose,
    not to hide anything from it)."""
    about_hbs = Path(__file__).parent / "licenses" / "about.hbs"
    text = about_hbs.read_text()
    comment_end = text.index("--}}") + len("--}}")
    live_template = text[comment_end:]
    real_fields = {"overview", "licenses", "id", "name", "count", "used_by", "crate.name", "crate.version", "text", "each"}
    import re

    referenced = set(re.findall(r"\{\{#?/?(?:each\s+)?([a-zA-Z0-9_.]+)\}\}", live_template))
    referenced |= set(re.findall(r"\{\{([a-zA-Z0-9_.]+)\}\}", live_template))
    unknown = {f for f in referenced if f.split(".")[0] not in real_fields and f not in real_fields}
    assert not unknown, f"about.hbs references field(s) not in cargo-about's real confirmed model: {unknown}"


def test_r_efi_optional_copyleft_alternative_documented_but_not_explicitly_accepted():
    """r-efi's real crates.io expression ("MIT OR Apache-2.0 OR
    LGPL-2.1-or-later") must never be described as if no GPL/AGPL/LGPL
    term appears anywhere in the dependency data -- both real tool
    configs must still document the real, specific reasoning for this
    exact crate (its permissive alternative is the one used). But policy
    must not grant broader permission than necessary: since the global
    `accepted`/`allow` lists already contain both MIT and Apache-2.0, no
    per-crate override is needed at all, and none may explicitly accept
    LGPL-2.1-or-later for this crate."""
    import tomllib

    deny_toml = Path(__file__).parent / "licenses" / "deny.toml"
    about_toml = Path(__file__).parent / "licenses" / "about.toml"
    deny_text = deny_toml.read_text()
    about_text = about_toml.read_text()

    # Still documented in prose in both files -- real registry data is
    # never hidden or rewritten.
    assert "r-efi" in deny_text
    assert "LGPL-2.1-or-later" in deny_text
    assert "r-efi" in about_text
    assert "LGPL-2.1-or-later" in about_text

    # But no longer explicitly GRANTED by either tool's real policy
    # structure -- no deny.toml exception entry, no about.toml
    # per-crate override/table for r-efi at all.
    deny_data = tomllib.loads(deny_text)
    assert not any(exc.get("crate") == "r-efi" for exc in deny_data["licenses"]["exceptions"])
    about_data = tomllib.loads(about_text)
    assert "r-efi" not in about_data

    # The real permissive alternative r-efi's expression offers (MIT,
    # Apache-2.0) is the thing actually relied on -- both already in
    # the global lists both tools share.
    assert "MIT" in deny_data["licenses"]["allow"]
    assert "Apache-2.0" in deny_data["licenses"]["allow"]
    assert "MIT" in about_data["accepted"]
    assert "Apache-2.0" in about_data["accepted"]


# ---------------------------------------------------------------------
# .gitattributes: exact-path rules only. Checked both by parsing the
# file and with the real `git check-attr`.
# ---------------------------------------------------------------------


def _parse_gitattributes_rules() -> list[tuple[str, list[str]]]:
    """Parses .gitattributes into (pattern, [attr, attr, ...]) pairs,
    skipping blank lines and comments -- a small, real parse of the
    file's own actual syntax, not a substring search."""
    rules = []
    for line in GITATTRIBUTES_PATH.read_text().splitlines():
        stripped = line.strip()
        if not stripped or stripped.startswith("#"):
            continue
        parts = stripped.split()
        rules.append((parts[0], parts[1:]))
    return rules


def test_gitattributes_file_exists():
    assert GITATTRIBUTES_PATH.is_file()


def test_gitattributes_has_exactly_one_rule_for_the_notice_path():
    rules = _parse_gitattributes_rules()
    matching = [r for r in rules if r[0] == "sdk/THIRD_PARTY_NOTICES.txt"]
    assert len(matching) == 1
    _, attrs = matching[0]
    assert set(attrs) == {"text", "eol=lf", "-whitespace"}


def test_gitattributes_has_no_wildcard_or_broad_pattern():
    """No wildcard rules affecting source code, no global
    whitespace-check disable. Every
    pattern in this file must be an exact, non-glob path -- never
    "*", a directory-wide "**", or an extension glob like "*.py"."""
    rules = _parse_gitattributes_rules()
    expected = {
        "sdk/THIRD_PARTY_NOTICES.txt": {"text", "eol=lf", "-whitespace"},
        "sdk/NATIVE_LIBRARY_NOTICES.txt": {"text", "eol=lf", "-whitespace"},
        "sdk/confidential/providers/backend_01/nvat_runtime/patches/0001-enclave42-bounded-http-and-caches.patch": {"-whitespace"},
        "sdk/enclave42/tests/fixtures/security_receipt_golden_vectors.json": {"text", "eol=lf"},
        "sdk/confidential/providers/backend_01/nvat_runtime/regorus/Cargo.lock": {"text", "eol=lf"},
    }
    assert len(rules) == len(expected)
    assert {pattern for pattern, _ in rules} == set(expected)
    for pattern, attrs in rules:
        assert not any(c in pattern for c in "*?[")
        assert set(attrs) == expected[pattern]


def test_git_check_attr_confirms_real_interpretation_for_the_notice_path():
    """Mechanical proof via the REAL `git check-attr` command (not a
    text-only parse) that Git itself resolves these exact three
    semantics for this exact path."""
    import subprocess

    result = subprocess.run(
        ["git", "check-attr", "text", "eol", "whitespace", "--", "sdk/THIRD_PARTY_NOTICES.txt"],
        cwd=REPO_ROOT,
        capture_output=True,
        text=True,
        timeout=30,
    )
    assert result.returncode == 0
    lines = {line.strip() for line in result.stdout.splitlines()}
    assert "sdk/THIRD_PARTY_NOTICES.txt: text: set" in lines
    assert "sdk/THIRD_PARTY_NOTICES.txt: eol: lf" in lines
    assert "sdk/THIRD_PARTY_NOTICES.txt: whitespace: unset" in lines


def test_git_check_attr_confirms_no_other_file_is_affected():
    """Real `git check-attr`, not merely the pattern-scope test above,
    against representative OTHER tracked files (a compliance test
    file and the dcap_runtime Cargo.toml) -- none may inherit any of
    these three attributes."""
    import subprocess

    other_paths = [
        "sdk/ci/licenses/generate_third_party_notices.py",
        "sdk/confidential/providers/backend_01/dcap_runtime/Cargo.toml",
    ]
    result = subprocess.run(
        ["git", "check-attr", "text", "eol", "whitespace", "--", *other_paths],
        cwd=REPO_ROOT,
        capture_output=True,
        text=True,
        timeout=30,
    )
    assert result.returncode == 0
    for path in other_paths:
        for attr in ("text", "eol", "whitespace"):
            assert f"{path}: {attr}: unspecified" in result.stdout


def test_windows_notice_diff_false_failure_is_prevented_on_both_sides(workflow_text):
    """Proves BOTH halves of the cross-platform equality the reproducibility
    diff depends on:
      FRESH side:   cargo-about output -> normalize_third_party_notice.py -> LF
      TRACKED side: git checkout -> .gitattributes (eol=lf) -> LF
    A Windows runner's own checkout of the TRACKED file would
    otherwise materialize CRLF (Git's own default checkout behavior
    for a file with no `eol` attribute, under a typical
    `core.autocrlf`-aware Windows config) while the FRESH side is
    always explicitly normalized to LF regardless of host OS --
    without the TRACKED-side fix this gate could still fail by
    construction on Windows alone, for a reason having nothing to do
    with real content drift. Deliberately does NOT normalize any
    OTHER file -- only this one path, on either side."""
    import subprocess

    # FRESH side: the workflow's own step really does invoke the
    # normalizer, strictly before the diff (already proven in detail
    # by test_cargo_license_audit_normalizes_eol_before_diff_and_before_upload;
    # re-checked here as part of this single combined contract).
    block = _step_block(workflow_text, _CARGO_LICENSE_AUDIT_STEP, length=3200)
    assert "normalize_third_party_notice.py" in block
    fresh_normalized = "normalize_third_party_notice.py" in block

    # TRACKED side: git itself resolves eol=lf for this exact path.
    result = subprocess.run(
        ["git", "check-attr", "eol", "--", "sdk/THIRD_PARTY_NOTICES.txt"],
        cwd=REPO_ROOT,
        capture_output=True,
        text=True,
        timeout=30,
    )
    tracked_normalized = "sdk/THIRD_PARTY_NOTICES.txt: eol: lf" in result.stdout

    assert fresh_normalized, "FRESH_NOTICE_EOL_CANONICALIZED must be YES"
    assert tracked_normalized, "TRACKED_NOTICE_EOL_CANONICALIZED must be YES"


def test_git_diff_check_really_exits_zero_not_relabeled():
    """The real `git diff --check` exit code must be 0."""
    import subprocess

    result = subprocess.run(["git", "diff", "--check"], cwd=REPO_ROOT, capture_output=True, text=True, timeout=30)
    assert result.returncode == 0, f"git diff --check must exit 0, got {result.returncode}:\n{result.stdout}"


# ---------------------------------------------------------------------
# WINDOWS_NVATTEST_FROM_PINNED_SOURCE: nvattest.exe is compiled in CI
# from pinned inputs, fingerprinted, sealed, and checked in the final
# and installed wheel.
# ---------------------------------------------------------------------
_WINDOWS_NVAT_BUILD_STEPS = (
    "Fetch pinned NVIDIA attestation-sdk + vcpkg sources (Windows nvattest)",
    "Apply pinned Enclave42 patches to the NVIDIA source (Windows nvattest)",
    "Compile nvattest.exe, static /MT (Windows nvattest)",
    "Fingerprint + seal nvattest.exe (WINDOWS_FINALIZE, Windows nvattest)",
)
_WINDOWS_NVAT_INSTALLED_STEP = "Installed nvattest.exe materializes + runs (Windows nvattest)"


def _step_index(steps, name):
    matches = [i for i, step in enumerate(steps) if step["name"] == name]
    assert len(matches) == 1, f"expected exactly one step named {name!r}, found {len(matches)}"
    return matches[0]


def test_windows_nvattest_is_built_sealed_before_the_wheel_in_order(workflow_yaml):
    steps = workflow_yaml["jobs"]["build-and-test"]["steps"]
    positions = [_step_index(steps, name) for name in _WINDOWS_NVAT_BUILD_STEPS]
    assert positions == sorted(positions)
    assert positions[-1] < _step_index(steps, "Build the enclave42 wheel")
    assert positions[0] > _step_index(steps, "Install Python build tooling (pinned)")


def test_windows_nvattest_steps_run_on_windows_only_and_use_no_action(workflow_yaml):
    steps = workflow_yaml["jobs"]["build-and-test"]["steps"]
    for name in (*_WINDOWS_NVAT_BUILD_STEPS, _WINDOWS_NVAT_INSTALLED_STEP):
        step = steps[_step_index(steps, name)]
        assert step.get("if") == "runner.os == 'Windows'", name
        assert "uses" not in step, f"{name!r}: inputs are pinned in the repository, no extra action"


def test_windows_nvattest_inputs_come_from_repository_pins(workflow_yaml):
    steps = workflow_yaml["jobs"]["build-and-test"]["steps"]
    fetch, apply_, compile_, seal = (steps[_step_index(steps, n)] for n in _WINDOWS_NVAT_BUILD_STEPS)
    assert "windows_nvattest_source.py pins" in fetch["run"]
    assert 'test "$(git -C "$dest" rev-parse HEAD)" = "$commit"' in fetch["run"]
    assert "core.autocrlf false" in fetch["run"]
    assert "--depth 1" in fetch["run"]
    assert "ci/windows_nvattest_source.py apply" in apply_["run"]
    assert compile_["shell"] == "cmd"
    assert "nvat_runtime\\windows\\build-nvattest.cmd" in compile_["run"]
    assert "ci/windows_nvattest_finalize.py" in seal["run"]
    for step in (fetch, apply_, compile_, seal):
        assert "RUNNER_TEMP" in step["run"], f"{step['name']!r} must keep clones/builds out of the workspace"


def test_final_wheel_inspection_checks_the_sealed_nvattest_hash(workflow_yaml):
    steps = workflow_yaml["jobs"]["build-and-test"]["steps"]
    block = steps[_step_index(steps, "Inspect the built wheel contents")]["run"]
    assert "WINDOWS_NVATTEST_IN_WHEEL" in block
    assert 'z.read(nvat_dir + "nvattest.exe")' in block
    assert "bundles the windows_x86_64 nvattest runtime" in block


def test_installed_windows_nvattest_step_follows_runtime_discovery(workflow_yaml):
    steps = workflow_yaml["jobs"]["build-and-test"]["steps"]
    position = _step_index(steps, _WINDOWS_NVAT_INSTALLED_STEP)
    discovery = next(i for i, s in enumerate(steps) if s["name"].startswith(_RUNTIME_DISCOVERY_STEP))
    assert position == discovery + 1
    run = steps[position]["run"]
    assert "materialized_nvattest()" in run
    assert "get_nvattest_version()" in run
    assert "unset PYTHONPATH" in run and "cd outside-repo" in run


# ---------------------------------------------------------------------
# MACOS_NVATTEST_FROM_PINNED_SOURCE: on macos_arm64 and macos_x86_64,
# nvattest is compiled in CI from the same pinned inputs as Windows,
# fingerprinted, sealed, and checked in the final and installed wheel.
# ---------------------------------------------------------------------
_MACOS_NVAT_BUILD_STEPS = (
    "Fetch pinned NVIDIA attestation-sdk + vcpkg sources (macOS nvattest)",
    "Apply pinned Enclave42 patches to the NVIDIA source (macOS nvattest)",
    "Compile nvattest, static, ad-hoc signed (macOS nvattest)",
    "Fingerprint + seal nvattest (MACOS_FINALIZE, macOS nvattest)",
)
_MACOS_NVAT_INSTALLED_STEP = "Installed nvattest materializes + runs (macOS nvattest)"


def test_macos_nvattest_is_built_sealed_before_the_wheel_in_order(workflow_yaml):
    steps = workflow_yaml["jobs"]["build-and-test"]["steps"]
    positions = [_step_index(steps, name) for name in _MACOS_NVAT_BUILD_STEPS]
    assert positions == sorted(positions)
    assert positions[-1] < _step_index(steps, "Build the enclave42 wheel")
    assert positions[0] > _step_index(steps, "Install Python build tooling (pinned)")


def test_macos_nvattest_steps_run_on_macos_only_and_use_no_action(workflow_yaml):
    steps = workflow_yaml["jobs"]["build-and-test"]["steps"]
    for name in (*_MACOS_NVAT_BUILD_STEPS, _MACOS_NVAT_INSTALLED_STEP):
        step = steps[_step_index(steps, name)]
        assert step.get("if") == "runner.os == 'macOS'", name
        assert "uses" not in step, f"{name!r}: inputs are pinned in the repository, no extra action"


def test_macos_nvattest_uses_the_same_pinned_inputs_as_windows(workflow_yaml):
    steps = workflow_yaml["jobs"]["build-and-test"]["steps"]
    fetch, apply_, compile_, seal = (steps[_step_index(steps, n)] for n in _MACOS_NVAT_BUILD_STEPS)
    assert "windows_nvattest_source.py pins" in fetch["run"]
    assert 'test "$(git -C "$dest" rev-parse HEAD)" = "$commit"' in fetch["run"]
    assert "core.autocrlf false" in fetch["run"]
    assert "--depth 1" in fetch["run"]
    assert "ci/windows_nvattest_source.py apply" in apply_["run"]
    assert "nvat_runtime/macos/build-nvattest.sh" in compile_["run"]
    assert "${{ matrix.target }}" in compile_["run"]
    assert "ci/macos_nvattest_finalize.py" in seal["run"]
    assert "${{ matrix.target }}" in seal["run"]
    for step in (fetch, apply_, compile_, seal):
        assert "RUNNER_TEMP" in step["run"], f"{step['name']!r} must keep clones/builds out of the workspace"


def test_macos_pre_repair_gate_binds_nvattest_architecture(workflow_yaml):
    steps = workflow_yaml["jobs"]["build-and-test"]["steps"]
    gate = next(s for s in steps if "MACOS_PRE_REPAIR_ARCH_BINDING_GATE" in s["name"])
    assert gate["if"] == "runner.os == 'macOS'"
    assert "MACOS_NVATTEST_ARCH_BINDING" in gate["run"]
    assert 'lipo -archs "$NVAT"' in gate["run"]
    # The gate reads the raw wheel, so it runs after the build and before repair.
    assert _step_index(steps, "Build the enclave42 wheel") < _step_index(steps, gate["name"])


def test_final_wheel_inspection_checks_the_sealed_macos_nvattest_hash(workflow_yaml):
    steps = workflow_yaml["jobs"]["build-and-test"]["steps"]
    block = steps[_step_index(steps, "Inspect the built wheel contents")]["run"]
    assert "MACOS_NVATTEST_IN_WHEEL" in block
    assert 'z.read(mac_dir + "nvattest")' in block
    assert "# MACOS_FINALIZE" in block
    assert "nvattest runtime" in block


def test_installed_macos_nvattest_step_follows_the_windows_one(workflow_yaml):
    steps = workflow_yaml["jobs"]["build-and-test"]["steps"]
    position = _step_index(steps, _MACOS_NVAT_INSTALLED_STEP)
    discovery = next(i for i, s in enumerate(steps) if s["name"].startswith(_RUNTIME_DISCOVERY_STEP))
    assert position == discovery + 2
    assert _step_index(steps, _WINDOWS_NVAT_INSTALLED_STEP) == discovery + 1
    run = steps[position]["run"]
    assert "materialized_nvattest()" in run
    assert "get_nvattest_version()" in run
    assert "codesign" in run and "--strict" in run
    assert "(Darwin/" in run
    assert "unset PYTHONPATH" in run and "cd outside-repo" in run


def test_linux_build_regenerates_and_diffs_the_native_library_notices(workflow_yaml):
    steps = workflow_yaml["jobs"]["build-and-test"]["steps"]
    names = [step["name"] for step in steps]
    gate = names.index("Native library notices must match this build (Linux nvattest)")
    assert steps[gate]["if"] == "runner.os == 'Linux'"
    run = steps[gate]["run"]
    assert "ci/licenses/generate_native_library_notices.py" in run
    assert "diff -u NATIVE_LIBRARY_NOTICES.txt" in run
    assert names.index("Fingerprint + seal nvattest (LINUX_FINALIZE, Linux nvattest)") < gate
    assert gate < names.index("Build the enclave42 wheel")
