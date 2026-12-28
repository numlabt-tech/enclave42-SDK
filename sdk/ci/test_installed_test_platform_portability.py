"""Mechanical regression guard for the installed-wheel test suite's
platform portability.

In a four-target CI run, every target reached the installed-package
pytest stage (real-target runtime discovery passed on all four), but
windows_x86_64/macos_x86_64/macos_arm64 then failed inside it, in
sdk/confidential/tests/providers/backend_01/test_native_runtime_resolver.py
and test_dcap_runtime_subprocess.py, for two distinct reasons:

  1. Several generic integrity/resource/materialization tests built a
     "linux_x86_64"-shaped fake package but called
     resolver.materialized_dcap_runtime(package_name=pkg) with no
     system=/machine= override -- which resolves the REAL host's own
     platform, so on a real macOS/Windows runner it looked for
     resources the fake package never built, raising
     PackagedRuntimeMissingError instead of exercising the behavior
     each test actually names.
  2. Several tests used a real #!/bin/sh script as a stand-in
     dcap_runtime "binary", genuinely executed via subprocess.run() --
     which Windows cannot do with a Unix shebang script (WinError 193:
     "%1 is not a valid Win32 application") -- and one asserted a real
     POSIX chmod 0600 mode value on a file, which real os.chmod() on
     Windows does not provide (it only toggles the read-only
     attribute).

This module checks the test source itself (via AST, so comments and
docstrings cannot satisfy it) to keep the fixes for both classes in
place.
"""

from __future__ import annotations

import ast
from pathlib import Path

SDK_ROOT = Path(__file__).resolve().parent.parent
RESOLVER_TEST_PATH = SDK_ROOT / "confidential/tests/providers/backend_01/test_native_runtime_resolver.py"
SUBPROCESS_TEST_PATH = SDK_ROOT / "confidential/tests/providers/backend_01/test_dcap_runtime_subprocess.py"


def _parse(path: Path):
    text = path.read_text()
    return text, ast.parse(text)


def _top_level_functions(tree, text):
    return {
        node.name: (node, ast.get_source_segment(text, node))
        for node in ast.walk(tree)
        if isinstance(node, ast.FunctionDef)
    }


def _decorator_sources(node, text):
    return [ast.get_source_segment(text, d) or "" for d in node.decorator_list]


_POSIX_SKIPIF = 'os.name != "posix"'


def _has_posix_skipif(node, text):
    return any(_POSIX_SKIPIF in d for d in _decorator_sources(node, text))


# ---------------------------------------------------------------------
# Class 1: generic fake-package tests must never silently depend on
# the real host matching a hardcoded "linux_x86_64" fake resource.
# ---------------------------------------------------------------------


def test_fake_package_helper_itself_does_not_hardcode_a_target():
    """fake_package()'s own _make() closure still defaults to
    platform_tag="linux_x86_64" -- that default is fine, it is the
    CALL SITES to materialized_dcap_runtime() that must make the mock
    explicit (see next test), not the fixture itself. This only guards
    the fixture hasn't grown a second, inconsistent default. Parsed via
    AST (the actual `def _make(...)` parameter default), not a raw text
    count, so prose mentioning `platform_tag="linux_x86_64"` is never
    counted."""
    text, tree = _parse(RESOLVER_TEST_PATH)
    make_defs = [n for n in ast.walk(tree) if isinstance(n, ast.FunctionDef) and n.name == "_make"]
    assert len(make_defs) == 1, "expected exactly one fake_package._make() closure"
    node = make_defs[0]
    defaults_src = [ast.get_source_segment(text, d) for d in node.args.defaults]
    assert '"linux_x86_64"' in defaults_src, f"expected _make()'s own platform_tag default to be 'linux_x86_64', got defaults={defaults_src!r}"


def test_no_materialized_dcap_runtime_call_omits_an_explicit_platform_override():
    """Every resolver.materialized_dcap_runtime(package_name=pkg, ...)
    call in this file must explicitly pass system=/machine= -- never
    rely on the resolver's own default (the real host). The single
    four-target parametrized test passes its own per-target
    system/machine variables, which also counts. Parsed via AST (real
    ast.Call nodes), not raw text, so prose describing the old bare
    `materialized_dcap_runtime(package_name=pkg)` call shape is never
    flagged as a call site."""
    text, tree = _parse(RESOLVER_TEST_PATH)
    calls = [
        node
        for node in ast.walk(tree)
        if isinstance(node, ast.Call)
        and isinstance(node.func, ast.Attribute)
        and node.func.attr == "materialized_dcap_runtime"
    ]
    assert calls, "expected to find resolver.materialized_dcap_runtime(...) call sites"
    for call in calls:
        kwarg_names = {kw.arg for kw in call.keywords}
        assert "system" in kwarg_names and "machine" in kwarg_names, (
            f"missing explicit platform override at line {call.lineno}: "
            f"{ast.get_source_segment(text, call)!r}"
        )


def test_linux_override_constant_is_used_consistently():
    text = RESOLVER_TEST_PATH.read_text()
    assert '_LINUX_SYSTEM = "Linux"' in text
    assert '_LINUX_MACHINE = "x86_64"' in text
    # Every non-parametrized call site uses the shared constants, not a
    # re-typed literal -- one source of truth for the mocked target.
    assert "system=_LINUX_SYSTEM, machine=_LINUX_MACHINE" in text


def test_binary_filename_follows_the_selected_target_in_the_four_target_matrix():
    """windows_x86_64 must pair with dcap_runtime.exe; every other
    implemented target pairs with the plain dcap_runtime filename --
    exactly native_targets.py's own canonical mapping, reproduced here
    as literal parametrize data."""
    text = RESOLVER_TEST_PATH.read_text()
    assert '("linux_x86_64", "Linux", "x86_64", "dcap_runtime")' in text
    assert '("windows_x86_64", "Windows", "AMD64", "dcap_runtime.exe")' in text
    assert '("macos_x86_64", "Darwin", "x86_64", "dcap_runtime")' in text
    assert '("macos_arm64", "Darwin", "arm64", "dcap_runtime")' in text


# ---------------------------------------------------------------------
# Class 2: no Windows run may attempt to execute a Unix shebang fake
# binary, and no unconditional POSIX permission-mode assertion may run
# on Windows. Both are closed via a precise, named posix-only skipif,
# never a blanket "skip on Windows" -- and every such skip has an
# equivalent portable/mocked sibling so coverage isn't silently lost.
# ---------------------------------------------------------------------

_RESOLVER_TESTS_REQUIRING_POSIX_SKIP = (
    "test_installed_runtime_discovery_end_to_end",  # real subprocess.run([binary_path]) + real 0o700 mode assertions
    "test_run_dcap_runtime_default_path_uses_packaged_resource",  # real #!/bin/sh executed via run_dcap_runtime()'s default path
)

_RESOLVER_MOCKED_SIBLINGS = (
    "test_installed_runtime_discovery_end_to_end_all_four_targets",  # already platform-neutral, no real execution
    "test_run_dcap_runtime_default_path_uses_packaged_resource_mocked",
)

_SUBPROCESS_TESTS_REQUIRING_POSIX_SKIP = (
    "test_n_malformed_json_output_is_not_verified",
    "test_n_empty_output_is_not_verified",
    "test_o_nonzero_exit_is_not_verified_even_with_wellformed_json",
    "test_o_genuine_timeout_via_sleeping_script",
    "test_well_formed_success_is_verified",
    "test_quote_tempfile_mode_is_0600_on_posix",
)

_SUBPROCESS_MOCKED_SIBLINGS = (
    "test_malformed_json_output_is_not_verified_mocked",
    "test_empty_output_is_not_verified_mocked",
    "test_nonzero_exit_with_wellformed_false_json_is_not_verified_mocked",
    "test_timeout_is_not_verified_mocked",
    "test_wellformed_success_is_verified_mocked",
    "test_quote_bytes_written_to_a_private_tempfile_and_removed_after",
)


def test_every_named_resolver_test_actually_carries_the_posix_skip():
    text, tree = _parse(RESOLVER_TEST_PATH)
    functions = _top_level_functions(tree, text)
    for name in _RESOLVER_TESTS_REQUIRING_POSIX_SKIP:
        assert name in functions, f"expected test {name!r} to still exist"
        node, _ = functions[name]
        assert _has_posix_skipif(node, text), f"{name} must carry @pytest.mark.skipif(os.name != 'posix', ...)"


def test_every_named_subprocess_test_actually_carries_the_posix_skip():
    text, tree = _parse(SUBPROCESS_TEST_PATH)
    functions = _top_level_functions(tree, text)
    for name in _SUBPROCESS_TESTS_REQUIRING_POSIX_SKIP:
        assert name in functions, f"expected test {name!r} to still exist"
        node, _ = functions[name]
        assert _has_posix_skipif(node, text), f"{name} must carry @pytest.mark.skipif(os.name != 'posix', ...)"


def test_every_posix_only_test_has_a_portable_mocked_sibling():
    """No coverage is silently removed: every posix-only real-
    execution test must have a corresponding always-runs mocked test
    proving the same behavioral contract, so Windows/macOS CI never
    loses coverage, only the "real separate process" half of the proof."""
    resolver_text = RESOLVER_TEST_PATH.read_text()
    subprocess_text = SUBPROCESS_TEST_PATH.read_text()
    for name in _RESOLVER_MOCKED_SIBLINGS:
        assert f"def {name}(" in resolver_text, f"expected portable sibling {name!r} to exist"
    for name in _SUBPROCESS_MOCKED_SIBLINGS:
        assert f"def {name}(" in subprocess_text, f"expected portable sibling {name!r} to exist"


def test_no_other_function_in_either_file_invents_a_new_unguarded_posix_assertion():
    """Safety net beyond the named lists above: any OTHER function that
    both (a) contains a real POSIX permission-mode literal (0o600 /
    0o700) or genuinely executes a shebang-style fake binary, and (b)
    is not one of the already-known, already-isolated SimpleNamespace-
    double tests (which can never touch a real OS primitive regardless
    of host) or a tamper test (which, by its own tested contract, never
    reaches real execution/permission-checking at all -- the integrity
    gate raises first) -- must itself carry the posix skip. Catches a
    future test quietly reintroducing this exact bug class."""
    safe_by_design_name_fragments = ("never_executes", "not_executed")

    for path in (RESOLVER_TEST_PATH, SUBPROCESS_TEST_PATH):
        text, tree = _parse(path)
        for node in ast.walk(tree):
            if not (isinstance(node, ast.FunctionDef) and node.name.startswith("test_")):
                continue
            src = ast.get_source_segment(text, node) or ""
            if any(fragment in node.name for fragment in safe_by_design_name_fragments):
                continue  # tamper tests: integrity gate raises before any real execution/permission check
            if "SimpleNamespace" in src or "fake_os" in src:
                continue  # isolated test double, cannot touch a real OS primitive
            has_real_permission_literal = "0o600" in src or "0o700" in src
            has_real_shebang_execution = "#!/bin/sh" in src or "#!/usr/bin/env" in src or "_write_script(" in src
            if has_real_permission_literal or has_real_shebang_execution:
                assert _has_posix_skipif(node, text), (
                    f"{path.name}::{node.name} touches a real POSIX-specific primitive "
                    "but carries no posix-only skip; "
                    "add @pytest.mark.skipif(os.name != 'posix', reason=...) "
                    "or prove it is genuinely safe and extend this test's exclusion list"
                )