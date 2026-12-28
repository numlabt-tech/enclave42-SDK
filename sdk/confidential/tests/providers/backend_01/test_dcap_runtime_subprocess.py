"""Tests for the dcap_runtime subprocess
wrapper's own contract (malformed JSON, non-zero exit, timeout -> all
UNVERIFIED). Uses REAL, genuine subprocess execution against small,
controllable executables (system binaries or freshly-written test-local
scripts) -- never a real network call, and never requires the compiled
Rust dcap_runtime binary to exist in this environment (binary_path is
always overridden).

PLATFORM NOTE: the test-local fake "binaries" this file writes as
`#!/bin/sh` scripts are not valid native executables on Windows
(WinError 193: "%1 is not a valid Win32 application"); Windows has no
POSIX shell to interpret a shebang for a plain subprocess.run([path, ...])
call. run_dcap_runtime()'s `binary_path` test seam takes a single argv[0]
executable path with no room for an interpreter + script invocation (its
fixed argv is `[binary, "--quote-file", ..., "--now-secs", ...]`), so
these tests cannot run a real child process portably without distorting
that contract. They are therefore explicitly POSIX-only
(`@pytest.mark.skipif(os.name != "posix", ...)`, each with a precise
reason). Every one of them has a mocked, fully portable sibling that
proves the same behavioral contract via subprocess.run substitution, so
no coverage is lost on Windows/macOS: only the "this also works against
a genuinely separate real process" half of the proof is POSIX-only.
"""

from __future__ import annotations

import os
import stat
import subprocess
import types

import pytest

from confidential.providers.backend_01 import dcap_runtime_subprocess as sub


def _write_script(tmp_path, name: str, contents: str):
    path = tmp_path / name
    path.write_text(contents)
    path.chmod(path.stat().st_mode | stat.S_IEXEC | stat.S_IXGRP | stat.S_IXOTH)
    return str(path)


def test_binary_not_found_is_honestly_unavailable():
    result = sub.run_dcap_runtime(b"quote", 1700000000, binary_path="/definitely/not/a/real/path/dcap_runtime")
    assert result.verified is False
    assert result.unavailable_reason is not None


@pytest.mark.skipif(
    os.name != "posix",
    reason="requires a real POSIX #!/bin/sh executable as the fake dcap_runtime "
    "binary -- Windows cannot execute a Unix shebang script directly (WinError "
    "193); see test_malformed_json_output_is_not_verified_mocked for the "
    "portable equivalent proving the same behavioral contract everywhere",
)
def test_n_malformed_json_output_is_not_verified(tmp_path):
    # Prints non-JSON text to stdout and exits 0 -- proves malformed
    # output alone (even with a "successful" exit code) never verifies.
    script = _write_script(tmp_path, "not_json.sh", "#!/bin/sh\necho 'this is not json'\nexit 0\n")
    result = sub.run_dcap_runtime(b"quote", 1700000000, binary_path=script)
    assert result.verified is False
    assert result.unavailable_reason is not None


def test_malformed_json_output_is_not_verified_mocked(monkeypatch):
    """Portable equivalent of test_n_malformed_json_output_is_not_verified
    -- same behavioral contract, no real executable required."""

    def fake_run(argv, capture_output, timeout, check, shell, env):  # noqa: ARG001
        class FakeResult:
            returncode = 0
            stdout = b"this is not json"
            stderr = b""

        return FakeResult()

    import confidential.providers.backend_01.dcap_runtime_subprocess as sub_module

    monkeypatch.setattr(sub_module.subprocess, "run", fake_run)
    result = sub.run_dcap_runtime(b"quote", 1700000000, binary_path="/fake/binary")
    assert result.verified is False
    assert result.unavailable_reason is not None


@pytest.mark.skipif(
    os.name != "posix",
    reason="requires a real POSIX #!/bin/sh executable as the fake dcap_runtime "
    "binary -- Windows cannot execute a Unix shebang script directly (WinError "
    "193); see test_empty_output_is_not_verified_mocked for the portable "
    "equivalent proving the same behavioral contract everywhere",
)
def test_n_empty_output_is_not_verified(tmp_path):
    script = _write_script(tmp_path, "empty.sh", "#!/bin/sh\nexit 0\n")
    result = sub.run_dcap_runtime(b"quote", 1700000000, binary_path=script)
    assert result.verified is False
    assert result.unavailable_reason is not None


def test_empty_output_is_not_verified_mocked(monkeypatch):
    """Portable equivalent of test_n_empty_output_is_not_verified -- same
    behavioral contract, no real executable required."""

    def fake_run(argv, capture_output, timeout, check, shell, env):  # noqa: ARG001
        class FakeResult:
            returncode = 0
            stdout = b""
            stderr = b""

        return FakeResult()

    import confidential.providers.backend_01.dcap_runtime_subprocess as sub_module

    monkeypatch.setattr(sub_module.subprocess, "run", fake_run)
    result = sub.run_dcap_runtime(b"quote", 1700000000, binary_path="/fake/binary")
    assert result.verified is False
    assert result.unavailable_reason is not None


@pytest.mark.skipif(
    os.name != "posix",
    reason="requires a real POSIX #!/bin/sh executable as the fake dcap_runtime "
    "binary -- Windows cannot execute a Unix shebang script directly (WinError "
    "193); see test_nonzero_exit_with_wellformed_false_json_is_not_verified_mocked "
    "for the portable equivalent proving the same behavioral contract everywhere",
)
def test_o_nonzero_exit_is_not_verified_even_with_wellformed_json(tmp_path):
    # A well-formed, verified:false JSON body with a non-zero exit code
    # -- both signals agree here, must not verify.
    script = _write_script(
        tmp_path,
        "nonzero.sh",
        '#!/bin/sh\necho \'{"verified": false, "reason_code": "VERIFICATION_FAILED", "collateral_source": "primary"}\'\nexit 1\n',
    )
    result = sub.run_dcap_runtime(b"quote", 1700000000, binary_path=script)
    assert result.verified is False


def test_nonzero_exit_with_wellformed_false_json_is_not_verified_mocked(monkeypatch):
    """Portable equivalent of
    test_o_nonzero_exit_is_not_verified_even_with_wellformed_json -- same
    behavioral contract, no real executable required."""

    def fake_run(argv, capture_output, timeout, check, shell, env):  # noqa: ARG001
        class FakeResult:
            returncode = 1
            stdout = b'{"verified": false, "reason_code": "VERIFICATION_FAILED", "collateral_source": "primary"}'
            stderr = b""

        return FakeResult()

    import confidential.providers.backend_01.dcap_runtime_subprocess as sub_module

    monkeypatch.setattr(sub_module.subprocess, "run", fake_run)
    result = sub.run_dcap_runtime(b"quote", 1700000000, binary_path="/fake/binary")
    assert result.verified is False


def test_o_contradictory_verified_true_json_but_nonzero_exit_is_not_verified(monkeypatch):
    """Load-bearing: a hypothetical buggy/compromised helper build that
    prints verified:true but exits non-zero must NOT be trusted -- the
    wrapper corroborates BOTH signals (same 'trust neither alone'
    discipline as gpu_verifier.py's NvattestCliBackend), never the JSON
    body in isolation. Already fully portable: no real executable
    involved anywhere, subprocess.run itself is substituted."""

    def fake_run(argv, capture_output, timeout, check, shell, env):  # noqa: ARG001
        class FakeResult:
            returncode = 1
            stdout = b'{"verified": true, "status": "UpToDate", "reason_code": "OK", "collateral_source": "primary"}'
            stderr = b""

        return FakeResult()

    import confidential.providers.backend_01.dcap_runtime_subprocess as sub_module

    monkeypatch.setattr(sub_module.subprocess, "run", fake_run)
    result = sub.run_dcap_runtime(b"quote", 1700000000, binary_path="/fake/binary")
    assert result.verified is False, "verified:true in JSON must never override a non-zero exit code"


@pytest.mark.skipif(
    os.name != "posix",
    reason="requires a real POSIX #!/bin/sh executable that genuinely sleeps -- "
    "run_dcap_runtime()'s binary_path contract is a single argv[0] executable "
    "path with no room to substitute an interpreter + script invocation, so a "
    "real-process timeout cannot be reproduced portably without distorting the "
    "product's own argv contract; see test_timeout_is_not_verified_mocked for "
    "the portable equivalent proving the same behavioral contract everywhere "
    "(this one additionally proves a REAL child process is actually bounded, "
    "which the mock cannot)",
)
def test_o_genuine_timeout_via_sleeping_script(tmp_path):
    script = _write_script(tmp_path, "slow.sh", "#!/bin/sh\nsleep 5\necho '{}'\n")
    result = sub.run_dcap_runtime(b"quote", 1700000000, timeout_seconds=1, binary_path=script)
    assert result.verified is False
    assert result.unavailable_reason is not None
    assert "timed out" in result.unavailable_reason.lower() or "timeout" in result.unavailable_reason.lower()


def test_timeout_is_not_verified_mocked(monkeypatch):
    """Portable equivalent of test_o_genuine_timeout_via_sleeping_script --
    proves _invoke_dcap_runtime_binary()'s own subprocess.TimeoutExpired
    handling translates to UNVERIFIED, without needing a genuinely slow
    real process. Does NOT prove the real OS-level timeout enforcement
    itself (the POSIX-only sibling above is what proves that, on the
    three real targets -- Linux, macOS x86_64, macOS arm64 -- where it
    can run) -- it proves this module's own exception-to-outcome
    translation, which is platform-neutral logic."""

    def fake_run(argv, capture_output, timeout, check, shell, env):  # noqa: ARG001
        raise subprocess.TimeoutExpired(cmd=argv, timeout=timeout)

    import confidential.providers.backend_01.dcap_runtime_subprocess as sub_module

    monkeypatch.setattr(sub_module.subprocess, "run", fake_run)
    result = sub.run_dcap_runtime(b"quote", 1700000000, timeout_seconds=1, binary_path="/fake/binary")
    assert result.verified is False
    assert result.unavailable_reason is not None
    assert "timed out" in result.unavailable_reason.lower() or "timeout" in result.unavailable_reason.lower()


@pytest.mark.skipif(
    os.name != "posix",
    reason="requires a real POSIX #!/bin/sh executable as the fake dcap_runtime "
    "binary -- Windows cannot execute a Unix shebang script directly (WinError "
    "193); see test_wellformed_success_is_verified_mocked for the portable "
    "equivalent proving the same behavioral contract everywhere",
)
def test_well_formed_success_is_verified(tmp_path):
    script = _write_script(
        tmp_path,
        "success.sh",
        '#!/bin/sh\necho \'{"verified": true, "status": "UpToDate", "reason_code": "OK", "collateral_source": "fallback"}\'\nexit 0\n',
    )
    result = sub.run_dcap_runtime(b"quote", 1700000000, binary_path=script)
    assert result.verified is True
    assert result.status == "UpToDate"
    assert result.collateral_source == "fallback"


def test_wellformed_success_is_verified_mocked(monkeypatch):
    """Portable equivalent of test_well_formed_success_is_verified -- same
    behavioral contract, no real executable required."""

    def fake_run(argv, capture_output, timeout, check, shell, env):  # noqa: ARG001
        class FakeResult:
            returncode = 0
            stdout = b'{"verified": true, "status": "UpToDate", "reason_code": "OK", "collateral_source": "fallback"}'
            stderr = b""

        return FakeResult()

    import confidential.providers.backend_01.dcap_runtime_subprocess as sub_module

    monkeypatch.setattr(sub_module.subprocess, "run", fake_run)
    result = sub.run_dcap_runtime(b"quote", 1700000000, binary_path="/fake/binary")
    assert result.verified is True
    assert result.status == "UpToDate"
    assert result.collateral_source == "fallback"


def _run_with_quote_tempfile_capture(monkeypatch):
    """Shared setup for both quote-tempfile tests below: intercepts the
    argv the wrapper actually builds and inspects the quote file
    mid-flight (before the finally-block cleanup runs)."""
    observed = {}

    def fake_run(argv, capture_output, timeout, check, shell, env):  # noqa: ARG001
        quote_path = argv[argv.index("--quote-file") + 1]
        observed["path"] = quote_path
        observed["exists_during_run"] = os.path.exists(quote_path)
        observed["mode_bits"] = stat.S_IMODE(os.stat(quote_path).st_mode)
        observed["env"] = env

        class FakeResult:
            returncode = 0
            stdout = b'{"verified": true, "status": "UpToDate", "reason_code": "OK", "collateral_source": "primary"}'
            stderr = b""

        return FakeResult()

    import confidential.providers.backend_01.dcap_runtime_subprocess as sub_module

    monkeypatch.setattr(sub_module.subprocess, "run", fake_run)
    sub.run_dcap_runtime(b"secret-quote-bytes", 1700000000, binary_path="/fake/binary")
    return observed


def test_quote_bytes_written_to_a_private_tempfile_and_removed_after(monkeypatch):
    """Proves the raw quote is written to a private temp location
    (tempfile.mkstemp() -- the user's own OS-appropriate secure temp
    directory on every platform) and removed afterward, and that no
    proxy/credential environment variable is forwarded to the child
    process -- all platform-neutral properties, true on every target.
    The POSIX-specific real permission-bit value (0600) is asserted
    separately below, only where that is the actual security
    primitive (see test_quote_tempfile_mode_is_0600_on_posix)."""
    observed = _run_with_quote_tempfile_capture(monkeypatch)

    assert observed["exists_during_run"] is True
    assert not os.path.exists(observed["path"]), "quote temp file must be removed after the call"
    # Controlled environment: no proxy/credential env forwarded.
    for forbidden in ("HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY", "NO_PROXY"):
        assert forbidden not in observed["env"]


@pytest.mark.skipif(
    os.name != "posix",
    reason="os.chmod(path, 0o600) is a real, enforced POSIX access "
    "restriction; on Windows os.chmod() only toggles the read-only "
    "attribute bit (not an ACL), so asserting the literal POSIX mode "
    "value there would invent a requirement the product never claims to "
    "provide on that platform -- same contract distinction already "
    "documented by native_runtime_resolver.py's own "
    "_apply_private_permissions() for the materialized binary's "
    "directory/file. Windows instead relies on tempfile.mkstemp()'s own "
    "placement under the current user's per-user temp directory, which "
    "standard Windows ACLs already restrict from other users by "
    "default -- the SAME platform-neutral existence/removal/env "
    "properties are proven on every platform by "
    "test_quote_bytes_written_to_a_private_tempfile_and_removed_after "
    "above.",
)
def test_quote_tempfile_mode_is_0600_on_posix(monkeypatch):
    observed = _run_with_quote_tempfile_capture(monkeypatch)
    assert observed["mode_bits"] == 0o600


def test_argv_is_explicit_never_shell():
    """Structural guard: the actual subprocess invocation must never
    pass shell=True. Checks _invoke_dcap_runtime_binary() -- the
    function that now actually calls subprocess.run() -- not
    run_dcap_runtime() itself, which only resolves the binary path
    (via the packaged-resource resolver or an explicit test override)
    and delegates to it."""
    import inspect

    source = inspect.getsource(sub._invoke_dcap_runtime_binary)
    assert "shell=True" not in source
    assert "shell=False" in source


# The base contract differs per platform: Linux needs HOME; Windows needs
# SYSTEMROOT (Winsock: without it every PCCS / Intel PCS collateral request
# fails) and has no HOME. Both contracts are checked on every host by
# simulating sys.platform for dcap_runtime_subprocess only.
_DCAP_BASE_ENV_KEYS = {
    "linux": {"PATH", "HOME"},
    "win32": {"PATH", "SYSTEMROOT"},
}


@pytest.mark.parametrize("platform", sorted(_DCAP_BASE_ENV_KEYS))
def test_controlled_dcap_env_is_the_exact_per_platform_contract(monkeypatch, platform):
    monkeypatch.setattr(sub, "sys", types.SimpleNamespace(platform=platform))
    assert set(sub._controlled_dcap_runtime_env().keys()) == _DCAP_BASE_ENV_KEYS[platform]


@pytest.mark.parametrize("platform", sorted(_DCAP_BASE_ENV_KEYS))
def test_controlled_dcap_env_never_inherits_ambient_proxy_or_credentials(monkeypatch, platform):
    monkeypatch.setattr(sub, "sys", types.SimpleNamespace(platform=platform))
    for name in ("HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY", "NO_PROXY", "https_proxy", "ENCLAVE42_API_KEY"):
        monkeypatch.setenv(name, "hostile")
    env = sub._controlled_dcap_runtime_env()
    assert set(env.keys()) == _DCAP_BASE_ENV_KEYS[platform]
    assert "hostile" not in env.values()


def test_controlled_dcap_env_windows_forwards_systemroot(monkeypatch):
    monkeypatch.setattr(sub, "sys", types.SimpleNamespace(platform="win32"))
    monkeypatch.setenv("SYSTEMROOT", "D:\\WinRoot")
    assert sub._controlled_dcap_runtime_env()["SYSTEMROOT"] == "D:\\WinRoot"


def _run_with_stdout(monkeypatch, stdout: bytes, returncode: int = 0):
    def fake_run(argv, capture_output, timeout, check, shell, env):  # noqa: ARG001
        class FakeResult:
            pass

        r = FakeResult()
        r.returncode, r.stdout, r.stderr = returncode, stdout, b""
        return r

    monkeypatch.setattr(sub.subprocess, "run", fake_run)
    return sub.run_dcap_runtime(b"quote", 1700000000, binary_path="/fake/binary")


def test_authenticated_fields_are_parsed_when_verified(monkeypatch):
    out = _run_with_stdout(
        monkeypatch,
        b'{"verified": true, "status": "UpToDate", "reason_code": "OK", "collateral_source": "primary",'
        b' "report_data_hex": "' + b"ab" * 64 + b'", "td_attributes_hex": "0000001000000000"}',
    )
    assert out.verified is True
    assert out.report_data_hex == "ab" * 64
    assert out.td_attributes_hex == "0000001000000000"


@pytest.mark.parametrize(
    "rd, td",
    [
        ("AB" * 64, "000000A000000000"),  # uppercase: not the binary's own format
        ("ab" * 63, "00000010000000"),  # wrong lengths
        ("zz" * 64, "zzzzzzzzzzzzzzzz"),  # not hex
    ],
)
def test_malformed_authenticated_fields_are_dropped(monkeypatch, rd, td):
    body = '{"verified": true, "status": "UpToDate", "report_data_hex": "%s", "td_attributes_hex": "%s"}' % (rd, td)
    out = _run_with_stdout(monkeypatch, body.encode())
    assert out.verified is True
    assert out.report_data_hex is None
    assert out.td_attributes_hex is None


def test_authenticated_fields_are_ignored_when_not_verified(monkeypatch):
    body = '{"verified": true, "report_data_hex": "%s", "td_attributes_hex": "0000000000000000"}' % ("ab" * 64)
    out = _run_with_stdout(monkeypatch, body.encode(), returncode=1)
    assert out.verified is False
    assert out.report_data_hex is None
    assert out.td_attributes_hex is None
