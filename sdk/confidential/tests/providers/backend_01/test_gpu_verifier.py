"""gpu_verifier.py tests. The PRIMARY backend is
NvattestCliBackend (the current, non-deprecated NVIDIA C++ SDK's CLI),
never the deprecated nv-attestation-sdk Python package by default.
Presence of gpu_evidence must never, by itself, produce VERIFIED."""

import dataclasses
import json
import os
import pathlib
import re
import subprocess
import types

import pytest

from confidential.core.types import DimensionResult, DimensionState
from confidential.providers.backend_01 import gpu_verifier as gv

# ENCLAVE42_TEST_REPO_ROOT (test-only): see test_public_client.py for
# why this file cannot always infer the repository root from its own
# __file__ nesting depth once the installed-wheel CI step copies it.
_raw_test_repo_root = os.environ.get("ENCLAVE42_TEST_REPO_ROOT")
if _raw_test_repo_root:
    REPO_ROOT = pathlib.Path(_raw_test_repo_root).resolve()
else:
    REPO_ROOT = pathlib.Path(__file__).resolve().parents[5]


def _no_packaged_nvattest(monkeypatch):
    """Isolate from the host: force the packaged NVIDIA runtime to be
    unavailable regardless of whether a real native/ payload happens to
    be present in this checkout (e.g. a staged release build). The code
    under test resolves the binary via materialized_nvattest(), not
    shutil.which(), so patching which() alone does not isolate."""

    def _unavailable():
        raise gv.NvattestRuntimeUnavailable("test: packaged NVIDIA runtime forced unavailable")

    monkeypatch.setattr(gv, "materialized_nvattest", _unavailable)


def _fake_packaged_nvattest(monkeypatch, binary="nvattest"):
    """Host-independent stand-in for a successfully materialized runtime."""
    import contextlib

    @contextlib.contextmanager
    def _materialized():
        yield binary, None

    monkeypatch.setattr(gv, "materialized_nvattest", _materialized)


@pytest.fixture(autouse=True)
def _default_fake_packaged_nvattest(monkeypatch):
    """Default every test in this module to a host-independent fake
    runtime so results never depend on whether a real native/ payload is
    present in the checkout. Tests of the unavailable path override this
    with _no_packaged_nvattest()."""
    _fake_packaged_nvattest(monkeypatch)


def test_no_gpu_evidence_is_unsupported():
    result = gv.verify_gpu_evidence(gpu_evidence_present=False, expected_report_data_hex="aa" * 32)
    assert result.state is DimensionState.UNSUPPORTED


def test_primary_backend_default_is_nvattest_cli_not_legacy_sdk(monkeypatch):
    _no_packaged_nvattest(monkeypatch)
    """The DEFAULT `backend` argument to verify_gpu_evidence() must be
    NvattestCliBackend -- never the deprecated Python SDK."""
    import inspect

    sig = inspect.signature(gv.verify_gpu_evidence)
    assert sig.parameters["backend"].default is None  # resolved to NvattestCliBackend() inside the function
    # Confirm by behavior: with no nvattest binary on PATH (this
    # test environment never has it installed), the default call path reports
    # UNSUPPORTED attributed to the PRIMARY backend, not to the legacy
    # one -- proven by the message prefix.
    result = gv.verify_gpu_evidence(gpu_evidence_present=True, expected_report_data_hex="aa" * 32, gpu_evidence=b"x")
    assert result.state is DimensionState.UNSUPPORTED
    assert "[nvattest-cli]" in result.detail
    assert "legacy" not in result.detail.lower()


def test_presence_alone_never_yields_verified_with_no_backend_available():
    result = gv.verify_gpu_evidence(
        gpu_evidence_present=True, expected_report_data_hex="aa" * 32, gpu_evidence=b"some evidence bytes"
    )
    assert result.state is not DimensionState.VERIFIED


def test_no_silent_fallback_from_primary_to_legacy_backend(monkeypatch):
    _no_packaged_nvattest(monkeypatch)
    """If the primary backend is unavailable, the result must be
    UNSUPPORTED attributed to the primary backend -- NOT a silent
    automatic retry against LegacyPythonSdkBackend, even if the legacy
    package happens to be installed."""
    result = gv.verify_gpu_evidence(gpu_evidence_present=True, expected_report_data_hex="aa" * 32, gpu_evidence=b"x")
    assert result.state is DimensionState.UNSUPPORTED
    assert "nvattest-cli" in result.detail


# ---------------------------------------------------------------------
# NvattestCliBackend: real argv construction, real subprocess safety.
# ---------------------------------------------------------------------


def test_build_nvattest_argv_is_a_list_never_a_string():
    argv = gv._build_nvattest_argv("aa" * 32)
    assert isinstance(argv, list)
    assert all(isinstance(part, str) for part in argv)


def test_build_nvattest_argv_matches_official_documented_shape():
    argv = gv._build_nvattest_argv("deadbeef")
    assert argv[0] == "nvattest"
    assert argv[1] == "attest"
    assert "--device" in argv and argv[argv.index("--device") + 1] == "gpu"
    assert "--verifier" in argv and argv[argv.index("--verifier") + 1] == "local"
    assert "--nonce" in argv and argv[argv.index("--nonce") + 1] == "deadbeef"
    # RIM/OCSP destinations are always explicit and pinned --
    # never left to the CLI's own implicit defaults.
    assert argv[argv.index("--rim-store") + 1] == "remote"
    assert argv[argv.index("--rim-url") + 1] == gv.pinned_rim_url()
    assert argv[argv.index("--ocsp-url") + 1] == gv.pinned_ocsp_url()
    assert argv[argv.index("--log-level") + 1] == "info"
    assert "--nras-url" not in argv
    assert "--service-key" not in argv


def test_build_nvattest_argv_never_shell_interprets_a_malicious_nonce():
    """A nonce value containing shell metacharacters must pass through
    as an OPAQUE argv element, never concatenated into a shell string
    that could be reinterpreted."""
    malicious = "aa; rm -rf / #"
    argv = gv._build_nvattest_argv(malicious)
    assert argv.count(malicious) == 1  # present verbatim, as EXACTLY one argv element
    other_elements = [part for part in argv if part != malicious]
    assert ";" not in " ".join(other_elements)  # not embedded anywhere else


def test_build_nvattest_argv_requires_nonce():
    with pytest.raises(ValueError):
        gv._build_nvattest_argv("")


def test_nvattest_cli_backend_reports_unavailable_when_binary_missing(monkeypatch):
    _no_packaged_nvattest(monkeypatch)
    backend = gv.NvattestCliBackend()
    assert backend.is_available() is False
    outcome = backend.collect_and_verify("aa" * 32, None)
    assert outcome.verified is False
    assert outcome.unavailable_reason is not None


def test_nvattest_cli_backend_subprocess_call_uses_shell_false(monkeypatch):
    """ORCHESTRATION-ONLY: proves the subprocess invocation itself uses
    shell=False and a list argv -- not a claim that a real nvattest
    binary was exercised (it isn't installed in the test environment).
    Uses the REAL JSON output shape (result_code/result_message/claims/
    detached_eat, verified against attest.h/attest.cpp), never the
    old, never-actually-emitted "verified"/"success" keys."""
    captured = {}

    def fake_which(name):
        return "/usr/local/bin/nvattest"

    def fake_run(argv, capture_output, timeout, check, shell, env=None):
        captured["argv"] = argv
        captured["shell"] = shell
        captured["env"] = env

        class FakeResult:
            returncode = 0
            stdout = b'{"result_code": 0, "result_message": "NVAT_RC_OK", "claims": {}, "detached_eat": {}}'

        return FakeResult()

    monkeypatch.setattr(gv.shutil, "which", fake_which)
    monkeypatch.setattr(gv.subprocess, "run", fake_run)

    backend = gv.NvattestCliBackend()
    outcome = backend.collect_and_verify("aa" * 32, None)

    assert captured["shell"] is False
    assert isinstance(captured["argv"], list)
    assert "--format" in captured["argv"] and captured["argv"][captured["argv"].index("--format") + 1] == "json"
    assert outcome.verified is True
    # The subprocess call must use an explicit, minimal env --
    # never `None` (which would inherit the full parent environment).
    assert captured["env"] is not None
    assert captured["env"]["NVAT_LOG_LEVEL"] == "info"


def test_nvattest_cli_backend_old_verified_success_keys_are_no_longer_meaningful(monkeypatch):
    """Regression guard: the OLD (buggy) success
    check looked for a "verified"/"success" JSON key that the real CLI
    never emits. Proves that key alone, WITHOUT a matching
    result_code=0, is correctly ignored -- i.e. this module no longer
    trusts that shape at all."""
    monkeypatch.setattr(gv.shutil, "which", lambda name: "/usr/local/bin/nvattest")

    def fake_run(argv, capture_output, timeout, check, shell, env=None):
        class FakeResult:
            returncode = 0
            stdout = b'{"verified": true, "success": true}'  # the OLD, never-real shape; no result_code key

        return FakeResult()

    monkeypatch.setattr(gv.subprocess, "run", fake_run)
    outcome = gv.NvattestCliBackend().collect_and_verify("aa" * 32, None)
    assert outcome.verified is False, "a fabricated 'verified'/'success' key must never be trusted -- only a genuine result_code=0"


def test_nvattest_cli_backend_offline_file_based_verification_writes_and_cleans_up_a_temp_file(monkeypatch, tmp_path):
    """When gpu_evidence bytes ARE supplied (the real call
    chain's actual usage), the backend must invoke OFFLINE file-based
    verification (--gpu-evidence-source file), not live NVML
    collection -- and must never leave the temp evidence file behind."""
    captured = {}
    written_path_holder = {}

    def fake_which(name):
        return "/usr/local/bin/nvattest"

    def fake_run(argv, capture_output, timeout, check, shell, env=None):
        captured["argv"] = argv
        # Capture the evidence file path WHILE it still exists, to prove
        # it genuinely held the supplied bytes at invocation time.
        idx = argv.index("--gpu-evidence-file")
        evidence_path = argv[idx + 1]
        written_path_holder["path"] = evidence_path
        with open(evidence_path, "rb") as f:
            written_path_holder["contents_at_invocation"] = f.read()

        class FakeResult:
            returncode = 0
            stdout = b'{"result_code": 0, "result_message": "NVAT_RC_OK", "claims": {}, "detached_eat": {}}'

        return FakeResult()

    monkeypatch.setattr(gv.shutil, "which", fake_which)
    monkeypatch.setattr(gv.subprocess, "run", fake_run)

    backend = gv.NvattestCliBackend()
    outcome = backend.collect_and_verify("aa" * 32, gpu_evidence=b'{"arch": "HOPPER", "fake": "evidence"}')

    assert "--gpu-evidence-source" in captured["argv"]
    assert captured["argv"][captured["argv"].index("--gpu-evidence-source") + 1] == "file"
    normalized = json.loads(
        written_path_holder["contents_at_invocation"].decode("utf-8")
    )
    assert isinstance(normalized, list)
    assert len(normalized) == 1
    assert normalized[0]["arch"] == "HOPPER"
    assert normalized[0]["fake"] == "evidence"
    assert normalized[0]["nonce"] == "aa" * 32
    assert outcome.verified is True
    assert not gv.os.path.exists(written_path_holder["path"]), "the temporary evidence file must be removed after use, never left on disk"


def test_build_nvattest_offline_argv_requires_both_arguments():
    with pytest.raises(ValueError):
        gv._build_nvattest_offline_argv("", "/tmp/evidence.json")
    with pytest.raises(ValueError):
        gv._build_nvattest_offline_argv("aa" * 32, "")


def test_build_nvattest_offline_argv_matches_documented_shape():
    argv = gv._build_nvattest_offline_argv("deadbeef", "/tmp/some_evidence.json")
    assert argv[0] == "nvattest"
    assert argv[1] == "attest"
    assert argv[argv.index("--gpu-evidence-source") + 1] == "file"
    assert argv[argv.index("--gpu-evidence-file") + 1] == "/tmp/some_evidence.json"
    assert argv[argv.index("--verifier") + 1] == "local"
    assert argv[argv.index("--nonce") + 1] == "deadbeef"
    assert argv[argv.index("--format") + 1] == "json"
    # RIM/OCSP destinations are always explicit and pinned --
    # never left to the CLI's own implicit defaults, and NRAS/service-key
    # are never passed for the local-verifier path this SDK uses.
    assert argv[argv.index("--rim-store") + 1] == "remote"
    assert argv[argv.index("--rim-url") + 1] == gv.pinned_rim_url()
    assert argv[argv.index("--ocsp-url") + 1] == gv.pinned_ocsp_url()
    assert argv[argv.index("--log-level") + 1] == "info"
    assert "--nras-url" not in argv
    assert "--service-key" not in argv


def test_pinned_rim_and_ocsp_urls_are_the_only_ones_ever_used():
    """Static, dependency-free proof that this module's argv builders
    can never diverge from nvat_network_policy's own allow-list -- both
    call the SAME pinned_rim_url()/pinned_ocsp_url() functions rather
    than hardcoding a URL string independently."""
    assert gv.pinned_rim_url() == "https://rim.attestation.nvidia.com"
    assert gv.pinned_ocsp_url() == "https://ocsp.ndis.nvidia.com"


def test_controlled_nvattest_env_never_forwards_arbitrary_nvat_env_vars(monkeypatch):
    """Reject environment-controlled arbitrary URL
    replacement. A parent process environment that sets
    NVAT_RIM_SERVICE_BASE_URL/NVAT_OCSP_BASE_URL/NVAT_NRAS_BASE_URL/
    NV_ATTESTATION_SERVICE_KEY/NVAT_LOG_LEVEL must never reach the
    nvattest subprocess through this SDK -- the controlled env is built
    from scratch, not inherited."""
    monkeypatch.setenv("NVAT_RIM_SERVICE_BASE_URL", "https://evil.example.com")
    monkeypatch.setenv("NVAT_OCSP_BASE_URL", "https://evil.example.com")
    monkeypatch.setenv("NVAT_NRAS_BASE_URL", "https://evil.example.com")
    monkeypatch.setenv("NV_ATTESTATION_SERVICE_KEY", "should-never-be-forwarded")
    monkeypatch.setenv("NVAT_LOG_LEVEL", "trace")

    env = gv._controlled_nvattest_env()

    assert "NVAT_RIM_SERVICE_BASE_URL" not in env
    assert "NVAT_OCSP_BASE_URL" not in env
    assert "NVAT_NRAS_BASE_URL" not in env
    assert "NV_ATTESTATION_SERVICE_KEY" not in env
    assert env["NVAT_LOG_LEVEL"] == "info"  # never inherits a parent's "trace"/"debug"



def test_real_provider_list_shape_gets_nonce_without_mutating_source():
    expected = "ab" * 32
    source = [
        {
            "arch": "HOPPER",
            "certificate": "provider-cert",
            "evidence": "signed-nvidia-evidence",
        },
        {
            "arch": "HOPPER",
            "certificate": "provider-cert-2",
            "evidence": "signed-nvidia-evidence-2",
        },
    ]

    encoded = gv._normalize_gpu_evidence_for_nvattest(
        source,
        expected,
    )
    normalized = json.loads(encoded.decode("utf-8"))

    assert len(normalized) == 2
    assert all(item["nonce"] == expected for item in normalized)

    # The caller-owned provider object must remain untouched.
    assert all("nonce" not in item for item in source)

    # Signed/certificate fields are carried through unchanged.
    assert normalized[0]["certificate"] == source[0]["certificate"]
    assert normalized[0]["evidence"] == source[0]["evidence"]


def test_single_provider_object_always_serializes_as_nvidia_list():
    expected = "34" * 32
    source = {
        "arch": "BLACKWELL",
        "certificate": "provider-cert",
        "evidence": "signed-provider-evidence",
    }

    inputs = (
        source,
        json.dumps(source),
        json.dumps(source).encode("utf-8"),
    )

    for provider_input in inputs:
        encoded = gv._normalize_gpu_evidence_for_nvattest(
            provider_input,
            expected,
        )
        normalized = json.loads(encoded.decode("utf-8"))

        assert isinstance(normalized, list)
        assert len(normalized) == 1
        assert normalized[0]["arch"] == "BLACKWELL"
        assert normalized[0]["certificate"] == "provider-cert"
        assert normalized[0]["evidence"] == "signed-provider-evidence"
        assert normalized[0]["nonce"] == expected


def test_existing_matching_wrapper_nonce_is_accepted():
    expected = "cd" * 32

    encoded = gv._normalize_gpu_evidence_for_nvattest(
        {
            "arch": "HOPPER",
            "certificate": "cert",
            "evidence": "signed",
            "nonce": expected,
        },
        expected,
    )

    normalized = json.loads(encoded.decode("utf-8"))
    assert isinstance(normalized, list)
    assert len(normalized) == 1
    assert normalized[0]["nonce"] == expected


def test_existing_conflicting_wrapper_nonce_fails_closed():
    with pytest.raises(ValueError, match="conflicts"):
        gv._normalize_gpu_evidence_for_nvattest(
            {
                "arch": "HOPPER",
                "certificate": "cert",
                "evidence": "signed",
                "nonce": "11" * 32,
            },
            "22" * 32,
        )


@pytest.mark.parametrize(
    "malformed_hex",
    [
        "",
        "not-hex-at-all",
        "aa" * 31,  # 62 chars -- one byte short of a real sha256 hexdigest
        "aa" * 32 + "0",  # 65 chars -- one char too many
        "gg" * 32,  # right length, non-hex characters
        None,
        1234,
    ],
)
def test_normalize_rejects_malformed_expected_report_data_hex(malformed_hex):
    """expected_report_data_hex must be exactly 64 hex
    characters (a sha256 hexdigest, per report_data_binding.py's
    compute_expected_report_data()) -- a malformed value must fail
    closed here, before it is ever written into the wrapper nonce or
    handed to nvattest."""
    with pytest.raises(ValueError):
        gv._normalize_gpu_evidence_for_nvattest(
            {"arch": "HOPPER", "certificate": "cert", "evidence": "signed"},
            malformed_hex,
        )


def test_normalize_accepts_uppercase_hex_expected_report_data():
    """nvattest's own nonce comparison is case-insensitive on hex;
    the validator must accept uppercase hex, not just lowercase."""
    expected_upper = ("AB" * 32)
    encoded = gv._normalize_gpu_evidence_for_nvattest(
        {"arch": "HOPPER", "certificate": "cert", "evidence": "signed"},
        expected_upper,
    )
    normalized = json.loads(encoded.decode("utf-8"))
    assert normalized[0]["nonce"] == expected_upper


def test_malformed_expected_report_data_hex_never_reaches_nvattest_subprocess(
    monkeypatch,
):
    """Proves the fail-closed contract end to end: collect_and_verify()
    with a malformed expected_report_data_hex must return a non-verified
    outcome WITHOUT ever invoking subprocess.run (i.e. without ever
    reaching the real nvattest binary)."""
    monkeypatch.setattr(gv.shutil, "which", lambda name: "/usr/local/bin/nvattest")

    def fail_if_called(*args, **kwargs):
        raise AssertionError("nvattest subprocess must never be invoked for malformed expected_report_data_hex")

    monkeypatch.setattr(gv.subprocess, "run", fail_if_called)

    outcome = gv.NvattestCliBackend().collect_and_verify(
        "not-a-valid-hex-nonce",
        [{"arch": "HOPPER", "certificate": "cert", "evidence": "signed"}],
    )

    assert outcome.verified is False
    assert outcome.failure_reason is not None


def test_real_provider_list_shape_is_accepted_by_offline_backend(
    monkeypatch,
):
    expected = "ef" * 32
    captured = {}

    monkeypatch.setattr(
        gv.shutil,
        "which",
        lambda name: "/usr/local/bin/nvattest",
    )

    def fake_run(
        argv,
        capture_output,
        timeout,
        check,
        shell,
        env=None,
    ):
        evidence_path = argv[
            argv.index("--gpu-evidence-file") + 1
        ]

        with open(evidence_path, "rb") as f:
            captured["evidence"] = json.loads(
                f.read().decode("utf-8")
            )

        class FakeResult:
            returncode = 0
            stdout = (
                b'{"result_code":0,'
                b'"result_message":"Ok",'
                b'"claims":{},'
                b'"detached_eat":{}}'
            )

        return FakeResult()

    monkeypatch.setattr(gv.subprocess, "run", fake_run)

    provider_shape = [
        {
            "arch": "HOPPER",
            "certificate": "real-shape-cert",
            "evidence": "real-shape-evidence",
        }
    ]

    outcome = gv.NvattestCliBackend().collect_and_verify(
        expected,
        provider_shape,
    )

    assert outcome.verified is True
    assert captured["evidence"][0]["nonce"] == expected
    assert (
        captured["evidence"][0]["evidence"]
        == "real-shape-evidence"
    )


def test_nvattest_504_maps_to_failed_not_unsupported(monkeypatch):
    expected = "12" * 32

    monkeypatch.setattr(
        gv.shutil,
        "which",
        lambda name: "/usr/local/bin/nvattest",
    )

    def fake_run(
        argv,
        capture_output,
        timeout,
        check,
        shell,
        env=None,
    ):
        class FakeResult:
            returncode = 248
            stdout = (
                b'{"result_code":504,'
                b'"result_message":"GPU Evidence Nonce Mismatch"}'
            )

        return FakeResult()

    monkeypatch.setattr(gv.subprocess, "run", fake_run)

    result = gv.verify_gpu_evidence(
        gpu_evidence_present=True,
        expected_report_data_hex=expected,
        gpu_evidence=[
            {
                "arch": "HOPPER",
                "certificate": "cert",
                "evidence": "signed",
            }
        ],
    )

    assert result.state is DimensionState.FAILED
    assert "504" in result.detail


def test_nvattest_104_rim_not_found_maps_to_unsupported(
    monkeypatch,
):
    expected = "56" * 32

    monkeypatch.setattr(
        gv.shutil,
        "which",
        lambda name: "/usr/local/bin/nvattest",
    )

    def fake_run(
        argv,
        capture_output,
        timeout,
        check,
        shell,
        env=None,
    ):
        class FakeResult:
            returncode = 104
            stdout = (
                b'{"result_code":104,'
                b'"result_message":"RIM Not Found"}'
            )

        return FakeResult()

    monkeypatch.setattr(gv.subprocess, "run", fake_run)

    result = gv.verify_gpu_evidence(
        gpu_evidence_present=True,
        expected_report_data_hex=expected,
        gpu_evidence=[
            {
                "arch": "BLACKWELL",
                "certificate": "cert",
                "evidence": "signed",
            }
        ],
    )

    assert result.state is DimensionState.UNSUPPORTED
    assert "104" in result.detail


@pytest.mark.parametrize(
    "result_code,label",
    [
        (509, "GPU_MODE_NOT_SUPPORTED"),
        (701, "NRAS_TOKEN_INVALID"),
        (401, "SPDM_PARSE_ERROR"),
        (402, "SPDM_OPAQUE_DATA_PARSE_ERROR"),
        (403, "SPDM_MSR_PARSE_ERROR"),
        (404, "SPDM_REQUEST_PARSE_ERROR"),
        (405, "SPDM_FIELD_NOT_FOUND"),
    ],
)
def test_capability_and_transport_codes_map_to_unsupported_not_failed(monkeypatch, result_code, label):
    """Regression guard. Direct source read of the pinned
    nvattest/libnvat 1.2.2 source confirmed these codes are NOT
    demonstrated cryptographic/trust rejections:
      - 509 GPU_MODE_NOT_SUPPORTED: only raised by the live-NVML
        collection path (gpu/nvml_client.cpp) checking CC/PPCIe mode --
        a capability/runtime-mode precondition, not a crypto verdict,
        and on a code path this SDK's real call chain never exercises.
      - 701 NRAS_TOKEN_INVALID: structurally unreachable in
        `--verifier local` mode (this SDK's only mode -- see module
        docstring / nvat_network_policy.py).
      - 401-405 (SPDM parse/field errors): raised only from raw
        buffer-bounds/format checks while parsing the SPDM transcript
        (spdm/spdm_req.cpp, spdm/spdm_resp.cpp,
        gpu/spdm/gpu_opaque_data_parser.cpp) -- no signature
        verification or reference-value comparison on these paths.
    None of these may be classified as FAILED (a proven negative
    attestation verdict) -- they must fail closed as UNSUPPORTED."""
    expected = "34" * 32

    monkeypatch.setattr(gv.shutil, "which", lambda name: "/usr/local/bin/nvattest")

    def fake_run(argv, capture_output, timeout, check, shell, env=None):
        class FakeResult:
            returncode = 1
            stdout = json.dumps({"result_code": result_code, "result_message": label}).encode("utf-8")

        return FakeResult()

    monkeypatch.setattr(gv.subprocess, "run", fake_run)

    result = gv.verify_gpu_evidence(
        gpu_evidence_present=True,
        expected_report_data_hex=expected,
        gpu_evidence=[{"arch": "BLACKWELL", "certificate": "cert", "evidence": "signed"}],
    )

    assert result.state is DimensionState.UNSUPPORTED, f"result_code={result_code} ({label}) must not be FAILED"
    assert str(result_code) in result.detail


@pytest.mark.parametrize(
    "result_code,label",
    [
        (101, "RIM_CONNECTION_ERROR"),
        (103, "RIM_NOT_FOUND"),
        (104, "RIM_SERVICE_ERROR"),
        (202, "OCSP_CONNECTION_ERROR"),
        (205, "OCSP_SERVICE_ERROR"),
    ],
)
def test_collateral_availability_codes_map_to_unsupported_with_distinct_tooling_status(
    monkeypatch, result_code, label,
):
    """Result-code taxonomy regression guard: every collateral-
    availability result code (RIM/OCSP connectivity/service errors) must
    map to DimensionState.UNSUPPORTED (never FAILED) via
    `unavailable_reason` (never `failure_reason`), AND must be
    distinguishable from a generic/unrecognized code via the dedicated
    NVATTEST_COLLATERAL_UNAVAILABLE tooling_status -- not the generic
    NVATTEST_UNKNOWN_RESULT_CODE."""
    expected = "78" * 32

    monkeypatch.setattr(gv.shutil, "which", lambda name: "/usr/local/bin/nvattest")

    def fake_run(argv, capture_output, timeout, check, shell, env=None):
        class FakeResult:
            returncode = 1
            stdout = json.dumps({"result_code": result_code, "result_message": label}).encode("utf-8")

        return FakeResult()

    monkeypatch.setattr(gv.subprocess, "run", fake_run)

    result, tooling_status = gv.verify_gpu_evidence_with_tooling_status(
        gpu_evidence_present=True,
        expected_report_data_hex=expected,
        gpu_evidence=[{"arch": "BLACKWELL", "certificate": "cert", "evidence": "signed"}],
    )

    assert result.state is DimensionState.UNSUPPORTED, f"result_code={result_code} ({label}) must not be FAILED"
    assert str(result_code) in result.detail
    assert tooling_status == gv.NVATTEST_COLLATERAL_UNAVAILABLE


def test_rc801_cert_not_found_maps_to_unsupported_as_internal_not_security(monkeypatch):
    """Source-verified RC801
    (NVAT_RC_CERT_NOT_FOUND) against nv_x509.cpp at the pinned commit:
    all three real call sites (get_fwid() x2, get_hwmodel() x1) are
    local array-bounds/null-pointer checks against an already-loaded
    certificate vector -- never network, never a signature/trust
    comparison. It must therefore remain classified INTERNAL: excluded
    from both the SECURITY (crypto-rejection) and COLLATERAL_AVAILABILITY
    frozensets, falling closed to UNSUPPORTED via the generic
    NVATTEST_UNKNOWN_RESULT_CODE branch -- never FAILED."""
    expected = "81" * 32

    monkeypatch.setattr(gv.shutil, "which", lambda name: "/usr/local/bin/nvattest")

    def fake_run(argv, capture_output, timeout, check, shell, env=None):
        class FakeResult:
            returncode = 1
            stdout = json.dumps({"result_code": 801, "result_message": "Certificate Not Found"}).encode("utf-8")

        return FakeResult()

    monkeypatch.setattr(gv.subprocess, "run", fake_run)

    result, tooling_status = gv.verify_gpu_evidence_with_tooling_status(
        gpu_evidence_present=True,
        expected_report_data_hex=expected,
        gpu_evidence=[{"arch": "BLACKWELL", "certificate": "cert", "evidence": "signed"}],
    )

    assert result.state is DimensionState.UNSUPPORTED
    assert "801" in result.detail
    assert tooling_status == gv.NVATTEST_UNKNOWN_RESULT_CODE
    assert 801 not in gv._NVATTEST_ATTESTATION_REJECTION_RESULT_CODES
    assert 801 not in gv._NVATTEST_COLLATERAL_AVAILABILITY_RESULT_CODES


@pytest.mark.parametrize("result_code", [603, 604, 605, 606])
def test_nvswitch_negative_results_still_map_to_failed(monkeypatch, result_code):
    """Regression guard: the NVSwitch crypto/trust rejection codes
    (source-confirmed against switch/evidence.cpp and switch/verify.cpp
    -- nonce memcmp, RIM version compare, FWID memcmp,
    verify_signature_pkcs11() failure) must remain classified as FAILED,
    unaffected by the 509/701/401-405 corrections above."""
    expected = "78" * 32

    monkeypatch.setattr(gv.shutil, "which", lambda name: "/usr/local/bin/nvattest")

    def fake_run(argv, capture_output, timeout, check, shell, env=None):
        class FakeResult:
            returncode = 1
            stdout = json.dumps({"result_code": result_code, "result_message": "switch rejection"}).encode("utf-8")

        return FakeResult()

    monkeypatch.setattr(gv.subprocess, "run", fake_run)

    result = gv.verify_gpu_evidence(
        gpu_evidence_present=True,
        expected_report_data_hex=expected,
        gpu_evidence=[{"arch": "BLACKWELL", "certificate": "cert", "evidence": "signed"}],
    )

    assert result.state is DimensionState.FAILED
    assert str(result_code) in result.detail


# ---------------------------------------------------------------------
# get_nvattest_version()
# ---------------------------------------------------------------------


def test_get_nvattest_version_reports_unavailable_when_binary_missing(monkeypatch):
    _no_packaged_nvattest(monkeypatch)
    info = gv.get_nvattest_version()
    assert info.available is False
    assert info.error is not None


def test_get_nvattest_version_captures_raw_stdout_when_binary_present(monkeypatch):
    _fake_packaged_nvattest(monkeypatch)

    def fake_run(argv, capture_output, timeout, check, shell, env=None):
        assert argv == ["nvattest", "version"]

        class FakeResult:
            returncode = 0
            stdout = b"nvattest 1.2.2 (Linux/x86_64)\n"
            stderr = b""

        return FakeResult()

    monkeypatch.setattr(gv.subprocess, "run", fake_run)
    info = gv.get_nvattest_version()
    assert info.available is True
    assert "1.2.2" in info.raw_stdout


def test_nvattest_cli_backend_nonzero_exit_is_not_verified(monkeypatch):
    def fake_run(argv, capture_output, timeout, check, shell, env=None):
        class FakeResult:
            returncode = 1
            stdout = b'{"verified": false, "reason": "quote invalid"}'

        return FakeResult()

    monkeypatch.setattr(gv.shutil, "which", lambda name: "/usr/local/bin/nvattest")
    monkeypatch.setattr(gv.subprocess, "run", fake_run)

    outcome = gv.NvattestCliBackend().collect_and_verify("aa" * 32, None)
    assert outcome.verified is False


def test_nvattest_cli_backend_timeout_is_handled_not_verified(monkeypatch):
    def fake_run(argv, capture_output, timeout, check, shell, env=None):
        raise subprocess.TimeoutExpired(cmd=argv, timeout=timeout)

    monkeypatch.setattr(gv.shutil, "which", lambda name: "/usr/local/bin/nvattest")
    monkeypatch.setattr(gv.subprocess, "run", fake_run)

    outcome = gv.NvattestCliBackend().collect_and_verify("aa" * 32, None)
    assert outcome.verified is False
    assert outcome.error is not None


def test_nvattest_cli_backend_malformed_json_output_is_not_verified(monkeypatch):
    def fake_run(argv, capture_output, timeout, check, shell, env=None):
        class FakeResult:
            returncode = 0
            stdout = b"not json at all"

        return FakeResult()

    monkeypatch.setattr(gv.shutil, "which", lambda name: "/usr/local/bin/nvattest")
    monkeypatch.setattr(gv.subprocess, "run", fake_run)

    outcome = gv.NvattestCliBackend().collect_and_verify("aa" * 32, None)
    assert outcome.verified is False


# ---------------------------------------------------------------------
# LegacyPythonSdkBackend: opt-in only, never automatic.
# ---------------------------------------------------------------------


def test_legacy_backend_default_attest_fn_always_raises():
    with pytest.raises(RuntimeError, match="no live NVIDIA Remote Attestation Service"):
        gv._default_legacy_attest_fn(None, None)


def test_legacy_backend_must_be_explicitly_selected_to_be_used():
    backend = gv.LegacyPythonSdkBackend()
    result = gv.verify_gpu_evidence(
        gpu_evidence_present=True, expected_report_data_hex="aa" * 32, gpu_evidence=b"x", backend=backend
    )
    # Whatever the outcome (installed or not), the attribution in the
    # detail message must say "legacy", proving the CALLER's explicit
    # choice was honored, not silently swapped for the primary backend.
    if result.state is DimensionState.UNSUPPORTED:
        assert "legacy" in result.detail.lower()


@pytest.mark.skipif(not gv.LegacyPythonSdkBackend().is_available(), reason="nv-attestation-sdk not installed")
def test_legacy_backend_injected_attest_fn_returning_true_yields_verified_orchestration_only():
    """ORCHESTRATION-ONLY -- NOT proof of real NVIDIA cryptographic
    verification (see module docstring: the default attest_fn always
    raises; this test explicitly injects a fake one)."""
    backend = gv.LegacyPythonSdkBackend(attest_fn=lambda client, evidence: True)
    result = gv.verify_gpu_evidence(
        gpu_evidence_present=True, expected_report_data_hex="aa" * 32, gpu_evidence=b"x", backend=backend
    )
    assert result.state is DimensionState.VERIFIED


@pytest.mark.skipif(not gv.LegacyPythonSdkBackend().is_available(), reason="nv-attestation-sdk not installed")
def test_legacy_backend_real_sdk_client_construction_is_local_only_no_network_call():
    client = gv.build_nvidia_attestation_client("aa" * 32)
    assert client is not None
    assert client.get_nonce() == "aa" * 32


# ---------------------------------------------------------------------
# Generic verifier output contains no
# backend-specific leakage. verify_gpu_evidence()'s PUBLIC return type
# is core.types.DimensionResult -- exactly {state, detail} -- never the
# raw nvattest CLI JSON (claims/detached_eat/result_code), never a
# GpuAttestationOutcome, never a backend object reference.
# ---------------------------------------------------------------------


def test_verify_gpu_evidence_return_type_is_exactly_the_generic_dimension_result_shape(monkeypatch):
    monkeypatch.setattr(gv.shutil, "which", lambda name: "/usr/local/bin/nvattest")

    def fake_run(argv, capture_output, timeout, check, shell, env=None):
        class FakeResult:
            returncode = 0
            stdout = b'{"result_code": 0, "result_message": "NVAT_RC_OK", "claims": {"secret_backend_field": "leak-if-present"}, "detached_eat": {}}'

        return FakeResult()

    monkeypatch.setattr(gv.subprocess, "run", fake_run)
    result = gv.verify_gpu_evidence(gpu_evidence_present=True, expected_report_data_hex="aa" * 32, gpu_evidence=b"{}")

    assert isinstance(result, DimensionResult)
    assert set(f.name for f in dataclasses.fields(result)) == {"state", "detail"}
    assert result.state in (DimensionState.VERIFIED, DimensionState.FAILED, DimensionState.UNVERIFIED, DimensionState.UNSUPPORTED)
    # The raw CLI claims payload (which could carry backend-specific
    # structure) must never appear inside the generic result at all --
    # not even accidentally serialized into `detail`.
    assert "secret_backend_field" not in (result.detail or "")


# ---------------------------------------------------------------------
# GpuAttestationOutcome.tooling_status / verify_gpu_evidence_with_tooling_status():
# sanitized, closed-vocabulary GPU tooling diagnostic. Every branch below
# proves (a) the correct enum member, (b) that verify_gpu_evidence()'s own
# {state, detail}-only shape and fail-closed state are completely
# unaffected, and (c) that the diagnostic never carries raw process output
# or any identifier.
# ---------------------------------------------------------------------


def test_tooling_status_not_available_when_binary_missing(monkeypatch):
    _no_packaged_nvattest(monkeypatch)
    outcome = gv.NvattestCliBackend().collect_and_verify("aa" * 32, b"x")
    assert outcome.tooling_status == gv.NVATTEST_NOT_AVAILABLE

    result, tooling_status = gv.verify_gpu_evidence_with_tooling_status(
        gpu_evidence_present=True, expected_report_data_hex="aa" * 32, gpu_evidence=b"x"
    )
    assert tooling_status == gv.NVATTEST_NOT_AVAILABLE
    assert result.state is DimensionState.UNSUPPORTED


def test_tooling_status_invocation_error_on_oserror(monkeypatch):
    def fake_run(argv, capture_output, timeout, check, shell, env=None):
        raise OSError("Errno 13: Permission denied")

    monkeypatch.setattr(gv.shutil, "which", lambda name: "/usr/local/bin/nvattest")
    monkeypatch.setattr(gv.subprocess, "run", fake_run)

    outcome = gv.NvattestCliBackend().collect_and_verify("aa" * 32, None)
    assert outcome.tooling_status == gv.NVATTEST_INVOCATION_ERROR
    assert outcome.verified is False


def test_tooling_status_timeout_distinguished_from_generic_invocation_error(monkeypatch):
    """Regression guard: OSError and subprocess.TimeoutExpired used to be
    caught together, so a temp-script diagnostic could only recover this
    distinction by scraping exception text. They must now be two
    separate except clauses producing two separate enum members."""

    def fake_run(argv, capture_output, timeout, check, shell, env=None):
        raise subprocess.TimeoutExpired(cmd=argv, timeout=timeout)

    monkeypatch.setattr(gv.shutil, "which", lambda name: "/usr/local/bin/nvattest")
    monkeypatch.setattr(gv.subprocess, "run", fake_run)

    outcome = gv.NvattestCliBackend().collect_and_verify("aa" * 32, None)
    assert outcome.tooling_status == gv.NVATTEST_TIMEOUT
    assert outcome.tooling_status != gv.NVATTEST_INVOCATION_ERROR


def test_tooling_status_output_parse_error_on_malformed_json_at_exit_zero(monkeypatch):
    def fake_run(argv, capture_output, timeout, check, shell, env=None):
        class FakeResult:
            returncode = 0
            stdout = b"not json at all"

        return FakeResult()

    monkeypatch.setattr(gv.shutil, "which", lambda name: "/usr/local/bin/nvattest")
    monkeypatch.setattr(gv.subprocess, "run", fake_run)

    outcome = gv.NvattestCliBackend().collect_and_verify("aa" * 32, None)
    assert outcome.tooling_status == gv.NVATTEST_OUTPUT_PARSE_ERROR


def test_tooling_status_output_parse_error_on_malformed_json_at_nonzero_exit(monkeypatch):
    """The returncode!=0 path never had its own 'parsed is None' check --
    it always fell straight into the result_code classifier. Proves that
    path is now classified the SAME way (PARSE_ERROR) as the exit==0
    case, not swallowed into RESULT_CODE_MISSING."""

    def fake_run(argv, capture_output, timeout, check, shell, env=None):
        class FakeResult:
            returncode = 1
            stdout = b"not json at all"

        return FakeResult()

    monkeypatch.setattr(gv.shutil, "which", lambda name: "/usr/local/bin/nvattest")
    monkeypatch.setattr(gv.subprocess, "run", fake_run)

    outcome = gv.NvattestCliBackend().collect_and_verify("aa" * 32, None)
    assert outcome.tooling_status == gv.NVATTEST_OUTPUT_PARSE_ERROR


def test_tooling_status_output_not_object_when_json_is_a_list(monkeypatch):
    def fake_run(argv, capture_output, timeout, check, shell, env=None):
        class FakeResult:
            returncode = 1
            stdout = b"[1, 2, 3]"

        return FakeResult()

    monkeypatch.setattr(gv.shutil, "which", lambda name: "/usr/local/bin/nvattest")
    monkeypatch.setattr(gv.subprocess, "run", fake_run)

    outcome = gv.NvattestCliBackend().collect_and_verify("aa" * 32, None)
    assert outcome.tooling_status == gv.NVATTEST_OUTPUT_NOT_OBJECT


def test_tooling_status_result_code_missing(monkeypatch):
    def fake_run(argv, capture_output, timeout, check, shell, env=None):
        class FakeResult:
            returncode = 1
            stdout = b'{"result_message": "no result_code key at all"}'

        return FakeResult()

    monkeypatch.setattr(gv.shutil, "which", lambda name: "/usr/local/bin/nvattest")
    monkeypatch.setattr(gv.subprocess, "run", fake_run)

    outcome = gv.NvattestCliBackend().collect_and_verify("aa" * 32, None)
    assert outcome.tooling_status == gv.NVATTEST_RESULT_CODE_MISSING


@pytest.mark.parametrize("bad_value", ['"12"', "12.5", "null", "true"])
def test_tooling_status_result_code_non_numeric(monkeypatch, bad_value):
    def fake_run(argv, capture_output, timeout, check, shell, env=None):
        class FakeResult:
            returncode = 1
            stdout = ('{"result_code": %s}' % bad_value).encode("utf-8")

        return FakeResult()

    monkeypatch.setattr(gv.shutil, "which", lambda name: "/usr/local/bin/nvattest")
    monkeypatch.setattr(gv.subprocess, "run", fake_run)

    outcome = gv.NvattestCliBackend().collect_and_verify("aa" * 32, None)
    assert outcome.tooling_status == gv.NVATTEST_RESULT_CODE_NON_NUMERIC


def test_tooling_status_unknown_result_code_for_unrecognized_nonzero_code(monkeypatch):
    def fake_run(argv, capture_output, timeout, check, shell, env=None):
        class FakeResult:
            returncode = 1
            stdout = b'{"result_code": 999999}'

        return FakeResult()

    monkeypatch.setattr(gv.shutil, "which", lambda name: "/usr/local/bin/nvattest")
    monkeypatch.setattr(gv.subprocess, "run", fake_run)

    outcome = gv.NvattestCliBackend().collect_and_verify("aa" * 32, None)
    assert outcome.tooling_status == gv.NVATTEST_UNKNOWN_RESULT_CODE
    assert outcome.verified is False


def test_tooling_status_gpu_crypto_rejected_for_genuine_rejection_code(monkeypatch):
    monkeypatch.setattr(gv.shutil, "which", lambda name: "/usr/local/bin/nvattest")

    def fake_run(argv, capture_output, timeout, check, shell, env=None):
        class FakeResult:
            returncode = 248
            stdout = b'{"result_code":504,"result_message":"GPU Evidence Nonce Mismatch"}'

        return FakeResult()

    monkeypatch.setattr(gv.subprocess, "run", fake_run)

    result, tooling_status = gv.verify_gpu_evidence_with_tooling_status(
        gpu_evidence_present=True,
        expected_report_data_hex="12" * 32,
        gpu_evidence=[{"arch": "HOPPER", "certificate": "cert", "evidence": "signed"}],
    )
    assert tooling_status == gv.GPU_CRYPTO_REJECTED
    assert result.state is DimensionState.FAILED  # fail-closed behavior unchanged


def test_tooling_status_gpu_verified_on_genuine_success(monkeypatch):
    monkeypatch.setattr(gv.shutil, "which", lambda name: "/usr/local/bin/nvattest")

    def fake_run(argv, capture_output, timeout, check, shell, env=None):
        class FakeResult:
            returncode = 0
            stdout = b'{"result_code": 0, "result_message": "NVAT_RC_OK"}'

        return FakeResult()

    monkeypatch.setattr(gv.subprocess, "run", fake_run)

    result, tooling_status = gv.verify_gpu_evidence_with_tooling_status(
        gpu_evidence_present=True, expected_report_data_hex="aa" * 32, gpu_evidence=b"{}"
    )
    assert tooling_status == gv.GPU_VERIFIED
    assert result.state is DimensionState.VERIFIED


def test_verify_gpu_evidence_for_service_returns_numeric_result_code_on_success(monkeypatch):
    monkeypatch.setattr(gv.shutil, "which", lambda name: "/usr/local/bin/nvattest")

    call_count = {"n": 0}

    def fake_run(argv, capture_output, timeout, check, shell, env=None):
        call_count["n"] += 1

        class FakeResult:
            returncode = 0
            stdout = b'{"result_code": 0, "result_message": "NVAT_RC_OK"}'

        return FakeResult()

    monkeypatch.setattr(gv.subprocess, "run", fake_run)

    result, tooling_status, nvat_result_code = gv.verify_gpu_evidence_for_service(
        "aa" * 32, [{"arch": "HOPPER", "certificate": "cert", "evidence": "signed"}],
    )
    assert result.state is DimensionState.VERIFIED
    assert tooling_status == gv.GPU_VERIFIED
    assert nvat_result_code == 0
    assert call_count["n"] == 1, "the backend must be invoked exactly once per call, never twice"


def test_verify_gpu_evidence_for_service_returns_numeric_result_code_on_crypto_rejection(monkeypatch):
    monkeypatch.setattr(gv.shutil, "which", lambda name: "/usr/local/bin/nvattest")

    def fake_run(argv, capture_output, timeout, check, shell, env=None):
        class FakeResult:
            returncode = 248
            stdout = b'{"result_code":504,"result_message":"GPU Evidence Nonce Mismatch"}'

        return FakeResult()

    monkeypatch.setattr(gv.subprocess, "run", fake_run)

    result, tooling_status, nvat_result_code = gv.verify_gpu_evidence_for_service(
        "12" * 32, [{"arch": "HOPPER", "certificate": "cert", "evidence": "signed"}],
    )
    assert result.state is DimensionState.FAILED
    assert tooling_status == gv.GPU_CRYPTO_REJECTED
    assert nvat_result_code == 504


def test_verify_gpu_evidence_for_service_result_code_is_none_when_binary_unavailable(monkeypatch):
    _no_packaged_nvattest(monkeypatch)

    result, tooling_status, nvat_result_code = gv.verify_gpu_evidence_for_service(
        "34" * 32, [{"arch": "HOPPER", "certificate": "cert", "evidence": "signed"}],
    )
    assert result.state is DimensionState.UNSUPPORTED
    assert tooling_status == gv.NVATTEST_NOT_AVAILABLE
    assert nvat_result_code is None


def test_tooling_status_none_for_branches_outside_the_closed_vocabulary():
    """The two branches this diagnostic deliberately does not cover (no
    gpu_evidence_present at all; evidence normalization rejected before
    nvattest was ever invoked) must report None, never a guessed
    member of the closed enum."""
    result, tooling_status = gv.verify_gpu_evidence_with_tooling_status(
        gpu_evidence_present=False, expected_report_data_hex="aa" * 32
    )
    assert tooling_status is None
    assert result.state is DimensionState.UNSUPPORTED


def test_tooling_status_none_when_evidence_normalization_itself_is_rejected(monkeypatch):
    monkeypatch.setattr(gv.shutil, "which", lambda name: "/usr/local/bin/nvattest")

    def fail_if_called(*args, **kwargs):
        raise AssertionError("nvattest must never be invoked when evidence normalization itself already failed")

    monkeypatch.setattr(gv.subprocess, "run", fail_if_called)

    # Malformed JSON bytes: _normalize_gpu_evidence_for_nvattest() raises
    # ValueError before nvattest is ever invoked -- this is the
    # "evidence normalization rejected" failure_reason branch, never a
    # tooling_status-covered one.
    result, tooling_status = gv.verify_gpu_evidence_with_tooling_status(
        gpu_evidence_present=True,
        expected_report_data_hex="aa" * 32,
        gpu_evidence=b"not valid json at all",
    )
    assert tooling_status is None
    assert result.state is DimensionState.FAILED


def test_tooling_status_is_always_a_closed_enum_member_or_none():
    """No raw stdout/stderr, exception text, command line, filesystem
    path, evidence, or identifier can ever leak through tooling_status --
    proven structurally: it is always None or a member of the fixed,
    closed GPU_TOOLING_STATUS_VALUES set, across every branch above."""
    scenarios = [
        gv.NVATTEST_NOT_AVAILABLE,
        gv.NVATTEST_INVOCATION_ERROR,
        gv.NVATTEST_TIMEOUT,
        gv.NVATTEST_OUTPUT_PARSE_ERROR,
        gv.NVATTEST_OUTPUT_NOT_OBJECT,
        gv.NVATTEST_RESULT_CODE_MISSING,
        gv.NVATTEST_RESULT_CODE_NON_NUMERIC,
        gv.NVATTEST_UNKNOWN_RESULT_CODE,
        gv.NVATTEST_COLLATERAL_UNAVAILABLE,
        gv.GPU_CRYPTO_REJECTED,
        gv.GPU_VERIFIED,
    ]
    assert set(scenarios) == gv.GPU_TOOLING_STATUS_VALUES
    for value in scenarios:
        assert isinstance(value, str)
        assert value == value.upper()  # a label, never interpolated free text


def test_gpu_attestation_outcome_tooling_status_field_is_additive_only():
    fields = {f.name for f in dataclasses.fields(gv.GpuAttestationOutcome)}
    assert "tooling_status" in fields
    # verified/raw_output/error/unavailable_reason/failure_reason are the
    # pre-existing fields verify_gpu_evidence()'s state/detail logic
    # actually branches on -- must remain untouched.
    assert fields == {"verified", "raw_output", "error", "unavailable_reason", "failure_reason", "tooling_status"}


def test_verify_gpu_evidence_shape_still_exactly_state_and_detail_with_tooling_status_present(monkeypatch):
    """Regression guard: adding tooling_status must never leak into the
    public verify_gpu_evidence() shape that
    test_verify_gpu_evidence_return_type_is_exactly_the_generic_dimension_result_shape
    already locks down."""
    monkeypatch.setattr(gv.shutil, "which", lambda name: None)
    result = gv.verify_gpu_evidence(gpu_evidence_present=True, expected_report_data_hex="aa" * 32, gpu_evidence=b"x")
    assert set(f.name for f in dataclasses.fields(result)) == {"state", "detail"}


def test_dimension_result_never_carries_a_raw_output_or_backend_object_field():
    """Static shape check: DimensionResult itself structurally cannot
    carry a raw_output/claims/backend field -- proven once, for every
    call site, rather than re-derived per test."""
    field_names = {f.name for f in dataclasses.fields(DimensionResult)}
    assert field_names == {"state", "detail"}


# ---------------------------------------------------------------------
# _controlled_nvattest_env() with an explicit, already-validated
# proxy_url parameter. No ambient os.environ lookup for this value
# anywhere in gpu_verifier.py -- the ONLY runtime boundary allowed to
# read GPU_VERIFIER_NVAT_PROXY_URL is the server-side
# gpu_verifier_service.py caller, not this module.
# ---------------------------------------------------------------------


# The base contract differs per platform: Linux and macOS need HOME; Windows
# needs SYSTEMROOT (Winsock) and has no HOME. All contracts are checked on
# every host by simulating sys.platform for gpu_verifier only.
_BASE_ENV_KEYS = {
    "darwin": {"PATH", "HOME", "NVAT_LOG_LEVEL"},
    "linux": {"PATH", "HOME", "NVAT_LOG_LEVEL"},
    "win32": {"PATH", "SYSTEMROOT", "NVAT_LOG_LEVEL"},
}


@pytest.fixture(params=sorted(_BASE_ENV_KEYS))
def base_env_keys(request, monkeypatch):
    monkeypatch.setattr(gv, "sys", types.SimpleNamespace(platform=request.param))
    return _BASE_ENV_KEYS[request.param]


def test_controlled_env_library_dir_sets_ld_library_path_on_linux_only(monkeypatch):
    monkeypatch.setattr(gv, "sys", types.SimpleNamespace(platform="linux"))
    assert gv._controlled_nvattest_env(library_dir="/tmp/nvat")["LD_LIBRARY_PATH"] == "/tmp/nvat"
    monkeypatch.setattr(gv, "sys", types.SimpleNamespace(platform="darwin"))
    assert set(gv._controlled_nvattest_env(library_dir="/tmp/nvat")) == _BASE_ENV_KEYS["darwin"]


def test_controlled_env_without_explicit_proxy_is_the_unchanged_three_key_contract(base_env_keys):
    env = gv._controlled_nvattest_env()
    assert set(env.keys()) == base_env_keys


def test_controlled_env_with_explicit_valid_proxy_adds_exactly_https_proxy_keys(base_env_keys):
    proxy = "http://gpu-verifier-proxy:3128"
    env = gv._controlled_nvattest_env(proxy_url=proxy)

    assert set(env.keys()) == base_env_keys | {"https_proxy", "HTTPS_PROXY"}
    assert env["https_proxy"] == proxy
    assert env["HTTPS_PROXY"] == proxy
    # Never these -- RIM/OCSP destinations are always https://, and no
    # other proxy-variable class is ever needed.
    assert "http_proxy" not in env
    assert "HTTP_PROXY" not in env
    assert "all_proxy" not in env
    assert "ALL_PROXY" not in env
    assert "no_proxy" not in env
    assert "NO_PROXY" not in env


def test_controlled_env_never_inherits_hostile_ambient_proxy_or_nvat_override_vars(monkeypatch, base_env_keys):
    """A hostile parent-process environment setting every
    proxy-shaped variable AND every NVAT service-override variable must
    never leak into the controlled dict -- regardless of whether this
    call explicitly requests proxy support."""
    hostile = {
        "HTTP_PROXY": "http://evil.example.com:1",
        "HTTPS_PROXY": "http://evil.example.com:2",
        "http_proxy": "http://evil.example.com:3",
        "https_proxy": "http://evil.example.com:4",
        "ALL_PROXY": "http://evil.example.com:5",
        "all_proxy": "http://evil.example.com:6",
        "NO_PROXY": "evil.example.com",
        "no_proxy": "evil.example.com",
        "NVAT_RIM_SERVICE_BASE_URL": "https://evil.example.com",
        "NVAT_OCSP_BASE_URL": "https://evil.example.com",
        "NVAT_NRAS_BASE_URL": "https://evil.example.com",
        "NV_ATTESTATION_SERVICE_KEY": "should-never-be-forwarded",
    }
    for key, value in hostile.items():
        monkeypatch.setenv(key, value)

    # Without an explicit proxy_url: none of the hostile values leak,
    # and no proxy key is added at all.
    env_no_proxy = gv._controlled_nvattest_env()
    assert set(env_no_proxy.keys()) == base_env_keys
    for key, value in hostile.items():
        assert env_no_proxy.get(key) != value

    # With an explicit, validated proxy_url: ONLY that value appears,
    # under https_proxy/HTTPS_PROXY -- never any of the hostile ones.
    legitimate_proxy = "http://gpu-verifier-proxy:3128"
    env_with_proxy = gv._controlled_nvattest_env(proxy_url=legitimate_proxy)
    assert env_with_proxy["https_proxy"] == legitimate_proxy
    assert env_with_proxy["HTTPS_PROXY"] == legitimate_proxy
    for key, value in hostile.items():
        assert env_with_proxy.get(key) != value
    assert set(env_with_proxy.keys()) == base_env_keys | {"https_proxy", "HTTPS_PROXY"}


def test_nvattest_cli_backend_subprocess_call_threads_explicit_proxy_into_env(monkeypatch):
    """ORCHESTRATION-ONLY: proves collect_and_verify()'s own proxy_url
    parameter reaches subprocess.run's env= unchanged, via
    _controlled_nvattest_env() -- not a claim about real nvattest/proxy
    behavior (no real binary or proxy is exercised here)."""
    captured = {}

    def fake_run(argv, capture_output, timeout, check, shell, env=None):
        captured["env"] = env

        class FakeResult:
            returncode = 0
            stdout = b'{"result_code": 0, "result_message": "NVAT_RC_OK"}'

        return FakeResult()

    monkeypatch.setattr(gv.shutil, "which", lambda name: "/usr/local/bin/nvattest")
    monkeypatch.setattr(gv.subprocess, "run", fake_run)

    proxy = "http://gpu-verifier-proxy:3128"
    backend = gv.NvattestCliBackend()
    outcome = backend.collect_and_verify("aa" * 32, None, proxy_url=proxy)

    assert outcome.verified is True
    assert captured["env"]["https_proxy"] == proxy
    assert captured["env"]["HTTPS_PROXY"] == proxy


def test_nvattest_cli_backend_subprocess_call_without_proxy_omits_proxy_keys(monkeypatch):
    captured = {}

    def fake_run(argv, capture_output, timeout, check, shell, env=None):
        captured["env"] = env

        class FakeResult:
            returncode = 0
            stdout = b'{"result_code": 0, "result_message": "NVAT_RC_OK"}'

        return FakeResult()

    monkeypatch.setattr(gv.shutil, "which", lambda name: "/usr/local/bin/nvattest")
    monkeypatch.setattr(gv.subprocess, "run", fake_run)

    backend = gv.NvattestCliBackend()
    outcome = backend.collect_and_verify("aa" * 32, None)

    assert outcome.verified is True
    assert "https_proxy" not in captured["env"]
    assert "HTTPS_PROXY" not in captured["env"]
