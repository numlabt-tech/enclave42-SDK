"""tdx_verifier.py tests, split deliberately into two kinds:

1. REAL tests (no monkeypatching): pure bit-arithmetic/byte-offset
   functions exercised directly, and -- when dcap-qvl is installed --
   the REAL library's own rejection of malformed quote bytes. These
   test genuine behavior.

2. ORCHESTRATION tests (clearly labeled, using monkeypatch to fake the
   authenticity-verification step): prove verify_tdx_evidence()'s own
   control flow (the "ordering matters" gate) behaves correctly given
   a *controlled* authenticity outcome. These do NOT exercise real
   Intel DCAP cryptography and must never be read as doing so.

3. Composition tests: prove
   fetch_and_verify_quote_authenticity()'s translation of an injected
   dcap_runtime_subprocess.DcapRuntimeOutcome into TdxAuthenticityResult.
   Genuine, real cryptographic verification against dcap-qvl's own
   sample/tdx_quote and sample/tdx_quote_outdated fixtures IS proven --
   in dcap_runtime/tests/offline_verification.rs, not here, since that
   is where the actual verification call happens.
"""

import asyncio
import inspect

import pytest

from confidential.core.types import Dimension, DimensionState
from confidential.providers.backend_01 import tdx_verifier as tv
from confidential.providers.backend_01.dcap_runtime_subprocess import DcapRuntimeOutcome


# ---------------------------------------------------------------------
# 1. REAL tests
# ---------------------------------------------------------------------


def test_is_debug_enabled_bit0_set_little_endian():
    # 0x01 as the first byte -> bit 0 set -> debug enabled.
    assert tv.is_debug_enabled("01000000") is True


def test_is_debug_enabled_bit0_clear():
    assert tv.is_debug_enabled("00000000") is False


def test_is_debug_enabled_other_bits_set_but_bit0_clear_is_still_disabled():
    # 0x02 = bit 1 set, bit 0 clear.
    assert tv.is_debug_enabled("02000000") is False


def test_is_debug_enabled_requires_input():
    with pytest.raises(ValueError):
        tv.is_debug_enabled("")


def test_manual_offset_extraction_recovers_report_data_from_a_synthetic_buffer():
    """Proves the DOCUMENTED byte offsets (module header: TD report at
    quote[48:632], report_data at td_report[520:584]) are implemented
    correctly, using a synthetic buffer of the right size with a KNOWN
    value planted at the right offset -- this is real, deterministic
    byte-math, not a claim about any real quote's authenticity."""
    known_report_data_field = bytes(range(64))  # 64 distinct bytes, easy to spot-check
    quote = bytearray(48 + 584)
    td_report_start = 48
    quote[td_report_start + 520 : td_report_start + 520 + 64] = known_report_data_field
    result = tv._parse_quote_by_manual_offsets(bytes(quote))
    assert result.ok is True
    # Per the official doc's own extraction code, only the FIRST 32
    # bytes (64 hex chars) of the 64-byte report_data field hold the
    # SHA256(nonce + e2e_pubkey) binding -- the function correctly
    # truncates to that, so only the first 32 planted bytes are
    # expected back, not all 64.
    assert result.report_data_hex == known_report_data_field[:32].hex()
    assert len(result.report_data_hex) == 64


def test_manual_offset_extraction_rejects_too_short_buffer():
    result = tv._parse_quote_by_manual_offsets(b"\x00" * 10)
    assert result.ok is False


@pytest.mark.skipif(not tv.is_dcap_qvl_available(), reason="dcap-qvl not installed in this environment")
def test_real_dcap_qvl_rejects_malformed_quote_bytes():
    """Genuine negative-path test against the REAL dcap-qvl library --
    exercised directly against the installed package, not mocked."""
    result = tv.parse_quote_structurally(b"not a real TDX quote" * 4)
    assert result.ok is False
    assert result.error is not None


@pytest.mark.skipif(not tv.is_dcap_qvl_available(), reason="dcap-qvl not installed in this environment")
def test_real_dcap_qvl_verify_without_collateral_is_honestly_unavailable():
    """The offline path never contacts Intel's live PCS -- without caller-supplied
    offline collateral, authenticity verification is UNAVAILABLE, never
    silently skipped or faked as passing."""
    outcome = tv.verify_quote_authenticity(b"irrelevant bytes", collateral=None)
    assert outcome.verified is False
    assert outcome.unavailable_reason is not None


def test_verify_tdx_evidence_with_no_quote_bytes_is_unverified_not_failed_or_verified():
    result = tv.verify_tdx_evidence(None, "deadbeef")
    for dim in (Dimension.HARDWARE_TEE, Dimension.DEBUG_DISABLED, Dimension.PUBLIC_KEY_BINDING):
        assert result[dim].state is DimensionState.UNVERIFIED


def test_verify_tdx_evidence_with_malformed_quote_bytes_is_failed():
    result = tv.verify_tdx_evidence(b"garbage", "deadbeef")
    for dim in (Dimension.HARDWARE_TEE, Dimension.DEBUG_DISABLED, Dimension.PUBLIC_KEY_BINDING):
        assert result[dim].state is DimensionState.FAILED


def test_unverified_quote_authenticity_can_never_yield_verified_for_any_dimension():
    """Even if the STRUCTURAL parse succeeds, an unauthenticated quote
    (no collateral supplied AND no dcap_runtime binary available, as is
    always the case in the test environment) must never let
    debug_disabled/public_key_binding become VERIFIED -- this is the
    BAD-vs-GOOD ordering gate, proven with a
    real structural parse attempt against bytes that parse
    structurally-successfully-enough to reach the authenticity gate but
    have no real collateral/runtime behind them."""
    # Using the synthetic buffer from the manual-offset test above,
    # which the manual fallback parses successfully when dcap-qvl is
    # unavailable, OR that dcap-qvl itself would reject as not a real
    # quote -- either way, authenticity can never succeed without
    # collateral, so this asserts the invariant directly at the
    # orchestration level instead of depending on which parse path ran.
    quote = bytes(bytearray(48 + 584))
    result = tv.verify_tdx_evidence(quote, "deadbeef", collateral=None)
    assert result[Dimension.PUBLIC_KEY_BINDING].state is not DimensionState.VERIFIED
    assert result[Dimension.DEBUG_DISABLED].state is not DimensionState.VERIFIED
    assert result[Dimension.HARDWARE_TEE].state is not DimensionState.VERIFIED


def test_collateral_none_routes_through_dcap_runtime_not_offline_path(monkeypatch):
    """collateral=None must use the DCAP runtime-backed path
    (fetch_and_verify_quote_authenticity() / run_dcap_runtime()), never
    verify_quote_authenticity() (the offline path) -- proven by making
    the offline path explode if it's ever called, and injecting a
    dcap_runtime_runner that succeeds instead."""

    def _explode(*args, **kwargs):
        raise AssertionError("offline verify_quote_authenticity() must not be called when collateral=None")

    monkeypatch.setattr(tv, "verify_quote_authenticity", _explode)
    monkeypatch.setattr(
        tv,
        "parse_quote_structurally",
        lambda raw_quote: tv.TdxStructuralParse(ok=True, td_attributes_hex="00000000", report_data_hex="aa" * 32),
    )

    def fake_runner(raw_quote, now_secs):
        return DcapRuntimeOutcome(verified=True, status="UpToDate")

    result = tv.verify_tdx_evidence(b"irrelevant", "aa" * 32, collateral=None, dcap_runtime_runner=fake_runner)
    assert result[Dimension.HARDWARE_TEE].state is DimensionState.VERIFIED


def test_explicit_collateral_routes_through_offline_path_not_dcap_runtime(monkeypatch):
    """Explicit collateral must use verify_quote_authenticity() (the
    offline path), never the DCAP runtime path -- proven by making the
    runtime path explode if it's ever invoked."""

    def _explode(raw_quote, now_secs, **kwargs):
        raise AssertionError("dcap_runtime must not be invoked when explicit collateral is supplied")

    monkeypatch.setattr(tv, "run_dcap_runtime", _explode)
    monkeypatch.setattr(
        tv,
        "verify_quote_authenticity",
        lambda raw_quote, collateral=None, now_secs=None: tv.TdxAuthenticityResult(verified=True, status="UpToDate"),
    )
    monkeypatch.setattr(
        tv,
        "parse_quote_structurally",
        lambda raw_quote: tv.TdxStructuralParse(ok=True, td_attributes_hex="00000000", report_data_hex="aa" * 32),
    )

    result = tv.verify_tdx_evidence(b"irrelevant", "aa" * 32, collateral={"some": "offline-collateral"})
    assert result[Dimension.HARDWARE_TEE].state is DimensionState.VERIFIED


def test_dcap_runtime_unavailable_is_fail_closed_unverified(monkeypatch):
    """When collateral=None and the dcap_runtime binary/verification is
    unavailable or fails, authenticity must fail closed to UNVERIFIED --
    never FAILED (which would imply a proven-bad quote) and never
    VERIFIED."""
    monkeypatch.setattr(
        tv,
        "parse_quote_structurally",
        lambda raw_quote: tv.TdxStructuralParse(ok=True, td_attributes_hex="00000000", report_data_hex="aa" * 32),
    )

    def fake_runner(raw_quote, now_secs):
        return DcapRuntimeOutcome(verified=False, unavailable_reason="dcap_runtime binary not found on PATH")

    result = tv.verify_tdx_evidence(b"irrelevant", "aa" * 32, collateral=None, dcap_runtime_runner=fake_runner)
    assert result[Dimension.HARDWARE_TEE].state is DimensionState.UNVERIFIED
    assert result[Dimension.DEBUG_DISABLED].state is DimensionState.UNVERIFIED
    assert result[Dimension.PUBLIC_KEY_BINDING].state is DimensionState.UNVERIFIED


def test_dcap_runtime_runner_is_forwarded_to_fetch_and_verify(monkeypatch):
    """dcap_runtime_runner passed into verify_tdx_evidence() must be the
    exact callable fetch_and_verify_quote_authenticity() ends up
    invoking -- proves the wiring, not just the end DimensionState."""
    monkeypatch.setattr(
        tv,
        "parse_quote_structurally",
        lambda raw_quote: tv.TdxStructuralParse(ok=True, td_attributes_hex="00000000", report_data_hex="aa" * 32),
    )
    calls = []

    def fake_runner(raw_quote, now_secs):
        calls.append((raw_quote, now_secs))
        return DcapRuntimeOutcome(verified=True, status="UpToDate")

    tv.verify_tdx_evidence(b"the-quote-bytes", "aa" * 32, collateral=None, now_secs=999, dcap_runtime_runner=fake_runner)
    assert calls == [(b"the-quote-bytes", 999)]


def test_fetch_and_verify_quote_authenticity_has_no_real_await_expression():
    """Guard for the event-loop-safety fix: the async
    public wrapper must contain no actual `await` expression anywhere
    in its body -- it is async purely for interface stability, and its
    real logic must live entirely in the synchronous core
    (_fetch_and_verify_quote_authenticity_sync), which verify_tdx_evidence()
    is allowed to call directly without asyncio.run()."""
    import ast

    source = inspect.getsource(tv.fetch_and_verify_quote_authenticity)
    tree = ast.parse(source)
    awaits = [node for node in ast.walk(tree) if isinstance(node, ast.Await)]
    assert awaits == []


def test_verify_tdx_evidence_module_never_calls_asyncio_run():
    """Regression guard: verify_tdx_evidence() is reusable synchronous
    SDK/library code and must never call asyncio.run() or import
    asyncio at all -- a caller already running an event loop in its own
    thread would make asyncio.run() raise RuntimeError. AST-based (not
    a substring search) since the module's own docstrings legitimately
    discuss *why* asyncio.run() is avoided, in prose."""
    import ast
    import pathlib

    source = pathlib.Path(tv.__file__).read_text()
    tree = ast.parse(source)

    imported_names = {
        alias.name
        for node in ast.walk(tree)
        if isinstance(node, ast.Import)
        for alias in node.names
    }
    assert "asyncio" not in imported_names

    asyncio_run_calls = [
        node
        for node in ast.walk(tree)
        if isinstance(node, ast.Call)
        and isinstance(node.func, ast.Attribute)
        and node.func.attr == "run"
        and isinstance(node.func.value, ast.Name)
        and node.func.value.id == "asyncio"
    ]
    assert asyncio_run_calls == []


def test_async_wrapper_matches_sync_core_given_the_same_injected_runner():
    """fetch_and_verify_quote_authenticity() (async) must return the
    exact same result as _fetch_and_verify_quote_authenticity_sync()
    (the synchronous core it wraps) when given the same injected
    runner -- proves the wrapper adds no behavior of its own."""

    def fake_runner(raw_quote, now_secs):
        return DcapRuntimeOutcome(verified=True, status="UpToDate", reason_code="OK", collateral_source="primary")

    sync_result = tv._fetch_and_verify_quote_authenticity_sync(b"quote", now_secs=42, runner=fake_runner)
    async_result = asyncio.run(tv.fetch_and_verify_quote_authenticity(b"quote", now_secs=42, runner=fake_runner))

    assert async_result == sync_result
    assert async_result.verified is True
    assert async_result.status == "UpToDate"


def test_verify_tdx_evidence_works_from_inside_an_already_running_event_loop(monkeypatch):
    """The scenario this remediation exists to fix: a caller invoking
    verify_tdx_evidence() from a thread that already has its own
    asyncio event loop running. Previously this used asyncio.run()
    internally, which raises RuntimeError when called from inside a
    already-running loop. Proven here by invoking verify_tdx_evidence()
    synchronously from inside a coroutine that is itself already
    running under asyncio.run() -- must not raise, and must still use
    the injected DCAP runner correctly."""
    monkeypatch.setattr(
        tv,
        "parse_quote_structurally",
        lambda raw_quote: tv.TdxStructuralParse(ok=True, td_attributes_hex="00000000", report_data_hex="aa" * 32),
    )
    calls = []

    def fake_runner(raw_quote, now_secs):
        calls.append((raw_quote, now_secs))
        return DcapRuntimeOutcome(verified=True, status="UpToDate")

    async def _call_verify_tdx_evidence_from_within_a_running_loop():
        # This coroutine is executing WHILE asyncio.run()'s own event
        # loop is running -- calling a function here that itself called
        # asyncio.run() would raise
        # "RuntimeError: asyncio.run() cannot be called from a running
        # event loop". verify_tdx_evidence() must not do that.
        return tv.verify_tdx_evidence(
            b"irrelevant", "aa" * 32, collateral=None, now_secs=777, dcap_runtime_runner=fake_runner
        )

    result = asyncio.run(_call_verify_tdx_evidence_from_within_a_running_loop())

    assert result[Dimension.HARDWARE_TEE].state is DimensionState.VERIFIED
    assert calls == [(b"irrelevant", 777)]


# ---------------------------------------------------------------------
# 1b. now_secs defaulting bug fix. Root cause of the
#     "TCBInfo issue date is in the future" failure: since
#     ConfidentialBackendVerifier.verify() never passes now_secs at
#     all, `now_secs or 0` silently verified every real production
#     quote's collateral against Unix epoch (1970) instead of the
#     actual current time. Fixed to `now_secs if now_secs is not None
#     else int(time.time())`. These tests do NOT change which DCAP
#     path is used (still the controlled Rust dcap_runtime subprocess)
#     and do NOT introduce any direct dcap_qvl.get_collateral_and_verify()
#     call.
# ---------------------------------------------------------------------


def test_now_secs_none_uses_real_wall_clock_time_not_epoch(monkeypatch):
    monkeypatch.setattr(tv.time, "time", lambda: 1234567890.0)
    calls = []

    def fake_runner(raw_quote, now_secs):
        calls.append(now_secs)
        return DcapRuntimeOutcome(verified=True, status="UpToDate")

    tv._fetch_and_verify_quote_authenticity_sync(b"quote", now_secs=None, runner=fake_runner)
    assert calls == [1234567890]


def test_now_secs_explicit_zero_is_preserved_not_overridden(monkeypatch):
    """A caller that explicitly passes now_secs=0 on purpose (e.g. a
    test deliberately proving epoch-time behavior) must still get
    exactly 0 -- only the *absence* of now_secs (None) should fall back
    to the real wall clock."""
    monkeypatch.setattr(tv.time, "time", lambda: 1234567890.0)
    calls = []

    def fake_runner(raw_quote, now_secs):
        calls.append(now_secs)
        return DcapRuntimeOutcome(verified=True, status="UpToDate")

    tv._fetch_and_verify_quote_authenticity_sync(b"quote", now_secs=0, runner=fake_runner)
    assert calls == [0]


def test_now_secs_explicit_nonzero_is_unchanged(monkeypatch):
    monkeypatch.setattr(tv.time, "time", lambda: 1234567890.0)
    calls = []

    def fake_runner(raw_quote, now_secs):
        calls.append(now_secs)
        return DcapRuntimeOutcome(verified=True, status="UpToDate")

    tv._fetch_and_verify_quote_authenticity_sync(b"quote", now_secs=555, runner=fake_runner)
    assert calls == [555]


def test_verify_tdx_evidence_production_call_shape_passes_real_now_secs_to_run_dcap_runtime(monkeypatch):
    """End-to-end proof using the EXACT call shape
    ConfidentialBackendVerifier.verify() actually uses --
    verify_tdx_evidence(quote_bytes, expected_report_data_hex), with no
    now_secs argument at all -- confirming that shape now reaches
    run_dcap_runtime with a real, current wall-clock now_secs instead
    of silently defaulting to epoch 0, and that it still goes through
    run_dcap_runtime (the controlled Rust path), not any direct
    dcap_qvl call."""
    monkeypatch.setattr(tv.time, "time", lambda: 1234567890.0)
    monkeypatch.setattr(
        tv,
        "parse_quote_structurally",
        lambda raw_quote: tv.TdxStructuralParse(ok=True, td_attributes_hex="00000000", report_data_hex="aa" * 32),
    )
    calls = []

    def fake_run_dcap_runtime(raw_quote, now_secs, **kwargs):
        calls.append(now_secs)
        return DcapRuntimeOutcome(verified=True, status="UpToDate")

    monkeypatch.setattr(tv, "run_dcap_runtime", fake_run_dcap_runtime)

    result = tv.verify_tdx_evidence(b"irrelevant", "aa" * 32)

    assert result[Dimension.HARDWARE_TEE].state is DimensionState.VERIFIED
    assert calls == [1234567890]


def test_fail_closed_behavior_unchanged_after_now_secs_fix(monkeypatch):
    """The now_secs fix must not weaken fail-closed behavior: a
    real-clock now_secs plus a failing/unavailable runtime must still
    yield UNVERIFIED across all three TDX dimensions."""
    monkeypatch.setattr(tv.time, "time", lambda: 1234567890.0)
    monkeypatch.setattr(
        tv,
        "parse_quote_structurally",
        lambda raw_quote: tv.TdxStructuralParse(ok=True, td_attributes_hex="00000000", report_data_hex="aa" * 32),
    )

    def fake_run_dcap_runtime(raw_quote, now_secs, **kwargs):
        return DcapRuntimeOutcome(verified=False, unavailable_reason="dcap_runtime binary not found on PATH")

    monkeypatch.setattr(tv, "run_dcap_runtime", fake_run_dcap_runtime)

    result = tv.verify_tdx_evidence(b"irrelevant", "aa" * 32)
    assert result[Dimension.HARDWARE_TEE].state is DimensionState.UNVERIFIED
    assert result[Dimension.DEBUG_DISABLED].state is DimensionState.UNVERIFIED
    assert result[Dimension.PUBLIC_KEY_BINDING].state is DimensionState.UNVERIFIED


def test_no_direct_get_collateral_and_verify_call_in_production_module():
    """Explicit proof of a design decision: this module
    must never call dcap_qvl.get_collateral_and_verify()/get_collateral()
    directly -- that path stays removed from production (it cannot
    disable redirect-following or proxy inheritance). Only the now_secs
    defaulting bug was fixed; the DCAP path/architecture is unchanged."""
    import ast
    import pathlib

    source = pathlib.Path(tv.__file__).read_text()
    tree = ast.parse(source)

    forbidden_calls = [
        node
        for node in ast.walk(tree)
        if isinstance(node, ast.Call)
        and isinstance(node.func, ast.Attribute)
        and node.func.attr in ("get_collateral_and_verify", "get_collateral")
    ]
    assert forbidden_calls == []


# ---------------------------------------------------------------------
# 2. ORCHESTRATION-ONLY tests (monkeypatched authenticity result) --
#    NOT proof of real Intel DCAP cryptographic verification.
# ---------------------------------------------------------------------


def _fake_authenticity_success(monkeypatch):
    """Fakes a successful authenticity result for the default
    collateral=None path, i.e. the DCAP runtime path -- verify_tdx_evidence()
    routes collateral=None through fetch_and_verify_quote_authenticity(),
    which defaults to run_dcap_runtime() when no runner is injected, so
    that is the seam faked here."""
    monkeypatch.setattr(
        tv,
        "run_dcap_runtime",
        lambda raw_quote, now_secs, **kwargs: DcapRuntimeOutcome(verified=True, status="UpToDate"),
    )


def test_orchestration_debug_enabled_yields_failed_debug_disabled_dimension(monkeypatch):
    _fake_authenticity_success(monkeypatch)
    monkeypatch.setattr(
        tv,
        "parse_quote_structurally",
        lambda raw_quote: tv.TdxStructuralParse(ok=True, td_attributes_hex="01000000", report_data_hex="aa" * 32),
    )
    result = tv.verify_tdx_evidence(b"irrelevant", "aa" * 32)
    assert result[Dimension.DEBUG_DISABLED].state is DimensionState.FAILED
    assert result[Dimension.HARDWARE_TEE].state is DimensionState.VERIFIED


def test_orchestration_debug_disabled_yields_verified_debug_disabled_dimension(monkeypatch):
    _fake_authenticity_success(monkeypatch)
    monkeypatch.setattr(
        tv,
        "parse_quote_structurally",
        lambda raw_quote: tv.TdxStructuralParse(ok=True, td_attributes_hex="00000000", report_data_hex="aa" * 32),
    )
    result = tv.verify_tdx_evidence(b"irrelevant", "aa" * 32)
    assert result[Dimension.DEBUG_DISABLED].state is DimensionState.VERIFIED


def test_orchestration_matching_report_data_yields_verified_public_key_binding(monkeypatch):
    _fake_authenticity_success(monkeypatch)
    monkeypatch.setattr(
        tv,
        "parse_quote_structurally",
        lambda raw_quote: tv.TdxStructuralParse(ok=True, td_attributes_hex="00000000", report_data_hex="bb" * 32),
    )
    result = tv.verify_tdx_evidence(b"irrelevant", "bb" * 32)
    assert result[Dimension.PUBLIC_KEY_BINDING].state is DimensionState.VERIFIED


def test_orchestration_mismatched_report_data_yields_failed_public_key_binding(monkeypatch):
    _fake_authenticity_success(monkeypatch)
    monkeypatch.setattr(
        tv,
        "parse_quote_structurally",
        lambda raw_quote: tv.TdxStructuralParse(ok=True, td_attributes_hex="00000000", report_data_hex="bb" * 32),
    )
    result = tv.verify_tdx_evidence(b"irrelevant", "cc" * 32)  # expected differs from actual
    assert result[Dimension.PUBLIC_KEY_BINDING].state is DimensionState.FAILED


# ---------------------------------------------------------------------
# 3. fetch_and_verify_quote_authenticity() composition
#    tests. The Rust dcap_runtime helper performs
#    BOTH collateral fetch AND cryptographic verification in a single
#    subprocess call -- so there is exactly one seam to inject at: the
#    `runner` callable, which returns a
#    dcap_runtime_subprocess.DcapRuntimeOutcome. These tests prove
#    fetch_and_verify_quote_authenticity()'s own translation of that
#    outcome into TdxAuthenticityResult; genuine, real Rust-binary
#    behavior (redirect/proxy/destination policy, actual dcap-qvl
#    verification against genuine fixtures) is proven separately and
#    far more rigorously in dcap_runtime/tests/*.rs (including tests
#    using dcap-qvl's own genuine sample/tdx_quote and
#    sample/tdx_quote_outdated fixtures).
# ---------------------------------------------------------------------

def _run(coro):
    return asyncio.run(coro)


def test_fetch_and_verify_runner_failure_is_unverified_with_reason_preserved():
    def fake_runner(raw_quote, now_secs):
        return DcapRuntimeOutcome(verified=False, unavailable_reason="dcap_runtime binary not found on PATH")

    result = _run(tv.fetch_and_verify_quote_authenticity(b"irrelevant", runner=fake_runner))
    assert result.verified is False
    assert result.unavailable_reason == "dcap_runtime binary not found on PATH"


def test_fetch_and_verify_runner_success_translates_status_and_verified():
    captured = {}

    def fake_runner(raw_quote, now_secs):
        captured["raw_quote"] = raw_quote
        captured["now_secs"] = now_secs
        return DcapRuntimeOutcome(verified=True, status="UpToDate", reason_code="OK", collateral_source="primary")

    result = _run(tv.fetch_and_verify_quote_authenticity(b"the-real-quote-bytes", now_secs=12345, runner=fake_runner))
    assert result.verified is True
    assert result.status == "UpToDate"
    assert captured["raw_quote"] == b"the-real-quote-bytes"
    assert captured["now_secs"] == 12345


def test_fetch_and_verify_runner_reports_verification_failure_distinct_from_unavailable():
    """Distinguishes an availability/transport problem
    (unavailable_reason) from a genuine cryptographic/policy rejection
    (error) -- both must yield verified=False, but the reason field
    used differs, matching TdxAuthenticityResult's own existing
    distinction (see verify_quote_authenticity() above)."""

    def fake_runner(raw_quote, now_secs):
        return DcapRuntimeOutcome(verified=False, reason_code="VERIFICATION_FAILED", detail="Cached keys are not allowed by policy")

    result = _run(tv.fetch_and_verify_quote_authenticity(b"quote", runner=fake_runner))
    assert result.verified is False
    assert result.error == "Cached keys are not allowed by policy"
    assert result.unavailable_reason is None


def test_fetch_and_verify_default_runner_is_run_dcap_runtime():
    """Structural guard: without an injected runner, this function must
    call the REAL dcap_runtime_subprocess.run_dcap_runtime -- proven
    here via monkeypatching that exact target and confirming it (not
    some other path) is invoked, still without any real subprocess/
    network call."""
    calls = []

    def fake_run_dcap_runtime(raw_quote, now_secs, **kwargs):
        calls.append((raw_quote, now_secs))
        return DcapRuntimeOutcome(verified=False, unavailable_reason="binary not found (test)")

    import confidential.providers.backend_01.tdx_verifier as tv_module

    original = tv_module.run_dcap_runtime
    tv_module.run_dcap_runtime = fake_run_dcap_runtime
    try:
        result = _run(tv.fetch_and_verify_quote_authenticity(b"quote", now_secs=42))
    finally:
        tv_module.run_dcap_runtime = original

    assert result.verified is False
    assert calls == [(b"quote", 42)]


# --- Authenticated TD fields from dcap_runtime ------------------------------
# dcap_runtime reports report_data/td_attributes read from the quote it has
# just verified. They let DEBUG_DISABLED/PUBLIC_KEY_BINDING be decided on
# platforms where the Python dcap-qvl package is not installed (the manual
# offset fallback has no td_attributes), and must agree with any structural
# parse.

_EXPECTED = "ab" * 32
_AUTH_RD = _EXPECTED + "cd" * 32


def _manual_fallback_parse(monkeypatch, report_data_hex=_EXPECTED):
    monkeypatch.setattr(
        tv,
        "parse_quote_structurally",
        lambda raw_quote: tv.TdxStructuralParse(ok=True, td_attributes_hex=None, report_data_hex=report_data_hex),
    )


def _runner(**fields):
    def fake_runner(raw_quote, now_secs):
        return DcapRuntimeOutcome(verified=True, status="UpToDate", **fields)

    return fake_runner


def test_authenticated_fields_verify_debug_and_binding_without_python_dcap_qvl(monkeypatch):
    _manual_fallback_parse(monkeypatch)
    runner = _runner(report_data_hex=_AUTH_RD, td_attributes_hex="0000001000000000")
    result = tv.verify_tdx_evidence(b"q", _EXPECTED, dcap_runtime_runner=runner)
    assert result[Dimension.HARDWARE_TEE].state is DimensionState.VERIFIED
    assert result[Dimension.DEBUG_DISABLED].state is DimensionState.VERIFIED
    assert result[Dimension.PUBLIC_KEY_BINDING].state is DimensionState.VERIFIED


def test_authenticated_debug_bit_set_fails_debug_disabled(monkeypatch):
    _manual_fallback_parse(monkeypatch)
    runner = _runner(report_data_hex=_AUTH_RD, td_attributes_hex="0100000000000000")
    result = tv.verify_tdx_evidence(b"q", _EXPECTED, dcap_runtime_runner=runner)
    assert result[Dimension.DEBUG_DISABLED].state is DimensionState.FAILED


def test_authenticated_report_data_mismatch_fails_binding(monkeypatch):
    _manual_fallback_parse(monkeypatch, report_data_hex=None)
    runner = _runner(report_data_hex="ef" * 64, td_attributes_hex="0000000000000000")
    result = tv.verify_tdx_evidence(b"q", _EXPECTED, dcap_runtime_runner=runner)
    assert result[Dimension.PUBLIC_KEY_BINDING].state is DimensionState.FAILED


@pytest.mark.parametrize(
    "parsed",
    [
        tv.TdxStructuralParse(ok=True, td_attributes_hex=None, report_data_hex="ee" * 32),
        tv.TdxStructuralParse(ok=True, td_attributes_hex="0100000000000000", report_data_hex=_EXPECTED),
    ],
)
def test_structural_parse_disagreeing_with_authenticated_quote_fails_closed(monkeypatch, parsed):
    monkeypatch.setattr(tv, "parse_quote_structurally", lambda raw_quote: parsed)
    runner = _runner(report_data_hex=_AUTH_RD, td_attributes_hex="0000000000000000")
    result = tv.verify_tdx_evidence(b"q", _EXPECTED, dcap_runtime_runner=runner)
    assert result[Dimension.DEBUG_DISABLED].state is DimensionState.FAILED
    assert result[Dimension.PUBLIC_KEY_BINDING].state is DimensionState.FAILED


def test_full_length_structural_report_data_agreeing_with_authenticated_is_accepted(monkeypatch):
    monkeypatch.setattr(
        tv,
        "parse_quote_structurally",
        lambda raw_quote: tv.TdxStructuralParse(ok=True, td_attributes_hex="0000000000000000", report_data_hex=_AUTH_RD),
    )
    runner = _runner(report_data_hex=_AUTH_RD, td_attributes_hex="0000000000000000")
    result = tv.verify_tdx_evidence(b"q", _EXPECTED, dcap_runtime_runner=runner)
    assert result[Dimension.DEBUG_DISABLED].state is DimensionState.VERIFIED
    assert result[Dimension.PUBLIC_KEY_BINDING].state is DimensionState.VERIFIED


def test_without_authenticated_fields_the_manual_fallback_stays_unverified_for_debug(monkeypatch):
    _manual_fallback_parse(monkeypatch)
    result = tv.verify_tdx_evidence(b"q", _EXPECTED, dcap_runtime_runner=_runner())
    assert result[Dimension.DEBUG_DISABLED].state is DimensionState.UNVERIFIED
