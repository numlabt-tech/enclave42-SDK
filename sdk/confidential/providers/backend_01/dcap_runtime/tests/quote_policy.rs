//! Isolates individual `QuotePolicy` predicates against
//! `dcap_runtime::production_quote_policy()` -- the EXACT policy object
//! this crate's real verification path uses (see that function's
//! own doc comment in src/lib.rs), never a hand-copied duplicate that
//! could drift out of sync with the shipped policy.
//!
//! Uses dcap-qvl's own public `Policy::validate(&QuoteClaims)` trait
//! method directly against a synthetic `QuoteClaims`, mirroring
//! dcap-qvl's OWN internal test methodology for isolating exactly one
//! predicate at a time (see the pinned dependency's own
//! src/policy/simple.rs test module, e.g. `policy_rejects_cached_keys_true`,
//! `policy_allows_dynamic_platform_when_configured`,
//! `policy_collateral_expired_rejects`). This is not a reimplementation
//! of any DCAP protocol or cryptographic logic -- it is dcap-qvl's own
//! public, documented policy-validation API, applied to test-only
//! synthetic claims data. Genuine cryptographic verification against
//! real fixtures is proven separately in tests/offline_verification.rs.

use dcap_qvl::quote::{EnclaveReport, Header, Report};
use dcap_qvl::{
    PckCertFlag, PckIdentity, PlatformInfo, Policy, QeInfo, QeTcb, QeTcbLevel, QuoteClaims, Tcb, TcbComponents,
    TcbLevel, TcbStatus, TcbVerdict,
};

/// Mirrors dcap-qvl's own internal `make_test_claims()` test fixture
/// (src/policy/simple.rs) field-for-field, via dcap-qvl's own public
/// types -- a genuinely UpToDate, zero-advisory, all-platform-flags-
/// Undefined baseline that `QuotePolicy::strict()` accepts outright, so
/// each test below can flip exactly one field to isolate exactly one
/// predicate.
fn baseline_claims(tcb_status: TcbStatus) -> QuoteClaims {
    let sgx_report = EnclaveReport {
        cpu_svn: [0u8; 16],
        misc_select: 0,
        reserved1: [0u8; 28],
        attributes: [0u8; 16],
        mr_enclave: [0u8; 32],
        reserved2: [0u8; 32],
        mr_signer: [0u8; 32],
        reserved3: [0u8; 96],
        isv_prod_id: 0,
        isv_svn: 0,
        reserved4: [0u8; 60],
        report_data: [0u8; 64],
    };

    QuoteClaims {
        claims_version: 1,
        header: Header {
            version: 3,
            attestation_key_type: 2,
            tee_type: 0,
            qe_svn: 0,
            pce_svn: 0,
            qe_vendor_id: [0; 16],
            user_data: [0; 20],
        },
        tee_type: 0,
        tcb: TcbVerdict { status: tcb_status, advisory_ids: vec![], eval_data_number: 17 },
        platform: PlatformInfo {
            tcb_level: TcbLevel {
                tcb: Tcb { sgx_components: vec![TcbComponents { svn: 0 }; 16], tdx_components: vec![], pce_svn: 13 },
                tcb_date: "2023-07-22T00:00:00Z".to_string(),
                tcb_status,
                advisory_ids: vec![],
            },
            tcb_date_tag: 1_690_000_000,
            pck: PckIdentity {
                ppid: vec![0u8; 16],
                cpu_svn: [0u8; 16],
                pce_svn: 13,
                pce_id: vec![0u8; 2],
                fmspc: [0u8; 6],
                sgx_type: 0,
                platform_instance_id: None,
                dynamic_platform: PckCertFlag::Undefined,
                cached_keys: PckCertFlag::Undefined,
                smt_enabled: PckCertFlag::Undefined,
                platform_provider_id: None,
            },
            root_key_id: vec![0u8; 48],
            pck_crl_num: 1,
            root_ca_crl_num: 1,
        },
        qe: QeInfo {
            tcb_level: QeTcbLevel {
                tcb: QeTcb { isvsvn: 8 },
                tcb_date: "2024-03-13T00:00:00Z".to_string(),
                tcb_status: TcbStatus::UpToDate,
                advisory_ids: vec![],
            },
            report: sgx_report.clone(),
            tcb_eval_data_number: 17,
        },
        report: Report::SgxEnclave(sgx_report),
        earliest_issue_date: 1_690_000_000,
        latest_issue_date: 1_690_100_000,
        earliest_expiration_date: 1_703_000_000, // ~2023-12-19
        qe_iden_earliest_issue_date: 1_690_000_000,
        qe_iden_latest_issue_date: 1_690_100_000,
        qe_iden_earliest_expiration_date: 1_703_000_000,
    }
}

const NOW: u64 = 1_702_000_000; // within baseline_claims()'s collateral window

#[test]
fn production_policy_accepts_the_undefined_platform_flags_baseline() {
    let data = baseline_claims(TcbStatus::UpToDate);
    let policy = dcap_runtime::production_quote_policy(NOW);
    assert!(policy.validate(&data).is_ok());
}

#[test]
fn production_policy_accepts_cached_keys_true() {
    let mut data = baseline_claims(TcbStatus::UpToDate);
    data.platform.pck.cached_keys = PckCertFlag::True;
    let policy = dcap_runtime::production_quote_policy(NOW);
    assert!(
        policy.validate(&data).is_ok(),
        "production policy must accept cached_keys=true (the deliberate relaxation this patch adds)"
    );
}

#[test]
fn production_policy_accepts_cached_keys_false() {
    let mut data = baseline_claims(TcbStatus::UpToDate);
    data.platform.pck.cached_keys = PckCertFlag::False;
    let policy = dcap_runtime::production_quote_policy(NOW);
    assert!(
        policy.validate(&data).is_ok(),
        "cached_keys=false must never be rejected -- allow_cached_keys(true) only ever affects the True case"
    );
}

#[test]
fn production_policy_accepts_dynamic_platform_true() {
    let mut data = baseline_claims(TcbStatus::UpToDate);
    data.platform.pck.dynamic_platform = PckCertFlag::True;
    let policy = dcap_runtime::production_quote_policy(NOW);
    assert!(policy.validate(&data).is_ok(), "dynamic_platform=true must remain accepted (pre-existing relaxation)");
}

#[test]
fn production_policy_accepts_smt_enabled_true() {
    let mut data = baseline_claims(TcbStatus::UpToDate);
    data.platform.pck.smt_enabled = PckCertFlag::True;
    let policy = dcap_runtime::production_quote_policy(NOW);
    assert!(
        policy.validate(&data).is_ok(),
        "production policy must accept smt_enabled=true (the third deliberate relaxation this patch adds, \
         now backed by live blocking evidence)"
    );
}

#[test]
fn production_policy_accepts_all_three_relaxed_flags_simultaneously() {
    let mut data = baseline_claims(TcbStatus::UpToDate);
    data.platform.pck.dynamic_platform = PckCertFlag::True;
    data.platform.pck.cached_keys = PckCertFlag::True;
    data.platform.pck.smt_enabled = PckCertFlag::True;
    let policy = dcap_runtime::production_quote_policy(NOW);
    assert!(policy.validate(&data).is_ok());
}

#[test]
fn production_policy_rejects_non_uptodate_status() {
    let data = baseline_claims(TcbStatus::OutOfDate);
    let policy = dcap_runtime::production_quote_policy(NOW);
    assert!(policy.validate(&data).is_err(), "non-UpToDate TCB status must remain rejected under strict()");
}

#[test]
fn production_policy_rejects_expired_collateral() {
    let mut data = baseline_claims(TcbStatus::UpToDate);
    // Collateral's own expiration window (earliest_expiration_date) is
    // now in the past relative to `now` -- must fail closed regardless
    // of TCB status or any platform flag.
    data.earliest_expiration_date = NOW - 1;
    let policy = dcap_runtime::production_quote_policy(NOW);
    let err = policy.validate(&data).unwrap_err().to_string();
    assert!(err.contains("expired") || err.contains("Expired"), "expected a collateral-expiry rejection, got: {err}");
}

#[test]
fn production_policy_advisory_id_handling_is_unchanged() {
    // production_quote_policy() has never called .reject_advisory() --
    // allow_smt(true) does not touch advisory-ID
    // handling at all, so a quote carrying an advisory ID must still be
    // accepted exactly as before (the rejection blacklist remains
    // empty). Exercises the actual check path
    // (Policy::validate reads platform.tcb_level.advisory_ids /
    // qe.tcb_level.advisory_ids, not the merged tcb.advisory_ids field).
    let mut data = baseline_claims(TcbStatus::UpToDate);
    data.platform.tcb_level.advisory_ids = vec!["INTEL-SA-00000".to_string()];
    let policy = dcap_runtime::production_quote_policy(NOW);
    assert!(
        policy.validate(&data).is_ok(),
        "advisory-ID handling must be unchanged by this patch (empty rejection blacklist, as before)"
    );
}
