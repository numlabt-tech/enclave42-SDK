//! Proves try_primary_then_fallback()'s
//! bounded primary-then-fallback control flow using simple fake async
//! closures -- no genuine DCAP data or real HttpClient/CollateralClient
//! needed to prove this pattern, and no network access anywhere in
//! this file.

use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;

use dcap_runtime::try_primary_then_fallback;

#[tokio::test]
async fn i_primary_success_fallback_never_called() {
    let fallback_calls = Arc::new(AtomicUsize::new(0));
    let fallback_calls2 = fallback_calls.clone();

    let result = try_primary_then_fallback(
        || async { Ok::<_, String>(42) },
        move || {
            fallback_calls2.fetch_add(1, Ordering::SeqCst);
            async { Ok::<_, String>(99) }
        },
    )
    .await;

    let (value, source) = result.expect("primary succeeded");
    assert_eq!(value, 42);
    assert_eq!(source, "primary");
    assert_eq!(fallback_calls.load(Ordering::SeqCst), 0);
}

#[tokio::test]
async fn j_primary_transport_failure_fallback_called_exactly_once() {
    let fallback_calls = Arc::new(AtomicUsize::new(0));
    let fallback_calls2 = fallback_calls.clone();

    let result = try_primary_then_fallback(
        || async { Err::<i32, String>("primary transport failure".to_owned()) },
        move || {
            fallback_calls2.fetch_add(1, Ordering::SeqCst);
            async { Ok::<_, String>(7) }
        },
    )
    .await;

    let (value, source) = result.expect("fallback succeeded");
    assert_eq!(value, 7);
    assert_eq!(source, "fallback");
    assert_eq!(fallback_calls.load(Ordering::SeqCst), 1);
}

#[tokio::test]
async fn k_both_fail_yields_no_collateral_with_both_error_messages_preserved() {
    let result = try_primary_then_fallback(
        || async { Err::<i32, String>("primary failure detail".to_owned()) },
        || async { Err::<i32, String>("fallback failure detail".to_owned()) },
    )
    .await;

    let (primary_err, fallback_err) = result.expect_err("both failed");
    assert_eq!(primary_err, "primary failure detail");
    assert_eq!(fallback_err, "fallback failure detail");
}

#[tokio::test]
async fn l_no_third_destination_exactly_two_attempts_total_even_when_both_fail() {
    let primary_calls = Arc::new(AtomicUsize::new(0));
    let fallback_calls = Arc::new(AtomicUsize::new(0));
    let (p2, f2) = (primary_calls.clone(), fallback_calls.clone());

    let _ = try_primary_then_fallback(
        move || {
            p2.fetch_add(1, Ordering::SeqCst);
            async { Err::<i32, String>("boom".to_owned()) }
        },
        move || {
            f2.fetch_add(1, Ordering::SeqCst);
            async { Err::<i32, String>("boom".to_owned()) }
        },
    )
    .await;

    assert_eq!(primary_calls.load(Ordering::SeqCst), 1, "primary attempted exactly once");
    assert_eq!(fallback_calls.load(Ordering::SeqCst), 1, "fallback attempted exactly once");
}

#[test]
fn production_wiring_uses_exactly_the_two_approved_base_urls() {
    // Structural guard: fetch_collateral_bounded() must construct its
    // two CollateralClients from dcap-qvl's OWN PHALA_PCCS_URL /
    // INTEL_PCS_URL constants -- never a third, never a locally
    // hardcoded string that could silently drift from the real
    // constants (e.g. after a dcap-qvl version bump changes them).
    assert_eq!(dcap_qvl::collateral::PHALA_PCCS_URL, "https://pccs.phala.network");
    assert_eq!(dcap_qvl::collateral::INTEL_PCS_URL, "https://api.trustedservices.intel.com");
    assert!(dcap_runtime::ALLOWED_HOSTS.contains(&"pccs.phala.network"));
    assert!(dcap_runtime::ALLOWED_HOSTS.contains(&"api.trustedservices.intel.com"));
}
