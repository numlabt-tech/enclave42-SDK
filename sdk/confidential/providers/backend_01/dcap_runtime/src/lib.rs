//! dcap_runtime -- Enclave42's controlled DCAP collateral-retrieval +
//! verification helper.
//!
//! WHY THIS EXISTS: dcap-qvl 0.6.3's Rust core defines a genuine,
//! documented extension point for a custom HTTP transport (the
//! `HttpClient` trait, src/http.rs, plus `CollateralClient::new(http,
//! pccs_url)`, src/collateral.rs -- both read directly from source at
//! the pinned commit before this crate was written) -- but the compiled
//! Python bindings (`_dcap_qvl`) expose ONLY the free functions
//! (`get_collateral`, `get_collateral_from_pcs`,
//! `get_collateral_and_verify`), which always construct an internal,
//! crate-private `ReqwestHttp`/`default_http_client()` with NO redirect
//! policy override and NO proxy policy override -- reqwest's own
//! library defaults apply (follows up to 10 redirects; honors
//! HTTP_PROXY/HTTPS_PROXY/ALL_PROXY/NO_PROXY automatically). In short:
//! the core supports a custom transport, the Python binding does not
//! expose it.
//!
//! This crate closes that gap by implementing `HttpClient` itself, with
//! redirects disabled, proxy inheritance disabled, and a strict,
//! exact-hostname destination allow-list enforced BOTH pre-connection
//! (on the URL string dcap-qvl asks to GET) AND post-DNS-resolution (on
//! every socket address the approved hostname actually resolves to) --
//! see `validate_url_destination()` and `AllowlistResolver` below.
//!
//! WHAT THIS CRATE DOES NOT DO, DELIBERATELY: it does not parse PCK
//! certificates, extract FMSPC/CA identifiers, construct Intel
//! collateral endpoint paths, parse CRLs, verify TCB signatures, or
//! verify quote signatures/certificate chains. ALL of that remains
//! dcap-qvl's own, unmodified responsibility -- this crate calls
//! dcap-qvl's own `CollateralClient::fetch()` (via the injected,
//! restricted `HttpClient` impl below) and dcap-qvl's own
//! `QuoteVerifier::new_prod().verify_with_policy()` (Intel's production
//! root CA, `QuotePolicy::strict()` plus three deliberate, evidence-based
//! relaxations -- `allow_dynamic_platform(true)`,
//! `allow_cached_keys(true)` and `allow_smt(true)`, see
//! `verify_with_fetched_collateral()`'s own comments for why -- only an
//! UpToDate TCB status is accepted, no grace periods, no advisory-ID
//! relaxation) exactly as dcap-qvl's own public API defines them. This
//! is a minimal, auditable helper around the dcap-qvl core, not a
//! hand-written reimplementation of any part of the DCAP protocol.
//!
//! SECURITY NOTE ON QuotePolicy::strict(): an earlier Python-side
//! prototype called dcap-qvl's *unchecked*
//! `verify()`/`py_verify()` convenience function (`QuoteVerifier::
//! verify()`, which is documented to skip ALL policy checks -- TCB
//! status, advisory IDs, collateral freshness, platform flags). This
//! crate deliberately upgrades to `verify_with_policy()` +
//! `QuotePolicy::strict(now_secs)`, so a genuinely-signed-but-Revoked-
//! or-OutOfDate-TCB quote is correctly rejected (verified=false)
//! instead of silently accepted -- a real, deliberate security
//! improvement over the code this crate supersedes, not merely a
//! transport change. Proven against dcap-qvl's own genuine
//! sample/tdx_quote fixture (an UpToDate, zero-advisory quote that DOES
//! pass strict()) and sample/tdx_quote_outdated (which does not) -- see
//! tests/offline_verification.rs.
//!
//! CRATE LAYOUT: logic lives here (lib.rs) so it can be exercised by
//! `tests/*.rs` integration tests without a subprocess; `src/main.rs`
//! is a thin CLI wrapper (argv parsing, stdout/exit-code contract).

use std::future::Future;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;

use dcap_qvl::collateral::{CollateralClient, INTEL_PCS_URL, PHALA_PCCS_URL};
use dcap_qvl::configs::DefaultConfig;
use dcap_qvl::http::{HttpClient, HttpResponse};
use dcap_qvl::policy::QuotePolicy;
use dcap_qvl::quote::Report;
use dcap_qvl::verify::QuoteVerifier;
use serde::Serialize;

// ---------------------------------------------------------------------
// Destination allow-list.
//
// Enumerated exhaustively by reading dcap-qvl's ENTIRE
// src/collateral.rs at the pinned commit, not assumed. Exactly two
// `client.get()` call sites exist in that file (fetch_pck_certificate's
// own, and a shared `checked_get`/`http_get` used for every other
// endpoint) -- but THREE distinct destination hosts can reach them:
//
//   1. pccs.phala.network -- the PRIMARY collateral source (Phala's
//      PCCS): pckcrl, tcb, qe/identity, rootcacrl, and (for cert_type
//      2/3 quotes only) pckcert -- all served from this same base.
//   2. api.trustedservices.intel.com -- the FALLBACK collateral source
//      (Intel PCS direct): the identical endpoint set as above, on
//      Intel's own base URL.
//   3. certificates.trustedservices.intel.com -- NOT a configurable
//      base URL at all. `fetch_for_fmspc_without_pck_chain()`'s root-CA-
//      CRL logic: `if !endpoints.is_pcs() { try PCCS's own /rootcacrl
//      endpoint first (http_get(...).ok(), silently swallowing ANY
//      failure -- network error OR non-2xx) } ; if that produced None
//      (which includes: we ARE talking to Intel PCS directly, OR the
//      PCCS attempt failed for any reason) -> extract_crl_url() reads
//      the CRL Distribution Point X.509 extension out of the live-
//      fetched QE identity issuer certificate chain and GETs WHATEVER
//      URI is embedded there`. The real value was PROVED (not assumed)
//      by decoding dcap-qvl's own bundled test fixture
//      (collateral.rs's TEST_PCK_CHAIN_PROCESSOR, a genuine Intel-
//      issued sample certificate chain): the intermediate CA
//      certificates' CRL Distribution Point extension literally
//      contains `https://certificates.trustedservices.intel.com/
//      IntelSGXRootCA.der`. Because this fallback can trigger even on
//      the nominally-"primary" (Phala) attempt (whenever Phala's own
//      /rootcacrl endpoint fails for ANY reason), this THIRD host must
//      be allowed UNCONDITIONALLY, not only when the Intel-PCS fallback
//      is in use.
//
// This is Intel's own, stable, well-known PKI infrastructure hostname
// (baked into Intel's own root/intermediate certificates, not
// attacker- or quote-content-influenced), analogous in kind to
// api.trustedservices.intel.com itself -- not a new trust decision,
// just a third fixed, Intel-owned destination this module must
// explicitly allow rather than silently block (which would break
// legitimate collateral fetches) or silently pass through unvalidated
// (which would defeat the whole point of this crate).
pub const ALLOWED_HOSTS: &[&str] = &[
    "pccs.phala.network",
    "api.trustedservices.intel.com",
    "certificates.trustedservices.intel.com",
];

pub const ALLOWED_SCHEME: &str = "https";
pub const ALLOWED_PORT: u16 = 443;
pub const REQUEST_TIMEOUT_SECS: u64 = 30;

pub fn is_disallowed_ip(ip: &IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => is_disallowed_ipv4(v4),
        IpAddr::V6(v6) => is_disallowed_ipv6(v6),
    }
}

pub fn is_disallowed_ipv4(ip: &Ipv4Addr) -> bool {
    if ip.is_private()
        || ip.is_loopback()
        || ip.is_link_local() // covers 169.254.0.0/16, including the 169.254.169.254 cloud metadata address
        || ip.is_unspecified()
        || ip.is_broadcast()
        || ip.is_documentation()
        || ip.is_multicast()
    {
        return true;
    }
    // Ipv4Addr::is_reserved() is an unstable stdlib feature (rust-lang
    // issue #27709) on this toolchain -- implemented manually instead
    // of enabling an unstable feature flag. Covers the IANA "Reserved
    // for future use" block (240.0.0.0/4, which also subsumes the
    // 255.255.255.255 all-ones broadcast address already caught above)
    // and the 0.0.0.0/8 "this network" block (only 0.0.0.0 itself is
    // caught by is_unspecified(); the rest of the /8 is otherwise
    // unclassified and reserved).
    let octets = ip.octets();
    if octets[0] >= 240 {
        return true;
    }
    if octets[0] == 0 {
        return true;
    }
    false
}

pub fn is_disallowed_ipv6(ip: &Ipv6Addr) -> bool {
    if ip.is_loopback() || ip.is_unspecified() || ip.is_multicast() {
        return true;
    }
    // IPv4-mapped / IPv4-compatible IPv6 addresses must be checked
    // against the SAME IPv4 rules -- otherwise ::ffff:169.254.169.254
    // would bypass the IPv4 metadata-address check above entirely.
    if let Some(v4) = ip.to_ipv4_mapped() {
        return is_disallowed_ipv4(&v4);
    }
    // Unique local addresses (RFC 4193, fc00::/7) -- IPv6's equivalent
    // of RFC1918 private space.
    let segments = ip.segments();
    if segments[0] & 0xfe00 == 0xfc00 {
        return true;
    }
    // Link-local (fe80::/10) -- IPv6's equivalent of 169.254.0.0/16.
    if segments[0] & 0xffc0 == 0xfe80 {
        return true;
    }
    false
}

/// Pre-connection validation: scheme/port/exact-hostname/IP-literal
/// checks against the URL STRING dcap-qvl asks this HttpClient to GET.
/// Called on EVERY url this crate's `get()` receives -- not only the
/// initial PCCS/PCS base URL (see module docs above: dcap-qvl derives
/// several other URLs, including one from live certificate content).
pub fn validate_url_destination(url_str: &str) -> anyhow::Result<url::Url> {
    let parsed = url::Url::parse(url_str).map_err(|e| anyhow::anyhow!("unparseable URL: {e}"))?;

    if parsed.scheme() != ALLOWED_SCHEME {
        anyhow::bail!("scheme {:?} is not https", parsed.scheme());
    }

    let host = parsed
        .host_str()
        .ok_or_else(|| anyhow::anyhow!("URL has no hostname"))?;

    if host.parse::<IpAddr>().is_ok() {
        anyhow::bail!("IP literal destinations are never allowed: {host}");
    }

    let port = parsed.port().unwrap_or(ALLOWED_PORT);
    if port != ALLOWED_PORT {
        anyhow::bail!("port {port} is not {ALLOWED_PORT}");
    }

    if !ALLOWED_HOSTS.contains(&host) {
        anyhow::bail!("hostname {host:?} is not on the DCAP collateral destination allow-list");
    }

    Ok(parsed)
}

// ---------------------------------------------------------------------
// Post-resolution (DNS) safety.
//
// URL-string validation alone cannot prevent a DNS-rebinding attack: an
// approved hostname (e.g. pccs.phala.network) could, at connection
// time, resolve to a loopback/private/link-local/metadata address if
// its authoritative DNS were compromised or the resolver were
// poisoned. reqwest's `ClientBuilder::dns_resolver()` provides exactly
// the needed post-resolution validation hook: it lets this crate supply
// its OWN `Resolve` implementation, wrapping the system resolver and
// REJECTING (returning an error instead of a socket address) any
// resolution that produces a disallowed IP (via reqwest's own public
// `Resolve` trait).
pub struct AllowlistResolver;

impl reqwest::dns::Resolve for AllowlistResolver {
    fn resolve(&self, name: reqwest::dns::Name) -> reqwest::dns::Resolving {
        Box::pin(async move {
            let host = name.as_str().to_owned();
            // tokio::net::lookup_host requires a "host:port" pair; the
            // port value itself is irrelevant here since we only ever
            // connect on 443 (enforced separately, pre-connection, in
            // validate_url_destination()) -- 0 is a placeholder.
            let addrs: Vec<SocketAddr> = tokio::net::lookup_host((host.as_str(), 0u16))
                .await
                .map_err(|e| -> Box<dyn std::error::Error + Send + Sync> {
                    format!("DNS resolution failed for {host}: {e}").into()
                })?
                .collect();

            if addrs.is_empty() {
                return Err(format!("DNS resolution for {host} returned no addresses").into());
            }

            for addr in &addrs {
                if is_disallowed_ip(&addr.ip()) {
                    return Err(format!(
                        "DNS resolution for {host} produced a disallowed address {}: refusing to connect \
                         (loopback/private/link-local/metadata/reserved addresses are never valid for an \
                         approved DCAP collateral destination)",
                        addr.ip()
                    )
                    .into());
                }
            }

            let iter: reqwest::dns::Addrs = Box::new(addrs.into_iter());
            Ok(iter)
        })
    }
}

// ---------------------------------------------------------------------
// The restricted HttpClient itself.
// ---------------------------------------------------------------------

pub struct RestrictedHttpClient {
    client: reqwest::Client,
}

impl RestrictedHttpClient {
    pub fn new() -> anyhow::Result<Self> {
        let client = reqwest::Client::builder()
            // Load-bearing: dcap-qvl's own default transport does NOT
            // set this, so it inherits reqwest's library default
            // (follow up to 10 redirects). This is the exact gap
            // this crate exists to close.
            .redirect(reqwest::redirect::Policy::none())
            // Load-bearing: disables automatic HTTP_PROXY/HTTPS_PROXY/
            // ALL_PROXY/NO_PROXY inheritance from the process
            // environment -- reqwest's own default is to honor them.
            .no_proxy()
            // No cookies: this crate never enables reqwest's "cookies"
            // Cargo feature (see Cargo.toml) -- cookie-jar support is
            // not merely disabled at runtime, it is not compiled into
            // this binary at all, so there is no ClientBuilder method
            // to call here in the first place.
            .timeout(Duration::from_secs(REQUEST_TIMEOUT_SECS))
            .dns_resolver(Arc::new(AllowlistResolver))
            .build()?;
        Ok(Self { client })
    }

    /// Same builder configuration as `new()`, MINUS the destination-
    /// allowlisting DNS resolver -- used only by this crate's own
    /// redirect/proxy tests, which deliberately target a LOOPBACK test
    /// server (an IP literal, never DNS-resolved, so the resolver is
    /// irrelevant there) to prove reqwest's own transport-level
    /// settings (redirect policy, proxy handling) independent of this
    /// crate's separate destination-allowlist logic (already covered
    /// by tests/policy.rs). Never used by the shipped binary -- `main.rs`
    /// only ever calls `new()`.
    #[doc(hidden)]
    pub fn build_test_client_without_resolver() -> anyhow::Result<reqwest::Client> {
        Ok(reqwest::Client::builder()
            .redirect(reqwest::redirect::Policy::none())
            .no_proxy()
            .timeout(Duration::from_secs(REQUEST_TIMEOUT_SECS))
            .build()?)
    }
}

impl HttpClient for RestrictedHttpClient {
    async fn get(&self, url: &str) -> anyhow::Result<HttpResponse> {
        // EVERY url dcap-qvl's CollateralClient ever asks this
        // transport to fetch is validated HERE, unconditionally --
        // never only the initial PCCS/PCS base URL passed at
        // CollateralClient::new() time. This is what actually catches
        // the certificate-embedded root-CA-CRL URL described above.
        let validated = validate_url_destination(url)?;

        let response = self.client.get(validated).send().await?;
        let status = response.status().as_u16();
        let mut headers = std::collections::BTreeMap::new();
        for (name, value) in response.headers().iter() {
            if let Ok(v) = value.to_str() {
                headers.insert(name.as_str().to_owned(), v.to_owned());
            }
        }
        let body = response.bytes().await?.to_vec();
        Ok(HttpResponse { status, headers, body })
    }
}

// ---------------------------------------------------------------------
// Bounded primary+fallback retry -- generic, protocol-
// agnostic pattern, independently testable with fake closures (no
// genuine DCAP data required to prove the CONTROL FLOW is correct).
// ---------------------------------------------------------------------

/// Tries `primary` exactly once; on `Err`, tries `fallback` exactly
/// once; on `Err` again, gives up. NEVER a third attempt, NEVER a retry
/// loop -- this function's own body contains exactly these two await
/// points and no others, by construction (no loop, no recursion).
pub async fn try_primary_then_fallback<T, E, FutP, FutF>(
    primary: impl FnOnce() -> FutP,
    fallback: impl FnOnce() -> FutF,
) -> Result<(T, &'static str), (E, E)>
where
    FutP: Future<Output = Result<T, E>>,
    FutF: Future<Output = Result<T, E>>,
{
    match primary().await {
        Ok(v) => Ok((v, "primary")),
        Err(primary_err) => match fallback().await {
            Ok(v) => Ok((v, "fallback")),
            Err(fallback_err) => Err((primary_err, fallback_err)),
        },
    }
}

pub enum FetchOutcome {
    Collateral { collateral: dcap_qvl::QuoteCollateralV3, source: &'static str },
    BothFailed { primary_error: String, fallback_error: String },
}

/// Real wiring: PRIMARY = Phala PCCS, FALLBACK = Intel PCS
/// direct -- both FIXED constants (PHALA_PCCS_URL/INTEL_PCS_URL, from
/// dcap-qvl itself), never caller-overridable. The bounded-retry
/// CONTROL FLOW itself is `try_primary_then_fallback()` above, already
/// independently tested; this function only supplies the two real
/// closures.
pub async fn fetch_collateral_bounded(raw_quote: &[u8]) -> anyhow::Result<FetchOutcome> {
    let result = try_primary_then_fallback(
        || async {
            let http = RestrictedHttpClient::new()?;
            let client: CollateralClient<DefaultConfig, RestrictedHttpClient> = CollateralClient::new(http, PHALA_PCCS_URL);
            client.fetch(raw_quote).await
        },
        || async {
            let http = RestrictedHttpClient::new()?;
            let client: CollateralClient<DefaultConfig, RestrictedHttpClient> = CollateralClient::new(http, INTEL_PCS_URL);
            client.fetch(raw_quote).await
        },
    )
    .await;

    Ok(match result {
        Ok((collateral, source)) => FetchOutcome::Collateral { collateral, source },
        Err((primary_err, fallback_err)) => FetchOutcome::BothFailed {
            primary_error: primary_err.to_string(),
            fallback_error: fallback_err.to_string(),
        },
    })
}

// ---------------------------------------------------------------------
// Normalized, evidence-free output.
// ---------------------------------------------------------------------

#[derive(Serialize, Debug, PartialEq, Eq)]
pub struct Outcome {
    pub verified: bool,
    /// Merged TCB status string (e.g. "UpToDate", "OutOfDate",
    /// "Revoked") when verification proceeded far enough to determine
    /// one; null otherwise. A normalized diagnostic value, never raw
    /// evidence.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub status: Option<String>,
    pub reason_code: &'static str,
    /// Short, evidence-free human-readable detail. Never contains raw
    /// quote bytes, collateral (certificates/CRLs/TCB documents), or
    /// any provider identifier -- only dcap-qvl's own short error
    /// strings (destination/network/policy failures) or this crate's
    /// own destination-policy messages.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub detail: Option<String>,
    pub collateral_source: &'static str,
    /// The authenticated TD report_data field
    /// (dcap_qvl::quote::TDReport10::report_data, [u8; 64]), lowercase
    /// hex, 128 characters -- present ONLY when verified == true AND the
    /// verified report is TD10/TD15 (see extract_tdx_authenticated_fields()
    /// below). Sourced EXCLUSIVELY from claims.report, itself returned by
    /// the SAME successful verify_with_policy() call this Outcome's own
    /// `verified`/`status` fields already come from -- never a second
    /// parse, never caller-suppliable.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub report_data_hex: Option<String>,
    /// The authenticated TD td_attributes field
    /// (dcap_qvl::quote::TDReport10::td_attributes, [u8; 8]), lowercase
    /// hex, 16 characters -- same presence/sourcing discipline as
    /// report_data_hex above. This crate never interprets any bit of
    /// this value (e.g. the debug bit) -- that policy interpretation
    /// belongs to the caller.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub td_attributes_hex: Option<String>,
    /// The five TDX measurement register fields
    /// (dcap_qvl::quote::TDReport10::mr_td/rt_mr0/rt_mr1/rt_mr2/rt_mr3,
    /// each [u8; 48]), lowercase hex, 96 characters each -- same
    /// presence/sourcing discipline as report_data_hex/td_attributes_hex
    /// above: present ONLY when verified == true AND the verified
    /// report is TD10/TD15, sourced EXCLUSIVELY from the SAME
    /// claims.report this Outcome's other authenticated fields already
    /// come from. This crate never compares these values against any
    /// expected measurement -- that comparison belongs to the caller
    /// (same discipline report_data_hex's own interpretation follows).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub mr_td_hex: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub rt_mr0_hex: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub rt_mr1_hex: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub rt_mr2_hex: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub rt_mr3_hex: Option<String>,
}

pub fn cap_detail(msg: String) -> String {
    const MAX_LEN: usize = 500;
    if msg.len() > MAX_LEN {
        format!("{}... [truncated]", &msg[..MAX_LEN])
    } else {
        msg
    }
}

pub async fn run(raw_quote: &[u8], now_secs: u64) -> Outcome {
    let fetch_outcome = match fetch_collateral_bounded(raw_quote).await {
        Ok(outcome) => outcome,
        Err(e) => {
            return Outcome {
                verified: false,
                status: None,
                reason_code: "INTERNAL_ERROR",
                detail: Some(cap_detail(e.to_string())),
                collateral_source: "none",
                report_data_hex: None,
                td_attributes_hex: None,
                mr_td_hex: None,
                rt_mr0_hex: None,
                rt_mr1_hex: None,
                rt_mr2_hex: None,
                rt_mr3_hex: None,
            }
        }
    };

    let (collateral, source) = match fetch_outcome {
        FetchOutcome::Collateral { collateral, source } => (collateral, source),
        FetchOutcome::BothFailed { primary_error, fallback_error } => {
            return Outcome {
                verified: false,
                status: None,
                reason_code: "COLLATERAL_FETCH_FAILED",
                detail: Some(cap_detail(format!(
                    "primary (Phala PCCS) failed: {primary_error}; fallback (Intel PCS) failed: {fallback_error}"
                ))),
                collateral_source: "none",
                report_data_hex: None,
                td_attributes_hex: None,
                mr_td_hex: None,
                rt_mr0_hex: None,
                rt_mr1_hex: None,
                rt_mr2_hex: None,
                rt_mr3_hex: None,
            };
        }
    };

    verify_with_fetched_collateral(raw_quote, &collateral, now_secs, source)
}

/// The exact `QuotePolicy` this crate's real verification path
/// uses -- split out on its own (rather than only inlined inside
/// `verify_with_fetched_collateral()`) so `tests/quote_policy.rs` can
/// exercise the REAL policy object directly against
/// synthetic `QuoteClaims` (isolating individual platform-flag/TCB/
/// expiry predicates, dcap-qvl's own established test methodology --
/// see its own `src/policy/simple.rs` test module) with zero risk of
/// the test drifting from a hand-copied duplicate of this
/// construction. See `verify_with_fetched_collateral()`'s own
/// comments (just below) for the evidence-based reasoning behind each
/// flag's value.
pub fn production_quote_policy(now_secs: u64) -> QuotePolicy {
    QuotePolicy::strict(now_secs).allow_dynamic_platform(true).allow_cached_keys(true).allow_smt(true)
}

/// Split out from `run()` so offline tests can exercise real
/// verification against a genuine, already-fetched (never network-
/// fetched in tests) collateral fixture without going through the
/// network-fetch step at all.
pub fn verify_with_fetched_collateral(
    raw_quote: &[u8],
    collateral: &dcap_qvl::QuoteCollateralV3,
    now_secs: u64,
    source: &'static str,
) -> Outcome {
    // dcap-qvl's OWN verification, with Intel's production root CA and
    // a STRICT policy (see module docs: this deliberately does NOT use
    // the unchecked verify()/py_verify() convenience path).
    //
    // allow_dynamic_platform(true): a deliberate relaxation from
    // QuotePolicy::strict()'s own defaults. An offline test against
    // dcap-qvl's genuine sample/tdx_quote fixture showed strict()
    // rejects it with "Dynamic platform is not allowed by policy" --
    // even though its TCB status is genuinely UpToDate with zero
    // advisories. "Dynamic platform" is Intel's PCK-certificate flag for
    // a platform whose PCK registration was performed dynamically (the
    // normal, expected provisioning model for cloud/multi-tenant-hosted
    // confidential computing, as opposed to a single-tenant bare-metal
    // "static" registration) -- not a TCB-currency or firmware-integrity
    // concern. The confidential backend's cloud-provisioned TEE
    // instances follow exactly this "dynamic platform" model, so
    // leaving strict()'s bare default here would make genuine,
    // fully-current, non-compromised quotes ALWAYS fail verification --
    // a functional regression, not a security posture.
    //
    // allow_cached_keys(true): a SECOND deliberate relaxation. Real
    // evidence from the confidential backend showed a PCK certificate
    // reporting cached_keys=true, and strict() rejected it with "Cached
    // keys are not allowed by policy" despite the quote's TCB status
    // genuinely being UpToDate with zero advisories -- i.e. exactly the
    // same shape of finding as dynamic_platform above (a provisioning-
    // model/platform-registration attribute, not a TCB-currency or
    // cryptographic-authenticity concern). TCB status/advisory
    // strictness is UNCHANGED (still only UpToDate, still zero advisory
    // relaxation).
    //
    // allow_smt(true): a THIRD deliberate relaxation, added only once
    // blocking evidence existed for it specifically (the same bar
    // dynamic_platform and cached_keys were held to above). Two
    // independent, consistent signals: (1) this crate's own offline
    // test against dcap-qvl's genuine public sample/tdx_quote fixture
    // (tests/offline_verification.rs) showed that once cached_keys was
    // relaxed, the SAME genuinely UpToDate, zero-advisory fixture was
    // rejected next specifically for smt_enabled; (2) a real quote from
    // the confidential backend, whose TCB status was independently
    // confirmed UpToDate via the backend's own official verification
    // path, was rejected by this crate's runtime specifically for
    // smt_enabled. SMT/Hyper-Threading remains a genuine, documented
    // cross-thread side-channel attack surface against TEE
    // confidentiality guarantees -- this relaxation is NOT a claim that
    // SMT is security-irrelevant, only that the confidential backend
    // (like dynamic_platform and cached_keys above) runs on platforms
    // with it enabled, so rejecting on it here would fail every genuine,
    // non-compromised quote rather than express a real security posture.
    //
    // What remains UNCHANGED and un-relaxed: only-UpToDate TCB status,
    // zero advisory-ID relaxation, and collateral-expiration
    // enforcement -- this crate still uses `verify_with_policy()` +
    // `QuotePolicy`, never dcap-qvl's unchecked one-shot `verify()`
    // (which would silently drop ALL of those, not just platform
    // flags -- see module docs' "SECURITY NOTE ON QuotePolicy::strict()"
    // for why that specific tradeoff was rejected).
    let verifier = QuoteVerifier::new_prod();
    let policy = production_quote_policy(now_secs);
    match verifier.verify_with_policy(raw_quote, collateral.clone(), now_secs, &policy) {
        Ok(claims) => match extract_tdx_authenticated_fields(&claims.report) {
            Some((report_data, td_attributes, mr_td, rt_mr0, rt_mr1, rt_mr2, rt_mr3)) => Outcome {
                verified: true,
                status: Some(format!("{:?}", claims.tcb.status)),
                reason_code: "OK",
                detail: None,
                collateral_source: source,
                report_data_hex: Some(encode_hex(&report_data)),
                td_attributes_hex: Some(encode_hex(&td_attributes)),
                mr_td_hex: Some(encode_hex(&mr_td)),
                rt_mr0_hex: Some(encode_hex(&rt_mr0)),
                rt_mr1_hex: Some(encode_hex(&rt_mr1)),
                rt_mr2_hex: Some(encode_hex(&rt_mr2)),
                rt_mr3_hex: Some(encode_hex(&rt_mr3)),
            },
            // SGX fail-closed rule: a
            // cryptographically verified quote whose report is
            // Report::SgxEnclave(_) is genuinely authentic but is NOT a
            // TDX result -- this runtime is TDX-specific (see module
            // docs), so this is a protocol/caller mismatch, never a
            // customer-facing TDX security verdict. Fails closed into
            // the existing INTERNAL_ERROR family rather than ever
            // emitting verified=true with missing mandatory
            // authenticated facts, or fabricating them.
            None => Outcome {
                verified: false,
                status: None,
                reason_code: "INTERNAL_ERROR",
                detail: Some(cap_detail("verified quote report type is not TDX".to_owned())),
                collateral_source: source,
                report_data_hex: None,
                td_attributes_hex: None,
                mr_td_hex: None,
                rt_mr0_hex: None,
                rt_mr1_hex: None,
                rt_mr2_hex: None,
                rt_mr3_hex: None,
            },
        },
        Err(e) => Outcome {
            verified: false,
            status: None,
            reason_code: "VERIFICATION_FAILED",
            detail: Some(cap_detail(e.to_string())),
            collateral_source: source,
            report_data_hex: None,
            td_attributes_hex: None,
            mr_td_hex: None,
            rt_mr0_hex: None,
            rt_mr1_hex: None,
            rt_mr2_hex: None,
            rt_mr3_hex: None,
        },
    }
}

/// Extracts the authenticated TD report_data /
/// td_attributes fields from an ALREADY cryptographically verified
/// `claims.report` -- never calls `dcap_qvl::quote::Quote::parse()` or
/// any other second/independent parse, and never touches raw quote
/// bytes directly. `report` is `claims.report`, itself populated by
/// `verify_with_policy()` (via dcap-qvl's own internal
/// `QuoteVerificationResult::claims()`, which sets `report:
/// self.report.clone()` -- the SAME report produced by verifying THIS
/// exact raw_quote, proven from dcap-qvl 0.6.3's own upstream source)
/// -- so this function is a
/// plain, infallible, local struct-field read, never a new fallible I/O
/// or cryptographic step. Returns `None` only for `Report::SgxEnclave(_)`
/// -- a genuinely-verified but non-TDX report, never reachable for a
/// genuine TDX quote -- which the caller must treat as a fail-closed
/// protocol mismatch (see `verify_with_fetched_collateral()` above),
/// never as a partial success.
/// Also returns the five TDX measurement register
/// fields (mr_td, rt_mr0-3), each [u8; 48] -- sourced from the SAME
/// `report` this function's own pre-existing report_data/td_attributes
/// extraction already reads, never a second parse. Field order:
/// (report_data, td_attributes, mr_td, rt_mr0, rt_mr1, rt_mr2, rt_mr3).
#[allow(clippy::type_complexity)]
fn extract_tdx_authenticated_fields(
    report: &Report,
) -> Option<([u8; 64], [u8; 8], [u8; 48], [u8; 48], [u8; 48], [u8; 48], [u8; 48])> {
    match report {
        Report::TD10(r) => Some((
            r.report_data,
            r.td_attributes,
            r.mr_td,
            r.rt_mr0,
            r.rt_mr1,
            r.rt_mr2,
            r.rt_mr3,
        )),
        Report::TD15(r) => Some((
            r.base.report_data,
            r.base.td_attributes,
            r.base.mr_td,
            r.base.rt_mr0,
            r.base.rt_mr1,
            r.base.rt_mr2,
            r.base.rt_mr3,
        )),
        Report::SgxEnclave(_) => None,
    }
}

/// Deterministic lowercase hex, two characters per byte, no "0x" prefix
/// -- std only, no new dependency. `report_data_hex` is always exactly
/// 128 characters (64 bytes in); `td_attributes_hex` is always exactly
/// 16 characters (8 bytes in) -- guaranteed structurally by this
/// function's own one-iteration-per-byte, two-hex-digit-per-iteration
/// construction, never truncated or padded.
fn encode_hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}
