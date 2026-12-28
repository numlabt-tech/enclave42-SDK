//! Destination allow-list tests. Pure
//! function tests -- no network access anywhere in this file.

use dcap_runtime::validate_url_destination;

#[test]
fn a_approved_urls_are_accepted() {
    assert!(validate_url_destination("https://pccs.phala.network").is_ok());
    assert!(validate_url_destination("https://api.trustedservices.intel.com").is_ok());
    assert!(validate_url_destination("https://certificates.trustedservices.intel.com").is_ok());
    assert!(validate_url_destination("https://pccs.phala.network/sgx/certification/v4/tcb?fmspc=ABC").is_ok());
}

#[test]
fn b_unapproved_hostname_is_rejected() {
    assert!(validate_url_destination("https://attacker.example.com").is_err());
    assert!(validate_url_destination("https://evil-pccs.phala.network").is_err());
    assert!(validate_url_destination("https://pccs.phala.network.attacker.com").is_err());
}

#[test]
fn c_http_is_rejected() {
    let err = validate_url_destination("http://pccs.phala.network").unwrap_err();
    assert!(err.to_string().contains("https"));
}

#[test]
fn d_non_443_port_is_rejected() {
    assert!(validate_url_destination("https://pccs.phala.network:8443").is_err());
}

#[test]
fn e_ip_literal_is_rejected() {
    assert!(validate_url_destination("https://1.2.3.4").is_err());
    assert!(validate_url_destination("https://8.8.8.8").is_err());
    assert!(validate_url_destination("https://[::1]").is_err());
}

#[test]
fn f_private_link_local_loopback_destinations_are_rejected() {
    for candidate in [
        "https://localhost",
        "https://127.0.0.1",
        "https://10.0.0.5",
        "https://192.168.1.1",
        "https://172.16.0.5",
        "https://169.254.169.254", // cloud metadata endpoint
    ] {
        assert!(validate_url_destination(candidate).is_err(), "{candidate} must be rejected");
    }
}

#[test]
fn empty_or_malformed_url_is_rejected() {
    assert!(validate_url_destination("").is_err());
    assert!(validate_url_destination("not a url at all").is_err());
}

// ---------------------------------------------------------------------
// IP-address classification -- direct unit tests of the same private/
// loopback/link-local/reserved logic the DNS resolver (tests/
// redirect_and_proxy.rs verifies the resolver end-to-end; this file
// verifies the underlying pure predicate in isolation, including IPv6
// edge cases the URL-string tests above can't reach as easily).
// ---------------------------------------------------------------------

#[test]
fn ipv4_mapped_ipv6_metadata_address_is_rejected() {
    // ::ffff:169.254.169.254 must be caught via the IPv4-mapped path,
    // not bypass the metadata-address check by being IPv6-shaped.
    let ip: std::net::IpAddr = "::ffff:169.254.169.254".parse().unwrap();
    assert!(dcap_runtime::is_disallowed_ip(&ip));
}

#[test]
fn ipv6_unique_local_is_rejected() {
    let ip: std::net::IpAddr = "fc00::1".parse().unwrap();
    assert!(dcap_runtime::is_disallowed_ip(&ip));
}

#[test]
fn ipv6_link_local_is_rejected() {
    let ip: std::net::IpAddr = "fe80::1".parse().unwrap();
    assert!(dcap_runtime::is_disallowed_ip(&ip));
}

#[test]
fn genuine_public_ip_is_allowed_by_the_predicate() {
    // The predicate itself must not be overbroad -- a real public
    // address must NOT be classified as disallowed (the hostname
    // allow-list, tested above, is the layer that actually restricts
    // WHICH hosts are reachable; this predicate only screens out
    // clearly-invalid destination categories).
    let ip: std::net::IpAddr = "1.1.1.1".parse().unwrap();
    assert!(!dcap_runtime::is_disallowed_ip(&ip));
}
