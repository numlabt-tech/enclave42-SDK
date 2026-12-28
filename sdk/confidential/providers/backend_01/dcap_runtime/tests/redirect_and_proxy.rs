//! Proves the ACTUAL
//! reqwest-level transport configuration (redirect policy, proxy
//! handling) this crate uses, against a real (loopback-only, never
//! external) HTTP server -- not a simulated/faked assertion. No
//! external network access anywhere in this file: the only server ever
//! contacted is bound to 127.0.0.1 by this test itself.
//!
//! These tests deliberately use
//! `RestrictedHttpClient::build_test_client_without_resolver()` (same
//! `.redirect(Policy::none())` / `.no_proxy()` / timeout configuration
//! as the real `RestrictedHttpClient::new()`, minus the
//! destination-allowlisting DNS resolver) rather than going through
//! `validate_url_destination()` -- that destination-allowlist layer is
//! already exhaustively tested in tests/policy.rs, and a loopback test
//! server is deliberately NOT on the real allow-list (rightly
//! so). This file isolates and proves the OTHER, independent guarantee:
//! reqwest's own transport-level settings, which is what actually
//! determines redirect-following and proxy behavior once a request is
//! dispatched.

use std::io::{Read, Write};
use std::net::TcpListener;

/// Spawns a minimal, single-request, loopback-only HTTP/1.1 server that
/// responds with `response` to the first request it receives, then
/// exits. Returns the bound address and a JoinHandle the test can
/// `.join()` to prove a request actually arrived (or to prove one did
/// NOT arrive, by using a timeout / drop-without-join pattern).
fn spawn_one_shot_server(response: &'static [u8]) -> (std::net::SocketAddr, std::thread::JoinHandle<()>) {
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind loopback listener");
    let addr = listener.local_addr().expect("local_addr");
    let handle = std::thread::spawn(move || {
        if let Ok((mut stream, _)) = listener.accept() {
            let mut buf = [0u8; 4096];
            let _ = stream.read(&mut buf); // drain the request; content is irrelevant to this test
            let _ = stream.write_all(response);
            let _ = stream.flush();
        }
    });
    (addr, handle)
}

#[tokio::test]
async fn g_redirect_is_never_followed_and_the_redirect_target_is_never_contacted() {
    // The server responds 302 to a plausible-but-nonexistent external
    // target. If this client ever followed it, the request would fail
    // differently (DNS/connection error to example.invalid) rather
    // than returning this 302 response directly.
    let (addr, handle) = spawn_one_shot_server(
        b"HTTP/1.1 302 Found\r\nLocation: http://example.invalid/should-never-be-contacted\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
    );

    let client = dcap_runtime::RestrictedHttpClient::build_test_client_without_resolver().expect("build client");
    let url = format!("http://{addr}/");
    let response = tokio::time::timeout(std::time::Duration::from_secs(5), client.get(&url).send())
        .await
        .expect("request did not time out")
        .expect("request succeeded at the transport level");

    // NOT followed: the 302 itself is returned, untouched.
    assert_eq!(response.status().as_u16(), 302);
    assert_eq!(
        response.headers().get("location").and_then(|v| v.to_str().ok()),
        Some("http://example.invalid/should-never-be-contacted")
    );

    handle.join().expect("one-shot server thread completed");
    // The server is one-shot (accepts exactly one connection then
    // exits); if the client HAD attempted to follow the redirect to
    // example.invalid, that would be a SEPARATE outbound connection
    // attempt this test's own loopback server never serves and never
    // sees -- proven implicitly by the server thread completing after
    // exactly one accepted connection.
}

#[tokio::test]
async fn h_proxy_environment_variables_are_ignored() {
    // Point every proxy-related environment variable at an address
    // nothing is listening on. If the client honored them, this
    // request would fail (connection refused to the fake proxy)
    // instead of reaching the real loopback server directly.
    // SAFETY: test-only, single-threaded-enough for this narrow use;
    // reqwest reads these at ClientBuilder::build() time, not lazily.
    unsafe {
        std::env::set_var("HTTP_PROXY", "http://127.0.0.1:1");
        std::env::set_var("HTTPS_PROXY", "http://127.0.0.1:1");
        std::env::set_var("ALL_PROXY", "http://127.0.0.1:1");
    }

    let (addr, handle) = spawn_one_shot_server(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok");

    let client = dcap_runtime::RestrictedHttpClient::build_test_client_without_resolver().expect("build client");
    let url = format!("http://{addr}/");
    let response = tokio::time::timeout(std::time::Duration::from_secs(5), client.get(&url).send())
        .await
        .expect("request did not time out (would have hung/failed if routed through the fake, unreachable proxy)")
        .expect("request succeeded, reaching the loopback server directly");

    assert_eq!(response.status().as_u16(), 200);
    handle.join().expect("one-shot server thread completed");

    unsafe {
        std::env::remove_var("HTTP_PROXY");
        std::env::remove_var("HTTPS_PROXY");
        std::env::remove_var("ALL_PROXY");
    }
}
