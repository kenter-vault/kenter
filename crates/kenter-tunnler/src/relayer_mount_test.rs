//! The private-spend relayer as the tunnler mounts it: its routes under
//! `/relayer`, absent without a key, and the limit per client IP.

use std::net::SocketAddr;
use std::sync::Arc;

use kenter_crypto::keypair::StellarKeypair;
use kenter_relayer::service::{Service, Settings};

use crate::config::RELAYER_LIMIT_MAX;
use crate::local_tunnel_test::test_config;
use crate::server::build_router;
use crate::state::AppState;

/// A tunnler on an ephemeral port; with a relayer whose RPC is unreachable,
/// so nothing is ever sent.
async fn serve(relayer: Option<Service>) -> String {
    let server_kp = StellarKeypair::random();
    let state = Arc::new(AppState::new(test_config(server_kp.stellar_secret().to_string()), server_kp, None));
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let router = build_router(state, relayer.as_ref());
    tokio::spawn(async move {
        axum::serve(listener, router.into_make_service_with_connect_info::<SocketAddr>()).await.unwrap();
    });
    format!("http://127.0.0.1:{port}")
}

fn relayer() -> Service {
    let secret = zeroize::Zeroizing::new(StellarKeypair::random().stellar_secret().to_string());
    Service::new(Settings { secret, rpc: "http://127.0.0.1:1".into(), sweep: None }, &kenter_client::network::TESTNET)
        .unwrap()
}

#[tokio::test]
async fn the_relayer_answers_under_relayer_and_is_absent_without_a_key() {
    let r = relayer();
    let account = r.account().to_string();
    let on = serve(Some(r)).await;
    let info: kenter_relayer::Info = reqwest::get(format!("{on}/relayer")).await.unwrap().json().await.unwrap();
    assert_eq!(info.network, "testnet");
    assert_eq!(info.account, account);
    assert!(!info.contracts.is_empty());
    // The tunnler's own routes are still there.
    assert!(reqwest::get(format!("{on}/health")).await.unwrap().status().is_success());

    let off = serve(None).await;
    assert_eq!(reqwest::get(format!("{off}/relayer")).await.unwrap().status(), 404);
    let post = reqwest::Client::new().post(format!("{off}/relayer/pay")).body("{}").send().await.unwrap();
    assert_eq!(post.status(), 404);
}

#[tokio::test]
async fn one_address_is_turned_away_after_its_share_of_spends() {
    let on = serve(Some(relayer())).await;
    let http = reqwest::Client::new();
    for i in 0..RELAYER_LIMIT_MAX {
        // Not a request the relayer can read: refused, but counted.
        let r = http.post(format!("{on}/relayer/redeem")).header("content-type", "application/json").body("{}").send().await.unwrap();
        assert_ne!(r.status(), 429, "request {i} is inside the limit");
    }
    let r = http.post(format!("{on}/relayer/pay")).header("content-type", "application/json").body("{}").send().await.unwrap();
    assert_eq!(r.status(), 429);
    let out: kenter_relayer::Outcome = r.json().await.unwrap();
    assert!(out.error.unwrap().contains("too many relayed spends"));
    // Asking what it serves is not a spend.
    assert!(http.get(format!("{on}/relayer")).send().await.unwrap().status().is_success());
}

#[tokio::test]
async fn a_wallet_finds_the_tunnler_that_relays_among_those_that_do_not() {
    let r = relayer();
    let account = r.account().to_string();
    let on = serve(Some(r)).await;
    let off = serve(None).await;
    let contract = kenter_client::network::TESTNET.private[0].contract;
    let candidates = vec![
        "http://127.0.0.1:1/relayer".to_string(),
        format!("{off}/relayer"),
        format!("{on}/relayer"),
    ];
    let (client, got, served) = kenter_client::relayer::pick(&candidates, &[contract]).await.unwrap();
    assert_eq!(got, account);
    assert_eq!(client.url(), format!("{on}/relayer"));
    assert_eq!(served.len(), 1);

    // Only those that cannot: each is named in the answer.
    let e = kenter_client::relayer::pick(&candidates[..2], &[contract]).await.err().unwrap();
    assert!(e.contains("127.0.0.1:1") && e.contains(&off), "{e}");
    // A contract this build does not list is refused by the wallet itself.
    assert!(kenter_client::relayer::pick(&candidates, &["CNOTLISTED"]).await.is_err());
}
