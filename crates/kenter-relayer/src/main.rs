//! `kenter-relayer`: submits private-mode spends from its own account.
//!
//! ```text
//! KENTER_RELAYER_SECRET   its Stellar secret (env only, never argv); the
//!                         account pays each transaction's XLM fee
//! KENTER_RELAYER_LISTEN   where it listens (default 127.0.0.1:8740)
//! KENTER_RELAYER_RPC      the Soroban RPC to use (default: the build's)
//!
//! GET  /        what it serves and charges (Info)
//! POST /redeem  one redemption (RedeemRequest)
//! POST /pay     one payment and the fee note that pays for it (PayRequest)
//! ```
//!
//! Requests are checked side by side; sends go one at a time, since every
//! send comes from one account, whose sequence number allows one
//! transaction in flight. A request is given up after 180 s.
//!
//! Not yet: a limit per client, so one client's junk proofs cannot keep
//! the RPC busy for others.

use std::sync::Arc;

use axum::extract::State;
use axum::http::StatusCode;
use axum::routing::{get, post};
use axum::{Json, Router};
use kenter_client::network::{self, Profile};
use kenter_client::private::PrivateClient;
use kenter_client::tx::TxBuilder;
use kenter_crypto::keypair::StellarKeypair;
use kenter_relayer::{Call, Chain, Info, Outcome, PayRequest, RedeemRequest, Rules, relay_pay, relay_redeem};
use tokio::sync::Mutex;

/// The ledger, through one private client per contract, all sending from
/// the relayer's account. Checks run side by side; sends take `sending`,
/// since one account has one sequence number and one transaction in
/// flight.
#[derive(Clone)]
struct Ledger {
    secret: Arc<zeroize::Zeroizing<String>>,
    profile: &'static Profile,
    /// The RPC endpoint: the build's, or `KENTER_RELAYER_RPC`.
    rpc: String,
    sending: Arc<Mutex<()>>,
}

impl Ledger {
    fn client(&self, contract: &str) -> Result<PrivateClient, String> {
        let keys = StellarKeypair::from_stellar_secret(&self.secret).map_err(|e| e.to_string())?;
        let rpc = kenter_client::SorobanRpcClient::new(&self.rpc, self.profile.passphrase).with_horizon(self.profile.horizon);
        Ok(PrivateClient::new(TxBuilder::new(rpc, keys), contract))
    }
}

impl Chain for Ledger {
    async fn check(&mut self, call: &Call) -> Result<(), String> {
        let out = match call {
            Call::Pay { contract, root, nullifier, successor, proof } => {
                self.client(contract)?.check_pay(root, nullifier, successor, proof).await
            }
            Call::Redeem { contract, root, nullifier, recipient, fee, fee_to, proof } => {
                self.client(contract)?.check_redeem(root, nullifier, recipient, *fee, fee_to, proof).await
            }
        };
        out.map_err(|e| e.to_string())
    }

    async fn submit(&mut self, call: &Call) -> Result<String, String> {
        let _one_at_a_time = self.sending.lock().await;
        let out = match call {
            Call::Pay { contract, root, nullifier, successor, proof } => {
                self.client(contract)?.pay(root, nullifier, successor, proof).await.map(|(_, done)| done)
            }
            Call::Redeem { contract, root, nullifier, recipient, fee, fee_to, proof } => {
                self.client(contract)?.redeem(root, nullifier, recipient, *fee, fee_to, proof).await
            }
        };
        out.map(|done| done.tx_hash).map_err(|e| e.to_string())
    }
}

struct App {
    rules: Rules,
    ledger: Ledger,
}

/// Longest a request may take, checks and sends included.
const REQUEST_LIMIT: std::time::Duration = std::time::Duration::from_secs(180);

fn timed_out() -> Outcome {
    Outcome { error: Some("the relayer gave up after 180 s; anything sent may still land".into()), ..Outcome::default() }
}

fn answer(out: Outcome) -> (StatusCode, Json<Outcome>) {
    let code = if out.error.is_none() {
        StatusCode::OK
    } else if out.fee_tx.is_some() {
        // Something was sent: not a plain refusal.
        StatusCode::BAD_GATEWAY
    } else {
        StatusCode::UNPROCESSABLE_ENTITY
    };
    (code, Json(out))
}

async fn info(State(app): State<Arc<App>>) -> Json<Info> {
    Json(app.rules.info())
}

async fn redeem(State(app): State<Arc<App>>, Json(r): Json<RedeemRequest>) -> (StatusCode, Json<Outcome>) {
    let mut ledger = app.ledger.clone();
    let out = tokio::time::timeout(REQUEST_LIMIT, relay_redeem(&app.rules, &mut ledger, &r)).await.unwrap_or_else(|_| timed_out());
    eprintln!("kenter-relayer: redeem in {}: {}", r.spend.contract, said(&out));
    answer(out)
}

async fn pay(State(app): State<Arc<App>>, Json(r): Json<PayRequest>) -> (StatusCode, Json<Outcome>) {
    let mut ledger = app.ledger.clone();
    let out = tokio::time::timeout(REQUEST_LIMIT, relay_pay(&app.rules, &mut ledger, &r)).await.unwrap_or_else(|_| timed_out());
    eprintln!("kenter-relayer: pay in {}: {}", r.spend.contract, said(&out));
    answer(out)
}

fn said(out: &Outcome) -> String {
    match (&out.fee_tx, &out.tx, &out.error) {
        (_, Some(tx), _) => format!("sent {tx}"),
        (Some(fee), None, Some(e)) => format!("fee {fee} landed, then {e}"),
        (_, _, Some(e)) => format!("refused: {e}"),
        _ => "nothing".into(),
    }
}

#[tokio::main]
async fn main() {
    if std::env::args().len() > 1 {
        eprintln!("kenter-relayer takes no arguments; see KENTER_RELAYER_SECRET and KENTER_RELAYER_LISTEN");
        std::process::exit(2);
    }
    let Ok(secret) = std::env::var("KENTER_RELAYER_SECRET").map(zeroize::Zeroizing::new) else {
        eprintln!("kenter-relayer: set KENTER_RELAYER_SECRET to the relayer's Stellar secret");
        std::process::exit(2);
    };
    let account = match StellarKeypair::from_stellar_secret(&secret) {
        Ok(k) => k.stellar_address(),
        Err(e) => {
            eprintln!("kenter-relayer: KENTER_RELAYER_SECRET is not a Stellar secret: {e}");
            std::process::exit(2);
        }
    };
    let profile = network::built();
    let rules = Rules::new(profile.name, &account, profile.private, profile.private_fees);
    if rules.info().contracts.is_empty() {
        eprintln!("kenter-relayer: this build lists no private contract with a fee pool; nothing to serve");
        std::process::exit(2);
    }
    let listen = std::env::var("KENTER_RELAYER_LISTEN").unwrap_or_else(|_| "127.0.0.1:8740".into());
    let rpc = std::env::var("KENTER_RELAYER_RPC").unwrap_or_else(|_| profile.rpc.to_string());
    let ledger = Ledger { secret: Arc::new(secret), profile, rpc, sending: Arc::new(Mutex::new(())) };
    let app = Arc::new(App { rules, ledger });
    let router = Router::new()
        .route("/", get(info))
        .route("/redeem", post(redeem))
        .route("/pay", post(pay))
        .with_state(app);
    let socket = match tokio::net::TcpListener::bind(&listen).await {
        Ok(s) => s,
        Err(e) => {
            eprintln!("kenter-relayer: cannot listen on {listen}: {e}");
            std::process::exit(1);
        }
    };
    eprintln!("kenter-relayer: {} as {account}, listening on {listen}", profile.name);
    if let Err(e) = axum::serve(socket, router).await {
        eprintln!("kenter-relayer: {e}");
        std::process::exit(1);
    }
}
