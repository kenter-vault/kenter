//! The relayer as a service another server mounts. The tunnler mounts it
//! under `/relayer` when its operator gives it a relayer key.
//!
//! ```text
//! KENTER_RELAYER_SECRET       the relayer's Stellar secret (env only, never
//!                             argv). Unset: no relayer. Its account pays each
//!                             transaction's XLM fee and collects fee notes.
//! KENTER_RELAYER_RPC          the Soroban RPC (default: the build's)
//! KENTER_RELAYER_COLD         optional: a G address fees are swept to
//! KENTER_RELAYER_SWEEP_ABOVE  optional, with COLD: the balance, in the fee
//!                             asset's units (e.g. 5 or 2.5), past which the
//!                             whole balance is swept
//!
//! GET  /        what it serves and charges (Info)
//! POST /redeem  one redemption (RedeemRequest)
//! POST /pay     one payment and the fee note that pays for it (PayRequest)
//! ```
//!
//! Requests are checked side by side, at most [`IN_FLIGHT`] at once; sends
//! go one at a time, since every send comes from one account, whose sequence
//! number allows one transaction in flight. A request is given up after
//! [`REQUEST_LIMIT`]. A limit per client is the mounting server's: it knows
//! who the client is behind its reverse proxy.

use std::sync::Arc;
use std::time::Duration;

use axum::extract::{DefaultBodyLimit, State};
use axum::http::StatusCode;
use axum::routing::{get, post};
use axum::{Json, Router};
use kenter_client::network::{self, Profile};
use kenter_client::private::PrivateClient;
use kenter_client::tx::TxBuilder;
use kenter_crypto::keypair::StellarKeypair;
use tokio::sync::{Mutex, Semaphore};
use tracing::{info, warn};

use crate::{relay_pay, relay_redeem, Call, Chain, Held, Info, Outcome, PayRequest, RedeemRequest, Rules, SendError};

/// Longest a request may take, checks and sends included.
pub const REQUEST_LIMIT: Duration = Duration::from_secs(180);

/// Requests being checked or sent at once. Each holds an RPC simulation or
/// a send; past this the relayer answers "busy" at once rather than queue.
pub const IN_FLIGHT: usize = 8;

/// The largest request body. A payment carries two proofs of 14,592 bytes,
/// sent as hex: about 60 KB. The relay's nginx allows `/relayer` the same.
pub const MAX_BODY: usize = 128 * 1024;

/// How often the balance is looked at without a spend to prompt it.
pub const SWEEP_EVERY: Duration = Duration::from_secs(3600);

/// Below this much XLM the operator is warned: sends would soon fail.
pub const LOW_XLM_STROOPS: i128 = 50_000_000;

/// What the environment asks for.
pub struct Settings {
    pub secret: zeroize::Zeroizing<String>,
    pub rpc: String,
    pub sweep: Option<SweepTo>,
}

/// Where fees go, and past what balance. `above` is in the fee asset's
/// smallest unit.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SweepTo {
    pub cold: String,
    pub above: i128,
}

/// What reading the environment came to.
pub enum Start {
    /// No relayer key: the server runs without a relayer.
    Off,
    On(Service),
    /// A relayer was asked for and cannot run; the reason is for the log.
    Refused(String),
}

/// Reads `KENTER_RELAYER_*`. `passphrase` is the mounting server's network:
/// a relayer whose build is for another network would serve contracts that
/// server's ledger does not have.
pub fn from_env(passphrase: &str) -> Start {
    let Ok(secret) = std::env::var("KENTER_RELAYER_SECRET").map(zeroize::Zeroizing::new) else {
        return Start::Off;
    };
    let profile = network::built();
    if passphrase != profile.passphrase {
        return Start::Refused(format!(
            "this build's relayer is for {}, and this server's network passphrase is another network's",
            profile.name
        ));
    }
    let rpc = std::env::var("KENTER_RELAYER_RPC").unwrap_or_else(|_| profile.rpc.to_string());
    let sweep = match sweep_from(std::env::var("KENTER_RELAYER_COLD").ok(), std::env::var("KENTER_RELAYER_SWEEP_ABOVE").ok(), profile) {
        Ok(s) => s,
        Err(e) => return Start::Refused(e),
    };
    match Service::new(Settings { secret, rpc, sweep }, profile) {
        Ok(s) => Start::On(s),
        Err(e) => Start::Refused(e),
    }
}

/// Both or neither; the threshold in the fee asset's units.
fn sweep_from(cold: Option<String>, above: Option<String>, profile: &Profile) -> Result<Option<SweepTo>, String> {
    match (cold, above) {
        (None, None) => Ok(None),
        (Some(cold), Some(above)) => {
            let decimals = profile.private_fees.first().map_or(7, |f| f.decimals);
            let above = parse_amount(&above, decimals)
                .ok_or_else(|| format!("KENTER_RELAYER_SWEEP_ABOVE {above:?} is not an amount like 5 or 2.5"))?;
            Ok(Some(SweepTo { cold: cold.trim().to_string(), above }))
        }
        _ => Err("set both KENTER_RELAYER_COLD and KENTER_RELAYER_SWEEP_ABOVE, or neither".into()),
    }
}

/// "2.5" at 7 decimals is 25_000_000. Positive, at most `decimals` places.
pub fn parse_amount(text: &str, decimals: u32) -> Option<i128> {
    let text = text.trim();
    let (whole, frac) = text.split_once('.').unwrap_or((text, ""));
    if whole.is_empty() && frac.is_empty() || frac.len() > decimals as usize {
        return None;
    }
    if !whole.chars().chain(frac.chars()).all(|c| c.is_ascii_digit()) {
        return None;
    }
    let whole: i128 = if whole.is_empty() { 0 } else { whole.parse().ok()? };
    let frac: i128 = format!("{frac:0<width$}", width = decimals as usize).parse().ok()?;
    let amount = whole.checked_mul(10i128.pow(decimals))?.checked_add(frac)?;
    (amount > 0).then_some(amount)
}

/// The ledger, through one private client per contract, all sending from
/// the relayer's account. Checks run side by side; sends take `sending`.
#[derive(Clone)]
struct Ledger {
    secret: Arc<zeroize::Zeroizing<String>>,
    profile: &'static Profile,
    rpc: String,
    sending: Arc<Mutex<()>>,
}

impl Ledger {
    fn rpc(&self) -> kenter_client::SorobanRpcClient {
        kenter_client::SorobanRpcClient::new(&self.rpc, self.profile.passphrase).with_horizon(self.profile.horizon)
    }

    fn builder(&self) -> Result<TxBuilder, String> {
        let keys = StellarKeypair::from_stellar_secret(&self.secret).map_err(|e| e.to_string())?;
        Ok(TxBuilder::new(self.rpc(), keys))
    }

    fn client(&self, contract: &str) -> Result<PrivateClient, String> {
        Ok(PrivateClient::new(self.builder()?, contract))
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

    async fn submit(&mut self, call: &Call) -> Result<String, SendError> {
        let free = |why: String| SendError { charged: false, why };
        let _one_at_a_time = self.sending.lock().await;
        let out = match call {
            Call::Pay { contract, root, nullifier, successor, proof } => {
                self.client(contract).map_err(free)?.pay(root, nullifier, successor, proof).await.map(|(_, done)| done)
            }
            Call::Redeem { contract, root, nullifier, recipient, fee, fee_to, proof } => {
                self.client(contract).map_err(free)?.redeem(root, nullifier, recipient, *fee, fee_to, proof).await
            }
        };
        // Only a transaction that was included and failed has been paid for.
        out.map(|done| done.tx_hash).map_err(|e| SendError {
            charged: matches!(e, kenter_client::ClientError::TransactionFailed { .. }),
            why: e.to_string(),
        })
    }
}

/// A running relayer: cheap to clone, one per server.
#[derive(Clone)]
pub struct Service {
    rules: Arc<Rules>,
    held: Arc<Held>,
    ledger: Ledger,
    account: String,
    busy: Arc<Semaphore>,
    /// Off until [`Service::start`] has checked the cold address.
    sweep: Arc<Mutex<Option<SweepTo>>>,
    asked_sweep: Option<SweepTo>,
}

impl Service {
    pub fn new(settings: Settings, profile: &'static Profile) -> Result<Self, String> {
        let account = StellarKeypair::from_stellar_secret(&settings.secret)
            .map_err(|e| format!("KENTER_RELAYER_SECRET is not a Stellar secret: {e}"))?
            .stellar_address();
        let rules = Rules::new(profile.name, &account, profile.private, profile.private_fees);
        if rules.info().contracts.is_empty() {
            return Err(format!("the {} build lists no private contract with a fee pool; nothing to relay", profile.name));
        }
        if let Some(s) = &settings.sweep {
            if stellar_strkey::ed25519::PublicKey::from_string(&s.cold).is_err() {
                return Err(format!("KENTER_RELAYER_COLD {:?} is not a Stellar account (G...)", s.cold));
            }
            if s.cold == account {
                return Err("KENTER_RELAYER_COLD is the relayer's own account".into());
            }
        }
        Ok(Self {
            rules: Arc::new(rules),
            held: Arc::new(Held::default()),
            ledger: Ledger { secret: Arc::new(settings.secret), profile, rpc: settings.rpc, sending: Arc::new(Mutex::new(())) },
            account,
            busy: Arc::new(Semaphore::new(IN_FLIGHT)),
            sweep: Arc::new(Mutex::new(None)),
            asked_sweep: settings.sweep,
        })
    }

    /// The relayer's account, which pays fees and collects fee notes.
    pub fn account(&self) -> &str {
        &self.account
    }

    pub fn network(&self) -> &'static str {
        self.ledger.profile.name
    }

    /// Logs the balances, checks the cold address, and starts the hourly
    /// sweep. Nothing here stops the relayer: a cold address that cannot be
    /// paid turns sweeping off, with the reason logged.
    pub async fn start(&self) {
        self.trust_fee_assets().await;
        self.report_balances().await;
        if let Some(s) = &self.asked_sweep {
            match self.cold_can_be_paid(&s.cold).await {
                Ok(()) => {
                    info!(cold = %s.cold, above = s.above, "relayer: fees are swept to the cold address past the threshold");
                    *self.sweep.lock().await = Some(s.clone());
                }
                Err(why) => warn!(cold = %s.cold, "relayer: sweeping is off: {why}"),
            }
        }
        let me = self.clone();
        tokio::spawn(async move {
            let mut every = tokio::time::interval(SWEEP_EVERY);
            loop {
                every.tick().await;
                me.report_balances().await;
                me.sweep_if_due().await;
            }
        });
    }

    async fn report_balances(&self) {
        match self.ledger.rpc().get_holdings(&self.account).await {
            Ok(Some(h)) => {
                info!(account = %self.account, xlm_stroops = h.native as i64, "relayer: balances");
                for (code, issuer, amount) in &h.assets {
                    info!(%code, %issuer, amount = *amount as i64, "relayer: holds");
                }
                if h.native < LOW_XLM_STROOPS {
                    warn!(account = %self.account, "relayer: XLM is low; sends will fail when it runs out");
                }
                for f in self.fee_assets() {
                    if !h.assets.iter().any(|(c, i, _)| c == f.code && i == f.issuer) {
                        warn!(code = f.code, issuer = f.issuer, "relayer: no trustline for the fee asset; fee notes cannot be paid to it");
                    }
                }
            }
            Ok(None) => warn!(account = %self.account, "relayer: the account does not exist yet; fund it with XLM"),
            Err(e) => warn!("relayer: cannot read balances: {e}"),
        }
    }

    /// Adds the trustline for each fee asset the account lacks: fee notes
    /// are redeemed to the account, which cannot be paid an asset it does not
    /// trust. Needs the account funded with XLM; until then it is logged and
    /// tried again at the next start.
    async fn trust_fee_assets(&self) {
        let held = match self.ledger.rpc().get_holdings(&self.account).await {
            Ok(Some(h)) => h,
            Ok(None) => return,
            Err(e) => {
                warn!("relayer: cannot read the account to check its trustlines: {e}");
                return;
            }
        };
        for f in self.fee_assets() {
            if held.assets.iter().any(|(c, i, _)| c == f.code && i == f.issuer) {
                continue;
            }
            let added = async {
                let mut b = self.ledger.builder()?;
                let _one_at_a_time = self.ledger.sending.lock().await;
                b.change_trust(f.code, f.issuer, i64::MAX).await.map_err(|e| e.to_string())
            }
            .await;
            match added {
                Ok(tx) => info!(code = f.code, issuer = f.issuer, %tx, "relayer: added the fee asset's trustline"),
                Err(e) => warn!(code = f.code, "relayer: could not add the fee asset's trustline: {e}"),
            }
        }
    }

    /// The fee pools' assets, one each.
    fn fee_assets(&self) -> Vec<&'static network::PrivateEntry> {
        let mut out: Vec<&'static network::PrivateEntry> = Vec::new();
        for f in self.ledger.profile.private_fees {
            if !out.iter().any(|o| o.asset == f.asset) {
                out.push(f);
            }
        }
        out
    }

    /// The cold address exists and trusts every fee asset: a payment to an
    /// account without the trustline bounces.
    async fn cold_can_be_paid(&self, cold: &str) -> Result<(), String> {
        let held = self.ledger.rpc().get_holdings(cold).await.map_err(|e| format!("cannot read it: {e}"))?;
        let Some(h) = held else {
            return Err("it does not exist on this network".into());
        };
        for f in self.fee_assets() {
            if !h.assets.iter().any(|(c, i, _)| c == f.code && i == f.issuer) {
                return Err(format!("it has no {} trustline (issuer {})", f.code, f.issuer));
            }
        }
        Ok(())
    }

    /// Pays the whole balance of each fee asset to the cold address once it
    /// is past the threshold. Under the send lock, like any send.
    pub async fn sweep_if_due(&self) {
        let Some(to) = self.sweep.lock().await.clone() else { return };
        // The balance is read and paid under the send lock, so two sweeps
        // started together do not both try to pay the same balance.
        let _one_at_a_time = self.ledger.sending.lock().await;
        let held = match self.ledger.rpc().get_holdings(&self.account).await {
            Ok(Some(h)) => h,
            Ok(None) => return,
            Err(e) => {
                warn!("relayer: sweep: cannot read balances: {e}");
                return;
            }
        };
        for f in self.fee_assets() {
            let amount = held.assets.iter().find(|(c, i, _)| c == f.code && i == f.issuer).map_or(0, |a| a.2);
            if amount <= to.above {
                continue;
            }
            let sent = async {
                let mut b = self.ledger.builder()?;
                let args = vec![
                    kenter_client::tx::address_to_scval(&self.account).map_err(|e| e.to_string())?,
                    kenter_client::tx::address_to_scval(&to.cold).map_err(|e| e.to_string())?,
                    kenter_client::tx::i128_to_scval(amount),
                ];
                b.invoke(f.asset, "transfer", args).await.map(|r| r.tx_hash).map_err(|e| e.to_string())
            }
            .await;
            match sent {
                Ok(tx) => info!(code = f.code, amount = amount as i64, cold = %to.cold, %tx, "relayer: swept fees"),
                Err(e) => warn!(code = f.code, "relayer: sweep failed, tried again within the hour: {e}"),
            }
        }
    }

    /// The routes, to mount under a prefix of the server's choosing.
    pub fn router(&self) -> Router {
        Router::new()
            .route("/", get(info_handler))
            .route("/redeem", post(redeem_handler))
            .route("/pay", post(pay_handler))
            .layer(DefaultBodyLimit::max(MAX_BODY))
            .with_state(self.clone())
    }

    /// One request, inside the in-flight cap and the time limit. A sweep is
    /// looked at after anything was sent.
    async fn run<F>(&self, what: &str, contract: &str, go: F) -> (StatusCode, Json<Outcome>)
    where
        F: std::future::Future<Output = Outcome>,
    {
        let Ok(_slot) = self.busy.clone().try_acquire_owned() else {
            return (
                StatusCode::SERVICE_UNAVAILABLE,
                Json(Outcome { error: Some("this relayer is busy; try another or again shortly".into()), ..Outcome::default() }),
            );
        };
        let out = tokio::time::timeout(REQUEST_LIMIT, go).await.unwrap_or_else(|_| timed_out());
        info!("relayer: {what} in {contract}: {}", said(&out));
        if out.tx.is_some() || out.fee_tx.is_some() {
            let me = self.clone();
            tokio::spawn(async move { me.sweep_if_due().await });
        }
        answer(out)
    }
}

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

fn said(out: &Outcome) -> String {
    match (&out.fee_tx, &out.tx, &out.error) {
        (_, Some(tx), _) => format!("sent {tx}"),
        (Some(fee), None, Some(e)) => format!("fee {fee} landed, then {e}"),
        (_, _, Some(e)) => format!("refused: {e}"),
        _ => "nothing".into(),
    }
}

async fn info_handler(State(s): State<Service>) -> Json<Info> {
    Json(s.rules.info())
}

async fn redeem_handler(State(s): State<Service>, Json(r): Json<RedeemRequest>) -> (StatusCode, Json<Outcome>) {
    let mut ledger = s.ledger.clone();
    let (rules, held) = (s.rules.clone(), s.held.clone());
    let contract = r.spend.contract.clone();
    s.run("redeem", &contract, async move { relay_redeem(&rules, &held, &mut ledger, &r).await }).await
}

async fn pay_handler(State(s): State<Service>, Json(r): Json<PayRequest>) -> (StatusCode, Json<Outcome>) {
    let mut ledger = s.ledger.clone();
    let (rules, held) = (s.rules.clone(), s.held.clone());
    let contract = r.spend.contract.clone();
    s.run("pay", &contract, async move { relay_pay(&rules, &held, &mut ledger, &r).await }).await
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn amounts_are_read_in_the_assets_units() {
        assert_eq!(parse_amount("5", 7), Some(50_000_000));
        assert_eq!(parse_amount("2.5", 7), Some(25_000_000));
        assert_eq!(parse_amount("0.0000001", 7), Some(1));
        assert_eq!(parse_amount(".5", 7), Some(5_000_000));
        assert_eq!(parse_amount(" 10 ", 7), Some(100_000_000));
        for bad in ["", ".", "0", "-1", "1e3", "1.00000001", "five", "1,5"] {
            assert_eq!(parse_amount(bad, 7), None, "{bad:?}");
        }
    }

    #[test]
    fn a_sweep_needs_both_settings() {
        let p = &network::TESTNET;
        assert_eq!(sweep_from(None, None, p), Ok(None));
        assert!(sweep_from(Some("G".into()), None, p).is_err());
        assert!(sweep_from(None, Some("5".into()), p).is_err());
        let s = sweep_from(Some(" GABC ".into()), Some("5".into()), p).unwrap().unwrap();
        assert_eq!(s, SweepTo { cold: "GABC".into(), above: 50_000_000 });
    }

    fn secret() -> zeroize::Zeroizing<String> {
        zeroize::Zeroizing::new(StellarKeypair::random().stellar_secret().to_string())
    }

    #[test]
    fn a_relayer_needs_private_contracts_with_a_fee_pool() {
        let settings = Settings { secret: secret(), rpc: "http://127.0.0.1:1".into(), sweep: None };
        let err = Service::new(settings, &network::MAINNET).err().expect("mainnet lists no private contracts");
        assert!(err.contains("nothing to relay"), "{err}");
        let on = Service::new(Settings { secret: secret(), rpc: "http://127.0.0.1:1".into(), sweep: None }, &network::TESTNET);
        assert!(on.is_ok());
    }

    #[test]
    fn the_cold_address_is_an_account_and_not_the_relayers_own() {
        let s = secret();
        let own = StellarKeypair::from_stellar_secret(&s).unwrap().stellar_address();
        let mk = |cold: &str, secret| Settings {
            secret,
            rpc: "http://127.0.0.1:1".into(),
            sweep: Some(SweepTo { cold: cold.into(), above: 1 }),
        };
        assert!(Service::new(mk("not-an-account", secret()), &network::TESTNET).is_err());
        assert!(Service::new(mk(&own, s), &network::TESTNET).is_err());
        let other = StellarKeypair::random().stellar_address();
        assert!(Service::new(mk(&other, secret()), &network::TESTNET).is_ok());
    }

    #[test]
    fn a_secret_that_is_not_one_is_refused() {
        let settings = Settings { secret: zeroize::Zeroizing::new("nope".into()), rpc: String::new(), sweep: None };
        assert!(Service::new(settings, &network::TESTNET).is_err());
    }
}
