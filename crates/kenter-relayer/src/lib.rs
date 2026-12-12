//! A relayer for the private mode: it submits a holder's `pay` and `redeem`
//! from its own Stellar account, so the holder's account does not appear on
//! the spend.
//!
//! It is paid in one of two ways, and it takes nothing else:
//!
//! - **A redemption** names the relayer as `fee_to` with at least its price
//!   as `fee`. The contract pays the fee out of the note.
//! - **A payment** cannot carry a fee: the new note must be worth a whole
//!   denomination. It comes with a second proof, a redemption of a small
//!   *fee note* whose whole value goes to the relayer.
//!
//! Every address and amount is bound into the proof, so the relayer cannot
//! change where anything goes. All it decides is whether to submit. Each
//! call is simulated before anything is sent, so a spend that cannot land
//! costs the relayer nothing.
//!
//! A spend can still pass that check and then fail on the ledger, if
//! something changes in between: a recipient who removes their trustline in
//! the same ledger, say. The relayer pays for that transaction and the note
//! stays unspent, so it could be tried again and again. After such a failure
//! the relayer takes neither that note nor that recipient for a while
//! ([`Held`]).

pub mod service;

use std::collections::HashMap;
use std::sync::Mutex;
use std::time::{Duration, Instant};

use kenter_client::network::PrivateEntry;
pub use kenter_client::relayer::{Info, Outcome, PayRequest, RedeemRequest, ServedContract, Spend};

/// One contract call, as the relayer would send it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Call {
    Pay {
        contract: String,
        root: [u8; 32],
        nullifier: [u8; 32],
        successor: [u8; 32],
        proof: Vec<u8>,
    },
    Redeem {
        contract: String,
        root: [u8; 32],
        nullifier: [u8; 32],
        recipient: String,
        fee: i128,
        fee_to: String,
        proof: Vec<u8>,
    },
}

/// The ledger, as the relayer uses it.
#[allow(async_fn_in_trait)]
pub trait Chain {
    /// Runs the call against the live ledger and sends nothing.
    async fn check(&mut self, call: &Call) -> Result<(), String>;
    /// Sends the call from the relayer's account; returns the transaction.
    async fn submit(&mut self, call: &Call) -> Result<String, SendError>;
}

/// A call that was not carried out.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SendError {
    /// The transaction was included in a ledger and failed there, so the
    /// relayer paid for it. False when nothing was charged, or when it is
    /// not known (no answer in time).
    pub charged: bool,
    pub why: String,
}

/// How long a note and a recipient are refused after a spend of theirs
/// failed on the ledger at the relayer's cost.
pub const HOLD: Duration = Duration::from_secs(3600);

/// Entries kept at most. Each costs whoever caused it a failed transaction
/// through the per-client limit, so this is far above honest use.
const HELD_AT_MOST: usize = 50_000;

/// Notes and recipients the relayer will not take for now.
#[derive(Debug, Default)]
pub struct Held {
    until: Mutex<HashMap<String, Instant>>,
}

impl Held {
    fn key_of(call: &Call) -> (String, Option<&str>) {
        match call {
            Call::Pay { nullifier, .. } => (hex::encode(nullifier), None),
            Call::Redeem { nullifier, recipient, .. } => (hex::encode(nullifier), Some(recipient)),
        }
    }

    /// Why this call is refused for now, if it is. `own` is the relayer's
    /// account, which is every fee note's recipient and is never held.
    fn refuses(&self, call: &Call, own: &str) -> Option<&'static str> {
        let now = Instant::now();
        let Ok(held) = self.until.lock() else { return None };
        let live = |k: &str| held.get(k).is_some_and(|t| *t > now);
        let (note, recipient) = Self::key_of(call);
        if live(&note) {
            return Some("a spend of this note failed on the ledger a short while ago; try another relayer, or this one in an hour");
        }
        match recipient {
            Some(r) if r != own && live(r) => {
                Some("a payment to this recipient failed on the ledger a short while ago; try another relayer, or this one in an hour")
            }
            _ => None,
        }
    }

    fn hold(&self, call: &Call, own: &str) {
        let now = Instant::now();
        let Ok(mut held) = self.until.lock() else { return };
        if held.len() >= HELD_AT_MOST {
            held.retain(|_, t| *t > now);
        }
        if held.len() >= HELD_AT_MOST {
            return;
        }
        let (note, recipient) = Self::key_of(call);
        held.insert(note, now + HOLD);
        if let Some(r) = recipient.filter(|r| *r != own) {
            held.insert(r.to_string(), now + HOLD);
        }
    }

    /// Sends a call, and holds its note and recipient if the relayer was
    /// charged for a failure.
    async fn submit<C: Chain>(&self, chain: &mut C, call: &Call, own: &str) -> Result<String, String> {
        match chain.submit(call).await {
            Ok(tx) => Ok(tx),
            Err(e) => {
                if e.charged {
                    self.hold(call, own);
                }
                Err(e.why)
            }
        }
    }
}

/// A refusal, said to the wallet as it is.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Refused(pub String);

impl std::fmt::Display for Refused {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

fn refuse<T>(why: impl Into<String>) -> Result<T, Refused> {
    Err(Refused(why.into()))
}

/// The relayer's rules: which contracts, at what price, to which account.
#[derive(Debug, Clone)]
pub struct Rules {
    network: String,
    account: String,
    /// Payment contracts, by address.
    payments: HashMap<String, PrivateEntry>,
    /// Fee pools, by asset.
    fees: HashMap<String, PrivateEntry>,
}

impl Rules {
    /// Serves every payment contract whose asset has a fee pool. The price
    /// of a redemption is one fee note's value, the same as a payment's.
    pub fn new(network: &str, account: &str, payments: &[PrivateEntry], fees: &[PrivateEntry]) -> Self {
        let fees: HashMap<String, PrivateEntry> = fees.iter().map(|f| (f.asset.to_string(), *f)).collect();
        let payments = payments
            .iter()
            .filter(|p| fees.contains_key(p.asset))
            .map(|p| (p.contract.to_string(), *p))
            .collect();
        Self { network: network.into(), account: account.into(), payments, fees }
    }

    pub fn info(&self) -> Info {
        let mut contracts: Vec<ServedContract> = self
            .payments
            .values()
            .map(|p| {
                let fee = &self.fees[p.asset];
                ServedContract {
                    contract: p.contract.into(),
                    redeem_fee: fee.denomination.to_string(),
                    fee_pool: fee.contract.into(),
                }
            })
            .collect();
        contracts.sort_by(|a, b| a.contract.cmp(&b.contract));
        Info { network: self.network.clone(), account: self.account.clone(), contracts }
    }

    fn payment(&self, contract: &str) -> Result<&PrivateEntry, Refused> {
        self.payments.get(contract).map_or_else(|| refuse(format!("this relayer does not serve {contract}")), Ok)
    }

    fn fee_pool(&self, payment: &PrivateEntry) -> &PrivateEntry {
        &self.fees[payment.asset]
    }

    /// The redemption as it would be sent, if this relayer takes it.
    pub fn redeem(&self, r: &RedeemRequest) -> Result<Call, Refused> {
        let entry = self.payment(&r.spend.contract)?;
        let price = self.fee_pool(entry).denomination as i128;
        let fee: i128 = r.fee.parse().map_err(|_| Refused(format!("fee {:?} is not a whole number", r.fee)))?;
        if r.fee_to != self.account {
            return refuse(format!("the fee must go to this relayer, {}", self.account));
        }
        // Exactly one fee note: every relayed redemption looks alike on the
        // ledger, whichever relayer sent it.
        if fee != price {
            return refuse(format!("the fee is exactly {price}, one fee note"));
        }
        address(&r.recipient)?;
        let (root, nullifier, proof) = parts(&r.spend)?;
        Ok(Call::Redeem {
            contract: entry.contract.into(),
            root,
            nullifier,
            recipient: r.recipient.clone(),
            fee,
            fee_to: r.fee_to.clone(),
            proof,
        })
    }

    /// The fee note's redemption and the payment, in the order they are
    /// sent, if this relayer takes them.
    pub fn pay(&self, r: &PayRequest) -> Result<(Call, Call), Refused> {
        let entry = self.payment(&r.spend.contract)?;
        let pool = self.fee_pool(entry);
        if r.fee_note.contract != pool.contract {
            return refuse(format!("a payment here is paid for by a note of {}", pool.contract));
        }
        let (root, nullifier, proof) = parts(&r.fee_note)?;
        let fee = Call::Redeem {
            contract: pool.contract.into(),
            root,
            nullifier,
            recipient: self.account.clone(),
            fee: pool.denomination as i128,
            fee_to: self.account.clone(),
            proof,
        };
        let (root, nullifier, proof) = parts(&r.spend)?;
        let pay = Call::Pay { contract: entry.contract.into(), root, nullifier, successor: hex32(&r.successor)?, proof };
        Ok((fee, pay))
    }
}

fn hex32(text: &str) -> Result<[u8; 32], Refused> {
    let bytes = hex::decode(text).map_err(|_| Refused(format!("{text:?} is not hex")))?;
    bytes.try_into().map_err(|_| Refused("a root, nullifier or commitment is 32 bytes".into()))
}

fn parts(spend: &Spend) -> Result<([u8; 32], [u8; 32], Vec<u8>), Refused> {
    let proof = hex::decode(&spend.proof).map_err(|_| Refused("the proof is not hex".into()))?;
    if proof.is_empty() || proof.len() > 64 * 1024 {
        return refuse("the proof is empty or too long");
    }
    Ok((hex32(&spend.root)?, hex32(&spend.nullifier)?, proof))
}

fn address(text: &str) -> Result<(), Refused> {
    let ok = stellar_strkey::ed25519::PublicKey::from_string(text).is_ok()
        || stellar_strkey::Contract::from_string(text).is_ok();
    if ok { Ok(()) } else { refuse(format!("{text} is not a Stellar address")) }
}

/// Takes a redemption: checked by the rules, then simulated, then sent.
pub async fn relay_redeem<C: Chain>(rules: &Rules, held: &Held, chain: &mut C, r: &RedeemRequest) -> Outcome {
    let call = match rules.redeem(r) {
        Ok(c) => c,
        Err(e) => return failed(None, e.0),
    };
    if let Some(why) = held.refuses(&call, &rules.account) {
        return failed(None, why.into());
    }
    if let Err(e) = chain.check(&call).await {
        return failed(None, format!("the ledger would refuse this redemption: {e}"));
    }
    match held.submit(chain, &call, &rules.account).await {
        Ok(tx) => Outcome { tx: Some(tx), ..Outcome::default() },
        Err(e) => failed(None, format!("sending failed: {e}")),
    }
}

/// Takes a payment and its fee note. Both are simulated before either is
/// sent; the fee goes first, and the payment only once the fee has landed.
pub async fn relay_pay<C: Chain>(rules: &Rules, held: &Held, chain: &mut C, r: &PayRequest) -> Outcome {
    let (fee, pay) = match rules.pay(r) {
        Ok(calls) => calls,
        Err(e) => return failed(None, e.0),
    };
    for call in [&fee, &pay] {
        if let Some(why) = held.refuses(call, &rules.account) {
            return failed(None, why.into());
        }
    }
    if let Err(e) = chain.check(&fee).await {
        return failed(None, format!("the ledger would refuse the fee note: {e}"));
    }
    if let Err(e) = chain.check(&pay).await {
        return failed(None, format!("the ledger would refuse the payment: {e}"));
    }
    let fee_tx = match held.submit(chain, &fee, &rules.account).await {
        Ok(tx) => tx,
        Err(e) => return failed(None, format!("sending the fee note failed: {e}")),
    };
    match held.submit(chain, &pay, &rules.account).await {
        Ok(tx) => Outcome { fee_tx: Some(fee_tx), tx: Some(tx), error: None },
        Err(e) => failed(Some(fee_tx), format!("the fee note landed but sending the payment failed: {e}")),
    }
}

fn failed(fee_tx: Option<String>, error: String) -> Outcome {
    Outcome { fee_tx, tx: None, error: Some(error) }
}

#[cfg(test)]
mod tests {
    use super::*;

    const ME: &str = "GBFJG6XERWY64ARNBLUTH7NM5FGNAD4S5RA3PORGTUKD76O4SSRWGBVV";
    const OTHER: &str = "GBUBZ3PN4NWNE4XD7MH6KEG22YDSF6Y2KXI2KY6B6LFI3KSUW6JW3PR7";
    const USDC: &str = "CBIELTK6YBZJU5UP2WWQEUCYKLPU6AUNZ2BQ4WWFEIE3USCIHMXQDAMA";
    const ONE: PrivateEntry = PrivateEntry {
        code: "USDC",
        issuer: "GBBD47IF6LWK7P7MDEVSCWR7DPUWV3NY3DTQEVFL4NAT4AQH3ZLLFLA5",
        asset: USDC,
        decimals: 7,
        denomination: 10_000_000,
        contract: "CDWPZVJIXMBIZNF53XUEOF37WNLBJZD7B2DU5UCYQ5EHMCUUT44ECEX7",
        verifier: "CAN6HRBUJQL5YMADPHU63K7BXJPDY5MRKRXCJ7LQ4CUZ4IBIHMCO33Z3",
    };
    const FEE: PrivateEntry = PrivateEntry {
        denomination: 1_000_000,
        contract: "CBWF6ZG2MPJZ2CMAS6YUZXO3YBO7MM2J3B3Z6W2R7Y3QZTBUZSON5L7J",
        ..ONE
    };

    fn rules() -> Rules {
        Rules::new("testnet", ME, &[ONE], &[FEE])
    }

    /// Records what it was asked; refuses checks or sends on cue.
    #[derive(Default)]
    struct Fake {
        checked: Vec<Call>,
        sent: Vec<Call>,
        refuse_check: Option<usize>,
        refuse_send: Option<usize>,
        /// The refused send was included and failed, at the relayer's cost.
        charged: bool,
    }

    impl Chain for Fake {
        async fn check(&mut self, call: &Call) -> Result<(), String> {
            self.checked.push(call.clone());
            if self.refuse_check == Some(self.checked.len()) { Err("proof does not verify".into()) } else { Ok(()) }
        }
        async fn submit(&mut self, call: &Call) -> Result<String, SendError> {
            self.sent.push(call.clone());
            if self.refuse_send == Some(self.sent.len()) {
                Err(SendError { charged: self.charged, why: "timed out".into() })
            } else {
                Ok(format!("tx{}", self.sent.len()))
            }
        }
    }

    fn spend(contract: &str, n: u8) -> Spend {
        Spend { contract: contract.into(), root: hex::encode([1; 32]), nullifier: hex::encode([n; 32]), proof: hex::encode([7; 64]) }
    }

    fn redeem(fee: i128, fee_to: &str) -> RedeemRequest {
        RedeemRequest { spend: spend(ONE.contract, 2), recipient: OTHER.into(), fee: fee.to_string(), fee_to: fee_to.into() }
    }

    fn pay() -> PayRequest {
        PayRequest { spend: spend(ONE.contract, 2), successor: hex::encode([9; 32]), fee_note: spend(FEE.contract, 3) }
    }

    fn run<F: std::future::Future>(f: F) -> F::Output {
        tokio::runtime::Builder::new_current_thread().build().unwrap().block_on(f)
    }

    #[test]
    fn it_says_what_it_serves_and_charges() {
        let info = rules().info();
        assert_eq!(info.account, ME);
        assert_eq!(
            info.contracts,
            vec![ServedContract { contract: ONE.contract.into(), redeem_fee: "1000000".into(), fee_pool: FEE.contract.into() }]
        );
    }

    #[test]
    fn a_redemption_that_pays_it_is_checked_then_sent() {
        let mut chain = Fake::default();
        let out = run(relay_redeem(&rules(), &Held::default(), &mut chain, &redeem(1_000_000, ME)));
        assert_eq!(out, Outcome { tx: Some("tx1".into()), ..Outcome::default() });
        assert_eq!(chain.checked, chain.sent);
    }

    #[test]
    fn a_redemption_that_does_not_pay_it_is_refused_before_the_ledger() {
        for r in [redeem(999_999, ME), redeem(1_000_000, OTHER), redeem(1_000_001, ME), redeem(10_000_000, ME)] {
            let mut chain = Fake::default();
            let out = run(relay_redeem(&rules(), &Held::default(), &mut chain, &r));
            assert!(out.error.is_some() && out.tx.is_none(), "{r:?}");
            assert!(chain.checked.is_empty() && chain.sent.is_empty());
        }
        let mut unknown = redeem(1_000_000, ME);
        unknown.spend.contract = FEE.contract.into();
        assert!(rules().redeem(&unknown).is_err(), "a fee note is never redeemed to its holder here");
    }

    #[test]
    fn a_spend_the_ledger_would_refuse_is_never_sent() {
        let mut chain = Fake { refuse_check: Some(1), ..Fake::default() };
        let out = run(relay_redeem(&rules(), &Held::default(), &mut chain, &redeem(1_000_000, ME)));
        assert!(out.error.unwrap().contains("would refuse"));
        assert!(chain.sent.is_empty());

        // A payment whose own proof fails sends not even the fee.
        let mut chain = Fake { refuse_check: Some(2), ..Fake::default() };
        let out = run(relay_pay(&rules(), &Held::default(), &mut chain, &pay()));
        assert!(out.error.unwrap().contains("payment"));
        assert!(chain.sent.is_empty());
    }

    #[test]
    fn a_payment_sends_its_fee_note_first_whole_to_the_relayer() {
        let mut chain = Fake::default();
        let out = run(relay_pay(&rules(), &Held::default(), &mut chain, &pay()));
        assert_eq!(out, Outcome { fee_tx: Some("tx1".into()), tx: Some("tx2".into()), error: None });
        match &chain.sent[0] {
            Call::Redeem { contract, recipient, fee, fee_to, .. } => {
                assert_eq!((contract.as_str(), recipient.as_str(), *fee, fee_to.as_str()), (FEE.contract, ME, 1_000_000, ME));
            }
            other => panic!("the fee goes first, not {other:?}"),
        }
        assert!(matches!(&chain.sent[1], Call::Pay { successor, .. } if *successor == [9; 32]));
    }

    #[test]
    fn a_payment_that_fails_after_its_fee_says_the_fee_landed() {
        let mut chain = Fake { refuse_send: Some(2), ..Fake::default() };
        let out = run(relay_pay(&rules(), &Held::default(), &mut chain, &pay()));
        assert_eq!(out.fee_tx.as_deref(), Some("tx1"));
        assert!(out.tx.is_none() && out.error.unwrap().contains("fee note landed"));
    }

    /// A redemption that passed the check and then failed on the ledger cost
    /// the relayer a transaction and left the note unspent. Neither the note
    /// nor the recipient is taken again for a while; anything else is.
    #[test]
    fn a_spend_that_failed_at_the_relayers_cost_is_not_taken_again() {
        let held = Held::default();
        let mut chain = Fake { refuse_send: Some(1), charged: true, ..Fake::default() };
        let out = run(relay_redeem(&rules(), &held, &mut chain, &redeem(1_000_000, ME)));
        assert!(out.error.is_some());

        // The same note again, and another note to the same recipient.
        let mut chain = Fake::default();
        let out = run(relay_redeem(&rules(), &held, &mut chain, &redeem(1_000_000, ME)));
        assert!(out.error.unwrap().contains("this note"));
        let mut other_note = redeem(1_000_000, ME);
        other_note.spend.nullifier = hex::encode([5; 32]);
        let out = run(relay_redeem(&rules(), &held, &mut chain, &other_note));
        assert!(out.error.unwrap().contains("this recipient"));
        // The held note as a payment's note.
        let out = run(relay_pay(&rules(), &held, &mut chain, &pay()));
        assert!(out.error.unwrap().contains("this note"));
        assert!(chain.checked.is_empty() && chain.sent.is_empty(), "refused before the ledger");

        // Another note to another recipient is taken.
        let mut fresh = other_note.clone();
        fresh.recipient = ME.into();
        let out = run(relay_redeem(&rules(), &held, &mut chain, &fresh));
        assert_eq!(out.tx.as_deref(), Some("tx1"));
    }

    /// A send that failed without a charge (not accepted, or no answer)
    /// holds nothing: the holder may try again.
    #[test]
    fn a_send_that_cost_nothing_holds_nothing() {
        let held = Held::default();
        let mut chain = Fake { refuse_send: Some(1), ..Fake::default() };
        assert!(run(relay_redeem(&rules(), &held, &mut chain, &redeem(1_000_000, ME))).error.is_some());
        let out = run(relay_redeem(&rules(), &held, &mut chain, &redeem(1_000_000, ME)));
        assert_eq!(out.tx.as_deref(), Some("tx2"));
    }

    /// A fee note pays the relayer itself. Its failure holds the fee note,
    /// never the relayer's own account as a recipient.
    #[test]
    fn a_failed_fee_note_does_not_hold_the_relayer_itself() {
        let held = Held::default();
        let mut chain = Fake { refuse_send: Some(1), charged: true, ..Fake::default() };
        assert!(run(relay_pay(&rules(), &held, &mut chain, &pay())).error.is_some());
        let mut next = pay();
        next.fee_note.nullifier = hex::encode([6; 32]);
        let mut chain = Fake::default();
        let out = run(relay_pay(&rules(), &held, &mut chain, &next));
        assert!(out.tx.is_some(), "{out:?}");
    }

    #[test]
    fn a_payment_with_the_wrong_fee_note_is_refused() {
        let mut wrong = pay();
        wrong.fee_note.contract = ONE.contract.into();
        assert!(rules().pay(&wrong).is_err());
        let mut bad = pay();
        bad.successor = "zz".into();
        assert!(rules().pay(&bad).is_err());
    }

    #[test]
    fn requests_read_and_write_as_json() {
        let text = serde_json::to_string(&pay()).unwrap();
        assert!(text.contains("\"successor\"") && text.contains("\"fee_note\""));
        assert_eq!(serde_json::from_str::<PayRequest>(&text).unwrap(), pay());
    }
}
