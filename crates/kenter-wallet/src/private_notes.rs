//! Private mode: the notes a wallet holds, and what it does with them.
//!
//! A private note is a leaf in a contract's tree together with the secrets
//! that let its holder spend it. This module holds the record the wallet
//! keeps for each note, the port it is stored through, and the flows:
//! deposit, ask to be paid, pay, redeem, and handing a bearer note on.
//!
//! Three rules run through all of it.
//!
//! **Store before sending.** Whatever would be lost if the program stopped
//! after something left the wallet is written down first: a new note
//! before its deposit is sent, a note asked for before the request to pay
//! it is given out.
//!
//! **The chain decides a note's state.** A record says what the wallet last
//! saw. [`refresh`] corrects it from the wallet's copy of the tree and of
//! the list of spent notes, so a crash between sending and recording mends
//! itself. The wallet never asks an endpoint about one note.
//!
//! **Whoever is to hold a note makes it.** Its key, nk and blind all come
//! from the holder's seed, the contract and an index, and a payer is given
//! only the finished commitment. So a payer holds nothing the recipient
//! needs, and every note a wallet was ever paid can be found again from
//! its seed.
//!
//! **An index is used once.** Each note the wallet makes or asks to be paid
//! takes the next value of one counter, which only moves forward.

use kenter_note::{Address, Field};
use kenter_vault::notekey::{sign_with, NoteKeys, NotePublic, NoteScheme, NoteSecret, PrivateSecret, SpendAccount};
use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

use crate::error::{Result, WalletError};
use crate::private::{OwnNote, PreparedSpend, SpendProof, SpendProver};
use crate::private_tree::{TreeCache, TreeState};

/// The record's format. Raised when a field changes meaning.
pub const NOTE_VERSION: u32 = 1;

/// A private contract as a note names it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Target {
    /// The network's name, so a note of one network is never tried on
    /// another.
    pub network: String,
    /// The contract's `C...` address.
    pub contract: String,
    /// The same address as 32 bytes, as the hashes take it.
    pub contract_bytes: [u8; 32],
    /// The asset's contract address.
    pub asset: String,
    /// What one note is worth, in the asset's smallest unit.
    pub denomination: i128,
}

/// A `G...` account or `C...` contract address, as a redemption's
/// recipient. Anything else is refused by name.
pub fn recipient(text: &str) -> Result<Address> {
    let text = text.trim();
    if let Ok(k) = stellar_strkey::ed25519::PublicKey::from_string(text) {
        return Ok(Address::Account(k.0));
    }
    stellar_strkey::Contract::from_string(text)
        .map(|c| Address::Contract(c.0))
        .map_err(|_| WalletError::PrivateNote(format!("not a Stellar address: {text}")))
}

impl Target {
    /// A contract's `C...` address as the 32 bytes the hashes take.
    pub fn contract_bytes(contract: &str) -> Result<[u8; 32]> {
        stellar_strkey::Contract::from_string(contract)
            .map(|c| c.0)
            .map_err(|_| WalletError::PrivateNote(format!("not a contract address: {contract}")))
    }

    pub fn new(network: &str, contract: &str, contract_bytes: [u8; 32], state: &TreeState) -> Self {
        Target {
            network: network.to_string(),
            contract: contract.to_string(),
            contract_bytes,
            asset: state.asset.clone(),
            denomination: state.denomination,
        }
    }
}

/// Where a note's signing key is.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum NoteKey {
    /// In this wallet's vault, at a scheme and index.
    Derived { scheme: NoteScheme, n: u32 },
    /// Handed over with the note. Whoever handed it over has it too.
    Imported(NoteSecret),
}

/// What the wallet last saw of a note.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum NoteState {
    /// Written down, not yet seen in the tree.
    Pending,
    /// In the tree, unspent, and only this wallet can spend it.
    Held,
    /// In the tree and unspent, but it came by hand-off: whoever handed it
    /// over can still spend it. Not counted as held until it has been paid
    /// on to a key of this wallet's own.
    Unsettled,
    /// This wallet handed it on. It may still be unspent, and this wallet
    /// could still spend it, but it is no longer this wallet's to count.
    HandedOn,
    /// Its nullifier has been used.
    Spent,
}

/// How the wallet came by a note.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum NoteOrigin {
    /// The wallet paid for it itself.
    Deposit,
    /// The wallet asked to be paid and gave out its commitment. Anyone the
    /// request reached may be the one who paid.
    Received,
    /// It came as hand-off text.
    HandOff,
}

/// A payment started with a note.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Outgoing {
    /// The commitment being paid for: the recipient's new note.
    #[serde(with = "hex32")]
    pub successor: [u8; 32],
    /// Unix seconds after which the transaction can no longer be included.
    /// Until then the payment may still land, whatever the sender was told.
    pub valid_until: i64,
}

/// Added to a transaction's validity window before a payment is treated as
/// expired, for the difference between this machine's clock and the
/// ledger's.
pub const CLOCK_MARGIN_SECONDS: i64 = 300;

/// Where a payment started with a note stands.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PaymentStatus {
    /// The note has been spent, and the payment's successor is in the tree.
    Landed,
    /// The note has been spent, and this payment's successor is not in the
    /// tree: an earlier spend of it landed instead, such as a relayed
    /// payment set aside and then sent after all.
    SpentElsewhere,
    /// The note is unspent, and the transaction can still be included
    /// until this time.
    Pending { until: i64 },
    /// The note is unspent and the transaction's window has passed.
    Expired,
}

/// One private note.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PrivateNote {
    pub target: Target,
    pub key: NoteKey,
    pub public: NotePublic,
    pub nk: NoteSecret,
    pub blind: NoteSecret,
    pub commitment: [u8; 32],
    /// The leaf's position, once seen in the tree.
    pub position: Option<u64>,
    pub state: NoteState,
    pub origin: NoteOrigin,
    /// Unix seconds, from the shell's clock.
    pub created_at: i64,
    /// Set before a payment with this note is sent.
    pub paid_to: Option<Outgoing>,
    /// This wallet gave the note away by hand-off. Kept apart from the
    /// state, which says spent once the receiver spends it, so a note that
    /// comes back from spent comes back as handed on and is never counted.
    pub handed_on: bool,
}

impl PrivateNote {
    /// The note's name in the store: its commitment in hex.
    pub fn id(&self) -> String {
        hex::encode(self.commitment)
    }

    fn own(&self) -> OwnNote {
        OwnNote { public: self.public, nk: self.nk.clone(), blind: self.blind.clone() }
    }

    pub fn nullifier(&self) -> Result<[u8; 32]> {
        Ok(self.own().nullifier().map_err(prove_err)?.to_bytes())
    }

    /// Whether the note counts toward what the wallet holds.
    pub fn is_held(&self) -> bool {
        self.state == NoteState::Held
    }

    /// Whether the wallet may try to spend it.
    pub fn is_spendable(&self) -> bool {
        matches!(self.state, NoteState::Held | NoteState::Unsettled)
    }
}

/// One note asked for: the contract and the commitment to pay for. It
/// holds no secret. Whoever sees it can tell which leaf it becomes, and can
/// pay it; they cannot spend the note or see it spent.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Request {
    pub contract: String,
    pub commitment: [u8; 32],
}

impl Request {
    /// The request that asks for `note` to be paid.
    pub fn of(note: &PrivateNote) -> Self {
        Request { contract: note.target.contract.clone(), commitment: note.commitment }
    }
}

/// What a payer is given: one or more notes asked for, as one text. Each is
/// paid on its own, so a payment that stops part way leaves some paid and
/// the rest still to pay.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PaymentRequest {
    pub notes: Vec<Request>,
}

/// The most notes one request asks for. A QR code of sixteen entries is
/// about 2 KB, near the most a phone camera reads from a screen reliably.
pub const MAX_REQUEST_NOTES: usize = 16;

const REQUEST_PREFIX: &str = "kenter-private-request:2";
const HANDOFF_PREFIX: &str = "kenter-private-note:1";

impl PaymentRequest {
    /// The request that asks for every one of `notes` to be paid.
    pub fn of(notes: &[PrivateNote]) -> Self {
        PaymentRequest { notes: notes.iter().map(Request::of).collect() }
    }

    /// `kenter-private-request:2:<contract>:<commitment>,<contract>:<commitment>,...`
    pub fn to_text(&self) -> String {
        let entries: Vec<String> =
            self.notes.iter().map(|r| format!("{}:{}", r.contract, hex::encode(r.commitment))).collect();
        format!("{REQUEST_PREFIX}:{}", entries.join(","))
    }

    /// Reads a request, refusing anything a wallet could not have made: no
    /// entries or too many, a contract that is not a contract address, a
    /// commitment that is zero or not a field value, or one asked for twice.
    pub fn from_text(text: &str) -> Result<Self> {
        let bad = |why: &str| WalletError::PrivateNote(format!("not a private-payment request: {why}"));
        let rest = text
            .trim()
            .strip_prefix(REQUEST_PREFIX)
            .and_then(|r| r.strip_prefix(':'))
            .ok_or_else(|| bad("it does not start as one"))?;
        let mut notes = Vec::new();
        for entry in rest.split(',') {
            let mut parts = entry.split(':');
            let (Some(contract), Some(commitment), None) = (parts.next(), parts.next(), parts.next()) else {
                return Err(bad("an entry is not <contract>:<commitment>"));
            };
            if stellar_strkey::Contract::from_string(contract).is_err() {
                return Err(bad("an entry does not name a contract"));
            }
            let mut out = [0u8; 32];
            hex::decode_to_slice(commitment, &mut out).map_err(|_| bad("a commitment is not 32 bytes of hex"))?;
            match Field::from_bytes(&out) {
                Some(f) if f != Field::from_u128(0) => {}
                _ => return Err(bad("a commitment is not one a note can have")),
            }
            if notes.iter().any(|r: &Request| r.commitment == out) {
                return Err(bad("it asks for the same note twice"));
            }
            notes.push(Request { contract: contract.to_string(), commitment: out });
            if notes.len() > MAX_REQUEST_NOTES {
                return Err(bad(&format!("it asks for more than {MAX_REQUEST_NOTES} notes")));
            }
        }
        Ok(PaymentRequest { notes })
    }
}

/// Splits `amount` into notes of the given denominations, largest first.
/// `None` if they cannot make it exactly. Exact for denominations that each
/// divide the next larger one, as $1 and $10 do.
pub fn split_amount(amount: i128, denominations: &[i128]) -> Option<Vec<i128>> {
    if amount <= 0 {
        return None;
    }
    let mut sorted: Vec<i128> = denominations.iter().copied().filter(|d| *d > 0).collect();
    sorted.sort_unstable_by(|a, b| b.cmp(a));
    let mut left = amount;
    let mut out = Vec::new();
    for d in sorted {
        while left >= d {
            out.push(d);
            left -= d;
        }
    }
    (left == 0).then_some(out)
}

/// Which notes would pay a request, entry by entry.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct PaymentPlan {
    /// Entry index and the id of the note that pays it.
    pub pay: Vec<(usize, String)>,
    /// Entries already in the tree: paid, by this wallet or anyone else.
    pub paid: Vec<usize>,
    /// Entries a payment from this wallet has been sent for and not yet
    /// landed: entry index and the id of the note paying it. Paying them
    /// again would spend a second note on the same request entry, which
    /// the contract refuses only after the second proof.
    pub in_flight: Vec<(usize, String)>,
    /// Entries this wallet holds no free note for.
    pub missing: Vec<usize>,
}

/// Matches each entry of `request` to a held note in the same contract,
/// oldest first, each note used once. `is_paid` says whether an entry's
/// commitment is already in its contract's tree.
pub fn plan_payment(
    notes: &[PrivateNote],
    request: &PaymentRequest,
    is_paid: impl Fn(&Request) -> bool,
) -> PaymentPlan {
    let mut free: Vec<&PrivateNote> =
        notes.iter().filter(|n| n.state == NoteState::Held && n.paid_to.is_none()).collect();
    free.sort_by_key(|n| (n.created_at, n.commitment));
    let mut plan = PaymentPlan::default();
    for (i, entry) in request.notes.iter().enumerate() {
        if is_paid(entry) {
            plan.paid.push(i);
            continue;
        }
        let sending = notes.iter().find(|n| {
            n.state != NoteState::Spent
                && n.target.contract == entry.contract
                && n.paid_to.as_ref().is_some_and(|o| o.successor == entry.commitment)
        });
        if let Some(n) = sending {
            plan.in_flight.push((i, n.id()));
            continue;
        }
        match free.iter().position(|n| n.target.contract == entry.contract) {
            Some(k) => plan.pay.push((i, free.remove(k).id())),
            None => plan.missing.push(i),
        }
    }
    plan
}

/// The fewest held notes that make `amount` exactly, largest first, among
/// `notes` (the caller passes one asset's). `None` if no set of them does.
/// Exact for denominations that each divide the next larger one.
pub fn pick_for_amount(notes: &[PrivateNote], amount: i128) -> Option<Vec<String>> {
    if amount <= 0 {
        return None;
    }
    let mut free: Vec<&PrivateNote> =
        notes.iter().filter(|n| n.state == NoteState::Held && n.paid_to.is_none()).collect();
    free.sort_by(|a, b| b.target.denomination.cmp(&a.target.denomination).then(a.created_at.cmp(&b.created_at)));
    let mut left = amount;
    let mut out = Vec::new();
    for n in free {
        if n.target.denomination <= left {
            left -= n.target.denomination;
            out.push(n.id());
        }
    }
    (left == 0).then_some(out)
}

/// Storage for private notes. Kept apart from [`crate::ports::Store`] so a
/// shell without private mode implements nothing.
#[allow(async_fn_in_trait)]
pub trait PrivateStore {
    /// Takes the next note index and records the advance. Never the same
    /// value twice, also across restarts.
    async fn allocate_note_index(&mut self) -> Result<u32>;

    /// Raises the counter to at least `to` and reports where it stands.
    /// Never lowers it, so `to = 0` is a read.
    async fn advance_note_index(&mut self, to: u32) -> Result<u32>;

    /// Writes a note, replacing any record with the same id.
    async fn put_note(&mut self, note: &PrivateNote) -> Result<()>;

    async fn notes(&self) -> Result<Vec<PrivateNote>>;

    /// The wallet's mode, if one was recorded. Kept here because a private
    /// wallet is what it decides, and the backup reaches the store through
    /// this port.
    async fn wallet_mode(&self) -> Result<Option<crate::models::WalletMode>> {
        Ok(None)
    }

    /// Records the wallet's mode, once. Recording the mode it already has
    /// is a no-op; any other change, or a mode that does not fit what the
    /// wallet holds, is refused.
    async fn set_wallet_mode(&mut self, _mode: crate::models::WalletMode) -> Result<()> {
        Err(WalletError::Store("this store does not record a wallet mode".into()))
    }

    /// Whether the wallet must look for its notes from the seed before it
    /// makes a new one. Set by every restore of a private wallet,
    /// cleared only by a [`recover_from_seed`] that finished. Until then
    /// the note counter may be behind the indices the wallet really used.
    async fn seed_scan_due(&self) -> Result<bool> {
        Ok(false)
    }

    async fn set_seed_scan_due(&mut self, _due: bool) -> Result<()> {
        Err(WalletError::Store("this store does not record a seed scan".into()))
    }

    /// The spend account's extended public key, as [`SpendAccount::to_bytes`]
    /// gives it, if kept. Sealed with the notes: it names every spend
    /// note's public key.
    async fn spend_account(&self) -> Result<Option<[u8; 65]>> {
        Ok(None)
    }

    /// Keeps it. A store that cannot keep it does nothing, and the wallet
    /// asks the vault again next time.
    async fn set_spend_account(&mut self, _account: [u8; 65]) -> Result<()> {
        Ok(())
    }
}

/// The spend account key, read from the vault and checked against the one
/// kept in the store, or kept if there is none. Every spend note's public
/// key comes from it, so within one call a card is asked once and not once
/// a key.
///
/// The vault is always asked, so that a note is never made for keys it
/// cannot sign with: with the wallet's files, a second card, a card set up
/// again or one loaded from another phrase would otherwise get requests
/// that payers pay into notes nobody can spend. On a card the
/// question costs about half a second.
pub async fn spend_account<S, V>(store: &mut S, vault: &mut V, credential: &[u8]) -> Result<SpendAccount>
where
    S: PrivateStore,
    V: NoteKeys,
{
    let account = vault.spend_account(credential).map_err(vault_err)?;
    match store.spend_account().await? {
        Some(kept) if kept != account.to_bytes() => Err(WalletError::PrivateNote(
            "this card or vault does not hold the keys this wallet's notes were made for (another card, a card \
             set up again, or another phrase); no note is made until the right one is used"
                .into(),
        )),
        Some(_) => Ok(account),
        None => {
            store.set_spend_account(account.to_bytes()).await?;
            Ok(account)
        }
    }
}

/// The three calls that change a private contract. A shell implements it
/// over one contract and one paying account.
#[allow(async_fn_in_trait)]
pub trait PrivateSend {
    /// How long, in seconds, a transaction this sends can still be included
    /// after it was built.
    fn validity_seconds(&self) -> u64;

    /// Returns the new note's position.
    async fn deposit(&mut self, commitment: &[u8; 32]) -> Result<u64>;

    /// Returns the successor's position.
    async fn pay(
        &mut self,
        root: &[u8; 32],
        nullifier: &[u8; 32],
        successor: &[u8; 32],
        proof: &[u8],
    ) -> Result<u64>;

    async fn redeem(
        &mut self,
        root: &[u8; 32],
        nullifier: &[u8; 32],
        recipient: &Address,
        fee: i128,
        fee_to: &Address,
        proof: &[u8],
    ) -> Result<()>;
}

/// A spend's proof and the two values it is checked against.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Proved {
    pub root: [u8; 32],
    pub nullifier: [u8; 32],
    pub proof: Vec<u8>,
}

/// A relayer, which submits spends from its own account so the holder's
/// does not appear on them. A redemption goes through
/// [`PrivateSend::redeem`] with the relayer as `fee_to`; a payment, which
/// can carry no fee, goes here with the redemption of a fee note.
#[allow(async_fn_in_trait)]
pub trait RelaySend {
    /// As [`PrivateSend::validity_seconds`], for what the relayer sends.
    fn validity_seconds(&self) -> u64;

    /// Sends `pay` in `contract` and, before it, the redemption of a fee
    /// note in `fee_contract` whose whole value goes to the relayer.
    async fn pay_with_fee(
        &mut self,
        contract: &str,
        pay: &Proved,
        successor: &[u8; 32],
        fee_contract: &str,
        fee: &Proved,
    ) -> Result<()>;
}

/// A held fee note in `fee_target`, oldest first, not already being spent.
pub fn fee_note_for(notes: &[PrivateNote], fee_target: &Target) -> Option<String> {
    let mut free: Vec<&PrivateNote> = notes
        .iter()
        .filter(|n| {
            n.target.contract == fee_target.contract
                && n.target.network == fee_target.network
                && n.state == NoteState::Held
                && n.paid_to.is_none()
        })
        .collect();
    free.sort_by_key(|n| n.created_at);
    free.first().map(|n| n.id())
}

fn prove_err(e: crate::private::ProveError) -> WalletError {
    WalletError::PrivateNote(e.to_string())
}

fn vault_err(e: kenter_vault::VaultError) -> WalletError {
    WalletError::PrivateNote(format!("vault: {e}"))
}

fn field(bytes: &[u8; 32], what: &str) -> Result<Field> {
    Field::from_bytes(bytes).ok_or_else(|| WalletError::PrivateNote(format!("{what} is not a field value")))
}

fn secret_from_hex(text: &str) -> Option<NoteSecret> {
    let mut bytes = Zeroizing::new([0u8; 32]);
    hex::decode_to_slice(text, bytes.as_mut()).ok()?;
    Some(NoteSecret::from_bytes(*bytes))
}

fn find<'a>(notes: &'a [PrivateNote], target: &Target, id: &str) -> Result<&'a PrivateNote> {
    notes
        .iter()
        .find(|n| n.target.contract == target.contract && n.target.network == target.network && n.id() == id)
        .ok_or_else(|| WalletError::PrivateNote(format!("no note {id} in this contract")))
}

/// The error for a wallet whose seed scan has not finished.
pub fn scan_due() -> WalletError {
    WalletError::PrivateNote(
        "this wallet was restored and has not yet looked for its notes from the recovery phrase; \
         a new note could repeat an old one until it has"
            .into(),
    )
}

/// A new note of the wallet's own: the next index whose note is neither
/// in `cache`, a just-synced copy of the target's tree, nor in the store.
///
/// A note is made from its index alone, so an index used before (by a
/// copy of this wallet, or before a restore from an older backup) makes
/// the very note already in the tree. A request for it would read as paid
/// at once with nothing paid. Such an index is passed over. Refused
/// outright while a restored wallet's seed scan is due.
async fn fresh_note<S, V>(
    store: &mut S,
    vault: &mut V,
    credential: &[u8],
    secret: &PrivateSecret,
    cache: &TreeCache,
    target: &Target,
    scheme: NoteScheme,
) -> Result<(u32, NotePublic, OwnNote, [u8; 32])>
where
    S: PrivateStore,
    V: NoteKeys,
{
    if store.seed_scan_due().await? {
        return Err(scan_due());
    }
    // A spend key from the checked account, a bearer key from the vault
    // (bearer keys are hardened, so no account gives them).
    let account = match scheme {
        NoteScheme::Spend => Some(spend_account(store, vault, credential).await?),
        NoteScheme::Bearer => None,
    };
    let known: std::collections::HashSet<[u8; 32]> = store.notes().await?.iter().map(|n| n.commitment).collect();
    let leaves: std::collections::HashSet<Field> = cache.leaves().iter().copied().collect();
    loop {
        let n = store.allocate_note_index().await?;
        let public = match &account {
            Some(account) => account.child(n).map_err(vault_err)?,
            None => vault.note_public(scheme, n, credential).map_err(vault_err)?,
        };
        let nk = secret.nk(scheme, n).map_err(vault_err)?;
        let blind = secret.deposit_blind(scheme, &target.contract_bytes, n).map_err(vault_err)?;
        let own = OwnNote { public, nk, blind };
        let c = own.commitment().map_err(prove_err)?;
        if leaves.contains(&c) || known.contains(&c.to_bytes()) {
            continue;
        }
        return Ok((n, public, own, c.to_bytes()));
    }
}

/// Whether the tree holds `commitment` at `position`.
fn is_at(cache: &TreeCache, commitment: &[u8; 32], position: u64) -> bool {
    match (Field::from_bytes(commitment), cache.leaves().get(position as usize)) {
        (Some(c), Some(leaf)) => *leaf == c,
        _ => false,
    }
}

/// Where `commitment` is in the tree, if it is.
pub fn position_in(cache: &TreeCache, commitment: &[u8; 32]) -> Option<u64> {
    let c = Field::from_bytes(commitment)?;
    cache.leaves().iter().position(|l| *l == c).map(|p| p as u64)
}

/// Makes a new note of the wallet's own and deposits one denomination for
/// it. The note is stored before the deposit is sent. If the send fails or
/// its result is lost, the note stays [`NoteState::Pending`] and
/// [`refresh`] settles it either way.
///
/// `cache` is a just-synced copy of the target's tree: see [`fresh_note`].
#[allow(clippy::too_many_arguments)]
pub async fn deposit<S, V, T>(
    store: &mut S,
    vault: &mut V,
    credential: &[u8],
    secret: &PrivateSecret,
    send: &mut T,
    cache: &TreeCache,
    target: &Target,
    scheme: NoteScheme,
    now: i64,
) -> Result<PrivateNote>
where
    S: PrivateStore,
    V: NoteKeys,
    T: PrivateSend,
{
    let (n, public, own, commitment) = fresh_note(store, vault, credential, secret, cache, target, scheme).await?;
    let mut note = PrivateNote {
        target: target.clone(),
        key: NoteKey::Derived { scheme, n },
        public,
        commitment,
        nk: own.nk.clone(),
        blind: own.blind.clone(),
        position: None,
        state: NoteState::Pending,
        origin: NoteOrigin::Deposit,
        created_at: now,
        paid_to: None,
        handed_on: false,
    };
    store.put_note(&note).await?;
    let position = send.deposit(&note.commitment).await?;
    note.position = Some(position);
    note.state = NoteState::Held;
    store.put_note(&note).await?;
    Ok(note)
}

/// What [`refresh`] changed.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct Refreshed {
    /// Ids of notes now seen in the tree.
    pub confirmed: Vec<String>,
    /// Ids of notes now seen to be spent.
    pub spent: Vec<String>,
    /// Ids of notes that were recorded as spent and are not.
    pub unspent: Vec<String>,
    /// Ids of notes recorded at a position where the tree does not hold
    /// them, and found nowhere else in it.
    pub unplaced: Vec<String>,
}

/// Corrects the records of `target`'s notes from `cache`, which must have
/// just been synced. Nothing is asked of any endpoint.
///
/// A note not yet seen in the tree and now in it gets its position: a
/// deposit or a note asked for becomes held, one that came by hand-off
/// becomes unsettled. A note whose nullifier is in the list of spent notes
/// is spent, whoever spent it and from wherever. A note recorded as spent
/// whose nullifier is not in the list comes back.
///
/// A recorded position is checked every time, not only set once. A note
/// that is not in the tree where it was recorded takes the position it is
/// found at, or none: it is then not yet seen in the tree again, and no
/// longer counted as held. That is what mends a record made from a tree an
/// endpoint lied about.
pub async fn refresh<S>(store: &mut S, cache: &TreeCache, target: &Target) -> Result<Refreshed>
where
    S: PrivateStore,
{
    let mut out = Refreshed::default();
    for mut note in store.notes().await? {
        if note.target.contract != target.contract || note.target.network != target.network {
            continue;
        }
        let mut changed = false;
        let found = match note.position {
            Some(p) if is_at(cache, &note.commitment, p) => Some(p),
            _ => position_in(cache, &note.commitment),
        };
        if found != note.position {
            let was_placed = note.position.is_some();
            note.position = found;
            changed = true;
            if found.is_none() {
                if matches!(note.state, NoteState::Held | NoteState::Unsettled) {
                    note.state = NoteState::Pending;
                }
                out.unplaced.push(note.id());
            } else if !was_placed {
                if note.state == NoteState::Pending {
                    note.state = unspent_state(&note);
                }
                out.confirmed.push(note.id());
            }
        }
        if note.position.is_some() {
            let used = cache.is_spent(&note.nullifier()?);
            if used && note.state != NoteState::Spent {
                note.state = NoteState::Spent;
                out.spent.push(note.id());
                changed = true;
            } else if !used && note.state == NoteState::Spent {
                note.state = unspent_state(&note);
                out.unspent.push(note.id());
                changed = true;
            }
        }
        if changed {
            store.put_note(&note).await?;
        }
    }
    Ok(out)
}

/// What an unspent note in the tree is to this wallet.
fn unspent_state(note: &PrivateNote) -> NoteState {
    match (&note.key, note.origin) {
        _ if note.handed_on => NoteState::HandedOn,
        (NoteKey::Imported(_), _) | (_, NoteOrigin::HandOff) => NoteState::Unsettled,
        _ => NoteState::Held,
    }
}

/// Makes a note for someone else to pay for, and stores it as
/// [`NoteState::Pending`]. Give the payer [`Request::of`] it.
///
/// The note is made exactly as a deposit's is, so the wallet needs nothing
/// back from the payer: [`refresh`] finds the note once its commitment is
/// in the tree, and [`recover_from_seed`] finds it with nothing but the
/// seed. A request is for one contract; in another it would be a different
/// commitment.
///
/// The note counts as held once its commitment is in the tree, whoever put
/// it there. Someone who saw the request can deposit to it before the
/// payer does. That gives this wallet a note at their cost, and the
/// payer's own payment is then refused, with the payer's note untouched.
///
/// `cache` is a just-synced copy of the target's tree: see [`fresh_note`].
pub async fn request_receive<S, V>(
    store: &mut S,
    vault: &mut V,
    credential: &[u8],
    secret: &PrivateSecret,
    cache: &TreeCache,
    target: &Target,
    now: i64,
) -> Result<PrivateNote>
where
    S: PrivateStore,
    V: NoteKeys,
{
    let scheme = NoteScheme::Spend;
    let (n, public, own, commitment) = fresh_note(store, vault, credential, secret, cache, target, scheme).await?;
    let note = PrivateNote {
        target: target.clone(),
        key: NoteKey::Derived { scheme, n },
        public,
        commitment,
        nk: own.nk.clone(),
        blind: own.blind.clone(),
        position: None,
        state: NoteState::Pending,
        origin: NoteOrigin::Received,
        created_at: now,
        paid_to: None,
        handed_on: false,
    };
    store.put_note(&note).await?;
    Ok(note)
}

/// Signs and proves a spend of `note` bound to `context`, against the root
/// over every leaf in `cache`.
async fn prove<V, P>(
    note: &PrivateNote,
    cache: &TreeCache,
    context: &Field,
    vault: &mut V,
    credential: &[u8],
    prover: &P,
) -> Result<SpendProof>
where
    V: NoteKeys,
    P: SpendProver,
{
    if !note.is_spendable() {
        return Err(WalletError::PrivateNote(format!("note {} is {:?} and cannot be spent", note.id(), note.state)));
    }
    let prepared = PreparedSpend::new(&note.own(), cache.leaves(), context).map_err(prove_err)?;
    let sig = match &note.key {
        NoteKey::Derived { scheme, n } => {
            vault.sign_note(*scheme, *n, &prepared.message, credential).map_err(vault_err)?
        }
        NoteKey::Imported(key) => sign_with(key.as_bytes(), &prepared.message).map_err(vault_err)?,
    };
    let inputs = prepared.finish(sig).map_err(prove_err)?;
    prover.prove(&inputs).await.map_err(prove_err)
}

/// Pays note `id` for the commitment in `request`, and returns the new
/// note's position. The payer keeps nothing the recipient needs: the
/// recipient made the commitment and finds it in the tree.
///
/// When the payment started and when its transaction can last be included
/// are stored on the note before it is sent.
pub async fn pay<S, V, P, T>(
    store: &mut S,
    vault: &mut V,
    credential: &[u8],
    prover: &P,
    send: &mut T,
    cache: &TreeCache,
    target: &Target,
    id: &str,
    request: &Request,
    clock: &dyn Fn() -> i64,
) -> Result<u64>
where
    S: PrivateStore,
    V: NoteKeys,
    P: SpendProver,
    T: PrivateSend,
{
    if request.contract != target.contract {
        return Err(WalletError::PrivateNote(format!("the request is for {}", request.contract)));
    }
    let notes = store.notes().await?;
    let mut note = find(&notes, target, id)?.clone();
    if note.paid_to.is_some() {
        return Err(WalletError::PrivateNote(format!(
            "a payment with note {id} was already started and is not known to have failed"
        )));
    }
    let successor = field(&request.commitment, "the request's commitment")?;
    if successor == Field::from_u128(0) {
        return Err(WalletError::PrivateNote("the request's commitment is zero".into()));
    }
    // The contract takes a commitment once. Checked here so the payer is
    // told why, and before a proof is made.
    if position_in(cache, &request.commitment).is_some() {
        return Err(WalletError::PrivateNote("that request has already been paid".into()));
    }
    let context = kenter_note::context_pay(&target.contract_bytes, &successor);
    let proof = prove(&note, cache, &context, vault, credential, prover).await?;

    // Read after proving, which takes seconds: the transaction is built
    // after this, so its window ends within the margin of this value.
    let valid_until = clock().saturating_add(send.validity_seconds() as i64).saturating_add(CLOCK_MARGIN_SECONDS);
    note.paid_to = Some(Outgoing { successor: request.commitment, valid_until });
    store.put_note(&note).await?;
    let position = send.pay(&proof.root, &proof.nullifier, &request.commitment, &proof.proof).await?;
    note.state = NoteState::Spent;
    store.put_note(&note).await?;
    Ok(position)
}

/// Pays request with note `id` through a relayer, so this wallet's own
/// account does not appear on the payment. The relayer is paid by one of
/// the wallet's fee notes in `fee_target`, redeemed whole to `relayer`.
///
/// `cache` and `fee_cache` are just-synced copies of the two trees. The
/// note is marked as being paid before anything is sent, as with
/// [`pay`]; the fee note is marked spent once the relayer says it landed,
/// and [`refresh`] settles either if the answer is lost.
#[allow(clippy::too_many_arguments)]
pub async fn pay_relayed<S, V, P, R>(
    store: &mut S,
    vault: &mut V,
    credential: &[u8],
    prover: &P,
    relay: &mut R,
    cache: &TreeCache,
    target: &Target,
    fee_cache: &TreeCache,
    fee_target: &Target,
    relayer: &Address,
    id: &str,
    request: &Request,
    clock: &dyn Fn() -> i64,
) -> Result<()>
where
    S: PrivateStore,
    V: NoteKeys,
    P: SpendProver,
    R: RelaySend,
{
    if request.contract != target.contract {
        return Err(WalletError::PrivateNote(format!("the request is for {}", request.contract)));
    }
    if fee_target.contract == target.contract {
        return Err(WalletError::PrivateNote("a fee note is not paid from the payment's own contract".into()));
    }
    let notes = store.notes().await?;
    let mut note = find(&notes, target, id)?.clone();
    if note.paid_to.is_some() {
        return Err(WalletError::PrivateNote(format!(
            "a payment with note {id} was already started and is not known to have failed"
        )));
    }
    let fee_id = fee_note_for(&notes, fee_target).ok_or_else(|| {
        WalletError::PrivateNote("no fee note is held: deposit one to pay through a relayer".into())
    })?;
    let mut fee_note = find(&notes, fee_target, &fee_id)?.clone();
    let successor = field(&request.commitment, "the request's commitment")?;
    if successor == Field::from_u128(0) {
        return Err(WalletError::PrivateNote("the request's commitment is zero".into()));
    }
    if position_in(cache, &request.commitment).is_some() {
        return Err(WalletError::PrivateNote("that request has already been paid".into()));
    }
    let fee_value = fee_target.denomination;
    let fee_context = kenter_note::context_redeem(&fee_target.contract_bytes, relayer, fee_value, relayer)
        .ok_or_else(|| WalletError::PrivateNote("the fee is out of range".into()))?;
    let fee_proof = prove(&fee_note, fee_cache, &fee_context, vault, credential, prover).await?;
    let context = kenter_note::context_pay(&target.contract_bytes, &successor);
    let proof = prove(&note, cache, &context, vault, credential, prover).await?;

    let valid_until = clock().saturating_add(relay.validity_seconds() as i64).saturating_add(CLOCK_MARGIN_SECONDS);
    note.paid_to = Some(Outgoing { successor: request.commitment, valid_until });
    store.put_note(&note).await?;
    let pay = Proved { root: proof.root, nullifier: proof.nullifier, proof: proof.proof };
    let fee = Proved { root: fee_proof.root, nullifier: fee_proof.nullifier, proof: fee_proof.proof };
    relay.pay_with_fee(&target.contract, &pay, &request.commitment, &fee_target.contract, &fee).await?;
    fee_note.state = NoteState::Spent;
    store.put_note(&fee_note).await?;
    note.state = NoteState::Spent;
    store.put_note(&note).await
}

/// Where the payment started with a note stands, against a just-synced
/// copy. `None` if no payment is outstanding.
///
/// Whether it landed is read from the note's own nullifier, not from the
/// successor being in the tree: someone else may have paid the same
/// request first, and then the successor is there and this note is unspent.
pub fn payment_status(note: &PrivateNote, cache: &TreeCache, now: i64) -> Result<Option<PaymentStatus>> {
    let Some(out) = note.paid_to.as_ref() else { return Ok(None) };
    Ok(Some(if cache.is_spent(&note.nullifier()?) {
        if position_in(cache, &out.successor).is_some() { PaymentStatus::Landed } else { PaymentStatus::SpentElsewhere }
    } else if now <= out.valid_until {
        PaymentStatus::Pending { until: out.valid_until }
    } else {
        PaymentStatus::Expired
    }))
}

/// Sets aside a payment that was started with note `id` and did not land,
/// so the note can be paid again.
///
/// Refused while the transaction can still be included, and refused if the
/// note is spent. Clearing early could lose nothing: the recipient made the
/// commitment and needs nothing from this wallet. It is refused so the
/// wallet does not show as held a note it may be about to lose.
pub async fn clear_unsent_payment<S>(
    store: &mut S,
    cache: &TreeCache,
    target: &Target,
    id: &str,
    now: i64,
) -> Result<()>
where
    S: PrivateStore,
{
    let notes = store.notes().await?;
    let mut note = find(&notes, target, id)?.clone();
    match payment_status(&note, cache, now)? {
        None => return Ok(()),
        Some(PaymentStatus::Landed | PaymentStatus::SpentElsewhere) => {
            return Err(WalletError::PrivateNote(format!("note {id} has been spent")))
        }
        Some(PaymentStatus::Pending { until }) => {
            return Err(WalletError::PrivateNote(format!(
                "the payment with note {id} can still land for another {} s; it is not known yet whether it will",
                until - now
            )))
        }
        Some(PaymentStatus::Expired) => {}
    }
    note.paid_to = None;
    store.put_note(&note).await
}

/// Redeems note `id`: `fee` of its value to `fee_to`, the rest to
/// `recipient`.
pub async fn redeem<S, V, P, T>(
    store: &mut S,
    vault: &mut V,
    credential: &[u8],
    prover: &P,
    send: &mut T,
    cache: &TreeCache,
    target: &Target,
    id: &str,
    recipient: &Address,
    fee: i128,
    fee_to: &Address,
) -> Result<()>
where
    S: PrivateStore,
    V: NoteKeys,
    P: SpendProver,
    T: PrivateSend,
{
    if fee < 0 || fee > target.denomination {
        return Err(WalletError::PrivateNote("the fee must be between nothing and the note's value".into()));
    }
    let notes = store.notes().await?;
    let mut note = find(&notes, target, id)?.clone();
    if note.paid_to.is_some() {
        return Err(WalletError::PrivateNote(format!("a payment with note {id} was already started")));
    }
    let context = kenter_note::context_redeem(&target.contract_bytes, recipient, fee, fee_to)
        .ok_or_else(|| WalletError::PrivateNote("the fee is out of range".into()))?;
    let proof = prove(&note, cache, &context, vault, credential, prover).await?;
    send.redeem(&proof.root, &proof.nullifier, recipient, fee, fee_to, &proof.proof).await?;
    note.state = NoteState::Spent;
    store.put_note(&note).await
}

/// The text that hands bearer note `id` to someone else: its key, nk and
/// blind. Whoever reads it can spend the note, and so can this wallet until
/// they do. The note is marked [`NoteState::HandedOn`] and stops counting.
pub async fn export_handoff<S, V>(
    store: &mut S,
    vault: &mut V,
    credential: &[u8],
    target: &Target,
    id: &str,
) -> Result<Zeroizing<String>>
where
    S: PrivateStore,
    V: NoteKeys,
{
    let notes = store.notes().await?;
    let mut note = find(&notes, target, id)?.clone();
    let NoteKey::Derived { scheme: NoteScheme::Bearer, n } = note.key else {
        return Err(WalletError::PrivateNote("only a bearer note can be handed on".into()));
    };
    if !matches!(note.state, NoteState::Held | NoteState::HandedOn) {
        return Err(WalletError::PrivateNote(format!("note {id} is {:?}", note.state)));
    }
    let key = vault.export_note_key(n, credential).map_err(vault_err)?;
    let text = Zeroizing::new(format!(
        "{HANDOFF_PREFIX}:{}:{}:{}:{}",
        target.contract,
        hex::encode(key.as_bytes()),
        hex::encode(note.nk.as_bytes()),
        hex::encode(note.blind.as_bytes()),
    ));
    note.state = NoteState::HandedOn;
    note.handed_on = true;
    store.put_note(&note).await?;
    Ok(text)
}

/// Takes in a note from hand-off text. The note must be in the just-synced
/// tree and not in the list of spent notes. It is stored as [`NoteState::Unsettled`]: the giver
/// still has the key, so it is this wallet's only once paid on.
pub async fn import_handoff<S>(
    store: &mut S,
    cache: &TreeCache,
    target: &Target,
    text: &str,
    now: i64,
) -> Result<PrivateNote>
where
    S: PrivateStore,
{
    let bad = || WalletError::PrivateNote("not a private note hand-off".into());
    let rest = text.trim().strip_prefix(HANDOFF_PREFIX).and_then(|r| r.strip_prefix(':')).ok_or_else(bad)?;
    let mut parts = rest.split(':');
    let (Some(contract), Some(key), Some(nk), Some(blind), None) =
        (parts.next(), parts.next(), parts.next(), parts.next(), parts.next())
    else {
        return Err(bad());
    };
    if contract != target.contract {
        return Err(WalletError::PrivateNote(format!("the note is in {contract}")));
    }
    let key = secret_from_hex(key).ok_or_else(bad)?;
    let (nk, blind) = (secret_from_hex(nk).ok_or_else(bad)?, secret_from_hex(blind).ok_or_else(bad)?);
    let public = kenter_vault::notekey::public_of(key.as_bytes()).map_err(vault_err)?;
    let own = OwnNote { public, nk: nk.clone(), blind: blind.clone() };
    let commitment = own.commitment().map_err(prove_err)?.to_bytes();
    let position = position_in(cache, &commitment)
        .ok_or_else(|| WalletError::PrivateNote("the note is not in the contract's tree".into()))?;
    if cache.is_spent(&own.nullifier().map_err(prove_err)?.to_bytes()) {
        return Err(WalletError::PrivateNote("the note has already been spent".into()));
    }
    if store.notes().await?.iter().any(|n| n.commitment == commitment && n.target.contract == target.contract) {
        return Err(WalletError::PrivateNote("this wallet already has that note".into()));
    }
    let note = PrivateNote {
        target: target.clone(),
        key: NoteKey::Imported(key),
        public,
        nk,
        blind,
        commitment,
        position: Some(position),
        state: NoteState::Unsettled,
        origin: NoteOrigin::HandOff,
        created_at: now,
        paid_to: None,
        handed_on: false,
    };
    store.put_note(&note).await?;
    Ok(note)
}

/// How many indices in a row may hold no note of this wallet before
/// [`recover_from_seed`] stops looking. Every request takes an index and
/// leaves no leaf until it is paid, so a run of unpaid requests is ordinary
/// use. And a wallet restored by an earlier recovery made its next note
/// [`RECOVERY_SKIP`] past the last one found, so the gap must be wider than
/// the skip: it is twice the skip, which leaves a run of a thousand unpaid
/// requests either side of a recovery. The scan is local, so a wide gap
/// costs only time.
pub const RECOVERY_GAP: u32 = 2 * RECOVERY_SKIP;

/// How far [`recover_from_seed`] moves the counter past the last index it
/// found. A request given out and not yet paid is not in the tree, so the
/// counter is moved clear of such indices: used again, one would make the
/// same commitment, which the contract takes only once. A request more than
/// this far past the last paid note could be made again; the worst that
/// does is a payment the contract refuses, which costs the payer nothing.
pub const RECOVERY_SKIP: u32 = 1000;

/// What [`recover_from_seed`] did.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct Recovered {
    /// Ids of notes found and stored.
    pub found: Vec<String>,
    /// Notes found that the wallet already had.
    pub known: usize,
    /// Where the note counter stands afterwards.
    pub next_note_index: u32,
}

/// Finds the wallet's notes again with nothing but the seed.
///
/// A note's key, nk and blind all come from the seed, the contract and the
/// index, whether the wallet deposited it or asked someone to pay it. So
/// the wallet can compute what its note at each index would be and look
/// for it among the leaves. It walks the indices from zero, in both
/// schemes and in every contract given, and stops after `gap` indices in a
/// row with nothing. Each cache must have just been synced; a note found
/// is recorded as spent or held by the cache's list of spent notes.
///
/// **What this cannot find.** A note that came by hand-off, whose key is
/// someone else's. A request that has not been paid yet: it is found by a
/// later run, once it is. And a note past a longer run of unused indices
/// than `gap`; a larger `gap` finds it. A bearer note this wallet handed
/// on is found and shown as held until the receiver spends it.
///
/// The counter is left [`RECOVERY_SKIP`] past the highest index found.
pub async fn recover_from_seed<S, V>(
    store: &mut S,
    vault: &mut V,
    credential: &[u8],
    secret: &PrivateSecret,
    contracts: &[(&Target, &TreeCache)],
    gap: u32,
    now: i64,
) -> Result<Recovered>
where
    S: PrivateStore,
    V: NoteKeys,
{
    use std::collections::HashMap;
    let positions: Vec<HashMap<Field, u64>> = contracts
        .iter()
        .map(|(_, cache)| cache.leaves().iter().enumerate().map(|(i, l)| (*l, i as u64)).collect())
        .collect();
    let have = store.notes().await?;
    let account = spend_account(store, vault, credential).await?;
    let mut out = Recovered::default();
    let (mut n, mut misses, mut highest) = (0u32, 0u32, None);
    // Spend keys come from the account, with no vault. Bearer keys are
    // asked for a run at a time, so a vault that must open its sealed seed
    // to answer opens it once a run and not once a key.
    const RUN: u32 = 256;
    let mut bearers: Vec<NotePublic> = Vec::new();
    let schemes: &[NoteScheme] =
        if vault.makes_bearer_notes() { &[NoteScheme::Spend, NoteScheme::Bearer] } else { &[NoteScheme::Spend] };
    while misses < gap && n < 0x8000_0000 {
        if n % RUN == 0 && vault.makes_bearer_notes() {
            let wanted: Vec<(NoteScheme, u32)> = (n..(n + RUN).min(0x8000_0000)).map(|i| (NoteScheme::Bearer, i)).collect();
            bearers = vault.note_publics(&wanted, credential).map_err(vault_err)?;
        }
        let mut hit = false;
        for &scheme in schemes {
            let public = match scheme {
                NoteScheme::Spend => account.child(n).map_err(vault_err)?,
                NoteScheme::Bearer => bearers[(n % RUN) as usize],
            };
            let nk = secret.nk(scheme, n).map_err(vault_err)?;
            for ((target, cache), leaves) in contracts.iter().zip(&positions) {
                let blind = secret.deposit_blind(scheme, &target.contract_bytes, n).map_err(vault_err)?;
                let own = OwnNote { public, nk: nk.clone(), blind };
                let commitment = own.commitment().map_err(prove_err)?;
                let Some(&position) = leaves.get(&commitment) else { continue };
                hit = true;
                let commitment = commitment.to_bytes();
                if have.iter().any(|h| h.commitment == commitment && h.target == **target) {
                    out.known += 1;
                    continue;
                }
                let spent = cache.is_spent(&own.nullifier().map_err(prove_err)?.to_bytes());
                let note = PrivateNote {
                    target: (*target).clone(),
                    key: NoteKey::Derived { scheme, n },
                    public,
                    nk: own.nk.clone(),
                    blind: own.blind.clone(),
                    commitment,
                    position: Some(position),
                    state: if spent { NoteState::Spent } else { NoteState::Held },
                    // The seed does not say which; nothing depends on it.
                    origin: NoteOrigin::Deposit,
                    created_at: now,
                    paid_to: None,
                    handed_on: false,
                };
                store.put_note(&note).await?;
                out.found.push(note.id());
            }
        }
        if hit {
            highest = Some(n);
            misses = 0;
        } else {
            misses += 1;
        }
        n += 1;
    }
    let past = highest.map(|h| h.saturating_add(1)).unwrap_or(0);
    out.next_note_index = store.advance_note_index(past.saturating_add(RECOVERY_SKIP)).await?;
    // Only now, and only for a scan at least as wide as the default: a
    // narrower one may have stopped short of notes still out there.
    if gap >= RECOVERY_GAP && store.seed_scan_due().await? {
        store.set_seed_scan_due(false).await?;
    }
    Ok(out)
}

// ── The stored form ──

mod hex32 {
    use serde::{Deserialize, Deserializer, Serializer};

    pub fn serialize<S: Serializer>(bytes: &[u8; 32], s: S) -> Result<S::Ok, S::Error> {
        s.serialize_str(&hex::encode(bytes))
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<[u8; 32], D::Error> {
        let text = String::deserialize(d)?;
        let mut out = [0u8; 32];
        hex::decode_to_slice(&text, &mut out).map_err(serde::de::Error::custom)?;
        Ok(out)
    }
}

/// A note as stores and backups hold it: JSON, bytes in hex. It carries
/// the note's secrets, so it is only ever written sealed.
#[derive(Serialize, Deserialize)]
struct StoredNote {
    version: u32,
    network: String,
    contract: String,
    #[serde(with = "hex32")]
    contract_bytes: [u8; 32],
    asset: String,
    /// As text: JSON numbers do not hold an i128.
    denomination: String,
    /// `spend`, `bearer`, or `imported`.
    key: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    n: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    imported_key: Option<String>,
    #[serde(with = "hex32")]
    public_x: [u8; 32],
    #[serde(with = "hex32")]
    public_y: [u8; 32],
    nk: String,
    blind: String,
    #[serde(with = "hex32")]
    commitment: [u8; 32],
    #[serde(default, skip_serializing_if = "Option::is_none")]
    position: Option<u64>,
    state: NoteState,
    origin: NoteOrigin,
    created_at: i64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    paid_to: Option<Outgoing>,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    handed_on: bool,
}

impl Drop for StoredNote {
    fn drop(&mut self) {
        use zeroize::Zeroize;
        self.nk.zeroize();
        self.blind.zeroize();
        if let Some(k) = &mut self.imported_key {
            k.zeroize();
        }
    }
}

impl PrivateNote {
    /// The note as sealed stores and backups hold it.
    pub fn to_json(&self) -> Result<Zeroizing<Vec<u8>>> {
        let (key, n, imported_key) = match &self.key {
            NoteKey::Derived { scheme: NoteScheme::Spend, n } => ("spend", Some(*n), None),
            NoteKey::Derived { scheme: NoteScheme::Bearer, n } => ("bearer", Some(*n), None),
            NoteKey::Imported(k) => ("imported", None, Some(hex::encode(k.as_bytes()))),
        };
        let stored = StoredNote {
            version: NOTE_VERSION,
            network: self.target.network.clone(),
            contract: self.target.contract.clone(),
            contract_bytes: self.target.contract_bytes,
            asset: self.target.asset.clone(),
            denomination: self.target.denomination.to_string(),
            key: key.to_string(),
            n,
            imported_key,
            public_x: self.public.x,
            public_y: self.public.y,
            nk: hex::encode(self.nk.as_bytes()),
            blind: hex::encode(self.blind.as_bytes()),
            commitment: self.commitment,
            position: self.position,
            state: self.state,
            origin: self.origin,
            created_at: self.created_at,
            paid_to: self.paid_to.clone(),
            handed_on: self.handed_on,
        };
        serde_json::to_vec(&stored)
            .map(Zeroizing::new)
            .map_err(|e| WalletError::Store(format!("encoding a private note: {e}")))
    }

    /// Reads [`to_json`](Self::to_json), and checks the record against
    /// itself: the commitment must be the one its public key, nk and blind
    /// give. A record that fails is reported, never used.
    pub fn from_json(bytes: &[u8]) -> Result<Self> {
        let bad = |what: &str| WalletError::Store(format!("a private note record is wrong: {what}"));
        let s: StoredNote = serde_json::from_slice(bytes).map_err(|e| bad(&e.to_string()))?;
        if s.version != NOTE_VERSION {
            return Err(bad(&format!("version {}", s.version)));
        }
        let key = match (s.key.as_str(), s.n, &s.imported_key) {
            ("spend", Some(n), None) => NoteKey::Derived { scheme: NoteScheme::Spend, n },
            ("bearer", Some(n), None) => NoteKey::Derived { scheme: NoteScheme::Bearer, n },
            ("imported", None, Some(k)) => NoteKey::Imported(secret_from_hex(k).ok_or_else(|| bad("key"))?),
            _ => return Err(bad("key")),
        };
        let note = PrivateNote {
            target: Target {
                network: s.network.clone(),
                contract: s.contract.clone(),
                contract_bytes: s.contract_bytes,
                asset: s.asset.clone(),
                denomination: s.denomination.parse().map_err(|_| bad("denomination"))?,
            },
            key,
            public: NotePublic { x: s.public_x, y: s.public_y },
            nk: secret_from_hex(&s.nk).ok_or_else(|| bad("nk"))?,
            blind: secret_from_hex(&s.blind).ok_or_else(|| bad("blind"))?,
            commitment: s.commitment,
            position: s.position,
            state: s.state,
            origin: s.origin,
            created_at: s.created_at,
            paid_to: s.paid_to.clone(),
            handed_on: s.handed_on,
        };
        let commitment = note.own().commitment().map_err(|_| bad("secrets"))?;
        if commitment.to_bytes() != note.commitment {
            return Err(bad("the commitment is not the one its secrets give"));
        }
        // The contract's bytes are what blinds and contexts are made from,
        // so they must be the address the record names.
        match stellar_strkey::Contract::from_string(&note.target.contract) {
            Ok(c) if c.0 == note.target.contract_bytes => {}
            _ => return Err(bad("the contract's bytes are not its address")),
        }
        if let NoteKey::Imported(key) = &note.key {
            let public = kenter_vault::notekey::public_of(key.as_bytes()).map_err(|_| bad("imported key"))?;
            if public != note.public {
                return Err(bad("the imported key is not the note's key"));
            }
        }
        Ok(note)
    }
}

/// A [`PrivateStore`] in memory, for tests and sessions that keep nothing.
#[derive(Debug, Default)]
pub struct MemoryPrivateStore {
    next: u32,
    notes: Vec<PrivateNote>,
    scan_due: bool,
    account: Option<[u8; 65]>,
}

impl PrivateStore for MemoryPrivateStore {
    async fn allocate_note_index(&mut self) -> Result<u32> {
        let n = self.next;
        self.next = n.checked_add(1).filter(|v| *v < 0x8000_0000).ok_or_else(index_spent)?;
        Ok(n)
    }

    async fn advance_note_index(&mut self, to: u32) -> Result<u32> {
        self.next = self.next.max(to);
        Ok(self.next)
    }

    async fn put_note(&mut self, note: &PrivateNote) -> Result<()> {
        // Through the stored form, as a real store would.
        let note = PrivateNote::from_json(&note.to_json()?)?;
        match self.notes.iter_mut().find(|n| n.id() == note.id() && n.target.contract == note.target.contract) {
            Some(slot) => *slot = note,
            None => self.notes.push(note),
        }
        Ok(())
    }

    async fn notes(&self) -> Result<Vec<PrivateNote>> {
        Ok(self.notes.clone())
    }

    async fn seed_scan_due(&self) -> Result<bool> {
        Ok(self.scan_due)
    }

    async fn set_seed_scan_due(&mut self, due: bool) -> Result<()> {
        self.scan_due = due;
        Ok(())
    }

    async fn spend_account(&self) -> Result<Option<[u8; 65]>> {
        Ok(self.account)
    }

    async fn set_spend_account(&mut self, account: [u8; 65]) -> Result<()> {
        self.account = Some(account);
        Ok(())
    }
}

/// The error for a counter that has given out every index a key path takes.
pub fn index_spent() -> WalletError {
    WalletError::PrivateNote("this wallet has used every note index".into())
}
