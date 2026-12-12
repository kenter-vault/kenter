//! The shell's side of a private wallet: the workers that send.
//!
//! Each runs on its own thread with its own runtime, as the standard
//! deposit does, and reports progress as `UiEvent`s.

use kenter_client::network::PrivateEntry;
use kenter_client::{PrivateClient, TxBuilder};
use kenter_ui::private_wallet::{self, fmt_value};
use kenter_ui::receive::UiEvent;
use kenter_ui::wallet::Network;
use kenter_ui::{PrivateDepositState, PrivateDepositView, SessionCreds};
use kenter_vault::notekey::{NoteScheme, PrivateSecret};
use kenter_wallet::private_files::{self, Expected};
use kenter_wallet::private_notes::{self as notes, Target};
use winit::event_loop::EventLoopProxy;

/// The deposit page, for `count` notes of the `selected` value.
pub fn deposit_view(selected: usize, count: u32, from: Option<String>, state: PrivateDepositState) -> PrivateDepositView {
    let entries = private_wallet::deposit_entries();
    let selected = selected.min(entries.len().saturating_sub(1));
    let count = count.clamp(1, kenter_ui::MAX_DEPOSIT_NOTES);
    let total = entries
        .get(selected)
        .map(|e| fmt_value(e.denomination * count as u64, e))
        .unwrap_or_default();
    PrivateDepositView {
        values: entries.iter().map(|e| fmt_value(e.denomination, e)).collect(),
        selected,
        count,
        total,
        from,
        advice: entries
            .get(selected)
            .filter(|e| private_wallet::fee_entries().iter().any(|f| f.contract == e.contract))
            .map(|_| private_wallet::FEE_NOTE_ADVICE.into()),
        notice: private_wallet::notice().into(),
        state,
    }
}

/// Held by whatever is writing the wallet's private records: a job for as
/// long as it runs, or the wallet's own clock for one reading. A record is
/// read, changed and written back in separate steps, so a reading that
/// corrected records while a job was writing them could put back an older
/// copy of a note over the job's. The clock does not wait for this: when
/// a job holds it, that reading is skipped.
pub static RECORDS: std::sync::Mutex<()> = std::sync::Mutex::new(());

fn records() -> std::sync::MutexGuard<'static, ()> {
    RECORDS.lock().unwrap_or_else(|e| e.into_inner())
}

fn unix_now() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

/// Deposits `count` notes of `entry`'s value, one transaction each, from
/// the wallet's own account. Each note is kept before its deposit is sent,
/// so a deposit whose answer is lost is settled by the next sync.
pub async fn deposit_job(
    proxy: &EventLoopProxy<UiEvent>,
    creds: kenter_wallet::StoreCredentials,
    session: SessionCreds,
    entry: PrivateEntry,
    count: u32,
) -> PrivateDepositState {
    let _records = records();
    let mut landed = 0u32;
    let fail = |landed: u32, message: String| PrivateDepositState::Failed { landed, message };
    let net = Network::current();
    let Some(dir) = kenter_ui::wallet::default_wallet_dir() else {
        return fail(0, "set KENTER_WALLET_DIR".into());
    };
    let Some(vault_path) = kenter_ui::receive::default_vault_path() else {
        return fail(0, "set KENTER_VAULT".into());
    };
    let _ = vault_path;
    let Opened { mut vault, secret, submitter, .. } = match open(creds.clone(), &session) {
        Ok(w) => w,
        Err(e) => return fail(0, e),
    };
    let submitter = match submitter {
        Ok(kp) => kp,
        Err(e) => return fail(0, format!("{e} to pay the deposits from")),
    };
    let mut store = match kenter_wallet::FileStore::open(&dir, creds) {
        Ok(s) => s,
        Err(e) => return fail(0, e.to_string()),
    };
    let mut client = PrivateClient::new(TxBuilder::new(net.rpc_client(), submitter), entry.contract);
    let value = fmt_value(entry.denomination, &entry);

    let step = |landed: u32, what: String| {
        let _ = proxy.send_event(UiEvent::PrivateDeposit(PrivateDepositState::Working { landed, total: count, what }));
    };
    step(0, format!("checking the {value} contract"));
    let expected = Expected { asset: entry.asset, denomination: entry.denomination as i128, verifier: entry.verifier };
    let synced = match private_files::synced_tree(&client, &dir, entry.contract, Some(expected)).await {
        Ok(s) => s,
        Err(e) => return fail(0, e.to_string()),
    };
    if synced.state.count + count as u64 > synced.state.capacity() {
        return fail(0, "the contract's tree has no room for that many notes".into());
    }
    let bytes = match Target::contract_bytes(entry.contract) {
        Ok(b) => b,
        Err(e) => return fail(0, e.to_string()),
    };
    // From the build's entry, not the endpoint's answer: the value a
    // note is recorded at is the value this build lists.
    let target = Target {
        network: net.name.to_string(),
        contract: entry.contract.to_string(),
        contract_bytes: bytes,
        asset: entry.asset.to_string(),
        denomination: entry.denomination as i128,
    };
    for k in 0..count {
        step(landed, format!("depositing note {} of {count}", k + 1));
        let sent = notes::deposit(
            &mut store,
            &mut vault,
            &session.owner,
            &secret,
            &mut client,
            &synced.cache,
            &target,
            NoteScheme::Spend,
            unix_now(),
        )
        .await;
        private_files::mark_sent(&dir, entry.contract);
        match sent {
            Ok(_) => landed += 1,
            Err(e) => return fail(landed, e.to_string()),
        }
    }
    PrivateDepositState::Done { landed, total: fmt_value(entry.denomination * landed as u64, &entry) }
}

/// The wallet opened for private notes: the vault (software, or the card
/// for a card wallet, which must then be in the reader), the secret nk and
/// blinds come from, the store, and the account that pays deposits and
/// unrelayed spends.
struct Opened {
    vault: kenter_ui::vault::GuiVault,
    secret: PrivateSecret,
    store: kenter_wallet::FileStore,
    /// The account's keypair. Kept in the vault file for either custody (a
    /// card wallet's account key is made from the card at setup), so it is
    /// read before the vault is handed to the card.
    submitter: Result<kenter_crypto::keypair::StellarKeypair, String>,
}

fn open(creds: kenter_wallet::StoreCredentials, session: &SessionCreds) -> Result<Opened, String> {
    let dir = kenter_ui::wallet::default_wallet_dir().ok_or("set KENTER_WALLET_DIR")?;
    let vault_path = kenter_ui::receive::default_vault_path().ok_or("set KENTER_VAULT")?;
    let soft = kenter_vault::SoftVault::open(&vault_path).map_err(|e| e.to_string())?;
    let submitter = match kenter_vault::KeyVault::list_keys(&soft) {
        Ok(k) if !k.is_empty() => soft.keypair(k[0].slot, &session.account).map_err(|e| e.to_string()),
        Ok(_) => Err("no account in the vault".into()),
        Err(e) => Err(e.to_string()),
    };
    let custody = soft.custody().cloned();
    let mut vault = kenter_ui::vault::GuiVault::open(custody.as_ref(), soft).map_err(|e| e.to_string())?;
    let secret = PrivateSecret::from_vault(&mut vault, &session.owner).map_err(|e| e.to_string())?;
    let store = kenter_wallet::FileStore::open(&dir, creds).map_err(|e| e.to_string())?;
    Ok(Opened { vault, secret, store, submitter })
}

/// A note's target from the build's entry, never from an endpoint.
fn target_of(entry: &PrivateEntry) -> Result<Target, String> {
    Ok(Target {
        network: Network::current().name.to_string(),
        contract: entry.contract.to_string(),
        contract_bytes: Target::contract_bytes(entry.contract).map_err(|e| e.to_string())?,
        asset: entry.asset.to_string(),
        denomination: entry.denomination as i128,
    })
}

/// A request made and kept, and what the watch needs to follow it.
#[derive(Debug, Clone)]
pub struct Made {
    pub request: String,
    pub asked: Vec<(PrivateEntry, [u8; 32])>,
}

/// Makes a note for each piece and the one request that asks for them all.
/// Every note is kept before the request exists, so a request shown is
/// never for a note this wallet could lose.
pub async fn make_request(
    creds: kenter_wallet::StoreCredentials,
    session: SessionCreds,
    pieces: Vec<PrivateEntry>,
) -> Result<Made, String> {
    let _records = records();
    let mut w = open(creds, &session)?;
    // Synced first: a new note must not be one already in a tree.
    let dir = kenter_ui::wallet::default_wallet_dir().ok_or("set KENTER_WALLET_DIR")?;
    let synced = sync_all(&mut w.store, &dir, private_wallet::RECENT).await?;
    let mut made = Vec::new();
    let mut asked = Vec::new();
    for entry in &pieces {
        let target = target_of(entry)?;
        let cache = &synced
            .iter()
            .find(|(e, _)| e.contract == entry.contract)
            .ok_or("that contract is not one this build lists")?
            .1;
        let note =
            notes::request_receive(&mut w.store, &mut w.vault, &session.owner, &w.secret, cache, &target, unix_now())
                .await
                .map_err(|e| e.to_string())?;
        asked.push((*entry, note.commitment));
        made.push(note);
    }
    Ok(Made { request: notes::PaymentRequest::of(&made).to_text(), asked })
}

/// How often the watch looks.
const WATCH_EVERY: std::time::Duration = std::time::Duration::from_secs(10);

/// Follows a request until every note in it is in its tree, or `cancel`
/// is set. Each look syncs the contracts the request names, corrects the
/// wallet's records from them, and reports how many notes are paid.
pub fn watch_request(
    proxy: EventLoopProxy<UiEvent>,
    cancel: std::sync::Arc<std::sync::atomic::AtomicBool>,
    creds: kenter_wallet::StoreCredentials,
    asked: Vec<(PrivateEntry, [u8; 32])>,
) {
    use std::sync::atomic::Ordering;
    let Ok(rt) = tokio::runtime::Runtime::new() else {
        return;
    };
    let total = asked.len() as u32;
    let mut contracts: Vec<PrivateEntry> = Vec::new();
    for (e, _) in &asked {
        if !contracts.iter().any(|c| c.contract == e.contract) {
            contracts.push(*e);
        }
    }
    loop {
        if cancel.load(Ordering::Relaxed) {
            return;
        }
        let look = rt.block_on(async {
            let dir = kenter_ui::wallet::default_wallet_dir().ok_or("set KENTER_WALLET_DIR")?;
            let mut store = kenter_wallet::FileStore::open(&dir, creds.clone()).map_err(|e| e.to_string())?;
            let net = Network::current();
            let mut paid = 0u32;
            for entry in &contracts {
                let client = PrivateClient::new(
                    TxBuilder::new(net.rpc_client(), kenter_crypto::keypair::StellarKeypair::random()),
                    entry.contract,
                );
                let expected = Expected { asset: entry.asset, denomination: entry.denomination as i128, verifier: entry.verifier };
                // Watching is asking: each look reads the ledger.
                let copy = private_wallet::copy_of(&client, &dir, entry.contract, Some(expected), None)
                    .await
                    .map_err(|e| e.to_string())?;
                let target = target_of(entry)?;
                // Not while a job is writing the records; the next look will.
                if let Ok(_records) = RECORDS.try_lock() {
                    private_files::refresh_from(&mut store, &copy, &target).await.map_err(|e| e.to_string())?;
                }
                paid += asked
                    .iter()
                    .filter(|(e, c)| e.contract == entry.contract && notes::position_in(&copy.cache, c).is_some())
                    .count() as u32;
            }
            Ok::<u32, String>(paid)
        });
        let (paid, status) = match look {
            Ok(p) if p >= total => (Some(p), "paid in full".to_string()),
            Ok(0) => (Some(0), "waiting for the payer".to_string()),
            Ok(p) => (Some(p), format!("{p} of {total} notes paid; the rest may still be on their way")),
            Err(e) => (None, format!("could not check just now: {e}")),
        };
        let done = paid.is_some_and(|p| p >= total);
        let _ = proxy.send_event(UiEvent::PrivateReceivePaid { paid, status });
        if done {
            return;
        }
        // In short steps, so leaving the page stops the watch promptly.
        let until = std::time::Instant::now() + WATCH_EVERY;
        while std::time::Instant::now() < until {
            if cancel.load(Ordering::Relaxed) {
                return;
            }
            std::thread::sleep(std::time::Duration::from_millis(250));
        }
    }
}

/// A request checked against the contracts it names.
#[derive(Debug, Clone)]
pub struct Checked {
    pub request: notes::PaymentRequest,
    pub state: kenter_ui::PrivatePayState,
    /// Entry index and the id of the note that pays it.
    pub pay: Vec<(usize, String)>,
}

/// The build's entry for a contract a request names, if it lists one.
fn listed(contract: &str) -> Option<PrivateEntry> {
    private_wallet::entries().into_iter().find(|e| e.contract == contract)
}

/// Reads a pasted request, refusing by name what a private wallet cannot
/// pay, then syncs the contracts it names and plans which notes pay it.
/// Nothing is sent.
pub async fn check_request(creds: kenter_wallet::StoreCredentials, text: &str) -> Result<Checked, String> {
    use kenter_ui::PrivatePayState;
    let text = text.trim();
    if text.to_ascii_uppercase().starts_with(kenter_wallet::uri::RECEIVE_PREFIX) {
        return Err("This is a request for a standard note; a private wallet cannot pay it.".into());
    }
    let request = notes::PaymentRequest::from_text(text).map_err(|e| e.to_string())?;
    let mut entries: Vec<PrivateEntry> = Vec::new();
    for r in &request.notes {
        let e = listed(&r.contract)
            .ok_or_else(|| format!("the request asks for a note in {}, a contract this build does not list", r.contract))?;
        entries.push(e);
    }
    let dir = kenter_ui::wallet::default_wallet_dir().ok_or("set KENTER_WALLET_DIR")?;
    let mut store = kenter_wallet::FileStore::open(&dir, creds).map_err(|e| e.to_string())?;
    let net = Network::current();
    // Each contract once: synced, the records corrected, its copy kept for
    // the plan.
    let mut caches: Vec<(String, kenter_wallet::private_tree::TreeCache)> = Vec::new();
    for e in &entries {
        if caches.iter().any(|(c, _)| c == e.contract) {
            continue;
        }
        let client = PrivateClient::new(
            TxBuilder::new(net.rpc_client(), kenter_crypto::keypair::StellarKeypair::random()),
            e.contract,
        );
        let expected = Expected { asset: e.asset, denomination: e.denomination as i128, verifier: e.verifier };
        let copy = private_wallet::copy_of(&client, &dir, e.contract, Some(expected), private_wallet::RECENT)
            .await
            .map_err(|err| err.to_string())?;
        // Not while a job is writing the records.
        if let Ok(_records) = RECORDS.try_lock() {
            private_files::refresh_from(&mut store, &copy, &target_of(e)?).await.map_err(|err| err.to_string())?;
        }
        caches.push((e.contract.to_string(), copy.cache));
    }
    let held = notes::PrivateStore::notes(&store).await.map_err(|e| e.to_string())?;
    let held: Vec<_> = held.into_iter().filter(|n| n.target.network == net.name).collect();
    let plan = notes::plan_payment(&held, &request, |r| {
        caches
            .iter()
            .find(|(c, _)| *c == r.contract)
            .is_some_and(|(_, cache)| notes::position_in(cache, &r.commitment).is_some())
    });

    let values = |idx: &mut dyn Iterator<Item = usize>| -> String {
        let pieces: Vec<PrivateEntry> = idx.map(|i| entries[i]).collect();
        let total: u64 = pieces.iter().map(|e| e.denomination).sum();
        match pieces.first() {
            Some(first) => format!("{} ({})", private_wallet::fmt_short(total, first), private_wallet::split_label(&pieces)),
            None => String::new(),
        }
    };
    let total: u64 = entries.iter().map(|e| e.denomination).sum();
    let asks = format!(
        "{} as {}",
        private_wallet::fmt_short(total, &entries[0]),
        private_wallet::split_label(&entries)
    );
    let mut lines = Vec::new();
    if !plan.paid.is_empty() {
        lines.push(("already paid".to_string(), values(&mut plan.paid.iter().copied())));
    }
    if !plan.in_flight.is_empty() {
        lines.push((
            "being paid by this wallet".to_string(),
            format!(
                "{} - sent and not landed yet; check again in a few minutes",
                values(&mut plan.in_flight.iter().map(|(i, _)| *i))
            ),
        ));
    }
    if !plan.pay.is_empty() {
        lines.push(("will pay".to_string(), values(&mut plan.pay.iter().map(|(i, _)| *i))));
        lines.push(("paid from".to_string(), "your own Stellar account, one transaction per note".to_string()));
    }
    let can_pay = !plan.pay.is_empty() && plan.missing.is_empty();
    if !plan.missing.is_empty() {
        lines.push((
            "not enough notes".to_string(),
            format!(
                "this wallet has no free note for {}. Notes do not split: deposit notes of that value, then check again",
                values(&mut plan.missing.iter().copied())
            ),
        ));
    }
    if plan.pay.is_empty() && plan.missing.is_empty() && plan.in_flight.is_empty() {
        lines.push(("nothing to pay".to_string(), "every note of this request is paid".to_string()));
    }
    if can_pay && private_wallet::card_custody() {
        let each = if private_wallet::relaying() { 2 } else { 1 };
        lines.push(("card".to_string(), private_wallet::card_line(plan.pay.len() * each)));
    }
    Ok(Checked { request, state: PrivatePayState::Review { asks, lines, can_pay }, pay: plan.pay })
}

/// Pays the planned notes of a request, one after another: each is proved
/// here, then sent from the wallet's own account. A note is marked as
/// being paid before its payment is sent, so a payment whose answer is lost
/// is never paid twice.
/// What paying through relayers needs: a copy of the fee pool the fee
/// notes come from, and the relayer for the note being paid, its client and
/// account. A relayer is picked again for every note.
struct Relayed {
    client: kenter_client::relayer::RelayerClient,
    account: kenter_note::Address,
    fee_target: Target,
    fee_cache: kenter_wallet::private_tree::TreeCache,
}

/// Checks a relayer serves every contract the payment uses with one fee
/// pool, takes a copy of that pool, and checks that enough fee notes are
/// held for `pay`.
async fn relayed_fees(
    store: &mut kenter_wallet::FileStore,
    dir: &std::path::Path,
    relayers: &[String],
    request: &notes::PaymentRequest,
    pay: &[(usize, String)],
) -> Result<Relayed, String> {
    // Found before anything is proved, so a payment no relayer can take
    // fails at once. Each note then goes to a relayer picked for it.
    let contracts: Vec<&str> = pay.iter().map(|(i, _)| request.notes[*i].contract.as_str()).collect();
    if contracts.is_empty() {
        return Err("nothing to pay".into());
    }
    let (client, account, served) = kenter_client::relayer::pick(relayers, &contracts).await?;
    let pool = served[0].fee_pool.clone();
    let entry = private_wallet::fee_entries()
        .into_iter()
        .find(|e| e.contract == pool)
        .ok_or("the relayer's fee pool is not one this build lists")?;
    let reader = PrivateClient::new(
        TxBuilder::new(Network::current().rpc_client(), kenter_crypto::keypair::StellarKeypair::random()),
        entry.contract,
    );
    let expected = Expected { asset: entry.asset, denomination: entry.denomination as i128, verifier: entry.verifier };
    let synced = private_wallet::copy_of(&reader, dir, entry.contract, Some(expected), private_wallet::RECENT)
        .await
        .map_err(|e| e.to_string())?;
    let fee_target = target_of(&entry)?;
    private_files::refresh_from(store, &synced, &fee_target).await.map_err(|e| e.to_string())?;
    let held = notes::PrivateStore::notes(store).await.map_err(|e| e.to_string())?;
    let fees = held
        .iter()
        .filter(|n| notes::fee_note_for(std::slice::from_ref(n), &fee_target).is_some())
        .count();
    if fees < pay.len() {
        return Err(format!(
            "paying {} note(s) through the relayer takes as many fee notes of {}, and this wallet holds {fees}. \
             Deposit fee notes first.",
            pay.len(),
            private_wallet::fmt_value(entry.denomination, &entry)
        ));
    }
    Ok(Relayed {
        client,
        account: notes::recipient(&account).map_err(|e| e.to_string())?,
        fee_target,
        fee_cache: synced.cache,
    })
}

pub async fn pay_request(
    proxy: &EventLoopProxy<UiEvent>,
    creds: kenter_wallet::StoreCredentials,
    session: SessionCreds,
    request: notes::PaymentRequest,
    pay: Vec<(usize, String)>,
) -> kenter_ui::PrivatePayState {
    let _records = records();
    use kenter_ui::PrivatePayState;
    let total = pay.len() as u32;
    let mut paid = 0u32;
    let fail = |paid: u32, message: String| PrivatePayState::Failed { paid, message };
    let mut w = match open(creds, &session) {
        Ok(w) => w,
        Err(e) => return fail(0, e),
    };
    let dir = match kenter_ui::wallet::default_wallet_dir() {
        Some(d) => d,
        None => return fail(0, "set KENTER_WALLET_DIR".into()),
    };
    let submitter = match w.submitter.clone() {
        Ok(kp) => kp,
        Err(e) => return fail(0, format!("{e} to pay from")),
    };
    let prover = match kenter_wallet::process_prover::ProcessProver::installed() {
        Ok(p) => p,
        Err(e) => return fail(0, e.to_string()),
    };
    let net = Network::current();
    // Through a relayer: one fee note per note paid, all held before the
    // first is sent, so a payment is not left half done for want of them.
    let mut relay = None;
    let relayers = private_wallet::relayers();
    if !relayers.is_empty() {
        let _ = proxy.send_event(UiEvent::PrivatePay(PrivatePayState::Working {
            done: 0,
            total,
            what: "finding a relayer".into(),
        }));
        match relayed_fees(&mut w.store, &dir, &relayers, &request, &pay).await {
            Ok(r) => relay = Some(r),
            Err(e) => return fail(0, e),
        }
    }
    let mut value = 0u64;
    let mut unit: Option<PrivateEntry> = None;
    for (k, (i, id)) in pay.iter().enumerate() {
        let wanted = &request.notes[*i];
        let Some(entry) = listed(&wanted.contract) else {
            return fail(paid, format!("{} is not a contract this build lists", wanted.contract));
        };
        let step = |what: String| {
            let _ = proxy.send_event(UiEvent::PrivatePay(PrivatePayState::Working { done: paid, total, what }));
        };
        step(format!("note {} of {total}: reading its contract", k + 1));
        let mut client = PrivateClient::new(TxBuilder::new(net.rpc_client(), submitter.clone()), entry.contract);
        let expected = Expected { asset: entry.asset, denomination: entry.denomination as i128, verifier: entry.verifier };
        let synced =
            match private_wallet::copy_of(&client, &dir, entry.contract, Some(expected), private_wallet::RECENT).await {
                Ok(s) => s,
                Err(e) => return fail(paid, e.to_string()),
            };
        let target = match target_of(&entry) {
            Ok(t) => t,
            Err(e) => return fail(paid, e),
        };
        // A relayer for this note alone. A fee note names the relayer it
        // pays, so the choice comes before the proof.
        if let Some(r) = relay.as_mut() {
            step(format!("note {} of {total}: finding a relayer", k + 1));
            let found = match kenter_client::relayer::pick(&relayers, &[entry.contract]).await {
                Ok(found) => found,
                Err(e) => return fail(paid, e),
            };
            if found.2[0].fee_pool != r.fee_target.contract {
                return fail(paid, "the relayer for this note takes fee notes from another pool".into());
            }
            r.account = match notes::recipient(&found.1) {
                Ok(a) => a,
                Err(e) => return fail(paid, e.to_string()),
            };
            r.client = found.0;
        }
        step(format!("note {} of {total}: proving, then sending", k + 1));
        let sent = match relay.as_mut() {
            Some(r) => {
                notes::pay_relayed(
                    &mut w.store,
                    &mut w.vault,
                    &session.owner,
                    &prover,
                    &mut r.client,
                    &synced.cache,
                    &target,
                    &r.fee_cache,
                    &r.fee_target,
                    &r.account,
                    id,
                    wanted,
                    &unix_now,
                )
                .await
            }
            None => notes::pay(
                &mut w.store,
                &mut w.vault,
                &session.owner,
                &prover,
                &mut client,
                &synced.cache,
                &target,
                id,
                wanted,
                &unix_now,
            )
            .await
            .map(|_| ()),
        };
        private_files::mark_sent(&dir, entry.contract);
        if let Some(r) = &relay {
            private_files::mark_sent(&dir, &r.fee_target.contract);
        }
        if let Err(e) = sent {
            // Marked as being paid means it may have been sent: the next
            // check shows it in flight rather than paying it again.
            let outgoing = notes::PrivateStore::notes(&w.store)
                .await
                .map(|all| all.iter().any(|n| n.id() == *id && n.paid_to.is_some()))
                .unwrap_or(true);
            let tail = if outgoing {
                "It may still land; checking the request again shows whether it did."
            } else {
                "Nothing was sent for this note; it is still held."
            };
            return fail(paid, format!("{e}. {tail}"));
        }
        paid += 1;
        value += entry.denomination;
        unit = Some(entry);
    }
    PrivatePayState::Done {
        paid,
        total: unit.map(|e| private_wallet::fmt_short(value, &e)).unwrap_or_default(),
    }
}

/// A copy of every listed contract's tree, with the wallet's records
/// corrected from each. With `recent`, a copy read from the ledger no longer
/// ago than that is used as it is; with none, every contract is read now.
async fn sync_all(
    store: &mut kenter_wallet::FileStore,
    dir: &std::path::Path,
    recent: Option<std::time::Duration>,
) -> Result<Vec<(PrivateEntry, kenter_wallet::private_tree::TreeCache)>, String> {
    let net = Network::current();
    let mut out = Vec::new();
    for e in private_wallet::shown_entries() {
        let client = PrivateClient::new(
            TxBuilder::new(net.rpc_client(), kenter_crypto::keypair::StellarKeypair::random()),
            e.contract,
        );
        let expected = Expected { asset: e.asset, denomination: e.denomination as i128, verifier: e.verifier };
        let copy = private_wallet::copy_of(&client, dir, e.contract, Some(expected), recent)
            .await
            .map_err(|err| err.to_string())?;
        private_files::refresh_from(store, &copy, &target_of(&e)?).await.map_err(|err| err.to_string())?;
        out.push((e, copy.cache));
    }
    Ok(out)
}

/// The held notes that make a typed amount, fewest first, after a sync.
/// Returns their ids, how they read ("$10 + $1 + $1"), and the amount.
/// Picked notes: their ids, how they read ("$10 + $1 + $1"), the amount,
/// and, through a relayer, what it takes and what arrives.
pub type Picked = (Vec<String>, String, String, Option<String>);

pub async fn pick_for(creds: kenter_wallet::StoreCredentials, typed: &str) -> Result<Picked, String> {
    let entries = private_wallet::entries();
    let first = *entries.first().ok_or("this build lists no private contracts")?;
    let amount = private_wallet::split_typed(typed, &entries)
        .map(|p| p.iter().map(|e| e.denomination).sum::<u64>())?;
    let dir = kenter_ui::wallet::default_wallet_dir().ok_or("set KENTER_WALLET_DIR")?;
    let mut store = kenter_wallet::FileStore::open(&dir, creds).map_err(|e| e.to_string())?;
    sync_all(&mut store, &dir, private_wallet::RECENT).await?;
    let net = Network::current();
    let held: Vec<_> = notes::PrivateStore::notes(&store)
        .await
        .map_err(|e| e.to_string())?
        .into_iter()
        .filter(|n| n.target.network == net.name && n.target.asset == first.asset)
        .filter(|n| entries.iter().any(|e| e.contract == n.target.contract))
        .collect();
    let ids = notes::pick_for_amount(&held, amount as i128).ok_or_else(|| {
        let have: u64 = held.iter().filter(|n| n.is_held() && n.paid_to.is_none()).map(|n| n.target.denomination as u64).sum();
        format!(
            "the notes held cannot make {} exactly (held: {}). Notes do not split",
            private_wallet::fmt_short(amount, &first),
            private_wallet::fmt_short(have, &first)
        )
    })?;
    let pieces: Vec<PrivateEntry> = ids
        .iter()
        .filter_map(|id| held.iter().find(|n| n.id() == *id))
        .filter_map(|n| entries.iter().find(|e| e.contract == n.target.contract).copied())
        .collect();
    let relayed = private_wallet::relaying().then(|| private_wallet::relayed_redeem_line(amount, ids.len(), &first));
    Ok((ids, private_wallet::split_label(&pieces), private_wallet::fmt_short(amount, &first), relayed))
}

/// Redeems the picked notes to `to`, one after another: each proved here,
/// then sent from the wallet's own account.
pub async fn redeem_notes(
    proxy: &EventLoopProxy<UiEvent>,
    creds: kenter_wallet::StoreCredentials,
    session: SessionCreds,
    ids: Vec<String>,
    to: String,
) -> kenter_ui::PrivateRedeemState {
    let _records = records();
    use kenter_ui::PrivateRedeemState;
    let total = ids.len() as u32;
    let mut redeemed = 0u32;
    let fail = |redeemed: u32, message: String| PrivateRedeemState::Failed { redeemed, message };
    let recipient = match notes::recipient(&to) {
        Ok(a) => a,
        Err(e) => return fail(0, e.to_string()),
    };
    let mut w = match open(creds, &session) {
        Ok(w) => w,
        Err(e) => return fail(0, e),
    };
    let Some(dir) = kenter_ui::wallet::default_wallet_dir() else {
        return fail(0, "set KENTER_WALLET_DIR".into());
    };
    let submitter = match w.submitter.clone() {
        Ok(kp) => kp,
        Err(e) => return fail(0, format!("{e} to send from")),
    };
    let prover = match kenter_wallet::process_prover::ProcessProver::installed() {
        Ok(p) => p,
        Err(e) => return fail(0, e.to_string()),
    };
    let caches = match sync_all(&mut w.store, &dir, private_wallet::RECENT).await {
        Ok(c) => c,
        Err(e) => return fail(0, e),
    };
    let held = match notes::PrivateStore::notes(&w.store).await {
        Ok(n) => n,
        Err(e) => return fail(0, e.to_string()),
    };
    let net = Network::current();
    let mut value = 0u64;
    let mut unit = None;
    for (k, id) in ids.iter().enumerate() {
        let Some(note) = held.iter().find(|n| n.id() == *id) else {
            return fail(redeemed, format!("note {} is no longer in this wallet", &id[..12]));
        };
        let Some((entry, cache)) = caches.iter().find(|(e, _)| e.contract == note.target.contract) else {
            return fail(redeemed, "the note is in a contract this build does not list".into());
        };
        let _ = proxy.send_event(UiEvent::PrivateRedeem(PrivateRedeemState::Working {
            done: redeemed,
            total,
            what: format!("note {} of {total}: proving, then sending", k + 1),
        }));
        let target = match target_of(entry) {
            Ok(t) => t,
            Err(e) => return fail(redeemed, e),
        };
        let relayers = private_wallet::relayers();
        let sent = match relayers.is_empty() {
            // Through a relayer, picked for each note: its fee comes out of
            // the note. One higher than the fee the review showed is refused.
            false => {
                let (client, account, served) = match kenter_client::relayer::pick(&relayers, &[entry.contract]).await {
                    Ok(r) => r,
                    Err(e) => return fail(redeemed, e),
                };
                let fee: i128 = served[0].redeem_fee.parse().unwrap_or(i128::MAX);
                if fee != private_wallet::relayer_fee(entry) as i128 {
                    return fail(redeemed, format!("the relayer now asks {fee}, not what the review showed"));
                }
                let fee_to = match notes::recipient(&account) {
                    Ok(a) => a,
                    Err(e) => return fail(redeemed, e.to_string()),
                };
                let mut send =
                    kenter_client::relayer::RelayedRedeem { relayer: client, contract: entry.contract.to_string() };
                let done = notes::redeem(
                    &mut w.store, &mut w.vault, &session.owner, &prover, &mut send, cache, &target, id, &recipient, fee,
                    &fee_to,
                )
                .await;
                done.map(|()| entry.denomination - fee as u64)
            }
            true => {
                let mut client =
                    PrivateClient::new(TxBuilder::new(net.rpc_client(), submitter.clone()), entry.contract);
                notes::redeem(
                    &mut w.store, &mut w.vault, &session.owner, &prover, &mut client, cache, &target, id, &recipient, 0,
                    &recipient,
                )
                .await
                .map(|()| entry.denomination)
            }
        };
        private_files::mark_sent(&dir, entry.contract);
        let received = match sent {
            Ok(v) => v,
            Err(e) => return fail(redeemed, format!("{e}. The next look at the billfold shows whether it was spent.")),
        };
        redeemed += 1;
        value += received;
        unit = Some(*entry);
    }
    PrivateRedeemState::Done {
        redeemed,
        total: unit.map(|e| private_wallet::fmt_short(value, &e)).unwrap_or_default(),
        to,
    }
}

/// Finds this wallet's private notes from the seed alone, in every listed
/// contract: its deposits and every note it was paid. For a wallet
/// restored from its recovery phrase, which is a private wallet's whole
/// backup. Says what was found, in the holder's words.
pub async fn recover(creds: kenter_wallet::StoreCredentials, session: SessionCreds) -> Result<String, String> {
    let _records = records();
    let mut w = open(creds, &session)?;
    let dir = kenter_ui::wallet::default_wallet_dir().ok_or("set KENTER_WALLET_DIR")?;
    let synced = sync_all(&mut w.store, &dir, None).await?;
    let targets: Vec<Target> = synced.iter().map(|(e, _)| target_of(e)).collect::<Result<_, _>>()?;
    let contracts: Vec<(&Target, &kenter_wallet::private_tree::TreeCache)> =
        targets.iter().zip(synced.iter().map(|(_, c)| c)).collect();
    let found = notes::recover_from_seed(
        &mut w.store,
        &mut w.vault,
        &session.owner,
        &w.secret,
        &contracts,
        notes::RECOVERY_GAP,
        unix_now(),
    )
    .await
    .map_err(|e| e.to_string())?;
    Ok(match found.found.len() {
        0 => "no notes were found from your recovery phrase. A request not yet paid is found once it is".into(),
        1 => "1 note was found from your recovery phrase".into(),
        n => format!("{n} notes were found from your recovery phrase"),
    })
}
