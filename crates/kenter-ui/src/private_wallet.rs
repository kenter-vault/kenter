//! The billfold of a private wallet.
//!
//! A private wallet holds notes of fixed value in the contracts this build
//! lists, one contract per denomination. Its billfold has a compartment per
//! denomination, always shown, so the holder sees which values exist before
//! holding any. Each compartment lists the notes held, then the notes on
//! their way: deposited and not yet in the tree, asked for and not yet paid,
//! paid away and not yet landed. Spent notes are not listed.
//!
//! Loading syncs each contract's tree into the wallet's folder
//! (`kenter_wallet::private_files`), corrects the records from it, and only
//! then counts. A copy that fails its checks is not used, and says so in
//! red: the ledger's answers did not add up.

use kenter_client::network::PrivateEntry;
use kenter_client::{PrivateClient, TxBuilder};
use kenter_crypto::keypair::StellarKeypair;
use kenter_vault::StoreCredentials;
use kenter_wallet::private_files::{self, Expected};
use kenter_wallet::private_notes::{self as notes, NoteOrigin, NoteState as Kept, PrivateNote, PrivateStore, Target};
use kenter_wallet::{FileStore, WalletError};

use crate::wallet::Network;
use crate::{DenomTab, NoteCard, NoteState, WalletView};

/// What private does not hide yet. On every private screen, for as long as
/// payments go out from the holder's own account and the crowd is small.
pub const NOTICE: &str = "Payments and redemptions are sent from your own Stellar account, so the ledger \
                          links them to you. With few users, timing can also link a deposit to its redemption.";

/// The same once spends go out through a relayer.
pub const NOTICE_RELAYED: &str = "Payments and redemptions go out through a relayer, which sees this computer's \
                                  network address. Deposits are sent from your own Stellar account. With few users, \
                                  timing can also link a deposit to its redemption.";

/// The notice for how this wallet sends spends.
pub fn notice() -> &'static str {
    if relaying() { NOTICE_RELAYED } else { NOTICE }
}

/// Where spends look for a relayer, in random order: `KENTER_RELAYER` if
/// set, else the relayer route of every relay in the build's list.
pub fn relayers() -> Vec<String> {
    let set = std::env::var("KENTER_RELAYER").ok();
    kenter_client::relayer::candidates(set.as_deref(), kenter_client::network::built().relays)
}

/// Whether spends go out through a relayer: the build lists relays, or
/// `KENTER_RELAYER` names one. Which one is picked per spend.
pub fn relaying() -> bool {
    !relayers().is_empty()
}

/// What a relayer takes from a redemption in `entry`'s contract: exactly
/// one fee note of its asset. A relayer asking anything else is refused.
pub fn relayer_fee(entry: &PrivateEntry) -> u64 {
    fee_entries().iter().find(|f| f.asset == entry.asset).map_or(0, |f| f.denomination)
}

/// What a redemption of `amount` in `notes` notes of `unit`'s asset costs
/// through a relayer, in totals: what the relayer takes and what arrives.
pub fn relayed_redeem_line(amount: u64, notes: usize, unit: &PrivateEntry) -> String {
    let each = relayer_fee(unit);
    let fees = each * notes as u64;
    format!(
        "takes {} of each of the {notes} note{}: {} in all. {} arrives",
        fmt_short(each, unit),
        if notes == 1 { "" } else { "s" },
        fmt_short(fees, unit),
        fmt_short(amount.saturating_sub(fees), unit)
    )
}

/// Said on the deposit page when fee notes are picked. A fee note spent
/// soon after it was deposited is linked to its deposit by timing, and
/// each relayed spend uses one.
pub const FEE_NOTE_ADVICE: &str = "each pays a relayer for one note sent. Make them well ahead of need and keep \
     a few in hand: one spent soon after its deposit can be tied to it by timing";

/// Whether this installation's keys are on a card, from the vault record.
/// No card is asked.
pub fn card_custody() -> bool {
    crate::receive::default_vault_path()
        .and_then(|p| kenter_vault::SoftVault::open(p).ok())
        .is_some_and(|v| matches!(v.custody(), Some(kenter_vault::Custody::Card { .. })))
}

/// What a card wallet is told before a spend: the card signs each note
/// spent (and, through a relayer, each fee note), about a second a time.
pub fn card_line(signatures: usize) -> String {
    format!(
        "keep the card in the reader until this is done: it signs {signatures} time{}, about a second each",
        if signatures == 1 { "" } else { "s" }
    )
}

/// The fee pools this build lists: notes that only pay a relayer.
pub fn fee_entries() -> Vec<PrivateEntry> {
    kenter_client::network::built().private_fees.to_vec()
}

/// Every contract a private wallet holds notes in: the payment contracts,
/// then the fee pools. Payments and splits use [`entries`] only.
pub fn shown_entries() -> Vec<PrivateEntry> {
    let mut list = entries();
    list.extend(fee_entries());
    list
}

/// What the deposit page offers: fee notes only when a relayer is set.
pub fn deposit_entries() -> Vec<PrivateEntry> {
    if relaying() { shown_entries() } else { entries() }
}

/// The contracts this build lists, largest denomination first.
pub fn entries() -> Vec<PrivateEntry> {
    let mut list = kenter_client::network::built().private.to_vec();
    list.sort_by(|a, b| b.denomination.cmp(&a.denomination));
    list
}

/// How far the records were checked against the ledger.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Checked {
    /// Read from disk; the ledger is being asked.
    Loading,
    /// Every contract synced and its records corrected.
    Synced,
    /// The ledger could not be reached; the records are as last seen.
    Offline(String),
    /// A contract's answers failed the wallet's checks. Its copy was not
    /// used, and what the ledger said is not to be believed.
    Refused(String),
}

/// An amount in an entry's asset, as the billfold says money.
pub fn fmt_value(value: u64, entry: &PrivateEntry) -> String {
    let unit = 10u64.pow(entry.decimals);
    let whole = value / unit;
    let frac = value % unit;
    let symbol = if entry.code == "USDC" { "$".to_string() } else { format!("{} ", entry.code) };
    if entry.decimals == 0 {
        format!("{symbol}{whole}")
    } else {
        format!("{symbol}{whole}.{frac:0width$}", width = entry.decimals as usize)
    }
}

/// An amount without trailing zeros, for lists of notes: "$10", "$0.5".
pub fn fmt_short(value: u64, entry: &PrivateEntry) -> String {
    let long = fmt_value(value, entry);
    match long.split_once('.') {
        Some((whole, frac)) => {
            // Whole amounts plain; parts of one in at least two places, as
            // money is written: $12, $0.10, $11.70.
            let frac = frac.trim_end_matches('0');
            if frac.is_empty() {
                whole.to_string()
            } else {
                format!("{whole}.{frac:0<2}")
            }
        }
        None => long,
    }
}

/// The notes a typed amount is asked for in: the build's values, largest
/// first, at most [`notes::MAX_REQUEST_NOTES`]. Amounts are in the first
/// listed asset; a build lists one asset today.
pub fn split_typed(typed: &str, entries: &[PrivateEntry]) -> Result<Vec<PrivateEntry>, String> {
    let first = entries.first().ok_or("this build lists no private contracts")?;
    let amount = parse_in(typed, first.decimals)?;
    let same: Vec<&PrivateEntry> = entries.iter().filter(|e| e.asset == first.asset).collect();
    let values: Vec<i128> = same.iter().map(|e| e.denomination as i128).collect();
    let smallest = same.iter().map(|e| e.denomination).min().unwrap_or(1);
    let pieces = notes::split_amount(amount as i128, &values).ok_or_else(|| {
        format!("notes come in {}; ask for a multiple of {}", list_values(&same), fmt_short(smallest, first))
    })?;
    if pieces.len() > notes::MAX_REQUEST_NOTES {
        return Err(format!(
            "that is {} notes; one request holds at most {}",
            pieces.len(),
            notes::MAX_REQUEST_NOTES
        ));
    }
    Ok(pieces
        .iter()
        .filter_map(|v| same.iter().find(|e| e.denomination as i128 == *v).map(|e| **e))
        .collect())
}

/// "$10 + $1 + $1".
pub fn split_label(pieces: &[PrivateEntry]) -> String {
    pieces.iter().map(|e| fmt_short(e.denomination, e)).collect::<Vec<_>>().join(" + ")
}

fn list_values(entries: &[&PrivateEntry]) -> String {
    entries.iter().map(|e| fmt_short(e.denomination, e)).collect::<Vec<_>>().join(" and ")
}

/// A typed amount in an asset's smallest unit. Digits and at most one
/// point; no more decimals than the asset has.
fn parse_in(typed: &str, decimals: u32) -> Result<u64, String> {
    let t = typed.trim().trim_start_matches('$');
    if t.is_empty() {
        return Err("enter an amount".into());
    }
    let (whole, frac) = t.split_once('.').unwrap_or((t, ""));
    if whole.is_empty() && frac.is_empty()
        || !whole.chars().all(|c| c.is_ascii_digit())
        || !frac.chars().all(|c| c.is_ascii_digit())
    {
        return Err("an amount is digits, with at most one point".into());
    }
    if frac.len() > decimals as usize {
        return Err(format!("at most {decimals} decimal places"));
    }
    let unit = 10u64.pow(decimals);
    let whole: u64 = if whole.is_empty() { 0 } else { whole.parse().map_err(|_| "that amount is too large")? };
    let frac: u64 = if frac.is_empty() { 0 } else { format!("{frac:0<width$}", width = decimals as usize).parse().map_err(|_| "bad decimals")? };
    let amount = whole.checked_mul(unit).and_then(|w| w.checked_add(frac)).ok_or("that amount is too large")?;
    if amount == 0 {
        return Err("enter an amount above zero".into());
    }
    Ok(amount)
}

/// Where a note stands, as its card says it. `None` for a note that is not
/// listed at all: spent, or handed on.
fn card_state(note: &PrivateNote, checked: &Checked) -> Option<NoteState> {
    Some(match note.state {
        Kept::Spent | Kept::HandedOn => return None,
        Kept::Held if note.paid_to.is_some() => NoteState::Waiting("paying"),
        Kept::Held if *checked == Checked::Synced => NoteState::Live,
        Kept::Held => NoteState::Unverified,
        Kept::Unsettled => NoteState::Waiting("handed to you, not settled"),
        Kept::Pending => match note.origin {
            NoteOrigin::Deposit => NoteState::Waiting("deposit not landed"),
            NoteOrigin::Received => NoteState::Waiting("asked for, not paid"),
            NoteOrigin::HandOff => NoteState::Waiting("not in the tree yet"),
        },
    })
}

/// Counts toward the balance: in the tree, this wallet's alone, and not
/// being paid away.
fn counts(note: &PrivateNote) -> bool {
    note.is_held() && note.paid_to.is_none()
}

/// The billfold from the records as they stand. No IO.
pub fn view(network: &str, entries: &[PrivateEntry], all: &[PrivateNote], checked: &Checked) -> WalletView {
    let mine = |e: &PrivateEntry, n: &PrivateNote| n.target.network == network && n.target.contract == e.contract;
    let mut tabs = Vec::new();
    let mut held = 0usize;
    let mut waiting = 0usize;
    // Summed per asset: a dollar and a euro do not add.
    let mut totals: Vec<(&str, u64, PrivateEntry)> = Vec::new();
    for e in entries {
        let value = fmt_value(e.denomination, e);
        let mut live = Vec::new();
        let mut on_the_way = Vec::new();
        for n in all.iter().filter(|n| mine(e, n)) {
            let Some(state) = card_state(n, checked) else { continue };
            let id = n.id();
            let card = NoteCard {
                short_id: id[..12].to_string(),
                amount: value.clone(),
                redeems_for: format!("{value}, to a Stellar account you name"),
                spend_mode: false,
                backed_up: true,
                claimed: None,
                exposure: 0,
                id,
                state,
            };
            if counts(n) {
                held += 1;
                // Fee notes have their own tab and stay out of the total:
                // they pay a relayer, never a request.
                let fee = kenter_client::network::built().private_fees.iter().any(|f| f.contract == e.contract);
                if !fee {
                    match totals.iter_mut().find(|(a, _, _)| *a == e.asset) {
                        Some(t) => t.1 += e.denomination,
                        None => totals.push((e.asset, e.denomination, *e)),
                    }
                }
                live.push(card);
            } else {
                waiting += 1;
                on_the_way.push(card);
            }
        }
        live.extend(on_the_way);
        tabs.push(DenomTab { label: value, notes: live });
    }
    let balance = if totals.is_empty() {
        entries.first().map(|e| fmt_value(0, e)).unwrap_or_else(|| "0".into())
    } else {
        totals.iter().map(|(_, v, e)| fmt_value(*v, e)).collect::<Vec<_>>().join(" + ")
    };
    // Notes in contracts this build does not list (an earlier deployment,
    // or one the command line used) are not counted, but are not hidden
    // either: they may be money.
    let unlisted = all
        .iter()
        .filter(|n| n.target.network == network && !entries.iter().any(|e| e.contract == n.target.contract))
        .filter(|n| !matches!(n.state, Kept::Spent | Kept::HandedOn))
        .count();
    let unlisted = (unlisted > 0).then(|| {
        format!(
            "{unlisted} note{} in contracts this build does not list, not counted above; \
             redeem them with the command line",
            if unlisted == 1 { "" } else { "s" }
        )
    });
    let count = match (held, waiting) {
        (1, 0) => "1 note".to_string(),
        (h, 0) => format!("{h} notes"),
        (h, w) => format!("{h} held \u{b7} {w} on the way"),
    };
    let subtitle = match checked {
        Checked::Loading => format!("{count} \u{2014} checking against the ledger\u{2026}"),
        Checked::Synced => count,
        Checked::Offline(_) => format!("{count} \u{2014} unverified, could not reach the ledger"),
        Checked::Refused(_) => format!("{count} \u{2014} unverified"),
    };
    WalletView {
        balance,
        subtitle,
        tabs,
        selected_tab: 0,
        expanded: None,
        empty_hint: "Deposit, or ask to be paid, to hold a note of this value".into(),
        locked: false,
        loading: *checked == Checked::Loading,
        stalled: match (checked, unlisted) {
            (Checked::Offline(why), Some(u)) => Some(format!("{why}. {u}")),
            (Checked::Offline(why), None) => Some(why.clone()),
            (_, u) => u,
        },
        backup: None,
        disputed: match checked {
            Checked::Refused(why) => Some(why.clone()),
            _ => None,
        },
        token: None,
        private: true,
        notice: Some(notice().into()),
        said: None,
        scan_due: false,
    }
}

/// Whether the wallet in `dir` is a private one. Read from the store,
/// where the kind was recorded when the wallet was made.
pub async fn is_private(store: &FileStore) -> bool {
    matches!(store.wallet_mode().await, Ok(Some(kenter_wallet::WalletMode::Private)))
}

/// The records on disk, before the ledger is asked.
pub async fn local(store: &FileStore) -> Option<WalletView> {
    let all = store.notes().await.ok()?;
    let name = kenter_client::network::built().name;
    let mut v = view(name, &shown_entries(), &all, &Checked::Loading);
    v.scan_due = store.seed_scan_due().await.unwrap_or(true);
    Some(v)
}

/// How old a copy of a contract's tree may be and still be used without
/// reading the ledger. Longer than the longest wait between the
/// application's own readings ([`next_reading`]), so that while it runs a
/// spend never has to read first: a reading just before or after a spend
/// would show the endpoint whose spend it was.
pub const RECENT: Option<std::time::Duration> = Some(std::time::Duration::from_secs(600));

/// A mirror of the contracts' leaves and spent nullifiers, if
/// `KENTER_PRIVATE_MIRROR` names one. Experimental: what a mirror serves is
/// checked against the ledger like anything else, and without the setting
/// everything is read from the ledger.
///
/// A mirror that served something wrong is not asked again while the app
/// runs: asked again at each reading, it would cost a failed attempt each
/// time.
pub fn mirror() -> Option<kenter_client::private::HttpMirror> {
    use std::sync::atomic::Ordering;
    if MIRROR_OFF.load(Ordering::Relaxed) {
        return None;
    }
    let url = std::env::var("KENTER_PRIVATE_MIRROR").ok()?;
    match kenter_client::private::HttpMirror::new(&url) {
        Ok(m) => Some(m),
        Err(why) => {
            if !MIRROR_OFF.swap(true, Ordering::Relaxed) {
                eprintln!("KENTER_PRIVATE_MIRROR is not used: {why}");
            }
            None
        }
    }
}

static MIRROR_OFF: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);

/// [`private_files::tree_for_use`], through the mirror when there is one.
pub async fn copy_of(
    client: &PrivateClient,
    dir: &std::path::Path,
    contract: &str,
    expected: Option<Expected<'_>>,
    recent: Option<std::time::Duration>,
) -> kenter_wallet::Result<private_files::Copy> {
    match mirror() {
        Some(m) => {
            let source = kenter_wallet::private_mirror::Mirrored::new(client, &m);
            let copy = private_files::tree_for_use(&source, dir, contract, expected, recent).await;
            if source.set_aside() && !MIRROR_OFF.swap(true, std::sync::atomic::Ordering::Relaxed) {
                eprintln!("the mirror in KENTER_PRIVATE_MIRROR served something wrong and is not used again");
            }
            copy
        }
        None => private_files::tree_for_use(client, dir, contract, expected, recent).await,
    }
}

/// How long to wait before the next reading of the ledger: two to five
/// minutes, at random, so readings keep no rhythm and follow no action.
pub fn next_reading() -> std::time::Duration {
    use rand::Rng;
    std::time::Duration::from_secs(rand::thread_rng().gen_range(120..=300))
}

/// A copy of every listed contract, the records corrected, then the count.
///
/// With `read_now` every contract is read from the ledger; without, a copy
/// read recently is used as it is ([`RECENT`]).
///
/// A contract that cannot be reached leaves its records as they were and
/// the view says so; one whose answers fail a check is not used at all.
/// Either way the other contracts are still synced.
pub async fn load(dir: &std::path::Path, net: Network, creds: StoreCredentials, read_now: bool) -> WalletView {
    let unavailable = |e: WalletError| WalletView {
        empty_hint: format!("{e}"),
        private: true,
        notice: Some(notice().into()),
        ..WalletView::empty("")
    };
    let mut store = match FileStore::open(dir, creds) {
        Ok(s) => s,
        Err(e) => return unavailable(e),
    };
    let list = shown_entries();
    let mut checked = Checked::Synced;
    for e in &list {
        if let Err(problem) = sync_one(&mut store, dir, net, e, read_now).await {
            // A refusal outranks being offline: it is about what the ledger
            // said, not whether it answered.
            checked = match (problem, checked) {
                (p @ Checked::Refused(_), _) => p,
                (_, c @ Checked::Refused(_)) => c,
                (p, _) => p,
            };
        }
    }
    match store.notes().await {
        Ok(all) => {
            let mut v = view(net.name, &list, &all, &checked);
            v.scan_due = store.seed_scan_due().await.unwrap_or(true);
            v
        }
        Err(e) => unavailable(e),
    }
}

/// One contract: the tree, then the records.
async fn sync_one(
    store: &mut FileStore,
    dir: &std::path::Path,
    net: Network,
    e: &PrivateEntry,
    read_now: bool,
) -> Result<(), Checked> {
    let value = fmt_value(e.denomination, e);
    // Only reads: the source account is never used to send.
    let client = PrivateClient::new(TxBuilder::new(net.rpc_client(), StellarKeypair::random()), e.contract);
    let expected = Expected { asset: e.asset, denomination: e.denomination as i128, verifier: e.verifier };
    let recent = if read_now { None } else { RECENT };
    let copy = copy_of(&client, dir, e.contract, Some(expected), recent)
        .await
        .map_err(|err| match err {
            WalletError::TreeSync(why) => Checked::Refused(format!("the {value} contract's answers do not add up: {why}")),
            other => Checked::Offline(format!("the {value} notes could not be checked: {other}")),
        })?;
    let bytes = Target::contract_bytes(e.contract).map_err(|err| Checked::Refused(err.to_string()))?;
    // From the build's entry, as every other record of these notes is.
    let target = Target {
        network: net.name.to_string(),
        contract: e.contract.to_string(),
        contract_bytes: bytes,
        asset: e.asset.to_string(),
        denomination: e.denomination as i128,
    };
    private_files::refresh_from(store, &copy, &target)
        .await
        .map_err(|err| Checked::Offline(format!("the {value} notes could not be updated: {err}")))?;
    Ok(())
}

/// A private billfold with sample notes, for the mock renderer: two $10
/// notes held, one being paid away, and a $1 note asked for. Opened on the
/// first, so its detail is visible to the eye that styles it.
pub fn sample() -> WalletView {
    let ten = PrivateEntry {
        code: "USDC",
        issuer: "GBBD47IF6LWK7P7MDEVSCWR7DPUWV3NY3DTQEVFL4NAT4AQH3ZLLFLA5",
        asset: "CASSET",
        decimals: 7,
        denomination: 100_000_000,
        contract: "CTEN",
        verifier: "CVERIFIER",
    };
    let one = PrivateEntry { denomination: 10_000_000, contract: "CONE", ..ten };
    let mut v = view("testnet", &[ten, one], &[], &Checked::Synced);
    let card = |id: &str, entry: &PrivateEntry, state: NoteState| {
        let value = fmt_value(entry.denomination, entry);
        NoteCard {
            id: id.repeat(64 / id.len()),
            short_id: id.repeat(12 / id.len()),
            redeems_for: format!("{value}, to a Stellar account you name"),
            amount: value,
            spend_mode: false,
            state,
            backed_up: true,
            claimed: None,
            exposure: 0,
        }
    };
    v.tabs[0].notes = vec![
        card("3f", &ten, NoteState::Live),
        card("a1", &ten, NoteState::Live),
        card("c7", &ten, NoteState::Waiting("paying")),
    ];
    v.tabs[1].notes = vec![card("5e", &one, NoteState::Waiting("asked for, not paid"))];
    v.balance = fmt_value(200_000_000, &ten);
    v.subtitle = "2 held \u{b7} 2 on the way".into();
    v.expanded = Some(0);
    v
}

#[cfg(test)]
mod tests {
    use super::*;

    const TEN: PrivateEntry = PrivateEntry {
        code: "USDC",
        issuer: "GBBD47IF6LWK7P7MDEVSCWR7DPUWV3NY3DTQEVFL4NAT4AQH3ZLLFLA5",
        asset: "CASSET",
        decimals: 7,
        denomination: 100_000_000,
        contract: "CTEN",
        verifier: "CVERIFIER",
    };
    const ONE: PrivateEntry = PrivateEntry { denomination: 10_000_000, contract: "CONE", ..TEN };

    #[test]
    fn values_are_said_in_the_assets_own_decimals() {
        assert_eq!(fmt_value(100_000_000, &TEN), "$10.0000000");
        assert_eq!(fmt_value(0, &TEN), "$0.0000000");
        let two = PrivateEntry { code: "EURC", decimals: 2, ..TEN };
        assert_eq!(fmt_value(1250, &two), "EURC 12.50");
    }

    #[test]
    fn an_empty_private_wallet_shows_every_denomination_and_the_notice() {
        let v = view("testnet", &[TEN, ONE], &[], &Checked::Synced);
        assert_eq!(v.tabs.iter().map(|t| t.label.as_str()).collect::<Vec<_>>(), ["$10.0000000", "$1.0000000"]);
        assert!(v.tabs.iter().all(|t| t.notes.is_empty()));
        assert_eq!(v.balance, "$0.0000000");
        assert!(v.private);
        assert_eq!(v.notice.as_deref(), Some(NOTICE));
        assert_eq!(v.subtitle, "0 notes");
    }

    #[test]
    fn notes_are_counted_by_state_and_unlisted_ones_are_mentioned() {
        use kenter_wallet::testing::private_note;
        let mut paying = private_note(4, "CTEN", 100_000_000, Kept::Held);
        paying.paid_to = Some(notes::Outgoing { successor: [9; 32], valid_until: 1 });
        let all = vec![
            private_note(2, "CTEN", 100_000_000, Kept::Held),
            private_note(3, "CONE", 10_000_000, Kept::Held),
            paying,
            private_note(5, "CTEN", 100_000_000, Kept::Spent),
            private_note(6, "CTEN", 100_000_000, Kept::HandedOn),
            private_note(7, "COLD", 100_000_000, Kept::Held),
            private_note(8, "COLD", 100_000_000, Kept::Spent),
        ];
        let v = view("testnet", &[TEN, ONE], &all, &Checked::Synced);
        assert_eq!(v.balance, "$11.0000000", "held and not being paid away");
        assert_eq!(v.subtitle, "2 held \u{b7} 1 on the way");
        assert_eq!(v.tabs[0].notes.len(), 2, "spent and handed-on notes are not listed");
        assert_eq!(v.tabs[0].notes[1].state, NoteState::Waiting("paying"), "held first, then on the way");
        assert_eq!(
            v.stalled.as_deref(),
            Some("1 note in contracts this build does not list, not counted above; redeem them with the command line")
        );
        // Another network's notes are none of this billfold's business.
        let v = view("mainnet", &[TEN, ONE], &all, &Checked::Synced);
        assert!(v.stalled.is_none());
        assert_eq!(v.subtitle, "0 notes");
    }

    #[test]
    fn a_relayed_redemption_says_what_it_takes_and_what_arrives() {
        let one = kenter_client::network::TESTNET_PRIVATE[1];
        assert_eq!(
            relayed_redeem_line(120_000_000, 3, &one),
            "takes $0.10 of each of the 3 notes: $0.30 in all. $11.70 arrives"
        );
    }

    /// Fee notes get their own tab and stay out of the total: they pay a
    /// relayer, never a request.
    #[test]
    fn fee_notes_are_shown_apart_from_the_total() {
        use kenter_wallet::testing::private_note;
        let fee = kenter_client::network::TESTNET_PRIVATE_FEES[0];
        let all = vec![
            private_note(2, "CONE", 10_000_000, Kept::Held),
            private_note(3, fee.contract, fee.denomination as i128, Kept::Held),
        ];
        let v = view("testnet", &[ONE, fee], &all, &Checked::Synced);
        assert_eq!(v.balance, "$1.0000000");
        assert_eq!(v.tabs[1].notes.len(), 1, "the fee note is listed under its own value");
    }

    #[test]
    fn a_typed_amount_splits_into_the_builds_notes() {
        let split = |t: &str| split_typed(t, &[TEN, ONE]).map(|v| split_label(&v));
        assert_eq!(split("12").as_deref(), Ok("$10 + $1 + $1"));
        assert_eq!(split("$30.00").as_deref(), Ok("$10 + $10 + $10"));
        assert_eq!(split("1").as_deref(), Ok("$1"));
        assert!(split("1.5").unwrap_err().contains("a multiple of $1"));
        assert!(split("0").is_err());
        assert!(split("").is_err());
        assert!(split("1.2.3").is_err());
        assert!(split("1.00000001").unwrap_err().contains("decimal"));
        // 9 + 9 = 18 notes: past what one request holds.
        assert!(split("99").unwrap_err().contains("at most 16"));
        assert_eq!(fmt_short(5_000_000, &TEN), "$0.50");
        assert_eq!(fmt_short(1_230_000, &TEN), "$0.123");
    }

    #[test]
    fn a_refusal_is_said_in_red_and_being_offline_is_not() {
        let refused = view("testnet", &[TEN], &[], &Checked::Refused("bad root".into()));
        assert_eq!(refused.disputed.as_deref(), Some("bad root"));
        assert!(refused.stalled.is_none());
        let offline = view("testnet", &[TEN], &[], &Checked::Offline("no answer".into()));
        assert!(offline.disputed.is_none());
        assert_eq!(offline.stalled.as_deref(), Some("no answer"));
        assert!(view("testnet", &[TEN], &[], &Checked::Loading).loading);
    }
}
