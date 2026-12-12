//! The copy of each private contract's tree, kept in the wallet's folder.
//!
//! One file per contract, `private/<contract>.tree`. The leaves and the
//! list of spent notes are public, so the file holds nothing secret and a
//! file that does not read as this contract's copy is replaced by fetching
//! again from nothing.

use std::path::{Path, PathBuf};

use crate::error::{Result, WalletError};
use crate::private::TREE_DEPTH;
use crate::private_tree::{self, PrivateChain, TreeCache, TreeState};

/// Where `contract`'s copy is kept. Only a `C...` contract address is
/// joined into the path, so no name can lead outside the wallet's folder.
pub fn tree_path(wallet_dir: &Path, contract: &str) -> Result<PathBuf> {
    crate::private_notes::Target::contract_bytes(contract)?;
    Ok(wallet_dir.join("private").join(format!("{contract}.tree")))
}

#[cfg(test)]
mod path_tests {
    #[test]
    fn only_a_contract_address_becomes_a_path() {
        let dir = std::path::Path::new("w");
        assert!(super::tree_path(dir, "../../elsewhere").is_err());
        assert!(super::tree_path(dir, "CTEN").is_err());
        let c = "CACAIBAEAQCAIBAEAQCAIBAEAQCAIBAEAQCAIBAEAQCAIBAEAQCAINCW";
        assert_eq!(super::tree_path(dir, c).unwrap(), dir.join("private").join(format!("{c}.tree")));
    }
}

/// The copy on disk, or an empty one.
pub fn load_tree(wallet_dir: &Path, contract: &str, depth: u32) -> TreeCache {
    tree_path(wallet_dir, contract)
        .ok()
        .and_then(|path| std::fs::read(path).ok())
        .and_then(|bytes| TreeCache::from_bytes(&bytes))
        .filter(|cache| cache.contract() == contract && cache.depth() == depth)
        .unwrap_or_else(|| TreeCache::new(contract, depth))
}

/// Written beside the file and renamed over it, so a crash leaves the old
/// copy or the new one, never part of one. The file written beside it has a
/// name of its own per write: several workers may sync one contract
/// at once, and a shared name would let one publish another's half-written
/// copy.
pub fn save_tree(wallet_dir: &Path, cache: &TreeCache) -> Result<()> {
    let path = tree_path(wallet_dir, cache.contract())?;
    let dir = path.parent().expect("the path has a parent");
    let io = |p: &Path, e: std::io::Error| WalletError::Store(format!("{}: {e}", p.display()));
    std::fs::create_dir_all(dir).map_err(|e| io(dir, e))?;
    static NEXT: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
    let n = NEXT.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let tmp = path.with_extension(format!("tree.{}.{n}.tmp", std::process::id()));
    std::fs::write(&tmp, cache.to_bytes()).map_err(|e| io(&tmp, e))?;
    std::fs::rename(&tmp, &path).map_err(|e| {
        let _ = std::fs::remove_file(&tmp);
        io(&path, e)
    })
}

/// What a network's profile says a contract is: checked against what the
/// contract itself answers, so a wrong id cannot show the wrong value.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Expected<'a> {
    pub asset: &'a str,
    pub denomination: i128,
    pub verifier: &'a str,
}

/// A synced copy and what it was checked against.
#[derive(Debug, Clone)]
pub struct Synced {
    pub cache: TreeCache,
    pub state: TreeState,
    /// Leaves added by this sync.
    pub new_leaves: usize,
    /// When the reading began, since the Unix epoch.
    pub began: std::time::Duration,
}

/// Brings the copy of `contract`'s tree up to date, checks it against the
/// contract's root and list of spent notes, and saves it. Every user of the
/// tree goes through here, so none of them uses a copy that failed a check.
///
/// With `expected`, a contract whose asset, denomination or verifier
/// differs is refused before anything is fetched.
pub async fn synced_tree<C: PrivateChain>(
    chain: &C,
    wallet_dir: &Path,
    contract: &str,
    expected: Option<Expected<'_>>,
) -> Result<Synced> {
    let path = tree_path(wallet_dir, contract)?;
    // Checked on the first read, before anything is fetched, and again on
    // the state the sync returns, which is the one callers act on: an
    // endpoint could answer the two reads differently.
    let check = |state: &TreeState| -> Result<()> {
        if state.depth as usize != TREE_DEPTH {
            return Err(WalletError::TreeSync(format!(
                "the contract's tree has depth {}; this wallet proves at depth {TREE_DEPTH}",
                state.depth
            )));
        }
        if let Some(want) = expected {
            if state.asset != want.asset || state.denomination != want.denomination {
                return Err(WalletError::TreeSync(format!(
                    "{contract} holds {} of {}, not {} of {} as this build lists it",
                    state.denomination, state.asset, want.denomination, want.asset
                )));
            }
            if state.verifier != want.verifier {
                return Err(WalletError::TreeSync(format!(
                    "{contract} checks proofs with {}, not {} as this build lists it",
                    state.verifier, want.verifier
                )));
            }
        }
        Ok(())
    };
    // The time the reading began: what it shows is the ledger no later
    // than this.
    let began = now();
    let head = chain.tree_state(contract).await?;
    check(&head)?;
    let mut cache = load_tree(wallet_dir, contract, head.depth);
    let before = cache.clone();
    let had = cache.leaves().len();
    let state = private_tree::sync(chain, &mut cache).await?;
    check(&state)?;
    // Saved on any change, also when a spoilt copy was fetched again whole.
    if cache != before || !path.exists() {
        save_tree(wallet_dir, &cache)?;
    }
    write_stamp(wallet_dir, contract, SYNCED, began);
    let new_leaves = cache.leaves().len().saturating_sub(had);
    Ok(Synced { cache, state, new_leaves, began })
}

// ── A copy used without asking the ledger ──
//
// A wallet that syncs just before and just after each spend shows its
// endpoint which spend was its own, by the timing alone. So an application
// syncs on a clock of its own and spends from the copy it already has: a
// proof against a root up to a day old is good.
//
// That leaves one thing to get right. The wallet's records are corrected
// from a copy (`private_notes::refresh`), and a copy read before the
// wallet's own last transaction does not show that transaction: corrected
// from it, a note just deposited would go back to waiting and a note just
// spent would come back. So each contract has two times on disk, when its
// copy was last read from the ledger and when this wallet last sent it
// something, and the records are corrected only from a copy read after the
// last send.

const SYNCED: &str = "synced";
const SENT: &str = "sent";

fn now() -> std::time::Duration {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap_or_default()
}

fn stamp_path(wallet_dir: &Path, contract: &str, what: &str) -> Option<PathBuf> {
    tree_path(wallet_dir, contract).ok().map(|p| p.with_extension(what))
}

fn write_stamp(wallet_dir: &Path, contract: &str, what: &str, at: std::time::Duration) {
    // Best effort: without the file the copy counts as never read, or the
    // wallet as never having sent, and the next sync puts both right.
    if let Some(path) = stamp_path(wallet_dir, contract, what) {
        if let Some(dir) = path.parent() {
            let _ = std::fs::create_dir_all(dir);
        }
        let _ = std::fs::write(path, at.as_millis().to_string());
    }
}

fn read_stamp(wallet_dir: &Path, contract: &str, what: &str) -> Option<std::time::Duration> {
    let text = std::fs::read_to_string(stamp_path(wallet_dir, contract, what)?).ok()?;
    text.trim().parse::<u64>().ok().map(std::time::Duration::from_millis)
}

/// Records that this wallet has just sent `contract` a transaction, or
/// tried to and cannot tell. Call it after every deposit, payment and
/// redemption, whether sent directly or through a relayer.
pub fn mark_sent(wallet_dir: &Path, contract: &str) {
    write_stamp(wallet_dir, contract, SENT, now());
}

/// When this wallet last sent `contract` something. A time in the future
/// means the clock has been set back since: the send was really before
/// now, and left as it is it would hold every reading back until the clock
/// passed it. It is rewritten as now.
fn last_sent(wallet_dir: &Path, contract: &str) -> Option<std::time::Duration> {
    let sent = read_stamp(wallet_dir, contract, SENT)?;
    let now = now();
    if sent > now {
        write_stamp(wallet_dir, contract, SENT, now);
        return Some(now);
    }
    Some(sent)
}

/// A copy of a contract's tree and whether the wallet's records may be
/// corrected from it.
#[derive(Debug, Clone)]
pub struct Copy {
    pub cache: TreeCache,
    /// The copy was read from the ledger after this wallet's last send to
    /// the contract. False for a copy that may not show that send yet.
    pub current: bool,
}

/// The copy of `contract`'s tree to work from.
///
/// With `recent`, the copy on disk is used as it is when it was read from
/// the ledger no longer ago than that, and nothing is asked of any
/// endpoint. Otherwise, or with no `recent`, the copy is synced first
/// ([`synced_tree`]).
pub async fn tree_for_use<C: PrivateChain>(
    chain: &C,
    wallet_dir: &Path,
    contract: &str,
    expected: Option<Expected<'_>>,
    recent: Option<std::time::Duration>,
) -> Result<Copy> {
    if let Some(max_age) = recent {
        let read = read_stamp(wallet_dir, contract, SYNCED);
        let fresh = read.is_some_and(|at| now().saturating_sub(at) <= max_age && at <= now());
        let on_disk = tree_path(wallet_dir, contract).is_ok_and(|p| p.exists());
        if fresh && on_disk {
            let cache = load_tree(wallet_dir, contract, TREE_DEPTH as u32);
            let current = match (read, last_sent(wallet_dir, contract)) {
                (Some(read), Some(sent)) => read > sent,
                _ => true,
            };
            return Ok(Copy { cache, current });
        }
    }
    let synced = synced_tree(chain, wallet_dir, contract, expected).await?;
    // A sync that began before a send finished may not show it either.
    let current = last_sent(wallet_dir, contract).is_none_or(|sent| synced.began > sent);
    Ok(Copy { cache: synced.cache, current })
}

/// Corrects the records of `target`'s notes from `copy`
/// ([`crate::private_notes::refresh`]), unless the copy may not show this
/// wallet's last send: then the records are left as that send wrote them.
pub async fn refresh_from<S>(
    store: &mut S,
    copy: &Copy,
    target: &crate::private_notes::Target,
) -> Result<crate::private_notes::Refreshed>
where
    S: crate::private_notes::PrivateStore,
{
    if !copy.current {
        return Ok(Default::default());
    }
    crate::private_notes::refresh(store, &copy.cache, target).await
}
