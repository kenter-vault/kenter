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
    let new_leaves = cache.leaves().len().saturating_sub(had);
    Ok(Synced { cache, state, new_leaves })
}
