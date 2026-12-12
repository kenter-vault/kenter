//! Private mode: reading a contract's tree, and keeping a copy of it.
//!
//! To spend a note the wallet needs the note's path in the contract's tree.
//! Asking a server for one note's path would tell it which note is being
//! spent, so the wallet downloads every leaf and works the path out itself.
//! This module holds the port a shell reads the chain through, the copy of
//! the leaves the wallet keeps between runs, and the rule that decides
//! whether that copy may be used.
//!
//! **The rule.** After every sync the wallet rebuilds the root from its
//! leaves and requires it to equal the root the contract reported in the
//! same reading as the leaf count. A leaf that is wrong, missing or
//! invented by the endpoint changes the root, so it shows here, as a failed
//! sync, and not later as a proof the contract refuses. A copy that failed
//! this check is never proved against.
//!
//! What the check cannot catch is an endpoint that serves an old but
//! consistent state. The wallet then proves against a root the contract may
//! have stopped accepting, the spend is refused, and nothing is lost.
//!
//! **Spent notes.** The contract also keeps every nullifier it has seen as
//! a list, in the order spent. The wallet downloads the whole list with the
//! leaves and looks its own notes up in its copy. It never asks about a
//! nullifier by name: that would show the endpoint a nullifier of this
//! wallet's before it is published, and tie the note's later spend to it.
//!
//! The contract keeps a running SHA-256 over the list beside its length,
//! in the same instance entry as the root, and the wallet checks the list
//! it was given against it as it checks the leaves against the root. So a
//! list with a value left out, changed or added fails the sync, like a
//! wrong leaf. What the check cannot catch is an endpoint that lies about
//! the list and the digest together, as it cannot catch one that lies
//! about the leaves and the root together.
//!
//! **A copy that fails is fetched again.** A sync first fetches only what
//! the copy lacks. If that fails a check, the second attempt starts from
//! nothing, so a copy spoilt on disk, or by a lying endpoint before, is
//! mended by the next honest sync and never stays wrong.
//!
//! **The copy follows the latest reading, also when it is shorter.** The
//! tree only grows, so a contract that reports fewer leaves than the copy
//! holds means one of two things: this endpoint is behind, or an earlier
//! one invented leaves. The wallet cannot tell which, since the old leaves
//! passed a root check against a root the same endpoint supplied. Keeping
//! the longer copy would leave a wallet that was lied to once unable to
//! sync until the real tree outgrew the lie. So the copy is cut back to what
//! is reported now, and grows again with the next reading. A proof against
//! an older root is still good for about a day.

use std::collections::HashSet;

use kenter_note::{tree, Field};

use crate::error::{Result, WalletError};

/// What a private contract is and where its tree stands, from one reading
/// of the ledger. The root and the count belong together: both are in the
/// contract's instance, which is one ledger entry.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TreeState {
    /// The root over the first `count` leaves.
    pub root: [u8; 32],
    /// How many leaves the tree holds.
    pub count: u64,
    /// How many notes have been spent: the length of the nullifier list.
    pub spent: u64,
    /// The contract's running SHA-256 over that list.
    pub spent_digest: [u8; 32],
    /// The tree's depth. It holds `2^depth` leaves when full.
    pub depth: u32,
    /// The asset's contract, as a `C...` address.
    pub asset: String,
    /// What one note is worth, in the asset's smallest unit.
    pub denomination: i128,
    /// The verifier the contract checks proofs with, as a `C...` address.
    pub verifier: String,
}

impl TreeState {
    /// How many leaves the tree can hold.
    pub fn capacity(&self) -> u64 {
        1u64 << self.depth.min(63)
    }
}

/// Read-only view of a private contract. The desktop implements it over
/// Soroban RPC.
///
/// An implementation must check that each entry it returns is the entry it
/// asked for (contract and key), as the mint's reader does.
#[allow(async_fn_in_trait)]
pub trait PrivateChain {
    /// The contract's settings, leaf count and current root, read together.
    async fn tree_state(&self, contract: &str) -> Result<TreeState>;

    /// The leaves at positions `start..start + count`, in order. Read by
    /// ledger key, so leaves whose rent has lapsed are still returned. An
    /// error if any is missing.
    async fn leaves(&self, contract: &str, start: u64, count: u32) -> Result<Vec<[u8; 32]>>;

    /// The nullifiers at `start..start + count` of the contract's list, in
    /// the order spent. Read by ledger key, as leaves are. An error if any
    /// is missing.
    ///
    /// There is on purpose no call that asks about one nullifier.
    async fn nullifiers(&self, contract: &str, start: u64, count: u32) -> Result<Vec<[u8; 32]>>;

    /// Whether the contract would accept a proof against this root now.
    async fn root_is_known(&self, contract: &str, root: &[u8; 32]) -> Result<bool>;

    /// Told when leaves or nullifiers this source served failed a check.
    /// A source with a second place to read from switches to it and
    /// answers `true`: the reading is then tried again on the copy as it
    /// was, before it is read from nothing. The ledger itself has none.
    fn bulk_failed(&self) -> bool {
        false
    }
}

/// The most leaves asked for in one call. An RPC takes 200 keys a request.
pub const LEAF_BATCH: u32 = 200;

const MAGIC: &[u8; 8] = b"KNTREE2\n";

/// The wallet's copy of one contract's leaves and spent nullifiers.
///
/// Both are public, so the copy is not secret. It does show that this
/// wallet follows that contract.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TreeCache {
    contract: String,
    depth: u32,
    leaves: Vec<Field>,
    /// The nullifier list, in the contract's order.
    spent: Vec<[u8; 32]>,
    /// The same nullifiers, to look one up.
    spent_set: HashSet<[u8; 32]>,
    /// The running SHA-256 over `spent`, as the contract computes it.
    spent_digest: [u8; 32],
}

/// One step of the running digest: `sha256(previous ‖ nullifier)`.
fn chain_digest(previous: &[u8; 32], nullifier: &[u8; 32]) -> [u8; 32] {
    use sha2::{Digest, Sha256};
    Sha256::new().chain_update(previous).chain_update(nullifier).finalize().into()
}

impl TreeCache {
    /// An empty copy of `contract`'s tree.
    pub fn new(contract: &str, depth: u32) -> Self {
        TreeCache {
            contract: contract.to_string(),
            depth,
            leaves: Vec::new(),
            spent: Vec::new(),
            spent_set: HashSet::new(),
            spent_digest: [0; 32],
        }
    }

    pub fn contract(&self) -> &str {
        &self.contract
    }

    pub fn depth(&self) -> u32 {
        self.depth
    }

    /// The leaves, in the tree's order.
    pub fn leaves(&self) -> &[Field] {
        &self.leaves
    }

    /// The nullifiers, in the contract's order.
    pub fn spent(&self) -> &[[u8; 32]] {
        &self.spent
    }

    /// How many nullifiers the copy holds.
    pub fn spent_count(&self) -> u64 {
        self.spent.len() as u64
    }

    /// Whether this nullifier is in the copy of the contract's list. Looked
    /// up here, in the wallet; nothing is sent anywhere.
    pub fn is_spent(&self, nullifier: &[u8; 32]) -> bool {
        self.spent_set.contains(nullifier)
    }

    /// The root over the leaves held.
    pub fn root(&self) -> Result<[u8; 32]> {
        tree::root(self.depth as usize, &self.leaves)
            .map(|r| r.to_bytes())
            .ok_or_else(|| WalletError::TreeSync("the leaves do not fit a tree of this depth".into()))
    }

    /// The copy as bytes, to keep between runs: a marker, the contract, the
    /// depth, the leaf count, 32 bytes a leaf, the nullifier count, then
    /// 32 bytes a nullifier.
    pub fn to_bytes(&self) -> Vec<u8> {
        let name = self.contract.as_bytes();
        let mut out =
            Vec::with_capacity(8 + 2 + name.len() + 4 + 16 + (self.leaves.len() + self.spent.len()) * 32);
        out.extend_from_slice(MAGIC);
        out.extend_from_slice(&(name.len() as u16).to_be_bytes());
        out.extend_from_slice(name);
        out.extend_from_slice(&self.depth.to_be_bytes());
        out.extend_from_slice(&(self.leaves.len() as u64).to_be_bytes());
        for l in &self.leaves {
            out.extend_from_slice(&l.to_bytes());
        }
        out.extend_from_slice(&(self.spent.len() as u64).to_be_bytes());
        for n in &self.spent {
            out.extend_from_slice(n);
        }
        out
    }

    /// Reads [`to_bytes`](Self::to_bytes). `None` if the bytes are not a
    /// whole, well-formed copy. The leaves are not trusted on that account:
    /// a copy read from disk goes through [`sync`] like any other, and a
    /// wrong leaf in it fails the root check. The nullifiers have no such
    /// check, so the file is trusted for them as the endpoint is. A copy
    /// used between syncs (`private_files::tree_for_use`) is used as the
    /// last sync left it: a leaf changed on disk since then gives a proof
    /// the contract refuses, and the next sync fetches the copy again.
    pub fn from_bytes(bytes: &[u8]) -> Option<Self> {
        let rest = bytes.strip_prefix(MAGIC)?;
        let (len, rest) = rest.split_at_checked(2)?;
        let (name, rest) = rest.split_at_checked(u16::from_be_bytes(len.try_into().ok()?) as usize)?;
        let (depth, rest) = rest.split_at_checked(4)?;
        let (count, rest) = rest.split_at_checked(8)?;
        let depth = u32::from_be_bytes(depth.try_into().ok()?);
        let count = u64::from_be_bytes(count.try_into().ok()?);
        if depth == 0 || depth as usize > tree::MAX_DEPTH {
            return None;
        }
        let (leaves, rest) = rest.split_at_checked(usize::try_from(count.checked_mul(32)?).ok()?)?;
        let (spent_count, rest) = rest.split_at_checked(8)?;
        let spent_count = u64::from_be_bytes(spent_count.try_into().ok()?);
        if spent_count > count || rest.len() as u64 != spent_count.checked_mul(32)? {
            return None;
        }
        let leaves =
            leaves.chunks(32).map(|c| Field::from_bytes(c.try_into().ok()?)).collect::<Option<Vec<_>>>()?;
        let spent: Vec<[u8; 32]> = rest.chunks(32).map(|c| c.try_into().ok()).collect::<Option<Vec<_>>>()?;
        let spent_set: HashSet<[u8; 32]> = spent.iter().copied().collect();
        if spent_set.len() != spent.len() {
            return None;
        }
        let spent_digest = spent.iter().fold([0u8; 32], |d, n| chain_digest(&d, n));
        Some(TreeCache {
            contract: String::from_utf8(name.to_vec()).ok()?,
            depth,
            leaves,
            spent,
            spent_set,
            spent_digest,
        })
    }
}

/// Brings `cache` up to date with the contract and checks it.
///
/// The first attempt fetches only what the copy lacks. If it fails a check,
/// the second starts from an empty copy, so a copy spoilt on disk or by an
/// earlier lying endpoint is mended (see the module notes). A deposit
/// landing between readings cannot cause a mismatch, since the counts, the
/// root and the digest are read together and entries never change.
///
/// On success the copy holds exactly the leaves and the nullifiers the
/// returned state counts, its root is that state's root and its digest that
/// state's digest. On any failure the copy is left as it was and must not
/// be proved against.
pub async fn sync<C: PrivateChain>(chain: &C, cache: &mut TreeCache) -> Result<TreeState> {
    let first = match sync_once(chain, cache).await {
        Ok((fresh, state)) => {
            *cache = fresh;
            return Ok(state);
        }
        Err(WalletError::TreeSync(m)) => m,
        Err(other) => return Err(other),
    };
    // What failed may be the source and not the copy: with another source,
    // the copy is kept and only what is new is read from it.
    if chain.bulk_failed() {
        match sync_once(chain, cache).await {
            Ok((fresh, state)) => {
                *cache = fresh;
                return Ok(state);
            }
            Err(WalletError::TreeSync(_)) => {}
            Err(other) => return Err(other),
        }
    }
    let empty = TreeCache::new(&cache.contract, cache.depth);
    match sync_once(chain, &empty).await {
        Ok((fresh, state)) => {
            *cache = fresh;
            Ok(state)
        }
        Err(WalletError::TreeSync(m)) if m == first => Err(WalletError::TreeSync(m)),
        Err(WalletError::TreeSync(m)) => Err(WalletError::TreeSync(format!("{first}; read again from the start: {m}"))),
        Err(other) => Err(other),
    }
}

/// One reading, built on `base`. Returns the new copy without touching
/// `base`.
async fn sync_once<C: PrivateChain>(chain: &C, base: &TreeCache) -> Result<(TreeCache, TreeState)> {
    let cache = base;
    let state = chain.tree_state(&cache.contract).await?;
    if state.depth != cache.depth {
        return Err(WalletError::TreeSync(format!(
            "the contract's tree has depth {}, the copy was made for depth {}",
            state.depth, cache.depth
        )));
    }
    if state.count > state.capacity() {
        return Err(WalletError::TreeSync("the contract reports more leaves than its tree holds".into()));
    }
    // Fewer leaves than the copy holds: the copy is cut back to the count
    // reported (see the module notes). The root check below then decides
    // whether what is left is this contract's tree.
    let have = (cache.leaves.len() as u64).min(state.count);
    let mut leaves = cache.leaves[..have as usize].to_vec();
    let mut next = have;
    while next < state.count {
        let want = (state.count - next).min(LEAF_BATCH as u64) as u32;
        let got = chain.leaves(&cache.contract, next, want).await?;
        if got.len() != want as usize {
            return Err(WalletError::TreeSync(format!(
                "asked for {want} leaves from position {next} and was given {}",
                got.len()
            )));
        }
        for bytes in &got {
            let leaf = Field::from_bytes(bytes)
                .ok_or_else(|| WalletError::TreeSync("a leaf is not a field value".into()))?;
            leaves.push(leaf);
        }
        next += want as u64;
    }

    let root = tree::root(state.depth as usize, &leaves)
        .ok_or_else(|| WalletError::TreeSync("the leaves do not fit the tree".into()))?;
    if root.to_bytes() != state.root {
        return Err(WalletError::TreeSync(
            "the leaves do not give the root the contract reports: a leaf is wrong or missing".into(),
        ));
    }

    // The nullifier list. It only grows, like the tree, and no nullifier is
    // in it twice or is spent before its note exists.
    let have = cache.spent.len() as u64;
    if state.spent < have {
        return Err(WalletError::TreeSync(format!(
            "the contract reports {} spent notes and the copy already holds {have}",
            state.spent
        )));
    }
    if state.spent > state.count {
        return Err(WalletError::TreeSync("the contract reports more notes spent than it holds".into()));
    }
    let (mut spent, mut spent_set, mut digest) = (cache.spent.clone(), cache.spent_set.clone(), cache.spent_digest);
    let mut next = have;
    while next < state.spent {
        let want = (state.spent - next).min(LEAF_BATCH as u64) as u32;
        let got = chain.nullifiers(&cache.contract, next, want).await?;
        if got.len() != want as usize {
            return Err(WalletError::TreeSync(format!(
                "asked for {want} nullifiers from {next} and was given {}",
                got.len()
            )));
        }
        for n in got {
            if Field::from_bytes(&n).is_none() || !spent_set.insert(n) {
                return Err(WalletError::TreeSync(
                    "the list of spent notes holds a value the contract cannot have written".into(),
                ));
            }
            digest = chain_digest(&digest, &n);
            spent.push(n);
        }
        next += want as u64;
    }
    if digest != state.spent_digest {
        return Err(WalletError::TreeSync(
            "the list of spent notes does not give the digest the contract reports: an entry is wrong or missing"
                .into(),
        ));
    }

    let fresh = TreeCache {
        contract: cache.contract.clone(),
        depth: cache.depth,
        leaves,
        spent,
        spent_set,
        spent_digest: digest,
    };
    Ok((fresh, state))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::{Cell, RefCell};

    /// A contract held in memory, which can be made to lie.
    struct Fake {
        leaves: RefCell<Vec<Field>>,
        depth: u32,
        /// Serve this leaf in place of the true one at a position.
        wrong_leaf: Cell<Option<u64>>,
        /// Drop the last leaf of every batch.
        short: Cell<bool>,
        /// Report a count this much lower than the truth.
        behind: Cell<u64>,
        leaf_calls: Cell<u32>,
        /// The nullifier list.
        spent: RefCell<Vec<[u8; 32]>>,
        /// Serve the first nullifier in place of the last.
        repeat_spent: Cell<bool>,
        /// Serve this value in place of the true nullifier at a position.
        wrong_spent: Cell<Option<u64>>,
    }

    impl Fake {
        fn with(n: u128) -> Self {
            Fake {
                leaves: RefCell::new((1..=n).map(Field::from_u128).collect()),
                depth: 32,
                wrong_leaf: Cell::new(None),
                short: Cell::new(false),
                behind: Cell::new(0),
                leaf_calls: Cell::new(0),
                spent: RefCell::new(Vec::new()),
                repeat_spent: Cell::new(false),
                wrong_spent: Cell::new(None),
            }
        }
        fn spend(&self, n: u128) {
            let mut s = self.spent.borrow_mut();
            let from = s.len() as u128;
            s.extend((from + 1..=from + n).map(|i| Field::from_u128(7_000_000 + i).to_bytes()));
        }
        fn add(&self, n: u128) {
            let mut l = self.leaves.borrow_mut();
            let from = l.len() as u128;
            l.extend((from + 1..=from + n).map(Field::from_u128));
        }
    }

    impl PrivateChain for Fake {
        async fn tree_state(&self, _contract: &str) -> Result<TreeState> {
            let all = self.leaves.borrow();
            let count = all.len() as u64 - self.behind.get();
            Ok(TreeState {
                root: tree::root(32, &all[..count as usize]).unwrap().to_bytes(),
                count,
                spent: self.spent.borrow().len() as u64,
                spent_digest: self.spent.borrow().iter().fold([0u8; 32], |d, n| chain_digest(&d, n)),
                depth: self.depth,
                asset: "CASSET".into(),
                denomination: 10_000,
                verifier: "CVERIFIER".into(),
            })
        }
        async fn leaves(&self, _contract: &str, start: u64, count: u32) -> Result<Vec<[u8; 32]>> {
            self.leaf_calls.set(self.leaf_calls.get() + 1);
            let all = self.leaves.borrow();
            let mut out: Vec<[u8; 32]> = (start..start + count as u64)
                .map(|i| {
                    if self.wrong_leaf.get() == Some(i) {
                        Field::from_u128(999_999).to_bytes()
                    } else {
                        all[i as usize].to_bytes()
                    }
                })
                .collect();
            if self.short.get() {
                out.pop();
            }
            Ok(out)
        }
        async fn root_is_known(&self, _contract: &str, _root: &[u8; 32]) -> Result<bool> {
            Ok(true)
        }
        async fn nullifiers(&self, _contract: &str, start: u64, count: u32) -> Result<Vec<[u8; 32]>> {
            let all = self.spent.borrow();
            let mut out = all[start as usize..(start + count as u64) as usize].to_vec();
            if let Some(at) = self.wrong_spent.get() {
                if (start..start + count as u64).contains(&at) {
                    out[(at - start) as usize] = Field::from_u128(8_888_888).to_bytes();
                }
            }
            if self.repeat_spent.get() {
                *out.last_mut().unwrap() = all[0];
            }
            Ok(out)
        }
    }

    fn run<T>(f: impl std::future::Future<Output = T>) -> T {
        pollster::block_on(f)
    }

    #[test]
    fn a_first_sync_fetches_everything_in_batches_and_checks_the_root() {
        let chain = Fake::with(450);
        let mut cache = TreeCache::new("CPOOL", 32);
        let state = run(sync(&chain, &mut cache)).unwrap();
        assert_eq!(state.count, 450);
        assert_eq!(cache.leaves().len(), 450);
        assert_eq!(cache.root().unwrap(), state.root);
        assert_eq!(chain.leaf_calls.get(), 3, "200 + 200 + 50");
    }

    #[test]
    fn a_later_sync_fetches_only_the_new_leaves() {
        let chain = Fake::with(10);
        let mut cache = TreeCache::new("CPOOL", 32);
        run(sync(&chain, &mut cache)).unwrap();
        chain.add(5);
        chain.leaf_calls.set(0);
        let state = run(sync(&chain, &mut cache)).unwrap();
        assert_eq!((state.count, cache.leaves().len(), chain.leaf_calls.get()), (15, 15, 1));
        // Nothing new: no leaves are asked for, and the root is still checked.
        chain.leaf_calls.set(0);
        run(sync(&chain, &mut cache)).unwrap();
        assert_eq!(chain.leaf_calls.get(), 0);
    }

    #[test]
    fn a_wrong_leaf_fails_the_sync_and_leaves_the_copy_alone() {
        let chain = Fake::with(10);
        let mut cache = TreeCache::new("CPOOL", 32);
        run(sync(&chain, &mut cache)).unwrap();
        let before = cache.clone();
        chain.add(5);
        chain.wrong_leaf.set(Some(12));
        assert!(matches!(run(sync(&chain, &mut cache)), Err(WalletError::TreeSync(_))));
        assert_eq!(cache, before);
        // It was read twice, and no more.
        // An honest reading afterwards succeeds from where the copy stood.
        chain.wrong_leaf.set(None);
        assert_eq!(run(sync(&chain, &mut cache)).unwrap().count, 15);
    }

    #[test]
    fn a_missing_leaf_fails_the_sync() {
        let chain = Fake::with(10);
        chain.short.set(true);
        let mut cache = TreeCache::new("CPOOL", 32);
        assert!(matches!(run(sync(&chain, &mut cache)), Err(WalletError::TreeSync(_))));
        assert!(cache.leaves().is_empty());
    }

    /// An endpoint that is behind, or the truth after an endpoint that
    /// invented leaves: the copy follows the reading and grows again.
    #[test]
    fn a_contract_that_reports_fewer_leaves_than_the_copy_holds_cuts_the_copy_back() {
        let chain = Fake::with(10);
        let mut cache = TreeCache::new("CPOOL", 32);
        run(sync(&chain, &mut cache)).unwrap();
        chain.behind.set(3);
        let calls = chain.leaf_calls.get();
        assert_eq!(run(sync(&chain, &mut cache)).unwrap().count, 7);
        assert_eq!(cache.leaves().len(), 7);
        assert_eq!(chain.leaf_calls.get(), calls, "nothing is fetched to cut back");
        chain.behind.set(0);
        run(sync(&chain, &mut cache)).unwrap();
        assert_eq!(cache.leaves().len(), 10);
    }

    /// A copy holding leaves the contract never had, at positions the
    /// contract has since filled with others, is fetched again whole.
    #[test]
    fn a_copy_with_invented_leaves_is_replaced_by_the_true_tree() {
        let liar = Fake::with(12);
        let mut cache = TreeCache::new("CPOOL", 32);
        run(sync(&liar, &mut cache)).unwrap();
        // The truth: the first five are the same, then three others.
        let honest = Fake::with(5);
        honest.leaves.borrow_mut().extend((101..=103).map(Field::from_u128));
        assert_eq!(run(sync(&honest, &mut cache)).unwrap().count, 8);
        assert_eq!(cache.leaves(), &honest.leaves.borrow()[..]);
    }

    #[test]
    fn a_copy_with_a_bad_leaf_on_disk_is_fetched_again() {
        let chain = Fake::with(10);
        let mut cache = TreeCache::new("CPOOL", 32);
        run(sync(&chain, &mut cache)).unwrap();
        let good = cache.clone();
        let mut bytes = cache.to_bytes();
        // The last byte of the last leaf; the nullifier count follows it.
        let last = bytes.len() - 8 - 1;
        bytes[last] ^= 1;
        let mut tampered = TreeCache::from_bytes(&bytes).unwrap();
        assert_ne!(tampered, good);
        run(sync(&chain, &mut tampered)).unwrap();
        assert_eq!(tampered, good);
    }

    /// A lying endpoint that serves a made-up nullifier in place of a real
    /// one is refused by the digest; and a copy spoilt anyway (on disk, say) is put
    /// right by the next honest sync, not kept for good.
    #[test]
    fn a_wrong_nullifier_fails_the_sync_and_a_spoilt_copy_is_mended() {
        let chain = Fake::with(10);
        chain.spend(4);
        chain.wrong_spent.set(Some(2));
        let mut cache = TreeCache::new("CPOOL", 32);
        assert!(matches!(run(sync(&chain, &mut cache)), Err(WalletError::TreeSync(_))));
        assert_eq!(cache.spent_count(), 0, "nothing of the reading is kept");
        chain.wrong_spent.set(None);
        run(sync(&chain, &mut cache)).unwrap();
        let good = cache.clone();

        // A copy whose list was changed on disk: a made-up value in place of
        // a real one, and one more added at the end.
        let mut bytes = cache.to_bytes();
        let at = bytes.len() - 32;
        bytes[at..].copy_from_slice(&Field::from_u128(8_888_888).to_bytes());
        let mut spoilt = TreeCache::from_bytes(&bytes).unwrap();
        assert!(spoilt.is_spent(&Field::from_u128(8_888_888).to_bytes()));
        run(sync(&chain, &mut spoilt)).unwrap();
        assert_eq!(spoilt, good);

        let mut longer = good.to_bytes();
        let count_at = longer.len() - 4 * 32 - 8;
        longer[count_at..count_at + 8].copy_from_slice(&5u64.to_be_bytes());
        longer.extend_from_slice(&Field::from_u128(9_999_999).to_bytes());
        let mut spoilt = TreeCache::from_bytes(&longer).unwrap();
        assert_eq!(spoilt.spent_count(), 5);
        run(sync(&chain, &mut spoilt)).unwrap();
        assert_eq!(spoilt, good);
    }

    #[test]
    fn another_depth_fails_the_sync() {
        let chain = Fake::with(3);
        let mut cache = TreeCache::new("CPOOL", 20);
        assert!(matches!(run(sync(&chain, &mut cache)), Err(WalletError::TreeSync(_))));
    }

    #[test]
    fn the_copy_survives_being_written_and_read() {
        let chain = Fake::with(7);
        chain.spend(3);
        let mut cache = TreeCache::new("CPOOL", 32);
        run(sync(&chain, &mut cache)).unwrap();
        let bytes = cache.to_bytes();
        assert_eq!(TreeCache::from_bytes(&bytes), Some(cache.clone()));
        assert_eq!(TreeCache::from_bytes(&TreeCache::new("C", 32).to_bytes()), Some(TreeCache::new("C", 32)));
        // Cut short, padded, or with a leaf that is not a field value.
        assert!(TreeCache::from_bytes(&bytes[..bytes.len() - 1]).is_none());
        assert!(TreeCache::from_bytes(&[&bytes[..], &[0]].concat()).is_none());
        assert!(TreeCache::from_bytes(b"").is_none());
        let mut high = bytes.clone();
        let at = high.len() - 3 * 32 - 8 - 32;
        high[at..at + 32].fill(0xff);
        assert!(TreeCache::from_bytes(&high).is_none());
        // A nullifier in the list twice.
        let mut twice = bytes.clone();
        let at = twice.len() - 32;
        twice.copy_within(at - 32..at, at);
        assert!(TreeCache::from_bytes(&twice).is_none());
    }

    #[test]
    fn the_nullifier_list_is_downloaded_whole_and_looked_up_here() {
        let chain = Fake::with(450);
        chain.spend(250);
        let mut cache = TreeCache::new("CPOOL", 32);
        let state = run(sync(&chain, &mut cache)).unwrap();
        assert_eq!((state.spent, cache.spent_count()), (250, 250));
        assert!(cache.is_spent(&Field::from_u128(7_000_001).to_bytes()));
        assert!(cache.is_spent(&Field::from_u128(7_000_250).to_bytes()));
        assert!(!cache.is_spent(&Field::from_u128(7_000_251).to_bytes()));
        // Later, only the new ones.
        chain.spend(3);
        run(sync(&chain, &mut cache)).unwrap();
        assert_eq!(cache.spent_count(), 253);
        assert!(cache.is_spent(&Field::from_u128(7_000_251).to_bytes()));
    }

    #[test]
    fn a_nullifier_list_the_contract_cannot_have_written_fails_the_sync() {
        // One nullifier twice.
        let chain = Fake::with(10);
        chain.spend(4);
        chain.repeat_spent.set(true);
        let mut cache = TreeCache::new("CPOOL", 32);
        assert!(matches!(run(sync(&chain, &mut cache)), Err(WalletError::TreeSync(_))));
        assert_eq!((cache.leaves().len(), cache.spent_count()), (0, 0), "nothing is kept of a failed sync");
        // More spent than there are notes.
        let chain = Fake::with(2);
        chain.spend(3);
        assert!(matches!(run(sync(&chain, &mut cache)), Err(WalletError::TreeSync(_))));
        // Fewer than the copy already holds. The first reading refuses it;
        // the second starts from nothing, and a shorter list that gives the
        // reported digest is taken. Only the leaves have a floor: a copy
        // with nullifiers the contract never wrote (one spoilt by an
        // earlier liar) must be able to shrink back to the truth.
        let chain = Fake::with(10);
        chain.spend(4);
        run(sync(&chain, &mut cache)).unwrap();
        chain.spent.borrow_mut().pop();
        run(sync(&chain, &mut cache)).unwrap();
        assert_eq!(cache.spent_count(), 3);
    }
}
