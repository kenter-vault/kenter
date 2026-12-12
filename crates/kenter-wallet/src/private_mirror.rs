//! A private contract's leaves and spent nullifiers, read from a mirror.
//!
//! **Experimental.** Nothing uses a mirror unless it is given one.
//!
//! A wallet needs every leaf of a contract's tree and its whole list of
//! spent nullifiers. Both are public, both only grow, and the wallet checks
//! them against the root and the digest it reads from the contract
//! ([`crate::private_tree`]). So where the bulk comes from does not matter
//! to their integrity: a mirror that serves a wrong or stale entry fails the
//! same check a lying ledger endpoint would. What must still come from the
//! ledger is small: the root, the two counts and the digest.
//!
//! **The files.** A mirror is a folder of fixed-size chunks, 32 bytes an
//! entry, [`CHUNK`] entries a file:
//!
//! ```text
//! <contract>/leaves/<index>.bin     leaves  index*CHUNK .. (index+1)*CHUNK
//! <contract>/spent/<index>.bin      nullifiers, the same way
//! ```
//!
//! A full chunk never changes, so any static host or cache can serve it for
//! ever. The last chunk of each kind is partial and is rewritten as the
//! contract grows.
//!
//! **Use.** [`Mirrored`] wraps the ledger reader. Bulk reads are served from
//! chunks where a chunk has the entries, and from the ledger where it does
//! not: a mirror that is behind costs only the difference. If a sync fails a
//! check, the sync tells its source ([`PrivateChain::bulk_failed`]) and
//! reads again from the ledger alone: first only what its copy lacks, and
//! from nothing if that fails too. A mirror set aside ([`Mirrored::set_aside`])
//! should stay aside: one made anew for the next reading would cost a
//! failed attempt every time.

use std::cell::{Cell, RefCell};
use std::collections::HashMap;

use crate::error::Result;
use crate::private_tree::{PrivateChain, TreeState};

/// Entries in one chunk file: 128 KiB a full file.
pub const CHUNK: u64 = 4096;

/// Which of a contract's two lists a chunk belongs to.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Kind {
    Leaves,
    Spent,
}

impl Kind {
    fn folder(self) -> &'static str {
        match self {
            Kind::Leaves => "leaves",
            Kind::Spent => "spent",
        }
    }
}

/// Where a chunk is, under a mirror's base: a relative path with `/`.
pub fn chunk_path(contract: &str, kind: Kind, index: u64) -> String {
    format!("{contract}/{}/{index}.bin", kind.folder())
}

/// Somewhere chunks can be read from.
#[allow(async_fn_in_trait)]
pub trait ChunkSource {
    /// The bytes of one chunk, or `None` if the mirror does not have it or
    /// cannot be reached. Never an error: a mirror is optional.
    async fn chunk(&self, contract: &str, kind: Kind, index: u64) -> Option<Vec<u8>>;
}

/// The entries of a chunk, if its bytes could be one: whole entries, and
/// no more than a chunk holds.
fn entries(bytes: &[u8]) -> Option<Vec<[u8; 32]>> {
    if bytes.len() % 32 != 0 || bytes.len() as u64 > CHUNK * 32 {
        return None;
    }
    Some(bytes.chunks_exact(32).map(|e| e.try_into().expect("32 bytes")).collect())
}

/// A ledger reader with a mirror in front of it for the bulk.
pub struct Mirrored<'a, C, M> {
    chain: &'a C,
    mirror: &'a M,
    /// Chunks fetched during this use. `None` for one the mirror lacked.
    held: RefCell<HashMap<(Kind, u64), Option<Vec<[u8; 32]>>>>,
    /// Set once data served failed a check: the ledger alone from then on.
    off: Cell<bool>,
    from_mirror: Cell<u64>,
    from_chain: Cell<u64>,
}

impl<'a, C: PrivateChain, M: ChunkSource> Mirrored<'a, C, M> {
    pub fn new(chain: &'a C, mirror: &'a M) -> Self {
        Mirrored {
            chain,
            mirror,
            held: RefCell::new(HashMap::new()),
            off: Cell::new(false),
            from_mirror: Cell::new(0),
            from_chain: Cell::new(0),
        }
    }

    /// Entries served from the mirror and from the ledger so far.
    pub fn served(&self) -> (u64, u64) {
        (self.from_mirror.get(), self.from_chain.get())
    }

    /// Whether the mirror has been set aside after a failed check.
    pub fn set_aside(&self) -> bool {
        self.off.get()
    }

    async fn chunk(&self, contract: &str, kind: Kind, index: u64) -> Option<Vec<[u8; 32]>> {
        if let Some(known) = self.held.borrow().get(&(kind, index)) {
            return known.clone();
        }
        let got = self.mirror.chunk(contract, kind, index).await.and_then(|b| entries(&b));
        self.held.borrow_mut().insert((kind, index), got.clone());
        got
    }

    /// `start..start + count` of one list: from chunks as far as they
    /// reach, then from the ledger.
    async fn range(&self, contract: &str, kind: Kind, start: u64, count: u32) -> Result<Vec<[u8; 32]>> {
        let end = start + count as u64;
        let mut out = Vec::with_capacity(count as usize);
        let mut next = start;
        while next < end && !self.off.get() {
            let index = next / CHUNK;
            let Some(chunk) = self.chunk(contract, kind, index).await else { break };
            let from = (next - index * CHUNK) as usize;
            let to = ((end - index * CHUNK).min(CHUNK) as usize).min(chunk.len());
            if from >= to {
                break;
            }
            out.extend_from_slice(&chunk[from..to]);
            next += (to - from) as u64;
        }
        self.from_mirror.set(self.from_mirror.get() + (next - start));
        if next < end {
            let want = (end - next) as u32;
            let rest = match kind {
                Kind::Leaves => self.chain.leaves(contract, next, want).await?,
                Kind::Spent => self.chain.nullifiers(contract, next, want).await?,
            };
            self.from_chain.set(self.from_chain.get() + rest.len() as u64);
            out.extend(rest);
        }
        Ok(out)
    }
}

impl<C: PrivateChain, M: ChunkSource> PrivateChain for Mirrored<'_, C, M> {
    async fn tree_state(&self, contract: &str) -> Result<TreeState> {
        self.chain.tree_state(contract).await
    }

    async fn leaves(&self, contract: &str, start: u64, count: u32) -> Result<Vec<[u8; 32]>> {
        self.range(contract, Kind::Leaves, start, count).await
    }

    async fn nullifiers(&self, contract: &str, start: u64, count: u32) -> Result<Vec<[u8; 32]>> {
        self.range(contract, Kind::Spent, start, count).await
    }

    async fn root_is_known(&self, contract: &str, root: &[u8; 32]) -> Result<bool> {
        self.chain.root_is_known(contract, root).await
    }

    fn bulk_failed(&self) -> bool {
        let was_on = !self.off.replace(true);
        self.held.borrow_mut().clear();
        was_on
    }
}

/// No mirror: every chunk is absent. Lets one code path serve both cases.
pub struct NoMirror;

impl ChunkSource for NoMirror {
    async fn chunk(&self, _contract: &str, _kind: Kind, _index: u64) -> Option<Vec<u8>> {
        None
    }
}

#[cfg(feature = "fs")]
pub use files::{write_chunks, DirMirror};

#[cfg(feature = "fs")]
mod files {
    use std::path::{Path, PathBuf};

    use super::{chunk_path, ChunkSource, Kind, CHUNK};
    use crate::error::{Result, WalletError};
    use crate::private_tree::TreeCache;

    /// A mirror in a folder on this computer.
    pub struct DirMirror(pub PathBuf);

    impl ChunkSource for DirMirror {
        async fn chunk(&self, contract: &str, kind: Kind, index: u64) -> Option<Vec<u8>> {
            // Only a contract address names a folder.
            crate::private_notes::Target::contract_bytes(contract).ok()?;
            std::fs::read(self.0.join(chunk_path(contract, kind, index))).ok()
        }
    }

    /// Writes `cache` out as a mirror's chunks under `base`. A full chunk
    /// already there at its full size is left alone; anything else is
    /// written beside its place and renamed over it. Returns how many files
    /// were written.
    pub fn write_chunks(base: &Path, cache: &TreeCache) -> Result<usize> {
        let leaves: Vec<[u8; 32]> = cache.leaves().iter().map(|l| l.to_bytes()).collect();
        let mut written = write_kind(base, cache.contract(), Kind::Leaves, &leaves)?;
        written += write_kind(base, cache.contract(), Kind::Spent, cache.spent())?;
        Ok(written)
    }

    fn write_kind(base: &Path, contract: &str, kind: Kind, all: &[[u8; 32]]) -> Result<usize> {
        let io = |p: &Path, e: std::io::Error| WalletError::Store(format!("{}: {e}", p.display()));
        let mut written = 0;
        for (index, chunk) in all.chunks(CHUNK as usize).enumerate() {
            let path = base.join(chunk_path(contract, kind, index as u64));
            let full = chunk.len() as u64 == CHUNK;
            if full && std::fs::metadata(&path).is_ok_and(|m| m.len() == CHUNK * 32) {
                continue;
            }
            let bytes: Vec<u8> = chunk.iter().flatten().copied().collect();
            if !full && std::fs::read(&path).is_ok_and(|have| have == bytes) {
                continue;
            }
            let dir = path.parent().expect("a chunk is in a folder");
            std::fs::create_dir_all(dir).map_err(|e| io(dir, e))?;
            let tmp = path.with_extension(format!("bin.{}.tmp", std::process::id()));
            std::fs::write(&tmp, &bytes).map_err(|e| io(&tmp, e))?;
            std::fs::rename(&tmp, &path).map_err(|e| {
                let _ = std::fs::remove_file(&tmp);
                io(&path, e)
            })?;
            written += 1;
        }
        Ok(written)
    }
}

#[cfg(all(test, feature = "fs"))]
mod tests {
    use super::*;
    use crate::private_tree::{sync, TreeCache};
    use crate::WalletError;
    use kenter_note::{tree, Field};

    const POOL: &str = "CBFUWS2LJNFUWS2LJNFUWS2LJNFUWS2LJNFUWS2LJNFUWS2LJNFUWMPB";

    /// A ledger with `n` leaves and `s` spent nullifiers that counts what
    /// it is asked for.
    struct Ledger {
        leaves: Vec<Field>,
        spent: Vec<[u8; 32]>,
        leaves_asked: Cell<u64>,
        spent_asked: Cell<u64>,
    }

    impl Ledger {
        fn with(n: u128, s: u128) -> Self {
            Ledger {
                leaves: (1..=n).map(Field::from_u128).collect(),
                spent: (1..=s).map(|i| Field::from_u128(7_000_000 + i).to_bytes()).collect(),
                leaves_asked: Cell::new(0),
                spent_asked: Cell::new(0),
            }
        }
        fn asked(&self) -> (u64, u64) {
            (self.leaves_asked.get(), self.spent_asked.get())
        }
    }

    impl PrivateChain for Ledger {
        async fn tree_state(&self, _c: &str) -> Result<TreeState> {
            use sha2::{Digest, Sha256};
            Ok(TreeState {
                root: tree::root(32, &self.leaves).unwrap().to_bytes(),
                count: self.leaves.len() as u64,
                spent: self.spent.len() as u64,
                spent_digest: self
                    .spent
                    .iter()
                    .fold([0u8; 32], |d, n| Sha256::new().chain_update(d).chain_update(n).finalize().into()),
                depth: 32,
                asset: "CASSET".into(),
                denomination: 10_000,
                verifier: "CVERIFIER".into(),
            })
        }
        async fn leaves(&self, _c: &str, start: u64, count: u32) -> Result<Vec<[u8; 32]>> {
            self.leaves_asked.set(self.leaves_asked.get() + count as u64);
            Ok(self.leaves[start as usize..start as usize + count as usize].iter().map(Field::to_bytes).collect())
        }
        async fn nullifiers(&self, _c: &str, start: u64, count: u32) -> Result<Vec<[u8; 32]>> {
            self.spent_asked.set(self.spent_asked.get() + count as u64);
            Ok(self.spent[start as usize..start as usize + count as usize].to_vec())
        }
        async fn root_is_known(&self, _c: &str, _r: &[u8; 32]) -> Result<bool> {
            Ok(true)
        }
    }

    fn run<F: std::future::Future>(f: F) -> F::Output {
        tokio::runtime::Builder::new_current_thread().build().unwrap().block_on(f)
    }

    /// A folder of chunks holding the first `n` leaves and `s` nullifiers of
    /// `ledger`.
    fn mirror_of(name: &str, ledger: &Ledger, n: usize, s: usize) -> DirMirror {
        let dir = std::env::temp_dir().join(format!("kenter-mirror-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let part = Ledger::with(n as u128, s as u128);
        assert_eq!(part.leaves[..], ledger.leaves[..n]);
        let mut cache = TreeCache::new(POOL, 32);
        run(sync(&part, &mut cache)).unwrap();
        write_chunks(&dir, &cache).unwrap();
        DirMirror(dir)
    }

    fn synced(ledger: &Ledger) -> TreeCache {
        let mut cache = TreeCache::new(POOL, 32);
        run(sync(ledger, &mut cache)).unwrap();
        cache
    }

    /// More than two chunks of leaves and more than one of nullifiers, so
    /// full chunks, a partial one and a boundary are all crossed.
    const N: u128 = 2 * CHUNK as u128 + 300;
    const S: u128 = CHUNK as u128 + 50;

    #[test]
    fn a_whole_mirror_serves_everything_and_the_ledger_only_the_state() {
        let ledger = Ledger::with(N, S);
        let mirror = mirror_of("whole", &ledger, N as usize, S as usize);
        let source = Mirrored::new(&ledger, &mirror);
        let mut cache = TreeCache::new(POOL, 32);
        run(sync(&source, &mut cache)).unwrap();
        assert_eq!(cache, synced(&Ledger::with(N, S)));
        assert_eq!(ledger.asked(), (0, 0), "no bulk came from the ledger");
        assert_eq!(source.served(), ((N + S) as u64, 0));
        // Writing the same copy again writes nothing.
        assert_eq!(write_chunks(&mirror.0, &cache).unwrap(), 0);
        let _ = std::fs::remove_dir_all(&mirror.0);
    }

    #[test]
    fn a_mirror_that_is_behind_costs_the_ledger_only_the_difference() {
        let ledger = Ledger::with(N, S);
        let (behind_n, behind_s) = (CHUNK as usize + 10, 20);
        let mirror = mirror_of("behind", &ledger, behind_n, behind_s);
        let source = Mirrored::new(&ledger, &mirror);
        let mut cache = TreeCache::new(POOL, 32);
        run(sync(&source, &mut cache)).unwrap();
        assert_eq!(cache, synced(&Ledger::with(N, S)));
        assert_eq!(ledger.asked(), (N as u64 - behind_n as u64, S as u64 - behind_s as u64));
        assert!(!source.set_aside());

        // A wallet that already holds most of it asks for the rest alone.
        let more = Ledger::with(N + 5, S + 1);
        let source = Mirrored::new(&more, &mirror);
        run(sync(&source, &mut cache)).unwrap();
        assert_eq!(more.asked(), (5, 1));
        let _ = std::fs::remove_dir_all(&mirror.0);
    }

    #[test]
    fn a_mirror_with_a_wrong_entry_is_set_aside_and_the_ledger_read_instead() {
        for kind in [Kind::Leaves, Kind::Spent] {
            let ledger = Ledger::with(N, S);
            let mirror = mirror_of("wrong", &ledger, N as usize, S as usize);
            let path = mirror.0.join(chunk_path(POOL, kind, 1));
            let mut bytes = std::fs::read(&path).unwrap();
            bytes[5 * 32 + 31] ^= 1;
            std::fs::write(&path, bytes).unwrap();

            let source = Mirrored::new(&ledger, &mirror);
            let mut cache = TreeCache::new(POOL, 32);
            run(sync(&source, &mut cache)).unwrap();
            assert!(source.set_aside(), "{kind:?}");
            assert_eq!(cache, synced(&Ledger::with(N, S)), "the copy is the ledger's, not the mirror's");
            assert_eq!(ledger.asked(), (N as u64, S as u64));
            let _ = std::fs::remove_dir_all(&mirror.0);
        }
    }

    /// A wallet with a good copy and a wrong mirror reads from the ledger
    /// only what is new, not the whole tree again.
    #[test]
    fn a_wrong_mirror_does_not_cost_the_copy_the_wallet_has() {
        let before = Ledger::with(N, S);
        let mut cache = synced(&before);
        let ledger = Ledger::with(N + 1, S + 1);
        let mirror = mirror_of("garbage", &ledger, N as usize + 1, S as usize + 1);
        for kind in [Kind::Leaves, Kind::Spent] {
            let index = if kind == Kind::Leaves { N as u64 / CHUNK } else { S as u64 / CHUNK };
            let path = mirror.0.join(chunk_path(POOL, kind, index));
            let wrong: Vec<u8> = std::fs::read(&path).unwrap().iter().map(|b| !b).collect();
            std::fs::write(&path, wrong).unwrap();
        }
        let source = Mirrored::new(&ledger, &mirror);
        run(sync(&source, &mut cache)).unwrap();
        assert!(source.set_aside());
        assert_eq!(ledger.asked(), (1, 1));
        assert_eq!(cache, synced(&Ledger::with(N + 1, S + 1)));
        let _ = std::fs::remove_dir_all(&mirror.0);
    }

    #[test]
    fn no_mirror_or_a_file_that_is_no_chunk_falls_to_the_ledger() {
        let ledger = Ledger::with(300, 3);
        let source = Mirrored::new(&ledger, &NoMirror);
        let mut cache = TreeCache::new(POOL, 32);
        run(sync(&source, &mut cache)).unwrap();
        assert_eq!((ledger.asked(), source.served()), ((300, 3), (0, 303)));

        // Not whole entries, and more than a chunk holds.
        let mirror = mirror_of("junk", &ledger, 300, 3);
        std::fs::write(mirror.0.join(chunk_path(POOL, Kind::Leaves, 0)), vec![1u8; 33]).unwrap();
        std::fs::write(mirror.0.join(chunk_path(POOL, Kind::Spent, 0)), vec![0u8; (CHUNK as usize + 1) * 32]).unwrap();
        let ledger = Ledger::with(300, 3);
        let source = Mirrored::new(&ledger, &mirror);
        let mut cache = TreeCache::new(POOL, 32);
        run(sync(&source, &mut cache)).unwrap();
        assert_eq!(ledger.asked(), (300, 3));
        assert!(!source.set_aside(), "nothing wrong was served");
        // A name that is no contract address reads no file.
        assert!(run(mirror.chunk("../elsewhere", Kind::Leaves, 0)).is_none());
        let _ = std::fs::remove_dir_all(&mirror.0);
    }

    /// With the ledger lying about the root as well, a wrong mirror cannot
    /// be told from a right one: the same limit as the ledger alone.
    #[test]
    fn a_failure_the_ledger_cannot_mend_is_still_a_failure() {
        struct Short<'a>(&'a Ledger);
        impl PrivateChain for Short<'_> {
            async fn tree_state(&self, c: &str) -> Result<TreeState> {
                self.0.tree_state(c).await
            }
            async fn leaves(&self, c: &str, start: u64, count: u32) -> Result<Vec<[u8; 32]>> {
                let mut got = self.0.leaves(c, start, count).await?;
                got.pop();
                Ok(got)
            }
            async fn nullifiers(&self, c: &str, start: u64, count: u32) -> Result<Vec<[u8; 32]>> {
                self.0.nullifiers(c, start, count).await
            }
            async fn root_is_known(&self, c: &str, r: &[u8; 32]) -> Result<bool> {
                self.0.root_is_known(c, r).await
            }
        }
        let ledger = Ledger::with(50, 0);
        let short = Short(&ledger);
        let source = Mirrored::new(&short, &NoMirror);
        let mut cache = TreeCache::new(POOL, 32);
        assert!(matches!(run(sync(&source, &mut cache)), Err(WalletError::TreeSync(_))));
        assert!(cache.leaves().is_empty());
    }
}
