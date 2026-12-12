//! A mirror of the private contracts' tree data: write one, and measure
//! what a wallet's sync costs with and without it. Experimental.
//!
//! ```text
//! cargo run --release -p kenter-client --features wallet --example private_mirror -- <command>
//!
//!   write <folder>          read every listed private contract from the
//!                           ledger and write its chunks under <folder>
//!   sync <url>              sync every listed private contract from
//!                           nothing with the mirror at <url> in front of
//!                           the ledger, and say where the data came from
//!   rpc                     time bulk reads of the listed contracts from
//!                           the ledger, as a wallet's sync makes them
//!   scale <folder> [<url>]  trees of 10 thousand, 100 thousand and 1 million
//!                           made-up notes: what the wallet's own work costs,
//!                           and a sync from the chunks in <folder>, read
//!                           from disk or, with <url>, over http from a
//!                           server of that folder
//! ```
//!
//! Serve a folder for the wallet or for `scale` with any static file
//! server, on this computer: `python -m http.server 8750 --directory <folder>`.

use std::cell::Cell;
use std::path::Path;
use std::time::{Duration, Instant};

use kenter_client::private::{HttpMirror, PrivateClient};
use kenter_client::{SorobanRpcClient, TxBuilder};
use kenter_note::{tree, Field};
use kenter_wallet::private::TREE_DEPTH;
use kenter_wallet::private_mirror::{write_chunks, ChunkSource, DirMirror, Kind, Mirrored};
use kenter_wallet::private_tree::{sync, PrivateChain, TreeCache, TreeState};
use kenter_wallet::{Result, WalletError};
use sha2::{Digest, Sha256};

#[tokio::main(flavor = "current_thread")]
async fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let done = match args.iter().map(String::as_str).collect::<Vec<_>>()[..] {
        ["write", folder] => write(Path::new(folder)).await,
        ["sync", url] => sync_through(url).await,
        ["rpc"] => rpc().await,
        ["scale", folder] => scale(Path::new(folder), None).await,
        ["scale", folder, url] => scale(Path::new(folder), Some(url)).await,
        _ => Err("usage: private_mirror write <folder> | sync <url> | rpc | scale <folder> [<url>]".into()),
    };
    if let Err(e) = done {
        eprintln!("{e}");
        std::process::exit(1);
    }
}

fn reader(contract: &str) -> PrivateClient {
    let net = kenter_client::network::built();
    let rpc = SorobanRpcClient::new(net.rpc, net.passphrase).with_horizon(net.horizon);
    // Only reads: the account is never used to send.
    PrivateClient::new(TxBuilder::new(rpc, kenter_crypto::keypair::StellarKeypair::random()), contract)
}

fn listed() -> Vec<&'static str> {
    let net = kenter_client::network::built();
    net.private.iter().chain(net.private_fees).map(|e| e.contract).collect()
}

async fn write(folder: &Path) -> std::result::Result<(), String> {
    for contract in listed() {
        let mut cache = TreeCache::new(contract, TREE_DEPTH as u32);
        let state = sync(&reader(contract), &mut cache).await.map_err(|e| format!("{contract}: {e}"))?;
        let files = write_chunks(folder, &cache).map_err(|e| e.to_string())?;
        println!("{contract}  {} leaves, {} spent, {files} file(s) written", state.count, state.spent);
    }
    Ok(())
}

async fn sync_through(url: &str) -> std::result::Result<(), String> {
    let mirror = HttpMirror::new(url)?;
    for contract in listed() {
        let ledger = reader(contract);
        let source = Mirrored::new(&ledger, &mirror);
        let mut cache = TreeCache::new(contract, TREE_DEPTH as u32);
        let t = Instant::now();
        let state = sync(&source, &mut cache).await.map_err(|e| format!("{contract}: {e}"))?;
        let (from_mirror, from_ledger) = source.served();
        println!(
            "{contract}  {} leaves, {} spent: {from_mirror} entries from the mirror, {from_ledger} from the ledger{}, {} ms",
            state.count,
            state.spent,
            if source.set_aside() { " (the mirror failed a check and was set aside)" } else { "" },
            t.elapsed().as_millis()
        );
    }
    Ok(())
}

async fn rpc() -> std::result::Result<(), String> {
    for contract in listed() {
        let client = reader(contract);
        let state = client.state().await.map_err(|e| e.to_string())?;
        let batch = state.count.min(200) as u32;
        if batch == 0 {
            println!("{contract}  empty");
            continue;
        }
        let mut took = Vec::new();
        for _ in 0..7 {
            let t = Instant::now();
            client.leaves(0, batch).await.map_err(|e| e.to_string())?;
            took.push(t.elapsed());
        }
        took.sort();
        println!(
            "{contract}  {} leaves; one request for {batch}: median {} ms (fastest {}, slowest {})",
            state.count,
            took[3].as_millis(),
            took[0].as_millis(),
            took[6].as_millis()
        );
    }
    Ok(())
}

/// A made-up contract: `n` leaves and `n / 2` spent nullifiers, with the
/// root and digest a real contract would report. With `bulk` off it serves
/// only its state, as a ledger behind a whole mirror would be asked to.
struct MadeUp {
    leaves: Vec<Field>,
    spent: Vec<[u8; 32]>,
    state: TreeState,
    bulk: bool,
    asked: Cell<u64>,
}

impl MadeUp {
    fn new(n: usize) -> (Self, Duration) {
        let leaves: Vec<Field> = (1..=n as u128).map(Field::from_u128).collect();
        let spent: Vec<[u8; 32]> = (1..=(n / 2) as u128).map(|i| Field::from_u128((1 << 100) + i).to_bytes()).collect();
        let t = Instant::now();
        let root = tree::root(TREE_DEPTH, &leaves).expect("fits").to_bytes();
        let root_took = t.elapsed();
        let spent_digest =
            spent.iter().fold([0u8; 32], |d, s| Sha256::new().chain_update(d).chain_update(s).finalize().into());
        let state = TreeState {
            root,
            count: n as u64,
            spent: spent.len() as u64,
            spent_digest,
            depth: TREE_DEPTH as u32,
            asset: "CASSET".into(),
            denomination: 1,
            verifier: "CVERIFIER".into(),
        };
        (MadeUp { leaves, spent, state, bulk: true, asked: Cell::new(0) }, root_took)
    }
}

impl PrivateChain for MadeUp {
    async fn tree_state(&self, _c: &str) -> Result<TreeState> {
        Ok(self.state.clone())
    }
    async fn leaves(&self, _c: &str, start: u64, count: u32) -> Result<Vec<[u8; 32]>> {
        if !self.bulk {
            return Err(WalletError::Chain("the ledger was asked for leaves".into()));
        }
        self.asked.set(self.asked.get() + 1);
        Ok(self.leaves[start as usize..start as usize + count as usize].iter().map(Field::to_bytes).collect())
    }
    async fn nullifiers(&self, _c: &str, start: u64, count: u32) -> Result<Vec<[u8; 32]>> {
        if !self.bulk {
            return Err(WalletError::Chain("the ledger was asked for nullifiers".into()));
        }
        self.asked.set(self.asked.get() + 1);
        Ok(self.spent[start as usize..start as usize + count as usize].to_vec())
    }
    async fn root_is_known(&self, _c: &str, _r: &[u8; 32]) -> Result<bool> {
        Ok(true)
    }
}

/// Either kind of mirror, so one function measures both.
enum Either {
    Dir(DirMirror),
    Http(HttpMirror),
}

impl ChunkSource for Either {
    async fn chunk(&self, contract: &str, kind: Kind, index: u64) -> Option<Vec<u8>> {
        match self {
            Either::Dir(m) => m.chunk(contract, kind, index).await,
            Either::Http(m) => m.chunk(contract, kind, index).await,
        }
    }
}

async fn scale(folder: &Path, url: Option<&str>) -> std::result::Result<(), String> {
    const POOL: &str = "CBFUWS2LJNFUWS2LJNFUWS2LJNFUWS2LJNFUWS2LJNFUWS2LJNFUWMPB";
    let mirror = match url {
        Some(u) => Either::Http(HttpMirror::new(u)?),
        None => Either::Dir(DirMirror(folder.to_path_buf())),
    };
    let ms = |d: Duration| format!("{:>8.2} s", d.as_secs_f64());
    println!("notes      root alone   sync, data free   requests   write chunks   sync from mirror   10 more notes   file size");
    for n in [10_000usize, 100_000, 1_000_000] {
        let (mut made, root_took) = MadeUp::new(n);

        // The wallet's own work: every leaf parsed, the root and the digest
        // checked, with the data costing nothing to fetch.
        let mut cache = TreeCache::new(POOL, TREE_DEPTH as u32);
        let t = Instant::now();
        sync(&made, &mut cache).await.map_err(|e| e.to_string())?;
        let free = t.elapsed();
        let requests = made.asked.get();

        let _ = std::fs::remove_dir_all(folder.join(POOL));
        let t = Instant::now();
        write_chunks(folder, &cache).map_err(|e| e.to_string())?;
        let wrote = t.elapsed();

        // From nothing, through the mirror: the ledger gives its state only.
        made.bulk = false;
        let source = Mirrored::new(&made, &mirror);
        let mut fresh = TreeCache::new(POOL, TREE_DEPTH as u32);
        let t = Instant::now();
        sync(&source, &mut fresh).await.map_err(|e| e.to_string())?;
        let mirrored = t.elapsed();
        if fresh != cache || source.set_aside() {
            return Err(format!("{n}: the copy from the mirror differs"));
        }

        // What every later sync costs once the copy is that large.
        let (more, _) = MadeUp::new(n + 10);
        let t = Instant::now();
        sync(&more, &mut cache).await.map_err(|e| e.to_string())?;
        let ten_more = t.elapsed();

        println!(
            "{n:>9}  {}   {}        {requests:>8}   {}     {}       {}   {:>6.1} MB",
            ms(root_took),
            ms(free),
            ms(wrote),
            ms(mirrored),
            ms(ten_more),
            cache.to_bytes().len() as f64 / 1e6
        );
    }
    Ok(())
}
