//! Client for a kenter-private contract (private mode).
//!
//! Reads go to the ledger by key where they can. That matters twice over.
//! A leaf read by key is still returned after its rent has lapsed, where a
//! call to the contract's `leaves` would fail. And the contract's instance
//! is one ledger entry holding the settings, the leaf count and the root, so
//! one read gives a count and a root that belong together.
//!
//! Every entry that comes back is checked to be the entry asked for: this
//! contract, that key, that durability. An endpoint can still withhold an
//! entry or serve an old one. It cannot pass one entry off as another.

use std::collections::HashMap;

use base64::Engine;
use stellar_xdr::curr::{
    ContractDataDurability, ContractId, Hash, LedgerEntryData, LedgerKey, LedgerKeyContractData, Limits,
    ReadXdr, ScAddress, ScSymbol, ScVal, ScVec, WriteXdr,
};

use crate::error::ClientError;
use crate::tx::{
    address_to_scval, bytes32_to_scval, bytes_to_scval, i128_to_scval, scval_to_address, scval_to_bool,
    scval_to_bytes32, scval_to_i128, scval_to_u32, InvokeResult, TxBuilder,
};

/// The most keys one `getLedgerEntries` request takes.
const KEYS_PER_REQUEST: usize = 200;

/// A private contract's settings and where its tree stands, from one read
/// of its instance entry.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PrivateState {
    pub root: [u8; 32],
    pub count: u64,
    /// How many notes have been spent: the length of the nullifier list.
    pub spent: u64,
    /// The contract's running SHA-256 over that list.
    pub spent_digest: [u8; 32],
    pub depth: u32,
    pub asset: String,
    pub denomination: i128,
    pub verifier: String,
}

/// Client for one kenter-private contract.
pub struct PrivateClient {
    tx: TxBuilder,
    contract_id: String,
}

impl PrivateClient {
    pub fn new(tx: TxBuilder, contract_id: &str) -> Self {
        PrivateClient { tx, contract_id: contract_id.to_string() }
    }

    pub fn contract_id(&self) -> &str {
        &self.contract_id
    }

    pub fn tx(&self) -> &TxBuilder {
        &self.tx
    }

    /// The 32 bytes of the contract's address, as the spend contexts take it.
    pub fn contract_bytes(&self) -> Result<[u8; 32], ClientError> {
        stellar_strkey::Contract::from_string(&self.contract_id)
            .map(|c| c.0)
            .map_err(|e| ClientError::InvalidAddress(e.to_string()))
    }

    // ── Reads ──

    /// Settings, leaf count, root, spent count and its digest, read together.
    pub async fn state(&self) -> Result<PrivateState, ClientError> {
        let key = (ScVal::LedgerKeyContractInstance, ContractDataDurability::Persistent);
        let found = self.read_many(std::slice::from_ref(&key)).await?;
        let Some(ScVal::ContractInstance(instance)) = found.get(&ident(&key.0)) else {
            return Err(ClientError::Other(format!("no contract instance at {}", self.contract_id)));
        };
        let storage = instance.storage.as_ref().ok_or_else(|| missing("instance storage"))?;
        let get = |name: &str| {
            storage
                .iter()
                .find(|e| matches!(&e.key, ScVal::Symbol(s) if s.0.as_slice() == name.as_bytes()))
                .map(|e| &e.val)
                .ok_or_else(|| missing(name))
        };
        let number = |name: &str| match get(name)? {
            ScVal::U64(n) => Ok(*n),
            other => Err(ClientError::XdrDecode(format!("{name}: expected U64, got {other:?}"))),
        };
        let (count, spent) = (number("count")?, number("spent")?);
        let spent_digest = scval_to_bytes32(get("spentdig")?)?;
        let root = match get("root")? {
            ScVal::U256(p) => {
                let mut out = [0u8; 32];
                out[..8].copy_from_slice(&p.hi_hi.to_be_bytes());
                out[8..16].copy_from_slice(&p.hi_lo.to_be_bytes());
                out[16..24].copy_from_slice(&p.lo_hi.to_be_bytes());
                out[24..].copy_from_slice(&p.lo_lo.to_be_bytes());
                out
            }
            other => return Err(ClientError::XdrDecode(format!("root: expected U256, got {other:?}"))),
        };
        let ScVal::Map(Some(config)) = get("config")? else {
            return Err(ClientError::XdrDecode("config: expected a map".into()));
        };
        let field = |name: &str| {
            config
                .iter()
                .find(|e| matches!(&e.key, ScVal::Symbol(s) if s.0.as_slice() == name.as_bytes()))
                .map(|e| &e.val)
                .ok_or_else(|| missing(name))
        };
        Ok(PrivateState {
            root,
            count,
            spent,
            spent_digest,
            depth: scval_to_u32(field("depth")?)?,
            asset: scval_to_address(field("asset")?)?,
            denomination: scval_to_i128(field("denomination")?)?,
            verifier: scval_to_address(field("verifier")?)?,
        })
    }

    /// The leaves at `start..start + count`, by ledger key. An error if any
    /// is not returned.
    pub async fn leaves(&self, start: u64, count: u32) -> Result<Vec<[u8; 32]>, ClientError> {
        self.listed("Leaf", "leaf", start, count).await
    }

    /// The nullifiers at `start..start + count` of the contract's list, in
    /// the order spent, by ledger key. An error if any is not returned.
    ///
    /// This client has no call that asks about one nullifier. Asking would
    /// show the endpoint which nullifier the wallet cares about.
    pub async fn nullifiers(&self, start: u64, count: u32) -> Result<Vec<[u8; 32]>, ClientError> {
        self.listed("Spent", "nullifier", start, count).await
    }

    /// The 32-byte values the contract keeps under `Name(index)` for the
    /// indices `start..start + count`.
    async fn listed(&self, name: &str, what: &str, start: u64, count: u32) -> Result<Vec<[u8; 32]>, ClientError> {
        let positions: Vec<u32> = (start..start + count as u64)
            .map(|p| u32::try_from(p).map_err(|_| ClientError::Other(format!("a {what} position past 2^32"))))
            .collect::<Result<_, _>>()?;
        let mut out = Vec::with_capacity(positions.len());
        for chunk in positions.chunks(KEYS_PER_REQUEST) {
            let keys: Vec<_> = chunk
                .iter()
                .map(|&p| Ok((variant(name, ScVal::U32(p))?, ContractDataDurability::Persistent)))
                .collect::<Result<_, ClientError>>()?;
            let found = self.read_many(&keys).await?;
            for (key, &position) in keys.iter().zip(chunk) {
                let val = found
                    .get(&ident(&key.0))
                    .ok_or_else(|| ClientError::Other(format!("the RPC returned no {what} at position {position}")))?;
                out.push(scval_to_bytes32(val)?);
            }
        }
        Ok(out)
    }

    /// Whether the contract would accept a proof against `root` now. Asked
    /// of the contract by simulation, since the answer depends on whether a
    /// temporary entry is still alive.
    pub async fn root_is_known(&self, root: &[u8; 32]) -> Result<bool, ClientError> {
        let val = self
            .tx
            .simulate_invoke_ro(&self.contract_id, "is_known_root", vec![bytes32_to_scval(*root)])
            .await?
            .ok_or_else(|| missing("is_known_root result"))?;
        scval_to_bool(&val)
    }

    // ── Calls ──

    /// Deposits one denomination from the source account for `commitment`.
    /// Returns the note's position.
    pub async fn deposit(&mut self, commitment: &[u8; 32]) -> Result<(u32, InvokeResult), ClientError> {
        let from = address_to_scval(self.tx.source_address())?;
        let done = self.tx.invoke(&self.contract_id, "deposit", vec![from, bytes32_to_scval(*commitment)]).await?;
        Ok((position_of(&done)?, done))
    }

    /// Spends a note to a successor commitment. Returns its position.
    pub async fn pay(
        &mut self,
        root: &[u8; 32],
        nullifier: &[u8; 32],
        successor: &[u8; 32],
        proof: &[u8],
    ) -> Result<(u32, InvokeResult), ClientError> {
        let args = vec![
            bytes32_to_scval(*root),
            bytes32_to_scval(*nullifier),
            bytes32_to_scval(*successor),
            bytes_to_scval(proof),
        ];
        let done = self.tx.invoke(&self.contract_id, "pay", args).await?;
        Ok((position_of(&done)?, done))
    }

    /// Spends a note and pays its value out: `fee` to `fee_to`, the rest to
    /// `recipient`. Both are Stellar addresses, `G...` or `C...`.
    pub async fn redeem(
        &mut self,
        root: &[u8; 32],
        nullifier: &[u8; 32],
        recipient: &str,
        fee: i128,
        fee_to: &str,
        proof: &[u8],
    ) -> Result<InvokeResult, ClientError> {
        let args = vec![
            bytes32_to_scval(*root),
            bytes32_to_scval(*nullifier),
            address_to_scval(recipient)?,
            i128_to_scval(fee),
            address_to_scval(fee_to)?,
            bytes_to_scval(proof),
        ];
        self.tx.invoke(&self.contract_id, "redeem", args).await
    }

    /// Runs [`Self::pay`] against the live ledger without sending it: the
    /// proof is verified and every rule checked, and nothing moves. A
    /// relayer calls this before paying to submit.
    pub async fn check_pay(
        &mut self,
        root: &[u8; 32],
        nullifier: &[u8; 32],
        successor: &[u8; 32],
        proof: &[u8],
    ) -> Result<(), ClientError> {
        let args = vec![
            bytes32_to_scval(*root),
            bytes32_to_scval(*nullifier),
            bytes32_to_scval(*successor),
            bytes_to_scval(proof),
        ];
        self.tx.simulate_invoke(&self.contract_id, "pay", args).await.map(|_| ())
    }

    /// Runs [`Self::redeem`] against the live ledger without sending it.
    pub async fn check_redeem(
        &mut self,
        root: &[u8; 32],
        nullifier: &[u8; 32],
        recipient: &str,
        fee: i128,
        fee_to: &str,
        proof: &[u8],
    ) -> Result<(), ClientError> {
        let args = vec![
            bytes32_to_scval(*root),
            bytes32_to_scval(*nullifier),
            address_to_scval(recipient)?,
            i128_to_scval(fee),
            address_to_scval(fee_to)?,
            bytes_to_scval(proof),
        ];
        self.tx.simulate_invoke(&self.contract_id, "redeem", args).await.map(|_| ())
    }

    // ── Internal ──

    fn scaddress(&self) -> Result<ScAddress, ClientError> {
        Ok(ScAddress::Contract(ContractId(Hash(self.contract_bytes()?))))
    }

    /// Reads several of this contract's entries. Keys with no entry are
    /// absent from the result. Each entry returned must belong to this
    /// contract and be one of the keys asked for, at its durability.
    async fn read_many(
        &self,
        keys: &[(ScVal, ContractDataDurability)],
    ) -> Result<HashMap<String, ScVal>, ClientError> {
        let contract = self.scaddress()?;
        let b64: Vec<String> = keys
            .iter()
            .map(|(key, durability)| {
                LedgerKey::ContractData(LedgerKeyContractData {
                    contract: contract.clone(),
                    key: key.clone(),
                    durability: *durability,
                })
                .to_xdr(Limits::none())
                .map(|bytes| base64::engine::general_purpose::STANDARD.encode(bytes))
                .map_err(|e| ClientError::XdrEncode(e.to_string()))
            })
            .collect::<Result<_, _>>()?;
        let mut out = HashMap::new();
        for entry in self.tx.rpc().get_ledger_entries(&b64).await? {
            let xdr = entry
                .get("xdr")
                .and_then(|x| x.as_str())
                .ok_or_else(|| ClientError::XdrDecode("ledger entry missing `xdr`".into()))?;
            let raw = base64::engine::general_purpose::STANDARD
                .decode(xdr)
                .map_err(|e| ClientError::XdrDecode(e.to_string()))?;
            let LedgerEntryData::ContractData(cd) = LedgerEntryData::from_xdr(raw.as_slice(), Limits::none())
                .map_err(|e| ClientError::XdrDecode(e.to_string()))?
            else {
                return Err(ClientError::XdrDecode("expected a contract data entry".into()));
            };
            if cd.contract != contract {
                return Err(ClientError::WrongLedgerEntry(format!(
                    "entry belongs to {:?}, not to the contract at {}",
                    cd.contract, self.contract_id
                )));
            }
            if !keys.iter().any(|(k, d)| k == &cd.key && *d == cd.durability) {
                return Err(ClientError::WrongLedgerEntry(format!("entry is keyed {:?}, which was not asked for", cd.key)));
            }
            out.insert(ident(&cd.key), cd.val);
        }
        Ok(out)
    }
}

fn ident(key: &ScVal) -> String {
    format!("{key:?}")
}

fn missing(what: &str) -> ClientError {
    ClientError::XdrDecode(format!("the contract's instance has no {what}"))
}

/// A storage key that is an enum variant with one value: a two-element vec
/// of the variant's name and the value.
fn variant(name: &str, value: ScVal) -> Result<ScVal, ClientError> {
    let symbol = ScVal::Symbol(ScSymbol(name.try_into().map_err(|_| ClientError::XdrEncode("symbol".into()))?));
    Ok(ScVal::Vec(Some(ScVec(vec![symbol, value].try_into().map_err(|_| ClientError::XdrEncode("vec".into()))?))))
}

fn position_of(done: &InvokeResult) -> Result<u32, ClientError> {
    scval_to_u32(done.return_value.as_ref().ok_or_else(|| ClientError::Other("the call returned no position".into()))?)
}

#[cfg(feature = "wallet")]
pub use chain::HttpMirror;

#[cfg(feature = "wallet")]
mod chain {
    use super::PrivateClient;
    use kenter_wallet::private_tree::{PrivateChain, TreeState};
    use kenter_wallet::{Result, WalletError};

    fn err(e: crate::ClientError) -> WalletError {
        WalletError::Chain(e.to_string())
    }

    /// The contract named in each call must be the one this client is for.
    impl PrivateChain for PrivateClient {
        async fn tree_state(&self, contract: &str) -> Result<TreeState> {
            self.same(contract)?;
            let s = self.state().await.map_err(err)?;
            Ok(TreeState {
                root: s.root,
                count: s.count,
                spent: s.spent,
                spent_digest: s.spent_digest,
                depth: s.depth,
                asset: s.asset,
                denomination: s.denomination,
                verifier: s.verifier,
            })
        }

        async fn leaves(&self, contract: &str, start: u64, count: u32) -> Result<Vec<[u8; 32]>> {
            self.same(contract)?;
            PrivateClient::leaves(self, start, count).await.map_err(err)
        }

        async fn root_is_known(&self, contract: &str, root: &[u8; 32]) -> Result<bool> {
            self.same(contract)?;
            PrivateClient::root_is_known(self, root).await.map_err(err)
        }

        async fn nullifiers(&self, contract: &str, start: u64, count: u32) -> Result<Vec<[u8; 32]>> {
            self.same(contract)?;
            PrivateClient::nullifiers(self, start, count).await.map_err(err)
        }
    }

    /// A mirror of private contracts' leaves and spent nullifiers, read
    /// over http (`kenter_wallet::private_mirror`). Experimental.
    ///
    /// What it serves is checked against the ledger by the sync, so the
    /// mirror need not be trusted. It is reached over https unless it runs
    /// on this computer, as a relayer is: over plain http anyone on the
    /// path could see which contract the wallet follows. A redirect is not
    /// followed: it could lead off https.
    pub struct HttpMirror {
        base: String,
        http: reqwest::Client,
    }

    impl HttpMirror {
        /// `base` is the address the chunk folders are under.
        pub fn new(base: &str) -> std::result::Result<Self, String> {
            let base = base.trim().trim_end_matches('/');
            crate::relayer::accept_url(base).map_err(|e| e.replace("a relayer", "a mirror"))?;
            let http = reqwest::Client::builder()
                .timeout(std::time::Duration::from_secs(30))
                .redirect(reqwest::redirect::Policy::none())
                .build()
                .map_err(|e| e.to_string())?;
            Ok(HttpMirror { base: base.to_string(), http })
        }
    }

    impl kenter_wallet::private_mirror::ChunkSource for HttpMirror {
        async fn chunk(&self, contract: &str, kind: kenter_wallet::private_mirror::Kind, index: u64) -> Option<Vec<u8>> {
            use kenter_wallet::private_mirror::{chunk_path, CHUNK};
            let url = format!("{}/{}", self.base, chunk_path(contract, kind, index));
            let mut answer = self.http.get(url).send().await.ok()?;
            if !answer.status().is_success() {
                return None;
            }
            // More than a chunk holds is not a chunk; do not read it in.
            if answer.content_length().is_some_and(|n| n > CHUNK * 32) {
                return None;
            }
            // Read in pieces, so a body with no stated length stops here too.
            let mut bytes = Vec::new();
            while let Some(piece) = answer.chunk().await.ok()? {
                if (bytes.len() + piece.len()) as u64 > CHUNK * 32 {
                    return None;
                }
                bytes.extend_from_slice(&piece);
            }
            Some(bytes)
        }
    }

    impl PrivateClient {
        fn same(&self, contract: &str) -> Result<()> {
            if contract == self.contract_id {
                Ok(())
            } else {
                Err(WalletError::Chain(format!("this client reads {}, not {contract}", self.contract_id)))
            }
        }
    }
}

#[cfg(feature = "wallet")]
mod send {
    use super::PrivateClient;
    use kenter_note::Address;
    use kenter_wallet::private_notes::PrivateSend;
    use kenter_wallet::{Result, WalletError};

    fn err(e: crate::ClientError) -> WalletError {
        WalletError::Chain(e.to_string())
    }

    fn strkey(a: &Address) -> String {
        match a {
            Address::Account(k) => stellar_strkey::ed25519::PublicKey(*k).to_string().to_string(),
            Address::Contract(h) => stellar_strkey::Contract(*h).to_string().to_string(),
        }
    }

    /// Sent from the client's source account, which pays the fees and, for
    /// a deposit, the denomination.
    impl PrivateSend for PrivateClient {
        fn validity_seconds(&self) -> u64 {
            crate::TxBuilder::VALIDITY_SECONDS
        }

        async fn deposit(&mut self, commitment: &[u8; 32]) -> Result<u64> {
            PrivateClient::deposit(self, commitment).await.map(|(p, _)| p as u64).map_err(err)
        }

        async fn pay(
            &mut self,
            root: &[u8; 32],
            nullifier: &[u8; 32],
            successor: &[u8; 32],
            proof: &[u8],
        ) -> Result<u64> {
            PrivateClient::pay(self, root, nullifier, successor, proof).await.map(|(p, _)| p as u64).map_err(err)
        }

        async fn redeem(
            &mut self,
            root: &[u8; 32],
            nullifier: &[u8; 32],
            recipient: &Address,
            fee: i128,
            fee_to: &Address,
            proof: &[u8],
        ) -> Result<()> {
            PrivateClient::redeem(self, root, nullifier, &strkey(recipient), fee, &strkey(fee_to), proof)
                .await
                .map(|_| ())
                .map_err(err)
        }
    }
}
