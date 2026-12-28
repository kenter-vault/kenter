//! Kenter private mode.
//!
//! An escrow for one asset at one fixed denomination. A note is a 32-byte
//! commitment in a Merkle tree. It is spent with a proof that the spender
//! owns some note in the tree, without showing which one:
//!
//! - `deposit` takes one denomination and inserts a commitment.
//! - `pay` spends a note and inserts a successor commitment for someone else.
//! - `redeem` spends a note and pays the asset out.
//!
//! There is no admin and no upgrade. Everything is fixed by the constructor.
//! The constructor cannot check that `depth` is the depth the verifier's
//! circuit was built at, or that the asset moves exactly the amount asked
//! (no fee on transfer, no rebasing). Both are the deployer's to get right,
//! and a wrong depth takes deposits that can never be spent.
//! The proof is checked by a separate verifier contract whose key is fixed
//! when that contract is deployed.
//!
//! Rent. The contract extends nothing's life. Leaves, commitments and
//! nullifiers are persistent entries written with the network's minimum
//! life. One that runs out of rent is archived, never deleted: a spent
//! nullifier cannot come back as unspent, and an archived leaf or list
//! entry can still be read from the ledger by its key. The contract's own instance and code,
//! and the verifier's, must be kept alive from outside. Anyone can extend
//! or restore them. Doing it here would put the bill, which is large for
//! the code, on whichever user happened to call next.
//!
//! TESTNET ONLY as it stands: the verifier release it is deployed with (the
//! zero-knowledge flavour of ultrahonk_soroban_verifier 0.2.0-beta.1) has
//! had no external security review.
#![no_std]

pub mod note;
pub mod zeros;

use soroban_sdk::{
    contract, contracterror, contractevent, contractimpl, contracttype, symbol_short, token,
    Address, Bytes, BytesN, Env, IntoVal, InvokeError, Symbol, Val, Vec, U256,
};

/// How long a root stays usable after a later insert replaces it, in
/// ledgers: about a day. A proof made against it still verifies in that
/// time, however many inserts land in between. The current root is always
/// usable.
///
/// The window is in time, not a count of roots: a count can be pushed past
/// by anyone who lands that many inserts, which would make a waiting spend
/// fail. Accepting an old root is safe. The tree only grows, an old root
/// covers the notes that existed then, and the nullifier is what stops a
/// note being spent twice.
pub const ROOT_LIFE: u32 = DAY_IN_LEDGERS;

/// Deepest tree the contract supports. Positions are 32-bit.
pub const MAX_DEPTH: u32 = 32;

/// `leaves` and `nullifiers` return at most this many per call.
pub const MAX_LEAVES_PER_READ: u32 = 64;

const DAY_IN_LEDGERS: u32 = 17_280;

/// Bytes of the pairing-point object at the start of every proof: 8 words.
const PAIRING_OBJECT_BYTES: u32 = 256;

/// How much life a bump asks for.
const TTL_EXTEND: u32 = 120 * DAY_IN_LEDGERS;

/// How little life an entry may have before an ordinary call tops it up.
const TTL_THRESHOLD: u32 = 30 * DAY_IN_LEDGERS;

/// `bump_leaves` and `bump_nullifiers` extend at most this many per call.
///
/// Each entry is its own ledger key in the transaction's footprint, so the
/// ceiling is the transaction's, not this contract's. Kept at the read
/// ceiling so a keeper can walk the tree with the same stride it syncs at.
pub const MAX_BUMPS_PER_CALL: u32 = MAX_LEAVES_PER_READ;

/// The extension to request: what we want, or the network's ceiling,
/// whichever is lower.
///
/// `extend_ttl` is defined against the live `max_entry_ttl`, so a constant
/// written above it is at best clamped and at worst a comment that lies
/// about how long an entry survives.
fn extend_to(env: &Env) -> u32 {
    let max = env.storage().max_ttl();
    if TTL_EXTEND < max {
        TTL_EXTEND
    } else {
        max
    }
}

/// The threshold an ordinary call bumps at, never above the extension it
/// could reach.
fn threshold(env: &Env) -> u32 {
    let to = extend_to(env);
    if TTL_THRESHOLD < to {
        TTL_THRESHOLD
    } else {
        to
    }
}

/// Extend the instance, which carries the contract's code entry with it.
///
/// Every value the contract keeps for itself -- the config, the count, the
/// frontier, the root, the spend count and its digest -- is in the instance,
/// so this one call covers all of them.
fn bump_instance(env: &Env, min_remaining: u32) {
    env.storage()
        .instance()
        .extend_ttl(min_remaining, extend_to(env));
}

/// Extend one persistent entry. The key must exist -- `extend_ttl` panics
/// otherwise -- so every call site follows a write, or a read that found
/// something.
fn bump_persistent(env: &Env, key: &Key, min_remaining: u32) {
    env.storage()
        .persistent()
        .extend_ttl(key, min_remaining, extend_to(env));
}

#[contracterror]
#[repr(u32)]
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub enum Error {
    /// A constructor argument is out of range.
    BadConfig = 1,
    /// A root, nullifier or commitment is not a field value below the modulus.
    NotCanonical = 2,
    /// The commitment is zero, which is the value of an empty position.
    ZeroCommitment = 3,
    /// This commitment is already in the tree.
    DuplicateCommitment = 4,
    /// Every position has been used. Redeeming still works.
    TreeFull = 5,
    /// The root is neither the current root nor one replaced within the
    /// last `ROOT_LIFE` ledgers.
    UnknownRoot = 6,
    /// The note has already been spent.
    NullifierUsed = 7,
    /// The proof does not verify for these arguments.
    BadProof = 8,
    /// The fee is negative or more than the denomination.
    BadFee = 9,
    /// The recipient or fee recipient is this contract or the asset's own
    /// contract, where the payment would be lost, or is an address of a kind
    /// that cannot be bound into a proof.
    BadAddress = 10,
}

#[contracttype]
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Config {
    /// The verifier contract. Its key fixes the circuit, and so the depth.
    pub verifier: Address,
    pub asset: Address,
    /// Value of every note, in the asset's smallest unit.
    pub denomination: i128,
    /// Tree depth. Must be the depth the verifier's circuit was built at.
    pub depth: u32,
}

#[contracttype]
#[derive(Clone)]
enum Key {
    /// Position -> commitment. What a wallet downloads to rebuild the tree.
    Leaf(u32),
    /// Commitment -> present. Refuses a second note with the same commitment.
    Commit(BytesN<32>),
    /// Nullifier -> spent. What a spend checks.
    Null(BytesN<32>),
    /// Order of spending -> nullifier. The same nullifiers as a list, so a
    /// wallet can download them all and look for its own, and never has to
    /// ask about one by name.
    Spent(u32),
    /// A root that an insert has replaced. A temporary entry: the network
    /// drops it by itself `ROOT_LIFE` ledgers after it is written.
    Root(BytesN<32>),
}

const CONFIG: Symbol = symbol_short!("config");
/// Number of positions used. u64, since a depth-32 tree holds 2^32.
const COUNT: Symbol = symbol_short!("count");
/// Per level, the left node waiting for its right sibling.
const FRONTIER: Symbol = symbol_short!("frontier");
/// The current root.
const ROOT: Symbol = symbol_short!("root");
/// Number of notes spent. Never more than `COUNT`, so it fits the 32-bit
/// index of `Key::Spent` while one is still to be written.
const SPENT: Symbol = symbol_short!("spent");
/// A running SHA-256 over the list of nullifiers: starts at 32 zero bytes,
/// and each spend sets it to `sha256(previous ‖ nullifier)`. Kept beside the
/// count, so a wallet that downloads the list can check it was given the
/// list the contract wrote, as it checks its leaves against the root.
const SPENT_DIGEST: Symbol = symbol_short!("spentdig");

#[contractevent(topics = ["deposit"], data_format = "map")]
pub struct Deposited {
    #[topic]
    pub position: u32,
    pub commitment: BytesN<32>,
}

#[contractevent(topics = ["pay"], data_format = "map")]
pub struct Paid {
    #[topic]
    pub position: u32,
    pub commitment: BytesN<32>,
    pub nullifier: BytesN<32>,
}

#[contractevent(topics = ["redeem"], data_format = "map")]
pub struct Redeemed {
    pub nullifier: BytesN<32>,
    pub recipient: Address,
    pub fee: i128,
    pub fee_to: Address,
}

#[contract]
pub struct KenterPrivate;

#[contractimpl]
impl KenterPrivate {
    pub fn __constructor(
        env: Env,
        verifier: Address,
        asset: Address,
        denomination: i128,
        depth: u32,
    ) -> Result<(), Error> {
        if denomination <= 0 || depth == 0 || depth > MAX_DEPTH {
            return Err(Error::BadConfig);
        }
        let mut frontier: Vec<U256> = Vec::new(&env);
        for _ in 0..depth {
            frontier.push_back(U256::from_u32(&env, 0));
        }
        let s = env.storage().instance();
        s.set(&CONFIG, &Config { verifier, asset, denomination, depth });
        s.set(&COUNT, &0u64);
        s.set(&SPENT, &0u64);
        s.set(&SPENT_DIGEST, &BytesN::from_array(&env, &[0u8; 32]));
        s.set(&FRONTIER, &frontier);
        s.set(&ROOT, &zeros::zero(&env, depth));
        Ok(())
    }

    /// Takes one denomination from `from` and inserts `commitment`. Returns
    /// the note's position in the tree.
    pub fn deposit(env: Env, from: Address, commitment: BytesN<32>) -> Result<u32, Error> {
        from.require_auth();
        let cfg = config(&env);
        let c = leaf_value(&env, &commitment)?;
        let position = insert(&env, &cfg, &commitment, &c)?;
        token::Client::new(&env, &cfg.asset).transfer(
            &from,
            &env.current_contract_address(),
            &cfg.denomination,
        );
        Deposited { position, commitment }.publish(&env);
        Ok(position)
    }

    /// Spends the note with this nullifier and inserts `successor` in its
    /// place. Needs no signature: the proof is the authority. Returns the
    /// successor's position.
    pub fn pay(
        env: Env,
        root: BytesN<32>,
        nullifier: BytesN<32>,
        successor: BytesN<32>,
        proof: Bytes,
    ) -> Result<u32, Error> {
        let cfg = config(&env);
        let s = leaf_value(&env, &successor)?;
        let context = note::context_pay(&env, &env.current_contract_address(), &s)
            .ok_or(Error::BadAddress)?;
        spend(&env, &cfg, &root, &nullifier, &context, proof)?;
        let position = insert(&env, &cfg, &successor, &s)?;
        Paid { position, commitment: successor, nullifier }.publish(&env);
        Ok(position)
    }

    /// Spends the note with this nullifier and pays one denomination out:
    /// `fee` to `fee_to` and the rest to `recipient`. Inserts nothing, so it
    /// works on a full tree.
    pub fn redeem(
        env: Env,
        root: BytesN<32>,
        nullifier: BytesN<32>,
        recipient: Address,
        fee: i128,
        fee_to: Address,
        proof: Bytes,
    ) -> Result<(), Error> {
        let cfg = config(&env);
        if fee < 0 || fee > cfg.denomination {
            return Err(Error::BadFee);
        }
        let me = env.current_contract_address();
        // Paid to this contract or to the asset's contract, the value could
        // never be moved again.
        for to in [&recipient, &fee_to] {
            if *to == me || *to == cfg.asset {
                return Err(Error::BadAddress);
            }
        }
        let context = note::context_redeem(&env, &me, &recipient, fee, &fee_to)
            .ok_or(Error::BadAddress)?;
        spend(&env, &cfg, &root, &nullifier, &context, proof)?;
        let asset = token::Client::new(&env, &cfg.asset);
        if fee < cfg.denomination {
            asset.transfer(&me, &recipient, &(cfg.denomination - fee));
        }
        if fee > 0 {
            asset.transfer(&me, &fee_to, &fee);
        }
        Redeemed { nullifier, recipient, fee, fee_to }.publish(&env);
        Ok(())
    }

    pub fn config(env: Env) -> Config {
        config(&env)
    }

    /// The current root.
    pub fn root(env: Env) -> BytesN<32> {
        note::bytes(&env, &root(&env))
    }

    /// Whether a proof against this root would be accepted now.
    pub fn is_known_root(env: Env, root: BytesN<32>) -> bool {
        match note::field(&env, &root) {
            Some(r) => is_known_root(&env, &root, &r),
            None => false,
        }
    }

    /// Positions used so far, by deposits and payments together.
    pub fn leaf_count(env: Env) -> u64 {
        count(&env)
    }

    /// Up to `limit` commitments starting at position `start`, in order.
    pub fn leaves(env: Env, start: u32, limit: u32) -> Vec<BytesN<32>> {
        let end = (start as u64 + limit.min(MAX_LEAVES_PER_READ) as u64).min(count(&env));
        let mut out = Vec::new(&env);
        let mut i = start as u64;
        while i < end {
            let leaf: BytesN<32> =
                env.storage().persistent().get(&Key::Leaf(i as u32)).unwrap();
            out.push_back(leaf);
            i += 1;
        }
        out
    }

    /// Whether this nullifier has been used. Asking shows whoever answers
    /// which nullifier the asker cares about; `nullifiers` does not.
    pub fn is_spent(env: Env, nullifier: BytesN<32>) -> bool {
        env.storage().persistent().has(&Key::Null(nullifier))
    }

    /// Notes spent so far, by payments and redemptions together.
    pub fn spent_count(env: Env) -> u64 {
        spent(&env)
    }

    /// The running SHA-256 over the nullifier list (see `SPENT_DIGEST`).
    pub fn spent_digest(env: Env) -> BytesN<32> {
        env.storage().instance().get(&SPENT_DIGEST).unwrap()
    }

    /// Up to `limit` nullifiers starting at the `start`-th spent, in the
    /// order they were spent.
    pub fn nullifiers(env: Env, start: u32, limit: u32) -> Vec<BytesN<32>> {
        let end = (start as u64 + limit.min(MAX_LEAVES_PER_READ) as u64).min(spent(&env));
        let mut out = Vec::new(&env);
        let mut i = start as u64;
        while i < end {
            let n: BytesN<32> = env.storage().persistent().get(&Key::Spent(i as u32)).unwrap();
            out.push_back(n);
            i += 1;
        }
        out
    }

    // ── Rent, paid from outside ──

    /// Pay this contract's own storage rent without doing anything else.
    ///
    /// Takes no auth and names no caller. Topping up rent cannot harm
    /// anyone -- the caller spends their own fee to extend an entry nobody
    /// else is charged for -- and gating it behind a privileged key would
    /// mean a dormant pool could only be rescued by whoever still held
    /// that key. This contract has no admin, so there would be no such
    /// key to hold.
    ///
    /// The internal bumps are lazy on purpose: they top an entry up only
    /// once it is within [`TTL_THRESHOLD`] of archival, so an ordinary
    /// depositor or spender almost never pays rent. The cost of that is a
    /// lottery -- when the threshold is finally crossed, the whole top-up
    /// lands on whichever transaction is next through the door, and the
    /// instance bump carries the code entry, the largest entry here. A
    /// keeper calling this tops the entries back up whatever their
    /// remaining life, so the cost tracks how often it is called and the
    /// lazy threshold is never reached.
    ///
    /// **This covers the pool, not the verifier.** A contract cannot
    /// extend another contract's entries, and a spend against a verifier
    /// whose code has been archived fails. The verifier's instance and
    /// code are extended from outside, by whoever runs the keeper.
    ///
    /// Returns the ledger the instance now lives until.
    pub fn bump(env: Env) -> u32 {
        bump_instance(&env, extend_to(&env));
        env.ledger().sequence().saturating_add(extend_to(&env))
    }

    /// Pay the rent on the tree's leaves, for positions `start` onwards.
    ///
    /// A leaf is written once and never touched again, so a pool left
    /// alone for longer than [`TTL_EXTEND`] has its oldest leaves archived
    /// while nobody does anything wrong. That breaks syncing rather than
    /// spending: a wallet rebuilds the root over every leaf, so one
    /// archived leaf stops every wallet from proving anything, not just
    /// the holder of that note.
    ///
    /// Both entries a deposit writes are extended: the leaf a wallet
    /// downloads, and the record that refuses a second note with the same
    /// commitment.
    ///
    /// The instance is topped up too, but only if it is already within
    /// [`TTL_THRESHOLD`] of archival: that saves a keeper who walks the
    /// leaves and forgets [`Self::bump`] from losing the contract under
    /// its own tree. It can only ever charge someone who called in to pay
    /// rent, never a depositor.
    ///
    /// Returns how many positions were extended, so a keeper can walk the
    /// tree without reading `leaf_count` itself.
    pub fn bump_leaves(env: Env, start: u32, limit: u32) -> u32 {
        bump_instance(&env, threshold(&env));
        let end = (start as u64 + limit.min(MAX_BUMPS_PER_CALL) as u64).min(count(&env));
        let mut i = start as u64;
        while i < end {
            let leaf = Key::Leaf(i as u32);
            let commitment: BytesN<32> = env.storage().persistent().get(&leaf).unwrap();
            bump_persistent(&env, &leaf, extend_to(&env));
            bump_persistent(&env, &Key::Commit(commitment), extend_to(&env));
            i += 1;
        }
        (end.saturating_sub(start as u64)) as u32
    }

    /// Pay the rent on the list of spent notes, from `start` onwards.
    ///
    /// Both entries a spend writes are extended: the one a spend checks to
    /// refuse a second spend of the same note, and its place in the list a
    /// wallet downloads.
    ///
    /// Returns how many were extended.
    pub fn bump_nullifiers(env: Env, start: u32, limit: u32) -> u32 {
        bump_instance(&env, threshold(&env));
        let end = (start as u64 + limit.min(MAX_BUMPS_PER_CALL) as u64).min(spent(&env));
        let mut i = start as u64;
        while i < end {
            let place = Key::Spent(i as u32);
            let nullifier: BytesN<32> = env.storage().persistent().get(&place).unwrap();
            bump_persistent(&env, &place, extend_to(&env));
            bump_persistent(&env, &Key::Null(nullifier), extend_to(&env));
            i += 1;
        }
        (end.saturating_sub(start as u64)) as u32
    }
}

fn config(env: &Env) -> Config {
    env.storage().instance().get(&CONFIG).unwrap()
}

fn count(env: &Env) -> u64 {
    env.storage().instance().get(&COUNT).unwrap()
}

fn spent(env: &Env) -> u64 {
    env.storage().instance().get(&SPENT).unwrap()
}

fn root(env: &Env) -> U256 {
    env.storage().instance().get(&ROOT).unwrap()
}

/// `bytes` and `value` are the same root, already checked to be canonical.
///
/// The temporary entry is read even when the root is the current one. A
/// transaction names the entries it will read before it is sent. If the
/// read were skipped for the current root, a spend prepared against it would
/// not name the entry, and one insert landing first would make the spend
/// fail for reading an entry it had not named.
fn is_known_root(env: &Env, bytes: &BytesN<32>, value: &U256) -> bool {
    let replaced_recently = env.storage().temporary().has(&Key::Root(bytes.clone()));
    replaced_recently || *value == root(env)
}

/// A commitment as a field value: canonical and not the empty-leaf value.
fn leaf_value(env: &Env, commitment: &BytesN<32>) -> Result<U256, Error> {
    let c = note::field(env, commitment).ok_or(Error::NotCanonical)?;
    if c == U256::from_u32(env, 0) {
        return Err(Error::ZeroCommitment);
    }
    Ok(c)
}

/// Checks a spend and records its nullifier. The caller has computed
/// `context` from the call's own arguments.
fn spend(
    env: &Env,
    cfg: &Config,
    root: &BytesN<32>,
    nullifier: &BytesN<32>,
    context: &U256,
    proof: Bytes,
) -> Result<(), Error> {
    let r = note::field(env, root).ok_or(Error::NotCanonical)?;
    note::field(env, nullifier).ok_or(Error::NotCanonical)?;
    if !is_known_root(env, root, &r) {
        return Err(Error::UnknownRoot);
    }
    let key = Key::Null(nullifier.clone());
    let store = env.storage().persistent();
    if store.has(&key) {
        return Err(Error::NullifierUsed);
    }

    // A proof begins with the 8 words of its pairing-point object. The
    // circuit is not recursive, so the prover always leaves them zero (the
    // default object), and the circuit fixes them to zero. A proof that sets
    // them would only send the verifier down its path for folding in another
    // proof's pairing claim, which this contract has no use for, so it is
    // refused before the verifier is called.
    let default_object = Bytes::from_array(env, &[0u8; PAIRING_OBJECT_BYTES as usize]);
    if proof.len() < PAIRING_OBJECT_BYTES || proof.slice(..PAIRING_OBJECT_BYTES) != default_object {
        return Err(Error::BadProof);
    }

    // The circuit's public values, in its order: root, nullifier, context.
    let mut publics = Bytes::from_array(env, &root.to_array());
    publics.append(&Bytes::from_array(env, &nullifier.to_array()));
    publics.append(&context.to_be_bytes());
    let mut args: Vec<Val> = Vec::new(env);
    args.push_back(publics.into_val(env));
    args.push_back(proof.into_val(env));
    let verified = env.try_invoke_contract::<(), InvokeError>(
        &cfg.verifier,
        &Symbol::new(env, "verify_proof"),
        args,
    );
    if !matches!(verified, Ok(Ok(()))) {
        return Err(Error::BadProof);
    }

    store.set(&key, &());
    let order = spent(env);
    let place = Key::Spent(order as u32);
    store.set(&place, nullifier);

    // As in `insert`, and the instance is left alone here for the same
    // reason: a spender must not be the one who pays to extend the code.
    bump_persistent(env, &key, extend_to(env));
    bump_persistent(env, &place, extend_to(env));

    let inst = env.storage().instance();
    let previous: BytesN<32> = inst.get(&SPENT_DIGEST).unwrap();
    let mut chained = Bytes::from_array(env, &previous.to_array());
    chained.append(&Bytes::from_array(env, &nullifier.to_array()));
    let digest: BytesN<32> = env.crypto().sha256(&chained).into();
    inst.set(&SPENT, &(order + 1));
    inst.set(&SPENT_DIGEST, &digest);
    Ok(())
}

/// Adds a commitment at the next position and records the new root.
fn insert(env: &Env, cfg: &Config, commitment: &BytesN<32>, c: &U256) -> Result<u32, Error> {
    let store = env.storage().persistent();
    let seen = Key::Commit(commitment.clone());
    if store.has(&seen) {
        return Err(Error::DuplicateCommitment);
    }
    let used = count(env);
    if used >= 1u64 << cfg.depth {
        return Err(Error::TreeFull);
    }
    let position = used as u32;

    let inst = env.storage().instance();
    let mut frontier: Vec<U256> = inst.get(&FRONTIER).unwrap();
    let mut node = c.clone();
    let mut index = position;
    for level in 0..cfg.depth {
        if index & 1 == 0 {
            frontier.set(level, node.clone());
            node = note::hash2(env, &node, &zeros::zero(env, level));
        } else {
            node = note::hash2(env, &frontier.get_unchecked(level), &node);
        }
        index >>= 1;
    }

    // The root this insert replaces stays usable for ROOT_LIFE ledgers.
    let replaced = Key::Root(note::bytes(env, &root(env)));
    let temp = env.storage().temporary();
    temp.set(&replaced, &());
    temp.extend_ttl(&replaced, ROOT_LIFE, ROOT_LIFE);
    inst.set(&FRONTIER, &frontier);
    inst.set(&ROOT, &node);
    inst.set(&COUNT, &(used + 1));

    let leaf = Key::Leaf(position);
    store.set(&leaf, commitment);
    store.set(&seen, &());

    // Both entries are taken to the ceiling as they are written, so a leaf
    // never has less life than the network's minimum for a new entry. On a
    // network whose minimum already equals that ceiling this costs nothing.
    //
    // The instance is deliberately *not* bumped here. It carries the code
    // entry, and extending 26 KB of code measured 106.8 XLM on testnet: a
    // lazy threshold would drop that whole lump on whichever depositor
    // happened to cross it. Rent on the instance is a keeper's job
    // ([`KenterPrivate::bump`]), never a depositor's surprise.
    bump_persistent(env, &leaf, extend_to(env));
    bump_persistent(env, &seen, extend_to(env));
    Ok(position)
}
