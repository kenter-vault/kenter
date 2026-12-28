//! The private contract, tested two ways.
//!
//! `real`: against the real UltraHonk verifier in its zero-knowledge flavour,
//! replaying proofs made by the Noir circuit for one fixed scenario
//! (`scripts/make-fixtures.sh`). These show that what the contract binds into a proof is what the circuit proves.
//!
//! `logic`: against a verifier that accepts anything, for the rules that do
//! not depend on a proof: the tree, the root window, a full tree, fees.

use kenter_private::{
    note, Config, Error, KenterPrivate, KenterPrivateClient, MAX_BUMPS_PER_CALL, ROOT_LIFE,
};
use soroban_sdk::{
    contract, contractimpl, contracttype,
    testutils::{storage::Instance as _, storage::Persistent as _, Address as _, Ledger},
    token, Address, Bytes, BytesN, Env, U256,
};
use std::{collections::HashMap, fs};

const DENOMINATION: i128 = 1_000_000;

fn fixture(name: &str) -> Vec<u8> {
    fs::read(format!("{}/tests/fixtures/{name}", env!("CARGO_MANIFEST_DIR"))).unwrap()
}

fn hex32(s: &str) -> [u8; 32] {
    let mut out = [0u8; 32];
    for (i, b) in out.iter_mut().enumerate() {
        *b = u8::from_str_radix(&s[2 * i..2 * i + 2], 16).unwrap();
    }
    out
}

/// A plain token for the tests that pay a fixed account. The Stellar asset
/// contract would want a trustline on that account, which is beside the point
/// of those tests. The other tests use the Stellar asset contract.
#[contract]
struct PlainToken;

#[contractimpl]
impl PlainToken {
    pub fn mint(env: Env, to: Address, amount: i128) {
        let have: i128 = env.storage().persistent().get(&to).unwrap_or(0);
        env.storage().persistent().set(&to, &(have + amount));
    }

    pub fn balance(env: Env, id: Address) -> i128 {
        env.storage().persistent().get(&id).unwrap_or(0)
    }

    pub fn transfer(env: Env, from: Address, to: Address, amount: i128) {
        from.require_auth();
        let have = Self::balance(env.clone(), from.clone());
        assert!(amount >= 0 && have >= amount);
        env.storage().persistent().set(&from, &(have - amount));
        Self::mint(env, to, amount);
    }
}

/// A verifier that accepts every proof.
#[contract]
struct AcceptAll;

#[contractimpl]
impl AcceptAll {
    pub fn verify_proof(_env: Env, _public_inputs: Bytes, _proof: Bytes) {}
}

struct World {
    env: Env,
    client: KenterPrivateClient<'static>,
    asset: token::Client<'static>,
    depositor: Address,
}

fn world(
    verifier: impl FnOnce(&Env) -> Address,
    at: Option<&str>,
    depth: u32,
    plain_token: bool,
) -> World {
    let env = Env::default();
    env.mock_all_auths();
    env.cost_estimate().budget().reset_unlimited();
    let verifier = verifier(&env);
    let asset = if plain_token {
        env.register(PlainToken, ())
    } else {
        env.register_stellar_asset_contract_v2(Address::generate(&env)).address()
    };
    let args = (verifier, asset.clone(), DENOMINATION, depth);
    let id = match at {
        Some(strkey) => env.register_at(&Address::from_str(&env, strkey), KenterPrivate, args),
        None => env.register(KenterPrivate, args),
    };
    let depositor = Address::generate(&env);
    token::StellarAssetClient::new(&env, &asset).mint(&depositor, &(100 * DENOMINATION));
    World {
        client: KenterPrivateClient::new(&env, &id),
        asset: token::Client::new(&env, &asset),
        depositor,
        env,
    }
}

impl World {
    fn b32(&self, v: [u8; 32]) -> BytesN<32> {
        BytesN::from_array(&self.env, &v)
    }

    /// A distinct, valid commitment for each `n`.
    fn commitment(&self, n: u32) -> BytesN<32> {
        let mut v = [0u8; 32];
        v[28..].copy_from_slice(&(n + 1).to_be_bytes());
        self.b32(v)
    }

    fn deposit(&self, n: u32) -> u32 {
        self.client.deposit(&self.depositor, &self.commitment(n))
    }

    fn any_proof(&self) -> Bytes {
        Bytes::from_array(&self.env, &[0u8; 264])
    }
}

// ---------------------------------------------------------------- real proofs

const CONTRACT: &str = "CBFUWS2LJNFUWS2LJNFUWS2LJNFUWS2LJNFUWS2LJNFUWS2LJNFUWMPB";
const RECIPIENT: &str = "GBJFEUSSKJJFEUSSKJJFEUSSKJJFEUSSKJJFEUSSKJJFEUSSKJJFEFTE";
const FEE_TO: &str = "GBDEMRSGIZDEMRSGIZDEMRSGIZDEMRSGIZDEMRSGIZDEMRSGIZDEMGSF";
const FEE: i128 = 1000;

struct Real {
    w: World,
    values: HashMap<String, [u8; 32]>,
}

fn real() -> Real {
    let w = world(
        |env| {
            let vk = Bytes::from_slice(env, &fixture("vk"));
            env.register(rs_soroban_ultrahonk::UltraHonkVerifierContract, (vk, rs_soroban_ultrahonk::Flavour::Zk))
        },
        Some(CONTRACT),
        32,
        true,
    );
    let text = String::from_utf8(fixture("scenario.txt")).unwrap();
    let values = text
        .lines()
        .filter_map(|l| l.split_once(" = "))
        .map(|(k, v)| (k.to_string(), hex32(v.trim())))
        .collect();
    Real { w, values }
}

impl Real {
    fn v(&self, name: &str) -> BytesN<32> {
        self.w.b32(self.values[name])
    }

    fn proof(&self, name: &str) -> Bytes {
        Bytes::from_slice(&self.w.env, &fixture(&format!("{name}.proof")))
    }

    fn recipient(&self) -> Address {
        Address::from_str(&self.w.env, RECIPIENT)
    }

    fn fee_to(&self) -> Address {
        Address::from_str(&self.w.env, FEE_TO)
    }

    fn deposits(&self) {
        let c = &self.w.client;
        assert_eq!(c.deposit(&self.w.depositor, &self.v("commit_a")), 0);
        assert_eq!(c.deposit(&self.w.depositor, &self.v("commit_d")), 1);
    }

    fn pay1(&self) -> u32 {
        self.w.client.pay(
            &self.v("pay1_root"),
            &self.v("pay1_nullifier"),
            &self.v("commit_b"),
            &self.proof("pay1"),
        )
    }

    fn pay2(&self) -> u32 {
        self.w.client.pay(
            &self.v("pay2_root"),
            &self.v("pay2_nullifier"),
            &self.v("commit_c"),
            &self.proof("pay2"),
        )
    }

    fn redeem(&self) {
        self.w.client.redeem(
            &self.v("redeem_root"),
            &self.v("redeem_nullifier"),
            &self.recipient(),
            &FEE,
            &self.fee_to(),
            &self.proof("redeem"),
        )
    }
}

#[test]
fn deposit_pay_pay_redeem() {
    let r = real();
    let c = &r.w.client;
    r.deposits();
    assert_eq!(r.w.asset.balance(&c.address), 2 * DENOMINATION);
    assert_eq!(c.root(), r.v("pay1_root"));

    assert_eq!(r.pay1(), 2);
    assert_eq!(c.root(), r.v("pay2_root"));
    assert!(c.is_spent(&r.v("pay1_nullifier")));
    assert!(!c.is_spent(&r.v("pay2_nullifier")));

    assert_eq!(r.pay2(), 3);
    assert_eq!(c.root(), r.v("final_root"));
    // Paying moves no funds.
    assert_eq!(r.w.asset.balance(&c.address), 2 * DENOMINATION);

    r.redeem();
    assert_eq!(r.w.asset.balance(&r.recipient()), DENOMINATION - FEE);
    assert_eq!(r.w.asset.balance(&r.fee_to()), FEE);
    assert_eq!(r.w.asset.balance(&c.address), DENOMINATION);
    assert!(c.is_spent(&r.v("redeem_nullifier")));

    assert_eq!(c.leaf_count(), 4);
    let leaves = c.leaves(&0, &10);
    let expect = ["commit_a", "commit_d", "commit_b", "commit_c"];
    assert_eq!(leaves.len(), 4);
    for (i, name) in expect.iter().enumerate() {
        assert_eq!(leaves.get(i as u32).unwrap(), r.v(name));
    }
    assert_eq!(c.leaves(&2, &1).get(0).unwrap(), r.v("commit_b"));

    // The nullifiers, in the order they were spent.
    assert_eq!(c.spent_count(), 3);
    let spent = c.nullifiers(&0, &10);
    let expect = ["pay1_nullifier", "pay2_nullifier", "redeem_nullifier"];
    assert_eq!(spent.len(), 3);
    for (i, name) in expect.iter().enumerate() {
        assert_eq!(spent.get(i as u32).unwrap(), r.v(name));
    }
}

#[test]
fn a_spent_note_cannot_be_spent_again() {
    let r = real();
    r.deposits();
    r.pay1();
    let again = r.w.client.try_pay(
        &r.v("pay1_root"),
        &r.v("pay1_nullifier"),
        &r.v("commit_b"),
        &r.proof("pay1"),
    );
    assert_eq!(again, Err(Ok(Error::NullifierUsed)));
}

/// The proof was made a few inserts ago. Its root is no longer the current
/// one but is still inside the window.
#[test]
fn a_proof_against_an_earlier_root_is_accepted() {
    let r = real();
    r.deposits();
    r.w.deposit(100);
    r.w.deposit(101);
    assert_ne!(r.w.client.root(), r.v("pay1_root"));
    assert_eq!(r.pay1(), 4);
}

#[test]
fn a_pay_proof_is_bound_to_its_successor() {
    let r = real();
    r.deposits();
    let other = r.w.client.try_pay(
        &r.v("pay1_root"),
        &r.v("pay1_nullifier"),
        &r.w.commitment(7),
        &r.proof("pay1"),
    );
    assert_eq!(other, Err(Ok(Error::BadProof)));
}

#[test]
fn a_redeem_proof_is_bound_to_recipient_fee_and_fee_recipient() {
    let r = real();
    r.deposits();
    r.pay1();
    r.pay2();
    let c = &r.w.client;
    let (root, nullifier, proof) = (r.v("redeem_root"), r.v("redeem_nullifier"), r.proof("redeem"));
    let thief = Address::generate(&r.w.env);

    let other_recipient = c.try_redeem(&root, &nullifier, &thief, &FEE, &r.fee_to(), &proof);
    assert_eq!(other_recipient, Err(Ok(Error::BadProof)));
    let other_fee = c.try_redeem(&root, &nullifier, &r.recipient(), &(FEE + 1), &r.fee_to(), &proof);
    assert_eq!(other_fee, Err(Ok(Error::BadProof)));
    let other_fee_to = c.try_redeem(&root, &nullifier, &r.recipient(), &FEE, &thief, &proof);
    assert_eq!(other_fee_to, Err(Ok(Error::BadProof)));
    // A contract address with the same 32 bytes as the recipient's account.
    let same_bytes = r.w.b32([0x52; 32]);
    let as_contract = Address::from_payload(
        &r.w.env,
        soroban_sdk::address_payload::AddressPayload::ContractIdHash(same_bytes),
    );
    let other_kind = c.try_redeem(&root, &nullifier, &as_contract, &FEE, &r.fee_to(), &proof);
    assert_eq!(other_kind, Err(Ok(Error::BadProof)));

    assert_eq!(r.w.asset.balance(&thief), 0);
    r.redeem();
}

#[test]
fn a_redeem_proof_does_not_pay_and_a_pay_proof_does_not_redeem() {
    let r = real();
    r.deposits();
    let c = &r.w.client;
    let as_redeem = c.try_redeem(
        &r.v("pay1_root"),
        &r.v("pay1_nullifier"),
        &r.recipient(),
        &0,
        &r.recipient(),
        &r.proof("pay1"),
    );
    assert_eq!(as_redeem, Err(Ok(Error::BadProof)));
    r.pay1();
    r.pay2();
    let as_pay = c.try_pay(
        &r.v("redeem_root"),
        &r.v("redeem_nullifier"),
        &r.w.commitment(9),
        &r.proof("redeem"),
    );
    assert_eq!(as_pay, Err(Ok(Error::BadProof)));
}

/// The same contract code at another address refuses the proof: the
/// contract's own address is part of what the proof is bound to.
#[test]
fn a_proof_is_bound_to_the_contract() {
    let other = world(
        |env| {
            let vk = Bytes::from_slice(env, &fixture("vk"));
            env.register(rs_soroban_ultrahonk::UltraHonkVerifierContract, (vk, rs_soroban_ultrahonk::Flavour::Zk))
        },
        None,
        32,
        true,
    );
    let r = Real { values: real().values, w: other };
    r.deposits();
    let moved = r.w.client.try_pay(
        &r.v("pay1_root"),
        &r.v("pay1_nullifier"),
        &r.v("commit_b"),
        &r.proof("pay1"),
    );
    assert_eq!(moved, Err(Ok(Error::BadProof)));
}

#[test]
fn a_damaged_proof_is_refused() {
    let r = real();
    r.deposits();
    let c = &r.w.client;
    let good = fixture("pay1.proof");
    for at in [0usize, 31, 700, 5000, good.len() - 1] {
        let mut bad = good.clone();
        bad[at] ^= 1;
        let res = c.try_pay(
            &r.v("pay1_root"),
            &r.v("pay1_nullifier"),
            &r.v("commit_b"),
            &Bytes::from_slice(&r.w.env, &bad),
        );
        assert_eq!(res, Err(Ok(Error::BadProof)), "byte {at}");
    }
    let short = Bytes::from_slice(&r.w.env, &good[..good.len() - 1]);
    let res = c.try_pay(&r.v("pay1_root"), &r.v("pay1_nullifier"), &r.v("commit_b"), &short);
    assert_eq!(res, Err(Ok(Error::BadProof)));
    assert!(!c.is_spent(&r.v("pay1_nullifier")));
    assert_eq!(c.leaf_count(), 2);
}

/// A field value can also be written as itself plus the modulus. If the
/// contract took those bytes it would record a second, different nullifier
/// for the same note.
#[test]
fn values_at_or_above_the_modulus_are_refused() {
    let r = real();
    r.deposits();
    let c = &r.w.client;
    let env = &r.w.env;
    let plus_modulus = |v: &BytesN<32>| {
        let sum = note::u256(env, &v.to_array()).add(&note::u256(env, &note::MODULUS));
        note::bytes(env, &sum)
    };

    let res = c.try_pay(
        &r.v("pay1_root"),
        &plus_modulus(&r.v("pay1_nullifier")),
        &r.v("commit_b"),
        &r.proof("pay1"),
    );
    assert_eq!(res, Err(Ok(Error::NotCanonical)));
    let res = c.try_pay(
        &plus_modulus(&r.v("pay1_root")),
        &r.v("pay1_nullifier"),
        &r.v("commit_b"),
        &r.proof("pay1"),
    );
    assert_eq!(res, Err(Ok(Error::NotCanonical)));
    let res = c.try_pay(
        &r.v("pay1_root"),
        &r.v("pay1_nullifier"),
        &plus_modulus(&r.v("commit_b")),
        &r.proof("pay1"),
    );
    assert_eq!(res, Err(Ok(Error::NotCanonical)));

    let modulus = r.w.b32(note::MODULUS);
    assert_eq!(c.try_deposit(&r.w.depositor, &modulus), Err(Ok(Error::NotCanonical)));
    assert_eq!(c.try_deposit(&r.w.depositor, &r.w.b32([0xff; 32])), Err(Ok(Error::NotCanonical)));
    let mut below = note::MODULUS;
    below[31] -= 1;
    assert_eq!(c.deposit(&r.w.depositor, &r.w.b32(below)), 2);
}

/// Prints what each call costs here. The figure counts host functions in a
/// native test and leaves out the contract's own code, so it is a floor.
/// The on-chain cost is measured on testnet.
#[test]
fn cost_floor() {
    let r = real();
    let mut budget = r.w.env.cost_estimate().budget();
    let mut measure = |name: &str, f: &dyn Fn()| {
        budget.reset_unlimited();
        f();
        println!("{name}: {} cpu instructions (native floor)", budget.cpu_instruction_cost());
    };
    measure("deposit", &|| {
        r.w.client.deposit(&r.w.depositor, &r.v("commit_a"));
    });
    measure("deposit", &|| {
        r.w.client.deposit(&r.w.depositor, &r.v("commit_d"));
    });
    measure("pay", &|| {
        r.pay1();
    });
    measure("pay", &|| {
        r.pay2();
    });
    measure("redeem", &|| r.redeem());
}

// ---------------------------------------------------------------------- logic

fn logic(depth: u32) -> World {
    world(|env| env.register(AcceptAll, ()), None, depth, false)
}

#[test]
fn constructor_refuses_bad_settings() {
    let env = Env::default();
    let a = Address::generate(&env);
    for (denomination, depth) in [(0i128, 20u32), (-1, 20), (1, 0), (1, 33)] {
        let res = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            env.register(KenterPrivate, (a.clone(), a.clone(), denomination, depth))
        }));
        assert!(res.is_err(), "denomination {denomination}, depth {depth}");
    }
    let id = env.register(KenterPrivate, (a.clone(), a.clone(), 5i128, 32u32));
    let cfg = KenterPrivateClient::new(&env, &id).config();
    assert_eq!(cfg, Config { verifier: a.clone(), asset: a, denomination: 5, depth: 32 });
}

#[test]
fn deposit_takes_one_denomination_and_needs_the_depositors_signature() {
    let w = logic(8);
    let before = w.asset.balance(&w.depositor);
    assert_eq!(w.deposit(0), 0);
    assert_eq!(w.deposit(1), 1);
    // What the last call required: the depositor, and nobody else.
    let auths = w.env.auths();
    assert_eq!(auths.len(), 1);
    assert_eq!(auths[0].0, w.depositor);
    assert_eq!(w.asset.balance(&w.depositor), before - 2 * DENOMINATION);
    assert_eq!(w.asset.balance(&w.client.address), 2 * DENOMINATION);
}

#[test]
fn the_same_commitment_cannot_be_inserted_twice() {
    let w = logic(8);
    w.deposit(0);
    let c = w.commitment(0);
    assert_eq!(w.client.try_deposit(&w.depositor, &c), Err(Ok(Error::DuplicateCommitment)));
    let res = w.client.try_pay(&w.client.root(), &w.commitment(50), &c, &w.any_proof());
    assert_eq!(res, Err(Ok(Error::DuplicateCommitment)));
    // The refused pay left its nullifier unspent.
    assert!(!w.client.is_spent(&w.commitment(50)));
    let zero = w.b32([0; 32]);
    assert_eq!(w.client.try_deposit(&w.depositor, &zero), Err(Ok(Error::ZeroCommitment)));
}

/// The tree the contract keeps is the tree a wallet rebuilds from the leaves.
#[test]
fn the_root_is_the_root_of_the_leaves() {
    let w = logic(5);
    let env = &w.env;
    let empty = kenter_private::zeros::zero(env, 5);
    assert_eq!(w.client.root(), note::bytes(env, &empty));
    for n in 0..11u32 {
        w.deposit(n);
        let mut nodes: Vec<U256> = (0..=n)
            .map(|i| note::u256(env, &w.commitment(i).to_array()))
            .collect();
        for height in 0..5 {
            let pad = kenter_private::zeros::zero(env, height);
            nodes = nodes
                .chunks(2)
                .map(|p| note::hash2(env, &p[0], p.get(1).unwrap_or(&pad)))
                .collect();
        }
        assert_eq!(w.client.root(), note::bytes(env, &nodes[0]), "after {} leaves", n + 1);
    }
}

/// No number of inserts pushes a root out. Only time does.
#[test]
fn a_replaced_root_stays_usable_for_a_day_whatever_lands_after_it() {
    let w = logic(8);
    w.deposit(0);
    let old = w.client.root();
    for n in 1..100 {
        w.deposit(n);
    }
    assert_ne!(w.client.root(), old);
    assert!(w.client.is_known_root(&old));
    let ok = w.client.try_pay(&old, &w.commitment(900), &w.commitment(901), &w.any_proof());
    assert_eq!(ok, Ok(Ok(100)));

    // Just inside its life, counted from the insert that replaced it.
    w.env.ledger().with_mut(|l| l.sequence_number += ROOT_LIFE - 1);
    assert!(w.client.is_known_root(&old));
    // And past it.
    w.env.ledger().with_mut(|l| l.sequence_number += 2);
    assert!(!w.client.is_known_root(&old));
    let stale = w.client.try_pay(&old, &w.commitment(902), &w.commitment(903), &w.any_proof());
    assert_eq!(stale, Err(Ok(Error::UnknownRoot)));
    let to = Address::generate(&w.env);
    let stale = w.client.try_redeem(&old, &w.commitment(902), &to, &0, &to, &w.any_proof());
    assert_eq!(stale, Err(Ok(Error::UnknownRoot)));
}

/// The current root has no life to run out, however long nothing is inserted.
#[test]
fn the_current_root_is_always_usable() {
    let w = logic(8);
    w.deposit(0);
    w.deposit(1);
    let current = w.client.root();
    w.env.ledger().with_mut(|l| l.sequence_number += 30 * ROOT_LIFE);
    assert!(w.client.is_known_root(&current));
    let to = Address::generate(&w.env);
    w.client.redeem(&current, &w.commitment(910), &to, &0, &to, &w.any_proof());
    assert_eq!(w.asset.balance(&to), DENOMINATION);
}

#[test]
fn a_root_that_never_existed_is_refused() {
    let w = logic(8);
    w.deposit(0);
    let never = w.client.try_pay(&w.commitment(5), &w.commitment(902), &w.commitment(903), &w.any_proof());
    assert_eq!(never, Err(Ok(Error::UnknownRoot)));
    // The empty tree's root was current once but was never spendable, and
    // is remembered like any other replaced root.
    let empty = note::bytes(&w.env, &kenter_private::zeros::zero(&w.env, 8));
    assert!(w.client.is_known_root(&empty));
    assert!(!w.client.is_known_root(&w.b32([0xff; 32])));
}

#[test]
fn a_full_tree_refuses_deposit_and_pay_but_still_redeems() {
    let w = logic(2);
    for n in 0..4 {
        assert_eq!(w.deposit(n), n);
    }
    assert_eq!(w.client.leaf_count(), 4);
    let root = w.client.root();
    assert_eq!(w.client.try_deposit(&w.depositor, &w.commitment(4)), Err(Ok(Error::TreeFull)));
    let pay = w.client.try_pay(&root, &w.commitment(70), &w.commitment(5), &w.any_proof());
    assert_eq!(pay, Err(Ok(Error::TreeFull)));
    assert!(!w.client.is_spent(&w.commitment(70)));
    assert_eq!(w.client.leaf_count(), 4);
    assert_eq!(w.client.root(), root);

    let recipient = Address::generate(&w.env);
    for n in 0..4 {
        w.client.redeem(&root, &w.commitment(70 + n), &recipient, &0, &recipient, &w.any_proof());
    }
    assert_eq!(w.asset.balance(&recipient), 4 * DENOMINATION);
    assert_eq!(w.asset.balance(&w.client.address), 0);
}

#[test]
fn fee_is_between_nothing_and_the_whole_note() {
    let w = logic(8);
    for n in 0..3 {
        w.deposit(n);
    }
    let root = w.client.root();
    let (to, relay) = (Address::generate(&w.env), Address::generate(&w.env));
    let c = &w.client;
    let n = |i: u32| w.commitment(200 + i);
    assert_eq!(c.try_redeem(&root, &n(0), &to, &-1, &relay, &w.any_proof()), Err(Ok(Error::BadFee)));
    let over = DENOMINATION + 1;
    assert_eq!(c.try_redeem(&root, &n(0), &to, &over, &relay, &w.any_proof()), Err(Ok(Error::BadFee)));

    c.redeem(&root, &n(0), &to, &0, &relay, &w.any_proof());
    assert_eq!((w.asset.balance(&to), w.asset.balance(&relay)), (DENOMINATION, 0));
    c.redeem(&root, &n(1), &to, &DENOMINATION, &relay, &w.any_proof());
    assert_eq!((w.asset.balance(&to), w.asset.balance(&relay)), (DENOMINATION, DENOMINATION));
    c.redeem(&root, &n(2), &to, &250, &relay, &w.any_proof());
    assert_eq!(w.asset.balance(&to), 2 * DENOMINATION - 250);
    assert_eq!(w.asset.balance(&relay), DENOMINATION + 250);
}

/// Paid to the contract itself, or to the asset's contract, a note's value
/// could never be moved again.
#[test]
fn redeem_refuses_to_pay_where_the_value_would_be_lost() {
    let w = logic(8);
    w.deposit(0);
    let root = w.client.root();
    let c = &w.client;
    let ok = Address::generate(&w.env);
    let n = w.commitment(300);
    for lost in [c.address.clone(), w.asset.address.clone()] {
        let as_recipient = c.try_redeem(&root, &n, &lost, &0, &ok, &w.any_proof());
        assert_eq!(as_recipient, Err(Ok(Error::BadAddress)));
        let as_fee_to = c.try_redeem(&root, &n, &ok, &5, &lost, &w.any_proof());
        assert_eq!(as_fee_to, Err(Ok(Error::BadAddress)));
    }
    assert!(!c.is_spent(&n));
    assert_eq!(w.asset.balance(&c.address), DENOMINATION);
    c.redeem(&root, &n, &ok, &0, &ok, &w.any_proof());
    assert_eq!(w.asset.balance(&ok), DENOMINATION);
}

/// A spent note's entry that has run out of rent must not read as unspent.
/// This is the test host, which restores an expired persistent entry when it
/// is read. It shows the contract has no path that takes expiry for absence.
/// That the network never deletes such an entry is a rule of the protocol.
#[test]
fn a_nullifier_past_its_rent_is_still_spent() {
    let w = logic(8);
    w.deposit(0);
    let root = w.client.root();
    let (n, to) = (w.commitment(400), Address::generate(&w.env));
    w.client.redeem(&root, &n, &to, &0, &to, &w.any_proof());
    let max = w.env.storage().max_ttl();
    w.env.ledger().with_mut(|l| l.sequence_number += max + 10);
    assert!(w.client.is_spent(&n));
    let again = w.client.try_pay(&root, &n, &w.commitment(401), &w.any_proof());
    assert_eq!(again, Err(Ok(Error::NullifierUsed)));
    let again = w.client.try_redeem(&root, &n, &to, &0, &to, &w.any_proof());
    assert_eq!(again, Err(Ok(Error::NullifierUsed)));
}

#[test]
fn leaves_are_read_in_ranges() {
    let w = logic(8);
    for n in 0..70 {
        w.deposit(n);
    }
    let first = w.client.leaves(&0, &1000);
    assert_eq!(first.len(), kenter_private::MAX_LEAVES_PER_READ);
    let rest = w.client.leaves(&first.len(), &1000);
    assert_eq!(rest.len(), 70 - first.len());
    assert_eq!(rest.get(0).unwrap(), w.commitment(first.len()));
    assert_eq!(w.client.leaves(&70, &5).len(), 0);
    assert_eq!(w.client.leaves(&4_000_000_000, &5).len(), 0);
}

#[test]
fn nullifiers_are_listed_in_the_order_spent_and_read_in_ranges() {
    let w = logic(8);
    let to = Address::generate(&w.env);
    assert_eq!(w.client.spent_count(), 0);
    assert_eq!(w.client.spent_digest().to_array(), [0u8; 32]);
    assert_eq!(w.client.nullifiers(&0, &10).len(), 0);
    for n in 0..70 {
        w.deposit(n);
        let root = w.client.root();
        if n % 2 == 0 {
            w.client.redeem(&root, &w.commitment(1000 + n), &to, &0, &to, &w.any_proof());
        } else {
            w.client.pay(&root, &w.commitment(1000 + n), &w.commitment(2000 + n), &w.any_proof());
        }
    }
    assert_eq!(w.client.spent_count(), 70);
    let first = w.client.nullifiers(&0, &1000);
    assert_eq!(first.len(), kenter_private::MAX_LEAVES_PER_READ);
    for i in 0..first.len() {
        assert_eq!(first.get(i).unwrap(), w.commitment(1000 + i));
    }
    let rest = w.client.nullifiers(&first.len(), &1000);
    assert_eq!(rest.len(), 70 - first.len());
    assert_eq!(rest.get(0).unwrap(), w.commitment(1000 + first.len()));
    assert_eq!(w.client.nullifiers(&70, &5).len(), 0);
    assert_eq!(w.client.nullifiers(&4_000_000_000, &5).len(), 0);

    // The running digest is the chain of SHA-256 over the list, from zero.
    use sha2::{Digest, Sha256};
    let mut d = [0u8; 32];
    for i in 0..70u32 {
        let n = w.client.nullifiers(&i, &1).get(0).unwrap().to_array();
        d = Sha256::new().chain_update(d).chain_update(n).finalize().into();
    }
    assert_eq!(w.client.spent_digest().to_array(), d);
}

/// A spend that is refused leaves nothing in the list.
#[test]
fn a_refused_spend_is_not_listed() {
    let w = logic(8);
    w.deposit(0);
    let root = w.client.root();
    let (n, to) = (w.commitment(500), Address::generate(&w.env));
    w.client.redeem(&root, &n, &to, &0, &to, &w.any_proof());
    assert_eq!(w.client.try_redeem(&root, &n, &to, &0, &to, &w.any_proof()), Err(Ok(Error::NullifierUsed)));
    // A payment whose successor is already in the tree fails after its
    // nullifier was checked; the whole call is undone.
    let dup = w.client.try_pay(&root, &w.commitment(501), &w.commitment(0), &w.any_proof());
    assert_eq!(dup, Err(Ok(Error::DuplicateCommitment)));
    assert!(!w.client.is_spent(&w.commitment(501)));
    assert_eq!(w.client.spent_count(), 1);
    assert_eq!(w.client.nullifiers(&0, &10).len(), 1);
    use sha2::{Digest, Sha256};
    let once: [u8; 32] = Sha256::new().chain_update([0u8; 32]).chain_update(n.to_array()).finalize().into();
    assert_eq!(w.client.spent_digest().to_array(), once, "the refused spends left the digest alone");
}

#[test]
fn a_proof_with_a_pairing_object_is_refused_before_the_verifier() {
    // The verifier here accepts everything, so only the pool's own check
    // can refuse these.
    let w = logic(32);
    w.deposit(1);
    let root = w.client.root();
    let mut set = [0u8; 264];
    set[255] = 1;
    let set = Bytes::from_array(&w.env, &set);
    let res = w.client.try_pay(&root, &w.commitment(60), &w.commitment(61), &set);
    assert_eq!(res, Err(Ok(Error::BadProof)));
    let short = Bytes::from_array(&w.env, &[0u8; 255]);
    let res = w.client.try_pay(&root, &w.commitment(60), &w.commitment(61), &short);
    assert_eq!(res, Err(Ok(Error::BadProof)));
    assert!(!w.client.is_spent(&w.commitment(60)));
    let ok = w.client.try_pay(&root, &w.commitment(60), &w.commitment(61), &w.any_proof());
    assert!(ok.is_ok());
}

// ------------------------------------------------------------------- rent

/// The contract's own day, which it does not export.
const DAY_IN_LEDGERS: u32 = 17_280;

/// The persistent keys the contract writes, as the tests need to name them.
/// `Key` is private to the contract, so the tests rebuild the same values.
#[contracttype]
#[derive(Clone)]
enum TestKey {
    Leaf(u32),
    Commit(BytesN<32>),
    Null(BytesN<32>),
    Spent(u32),
}

impl World {
    /// Remaining life of one persistent entry, or None if it is not there.
    fn ttl(&self, key: &TestKey) -> Option<u32> {
        self.env.as_contract(&self.client.address, || {
            let s = self.env.storage().persistent();
            if s.has(key) {
                Some(s.get_ttl(key))
            } else {
                None
            }
        })
    }

    fn instance_ttl(&self) -> u32 {
        self.env
            .as_contract(&self.client.address, || self.env.storage().instance().get_ttl())
    }
}

#[test]
fn bump_extends_the_instance_and_takes_no_auth() {
    let w = logic(8);
    w.deposit(0);
    // Run the instance down to just inside its life.
    let before = w.instance_ttl();
    w.env.ledger().with_mut(|l| l.sequence_number += before - 10);
    assert!(w.instance_ttl() < 20);

    let until = w.client.bump();
    assert!(w.instance_ttl() > 100 * DAY_IN_LEDGERS, "instance life: {}", w.instance_ttl());
    assert_eq!(until, w.env.ledger().sequence() + w.instance_ttl());
    // Rent is payable by anyone: the call requires no signature.
    assert!(w.env.auths().is_empty());
}

/// An ordinary call must never extend the instance: it carries the code
/// entry, and that bill is a keeper's, not a depositor's.
#[test]
fn a_deposit_or_a_spend_never_extends_the_instance() {
    let w = logic(8);
    let fresh = w.instance_ttl();
    w.deposit(0);
    assert_eq!(w.instance_ttl(), fresh, "a deposit extended the instance");
    let root = w.client.root();
    w.client.pay(&root, &w.commitment(500), &w.commitment(501), &w.any_proof());
    assert_eq!(w.instance_ttl(), fresh, "a spend extended the instance");
    // Only an explicit bump does, and it goes to the full extension.
    w.client.bump();
    assert_eq!(w.instance_ttl(), 120 * DAY_IN_LEDGERS);
}

#[test]
fn a_bump_tops_up_whatever_life_is_left() {
    let w = logic(8);
    w.deposit(0);
    w.client.bump();
    let full = w.instance_ttl();
    // Not near archival at all, yet the top-up still happens -- that is what
    // keeps a keeper's cost even and the lazy threshold out of reach.
    w.env.ledger().with_mut(|l| l.sequence_number += 1_000);
    assert!(w.instance_ttl() < full);
    w.client.bump();
    assert_eq!(w.instance_ttl(), full);
}

#[test]
fn a_deposit_gives_its_leaf_and_commitment_a_full_life() {
    let w = logic(8);
    w.deposit(0);
    let leaf = TestKey::Leaf(0);
    let commit = TestKey::Commit(w.commitment(0));
    // Both entries a deposit writes, not just the one a wallet downloads.
    assert!(w.ttl(&leaf).unwrap() > 100 * DAY_IN_LEDGERS, "leaf: {:?}", w.ttl(&leaf));
    assert!(w.ttl(&commit).unwrap() > 100 * DAY_IN_LEDGERS, "commit: {:?}", w.ttl(&commit));
}

#[test]
fn bump_leaves_extends_the_leaf_and_the_record_that_refuses_a_duplicate() {
    let w = logic(8);
    for n in 0..5 {
        w.deposit(n);
    }
    let leaf = TestKey::Leaf(3);
    let commit = TestKey::Commit(w.commitment(3));
    let fresh = w.ttl(&leaf).unwrap();
    w.env.ledger().with_mut(|l| l.sequence_number += 50_000);
    assert!(w.ttl(&leaf).unwrap() < fresh);

    assert_eq!(w.client.bump_leaves(&0, &64), 5);
    assert_eq!(w.ttl(&leaf).unwrap(), fresh);
    assert_eq!(w.ttl(&commit).unwrap(), fresh);
    assert!(w.env.auths().is_empty());
}

#[test]
fn bump_leaves_stops_at_the_leaf_count_and_never_reads_past_it() {
    let w = logic(8);
    for n in 0..3 {
        w.deposit(n);
    }
    // Asking for more than exists extends what exists and no more. Reading a
    // position that was never written would panic, so this is the check that
    // a keeper cannot be made to do it by passing a wide range.
    assert_eq!(w.client.bump_leaves(&0, &64), 3);
    assert_eq!(w.client.bump_leaves(&2, &64), 1);
    assert_eq!(w.client.bump_leaves(&3, &64), 0);
    assert_eq!(w.client.bump_leaves(&99, &64), 0);
    // And the per-call ceiling holds.
    for n in 3..100 {
        w.deposit(n);
    }
    assert_eq!(w.client.bump_leaves(&0, &1_000), MAX_BUMPS_PER_CALL);
}

#[test]
fn bump_nullifiers_extends_the_spend_record_and_its_place_in_the_list() {
    let w = logic(8);
    w.deposit(0);
    let root = w.client.root();
    let nullifier = w.commitment(500);
    w.client.pay(&root, &nullifier, &w.commitment(501), &w.any_proof());
    assert!(w.client.is_spent(&nullifier));

    let null = TestKey::Null(nullifier.clone());
    let place = TestKey::Spent(0);
    let fresh = w.ttl(&null).unwrap();
    assert!(fresh > 100 * DAY_IN_LEDGERS, "a spend writes a full life: {fresh}");
    w.env.ledger().with_mut(|l| l.sequence_number += 50_000);
    assert!(w.ttl(&null).unwrap() < fresh);

    assert_eq!(w.client.bump_nullifiers(&0, &64), 1);
    assert_eq!(w.ttl(&null).unwrap(), fresh);
    assert_eq!(w.ttl(&place).unwrap(), fresh);
    assert_eq!(w.client.bump_nullifiers(&1, &64), 0);
    assert!(w.env.auths().is_empty());
}

/// The point of the whole exercise: a pool nobody bumps loses its leaves, and
/// a pool a keeper walks does not.
#[test]
fn a_keeper_keeps_every_entry_alive_past_the_extension_window() {
    let w = logic(8);
    for n in 0..5 {
        w.deposit(n);
    }
    let root = w.client.root();
    w.client.pay(&root, &w.commitment(500), &w.commitment(501), &w.any_proof());

    // Walk it the way a keeper would, once a month for a year.
    for _ in 0..12 {
        w.env.ledger().with_mut(|l| l.sequence_number += 30 * DAY_IN_LEDGERS);
        w.client.bump();
        let mut start = 0;
        loop {
            let done = w.client.bump_leaves(&start, &64);
            if done == 0 {
                break;
            }
            start += done;
        }
        w.client.bump_nullifiers(&0, &64);
    }

    // Everything is still readable, and still agrees with itself.
    assert_eq!(w.client.leaf_count(), 6);
    assert_eq!(w.client.leaves(&0, &64).len(), 6);
    assert!(w.client.is_spent(&w.commitment(500)));
    assert!(w.instance_ttl() > 100 * DAY_IN_LEDGERS);
    assert!(w.ttl(&TestKey::Leaf(0)).unwrap() > 100 * DAY_IN_LEDGERS);
}
