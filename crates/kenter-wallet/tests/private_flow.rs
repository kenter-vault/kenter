//! Private mode's flows, run against a contract held in memory.
//!
//! The fake contract keeps a tree and a list of used nullifiers and applies
//! the real contract's rules as far as it can without a verifier: a spend
//! must name the current root and an unused nullifier, and a commitment is
//! taken once. The fake prover proves nothing and passes the public values
//! through, so what these tests show is the wallet's bookkeeping. That real
//! proofs of these same inputs are accepted is shown in
//! `kenter-prover/tests/wallet.rs` and on testnet.

use std::cell::RefCell;
use std::rc::Rc;

use kenter_note::{tree, Address, Field};
use kenter_vault::notekey::{NoteScheme, PrivateSecret};
use kenter_vault::SoftVault;
use kenter_wallet::models::BackupRecord;
use kenter_wallet::private::{ProveError, SpendInputs, SpendProof, SpendProver};
use kenter_wallet::private_notes::*;
use kenter_wallet::private_tree::{self, PrivateChain, TreeCache, TreeState};
use kenter_wallet::{Result, WalletError};

const PASS: &[u8] = b"test passphrase";
/// The address of the 32 bytes 0x4b, which the wallets are given as the
/// contract's bytes.
const CONTRACT: &str = "CBFUWS2LJNFUWS2LJNFUWS2LJNFUWS2LJNFUWS2LJNFUWS2LJNFUWMPB";

#[derive(Default)]
struct World {
    leaves: Vec<Field>,
    /// Used nullifiers, in the order spent.
    spent: Vec<[u8; 32]>,
    redeemed: Vec<(Address, i128)>,
    /// The next call lands and then reports failure, as a lost reply would.
    lose_reply: bool,
    /// The next call fails without landing.
    refuse: bool,
}

#[derive(Clone)]
struct Chain(Rc<RefCell<World>>);

impl Chain {
    fn root(&self) -> [u8; 32] {
        tree::root(32, &self.0.borrow().leaves).unwrap().to_bytes()
    }

    /// Whether the call should go ahead, and whether its reply is lost.
    fn gate(&self) -> Result<bool> {
        let mut w = self.0.borrow_mut();
        if std::mem::take(&mut w.refuse) {
            return Err(WalletError::Chain("refused".into()));
        }
        Ok(std::mem::take(&mut w.lose_reply))
    }

    /// The contract's checks on a spend. Nothing is recorded unless every
    /// check of the call passes, as a failed call is undone whole.
    fn check_spend(&self, root: &[u8; 32], nullifier: &[u8; 32]) -> Result<()> {
        if *root != self.root() {
            return Err(WalletError::Chain("unknown root".into()));
        }
        if self.0.borrow().spent.contains(nullifier) {
            return Err(WalletError::Chain("nullifier already used".into()));
        }
        Ok(())
    }

    fn check_insert(&self, commitment: &[u8; 32]) -> Result<Field> {
        let c = Field::from_bytes(commitment).ok_or_else(|| WalletError::Chain("not canonical".into()))?;
        if self.0.borrow().leaves.contains(&c) {
            return Err(WalletError::Chain("duplicate commitment".into()));
        }
        Ok(c)
    }
}

impl PrivateChain for Chain {
    async fn tree_state(&self, _c: &str) -> Result<TreeState> {
        Ok(TreeState {
            root: self.root(),
            count: self.0.borrow().leaves.len() as u64,
            spent: self.0.borrow().spent.len() as u64,
            spent_digest: self.0.borrow().spent.iter().fold([0u8; 32], |d, n| {
                use sha2::{Digest, Sha256};
                Sha256::new().chain_update(d).chain_update(n).finalize().into()
            }),
            depth: 32,
            asset: "CASSET".into(),
            denomination: 10_000,
            verifier: "CVERIFIER".into(),
        })
    }
    async fn leaves(&self, _c: &str, start: u64, count: u32) -> Result<Vec<[u8; 32]>> {
        let w = self.0.borrow();
        Ok(w.leaves[start as usize..start as usize + count as usize].iter().map(Field::to_bytes).collect())
    }
    async fn nullifiers(&self, _c: &str, start: u64, count: u32) -> Result<Vec<[u8; 32]>> {
        Ok(self.0.borrow().spent[start as usize..start as usize + count as usize].to_vec())
    }
    async fn root_is_known(&self, _c: &str, root: &[u8; 32]) -> Result<bool> {
        Ok(*root == self.root())
    }
}

impl PrivateSend for Chain {
    fn validity_seconds(&self) -> u64 {
        120
    }

    async fn deposit(&mut self, commitment: &[u8; 32]) -> Result<u64> {
        let lost = self.gate()?;
        let c = self.check_insert(commitment)?;
        let mut w = self.0.borrow_mut();
        w.leaves.push(c);
        if lost {
            return Err(WalletError::Chain("no reply".into()));
        }
        Ok(w.leaves.len() as u64 - 1)
    }
    async fn pay(&mut self, root: &[u8; 32], nullifier: &[u8; 32], successor: &[u8; 32], _p: &[u8]) -> Result<u64> {
        let lost = self.gate()?;
        self.check_spend(root, nullifier)?;
        let c = self.check_insert(successor)?;
        let mut w = self.0.borrow_mut();
        w.spent.push(*nullifier);
        w.leaves.push(c);
        if lost {
            return Err(WalletError::Chain("no reply".into()));
        }
        Ok(w.leaves.len() as u64 - 1)
    }
    async fn redeem(
        &mut self,
        root: &[u8; 32],
        nullifier: &[u8; 32],
        recipient: &Address,
        fee: i128,
        _fee_to: &Address,
        _p: &[u8],
    ) -> Result<()> {
        self.gate()?;
        self.check_spend(root, nullifier)?;
        let mut w = self.0.borrow_mut();
        w.spent.push(*nullifier);
        w.redeemed.push((*recipient, 10_000 - fee));
        Ok(())
    }
}

/// Proves nothing: hands back the public values of the inputs it is given.
struct PassThrough;

impl SpendProver for PassThrough {
    async fn prove(&self, inputs: &SpendInputs) -> std::result::Result<SpendProof, ProveError> {
        Ok(SpendProof {
            proof: vec![0xaa; 16],
            root: inputs.root,
            nullifier: inputs.nullifier,
            context: inputs.context,
        })
    }
}

/// One wallet: a vault with its own seed, a store, and a copy of the tree.
struct Wallet {
    vault: SoftVault,
    secret: PrivateSecret,
    store: MemoryPrivateStore,
    cache: TreeCache,
    chain: Chain,
    target: Target,
    /// This wallet's clock, in Unix seconds. Tests move it.
    now: std::cell::Cell<i64>,
}

impl Wallet {
    fn new(name: &str, seed: u8, chain: &Chain) -> Self {
        let mut path = std::env::temp_dir();
        path.push(format!("kenter-private-flow-{name}-{}.vault", std::process::id()));
        let _ = std::fs::remove_file(&path);
        let mut vault = SoftVault::open(&path).unwrap();
        vault.set_seed(&[seed; 64], PASS).unwrap();
        let secret = PrivateSecret::from_vault(&mut vault, PASS).unwrap();
        let state = run(chain.tree_state(CONTRACT)).unwrap();
        Wallet {
            vault,
            secret,
            store: MemoryPrivateStore::default(),
            cache: TreeCache::new(CONTRACT, 32),
            chain: chain.clone(),
            target: Target::new("testnet", CONTRACT, [0x4b; 32], &state),
            now: std::cell::Cell::new(1_000),
        }
    }

    /// Downloads the tree and the list of spent notes, and corrects the
    /// records from them. The refresh is given no chain to ask.
    fn sync(&mut self) -> Refreshed {
        run(private_tree::sync(&self.chain, &mut self.cache)).unwrap();
        run(refresh(&mut self.store, &self.cache, &self.target)).unwrap()
    }

    fn status(&mut self, id: &str) -> Option<PaymentStatus> {
        self.sync();
        payment_status(&self.note(id), &self.cache, self.now.get()).unwrap()
    }

    /// Clears the payment started with a note, by this wallet's clock.
    fn clear(&mut self, id: &str) -> Result<()> {
        self.sync();
        run(clear_unsent_payment(&mut self.store, &self.cache, &self.target, id, self.now.get()))
    }

    /// Moves this wallet's clock past the window of any payment it started.
    fn wait_out_the_window(&self) {
        self.now.set(self.now.get() + 120 + CLOCK_MARGIN_SECONDS + 1);
    }

    fn deposit(&mut self, scheme: NoteScheme) -> Result<PrivateNote> {
        let mut send = self.chain.clone();
        run(private_tree::sync(&self.chain, &mut self.cache)).unwrap();
        run(deposit(&mut self.store, &mut self.vault, PASS, &self.secret, &mut send, &self.cache, &self.target, scheme, 1))
    }

    /// Makes a note to be paid for. The payer is given `Request::of` it.
    fn receive(&mut self) -> PrivateNote {
        run(private_tree::sync(&self.chain, &mut self.cache)).unwrap();
        run(request_receive(&mut self.store, &mut self.vault, PASS, &self.secret, &self.cache, &self.target, 2)).unwrap()
    }

    fn pay(&mut self, id: &str, wanted: &PrivateNote) -> Result<u64> {
        self.pay_request(id, &Request::of(wanted))
    }

    fn pay_request(&mut self, id: &str, request: &Request) -> Result<u64> {
        self.sync();
        let mut send = self.chain.clone();
        let now = self.now.get();
        run(pay(
            &mut self.store, &mut self.vault, PASS, &PassThrough, &mut send, &self.cache, &self.target, id, request,
            &move || now,
        ))
    }

    fn redeem(&mut self, id: &str) -> Result<()> {
        self.sync();
        let mut send = self.chain.clone();
        let to = Address::Account([0x52; 32]);
        run(redeem(
            &mut self.store, &mut self.vault, PASS, &PassThrough, &mut send, &self.cache, &self.target, id, &to, 0,
            &to,
        ))
    }

    fn import(&mut self, text: &str) -> Result<PrivateNote> {
        self.sync();
        run(import_handoff(&mut self.store, &self.cache, &self.target, text, 4))
    }

    fn note(&self, id: &str) -> PrivateNote {
        run(self.store.notes()).unwrap().into_iter().find(|n| n.id() == id).unwrap()
    }

    fn held(&self) -> usize {
        run(self.store.notes()).unwrap().iter().filter(|n| n.is_held()).count()
    }
}

fn run<T>(f: impl std::future::Future<Output = T>) -> T {
    pollster::block_on(f)
}

fn world() -> Chain {
    Chain(Rc::new(RefCell::new(World::default())))
}

fn index(note: &PrivateNote) -> u32 {
    match note.key {
        NoteKey::Derived { n, .. } => n,
        _ => unreachable!(),
    }
}

#[test]
fn a_deposit_is_held_and_redeems() {
    let chain = world();
    let mut a = Wallet::new("deposit", 1, &chain);
    let note = a.deposit(NoteScheme::Spend).unwrap();
    assert_eq!((note.state, note.position), (NoteState::Held, Some(0)));
    assert_eq!(a.sync(), Refreshed::default());
    assert_eq!(a.held(), 1);

    a.redeem(&note.id()).unwrap();
    assert_eq!(a.note(&note.id()).state, NoteState::Spent);
    assert_eq!(chain.0.borrow().redeemed, vec![(Address::Account([0x52; 32]), 10_000)]);
    // A spent note is not spent twice.
    assert!(a.redeem(&note.id()).is_err());
    assert_eq!(chain.0.borrow().redeemed.len(), 1);
}

#[test]
fn a_deposit_whose_reply_is_lost_is_found_by_refresh() {
    let chain = world();
    let mut a = Wallet::new("lost-deposit", 1, &chain);
    chain.0.borrow_mut().lose_reply = true;
    assert!(a.deposit(NoteScheme::Spend).is_err());
    // The note was written before the deposit was sent.
    let notes = run(a.store.notes()).unwrap();
    assert_eq!(notes.len(), 1);
    assert_eq!((notes[0].state, notes[0].position), (NoteState::Pending, None));
    assert_eq!(a.held(), 0);

    assert_eq!(a.sync().confirmed, vec![notes[0].id()]);
    let note = a.note(&notes[0].id());
    assert_eq!((note.state, note.position), (NoteState::Held, Some(0)));
    a.redeem(&note.id()).unwrap();
}

#[test]
fn a_deposit_that_never_landed_stays_pending() {
    let chain = world();
    let mut a = Wallet::new("refused-deposit", 1, &chain);
    chain.0.borrow_mut().refuse = true;
    assert!(a.deposit(NoteScheme::Spend).is_err());
    a.sync();
    let notes = run(a.store.notes()).unwrap();
    assert_eq!(notes[0].state, NoteState::Pending);
    assert_eq!(a.held(), 0);
    // And cannot be spent.
    assert!(a.redeem(&notes[0].id()).is_err());
}

#[test]
fn a_payment_moves_a_note_from_one_wallet_to_another() {
    let chain = world();
    let mut a = Wallet::new("pay-a", 1, &chain);
    let mut b = Wallet::new("pay-b", 2, &chain);
    let note = a.deposit(NoteScheme::Spend).unwrap();
    // B makes the note it wants paid, and holds nothing yet.
    let wanted = b.receive();
    assert_eq!((wanted.state, wanted.origin, wanted.position), (NoteState::Pending, NoteOrigin::Received, None));
    assert_eq!(b.held(), 0);

    // What A is given survives being written out and read back, and holds
    // the contract and the commitment and nothing else.
    let text = PaymentRequest::of(std::slice::from_ref(&wanted)).to_text();
    assert_eq!(text, format!("kenter-private-request:2:{CONTRACT}:{}", wanted.id()));
    let request = PaymentRequest::from_text(&text).unwrap();
    assert_eq!(request.notes, vec![Request::of(&wanted)]);
    assert_eq!(a.pay_request(&note.id(), &request.notes[0]).unwrap(), 1);
    assert_eq!(a.note(&note.id()).state, NoteState::Spent);
    assert_eq!(a.held(), 0);

    // B is told nothing by A. It finds the note in the tree.
    assert_eq!(b.sync().confirmed, vec![wanted.id()]);
    let got = b.note(&wanted.id());
    assert_eq!((got.state, got.position), (NoteState::Held, Some(1)));
    assert_eq!(b.held(), 1);

    // B spends what it was paid; A cannot.
    b.redeem(&got.id()).unwrap();
    assert!(a.redeem(&note.id()).is_err());
}

/// A request for several notes: the payer's wallet matches a held note to
/// each, pays them one by one, and a payment that stops part way is picked
/// up again with only the rest to pay.
#[test]
fn a_request_for_several_notes_is_paid_note_by_note_and_resumed() {
    let chain = world();
    let mut a = Wallet::new("many-a", 1, &chain);
    let mut b = Wallet::new("many-b", 2, &chain);
    let held: Vec<PrivateNote> = (0..2).map(|_| a.deposit(NoteScheme::Spend).unwrap()).collect();
    let wanted: Vec<PrivateNote> = (0..3).map(|_| b.receive()).collect();
    let request = PaymentRequest::from_text(&PaymentRequest::of(&wanted).to_text()).unwrap();
    assert_eq!(request.notes.len(), 3);

    // Two notes held for three asked: the plan says one is missing.
    a.sync();
    let notes = run(a.store.notes()).unwrap();
    let plan = plan_payment(&notes, &request, |e| position_in(&a.cache, &e.commitment).is_some());
    let ids = |plan: &PaymentPlan| {
        let mut v: Vec<String> = plan.pay.iter().map(|(_, id)| id.clone()).collect();
        v.sort();
        v
    };
    let sorted = |mut v: Vec<String>| {
        v.sort();
        v
    };
    assert_eq!(plan.pay.iter().map(|(i, _)| *i).collect::<Vec<_>>(), vec![0, 1]);
    assert_eq!(ids(&plan), sorted(vec![held[0].id(), held[1].id()]), "each held note used once");
    assert_eq!((plan.paid.clone(), plan.missing.clone()), (vec![], vec![2]));

    // A payment sent for the first entry and not landed yet: the entry is
    // in flight, and no second note is put on it.
    let mut sending = notes.iter().find(|n| n.id() == plan.pay[0].1).unwrap().clone();
    sending.paid_to = Some(Outgoing { successor: request.notes[0].commitment, valid_until: i64::MAX });
    let flight = {
        let mut notes = notes.clone();
        notes.retain(|n| n.id() != sending.id());
        notes.push(sending.clone());
        plan_payment(&notes, &request, |e| position_in(&a.cache, &e.commitment).is_some())
    };
    assert_eq!(flight.in_flight, vec![(0, sending.id())]);
    assert_eq!(flight.pay.iter().map(|(i, _)| *i).collect::<Vec<_>>(), vec![1]);
    assert_eq!(flight.missing, vec![2]);

    // A pays the first, then stops.
    let (first, _) = plan.pay[0].clone();
    let first_note = plan.pay[0].1.clone();
    let other = plan.pay[1].1.clone();
    a.pay_request(&first_note, &request.notes[first]).unwrap();
    let third = a.deposit(NoteScheme::Spend).unwrap();
    a.sync();
    let notes = run(a.store.notes()).unwrap();
    let plan = plan_payment(&notes, &request, |e| position_in(&a.cache, &e.commitment).is_some());
    assert_eq!(plan.paid, vec![0], "the first is in the tree");
    assert_eq!(plan.pay.iter().map(|(i, _)| *i).collect::<Vec<_>>(), vec![1, 2]);
    assert_eq!(ids(&plan), sorted(vec![other, third.id()]));
    assert!(plan.missing.is_empty());
    // B sees one of three landed so far.
    b.sync();
    assert_eq!(b.held(), 1);
    for (i, id) in plan.pay {
        a.pay_request(&id, &request.notes[i]).unwrap();
    }
    assert_eq!(b.sync().confirmed.len(), 2);
    assert_eq!(b.held(), 3);
    assert_eq!(a.held(), 0);
}

/// A redemption goes to an account or a contract, and nothing else.
#[test]
fn a_redemption_goes_to_an_account_or_a_contract_and_nothing_else() {
    let g = stellar_strkey::ed25519::PublicKey([7; 32]).to_string();
    let c = stellar_strkey::Contract([9; 32]).to_string();
    assert_eq!(recipient(&format!(" {g} ")).unwrap(), kenter_note::Address::Account([7; 32]));
    assert_eq!(recipient(&c).unwrap(), kenter_note::Address::Contract([9; 32]));
    for bad in ["", "not an address", &g[..55], "SAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"] {
        assert!(recipient(bad).is_err(), "{bad}");
    }
}

/// Splitting an amount into notes, and picking held notes for an amount.
#[test]
fn amounts_split_into_notes_and_notes_are_picked_for_an_amount() {
    assert_eq!(split_amount(12, &[1, 10]), Some(vec![10, 1, 1]));
    assert_eq!(split_amount(30, &[10, 1]), Some(vec![10, 10, 10]));
    assert_eq!(split_amount(5, &[10]), None);
    assert_eq!(split_amount(0, &[1]), None);
    assert_eq!(split_amount(-3, &[1]), None);

    let chain = world();
    let mut a = Wallet::new("pick-a", 1, &chain);
    for _ in 0..3 {
        a.deposit(NoteScheme::Spend).unwrap();
    }
    a.sync();
    // In the store's order, which picking keeps among notes of one value.
    let mut notes = run(a.store.notes()).unwrap();
    let small: Vec<PrivateNote> = notes.clone();
    // As if one of them were worth ten (picking reads only the record).
    let mut big = notes[0].clone();
    big.target.denomination = 100_000;
    big.commitment[0] ^= 1;
    notes.push(big.clone());
    let d = 10_000;
    assert_eq!(pick_for_amount(&notes, 2 * d), Some(vec![small[0].id(), small[1].id()]));
    assert_eq!(pick_for_amount(&notes, 11 * d), Some(vec![big.id(), small[0].id()]));
    assert_eq!(pick_for_amount(&notes, 14 * d), None, "only 13 held");
    assert_eq!(pick_for_amount(&notes, d / 2), None);
    // A note with a payment outstanding is not picked.
    notes[0].paid_to = Some(Outgoing { successor: [1; 32], valid_until: 9 });
    assert_eq!(pick_for_amount(&notes, 2 * d), Some(vec![small[1].id(), small[2].id()]));
}

/// An endpoint that lies once, serving a tree with the wallet's requested
/// note in it, does not leave the wallet believing it was paid. Once the
/// true tree is read, the note is waiting again and the wallet syncs.
#[test]
fn a_payment_an_endpoint_invented_is_forgotten_when_the_truth_is_read() {
    let chain = world();
    let mut a = Wallet::new("lie-a", 1, &chain);
    let mut b = Wallet::new("lie-b", 2, &chain);
    a.deposit(NoteScheme::Spend).unwrap();
    let wanted = b.receive();

    // The lie: the true leaf, some invented ones, and the requested note.
    let truth = chain.0.borrow().leaves.clone();
    {
        let mut w = chain.0.borrow_mut();
        w.leaves.extend((1..=4).map(|i| Field::from_u128(900 + i)));
        w.leaves.push(Field::from_bytes(&wanted.commitment).unwrap());
    }
    assert_eq!(b.sync().confirmed, vec![wanted.id()]);
    assert_eq!((b.note(&wanted.id()).state, b.held()), (NoteState::Held, 1));

    // The truth, shorter than the lie.
    chain.0.borrow_mut().leaves = truth;
    assert_eq!(b.sync().unplaced, vec![wanted.id()]);
    let note = b.note(&wanted.id());
    assert_eq!((note.state, note.position, b.held()), (NoteState::Pending, None, 0));

    // The truth after it has grown past the lie, with another leaf where
    // the lie had put the note. Then a real payment is seen as usual.
    chain.0.borrow_mut().leaves.push(Field::from_bytes(&wanted.commitment).unwrap());
    b.sync();
    chain.0.borrow_mut().leaves.pop();
    chain.0.borrow_mut().leaves.extend((1..=6).map(|i| Field::from_u128(950 + i)));
    assert_eq!(b.sync().unplaced, vec![wanted.id()]);
    assert_eq!(b.held(), 0);
    chain.0.borrow_mut().leaves.push(Field::from_bytes(&wanted.commitment).unwrap());
    assert_eq!(b.sync().confirmed, vec![wanted.id()]);
    assert_eq!((b.note(&wanted.id()).position, b.held()), (Some(7), 1));
}

/// A contract is used only if it is what the build lists it as: the same
/// asset, the same denomination and the same proof verifier.
#[test]
fn a_contract_that_is_not_what_the_build_lists_is_not_synced() {
    use kenter_wallet::private_files::{synced_tree, Expected};
    let chain = world();
    let dir = std::env::temp_dir().join(format!("kenter-listed-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    let listed = Expected { asset: "CASSET", denomination: 10_000, verifier: "CVERIFIER" };
    assert!(run(synced_tree(&chain, &dir, CONTRACT, Some(listed))).is_ok());
    for (wrong, word) in [
        (Expected { verifier: "COTHER", ..listed }, "checks proofs with CVERIFIER"),
        (Expected { asset: "COTHER", ..listed }, "holds"),
        (Expected { denomination: 1, ..listed }, "holds"),
    ] {
        match run(synced_tree(&chain, &dir, CONTRACT, Some(wrong))) {
            Err(WalletError::TreeSync(m)) => assert!(m.contains(word), "{m}"),
            other => panic!("{:?}", other.map(|s| s.state)),
        }
    }
    let _ = std::fs::remove_dir_all(&dir);
}

/// A copy read recently is used without asking the ledger, and the records
/// are not corrected from a copy older than the wallet's own last send: it
/// would not show that send, and the note just deposited would go back to
/// waiting.
#[test]
fn a_recent_copy_is_used_unread_and_never_undoes_the_wallets_own_send() {
    use kenter_wallet::private_files::{mark_sent, refresh_from, tree_for_use};
    use std::time::Duration;
    let chain = world();
    let mut a = Wallet::new("recent-a", 1, &chain);
    let dir = std::env::temp_dir().join(format!("kenter-recent-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    let recent = Some(Duration::from_secs(600));

    // Nothing on disk: the first use reads the ledger.
    let first = run(tree_for_use(&chain, &dir, CONTRACT, None, recent)).unwrap();
    assert!(first.current && first.cache.leaves().is_empty());

    // A deposit, then the copy from before it. No endpoint is asked: the
    // next call to one would fail.
    let note = a.deposit(NoteScheme::Spend).unwrap();
    std::thread::sleep(Duration::from_millis(5));
    mark_sent(&dir, CONTRACT);
    chain.0.borrow_mut().refuse = true;
    let old = run(tree_for_use(&chain, &dir, CONTRACT, None, recent)).unwrap();
    assert!(chain.0.borrow().refuse, "the ledger was not asked");
    assert!(!old.current && old.cache.leaves().is_empty());
    assert_eq!(run(refresh_from(&mut a.store, &old, &a.target)).unwrap(), Refreshed::default());
    assert_eq!(a.note(&note.id()).state, NoteState::Held);
    // The same copy through the plain refresh is what must not happen.
    chain.0.borrow_mut().refuse = false;

    // A reading after the send is current, and shows the note.
    std::thread::sleep(Duration::from_millis(5));
    let read = run(tree_for_use(&chain, &dir, CONTRACT, None, None)).unwrap();
    assert!(read.current);
    assert_eq!(run(refresh_from(&mut a.store, &read, &a.target)).unwrap(), Refreshed::default());
    assert_eq!((a.note(&note.id()).state, read.cache.leaves().len()), (NoteState::Held, 1));
    // And that reading, used again as a recent copy, is still current.
    chain.0.borrow_mut().refuse = true;
    assert!(run(tree_for_use(&chain, &dir, CONTRACT, None, recent)).unwrap().current);
    chain.0.borrow_mut().refuse = false;

    // A send recorded in the future (the clock was set back since) does not
    // hold readings back until the clock passes it: the next one is current.
    let far = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap() + Duration::from_secs(86_400);
    std::fs::write(dir.join("private").join(format!("{CONTRACT}.sent")), far.as_millis().to_string()).unwrap();
    assert!(!run(tree_for_use(&chain, &dir, CONTRACT, None, recent)).unwrap().current);
    std::thread::sleep(Duration::from_millis(5));
    assert!(run(tree_for_use(&chain, &dir, CONTRACT, None, None)).unwrap().current);

    // A copy older than allowed is read again.
    std::thread::sleep(Duration::from_millis(5));
    chain.0.borrow_mut().leaves.push(Field::from_u128(77));
    let again = run(tree_for_use(&chain, &dir, CONTRACT, None, Some(Duration::from_millis(1)))).unwrap();
    assert_eq!(again.cache.leaves().len(), 2);
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn a_request_is_paid_once_and_in_its_own_contract() {
    let chain = world();
    let mut a = Wallet::new("once-a", 1, &chain);
    let mut b = Wallet::new("once-b", 2, &chain);
    let (n1, n2) = (a.deposit(NoteScheme::Spend).unwrap(), a.deposit(NoteScheme::Spend).unwrap());
    let wanted = b.receive();
    let request = Request::of(&wanted);

    // Text that is not a request, or not one a wallet could have made.
    let text = PaymentRequest::of(std::slice::from_ref(&wanted)).to_text();
    let one = format!("{CONTRACT}:{}", wanted.id());
    for wrong in [
        String::new(),
        format!("kenter-private-request:1:{one}"),
        format!("kenter-private-request:2:{CONTRACT}"),
        format!("kenter-private-request:2:{CONTRACT}:zz"),
        format!("kenter-private-request:2:CPOOL:{}", wanted.id()),
        format!("kenter-private-request:2:{CONTRACT}:{}", hex::encode([0u8; 32])),
        format!("kenter-private-request:2:{CONTRACT}:{}", hex::encode([0xffu8; 32])),
        format!("kenter-private-request:2:{one},{one}"),
        format!("kenter-private-request:2:{one},"),
        format!("{text}:00"),
        format!("kenter-private-note:1:{one}"),
    ] {
        assert!(PaymentRequest::from_text(&wrong).is_err(), "{wrong}");
    }
    // A request for another contract, a zero commitment, a value that is
    // not a field value: refused before anything is proved or stored.
    let other = Request { contract: "COTHER".into(), commitment: request.commitment };
    assert!(a.pay_request(&n1.id(), &other).is_err());
    assert!(a.pay_request(&n1.id(), &Request { contract: CONTRACT.into(), commitment: [0; 32] }).is_err());
    assert!(a.pay_request(&n1.id(), &Request { contract: CONTRACT.into(), commitment: [0xff; 32] }).is_err());
    assert!(a.note(&n1.id()).paid_to.is_none());

    a.pay_request(&n1.id(), &request).unwrap();
    // The same request again: the contract takes a commitment once, and the
    // wallet says so without spending a proof on it.
    let again = a.pay_request(&n2.id(), &request);
    assert!(matches!(again, Err(WalletError::PrivateNote(m)) if m.contains("already been paid")));
    assert!(a.note(&n2.id()).paid_to.is_none());
    assert_eq!(a.held(), 1);
}

#[test]
fn a_payment_whose_reply_is_lost_is_seen_by_both_sides() {
    let chain = world();
    let mut a = Wallet::new("lost-pay-a", 1, &chain);
    let mut b = Wallet::new("lost-pay-b", 2, &chain);
    let note = a.deposit(NoteScheme::Spend).unwrap();
    let wanted = b.receive();
    chain.0.borrow_mut().lose_reply = true;
    assert!(a.pay(&note.id(), &wanted).is_err());

    // A sees its note in the list of spent notes. B needs nothing from A.
    assert_eq!(a.sync().spent, vec![note.id()]);
    assert_eq!(a.status(&note.id()), Some(PaymentStatus::Landed));
    assert_eq!(b.sync().confirmed, vec![wanted.id()]);
    b.redeem(&wanted.id()).unwrap();
}

#[test]
fn a_payment_that_never_landed_can_be_cleared_once_its_window_has_passed() {
    let chain = world();
    let mut a = Wallet::new("refused-pay-a", 1, &chain);
    let mut b = Wallet::new("refused-pay-b", 2, &chain);
    let note = a.deposit(NoteScheme::Spend).unwrap();
    let wanted = b.receive();
    chain.0.borrow_mut().refuse = true;
    assert!(a.pay(&note.id(), &wanted).is_err());

    a.sync();
    assert_eq!(a.note(&note.id()).state, NoteState::Held);
    // Inside the window nobody knows yet whether it will land: it is
    // pending, it cannot be cleared, and the note cannot be used again.
    assert!(matches!(a.status(&note.id()), Some(PaymentStatus::Pending { .. })));
    assert!(a.clear(&note.id()).is_err());
    assert!(a.pay(&note.id(), &wanted).is_err());
    assert!(a.redeem(&note.id()).is_err());
    a.now.set(a.now.get() + 120);
    assert!(a.clear(&note.id()).is_err(), "the transaction's window alone is not enough: the clocks may differ");

    a.wait_out_the_window();
    assert_eq!(a.status(&note.id()), Some(PaymentStatus::Expired));
    a.clear(&note.id()).unwrap();
    assert!(a.note(&note.id()).paid_to.is_none());
    a.pay(&note.id(), &wanted).unwrap();
    assert_eq!(b.sync().confirmed, vec![wanted.id()]);

    // A payment that landed cannot be cleared, however late it is.
    a.wait_out_the_window();
    assert!(a.clear(&note.id()).is_err());
    assert_eq!(a.status(&note.id()), Some(PaymentStatus::Landed));
}

/// A payment's reply times out, the payment is cleared, and then the
/// transaction lands after all. The recipient made the note, so whatever
/// the payer's wallet did or forgot, the recipient has it.
#[test]
fn a_cleared_payment_that_lands_late_loses_nothing() {
    let chain = world();
    let mut a = Wallet::new("late-a", 1, &chain);
    let mut b = Wallet::new("late-b", 2, &chain);
    let note = a.deposit(NoteScheme::Spend).unwrap();
    let wanted = b.receive();
    chain.0.borrow_mut().refuse = true; // sent, no result yet
    assert!(a.pay(&note.id(), &wanted).is_err());
    let out = a.note(&note.id()).paid_to.clone().unwrap();
    let nullifier = a.note(&note.id()).nullifier().unwrap();
    let root = chain.root();
    // Cleared at the earliest moment the wallet allows it.
    a.wait_out_the_window();
    a.clear(&note.id()).unwrap();
    assert_eq!(a.held(), 1);
    // The first transaction lands now, against everything the wallet checked.
    let mut late = chain.clone();
    run(late.pay(&root, &nullifier, &out.successor, &[])).unwrap();

    // A's record is put right from the list of spent notes.
    assert_eq!(a.sync().spent, vec![note.id()]);
    assert_eq!(a.held(), 0);
    // B holds the note and spends it, with nothing from A.
    assert_eq!(b.sync().confirmed, vec![wanted.id()]);
    b.redeem(&wanted.id()).unwrap();
}

/// The same, where the user paid someone else after clearing and the first
/// transaction won. The first recipient is paid; the second is not, and
/// their request stays open; the payer's note is spent once.
#[test]
fn of_two_payments_started_with_one_note_only_the_one_that_landed_counts() {
    let chain = world();
    let mut a = Wallet::new("two-a", 1, &chain);
    let mut b = Wallet::new("two-b", 2, &chain);
    let mut c = Wallet::new("two-c", 3, &chain);
    let note = a.deposit(NoteScheme::Spend).unwrap();
    let (to_b, to_c) = (b.receive(), c.receive());
    chain.0.borrow_mut().refuse = true;
    assert!(a.pay(&note.id(), &to_b).is_err());
    let first = a.note(&note.id()).paid_to.clone().unwrap();
    let nullifier = a.note(&note.id()).nullifier().unwrap();
    let root = chain.root();
    a.wait_out_the_window();
    a.clear(&note.id()).unwrap();
    // The first lands. The wallet's next sync shows the note spent, so a
    // second payment with it is not even started.
    let mut late = chain.clone();
    run(late.pay(&root, &nullifier, &first.successor, &[])).unwrap();
    assert!(a.pay(&note.id(), &to_c).is_err());

    assert_eq!(a.note(&note.id()).state, NoteState::Spent);
    assert!(a.note(&note.id()).paid_to.is_none());
    assert_eq!(b.sync().confirmed, vec![to_b.id()]);
    assert_eq!(c.sync(), Refreshed::default());
    assert_eq!((b.held(), c.held()), (1, 0));
    assert_eq!(chain.0.borrow().spent.len(), 1);
}

/// A request is not secret. Someone who saw it deposits to it before the
/// payer's payment lands. The recipient has a note, at the stranger's cost.
/// The payer's payment is refused and the payer's note is untouched: its
/// successor is in the tree, but the note itself was never spent.
#[test]
fn a_request_someone_else_pays_first_costs_the_payer_nothing() {
    let chain = world();
    let mut a = Wallet::new("front-a", 1, &chain);
    let mut b = Wallet::new("front-b", 2, &chain);
    let note = a.deposit(NoteScheme::Spend).unwrap();
    let wanted = b.receive();
    // A's payment is sent and does not land.
    chain.0.borrow_mut().refuse = true;
    assert!(a.pay(&note.id(), &wanted).is_err());
    // The stranger's deposit to the same commitment does.
    let mut stranger = chain.clone();
    run(stranger.deposit(&wanted.commitment)).unwrap();

    assert_eq!(b.sync().confirmed, vec![wanted.id()]);
    assert_eq!(b.held(), 1);
    // A's note is not spent, and its payment is not taken for landed
    // because its successor is in the tree.
    assert_eq!(a.sync(), Refreshed::default());
    assert!(matches!(a.status(&note.id()), Some(PaymentStatus::Pending { .. })));
    a.wait_out_the_window();
    assert_eq!(a.status(&note.id()), Some(PaymentStatus::Expired));
    a.clear(&note.id()).unwrap();
    assert_eq!(a.held(), 1);
    // Paying that request again is refused, and the note still spends.
    assert!(a.pay(&note.id(), &wanted).is_err());
    a.redeem(&note.id()).unwrap();
    b.redeem(&wanted.id()).unwrap();
}

/// The wallet's record of what is spent is the downloaded list and nothing
/// else, read again at every sync, in both directions.
#[test]
fn spent_state_follows_the_downloaded_list_in_both_directions() {
    use kenter_wallet::backup::{decode, restore_private};
    let chain = world();
    let mut a = Wallet::new("list-a", 1, &chain);
    let kept = a.deposit(NoteScheme::Spend).unwrap();
    let gone = a.deposit(NoteScheme::Spend).unwrap();

    // A second copy of this wallet, from a backup, spends one note. The
    // first copy sent nothing and asks nothing, and sees it at its next sync.
    let file = backup_of(&mut a);
    let mut copy = again("list-copy", 1, &chain);
    run(restore_private(&mut copy.store, &decode(&[7; 32], "fp", &file).unwrap().private)).unwrap();
    copy.redeem(&gone.id()).unwrap();
    assert_eq!(a.sync().spent, vec![gone.id()]);
    assert_eq!(a.held(), 1);

    // A record wrongly marked spent comes back at the next sync.
    let mut wrong = a.note(&kept.id());
    wrong.state = NoteState::Spent;
    run(a.store.put_note(&wrong)).unwrap();
    assert_eq!(a.held(), 0);
    let fixed = a.sync();
    assert_eq!((fixed.unspent, fixed.spent), (vec![kept.id()], vec![]));
    assert_eq!(a.note(&gone.id()).state, NoteState::Spent);
    a.redeem(&kept.id()).unwrap();
}

#[test]
fn a_bearer_note_is_handed_on_and_is_unsettled_until_paid_on() {
    let chain = world();
    let mut a = Wallet::new("handoff-a", 1, &chain);
    let mut b = Wallet::new("handoff-b", 2, &chain);
    let spend = a.deposit(NoteScheme::Spend).unwrap();
    let bearer = a.deposit(NoteScheme::Bearer).unwrap();

    // A spend note's key does not leave the vault.
    assert!(run(export_handoff(&mut a.store, &mut a.vault, PASS, &a.target, &spend.id())).is_err());
    let text = run(export_handoff(&mut a.store, &mut a.vault, PASS, &a.target, &bearer.id())).unwrap();
    assert_eq!(a.note(&bearer.id()).state, NoteState::HandedOn);
    assert_eq!(a.held(), 1, "the handed-on note no longer counts");

    let got = b.import(&text).unwrap();
    assert_eq!((got.state, got.origin), (NoteState::Unsettled, NoteOrigin::HandOff));
    assert_eq!(b.held(), 0, "not counted while the giver can still spend it");
    assert!(b.import(&text).is_err(), "twice");
    // A sync leaves it unsettled, and A's copy handed on.
    assert_eq!(b.sync(), Refreshed::default());
    assert_eq!(a.sync(), Refreshed::default());

    // B settles it: pays it to a note of its own.
    let own = b.receive();
    b.pay(&got.id(), &own).unwrap();
    assert_eq!(b.sync().confirmed, vec![own.id()]);
    assert_eq!(b.note(&own.id()).state, NoteState::Held);
    assert_eq!(b.held(), 1);

    // A sees, without asking, that the note it handed on has been taken.
    assert_eq!(a.sync().spent, vec![bearer.id()]);
    // A third wallet cannot take the stale text.
    let mut c = Wallet::new("handoff-c", 3, &chain);
    assert!(c.import(&text).is_err());
}

#[test]
fn hand_off_text_that_is_not_a_note_in_the_tree_is_refused() {
    let chain = world();
    let mut a = Wallet::new("badtext-a", 1, &chain);
    let mut b = Wallet::new("badtext-b", 2, &chain);
    let bearer = a.deposit(NoteScheme::Bearer).unwrap();
    let text = run(export_handoff(&mut a.store, &mut a.vault, PASS, &a.target, &bearer.id())).unwrap();
    for wrong in [
        "".to_string(),
        "kenter-private-note:1:CPOOL".to_string(),
        text.replace(CONTRACT, "COTHER"),
        // The last hex digit of the blind changed: another commitment.
        format!("{}{}", &text[..text.len() - 1], if text.ends_with('0') { '1' } else { '0' }),
        format!("{}:00", &*text),
    ] {
        assert!(b.import(&wrong).is_err(), "{wrong}");
    }
    assert!(run(b.store.notes()).unwrap().is_empty());
}

#[test]
fn every_note_and_every_request_takes_a_new_index() {
    let chain = world();
    let mut a = Wallet::new("indices", 1, &chain);
    let d0 = a.deposit(NoteScheme::Spend).unwrap();
    let r1 = a.receive();
    let d2 = a.deposit(NoteScheme::Bearer).unwrap();
    // A deposit that fails still uses its index up.
    chain.0.borrow_mut().refuse = true;
    assert!(a.deposit(NoteScheme::Spend).is_err());
    let r4 = a.receive();
    assert_eq!((index(&d0), index(&r1), index(&d2), index(&r4)), (0, 1, 2, 4));
    assert_eq!(run(a.store.advance_note_index(0)).unwrap(), 5);
    assert_eq!(run(a.store.advance_note_index(3)).unwrap(), 5, "never backwards");
    assert_ne!(r1.commitment, r4.commitment);
}

#[test]
fn a_note_survives_its_stored_form_and_a_changed_record_is_refused() {
    let chain = world();
    let mut a = Wallet::new("stored", 1, &chain);
    let mut b = Wallet::new("stored-b", 2, &chain);
    let note = a.deposit(NoteScheme::Bearer).unwrap();
    let wanted = b.receive();
    a.pay(&note.id(), &wanted).unwrap();
    let paid = a.note(&note.id());
    assert_eq!(paid.paid_to.as_ref().map(|o| o.successor), Some(wanted.commitment));
    let json = paid.to_json().unwrap();
    assert_eq!(PrivateNote::from_json(&json).unwrap(), paid);

    // A record whose commitment is not the one its secrets give.
    let text = String::from_utf8(json.to_vec()).unwrap();
    let at = text.find("\"blind\":\"").unwrap() + 9 + 63;
    let mut changed = text.clone().into_bytes();
    changed[at] = if changed[at] == b'0' { b'1' } else { b'0' };
    assert!(PrivateNote::from_json(&changed).is_err());
    assert!(PrivateNote::from_json(text.replace("\"version\":1", "\"version\":2").as_bytes()).is_err());
    assert!(PrivateNote::from_json(b"{}").is_err());
    // A record whose contract bytes are not its
    // address is refused, since blinds and contexts are made from the bytes.
    let mut other = paid.clone();
    other.target.contract_bytes[0] ^= 1;
    assert!(PrivateNote::from_json(&other.to_json().unwrap()).is_err());
}

/// An imported note whose key is not the note's key
/// is refused when read back.
#[test]
fn an_imported_note_whose_key_is_not_its_own_is_refused() {
    let chain = world();
    let mut a = Wallet::new("imported-key-a", 1, &chain);
    let mut b = Wallet::new("imported-key-b", 2, &chain);
    let bearer = a.deposit(NoteScheme::Bearer).unwrap();
    let text = run(export_handoff(&mut a.store, &mut a.vault, PASS, &a.target, &bearer.id())).unwrap();
    let got = b.import(&text).unwrap();
    assert!(PrivateNote::from_json(&got.to_json().unwrap()).is_ok());
    let mut wrong = got.clone();
    wrong.key = NoteKey::Imported(kenter_vault::notekey::NoteSecret::from_bytes([7; 32]));
    assert!(PrivateNote::from_json(&wrong.to_json().unwrap()).is_err());
}

/// A handed-on note that a lying list showed as spent comes back as handed on, never as held: the receiver can spend it.
#[test]
fn a_handed_on_note_that_comes_back_from_spent_is_still_handed_on() {
    let chain = world();
    let mut a = Wallet::new("handed-back", 1, &chain);
    let bearer = a.deposit(NoteScheme::Bearer).unwrap();
    run(export_handoff(&mut a.store, &mut a.vault, PASS, &a.target, &bearer.id())).unwrap();
    let mut wrong = a.note(&bearer.id());
    wrong.state = NoteState::Spent;
    run(a.store.put_note(&wrong)).unwrap();
    assert_eq!(a.sync().unspent, vec![bearer.id()]);
    assert_eq!(a.note(&bearer.id()).state, NoteState::HandedOn);
    assert_eq!(a.held(), 0);
}

#[test]
fn a_spend_is_proved_against_the_newest_root() {
    let chain = world();
    let mut a = Wallet::new("newest-a", 1, &chain);
    let mut b = Wallet::new("newest-b", 2, &chain);
    let note = a.deposit(NoteScheme::Spend).unwrap();
    // Others deposit after A's copy of the tree was made.
    b.deposit(NoteScheme::Spend).unwrap();
    b.deposit(NoteScheme::Spend).unwrap();
    // The fake accepts only the current root, so this passes only if the
    // wallet synced and proved against every leaf.
    a.redeem(&note.id()).unwrap();
}

/// A wallet with the same seed and an empty store: what a restore starts
/// from.
fn again(name: &str, seed: u8, chain: &Chain) -> Wallet {
    Wallet::new(name, seed, chain)
}

fn backup_of(w: &mut Wallet) -> Vec<u8> {
    use kenter_wallet::backup::{encode_with_private, PrivateBackup, SeedSource};
    let private = run(PrivateBackup::of(&mut w.store)).unwrap();
    encode_with_private(&[7; 32], &SeedSource::software("fp"), &[], &[], None, &private, 9).unwrap()
}

#[test]
fn a_wallet_restored_from_a_backup_spends_its_notes_and_reuses_no_index() {
    use kenter_wallet::backup::{decode, inspect, restore_private};
    let chain = world();
    let mut a = Wallet::new("backup-a", 1, &chain);
    let mut b = Wallet::new("backup-b", 2, &chain);
    // A holds: a deposit, a note it was paid, a bearer note, and a request
    // it gave out that has not been paid yet.
    let deposited = a.deposit(NoteScheme::Spend).unwrap();
    let received = a.receive();
    let from_b = b.deposit(NoteScheme::Spend).unwrap();
    b.pay(&from_b.id(), &received).unwrap();
    a.sync();
    let bearer = a.deposit(NoteScheme::Bearer).unwrap();
    let waiting = a.receive();
    let counter = run(a.store.advance_note_index(0)).unwrap();
    assert_eq!(counter, 4);

    let file = backup_of(&mut a);
    assert_eq!(inspect(&file).unwrap().version, 3);
    // Nothing of the notes is readable in the file.
    let text = String::from_utf8_lossy(&file).to_string();
    assert!(!text.contains(&deposited.id()) && !text.contains(CONTRACT));
    assert!(decode(&[8; 32], "fp", &file).is_err(), "another key does not open it");

    // The wallet is lost. Same seed, empty store.
    let mut r = again("backup-restored", 1, &chain);
    let contents = decode(&[7; 32], "fp", &file).unwrap();
    let report = run(restore_private(&mut r.store, &contents.private)).unwrap();
    assert_eq!((report.notes_added, report.notes_kept), (4, 0));
    assert_eq!(report.next_note_index, counter, "the counter comes back exactly");
    // Restoring twice changes nothing.
    let twice = run(restore_private(&mut r.store, &contents.private)).unwrap();
    assert_eq!((twice.notes_added, twice.notes_kept), (0, 4));

    // The next request is a new note.
    let fresh = r.receive();
    assert_eq!(index(&fresh), counter);
    assert!(fresh.commitment != received.commitment && fresh.commitment != waiting.commitment);

    // It spends all three kinds of note: deposited, received, bearer.
    r.sync();
    assert_eq!(r.held(), 3);
    for id in [deposited.id(), received.id(), bearer.id()] {
        r.redeem(&id).unwrap();
    }
    assert_eq!(chain.0.borrow().redeemed.len(), 3);
    // And the request that was waiting can still be paid, and is found.
    let late = b.deposit(NoteScheme::Spend).unwrap();
    b.pay(&late.id(), &waiting).unwrap();
    assert_eq!(r.sync().confirmed, vec![waiting.id()]);
    assert_eq!(r.note(&waiting.id()).state, NoteState::Held);
}

#[test]
fn an_old_backup_does_not_move_the_counter_back_or_undo_a_spend() {
    use kenter_wallet::backup::{decode, restore_private};
    let chain = world();
    let mut a = Wallet::new("old-backup", 1, &chain);
    let first = a.deposit(NoteScheme::Spend).unwrap();
    let file = backup_of(&mut a);
    // After the backup: the note is spent and more indices are used.
    a.redeem(&first.id()).unwrap();
    a.receive();
    a.receive();
    let counter = run(a.store.advance_note_index(0)).unwrap();

    let contents = decode(&[7; 32], "fp", &file).unwrap();
    let report = run(restore_private(&mut a.store, &contents.private)).unwrap();
    assert_eq!((report.notes_added, report.notes_kept), (0, 1));
    assert_eq!(report.next_note_index, counter);
    assert_eq!(a.note(&first.id()).state, NoteState::Spent, "the wallet's own record is kept");

    // Into an empty wallet the file says 'held'; the first sync corrects it.
    let mut r = again("old-backup-restored", 1, &chain);
    run(restore_private(&mut r.store, &contents.private)).unwrap();
    assert_eq!(r.held(), 1);
    assert_eq!(r.sync().spent, vec![first.id()]);
    assert_eq!(r.held(), 0);
}

#[test]
fn a_backup_with_a_changed_note_is_refused_whole() {
    use kenter_wallet::backup::{decode, encode_with_private, PrivateBackup, SeedSource};
    let chain = world();
    let mut a = Wallet::new("bad-backup", 1, &chain);
    let note = a.deposit(NoteScheme::Spend).unwrap();
    let mut wrong = note.clone();
    wrong.commitment[31] ^= 1;
    let private = PrivateBackup { notes: vec![wrong], next_note_index: Some(1), wallet_mode: None };
    let file = encode_with_private(&[7; 32], &SeedSource::software("fp"), &[], &[], None, &private, 9).unwrap();
    assert!(decode(&[7; 32], "fp", &file).is_err());
}

#[test]
fn the_seed_alone_finds_every_note_the_wallet_made_and_skips_the_counter_ahead() {
    let chain = world();
    let mut a = Wallet::new("seed-a", 1, &chain);
    let mut b = Wallet::new("seed-b", 2, &chain);
    // Index 0: a deposit. 1: a request, paid by B. 2: a bearer deposit.
    // 3..=7: requests never paid. 8: a deposit, later spent.
    let d0 = a.deposit(NoteScheme::Spend).unwrap();
    let received = a.receive();
    let from_b = b.deposit(NoteScheme::Spend).unwrap();
    b.pay(&from_b.id(), &received).unwrap();
    let d2 = a.deposit(NoteScheme::Bearer).unwrap();
    let unpaid: Vec<PrivateNote> = (3..=7).map(|_| a.receive()).collect();
    let d8 = a.deposit(NoteScheme::Spend).unwrap();
    a.redeem(&d8.id()).unwrap();

    let mut r = again("seed-restored", 1, &chain);
    let recover = |r: &mut Wallet, gap: u32| {
        r.sync();
        run(recover_from_seed(&mut r.store, &mut r.vault, PASS, &r.secret, &[(&r.target, &r.cache)], gap, 7)).unwrap()
    };
    // A gap of 3 stops before index 8 and misses it. The note B paid is
    // found like a deposit: the wallet made it, so the seed gives it.
    let short = recover(&mut r, 3);
    assert_eq!(short.found, vec![d0.id(), received.id(), d2.id()]);
    assert_eq!(short.next_note_index, 3 + RECOVERY_SKIP);

    let full = recover(&mut r, RECOVERY_GAP);
    assert_eq!((full.found.clone(), full.known), (vec![d8.id()], 3));
    assert_eq!(full.next_note_index, 9 + RECOVERY_SKIP);
    // The spent one is recorded as spent from the list; the others spend.
    assert_eq!(r.note(&d8.id()).state, NoteState::Spent);
    assert_eq!(r.sync(), Refreshed::default());
    assert_eq!(r.held(), 3);
    for id in [d0.id(), received.id(), d2.id()] {
        r.redeem(&id).unwrap();
    }

    // A request that was open at the loss is not in the tree, so it is not
    // found. Once it is paid, a later run finds it.
    assert!(run(r.store.notes()).unwrap().iter().all(|n| n.id() != unpaid[2].id()));
    let late = b.deposit(NoteScheme::Spend).unwrap();
    b.pay(&late.id(), &unpaid[2]).unwrap();
    let later = recover(&mut r, RECOVERY_GAP);
    assert_eq!(later.found, vec![unpaid[2].id()]);
    r.redeem(&unpaid[2].id()).unwrap();
    // New notes start well clear of any index used before.
    let after = r.receive();
    assert_eq!(index(&after), 9 + RECOVERY_SKIP);

    // A note made after a recovery lies a whole skip past the last one
    // found. Paid, it is found by recovering from the seed once more: the
    // gap is wider than the skip.
    let paying = b.deposit(NoteScheme::Spend).unwrap();
    b.pay(&paying.id(), &after).unwrap();
    let mut again_r = again("seed-restored-twice", 1, &chain);
    let twice = recover(&mut again_r, RECOVERY_GAP);
    assert!(twice.found.contains(&after.id()), "the note after the skip is found");
    assert_eq!(twice.next_note_index, 9 + 2 * RECOVERY_SKIP + 1);

    // Another seed finds nothing, and still skips ahead.
    let mut other = again("seed-other", 9, &chain);
    let none = recover(&mut other, RECOVERY_GAP);
    assert_eq!((none.found.len(), none.next_note_index), (0, RECOVERY_SKIP));
}

#[test]
fn the_backup_check_counts_private_notes_and_open_requests() {
    use kenter_wallet::backup::{
        content_digest, content_digest_all, coverage_all, coverage_of_record, coverage_of_record_all, record_for_all,
        Coverage, PrivateBackup,
    };
    let chain = world();
    let mut a = Wallet::new("coverage-a", 1, &chain);
    let mut b = Wallet::new("coverage-b", 2, &chain);
    let now = |w: &mut Wallet| run(PrivateBackup::of(&mut w.store)).unwrap();
    let covered = |record: &BackupRecord, w: &mut Wallet| {
        let private = run(PrivateBackup::of(&mut w.store)).unwrap();
        matches!(coverage_of_record_all(Some(record), &[], &private), Coverage::Covered { .. })
    };

    // A wallet with nothing private gives the digest it always gave.
    assert_eq!(content_digest_all(&[], &now(&mut a)), content_digest(&[]));

    let note = a.deposit(NoteScheme::Spend).unwrap();
    let private = now(&mut a);
    assert_eq!(private.ids().len(), 1);
    // A record made before the deposit does not cover it.
    let before = record_for_all(&[], &PrivateBackup::default(), 1, None);
    assert!(!covered(&before, &mut a));
    let record = record_for_all(&[], &private, 2, None);
    assert!(covered(&record, &mut a));
    // The question that counts tokens only no longer says "covered" either.
    assert!(matches!(coverage_of_record(Some(&record), &[]), Coverage::Stale { .. }));

    // The file's header answers the same way.
    let file = backup_of(&mut a);
    assert!(matches!(coverage_all(Some(&file), "fp", &[], &now(&mut a)), Coverage::Covered { notes: 1, .. }));

    // A request given out since is a note the backup does not hold.
    let wanted = a.receive();
    assert!(!covered(&record, &mut a));
    assert!(matches!(coverage_all(Some(&file), "fp", &[], &now(&mut a)), Coverage::Stale { held: 2, .. }));
    let record = record_for_all(&[], &now(&mut a), 3, None);
    assert!(covered(&record, &mut a));

    // The payment arrives. It is the same note, already in the backup.
    let from_b = b.deposit(NoteScheme::Spend).unwrap();
    b.pay(&from_b.id(), &wanted).unwrap();
    assert_eq!(a.sync().confirmed, vec![wanted.id()]);
    assert!(covered(&record, &mut a));

    // A spent note is nothing to lose, so the wallet no longer matches a
    // backup that still carries it; a fresh record is covered again.
    a.redeem(&note.id()).unwrap();
    assert_eq!(now(&mut a).ids().len(), 1);
    assert!(!covered(&record, &mut a));
    assert!(covered(&record_for_all(&[], &now(&mut a), 5, None), &mut a));
}

/// A copy of the wallet with an empty store and
/// its counter at zero makes a request: at the index already used, it would
/// be the very note in the tree and read as paid at once, with nothing
/// paid. The index is passed over, so the request is new and the payer's
/// payment is real.
#[test]
fn a_restored_wallets_new_request_is_not_already_paid() {
    let chain = world();
    let mut a = Wallet::new("reused-index-a", 1, &chain);
    let mut b = Wallet::new("reused-index-b", 2, &chain);
    let note = a.deposit(NoteScheme::Spend).unwrap();
    let old = b.receive();
    a.pay(&note.id(), &old).unwrap();

    // The same seed, with an empty store.
    let mut restored = Wallet::new("reused-index-restored", 2, &chain);
    let fresh = restored.receive();
    assert_ne!(fresh.commitment, old.commitment, "the used index is passed over");
    restored.sync();
    assert!(position_in(&restored.cache, &fresh.commitment).is_none(), "not paid before it is paid");
    let second = a.deposit(NoteScheme::Spend).unwrap();
    a.pay(&second.id(), &fresh).unwrap();
    restored.sync();
    assert!(position_in(&restored.cache, &fresh.commitment).is_some());
}

/// A restored wallet makes no note at all until
/// its seed scan has finished; the scan clears the flag.
#[test]
fn a_restored_wallet_makes_no_note_until_it_has_looked_from_the_seed() {
    let chain = world();
    let mut w = Wallet::new("scan-due", 1, &chain);
    run(w.store.set_seed_scan_due(true)).unwrap();
    run(private_tree::sync(&w.chain, &mut w.cache)).unwrap();
    let refused =
        run(request_receive(&mut w.store, &mut w.vault, PASS, &w.secret, &w.cache, &w.target, 2)).unwrap_err();
    assert!(refused.to_string().contains("recovery phrase"), "{refused}");
    assert!(w.deposit(NoteScheme::Spend).is_err());

    // A narrow scan leaves it due; the full one clears it.
    run(recover_from_seed(&mut w.store, &mut w.vault, PASS, &w.secret, &[(&w.target, &w.cache)], 20, 7)).unwrap();
    assert!(run(w.store.seed_scan_due()).unwrap());
    run(recover_from_seed(&mut w.store, &mut w.vault, PASS, &w.secret, &[(&w.target, &w.cache)], RECOVERY_GAP, 7))
        .unwrap();
    assert!(!run(w.store.seed_scan_due()).unwrap());
    w.deposit(NoteScheme::Spend).unwrap();
}

/// A second contract, for fee notes.
const FEE_CONTRACT: &str = "CBOFYXC4LROFYXC4LROFYXC4LROFYXC4LROFYXC4LROFYXC4LROFZ7GH";

/// A relayer over two fake contracts: the fee note is redeemed in one,
/// then the payment made in the other, as the relayer service does.
struct Relay {
    pay: Chain,
    fee: Chain,
}

impl RelaySend for Relay {
    fn validity_seconds(&self) -> u64 {
        120
    }
    async fn pay_with_fee(
        &mut self,
        _contract: &str,
        pay: &Proved,
        successor: &[u8; 32],
        _fee_contract: &str,
        fee: &Proved,
    ) -> Result<()> {
        let relayer = Address::Account([0x77; 32]);
        self.fee.redeem(&fee.root, &fee.nullifier, &relayer, 10_000, &relayer, &fee.proof).await?;
        PrivateSend::pay(&mut self.pay, &pay.root, &pay.nullifier, successor, &pay.proof).await.map(|_| ())
    }
}

/// Through a relayer: the payment lands, the fee note is spent whole to the
/// relayer, and both are recorded as spent. Without a fee note nothing is
/// proved or sent.
#[test]
fn a_relayed_payment_spends_a_fee_note_to_the_relayer() {
    let (chain, fee_chain) = (world(), world());
    let mut a = Wallet::new("relay-a", 1, &chain);
    let mut b = Wallet::new("relay-b", 2, &chain);
    let note = a.deposit(NoteScheme::Spend).unwrap();
    let relayer = Address::Account([0x77; 32]);
    let fee_state = run(fee_chain.tree_state(FEE_CONTRACT)).unwrap();
    let fee_target = Target::new("testnet", FEE_CONTRACT, [0x5c; 32], &fee_state);
    let mut fee_cache = TreeCache::new(FEE_CONTRACT, 32);

    // No fee note yet: refused before anything is proved or marked.
    let wanted = b.receive();
    a.sync();
    run(private_tree::sync(&fee_chain, &mut fee_cache)).unwrap();
    let mut relay = Relay { pay: chain.clone(), fee: fee_chain.clone() };
    let refused = run(pay_relayed(
        &mut a.store, &mut a.vault, PASS, &PassThrough, &mut relay, &a.cache, &a.target, &fee_cache, &fee_target,
        &relayer, &note.id(), &Request::of(&wanted), &|| 1_000,
    ))
    .unwrap_err();
    assert!(refused.to_string().contains("no fee note"), "{refused}");
    assert!(a.note(&note.id()).paid_to.is_none());

    let mut send = fee_chain.clone();
    let fee_note = run(deposit(
        &mut a.store, &mut a.vault, PASS, &a.secret, &mut send, &fee_cache, &fee_target, NoteScheme::Spend, 1,
    ))
    .unwrap();
    assert_eq!(fee_note_for(&run(a.store.notes()).unwrap(), &fee_target), Some(fee_note.id()));
    assert_eq!(fee_note_for(&run(a.store.notes()).unwrap(), &a.target), Some(note.id()), "any held note of a target");
    run(private_tree::sync(&fee_chain, &mut fee_cache)).unwrap();
    run(pay_relayed(
        &mut a.store, &mut a.vault, PASS, &PassThrough, &mut relay, &a.cache, &a.target, &fee_cache, &fee_target,
        &relayer, &note.id(), &Request::of(&wanted), &|| 1_000,
    ))
    .unwrap();
    assert_eq!(fee_chain.0.borrow().redeemed, vec![(relayer, 0)], "the whole fee note to the relayer");
    let notes = run(a.store.notes()).unwrap();
    let state = |id: &str| notes.iter().find(|n| n.id() == id).unwrap().state;
    assert_eq!((state(&note.id()), state(&fee_note.id())), (NoteState::Spent, NoteState::Spent));
    b.sync();
    assert_eq!(b.note(&wanted.id()).state, NoteState::Held);
}

/// A relayer that redeems the fee note and then fails to send the payment,
/// as when its send is refused or its RPC drops after the fee lands.
struct FeeThenFail {
    fee: Chain,
}

impl RelaySend for FeeThenFail {
    fn validity_seconds(&self) -> u64 {
        120
    }
    async fn pay_with_fee(
        &mut self,
        _contract: &str,
        _pay: &Proved,
        _successor: &[u8; 32],
        _fee_contract: &str,
        fee: &Proved,
    ) -> Result<()> {
        let relayer = Address::Account([0x77; 32]);
        self.fee.redeem(&fee.root, &fee.nullifier, &relayer, 10_000, &relayer, &fee.proof).await?;
        Err(kenter_wallet::WalletError::Chain("the relayer took the fee note, then: the send failed".into()))
    }
}

/// The fee note lands and the payment does not. The fee note is lost to the
/// relayer, and the next sync says so. The note being paid stays marked as
/// being paid until its window ends, as with any payment whose answer is
/// lost. Then it is cleared and paid again with a new fee note, and the
/// recipient gets it.
#[test]
fn a_fee_that_lands_before_a_failed_payment_costs_only_the_fee_note() {
    let (chain, fee_chain) = (world(), world());
    let mut a = Wallet::new("fee-then-fail-a", 1, &chain);
    let mut b = Wallet::new("fee-then-fail-b", 2, &chain);
    let note = a.deposit(NoteScheme::Spend).unwrap();
    let relayer = Address::Account([0x77; 32]);
    let fee_state = run(fee_chain.tree_state(FEE_CONTRACT)).unwrap();
    let fee_target = Target::new("testnet", FEE_CONTRACT, [0x5c; 32], &fee_state);
    let mut fee_cache = TreeCache::new(FEE_CONTRACT, 32);
    run(private_tree::sync(&fee_chain, &mut fee_cache)).unwrap();
    let mut fee_notes = Vec::new();
    for _ in 0..2 {
        let mut send = fee_chain.clone();
        fee_notes.push(
            run(deposit(&mut a.store, &mut a.vault, PASS, &a.secret, &mut send, &fee_cache, &fee_target, NoteScheme::Spend, 1))
                .unwrap()
                .id(),
        );
        run(private_tree::sync(&fee_chain, &mut fee_cache)).unwrap();
    }

    let wanted = b.receive();
    a.sync();
    let now = a.now.get();
    let mut failing = FeeThenFail { fee: fee_chain.clone() };
    let e = run(pay_relayed(
        &mut a.store, &mut a.vault, PASS, &PassThrough, &mut failing, &a.cache, &a.target, &fee_cache, &fee_target,
        &relayer, &note.id(), &Request::of(&wanted), &move || now,
    ))
    .unwrap_err();
    assert!(e.to_string().contains("took the fee note"), "{e}");

    // The fee note is spent on the ledger, and the next sync records it.
    run(private_tree::sync(&fee_chain, &mut fee_cache)).unwrap();
    run(refresh(&mut a.store, &fee_cache, &fee_target)).unwrap();
    let spent: Vec<_> = fee_notes.iter().filter(|id| a.note(id).state == NoteState::Spent).collect();
    assert_eq!(spent.len(), 1, "exactly the one fee note sent");
    // The payment is outstanding until its window ends; no second payment.
    assert!(matches!(a.status(&note.id()), Some(PaymentStatus::Pending { .. })));
    assert!(a.clear(&note.id()).is_err(), "not cleared while it could still land");
    let mut relay = Relay { pay: chain.clone(), fee: fee_chain.clone() };
    let again = run(pay_relayed(
        &mut a.store, &mut a.vault, PASS, &PassThrough, &mut relay, &a.cache, &a.target, &fee_cache, &fee_target,
        &relayer, &note.id(), &Request::of(&wanted), &move || now,
    ));
    assert!(again.is_err(), "a payment already started is not started twice");

    // Its window over, it is cleared and paid again with the other fee note.
    a.wait_out_the_window();
    assert_eq!(a.status(&note.id()), Some(PaymentStatus::Expired));
    a.clear(&note.id()).unwrap();
    a.sync();
    let later = a.now.get();
    run(pay_relayed(
        &mut a.store, &mut a.vault, PASS, &PassThrough, &mut relay, &a.cache, &a.target, &fee_cache, &fee_target,
        &relayer, &note.id(), &Request::of(&wanted), &move || later,
    ))
    .unwrap();
    assert!(fee_notes.iter().all(|id| a.note(id).state == NoteState::Spent), "both fee notes are gone");
    assert_eq!(a.note(&note.id()).state, NoteState::Spent);
    b.sync();
    assert_eq!(b.note(&wanted.id()).state, NoteState::Held);
}

/// A vault that answers for bearer keys and signs, but refuses to give a
/// spend note's public key: the way a card should be used, since each such
/// key costs it half a second. Counts how often the account is read.
struct SpendKeysFromTheAccountOnly<'a> {
    inner: &'a mut SoftVault,
    account_reads: u32,
    /// As a card answers: no bearer notes, and no bearer key asked for.
    no_bearer: bool,
}

impl kenter_vault::notekey::NoteKeys for SpendKeysFromTheAccountOnly<'_> {
    fn note_public(&mut self, scheme: NoteScheme, n: u32, credential: &[u8]) -> kenter_vault::Result<kenter_vault::notekey::NotePublic> {
        assert_eq!(scheme, NoteScheme::Bearer, "spend key {n} asked of the vault");
        self.inner.note_public(scheme, n, credential)
    }

    fn note_publics(&mut self, keys: &[(NoteScheme, u32)], credential: &[u8]) -> kenter_vault::Result<Vec<kenter_vault::notekey::NotePublic>> {
        assert!(keys.iter().all(|(s, _)| *s == NoteScheme::Bearer), "spend keys asked of the vault");
        assert!(!self.no_bearer, "bearer keys asked of a vault that makes no bearer notes");
        self.inner.note_publics(keys, credential)
    }

    fn makes_bearer_notes(&self) -> bool {
        !self.no_bearer
    }

    fn spend_account(&mut self, credential: &[u8]) -> kenter_vault::Result<kenter_vault::notekey::SpendAccount> {
        self.account_reads += 1;
        self.inner.spend_account(credential)
    }

    fn sign_note(&mut self, scheme: NoteScheme, n: u32, message: &[u8; 32], credential: &[u8]) -> kenter_vault::Result<[u8; 64]> {
        self.inner.sign_note(scheme, n, message, credential)
    }

    fn export_note_key(&mut self, n: u32, credential: &[u8]) -> kenter_vault::Result<kenter_vault::notekey::NoteSecret> {
        self.inner.export_note_key(n, credential)
    }
}

/// Spend keys come from the account's extended public key, read from the
/// vault once per scan or new note and checked against the kept copy:
/// neither asks the vault for a spend key.
#[test]
fn spend_keys_come_from_the_kept_account_and_not_from_the_vault() {
    use kenter_vault::notekey::NoteKeys;
    let chain = world();
    let mut a = Wallet::new("account-a", 1, &chain);
    let mut b = Wallet::new("account-b", 2, &chain);
    let d0 = a.deposit(NoteScheme::Spend).unwrap();
    let received = a.receive();
    let from_b = b.deposit(NoteScheme::Spend).unwrap();
    b.pay(&from_b.id(), &received).unwrap();

    let mut r = again("account-restored", 1, &chain);
    r.sync();
    let mut strict = SpendKeysFromTheAccountOnly { inner: &mut r.vault, account_reads: 0, no_bearer: false };
    let found =
        run(recover_from_seed(&mut r.store, &mut strict, PASS, &r.secret, &[(&r.target, &r.cache)], RECOVERY_GAP, 7)).unwrap();
    assert_eq!(found.found, vec![d0.id(), received.id()]);
    assert_eq!(strict.account_reads, 1);
    // A second scan and a new request read it once each, to check it.
    run(recover_from_seed(&mut r.store, &mut strict, PASS, &r.secret, &[(&r.target, &r.cache)], 20, 7)).unwrap();
    let asked = run(request_receive(&mut r.store, &mut strict, PASS, &r.secret, &r.cache, &r.target, 2)).unwrap();
    assert_eq!(strict.account_reads, 3, "once a call, not once a key");
    let kept = run(r.store.spend_account()).unwrap().expect("kept in the store");
    assert_eq!(kept, r.vault.spend_account(PASS).unwrap().to_bytes());
    // The note made from the kept account is this vault's: paid and redeemed.
    let paid = b.deposit(NoteScheme::Spend).unwrap();
    b.pay(&paid.id(), &asked).unwrap();
    r.sync();
    r.redeem(&asked.id()).unwrap();
}

/// A wallet whose kept account is another seed's (another card, a card set
/// up again, another phrase) makes no request and no deposit: payers would
/// pay into notes nobody can spend.
#[test]
fn a_vault_holding_other_keys_than_the_kept_account_makes_no_note() {
    let chain = world();
    let mut a = Wallet::new("account-x", 1, &chain);
    a.receive();
    let kept = run(a.store.spend_account()).unwrap().expect("kept by the first request");
    let mut other = Wallet::new("account-y", 2, &chain);
    run(other.store.set_spend_account(kept)).unwrap();
    other.sync();
    let refused = run(request_receive(&mut other.store, &mut other.vault, PASS, &other.secret, &other.cache, &other.target, 2))
        .unwrap_err();
    assert!(refused.to_string().contains("does not hold the keys"), "{refused}");
    assert!(other.deposit(NoteScheme::Spend).is_err());
    assert!(run(recover_from_seed(&mut other.store, &mut other.vault, PASS, &other.secret, &[(&other.target, &other.cache)], 20, 7)).is_err());
    assert!(run(other.store.notes()).unwrap().is_empty());
}

/// A vault that makes no bearer notes (a card) has its seed scan
/// look for spend notes only, and is never asked for a bearer key.
#[test]
fn a_vault_without_bearer_notes_is_scanned_for_spend_notes_only() {
    let chain = world();
    let mut a = Wallet::new("nobearer-a", 1, &chain);
    let spend = a.deposit(NoteScheme::Spend).unwrap();
    let _bearer = a.deposit(NoteScheme::Bearer).unwrap();
    let mut r = again("nobearer-restored", 1, &chain);
    r.sync();
    let mut card_like = SpendKeysFromTheAccountOnly { inner: &mut r.vault, account_reads: 0, no_bearer: true };
    let found =
        run(recover_from_seed(&mut r.store, &mut card_like, PASS, &r.secret, &[(&r.target, &r.cache)], 50, 7)).unwrap();
    assert_eq!(found.found, vec![spend.id()], "the bearer note is not looked for");
}
