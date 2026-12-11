//! Inputs built by the wallet, from a vault's seed, proved here.
//!
//! This is where the wallet's pieces meet the circuit: the note key's path
//! and signature (`kenter-vault`), the note hashes and tree (`kenter-note`)
//! and the assembly of a spend (`kenter-wallet`). If any of them disagreed
//! with the circuit, the prover would refuse.

use kenter_note::Field;
use kenter_prover::{prove, Error};
use kenter_vault::notekey::{sign_with, NoteKeys, NoteScheme, PrivateSecret};
use kenter_vault::SoftVault;
use kenter_wallet::private::{OwnNote, PreparedSpend};

const PASS: &[u8] = b"test passphrase";
const CONTRACT: [u8; 32] = [0x4b; 32];

fn vault(name: &str) -> SoftVault {
    let mut path = std::env::temp_dir();
    path.push(format!("kenter-prover-test-{name}-{}.vault", std::process::id()));
    let _ = std::fs::remove_file(&path);
    let mut v = SoftVault::open(&path).unwrap();
    v.set_seed(&[0x5a; 64], PASS).unwrap();
    v
}

fn note(v: &mut SoftVault, scheme: NoteScheme, n: u32) -> OwnNote {
    let secret = PrivateSecret::from_vault(v, PASS).unwrap();
    OwnNote {
        public: v.note_public(scheme, n, PASS).unwrap(),
        nk: secret.nk(scheme, n).unwrap(),
        blind: secret.deposit_blind(scheme, &CONTRACT, n).unwrap(),
    }
}

/// A tree with the note fifth among seven leaves.
fn leaves_around(commitment: Field) -> Vec<Field> {
    let mut leaves: Vec<Field> = (1..=6).map(Field::from_u128).collect();
    leaves.insert(4, commitment);
    leaves
}

#[test]
fn a_spend_note_from_the_vault_proves() {
    let mut v = vault("spend");
    let note = note(&mut v, NoteScheme::Spend, 3);
    let leaves = leaves_around(note.commitment().unwrap());
    let context = kenter_note::context_pay(&CONTRACT, &Field::from_u128(77));
    let prepared = PreparedSpend::new(&note, &leaves, &context).unwrap();
    let sig = v.sign_note(NoteScheme::Spend, 3, &prepared.message, PASS).unwrap();
    let (root, nullifier) = (prepared.root(), prepared.nullifier());
    let inputs = prepared.finish(sig).unwrap();
    assert_eq!(inputs.position, 4);

    let proof = prove(&inputs.to_prover_toml(), None).unwrap();
    assert_eq!(proof.public_inputs, vec![root, nullifier, context.to_bytes()]);
    assert_eq!(root, kenter_note::tree::root(32, &leaves).unwrap().to_bytes());
}

#[test]
fn a_bearer_note_proves_with_its_exported_key() {
    let mut v = vault("bearer");
    let note = note(&mut v, NoteScheme::Bearer, 0);
    let leaves = leaves_around(note.commitment().unwrap());
    let recipient = kenter_note::Address::Account([0x52; 32]);
    let context = kenter_note::context_redeem(&CONTRACT, &recipient, 0, &recipient).unwrap();
    let prepared = PreparedSpend::new(&note, &leaves, &context).unwrap();
    // Whoever is handed the key signs without the vault.
    let key = v.export_note_key(0, PASS).unwrap();
    let sig = sign_with(key.as_bytes(), &prepared.message).unwrap();
    assert_eq!(sig, v.sign_note(NoteScheme::Bearer, 0, &prepared.message, PASS).unwrap());
    assert!(prove(&prepared.finish(sig).unwrap().to_prover_toml(), None).is_ok());
}

#[test]
fn another_notes_key_cannot_sign_for_this_one() {
    let mut v = vault("wrong-key");
    let note = note(&mut v, NoteScheme::Spend, 3);
    let leaves = leaves_around(note.commitment().unwrap());
    let context = kenter_note::context_pay(&CONTRACT, &Field::from_u128(77));
    let prepared = PreparedSpend::new(&note, &leaves, &context).unwrap();
    let sig = v.sign_note(NoteScheme::Spend, 4, &prepared.message, PASS).unwrap();
    // The wallet refuses it before proving.
    assert!(PreparedSpend::new(&note, &leaves, &context).unwrap().finish(sig).is_err());
    // And the circuit refuses it, if it is put in past the wallet's check.
    let good = v.sign_note(NoteScheme::Spend, 3, &prepared.message, PASS).unwrap();
    let mut inputs = prepared.finish(good).unwrap();
    inputs.sig = sig;
    assert!(matches!(prove(&inputs.to_prover_toml(), None), Err(Error::Refused(_))));
}

#[test]
fn a_signature_for_another_context_is_refused() {
    let mut v = vault("wrong-context");
    let note = note(&mut v, NoteScheme::Spend, 3);
    let leaves = leaves_around(note.commitment().unwrap());
    let meant = PreparedSpend::new(&note, &leaves, &kenter_note::context_pay(&CONTRACT, &Field::from_u128(77))).unwrap();
    let other = PreparedSpend::new(&note, &leaves, &kenter_note::context_pay(&CONTRACT, &Field::from_u128(78))).unwrap();
    let sig = v.sign_note(NoteScheme::Spend, 3, &other.message, PASS).unwrap();
    let good = v.sign_note(NoteScheme::Spend, 3, &meant.message, PASS).unwrap();
    let again =
        PreparedSpend::new(&note, &leaves, &kenter_note::context_pay(&CONTRACT, &Field::from_u128(77))).unwrap();
    assert!(again.finish(sig).is_err());
    let mut inputs = meant.finish(good).unwrap();
    inputs.sig = sig;
    assert!(matches!(prove(&inputs.to_prover_toml(), None), Err(Error::Refused(_))));
}

#[test]
fn a_note_that_is_not_in_the_tree_cannot_be_prepared() {
    let mut v = vault("absent");
    let note = note(&mut v, NoteScheme::Spend, 3);
    let leaves: Vec<Field> = (1..=6).map(Field::from_u128).collect();
    let context = kenter_note::context_pay(&CONTRACT, &Field::from_u128(77));
    assert!(PreparedSpend::new(&note, &leaves, &context).is_err());
}
