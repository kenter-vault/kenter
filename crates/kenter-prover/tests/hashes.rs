//! The wallet's hash (`kenter-note`) against Noir's own, on random inputs.
//!
//! `kenter-note` takes its permutation from a published crate and wraps it
//! in its own sponge. The reference is the circuit's: Noir's own
//! permutation, under the sponge of the Poseidon library the circuit is
//! built with (`circuits/vendor/poseidon/src/poseidon2.nr`,
//! `hash_internal`), written out below. Noir's crates no longer carry a
//! sponge of their own. This is the one place both permutations can be
//! linked, so the comparison lives here.

use acvm::{AcirField, FieldElement};
use kenter_note::Field;

fn random_field() -> [u8; 32] {
    loop {
        let mut b = [0u8; 32];
        getrandom::getrandom(&mut b).unwrap();
        b[0] &= 0x3f;
        if Field::from_bytes(&b).is_some() {
            return b;
        }
    }
}

/// The circuit's hash: rate 3, the length times 2^64 in the last state
/// element, a permutation after each full block of three, the rest added in,
/// and one more permutation unless the input ended on a full block (or was
/// empty).
fn noir(inputs: &[[u8; 32]]) -> [u8; 32] {
    const RATE: usize = 3;
    let values: Vec<FieldElement> = inputs.iter().map(|b| FieldElement::from_be_bytes_reduce(b)).collect();
    let permute = |s: Vec<FieldElement>| bn254_blackbox_solver::poseidon2_permutation(&s).unwrap();
    let mut state = vec![FieldElement::zero(); 4];
    state[RATE] = FieldElement::from(values.len() as u128) * FieldElement::from(1u128 << 64);
    let full = values.len() / RATE;
    for chunk in values.chunks(RATE).take(full) {
        for (s, v) in state.iter_mut().zip(chunk) {
            *s += *v;
        }
        state = permute(state);
    }
    for (s, v) in state.iter_mut().zip(&values[full * RATE..]) {
        *s += *v;
    }
    if values.is_empty() || values.len() % RATE != 0 {
        state = permute(state);
    }
    state[0].to_be_bytes().try_into().unwrap()
}

fn ours(inputs: &[[u8; 32]]) -> [u8; 32] {
    let values: Vec<Field> = inputs.iter().map(|b| Field::from_bytes(b).unwrap()).collect();
    kenter_note::hash(&values).to_bytes()
}

/// Every length from none to twelve, which covers the lengths the note
/// hashes use (2, 3, 4, 6 and 10) and each way the last block can be
/// filled.
#[test]
fn the_wallets_hash_is_noirs_at_every_length() {
    for len in 0..=12 {
        for _ in 0..200 {
            let inputs: Vec<[u8; 32]> = (0..len).map(|_| random_field()).collect();
            assert_eq!(ours(&inputs), noir(&inputs), "length {len}: {inputs:02x?}");
        }
    }
}

/// The edges of the field: zero, one, and the largest value.
#[test]
fn the_wallets_hash_is_noirs_at_the_edges() {
    let zero = [0u8; 32];
    let mut one = [0u8; 32];
    one[31] = 1;
    let largest: [u8; 32] = {
        let m = "30644e72e131a029b85045b68181585d2833e84879b9709143e1f593f0000000";
        let v: Vec<u8> = (0..64).step_by(2).map(|i| u8::from_str_radix(&m[i..i + 2], 16).unwrap()).collect();
        v.try_into().unwrap()
    };
    let edges = [zero, one, largest];
    for a in edges {
        for b in edges {
            for c in edges {
                for inputs in [&[a][..], &[a, b][..], &[a, b, c][..], &[a, b, c, a][..]] {
                    assert_eq!(ours(inputs), noir(inputs));
                }
            }
        }
    }
}
