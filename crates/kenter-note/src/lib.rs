//! Private-mode note hashes and tree, as the circuit and the contract
//! compute them.
//!
//! Three places must agree on every hash here: the circuit
//! (`circuits/kenter_note/src/main.nr`), the contract
//! (`contracts/kenter-private/contract/src/note.rs`) and this crate, which
//! is the wallet's. The tests pin the sample values the other two pin, and
//! `crates/kenter-prover` compares this crate's hash with Noir's own on
//! random inputs.
//!
//! The hash is Poseidon2 over the BN254 scalar field, used as Noir's
//! `Poseidon2::hash` uses it. The permutation and the field arithmetic come
//! from published crates; what is written here is the sponge around the
//! permutation and the layout of each hash.
//!
//! Nothing here is secret-aware: values are plain copies. Callers that hold
//! `nk` or a blind wipe their own.

#![forbid(unsafe_code)]

use ark_bn254::Fr;
use ark_ff::{BigInteger, PrimeField};

pub mod tree;

/// A value of the field, always below the modulus.
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub struct Field(Fr);

impl core::fmt::Debug for Field {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        for b in self.to_bytes() {
            write!(f, "{b:02x}")?;
        }
        Ok(())
    }
}

impl Field {
    pub const ZERO: Field = Field(ark_ff::MontFp!("0"));

    /// From 32 bytes, most significant first. `None` if the number is not
    /// below the modulus: the contract refuses such bytes, and two byte
    /// strings must never stand for one value.
    pub fn from_bytes(bytes: &[u8; 32]) -> Option<Field> {
        let v = Fr::from_be_bytes_mod_order(bytes);
        (Field(v).to_bytes() == *bytes).then_some(Field(v))
    }

    /// From 32 bytes that need not be below the modulus, reduced. For
    /// turning the output of a key derivation into a field value. Never for
    /// a value read from outside.
    pub fn from_bytes_reduced(bytes: &[u8; 32]) -> Field {
        Field(Fr::from_be_bytes_mod_order(bytes))
    }

    pub fn from_u128(v: u128) -> Field {
        Field(Fr::from(v))
    }

    /// 32 bytes, most significant first.
    pub fn to_bytes(&self) -> [u8; 32] {
        let mut out = [0u8; 32];
        out.copy_from_slice(&self.0.into_bigint().to_bytes_be());
        out
    }
}

/// Noir's `Poseidon2::hash` of these values.
pub fn hash(inputs: &[Field]) -> Field {
    // A sponge of rate 3 over a state of 4. The last element starts as the
    // number of inputs times 2^64. Inputs are added three at a time, with a
    // permutation after each three and after the last, partial or not. An
    // empty input still gets its permutation.
    let mut state = [Fr::from(0u64); 4];
    state[3] = Fr::from(inputs.len() as u128) * Fr::from(1u128 << 64);
    let mut chunks = inputs.chunks(3).peekable();
    if chunks.peek().is_none() {
        taceo_poseidon2::bn254::t4::permutation_in_place(&mut state);
    }
    for chunk in chunks {
        for (s, v) in state.iter_mut().zip(chunk) {
            *s += v.0;
        }
        taceo_poseidon2::bn254::t4::permutation_in_place(&mut state);
    }
    Field(state[0])
}

/// One node of the tree from its two children.
pub fn hash2(left: &Field, right: &Field) -> Field {
    hash(&[*left, *right])
}

const TAG_OWNER: u128 = 11;
const TAG_COMMITMENT: u128 = 12;
const TAG_NULLIFIER: u128 = 13;
const TAG_MESSAGE: u128 = 14;
const TAG_REDEEM: u128 = 21;
const TAG_PAY: u128 = 22;

/// 32 bytes as two field values, 16 bytes each, most significant first.
/// 32 bytes do not always fit in one.
fn halves(b: &[u8; 32]) -> (Field, Field) {
    let hi = u128::from_be_bytes(b[..16].try_into().unwrap());
    let lo = u128::from_be_bytes(b[16..].try_into().unwrap());
    (Field::from_u128(hi), Field::from_u128(lo))
}

/// What a payer is given to pay a note to: the note key's public point and
/// the nullifier key, hashed together.
pub fn owner(pk_x: &[u8; 32], pk_y: &[u8; 32], nk: &Field) -> Field {
    let (xh, xl) = halves(pk_x);
    let (yh, yl) = halves(pk_y);
    hash(&[Field::from_u128(TAG_OWNER), xh, xl, yh, yl, *nk])
}

/// The leaf: what the tree holds for a note.
pub fn commitment(owner: &Field, blind: &Field) -> Field {
    hash(&[Field::from_u128(TAG_COMMITMENT), *owner, *blind])
}

/// What marks a note spent.
pub fn nullifier(nk: &Field, commitment: &Field) -> Field {
    hash(&[Field::from_u128(TAG_NULLIFIER), *nk, *commitment])
}

/// The 32 bytes the note key signs for one spend.
pub fn message(nullifier: &Field, context: &Field) -> Field {
    hash(&[Field::from_u128(TAG_MESSAGE), *nullifier, *context])
}

/// A Stellar address as the contract hashes it: its kind and its 32 bytes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Address {
    /// An account: the Ed25519 public key of a `G...` address.
    Account([u8; 32]),
    /// A contract: the hash of a `C...` address.
    Contract([u8; 32]),
}

impl Address {
    fn parts(&self) -> (Field, Field, Field) {
        let (kind, raw) = match self {
            Address::Account(k) => (0, k),
            Address::Contract(h) => (1, h),
        };
        let (hi, lo) = halves(raw);
        (Field::from_u128(kind), hi, lo)
    }
}

/// What a `pay` proof is bound to: the contract and the note that takes
/// this one's place. `contract` is the 32 bytes of its `C...` address.
pub fn context_pay(contract: &[u8; 32], successor: &Field) -> Field {
    let (c_hi, c_lo) = halves(contract);
    hash(&[Field::from_u128(TAG_PAY), c_hi, c_lo, *successor])
}

/// What a `redeem` proof is bound to: the contract, who is paid, the fee
/// and who receives the fee. `None` for a negative fee, which the contract
/// refuses.
pub fn context_redeem(contract: &[u8; 32], recipient: &Address, fee: i128, fee_to: &Address) -> Option<Field> {
    if fee < 0 {
        return None;
    }
    let (c_hi, c_lo) = halves(contract);
    let (r_kind, r_hi, r_lo) = recipient.parts();
    let (f_kind, f_hi, f_lo) = fee_to.parts();
    Some(hash(&[
        Field::from_u128(TAG_REDEEM),
        c_hi,
        c_lo,
        r_kind,
        r_hi,
        r_lo,
        Field::from_u128(fee as u128),
        f_kind,
        f_hi,
        f_lo,
    ]))
}
