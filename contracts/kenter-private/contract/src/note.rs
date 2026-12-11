//! The hashes of the private mode, outside the circuit.
//!
//! Every function here has a counterpart in `circuits/kenter_note/src/main.nr`
//! and must give the same value bit for bit. The circuit's tests pin sample
//! values and `tests/vectors.rs` pins the same ones here.
//!
//! The contract uses `hash2` (the tree) and the two context hashes. The rest
//! is what a wallet computes: the contract never sees an owner value, a
//! nullifier secret or a key.

use soroban_poseidon::poseidon2_hash;
use soroban_sdk::{
    address_payload::AddressPayload, crypto::BnScalar, Address, Bytes, BytesN, Env, Vec, U256,
};

pub const TAG_OWNER: u32 = 11;
pub const TAG_COMMIT: u32 = 12;
pub const TAG_NULLIFIER: u32 = 13;
pub const TAG_SIGN: u32 = 14;
pub const TAG_REDEEM: u32 = 21;
pub const TAG_PAY: u32 = 22;

/// The BN254 scalar field modulus, big-endian.
pub const MODULUS: [u8; 32] = [
    0x30, 0x64, 0x4e, 0x72, 0xe1, 0x31, 0xa0, 0x29, 0xb8, 0x50, 0x45, 0xb6, 0x81, 0x81, 0x58, 0x5d,
    0x28, 0x33, 0xe8, 0x48, 0x79, 0xb9, 0x70, 0x91, 0x43, 0xe1, 0xf5, 0x93, 0xf0, 0x00, 0x00, 0x01,
];

pub fn u256(env: &Env, bytes: &[u8; 32]) -> U256 {
    U256::from_be_bytes(env, &Bytes::from_array(env, bytes))
}

/// A field value from 32 bytes. `None` when the bytes are not below the
/// modulus: the same element written as itself plus the modulus is a
/// different byte string, and accepting both would let one note be spent
/// twice.
pub fn field(env: &Env, bytes: &BytesN<32>) -> Option<U256> {
    let v = u256(env, &bytes.to_array());
    if v < u256(env, &MODULUS) {
        Some(v)
    } else {
        None
    }
}

pub fn bytes(env: &Env, v: &U256) -> BytesN<32> {
    let mut out = [0u8; 32];
    v.to_be_bytes().copy_into_slice(&mut out);
    BytesN::from_array(env, &out)
}

/// Poseidon2 as the circuit's `Poseidon2::hash(inputs, inputs.len())`.
pub fn hash(env: &Env, inputs: &[U256]) -> U256 {
    let mut v = Vec::new(env);
    for i in inputs {
        v.push_back(i.clone());
    }
    poseidon2_hash::<4, BnScalar>(env, &v)
}

/// One node of the tree from its two children.
pub fn hash2(env: &Env, left: &U256, right: &U256) -> U256 {
    hash(env, &[left.clone(), right.clone()])
}

/// 32 bytes as two field values, 16 bytes each, most significant first.
/// 32 bytes do not always fit in one field value.
pub fn halves(env: &Env, b: &[u8; 32]) -> (U256, U256) {
    let mut hi = [0u8; 16];
    let mut lo = [0u8; 16];
    hi.copy_from_slice(&b[..16]);
    lo.copy_from_slice(&b[16..]);
    (
        U256::from_u128(env, u128::from_be_bytes(hi)),
        U256::from_u128(env, u128::from_be_bytes(lo)),
    )
}

/// An address as three field values: its kind (0 for an account, 1 for a
/// contract) and the two halves of its 32 bytes.
pub fn address_parts(env: &Env, a: &Address) -> Option<(U256, U256, U256)> {
    let (kind, raw) = match a.to_payload()? {
        AddressPayload::AccountIdPublicKeyEd25519(k) => (0u32, k),
        AddressPayload::ContractIdHash(h) => (1u32, h),
    };
    let (hi, lo) = halves(env, &raw.to_array());
    Some((U256::from_u32(env, kind), hi, lo))
}

/// What a redeem proof is bound to: this contract, who is paid, the fee and
/// who receives the fee. The contract computes it from the call's arguments,
/// so a proof made for one recipient verifies for no other.
pub fn context_redeem(
    env: &Env,
    contract: &Address,
    recipient: &Address,
    fee: i128,
    fee_to: &Address,
) -> Option<U256> {
    if fee < 0 {
        return None;
    }
    let (_, c_hi, c_lo) = address_parts(env, contract)?;
    let (r_kind, r_hi, r_lo) = address_parts(env, recipient)?;
    let (f_kind, f_hi, f_lo) = address_parts(env, fee_to)?;
    Some(hash(
        env,
        &[
            U256::from_u32(env, TAG_REDEEM),
            c_hi,
            c_lo,
            r_kind,
            r_hi,
            r_lo,
            U256::from_u128(env, fee as u128),
            f_kind,
            f_hi,
            f_lo,
        ],
    ))
}

/// What a pay proof is bound to: this contract and the successor commitment.
pub fn context_pay(env: &Env, contract: &Address, successor: &U256) -> Option<U256> {
    let (_, c_hi, c_lo) = address_parts(env, contract)?;
    Some(hash(
        env,
        &[U256::from_u32(env, TAG_PAY), c_hi, c_lo, successor.clone()],
    ))
}

/// What a recipient hands out: a hash of the note's secp256k1 public key and
/// its nullifier secret.
pub fn owner(env: &Env, pk_x: &[u8; 32], pk_y: &[u8; 32], nk: &U256) -> U256 {
    let (x_hi, x_lo) = halves(env, pk_x);
    let (y_hi, y_lo) = halves(env, pk_y);
    hash(
        env,
        &[U256::from_u32(env, TAG_OWNER), x_hi, x_lo, y_hi, y_lo, nk.clone()],
    )
}

/// The leaf in the tree.
pub fn commitment(env: &Env, owner: &U256, blind: &U256) -> U256 {
    hash(env, &[U256::from_u32(env, TAG_COMMIT), owner.clone(), blind.clone()])
}

pub fn nullifier(env: &Env, nk: &U256, commitment: &U256) -> U256 {
    hash(env, &[U256::from_u32(env, TAG_NULLIFIER), nk.clone(), commitment.clone()])
}

/// The 32 bytes the note's key signs for one spend.
pub fn message(env: &Env, nullifier: &U256, context: &U256) -> U256 {
    hash(env, &[U256::from_u32(env, TAG_SIGN), nullifier.clone(), context.clone()])
}
