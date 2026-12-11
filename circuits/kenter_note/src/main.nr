// Kenter private note.
//
// A note is a commitment in a Merkle tree. This circuit proves that the
// spender owns one note in the tree with the given root, that `nullifier` is
// that note's nullifier, and that the note's secp256k1 key signed this spend.
// It does not show which note.
//
// The note commits to a secp256k1 public key. The key may be on a card: the
// card signs each spend and the key never leaves it. The proof hides which
// key signed.
//
// `context` is what the spend does. The circuit does not interpret it. The
// contract computes it from the call's arguments (who is paid, what fee, or
// which successor commitment), so a proof made for one action verifies for no
// other.
//
// Every hash here is repeated outside the circuit in
// contracts/kenter-private/contract/src/note.rs and must give the same value.
// The tests at the end pin sample values and that crate's tests pin the same.
//
// DEPTH is the depth of the tree: 32, about four thousand million notes in
// one tree. circuits/build.sh builds this file at other depths, for tests,
// by changing that one line.
use poseidon::poseidon2::Poseidon2;

global DEPTH: u32 = 32;

global TAG_OWNER: Field = 11;
global TAG_COMMIT: Field = 12;
global TAG_NULLIFIER: Field = 13;
global TAG_SIGN: Field = 14;

// 16 bytes, big-endian, as one field value. A 32-byte coordinate does not
// fit in a field value, so each is carried as two halves.
fn half(b: [u8; 32], start: u32) -> Field {
    let mut v: Field = 0;
    for i in 0..16 {
        v = v * 256 + b[start + i] as Field;
    }
    v
}

// What a recipient hands out. `nk` is the nullifier secret, held in
// software: a signature differs each time, so it cannot be the nullifier.
fn owner_of(pk_x: [u8; 32], pk_y: [u8; 32], nk: Field) -> Field {
    Poseidon2::hash(
        [TAG_OWNER, half(pk_x, 0), half(pk_x, 16), half(pk_y, 0), half(pk_y, 16), nk],
        6,
    )
}

fn commitment(owner: Field, blind: Field) -> Field {
    Poseidon2::hash([TAG_COMMIT, owner, blind], 3)
}

fn nullifier_of(nk: Field, commitment: Field) -> Field {
    Poseidon2::hash([TAG_NULLIFIER, nk, commitment], 3)
}

// The 32 bytes the card signs.
fn message_of(nullifier: Field, context: Field) -> Field {
    Poseidon2::hash([TAG_SIGN, nullifier, context], 3)
}

fn root_of(leaf: Field, path: [Field; DEPTH], index: [bool; DEPTH]) -> Field {
    let mut node = leaf;
    for i in 0..DEPTH {
        let (left, right) = if index[i] { (path[i], node) } else { (node, path[i]) };
        node = Poseidon2::hash([left, right], 2);
    }
    node
}

fn main(
    nk: Field,
    blind: Field,
    path: [Field; DEPTH],
    index: [bool; DEPTH],
    pk_x: [u8; 32],
    pk_y: [u8; 32],
    sig: [u8; 64],
    root: pub Field,
    nullifier: pub Field,
    context: pub Field,
) {
    let leaf = commitment(owner_of(pk_x, pk_y, nk), blind);
    assert(root_of(leaf, path, index) == root);
    assert(nullifier == nullifier_of(nk, leaf));
    assert(context != 0);
    let message: [u8; 32] = message_of(nullifier, context).to_be_bytes();
    assert(std::ecdsa_secp256k1::verify_signature(pk_x, pk_y, sig, message));
}

// Test key: secp256k1 secret 0x4b656e746572 ("Kenter"). The signature is
// over the sample note's message with context 99, made outside the circuit.
global X: [u8; 32] = [218, 181, 183, 57, 108, 249, 241, 16, 17, 193, 123, 173, 110, 135, 177, 246, 114, 254, 188, 249, 185, 7, 45, 245, 131, 60, 152, 35, 15, 57, 50, 70];
global Y: [u8; 32] = [126, 130, 160, 46, 162, 176, 222, 2, 4, 33, 242, 11, 185, 105, 194, 165, 250, 232, 222, 123, 179, 61, 129, 66, 81, 167, 192, 165, 183, 52, 117, 253];
global SIG: [u8; 64] = [0, 246, 56, 150, 133, 93, 17, 141, 175, 101, 221, 28, 122, 250, 31, 174, 97, 178, 152, 140, 29, 77, 248, 104, 38, 74, 76, 199, 253, 217, 251, 159, 93, 184, 42, 144, 214, 166, 27, 107, 176, 27, 53, 147, 125, 55, 57, 80, 46, 54, 99, 103, 247, 152, 16, 253, 91, 3, 74, 247, 23, 247, 24, 119];

fn sample() -> ([Field; DEPTH], [bool; DEPTH], Field, Field) {
    let path = [7; DEPTH];
    let mut index = [false; DEPTH];
    index[3] = true;
    let leaf = commitment(owner_of(X, Y, 1234), 5678);
    (path, index, root_of(leaf, path, index), nullifier_of(1234, leaf))
}

// The sample note's values, as the contract's crate computes them.
#[test]
fn note_hashes_match_the_contract() {
    let owner = owner_of(X, Y, 1234);
    assert(owner == 0x1802fa7f5f4af93b01f7b9c3803f8a8489b19630a186bbea8eb997c6244a0387);
    let leaf = commitment(owner, 5678);
    assert(leaf == 0x1edd732cc9b43f1b2bdb371666290055027249b32f70d62934b4cf516b1acf5f);
    assert(
        nullifier_of(1234, leaf)
            == 0x20adeebfa4fd613fb336131d858c75f6ae267a82fe2c16dd77ea08b9c52bb30b,
    );
    // An empty pair of positions: the first constant in the contract's table.
    assert(
        Poseidon2::hash([0, 0], 2)
            == 0x0b63a53787021a4a962a452c2921b3663aff1ffd8d5510540f8e659e782956f1,
    );
}

// The two context formats, for a contract whose 32 bytes are all 0x4b, a
// recipient account of all 0x52 and a fee recipient account of all 0x46.
// An address is its kind (0 account, 1 contract) and its two 16-byte halves.
// The circuit never computes a context. These are here so that the format
// has one written definition a second implementation can be checked against.
#[test]
fn context_formats_match_the_contract() {
    let c = 0x4b4b4b4b4b4b4b4b4b4b4b4b4b4b4b4b;
    let r = 0x52525252525252525252525252525252;
    let f = 0x46464646464646464646464646464646;
    let successor = 0x05072825fc7f33e6e7ab285ec09461e021c6dbc9906489e025e678dffabf1705;
    // pay: tag 22, contract, successor commitment
    assert(
        Poseidon2::hash([22, c, c, successor], 4)
            == 0x0302c2cf3ad467c1dd707bb5544fc7355a0f89fdf4f156523def985ccfff2f8e,
    );
    // redeem: tag 21, contract, recipient, fee, fee recipient
    assert(
        Poseidon2::hash([21, c, c, 0, r, r, 1000, 0, f, f], 10)
            == 0x15d962b34e0bf89043d25abb5809dd7c6bb1f37183d515e2f4d76fb92d7c896f,
    );
}

// The same two formats with values that show a layout mistake: each address
// has 32 different bytes, so its halves differ; the recipient is a contract,
// so its kind is 1; the fee does not fit in 64 bits.
#[test]
fn context_formats_match_with_addresses_that_tell_their_halves_apart() {
    let c_hi = 0x0102030405060708090a0b0c0d0e0f10;
    let c_lo = 0x1112131415161718191a1b1c1d1e1f20;
    let r_hi = 0xa0a1a2a3a4a5a6a7a8a9aaabacadaeaf;
    let r_lo = 0xb0b1b2b3b4b5b6b7b8b9babbbcbdbebf;
    let f_hi = 0x404142434445464748494a4b4c4d4e4f;
    let f_lo = 0x505152535455565758595a5b5c5d5e5f;
    let successor = 0x05072825fc7f33e6e7ab285ec09461e021c6dbc9906489e025e678dffabf1705;
    assert(
        Poseidon2::hash([22, c_hi, c_lo, successor], 4)
            == 0x24d8e286c45e06fd753a3460cf33b6233c5c7bec87984f6b2dde58f96a299592,
    );
    // 2^64 + 12345
    let fee = 18446744073709563961;
    assert(
        Poseidon2::hash([21, c_hi, c_lo, 1, r_hi, r_lo, fee, 0, f_hi, f_lo], 10)
            == 0x0e2e1279277c9d11342fa4e3e935a58f5e5542569cdd91b550f3672f18beb375,
    );
}

#[test]
fn spends_with_the_cards_signature() {
    let (path, index, root, nullifier) = sample();
    main(1234, 5678, path, index, X, Y, SIG, root, nullifier, 99);
}

// The signature covers the context, so it cannot be reused for another
// recipient or action.
#[test(should_fail)]
fn refuses_the_signature_under_another_context() {
    let (path, index, root, nullifier) = sample();
    main(1234, 5678, path, index, X, Y, SIG, root, nullifier, 100);
}

// Everything software holds (nk, blind, path) without the card's signature.
#[test(should_fail)]
fn refuses_a_spend_without_a_valid_signature() {
    let (path, index, root, nullifier) = sample();
    let mut bad = SIG;
    bad[40] = bad[40] ^ 1;
    main(1234, 5678, path, index, X, Y, bad, root, nullifier, 99);
}

// A valid signature by a different key does not open this note.
#[test(should_fail)]
fn refuses_another_key() {
    let (path, index, root, nullifier) = sample();
    let mut other = X;
    other[31] = other[31] ^ 1;
    main(1234, 5678, path, index, other, Y, SIG, root, nullifier, 99);
}

#[test(should_fail)]
fn refuses_another_nullifier_secret() {
    let (path, index, root, nullifier) = sample();
    main(1235, 5678, path, index, X, Y, SIG, root, nullifier, 99);
}
