//! The values the circuit and the contract pin
//! (`circuits/kenter_note/src/main.nr`, `contracts/kenter-private/contract/tests/vectors.rs`),
//! and the contract's fixtures, computed here.

use kenter_note::{tree, Address, Field};

fn hex(v: &Field) -> String {
    v.to_bytes().iter().map(|b| format!("{b:02x}")).collect()
}

fn unhex(s: &str) -> [u8; 32] {
    let s = s.trim().trim_matches('"').trim_start_matches("0x");
    let v: Vec<u8> = (0..64).step_by(2).map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap()).collect();
    v.try_into().unwrap()
}

fn field(s: &str) -> Field {
    Field::from_bytes(&unhex(s)).unwrap()
}

// The spike's test key: secp256k1 secret 0x4b656e746572.
const X: [u8; 32] = [
    218, 181, 183, 57, 108, 249, 241, 16, 17, 193, 123, 173, 110, 135, 177, 246, 114, 254, 188, 249, 185, 7, 45, 245,
    131, 60, 152, 35, 15, 57, 50, 70,
];
const Y: [u8; 32] = [
    126, 130, 160, 46, 162, 176, 222, 2, 4, 33, 242, 11, 185, 105, 194, 165, 250, 232, 222, 123, 179, 61, 129, 66, 81,
    167, 192, 165, 183, 52, 117, 253,
];

#[test]
fn note_hashes_match_the_circuit_and_the_contract() {
    let nk = Field::from_u128(1234);
    let owner = kenter_note::owner(&X, &Y, &nk);
    assert_eq!(hex(&owner), "1802fa7f5f4af93b01f7b9c3803f8a8489b19630a186bbea8eb997c6244a0387");
    let leaf = kenter_note::commitment(&owner, &Field::from_u128(5678));
    assert_eq!(hex(&leaf), "1edd732cc9b43f1b2bdb371666290055027249b32f70d62934b4cf516b1acf5f");
    let nullifier = kenter_note::nullifier(&nk, &leaf);
    assert_eq!(hex(&nullifier), "20adeebfa4fd613fb336131d858c75f6ae267a82fe2c16dd77ea08b9c52bb30b");
    assert_eq!(
        hex(&kenter_note::hash2(&Field::ZERO, &Field::ZERO)),
        "0b63a53787021a4a962a452c2921b3663aff1ffd8d5510540f8e659e782956f1"
    );
}

#[test]
fn context_formats_match_the_circuit_and_the_contract() {
    let contract = [0x4b; 32];
    let successor = field("05072825fc7f33e6e7ab285ec09461e021c6dbc9906489e025e678dffabf1705");
    assert_eq!(
        hex(&kenter_note::context_pay(&contract, &successor)),
        "0302c2cf3ad467c1dd707bb5544fc7355a0f89fdf4f156523def985ccfff2f8e"
    );
    let redeem =
        kenter_note::context_redeem(&contract, &Address::Account([0x52; 32]), 1000, &Address::Account([0x46; 32]));
    assert_eq!(hex(&redeem.unwrap()), "15d962b34e0bf89043d25abb5809dd7c6bb1f37183d515e2f4d76fb92d7c896f");
    assert!(kenter_note::context_redeem(&contract, &Address::Account([0x52; 32]), -1, &Address::Account([0x46; 32]))
        .is_none());
}

/// A second pair of contexts, chosen so that no layout mistake cancels
/// out: every address has 32 different bytes, so its two halves differ; the
/// recipient is a contract, so its kind is 1; the fee does not fit in 64
/// bits.
#[test]
fn context_formats_match_with_addresses_that_tell_their_halves_apart() {
    let seq = |first: u8| -> [u8; 32] { core::array::from_fn(|i| first + i as u8) };
    let contract = seq(0x01);
    let successor = field("05072825fc7f33e6e7ab285ec09461e021c6dbc9906489e025e678dffabf1705");
    assert_eq!(hex(&kenter_note::context_pay(&contract, &successor)), "24d8e286c45e06fd753a3460cf33b6233c5c7bec87984f6b2dde58f96a299592");
    let fee = (1i128 << 64) + 12345;
    let redeem =
        kenter_note::context_redeem(&contract, &Address::Contract(seq(0xa0)), fee, &Address::Account(seq(0x40)));
    assert_eq!(hex(&redeem.unwrap()), "0e2e1279277c9d11342fa4e3e935a58f5e5542569cdd91b550f3672f18beb375");
}

#[test]
fn bytes_not_below_the_modulus_are_not_a_field_value() {
    // The modulus itself, and the modulus less one.
    let modulus = unhex("30644e72e131a029b85045b68181585d2833e84879b9709143e1f593f0000001");
    assert!(Field::from_bytes(&modulus).is_none());
    assert!(Field::from_bytes(&[0xff; 32]).is_none());
    let mut below = modulus;
    below[31] = 0;
    assert_eq!(Field::from_bytes(&below).unwrap().to_bytes(), below);
    assert_eq!(Field::from_bytes_reduced(&modulus), Field::ZERO);
}

const FIXTURES: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/../../contracts/kenter-private/contract/tests/fixtures");

fn fixture_line(file: &str, name: &str, sep: &str) -> String {
    let text = std::fs::read_to_string(format!("{FIXTURES}/{file}")).unwrap();
    text.lines().find_map(|l| l.strip_prefix(&format!("{name}{sep}"))).unwrap_or_else(|| panic!("{name}")).trim().to_string()
}

/// The contract's fixture scenario: four leaves in a tree of depth 32.
#[test]
fn the_tree_gives_the_fixtures_roots_and_paths() {
    let leaf = |n: &str| field(&fixture_line("scenario.txt", n, " = "));
    let leaves = [leaf("commit_a"), leaf("commit_d"), leaf("commit_b"), leaf("commit_c")];
    assert_eq!(tree::root(32, &leaves), Some(leaf("final_root")));
    assert_eq!(tree::root(32, &leaves[..2]), Some(leaf("pay1_root")));
    assert_eq!(tree::root(32, &leaves[..3]), Some(leaf("pay2_root")));

    // The path the contract's tool wrote for the redeemed note, the fourth.
    let listed = fixture_line("redeem.toml", "path", " = ");
    let listed: Vec<Field> = listed.trim_matches(['[', ']']).split(',').map(field).collect();
    let (root, path) = tree::root_and_path(32, &leaves, Some(3)).unwrap();
    assert_eq!(path, listed);
    assert_eq!(root, leaf("redeem_root"));
    assert_eq!(tree::root_from_path(&leaves[3], 3, &path), root);
}

#[test]
fn the_tree_refuses_what_does_not_fit() {
    let one = [Field::from_u128(1)];
    assert!(tree::root(0, &one).is_none());
    assert!(tree::root(33, &one).is_none());
    assert!(tree::root(1, &[one[0]; 3]).is_none());
    assert!(tree::root_and_path(4, &one, Some(1)).is_none());
    // An empty tree's root is the empty subtree of its depth.
    assert_eq!(tree::root(2, &[]), Some(tree::empty_subtrees(2)[2]));
}
