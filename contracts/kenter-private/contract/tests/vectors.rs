//! The values the circuit's tests pin (`circuits/kenter_note/src/main.nr`,
//! `note_hashes_match_the_contract` and `context_formats_match_the_contract`),
//! computed here. If either side's hash changes, one of the two fails.

use kenter_private::note;
use soroban_sdk::{address_payload::AddressPayload, Address, BytesN, Env, U256};

fn hex(env: &Env, v: &U256) -> String {
    note::bytes(env, v).to_array().iter().map(|b| format!("{b:02x}")).collect()
}

// The spike's test key: secp256k1 secret 0x4b656e746572.
const X: [u8; 32] = [
    218, 181, 183, 57, 108, 249, 241, 16, 17, 193, 123, 173, 110, 135, 177, 246, 114, 254, 188,
    249, 185, 7, 45, 245, 131, 60, 152, 35, 15, 57, 50, 70,
];
const Y: [u8; 32] = [
    126, 130, 160, 46, 162, 176, 222, 2, 4, 33, 242, 11, 185, 105, 194, 165, 250, 232, 222, 123,
    179, 61, 129, 66, 81, 167, 192, 165, 183, 52, 117, 253,
];

#[test]
fn note_hashes_match_the_circuit() {
    let env = Env::default();
    let nk = U256::from_u32(&env, 1234);
    let owner = note::owner(&env, &X, &Y, &nk);
    assert_eq!(hex(&env, &owner), "1802fa7f5f4af93b01f7b9c3803f8a8489b19630a186bbea8eb997c6244a0387");
    let leaf = note::commitment(&env, &owner, &U256::from_u32(&env, 5678));
    assert_eq!(hex(&env, &leaf), "1edd732cc9b43f1b2bdb371666290055027249b32f70d62934b4cf516b1acf5f");
    let nullifier = note::nullifier(&env, &nk, &leaf);
    assert_eq!(hex(&env, &nullifier), "20adeebfa4fd613fb336131d858c75f6ae267a82fe2c16dd77ea08b9c52bb30b");
    let zero = U256::from_u32(&env, 0);
    assert_eq!(
        hex(&env, &note::hash2(&env, &zero, &zero)),
        "0b63a53787021a4a962a452c2921b3663aff1ffd8d5510540f8e659e782956f1"
    );
}

#[test]
fn context_formats_match_the_circuit() {
    let env = Env::default();
    let account = |b: u8| {
        let key = BytesN::from_array(&env, &[b; 32]);
        Address::from_payload(&env, AddressPayload::AccountIdPublicKeyEd25519(key))
    };
    let contract =
        Address::from_payload(&env, AddressPayload::ContractIdHash(BytesN::from_array(&env, &[0x4b; 32])));
    let successor = note::u256(
        &env,
        &[
            0x05, 0x07, 0x28, 0x25, 0xfc, 0x7f, 0x33, 0xe6, 0xe7, 0xab, 0x28, 0x5e, 0xc0, 0x94, 0x61,
            0xe0, 0x21, 0xc6, 0xdb, 0xc9, 0x90, 0x64, 0x89, 0xe0, 0x25, 0xe6, 0x78, 0xdf, 0xfa, 0xbf,
            0x17, 0x05,
        ],
    );
    let pay = note::context_pay(&env, &contract, &successor).unwrap();
    assert_eq!(hex(&env, &pay), "0302c2cf3ad467c1dd707bb5544fc7355a0f89fdf4f156523def985ccfff2f8e");
    let redeem = note::context_redeem(&env, &contract, &account(0x52), 1000, &account(0x46)).unwrap();
    assert_eq!(hex(&env, &redeem), "15d962b34e0bf89043d25abb5809dd7c6bb1f37183d515e2f4d76fb92d7c896f");
    assert!(note::context_redeem(&env, &contract, &account(0x52), -1, &account(0x46)).is_none());
}

/// The same two formats with values that show a layout mistake: each address
/// has 32 different bytes, so its halves differ; the recipient is a
/// contract, so its kind is 1; the fee does not fit in 64 bits.
#[test]
fn context_formats_match_with_addresses_that_tell_their_halves_apart() {
    let env = Env::default();
    let seq = |first: u8| -> BytesN<32> { BytesN::from_array(&env, &core::array::from_fn(|i| first + i as u8)) };
    let contract = Address::from_payload(&env, AddressPayload::ContractIdHash(seq(0x01)));
    let recipient = Address::from_payload(&env, AddressPayload::ContractIdHash(seq(0xa0)));
    let fee_to = Address::from_payload(&env, AddressPayload::AccountIdPublicKeyEd25519(seq(0x40)));
    let successor = note::u256(
        &env,
        &[
            0x05, 0x07, 0x28, 0x25, 0xfc, 0x7f, 0x33, 0xe6, 0xe7, 0xab, 0x28, 0x5e, 0xc0, 0x94, 0x61,
            0xe0, 0x21, 0xc6, 0xdb, 0xc9, 0x90, 0x64, 0x89, 0xe0, 0x25, 0xe6, 0x78, 0xdf, 0xfa, 0xbf,
            0x17, 0x05,
        ],
    );
    let pay = note::context_pay(&env, &contract, &successor).unwrap();
    assert_eq!(hex(&env, &pay), "24d8e286c45e06fd753a3460cf33b6233c5c7bec87984f6b2dde58f96a299592");
    let fee = (1i128 << 64) + 12345;
    let redeem = note::context_redeem(&env, &contract, &recipient, fee, &fee_to).unwrap();
    assert_eq!(hex(&env, &redeem), "0e2e1279277c9d11342fa4e3e935a58f5e5542569cdd91b550f3672f18beb375");
}
