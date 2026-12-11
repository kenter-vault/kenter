//! Keys and secrets for private-mode notes.
//!
//! A private-mode note commits to three things: a secp256k1 public key, a
//! nullifier key `nk`, and a blind. Spending it takes a signature by that
//! key over the spend's message, checked inside the proof, so nobody
//! outside learns which key signed.
//!
//! # The note key
//!
//! One secp256k1 key per note, at an index `n` that is never used twice:
//!
//! | Scheme | Path | |
//! |---|---|---|
//! | spend | `m/44'/148'/1'/n` | the key stays in the vault |
//! | bearer | `m/43'/60'/1581'/148'/n'` | the key can be exported, to hand the note on |
//!
//! The spend path's last level is **unhardened**, so the wallet derives
//! every spend note's public key from the account's extended public key
//! ([`SpendAccount`]), read once, without the seed or the card. On a card
//! each key would otherwise take about half a second, and a restore scan of
//! 2,000 indexes about 18 minutes. The price: anyone holding the extended
//! public key and one spend private key could compute every other spend
//! key. Spend keys never leave a card, and in software they are as exposed
//! as the seed. Bearer keys are exported by design, so their path stays
//! hardened throughout.
//!
//! This is **BIP32 over secp256k1**, from the master that `"Bitcoin seed"`
//! gives. It shares nothing with the Ed25519 owner keys at `m/44'/148'/n'`,
//! which are SLIP-0010 from `"ed25519 seed"`: the prefixes look alike and
//! the trees are different trees.
//!
//! The bearer path sits under `m/43'/60'/1581'` because that is the one
//! subtree a Keycard will export a private key from. A software vault can
//! export anything; the path is kept the same so a seed gives the same
//! notes in either custody.
//!
//! The path is not part of the note. A note commits to the public key
//! only, so the paths could change without touching the circuit or the
//! contract.
//!
//! # nk and the blind
//!
//! Neither can live on a card, which cannot compute the note hashes. Both
//! come from one 32-byte secret, the BIP85 child at
//! [`PRIVATE_SECRET_INDEX`], which a card exports behind its PIN as it does
//! the store keys. Whoever holds that secret can tell when the wallet's
//! notes are spent. They cannot spend a note whose key is on a card.
//!
//! `nk` depends on the scheme and on `n`. The blind of a note the wallet
//! deposits itself depends on those and on the contract. Neither rests on
//! `n` being used once: a spend note and a bearer note at the same `n`
//! share nothing, so handing on the bearer one gives away nothing about
//! the other, and a reused `n` cannot put one commitment in two contracts. The blind of a note received from
//! someone else is chosen by the payer and is not derived here.

use hmac::{Hmac, Mac};
use sha2::Sha512;
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

use crate::bip85::{hex_key_path, Bip85};
use crate::{Result, VaultError};

/// Index of the private-mode secret under BIP85's HEX application.
pub const PRIVATE_SECRET_INDEX: u32 = 4;

const HARDENED_44: u32 = 44;
const STELLAR: u32 = 148;
/// The account under `m/44'/148'` that holds spend-only note keys.
const PRIVATE_ACCOUNT: u32 = 1;
/// `m/43'/60'/1581'`: the subtree a Keycard exports private keys from.
const EXPORTABLE: [u32; 3] = [43, 60, 1581];

/// Whether a note's key may leave the vault.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum NoteScheme {
    /// The key signs in the vault and is never exported.
    Spend,
    /// The key can be exported, so the note can be handed on offline. In a
    /// card, any session with the PIN can export it.
    Bearer,
}

impl NoteScheme {
    /// The byte that stands for the scheme in derivations and records.
    pub fn tag(self) -> u8 {
        match self {
            NoteScheme::Spend => 0,
            NoteScheme::Bearer => 1,
        }
    }

    pub fn from_tag(tag: u8) -> Option<Self> {
        match tag {
            0 => Some(NoteScheme::Spend),
            1 => Some(NoteScheme::Bearer),
            _ => None,
        }
    }
}

/// BIP32's mark of a hardened index.
pub const HARDENED: u32 = 0x8000_0000;

/// The spend account `m/44'/148'/1'`, as hardened indexes: the parent of
/// every spend note key.
pub const SPEND_ACCOUNT_PATH: [u32; 3] = [HARDENED | HARDENED_44, HARDENED | STELLAR, HARDENED | PRIVATE_ACCOUNT];

/// The note key's path as BIP32 indexes, hardened ones with [`HARDENED`]
/// set: the spend account then `n` unhardened, or the bearer subtree with
/// every element hardened.
pub fn note_key_path(scheme: NoteScheme, n: u32) -> Vec<u32> {
    match scheme {
        NoteScheme::Spend => [&SPEND_ACCOUNT_PATH[..], &[n]].concat(),
        NoteScheme::Bearer => [EXPORTABLE[0], EXPORTABLE[1], EXPORTABLE[2], STELLAR, n].iter().map(|l| HARDENED | l).collect(),
    }
}

/// The spend account's extended public key: its public key (compressed)
/// and chain code. From it, every spend note's public key, with no seed and
/// no card. Not a secret that spends anything, but it names every spend
/// note's key for good, so it is kept sealed with the notes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SpendAccount {
    pub public: [u8; 33],
    pub chain_code: [u8; 32],
}

impl SpendAccount {
    /// From a card's EXPORT KEY reply parts: an uncompressed or compressed
    /// public key, and the chain code. Refuses a point not on the curve.
    pub fn from_parts(public: &[u8], chain_code: &[u8]) -> Result<Self> {
        let vk = k256::ecdsa::VerifyingKey::from_sec1_bytes(public).map_err(|_| VaultError::Crypto)?;
        let mut out = SpendAccount { public: [0; 33], chain_code: [0; 32] };
        out.public.copy_from_slice(vk.to_sec1_point(true).as_bytes());
        if chain_code.len() != 32 {
            return Err(VaultError::Crypto2(format!("a chain code is 32 bytes, not {}", chain_code.len())));
        }
        out.chain_code.copy_from_slice(chain_code);
        Ok(out)
    }

    /// The public key of spend note `n`: BIP32's unhardened public step,
    /// `IL·G + K` with `IL` from `HMAC-SHA512(chain code, K ‖ n)`.
    pub fn child(&self, n: u32) -> Result<NotePublic> {
        use hmac::Mac;
        use k256::elliptic_curve::ops::Reduce;
        use k256::{FieldBytes, ProjectivePoint, Scalar};
        if n & HARDENED != 0 {
            return Err(VaultError::Crypto2("a note index must be below 2^31".into()));
        }
        let mut mac = Hmac::<Sha512>::new_from_slice(&self.chain_code).map_err(|_| VaultError::Crypto)?;
        mac.update(&self.public);
        mac.update(&n.to_be_bytes());
        let i = mac.finalize().into_bytes();
        let mut il = [0u8; 32];
        il.copy_from_slice(&i[..32]);
        let il = <Scalar as Reduce<FieldBytes>>::reduce(&FieldBytes::from(il));
        let parent = k256::ecdsa::VerifyingKey::from_sec1_bytes(&self.public).map_err(|_| VaultError::Crypto)?;
        let point = ProjectivePoint::GENERATOR * il + ProjectivePoint::from(*parent.as_affine());
        let child = k256::ecdsa::VerifyingKey::from_affine(point.to_affine()).map_err(|_| VaultError::Crypto)?;
        let encoded = child.to_sec1_point(false);
        let (Some(x), Some(y)) = (encoded.x(), encoded.y()) else {
            return Err(VaultError::Crypto);
        };
        let mut out = NotePublic { x: [0; 32], y: [0; 32] };
        out.x.copy_from_slice(x);
        out.y.copy_from_slice(y);
        Ok(out)
    }

    /// 65 bytes, for storing: the public key, then the chain code.
    pub fn to_bytes(&self) -> [u8; 65] {
        let mut out = [0u8; 65];
        out[..33].copy_from_slice(&self.public);
        out[33..].copy_from_slice(&self.chain_code);
        out
    }

    pub fn from_bytes(bytes: &[u8]) -> Result<Self> {
        if bytes.len() != 65 {
            return Err(VaultError::Crypto2("a stored spend account is 65 bytes".into()));
        }
        Self::from_parts(&bytes[..33], &bytes[33..])
    }
}

/// The spend account's extended public key, from a seed.
pub(crate) fn spend_account_from_seed(seed: &[u8]) -> Result<SpendAccount> {
    let raw: Vec<u32> = SPEND_ACCOUNT_PATH.iter().map(|l| l & !HARDENED).collect();
    let (key, chain) = crate::bip85::bip32_key_and_chain(seed, &raw)?;
    let sk = k256::ecdsa::SigningKey::from_slice(key.as_slice()).map_err(|_| VaultError::Crypto)?;
    SpendAccount::from_parts(sk.verifying_key().to_sec1_point(true).as_bytes(), &chain)
}

/// A note key's public point, as the note hash takes it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct NotePublic {
    pub x: [u8; 32],
    pub y: [u8; 32],
}

/// A value that must not be shown or left behind: `nk`, a blind, or an
/// exported note key. 32 bytes, wiped when dropped, never printed.
///
/// As `nk` or a blind it is a field value: its first byte is zero, which
/// keeps it below the field's modulus without any arithmetic here.
#[derive(Clone, PartialEq, Eq, Zeroize, ZeroizeOnDrop)]
pub struct NoteSecret([u8; 32]);

impl NoteSecret {
    pub fn from_bytes(bytes: [u8; 32]) -> Self {
        NoteSecret(bytes)
    }
    pub fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }
}

impl core::fmt::Debug for NoteSecret {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("NoteSecret(..)")
    }
}

/// The secret every `nk` and every own-deposit blind is derived from.
#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct PrivateSecret([u8; 32]);

impl core::fmt::Debug for PrivateSecret {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("PrivateSecret(..)")
    }
}

impl PrivateSecret {
    /// From a vault: the BIP85 child at [`PRIVATE_SECRET_INDEX`]. Works for
    /// a software vault and for a card alike.
    pub fn from_vault<V: Bip85>(vault: &mut V, credential: &[u8]) -> Result<Self> {
        let e = vault.bip85_entropy(&hex_key_path(PRIVATE_SECRET_INDEX), 32, credential)?;
        let mut out = [0u8; 32];
        out.copy_from_slice(&e);
        Ok(PrivateSecret(out))
    }

    fn derive(&self, label: &[u8], parts: &[&[u8]]) -> Result<NoteSecret> {
        let mut mac = Hmac::<Sha512>::new_from_slice(&self.0).map_err(|_| VaultError::Crypto)?;
        mac.update(label);
        for p in parts {
            mac.update(p);
        }
        let mut full = mac.finalize().into_bytes();
        // 31 bytes of it, behind a zero byte: 248 bits, always a field value.
        let mut out = [0u8; 32];
        out[1..].copy_from_slice(&full[..31]);
        full.zeroize();
        Ok(NoteSecret(out))
    }

    /// The nullifier key of note `n` in `scheme`.
    pub fn nk(&self, scheme: NoteScheme, n: u32) -> Result<NoteSecret> {
        self.derive(b"kenter private nk v1", &[&[scheme.tag()], &n.to_be_bytes()])
    }

    /// The blind of note `n` when this wallet deposits it into `contract`
    /// (the 32 bytes of the contract's address).
    pub fn deposit_blind(&self, scheme: NoteScheme, contract: &[u8; 32], n: u32) -> Result<NoteSecret> {
        self.derive(b"kenter private blind v1", &[&[scheme.tag()], contract, &n.to_be_bytes()])
    }
}

/// A vault that holds private-mode note keys.
///
/// `credential` is the vault's unlock secret, as elsewhere. `&mut self` for
/// the reason [`crate::DerivingVault`] gives: a card exchanges messages to
/// answer.
pub trait NoteKeys {
    /// The public point of note key `n`.
    fn note_public(&mut self, scheme: NoteScheme, n: u32, credential: &[u8]) -> Result<NotePublic>;

    /// The spend account's extended public key, from which every spend
    /// note's public key follows ([`SpendAccount::child`]). A wallet reads
    /// it once and keeps it, so that spend keys need the vault only to sign.
    fn spend_account(&mut self, credential: &[u8]) -> Result<SpendAccount>;

    /// Whether this vault makes bearer notes. A card does not yet: its
    /// bearer keys are hardened, so a restore scan would ask it for each one
    /// at half a second a key, and hand-off from a card is not built. Where
    /// this is false the seed scan looks for spend notes only, and every
    /// bearer key is refused, so none is made that the scan would miss.
    fn makes_bearer_notes(&self) -> bool {
        true
    }

    /// The public points of several note keys. The same answers as asking
    /// one at a time; a vault that has to open a sealed seed to answer
    /// opens it once.
    fn note_publics(&mut self, keys: &[(NoteScheme, u32)], credential: &[u8]) -> Result<Vec<NotePublic>> {
        keys.iter().map(|(scheme, n)| self.note_public(*scheme, *n, credential)).collect()
    }

    /// Signs a spend's message with note key `n`: the 32 bytes as given,
    /// not hashed again. Returns r then s, with s in the lower half of its
    /// range, which is the only form the circuit accepts.
    fn sign_note(&mut self, scheme: NoteScheme, n: u32, message: &[u8; 32], credential: &[u8]) -> Result<[u8; 64]>;

    /// The private key of bearer note `n`, to hand the note on. Refused for
    /// a spend note in every vault.
    fn export_note_key(&mut self, n: u32, credential: &[u8]) -> Result<NoteSecret>;
}

/// The public point of a secp256k1 private key.
pub fn public_of(key: &[u8; 32]) -> Result<NotePublic> {
    let sk = k256::ecdsa::SigningKey::from_slice(key).map_err(|_| VaultError::Crypto)?;
    let point = sk.verifying_key().to_sec1_point(false);
    let (Some(x), Some(y)) = (point.x(), point.y()) else {
        return Err(VaultError::Crypto);
    };
    let mut out = NotePublic { x: [0; 32], y: [0; 32] };
    out.x.copy_from_slice(x);
    out.y.copy_from_slice(y);
    Ok(out)
}

/// Signs 32 bytes as given with a secp256k1 private key. Deterministic
/// (RFC 6979), s low.
pub fn sign_with(key: &[u8; 32], message: &[u8; 32]) -> Result<[u8; 64]> {
    use k256::ecdsa::signature::hazmat::PrehashSigner;
    let sk = k256::ecdsa::SigningKey::from_slice(key).map_err(|_| VaultError::Crypto)?;
    let sig: k256::ecdsa::Signature = sk.sign_prehash(message).map_err(|_| VaultError::Crypto)?;
    let sig = sig.normalize_s();
    let mut out = [0u8; 64];
    out.copy_from_slice(&sig.to_bytes());
    Ok(out)
}

/// Whether `sig` is what the circuit accepts from `public` over `message`:
/// a valid signature over the 32 bytes as given, with s low.
pub fn verifies(public: &NotePublic, message: &[u8; 32], sig: &[u8; 64]) -> bool {
    use k256::ecdsa::signature::hazmat::PrehashVerifier;
    let mut sec1 = [4u8; 65];
    sec1[1..33].copy_from_slice(&public.x);
    sec1[33..].copy_from_slice(&public.y);
    let (Ok(vk), Ok(sig)) = (k256::ecdsa::VerifyingKey::from_sec1_bytes(&sec1), k256::ecdsa::Signature::from_slice(sig))
    else {
        return false;
    };
    sig.normalize_s() == sig && vk.verify_prehash(message, &sig).is_ok()
}

/// The note key at a path, from a seed. For vaults that hold the seed.
pub(crate) fn key_from_seed(seed: &[u8], scheme: NoteScheme, n: u32) -> Result<Zeroizing<[u8; 32]>> {
    if n >= HARDENED {
        return Err(VaultError::Crypto2("a note index must be below 2^31".into()));
    }
    let raw: Vec<u32> = note_key_path(scheme, n).iter().map(|l| l & !HARDENED).collect();
    match scheme {
        NoteScheme::Spend => crate::bip85::bip32_private_key_then_normal(seed, &raw[..3], n),
        NoteScheme::Bearer => crate::bip85::bip32_private_key(seed, &raw),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use kenter_note::Field;

    // The key the circuit's tests use: secp256k1 secret 0x4b656e746572, its
    // public point, and its signature over the sample spend's message
    // (circuits/kenter_note/src/main.nr: X, Y, SIG).
    const X: [u8; 32] = [
        218, 181, 183, 57, 108, 249, 241, 16, 17, 193, 123, 173, 110, 135, 177, 246, 114, 254, 188, 249, 185, 7, 45,
        245, 131, 60, 152, 35, 15, 57, 50, 70,
    ];
    const Y: [u8; 32] = [
        126, 130, 160, 46, 162, 176, 222, 2, 4, 33, 242, 11, 185, 105, 194, 165, 250, 232, 222, 123, 179, 61, 129, 66,
        81, 167, 192, 165, 183, 52, 117, 253,
    ];
    const SIG: [u8; 64] = [
        0, 246, 56, 150, 133, 93, 17, 141, 175, 101, 221, 28, 122, 250, 31, 174, 97, 178, 152, 140, 29, 77, 248, 104,
        38, 74, 76, 199, 253, 217, 251, 159, 93, 184, 42, 144, 214, 166, 27, 107, 176, 27, 53, 147, 125, 55, 57, 80,
        46, 54, 99, 103, 247, 152, 16, 253, 91, 3, 74, 247, 23, 247, 24, 119,
    ];

    fn circuit_key() -> [u8; 32] {
        let mut k = [0u8; 32];
        k[26..].copy_from_slice(&[0x4b, 0x65, 0x6e, 0x74, 0x65, 0x72]);
        k
    }

    #[test]
    fn the_public_point_is_the_circuits() {
        let p = public_of(&circuit_key()).unwrap();
        assert_eq!((p.x, p.y), (X, Y));
    }

    /// The circuit's own tests accept SIG for the sample note under context
    /// 99. SIG verifies here over the message this code computes, taken as
    /// 32 bytes and not hashed again, and so does the signature made here.
    /// So what this signs is what the circuit checks. The two signatures
    /// differ in their bytes only because they were made with different
    /// nonces.
    #[test]
    fn it_signs_the_message_the_circuit_checks() {
        use k256::ecdsa::signature::hazmat::PrehashVerifier;
        let nk = Field::from_u128(1234);
        let leaf = kenter_note::commitment(&kenter_note::owner(&X, &Y, &nk), &Field::from_u128(5678));
        let nullifier = kenter_note::nullifier(&nk, &leaf);
        let message = kenter_note::message(&nullifier, &Field::from_u128(99)).to_bytes();

        let vk = *k256::ecdsa::SigningKey::from_slice(&circuit_key()).unwrap().verifying_key();
        let circuits = k256::ecdsa::Signature::from_slice(&SIG).unwrap();
        vk.verify_prehash(&message, &circuits).expect("the circuit's signature, over this message");
        let ours = sign_with(&circuit_key(), &message).unwrap();
        vk.verify_prehash(&message, &k256::ecdsa::Signature::from_slice(&ours).unwrap()).expect("ours");
        // Over another message neither verifies.
        let other = kenter_note::message(&nullifier, &Field::from_u128(100)).to_bytes();
        assert!(vk.verify_prehash(&other, &circuits).is_err());
        // Signing is deterministic.
        assert_eq!(sign_with(&circuit_key(), &message).unwrap(), ours);
    }

    #[test]
    fn a_high_s_or_another_key_or_message_does_not_verify() {
        // The group order, big-endian.
        const ORDER: [u8; 32] = [
            0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xfe, 0xba, 0xae,
            0xdc, 0xe6, 0xaf, 0x48, 0xa0, 0x3b, 0xbf, 0xd2, 0x5e, 0x8c, 0xd0, 0x36, 0x41, 0x41,
        ];
        let public = NotePublic { x: X, y: Y };
        let message = [5u8; 32];
        let sig = sign_with(&circuit_key(), &message).unwrap();
        assert!(verifies(&public, &message, &sig));
        assert!(!verifies(&public, &[6u8; 32], &sig));
        let mut other = [0u8; 32];
        other[31] = 2;
        assert!(!verifies(&public_of(&other).unwrap(), &message, &sig));
        // The same signature with s replaced by order - s: valid ECDSA,
        // not what the circuit takes.
        let mut high = sig;
        let mut borrow = 0i16;
        for i in (0..32).rev() {
            let d = ORDER[i] as i16 - sig[32 + i] as i16 - borrow;
            borrow = (d < 0) as i16;
            high[32 + i] = (d & 0xff) as u8;
        }
        assert!(!verifies(&public, &message, &high));
    }

    #[test]
    fn s_is_always_in_the_lower_half() {
        // Half the group order, big-endian.
        const HALF: [u8; 32] = [
            0x7f, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x5d, 0x57,
            0x6e, 0x73, 0x57, 0xa4, 0x50, 0x1d, 0xdf, 0xe9, 0x2f, 0x46, 0x68, 0x1b, 0x20, 0xa0,
        ];
        for i in 0..64u8 {
            let sig = sign_with(&circuit_key(), &[i; 32]).unwrap();
            assert!(sig[32..] <= HALF[..], "message {i}");
        }
    }

    #[test]
    fn the_two_schemes_and_each_index_give_different_paths() {
        let h = |l: u32| HARDENED | l;
        assert_eq!(note_key_path(NoteScheme::Spend, 7), [h(44), h(148), h(1), 7], "the last level unhardened");
        assert_eq!(note_key_path(NoteScheme::Bearer, 7), [h(43), h(60), h(1581), h(148), h(7)]);
        let seed = [9u8; 64];
        let a = key_from_seed(&seed, NoteScheme::Spend, 0).unwrap();
        let b = key_from_seed(&seed, NoteScheme::Spend, 1).unwrap();
        let c = key_from_seed(&seed, NoteScheme::Bearer, 0).unwrap();
        assert!(a != b && a != c && b != c);
        assert!(key_from_seed(&seed, NoteScheme::Spend, 0x8000_0000).is_err());
    }

    fn hex(b: &[u8]) -> String {
        b.iter().map(|x| format!("{x:02x}")).collect()
    }

    /// Pinned to values computed apart from this code, by a separate BIP32
    /// in Python's standard library that reproduces BIP32's test vector 1
    /// at m/0'/1. A change here would orphan every note already made.
    #[test]
    fn the_note_key_paths_are_pinned() {
        // BIP32 test vector 1, m/0'/1: a hardened step, then an unhardened one.
        let tv1: Vec<u8> = (0u8..16).collect();
        let k = crate::bip85::bip32_private_key_then_normal(&tv1, &[0], 1).unwrap();
        assert_eq!(hex(&*k), "3c6cb8d0f6a264c91ea8b5030fadaa8e538b020f0a387421a12de9319dc93368");

        let seed = [9u8; 64];
        let account = spend_account_from_seed(&seed).unwrap();
        assert_eq!(hex(&account.public), "02125d3f1664a5c4b3a9cb972c2989159cbea4224199a809cd9f88e9d197faa96b");
        assert_eq!(hex(&account.chain_code), "15abe347b3abe52917b5dab7d9f58ed2c00c3c758126e059d6ccd986896aec6d");
        let spend5 = public_of(&key_from_seed(&seed, NoteScheme::Spend, 5).unwrap()).unwrap();
        assert_eq!(hex(&spend5.x), "ae65d2fcd28e8e4e4e3ce42622f708f7005a9c7afeda8678ad98becf591f0080");
        assert_eq!(hex(&spend5.y), "0a547b9dd4de80143487fdc0972378fc6020e8446ff9b56d85d1af44c876664c");
        let bearer5 = key_from_seed(&seed, NoteScheme::Bearer, 5).unwrap();
        assert_eq!(hex(&*bearer5), "977d083acc661f3be9a77fd12732a911ecbf201cd2eca78c161478cd116c91a1");
    }

    /// The account's extended public key gives every spend note's public
    /// key, as the seed does.
    #[test]
    fn the_spend_account_gives_every_spend_public_key() {
        let seed = [9u8; 64];
        let account = spend_account_from_seed(&seed).unwrap();
        for n in (0..40).chain([1000, 4_000_000, HARDENED - 1]) {
            let from_seed = public_of(&key_from_seed(&seed, NoteScheme::Spend, n).unwrap()).unwrap();
            assert_eq!(account.child(n).unwrap(), from_seed, "n = {n}");
        }
        assert!(account.child(HARDENED).is_err());
        // Bearer keys are hardened: the account says nothing about them.
        let bearer = public_of(&key_from_seed(&seed, NoteScheme::Bearer, 5).unwrap()).unwrap();
        assert_ne!(account.child(5).unwrap(), bearer);
        // Stored and read back.
        assert_eq!(SpendAccount::from_bytes(&account.to_bytes()).unwrap(), account);
        let mut bad = account.to_bytes();
        bad[1..33].fill(0xff);
        assert!(SpendAccount::from_bytes(&bad).is_err(), "x above the field size: not a point");
        assert!(SpendAccount::from_bytes(&bad[..64]).is_err());
    }

    #[test]
    fn nk_and_blinds_are_field_values_and_differ() {
        use NoteScheme::{Bearer, Spend};
        let s = PrivateSecret([7u8; 32]);
        let all = [
            s.nk(Spend, 0).unwrap(),
            s.nk(Spend, 1).unwrap(),
            // The same index in the other scheme shares nothing.
            s.nk(Bearer, 0).unwrap(),
            s.deposit_blind(Spend, &[1; 32], 0).unwrap(),
            s.deposit_blind(Spend, &[2; 32], 0).unwrap(),
            s.deposit_blind(Spend, &[1; 32], 1).unwrap(),
            s.deposit_blind(Bearer, &[1; 32], 0).unwrap(),
        ];
        for (i, x) in all.iter().enumerate() {
            assert!(Field::from_bytes(x.as_bytes()).is_some());
            assert_eq!(x.as_bytes()[0], 0);
            for y in &all[i + 1..] {
                assert!(x != y);
            }
        }
        // Derivation is a function of its inputs.
        assert_eq!(s.nk(Spend, 0).unwrap(), all[0]);
        // Another secret gives other values.
        assert!(PrivateSecret([8u8; 32]).nk(Spend, 0).unwrap() != all[0]);
    }

    /// Pinned, so a change to the derivation shows: it would orphan every
    /// note already made. The values were computed apart from this code,
    /// with Python's hmac, from the formulas in the module's description.
    #[test]
    fn the_derivation_is_pinned() {
        let s = PrivateSecret([7u8; 32]);
        let hex = |x: NoteSecret| x.as_bytes().iter().map(|b| format!("{b:02x}")).collect::<String>();
        assert_eq!(hex(s.nk(NoteScheme::Spend, 5).unwrap()), "006c009426a3526f2b2690c8363ad60132dc87caa16fe83ef891457d75e7c02b");
        assert_eq!(hex(s.deposit_blind(NoteScheme::Bearer, &[3; 32], 5).unwrap()), "00e56de4f31194bd998198b7975c5bc5c54051a71199073d69b2001db3d42e3e");
    }

    #[test]
    fn secrets_are_not_printed() {
        let s = PrivateSecret([7u8; 32]);
        assert_eq!(format!("{s:?}"), "PrivateSecret(..)");
        assert_eq!(format!("{:?}", s.nk(NoteScheme::Spend, 0).unwrap()), "NoteSecret(..)");
    }
}
