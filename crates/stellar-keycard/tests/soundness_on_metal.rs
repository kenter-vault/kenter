//! The card's curve arithmetic, tested against software on many inputs.
//!
//! `on_metal.rs` checks published vectors: a handful of fixed inputs. A
//! wrong carry, a mishandled leading zero or a bad reduction can pass those
//! and fail one input in a few hundred. This file loads random seeds and
//! compares every result with a software reference, **byte for byte** where
//! the algorithm is deterministic:
//!
//! - **Ed25519** (the applet's software core on the card's EC engine): public
//!   keys and signatures at random hardened SLIP-0010 paths, compared with
//!   `kenter_vault::slip10` and `ed25519-dalek`. RFC 8032 signing is
//!   deterministic, so the card's signature must equal dalek's exactly, and
//!   signing the same input again must give the same bytes.
//! - **secp256k1 ECDSA** (native): public keys at random BIP32 paths, hardened
//!   and not, compared with a software BIP32; every signature verified, every
//!   `r` and `s` in range, no `r` repeated.
//! - **BIP340 Schnorr** (software on the card): every signature verified.
//! - **Malformed points** sent to OPEN SECURE CHANNEL, whose ECDH takes the
//!   host's point: off the curve, of small order on another curve, at
//!   infinity, out of range, wrongly encoded. Each must be refused, and a good
//!   channel must still open afterwards.
//! - **The RNG**, as a sanity check only: blocks from GET CHALLENGE must not
//!   repeat and must pass frequency tests. This finds a broken generator, not
//!   a weak one.
//!
//! **Destructive**: it loads seeds over whatever the card holds, and puts
//! SEP-0005 test vector 1 back at the end. Needs a card the applet suite has
//! set up (PIN `000000`, or `KENTER_CARD_PIN`) and two gates:
//!
//! ```text
//! KENTER_CARD_DESTRUCTIVE=1 cargo test -p stellar-keycard --test soundness_on_metal \
//!   -- --ignored --test-threads=1 --nocapture
//! ```
//!
//! Sizes: `KENTER_SOUNDNESS_SEEDS` (default 20) seeds, each with
//! `KENTER_SOUNDNESS_ED` (25) Ed25519 signatures, `KENTER_SOUNDNESS_ECDSA` (10)
//! ECDSA and `KENTER_SOUNDNESS_SCHNORR` (5) Schnorr signatures.

use std::collections::HashSet;

use ed25519_dalek::{Signer, SigningKey, VerifyingKey};
use hmac::{Hmac, Mac};
use k256::elliptic_curve::ff::PrimeField;
use rand::{Rng, RngCore};
use sha2::Sha512;
use stellar_keycard::apdu::KEYCARD_AID;
use stellar_keycard::{
    SecureChannelV2, StellarKeycard, Transport, card_identity_pubkey,
};

const HARDENED: u32 = 0x8000_0000;
const INS_SIGN: u8 = 0xC0;
const INS_EXPORT_KEY: u8 = 0xC2;
const INS_VERIFY_PIN: u8 = 0x20;
const INS_GET_CHALLENGE: u8 = 0x84;
const SIGN_P1_DERIVE: u8 = 0x01;
const SIGN_P2_ECDSA: u8 = 0x00;
const SIGN_P2_ED25519: u8 = 0x01;
const SIGN_P2_SCHNORR: u8 = 0x03;
const EXPORT_P2_ED25519_PUBLIC: u8 = 0x03;

fn pin() -> Vec<u8> {
    std::env::var("KENTER_CARD_PIN")
        .unwrap_or_else(|_| "000000".into())
        .into_bytes()
}

fn count(name: &str, default: usize) -> usize {
    std::env::var(name).ok().and_then(|v| v.parse().ok()).unwrap_or(default)
}

fn gated() -> bool {
    if std::env::var("KENTER_CARD_DESTRUCTIVE").as_deref() != Ok("1") {
        eprintln!("skipped: set KENTER_CARD_DESTRUCTIVE=1 to load seeds onto the card on the reader");
        return false;
    }
    true
}

fn select_apdu() -> Vec<u8> {
    let mut a = vec![0x00, 0xA4, 0x04, 0x00, KEYCARD_AID.len() as u8];
    a.extend_from_slice(KEYCARD_AID);
    a
}

fn connect() -> Transport {
    Transport::connect().expect("no card on a PC/SC reader")
}

/// Loads `seed` through the library's own path, then lets the connection go.
fn load_seed(seed: &[u8; 64]) {
    let mut card = StellarKeycard::connect(connect()).expect("SELECT");
    card.load_bip39_seed(seed, &pin()).expect("LOAD KEY");
}

/// An open, PIN-verified secure channel on `t`.
fn session(t: &mut Transport) -> SecureChannelV2<'_, Transport> {
    let select = t.transmit(&select_apdu()).expect("SELECT");
    let id = card_identity_pubkey(&select).expect("identity in SELECT");
    let mut sc = SecureChannelV2::open(t, &id).expect("OPEN SECURE CHANNEL");
    sc.send(0x80, INS_VERIFY_PIN, 0, 0, &pin()).expect("VERIFY PIN");
    sc
}

fn path_bytes(path: &[u32]) -> Vec<u8> {
    path.iter().flat_map(|i| i.to_be_bytes()).collect()
}

/// The value of the first `tag` TLV inside the A0 template the card answers
/// SIGN with, and what follows it.
fn template_parts(resp: &[u8]) -> (&[u8], &[u8]) {
    assert_eq!(resp[0], 0xA0, "SIGN answer is not a signature template: {}", hex::encode(resp));
    let (len, body) = if resp[1] == 0x81 { (resp[2] as usize, &resp[3..]) } else { (resp[1] as usize, &resp[2..]) };
    let body = &body[..len];
    assert_eq!(body[0], 0x80, "no public key TLV");
    let pk_len = body[1] as usize;
    (&body[2..2 + pk_len], &body[2 + pk_len..])
}

// --- software references -------------------------------------------------

fn slip10_secret(seed: &[u8], path: &[u32]) -> [u8; 32] {
    let unhardened: Vec<u32> = path.iter().map(|i| i & !HARDENED).collect();
    kenter_vault::slip10::derive_path(seed, &unhardened).expect("slip10").key
}

/// BIP32 private derivation on secp256k1 (`"Bitcoin seed"`), hardened and not.
fn bip32_secret(seed: &[u8], path: &[u32]) -> k256::Scalar {
    let hmac = |key: &[u8], data: &[u8]| {
        let mut m = Hmac::<Sha512>::new_from_slice(key).unwrap();
        m.update(data);
        let out = m.finalize().into_bytes();
        let mut l = [0u8; 32];
        let mut r = [0u8; 32];
        l.copy_from_slice(&out[..32]);
        r.copy_from_slice(&out[32..]);
        (l, r)
    };
    let scalar = |b: [u8; 32]| -> k256::Scalar {
        Option::from(k256::Scalar::from_repr(b.into())).expect("I_L below n")
    };
    let (l, mut chain) = hmac(b"Bitcoin seed", seed);
    let mut k = scalar(l);
    for &i in path {
        let mut data = Vec::with_capacity(37);
        if i & HARDENED != 0 {
            data.push(0);
            data.extend_from_slice(&k.to_repr());
        } else {
            data.extend_from_slice(&compressed(&k));
        }
        data.extend_from_slice(&i.to_be_bytes());
        let (l, r) = hmac(&chain, &data);
        k = scalar(l) + k;
        chain = r;
    }
    k
}

fn public_of(k: &k256::Scalar, compress: bool) -> Vec<u8> {
    let sk = k256::SecretKey::from_bytes(&k.to_repr()).expect("nonzero key");
    use k256::elliptic_curve::sec1::ToSec1Point;
    sk.public_key().to_sec1_point(compress).as_bytes().to_vec()
}

fn compressed(k: &k256::Scalar) -> Vec<u8> {
    public_of(k, true)
}

// --- inputs ---------------------------------------------------------------

/// Messages chosen to sit on boundaries, then random ones.
fn edge_messages() -> Vec<[u8; 32]> {
    let mut v = vec![[0u8; 32], [0xFF; 32], [0x80; 32], [0x01; 32]];
    let mut one = [0u8; 32];
    one[31] = 1;
    v.push(one);
    let mut top = [0u8; 32];
    top[0] = 0x80;
    v.push(top);
    // p = 2^255 - 19 and L, as big-endian bytes, and the secp256k1 order.
    v.push(hex32("7fffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffed"));
    v.push(hex32("1000000000000000000000000000000014def9dea2f79cd65812631a5cf5d3ed"));
    v.push(hex32("fffffffffffffffffffffffffffffffebaaedce6af48a03bbfd25e8cd0364141"));
    v.push(hex32("fffffffffffffffffffffffffffffffebaaedce6af48a03bbfd25e8cd0364140"));
    v
}

fn hex32(s: &str) -> [u8; 32] {
    hex::decode(s).unwrap().try_into().unwrap()
}

fn random_ed_path(rng: &mut impl Rng) -> Vec<u32> {
    let depth = rng.gen_range(1..=10);
    (0..depth)
        .map(|_| match rng.gen_range(0..6) {
            0 => HARDENED,
            1 => u32::MAX,
            _ => HARDENED | rng.gen_range(0..HARDENED),
        })
        .collect()
}

fn random_k1_path(rng: &mut impl Rng) -> Vec<u32> {
    let depth = rng.gen_range(0..=10);
    (0..depth)
        .map(|_| match rng.gen_range(0..6) {
            0 => 0,
            1 => u32::MAX,
            2 => HARDENED - 1,
            3 => HARDENED,
            _ => rng.r#gen(),
        })
        .collect()
}

// --- the tests ------------------------------------------------------------

#[test]
#[ignore = "destructive; needs a fork Keycard and KENTER_CARD_DESTRUCTIVE=1"]
fn the_card_agrees_with_software_on_random_inputs_on_metal() {
    if !gated() {
        return;
    }
    let seeds = count("KENTER_SOUNDNESS_SEEDS", 20);
    let per_ed = count("KENTER_SOUNDNESS_ED", 25);
    let per_ecdsa = count("KENTER_SOUNDNESS_ECDSA", 10);
    let per_schnorr = count("KENTER_SOUNDNESS_SCHNORR", 5);
    let mut rng = rand::thread_rng();
    let edges = edge_messages();

    let mut ed_done = 0usize;
    let mut ed_repeat = 0usize;
    let mut ecdsa_done = 0usize;
    let mut schnorr_done = 0usize;
    let mut rs_seen: HashSet<Vec<u8>> = HashSet::new();
    let n = k256::Scalar::from_repr(
        hex32("fffffffffffffffffffffffffffffffebaaedce6af48a03bbfd25e8cd0364140").into(),
    )
    .unwrap();
    let started = std::time::Instant::now();

    for s in 0..seeds {
        let mut seed = [0u8; 64];
        rng.fill_bytes(&mut seed);
        // A few seeds with structure: all zero, all ones.
        if s == 0 {
            seed = [0u8; 64];
        } else if s == 1 {
            seed = [0xFF; 64];
        }
        load_seed(&seed);
        let mut t = connect();
        let mut sc = session(&mut t);

        // Ed25519: export, sign, compare with software byte for byte.
        let mut fixed: Vec<Vec<u32>> = vec![
            vec![HARDENED | 44, HARDENED | 148, HARDENED],
            vec![HARDENED],
            vec![u32::MAX],
            vec![u32::MAX; 10],
            vec![HARDENED; 10],
        ];
        for i in 0..per_ed {
            let path = if !fixed.is_empty() && s < 2 + fixed.len() && i == 0 {
                fixed.remove(0)
            } else {
                random_ed_path(&mut rng)
            };
            let msg = if i < edges.len() && s % 4 == 0 { edges[i] } else { rng.r#gen() };

            let secret = slip10_secret(&seed, &path);
            let soft = SigningKey::from_bytes(&secret);
            let want_pk = soft.verifying_key().to_bytes();
            let want_sig = soft.sign(&msg).to_bytes();

            let exported = sc
                .send(0x80, INS_EXPORT_KEY, 0x00, EXPORT_P2_ED25519_PUBLIC, &path_bytes(&path))
                .unwrap_or_else(|e| panic!("EXPORT at {path:x?}: {e}"));
            assert_eq!(&exported[..4], &[0xA1, 0x22, 0x80, 0x20], "EXPORT template");
            assert_eq!(hex::encode(&exported[4..36]), hex::encode(want_pk), "Ed25519 public key at {path:x?}, seed {}", hex::encode(seed));

            let mut data = msg.to_vec();
            data.extend_from_slice(&path_bytes(&path));
            let resp = sc
                .send(0x80, INS_SIGN, SIGN_P1_DERIVE, SIGN_P2_ED25519, &data)
                .unwrap_or_else(|e| panic!("SIGN at {path:x?}: {e}"));
            let (pk, rest) = template_parts(&resp);
            assert_eq!(hex::encode(pk), hex::encode(want_pk), "Ed25519 SIGN public key at {path:x?}");
            assert_eq!(&rest[..2], &[0x88, 0x40], "raw signature TLV");
            let sig: [u8; 64] = rest[2..66].try_into().unwrap();
            assert_eq!(
                hex::encode(sig),
                hex::encode(want_sig),
                "Ed25519 signature differs from RFC 8032 at {path:x?}, message {}, seed {}",
                hex::encode(msg),
                hex::encode(seed)
            );
            VerifyingKey::from_bytes(&want_pk)
                .unwrap()
                .verify_strict(&msg, &ed25519_dalek::Signature::from_bytes(&sig))
                .expect("strict verification");
            ed_done += 1;

            // Determinism: the same input twice gives the same bytes.
            if i % 5 == 0 {
                let again = sc.send(0x80, INS_SIGN, SIGN_P1_DERIVE, SIGN_P2_ED25519, &data).unwrap();
                assert_eq!(hex::encode(&again), hex::encode(&resp), "Ed25519 signature not repeatable at {path:x?}");
                ed_repeat += 1;
            }
        }

        // A non-hardened element is refused for Ed25519.
        let mut bad = [0u8; 32].to_vec();
        bad.extend_from_slice(&path_bytes(&[HARDENED | 44, 148]));
        assert!(
            sc.send(0x80, INS_SIGN, SIGN_P1_DERIVE, SIGN_P2_ED25519, &bad).is_err(),
            "a non-hardened Ed25519 path was signed"
        );
        drop(sc);
        let mut sc = session(&mut t);

        // secp256k1 ECDSA.
        for i in 0..per_ecdsa {
            let path = if i == 0 { vec![] } else { random_k1_path(&mut rng) };
            let msg: [u8; 32] = if i < edges.len() && s % 4 == 1 { edges[i] } else { rng.r#gen() };
            let k = bip32_secret(&seed, &path);
            let want_pk = public_of(&k, false);

            let mut data = msg.to_vec();
            data.extend_from_slice(&path_bytes(&path));
            let resp = sc
                .send(0x80, INS_SIGN, SIGN_P1_DERIVE, SIGN_P2_ECDSA, &data)
                .unwrap_or_else(|e| panic!("ECDSA SIGN at {path:x?}: {e}"));
            let (pk, der) = template_parts(&resp);
            assert_eq!(hex::encode(pk), hex::encode(&want_pk), "secp256k1 public key at {path:x?}, seed {}", hex::encode(seed));
            let sig = k256::ecdsa::Signature::from_der(der).expect("DER signature");
            let (r, s_) = (sig.r(), sig.s());
            assert!(bool::from(!r.is_zero()) && bool::from(!s_.is_zero()), "zero r or s");
            let _ = n;
            assert!(rs_seen.insert(r.to_repr().to_vec()), "an ECDSA r value repeated: nonce reuse");
            let vk = k256::ecdsa::VerifyingKey::from_sec1_bytes(&want_pk).unwrap();
            use k256::ecdsa::signature::hazmat::PrehashVerifier;
            vk.verify_prehash(&msg, &sig.normalize_s())
                .unwrap_or_else(|_| panic!("ECDSA signature does not verify at {path:x?}"));
            ecdsa_done += 1;
        }

        // BIP340 Schnorr.
        for _ in 0..per_schnorr {
            let path = random_k1_path(&mut rng);
            let msg: [u8; 32] = rng.r#gen();
            let k = bip32_secret(&seed, &path);
            let want_pk = public_of(&k, false);
            let mut data = msg.to_vec();
            data.extend_from_slice(&path_bytes(&path));
            let resp = sc
                .send(0x80, INS_SIGN, SIGN_P1_DERIVE, SIGN_P2_SCHNORR, &data)
                .unwrap_or_else(|e| panic!("Schnorr SIGN at {path:x?}: {e}"));
            let (pk, rest) = template_parts(&resp);
            assert_eq!(hex::encode(pk), hex::encode(&want_pk), "Schnorr public key at {path:x?}");
            let raw = if rest[0] == 0x88 { &rest[2..2 + rest[1] as usize] } else { rest };
            assert_eq!(raw.len(), 64, "Schnorr signature length: {}", hex::encode(rest));
            let x: [u8; 32] = want_pk[1..33].try_into().unwrap();
            let vk = k256::schnorr::VerifyingKey::from_bytes(&x.into()).unwrap();
            let sig = k256::schnorr::Signature::try_from(raw).expect("Schnorr signature encoding");
            vk.verify_raw(&msg, &sig)
                .unwrap_or_else(|_| panic!("Schnorr signature does not verify at {path:x?}"));
            schnorr_done += 1;
        }
        drop(sc);
        eprintln!(
            "seed {}/{seeds}: {ed_done} Ed25519 ({ed_repeat} repeated), {ecdsa_done} ECDSA, {schnorr_done} Schnorr, {:.0} s",
            s + 1,
            started.elapsed().as_secs_f64()
        );
    }
    restore_vector();
    eprintln!("all agree: {ed_done} Ed25519 signatures byte-identical to RFC 8032 ({ed_repeat} re-signed identically), {ecdsa_done} ECDSA and {schnorr_done} Schnorr verified, {} distinct ECDSA r", rs_seen.len());
}

fn restore_vector() {
    let raw = std::fs::read_to_string("../../tests/vectors/owner_key_vectors.json").expect("vectors");
    let v: serde_json::Value = serde_json::from_str(&raw).unwrap();
    let seed: [u8; 64] = hex::decode(v["seed"]["bip39_seed_hex"].as_str().unwrap())
        .unwrap()
        .try_into()
        .unwrap();
    load_seed(&seed);
    eprintln!("card reseeded with SEP-0005 test vector 1");
}

/// OPEN SECURE CHANNEL with a point that is not a valid secp256k1 public key.
#[test]
#[ignore = "needs a fork Keycard on a PC/SC reader"]
fn the_card_refuses_bad_points_on_metal() {
    let p = hex32("fffffffffffffffffffffffffffffffffffffffffffffffffffffffefffffc2f");
    let mut rng = rand::thread_rng();
    let mut t = connect();
    let select = t.transmit(&select_apdu()).expect("SELECT");
    let id = card_identity_pubkey(&select).expect("identity");

    // Each attempt starts from a fresh SELECT. With a channel already open, the
    // applet takes any APDU as a secured one and answers a failed decryption
    // with an encrypted error under an outer 9000, which is not what is tested.
    let open = |t: &mut Transport, point: &[u8]| -> u16 {
        t.transmit(&select_apdu()).expect("SELECT");
        let salt: [u8; 32] = rand::random();
        let mut apdu = vec![0x80, 0x10, 0x00, 0x00, (32 + point.len()) as u8];
        apdu.extend_from_slice(&salt);
        apdu.extend_from_slice(point);
        let resp = t.transmit(&apdu).expect("transmit");
        u16::from_be_bytes([resp[resp.len() - 2], resp[resp.len() - 1]])
    };
    let uncompressed = |x: &[u8; 32], y: &[u8; 32]| {
        let mut v = vec![0x04];
        v.extend_from_slice(x);
        v.extend_from_slice(y);
        v
    };

    // Control: a real point opens.
    let good = public_of(&k256::Scalar::from(7u64), false);
    assert_eq!(open(&mut t, &good), 0x9000, "a valid point was refused");

    let mut cases: Vec<(String, Vec<u8>)> = Vec::new();
    // Off the curve: a valid point with y + 1 (or y - 1 where y + 1 would reach p).
    for i in 0..16u64 {
        let pt = public_of(&k256::Scalar::from(1000 + i), false);
        let mut bad = pt.clone();
        let last = bad.len() - 1;
        bad[last] = if bad[last] == 0xFF { 0xFE } else { bad[last] + 1 };
        cases.push((format!("off the curve #{i}"), bad));
    }
    // Small order on y^2 = x^3 + b' (the doubling formula does not use b, so
    // an engine that skips the curve check computes on that curve):
    // (0, sqrt(b')) has order 3, and (x, 0) with b' = -x^3 has order 2.
    for (b, y) in ORDER_3 {
        cases.push((format!("order 3 on y^2 = x^3 + {b}"), uncompressed(&[0u8; 32], &hex32(y))));
    }
    for i in 0..8 {
        let x: [u8; 32] = loop {
            let x: [u8; 32] = if i == 0 { [0x11; 32] } else { rng.r#gen() };
            if x < p {
                break x;
            }
        };
        cases.push((format!("order 2 (y = 0) #{i}"), uncompressed(&x, &[0u8; 32])));
    }
    // Encodings.
    cases.push(("infinity, one zero byte".into(), vec![0x00]));
    cases.push(("all zero, 65 bytes".into(), vec![0u8; 65]));
    cases.push(("04 then zeros".into(), uncompressed(&[0u8; 32], &[0u8; 32])));
    let mut x_p = good.clone();
    x_p[1..33].copy_from_slice(&p);
    cases.push(("x = p".into(), x_p));
    // y + p, where it fits in 32 bytes: the same value mod p, out of range.
    if let Some(y_plus_p) = add_be(good[33..].try_into().unwrap(), &p) {
        let mut y_p = good.clone();
        y_p[33..].copy_from_slice(&y_plus_p);
        cases.push(("y + p (same value mod p, out of range)".into(), y_p));
    }
    // A point with y replaced by p - y: on the curve (the negation), so a control.
    let neg = sub_be(&p, good[33..].try_into().unwrap());
    let mut negated = good.clone();
    negated[33..].copy_from_slice(&neg);
    assert_eq!(open(&mut t, &negated), 0x9000, "the negation of a valid point was refused");
    let mut ff = vec![0x04];
    ff.extend_from_slice(&[0xFF; 64]);
    cases.push(("x = y = 2^256 - 1".into(), ff));
    let mut hybrid = good.clone();
    hybrid[0] = 0x06 | (good[64] & 1);
    cases.push(("hybrid prefix 06/07".into(), hybrid));
    let mut five = good.clone();
    five[0] = 0x05;
    cases.push(("prefix 05".into(), five));
    cases.push(("compressed 02/03 (33 bytes)".into(), public_of(&k256::Scalar::from(7u64), true)));
    cases.push(("64 bytes, no prefix".into(), good[1..].to_vec()));
    let mut long = good.clone();
    long.push(0);
    cases.push(("66 bytes".into(), long));
    cases.push(("64 bytes with prefix".into(), good[..64].to_vec()));

    let mut accepted = Vec::new();
    for (name, point) in &cases {
        let sw = open(&mut t, point);
        eprintln!("{sw:04X}  {name}");
        if sw == 0x9000 {
            accepted.push(name.clone());
        }
    }
    // A good channel still opens and works after all of that.
    {
        t.transmit(&select_apdu()).expect("SELECT");
        let mut sc = SecureChannelV2::open(&mut t, &id).expect("a good channel after the bad points");
        sc.send(0x80, INS_VERIFY_PIN, 0, 0, &pin()).expect("VERIFY PIN after the bad points");
    }
    assert!(accepted.is_empty(), "the card accepted bad points: {accepted:?}");
    eprintln!("all {} bad points refused; a good channel opens after them", cases.len());
}

/// `sqrt(b')` mod p for the first twelve b' != 7 that are squares.
const ORDER_3: [(u64, &str); 12] = [
    (2, "210c790573632359b1edb4302c117d8a132654692c3feeb7de3a86ac3f3b53f7"),
    (4, "0000000000000000000000000000000000000000000000000000000000000002"),
    (8, "4218f20ae6c646b363db68605822fb14264ca8d2587fdd6fbc750d587e76a7ee"),
    (9, "fffffffffffffffffffffffffffffffffffffffffffffffffffffffefffffc2c"),
    (11, "31fdf302724013e57ad13fb38f842afeec184f00a74789dd286729c8303c4a59"),
    (15, "990418d84d45f61f60a56728f5a10317bdb3a05bda4425e3aee079f8a847a8d1"),
    (16, "0000000000000000000000000000000000000000000000000000000000000004"),
    (17, "2ec8771dc1d6930397a354417d5877febc1aefff2ac7d2a3924a7c45fc1be944"),
    (18, "9cda94efa5d695f2ea36e36f7bcb8761c68d02c47b4033d865506bfa424e004a"),
    (19, "b58deebcf37e2fd71e50a0bcb1d037642f7f733d0e62a3cd294107e3f1da77de"),
    (21, "acb3cab5438d21efe0645b332f4e013a5d24fbecbe7e0cbbfdbb4a9354d3c47a"),
    (22, "29ffaa556182bb81f161ab89f9ec223cf20feb7cc2af130a72e125b939f22c8e"),
];

/// a + b on 32-byte big-endian numbers, or None on overflow.
fn add_be(a: &[u8; 32], b: &[u8; 32]) -> Option<[u8; 32]> {
    let mut out = [0u8; 32];
    let mut carry = 0u16;
    for i in (0..32).rev() {
        let v = a[i] as u16 + b[i] as u16 + carry;
        out[i] = v as u8;
        carry = v >> 8;
    }
    (carry == 0).then_some(out)
}

/// a - b on 32-byte big-endian numbers, a >= b.
fn sub_be(a: &[u8; 32], b: &[u8; 32]) -> [u8; 32] {
    let mut out = [0u8; 32];
    let mut borrow = 0i16;
    for i in (0..32).rev() {
        let mut v = a[i] as i16 - b[i] as i16 - borrow;
        borrow = if v < 0 { v += 256; 1 } else { 0 };
        out[i] = v as u8;
    }
    out
}

/// Sanity of the card's RNG through GET CHALLENGE.
#[test]
#[ignore = "needs a fork Keycard on a PC/SC reader"]
fn the_card_rng_is_not_broken_on_metal() {
    let mut t = connect();
    let mut sc = session(&mut t);
    let target = count("KENTER_SOUNDNESS_RNG_BYTES", 65_536);
    let chunk = 128u8;
    let mut bytes = Vec::with_capacity(target);
    while bytes.len() < target {
        let r = sc.send(0x80, INS_GET_CHALLENGE, chunk, 0, &[]).expect("GET CHALLENGE");
        assert_eq!(r.len(), chunk as usize, "GET CHALLENGE length");
        bytes.extend_from_slice(&r);
    }
    drop(sc);
    let n = bytes.len() as f64;

    // No repeated 16-byte blocks.
    let mut blocks = HashSet::new();
    for b in bytes.chunks_exact(16) {
        assert!(blocks.insert(b.to_vec()), "a 16-byte block repeated");
    }
    // Frequency (monobit): ones within 5 sigma of half.
    let ones: u64 = bytes.iter().map(|b| b.count_ones() as u64).sum();
    let bits = n * 8.0;
    let z = (ones as f64 - bits / 2.0) / (bits / 4.0).sqrt();
    // Byte chi-square, 255 degrees of freedom: mean 255, sd ~22.6.
    let mut hist = [0u64; 256];
    for &b in &bytes {
        hist[b as usize] += 1;
    }
    let e = n / 256.0;
    let chi: f64 = hist.iter().map(|&c| (c as f64 - e).powi(2) / e).sum();
    // Runs of equal bits.
    let mut runs = 1u64;
    let mut prev = bytes[0] & 1;
    for &b in &bytes {
        for i in 0..8 {
            let bit = (b >> i) & 1;
            if bit != prev {
                runs += 1;
                prev = bit;
            }
        }
    }
    let pi = ones as f64 / bits;
    let runs_z = (runs as f64 - 2.0 * bits * pi * (1.0 - pi)) / (2.0 * (2.0 * bits).sqrt() * pi * (1.0 - pi));
    eprintln!(
        "{} bytes: monobit z = {z:.2}, byte chi-square = {chi:.1} (255 expected), runs z = {runs_z:.2}, {} distinct 16-byte blocks",
        bytes.len(),
        blocks.len()
    );
    assert!(z.abs() < 5.0, "monobit z {z}");
    assert!((150.0..380.0).contains(&chi), "byte chi-square {chi}");
    assert!(runs_z.abs() < 5.0, "runs z {runs_z}");
}

/// Time of one Ed25519 public key and one signature, at the Stellar account path.
#[test]
#[ignore = "needs a fork Keycard on a PC/SC reader"]
fn ed25519_timing_on_metal() {
    let mut t = connect();
    let mut sc = session(&mut t);
    let path = path_bytes(&[HARDENED | 44, HARDENED | 148, HARDENED]);
    let mut data = [7u8; 32].to_vec();
    data.extend_from_slice(&path);
    let n = 20;
    let time = |sc: &mut SecureChannelV2<'_, Transport>, p2: u8, ins: u8, body: &[u8], p1: u8| {
        let start = std::time::Instant::now();
        for _ in 0..n {
            sc.send(0x80, ins, p1, p2, body).expect("command");
        }
        start.elapsed().as_secs_f64() * 1000.0 / n as f64
    };
    let export = time(&mut sc, EXPORT_P2_ED25519_PUBLIC, INS_EXPORT_KEY, &path, 0x00);
    let sign = time(&mut sc, SIGN_P2_ED25519, INS_SIGN, &data, SIGN_P1_DERIVE);
    eprintln!("Ed25519 at m/44'/148'/0': public key {export:.0} ms, signature {sign:.0} ms (mean of {n})");
}
