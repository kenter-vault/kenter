//! Private-mode note keys on the card, against the software vault, on the
//! jcardsim `SimServer`. Answers what the card must do for a private spend:
//!
//! 1. derive the secp256k1 note key at the same path as the software vault
//!    (spend `m/44'/148'/1'/n`, bearer `m/43'/60'/1581'/148'/n'`);
//! 2. sign the 32 bytes as given, not hashed again;
//! 3. return a signature the circuit takes (r ‖ s, s low), checked with the
//!    same `verifies` the wallet runs before proving;
//! 4. export a bearer note key, and refuse to export a spend note key.
//!
//! Prereq: the applet repo's `gradlew simServer` on 127.0.0.1:21345.
//! Run: cargo run -p stellar-keycard --example note_sign_sim

use kenter_vault::notekey::{note_key_path, verifies, NoteKeys, NotePublic, NoteScheme};
use kenter_vault::SoftVault;
use sha2::{Digest, Sha256};

use stellar_keycard::transport::CardTransport;
use stellar_keycard::{card_identity_pubkey, parse_signature_template, SecureChannelV2, SimTransport, DEFAULT_SIM_ADDR};

const MNEMONIC: &str = "illness spike retreat truth genius clock brain pass fit cave bargain toe";
// Not the first six digits of the PUK: the fork takes those as the duress
// PIN when none is given, and refuses one equal to the main PIN.
const PIN: &str = "123456";
const PUK: &str = "000000000000";
const SELECT_AID: &[u8] = &[0x00, 0xA4, 0x04, 0x00, 0x09, 0xA0, 0x00, 0x00, 0x08, 0x04, 0x00, 0x01, 0x01, 0x01];
const VAULT_PASS: &[u8] = b"note-sign-sim";

fn main() {
    if let Err(e) = run() {
        println!("FAILED: {e}");
        std::process::exit(1);
    }
}

/// A path as the card takes it: each level 4 bytes big-endian, hardened
/// ones with the top bit set (the spend path's last level is not).
fn card_path(scheme: NoteScheme, n: u32) -> Vec<u8> {
    note_key_path(scheme, n).iter().flat_map(|l| l.to_be_bytes()).collect()
}

fn sec1(p: &NotePublic) -> Vec<u8> {
    let mut v = vec![4u8];
    v.extend_from_slice(&p.x);
    v.extend_from_slice(&p.y);
    v
}

fn run() -> Result<(), String> {
    let mut t = SimTransport::connect(DEFAULT_SIM_ADDR).map_err(|e| format!("connect (is simServer running?): {e}"))?;
    t.reset().map_err(|e| format!("reset: {e}"))?;
    let select = t.transmit(SELECT_AID).map_err(|e| e.to_string())?;
    let id_pub = card_identity_pubkey(&select).map_err(|e| format!("SELECT cert: {e}"))?;
    let mut sc = SecureChannelV2::open(&mut t, &id_pub).map_err(|e| format!("OPEN v2: {e}"))?;
    let mut init = PIN.as_bytes().to_vec();
    init.extend_from_slice(PUK.as_bytes());
    // Refused once the simulated card is initialised; an uninitialised card
    // answers every other command with success and no data, so a refusal
    // here on a fresh card would make everything after it meaningless.
    if let Err(e) = sc.send(0x80, 0xFE, 0x00, 0x00, &init) {
        println!("INIT refused ({e}); taking the card as initialised already");
    }
    sc.send(0x80, 0x20, 0x00, 0x00, PIN.as_bytes()).map_err(|e| format!("VERIFY PIN: {e}"))?;
    let seed = kenter_vault::mnemonic::to_seed(MNEMONIC, "").map_err(|e| e.to_string())?;
    sc.send(0x80, 0xD0, 0x03, 0x00, &seed[..]).map_err(|e| format!("LOAD KEY: {e}"))?;
    println!("card ready: seed loaded");

    // The software vault, from the same seed, in a scratch file under target/.
    let dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../target/note-sign-sim");
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).map_err(|e| e.to_string())?;
    let mut soft = SoftVault::open(dir.join("vault.json")).map_err(|e| e.to_string())?;
    soft.set_seed(&seed[..], VAULT_PASS).map_err(|e| e.to_string())?;

    for (scheme, n) in [
        (NoteScheme::Spend, 0u32),
        (NoteScheme::Spend, 1),
        (NoteScheme::Spend, 4_000_000),
        (NoteScheme::Bearer, 0),
        (NoteScheme::Bearer, 9),
    ] {
        let message: [u8; 32] = Sha256::digest(format!("kenter note sign {scheme:?} {n}")).into();
        let public = soft.note_public(scheme, n, VAULT_PASS).map_err(|e| e.to_string())?;
        let mut data = message.to_vec();
        data.extend_from_slice(&card_path(scheme, n));
        let mut sigs = Vec::new();
        for _ in 0..2 {
            let resp = sc.send(0x80, 0xC0, 0x01, 0x00, &data).map_err(|e| format!("SIGN {scheme:?} {n}: {e}"))?;
            let cs = parse_signature_template(&resp).map_err(|e| e.to_string())?;
            if cs.public_key != sec1(&public) {
                return Err(format!("{scheme:?} {n}: the card's key is not the software vault's"));
            }
            let sig = k256::ecdsa::Signature::from_der(&cs.der).map_err(|e| format!("DER: {e}"))?;
            let low = sig.normalize_s() == sig;
            let raw: [u8; 64] = sig.to_bytes().into();
            if !low {
                return Err(format!("{scheme:?} {n}: s is high"));
            }
            if !verifies(&public, &message, &raw) {
                return Err(format!("{scheme:?} {n}: not a signature over the 32 bytes as given"));
            }
            // Over sha256(message) instead? Then the card hashed again.
            let rehashed: [u8; 32] = Sha256::digest(message).into();
            if verifies(&public, &rehashed, &raw) {
                return Err(format!("{scheme:?} {n}: the card hashed the message again"));
            }
            sigs.push(raw);
        }
        let soft_sig = soft.sign_note(scheme, n, &message, VAULT_PASS).map_err(|e| e.to_string())?;
        println!(
            "{scheme:?} n={n}: same key; signs the 32 bytes as given; s low (DER, lowered by the card); \
             signed twice: {}; software's RFC 6979 signature {}",
            if sigs[0] == sigs[1] { "identical (deterministic)" } else { "differs (random nonce)" },
            if soft_sig == sigs[0] { "identical" } else { "differs" },
        );
    }

    // Export: a bearer key comes out (and is the software vault's); a spend key does not.
    let bearer = sc.send(0x80, 0xC2, 0x01, 0x00, &card_path(NoteScheme::Bearer, 9));
    match bearer {
        Ok(resp) => {
            let key = soft.export_note_key(9, VAULT_PASS).map_err(|e| e.to_string())?;
            let found = resp.windows(32).any(|w| w == key.as_bytes());
            println!("export bearer n=9: allowed; matches the software vault's key: {found}");
            if !found {
                return Err("exported bearer key is not the software vault's".into());
            }
        }
        Err(e) => return Err(format!("export bearer refused: {e}")),
    }
    match sc.send(0x80, 0xC2, 0x01, 0x00, &card_path(NoteScheme::Spend, 1)) {
        Ok(_) => return Err("the card exported a spend note's private key".into()),
        Err(e) => println!("export spend n=1: refused ({e})"),
    }
    match sc.send(0x80, 0xC2, 0x01, 0x01, &card_path(NoteScheme::Spend, 1)) {
        Ok(resp) => {
            let public = soft.note_public(NoteScheme::Spend, 1, VAULT_PASS).map_err(|e| e.to_string())?;
            let found = resp.windows(65).any(|w| w == sec1(&public));
            println!("export spend n=1 public only: allowed; matches: {found}");
            if !found {
                return Err("the card's spend public key is not the software vault's".into());
            }
        }
        Err(e) => return Err(format!("public export refused: {e}")),
    }
    // For an unhardened last level: no private key
    // comes out at the spend account or at any child under it, hardened or
    // not; the account's extended public key does.
    let h = |l: u32| (l | 0x8000_0000).to_be_bytes();
    let account: Vec<u8> = [h(44), h(148), h(1)].concat();
    let mut unhardened_child = account.clone();
    unhardened_child.extend_from_slice(&5u32.to_be_bytes());
    for (label, path) in [("account m/44'/148'/1'", &account), ("unhardened child m/44'/148'/1'/5", &unhardened_child)] {
        match sc.send(0x80, 0xC2, 0x01, 0x00, path) {
            Ok(_) => return Err(format!("the card exported the private key at {label}")),
            Err(e) => println!("export private at {label}: refused ({e})"),
        }
    }
    let xpub = sc.send(0x80, 0xC2, 0x01, 0x02, &account).map_err(|e| format!("extended public export refused: {e}"))?;
    println!("export extended public at the account: allowed ({} bytes)", xpub.len());
    // From it, every spend note's public key in software: the same as the
    // card's own and the software vault's.
    let field = |tag: u8| -> Option<&[u8]> {
        let body = xpub.get(2..)?; // A1 <len>
        let mut i = 0;
        while i + 2 <= body.len() {
            let (t, len) = (body[i], body[i + 1] as usize);
            if t == tag {
                return body.get(i + 2..i + 2 + len);
            }
            i += 2 + len;
        }
        None
    };
    let card_account = kenter_vault::notekey::SpendAccount::from_parts(
        field(0x80).ok_or("xpub: no public key")?,
        field(0x82).ok_or("xpub: no chain code")?,
    )
    .map_err(|e| e.to_string())?;
    if card_account != soft.spend_account(VAULT_PASS).map_err(|e| e.to_string())? {
        return Err("the card's spend account is not the software vault's".into());
    }
    for n in [0u32, 1, 77, 4_000_000] {
        let from_account = card_account.child(n).map_err(|e| e.to_string())?;
        let reply = sc.send(0x80, 0xC2, 0x01, 0x01, &card_path(NoteScheme::Spend, n)).map_err(|e| format!("public n={n}: {e}"))?;
        if !reply.windows(65).any(|w| w == sec1(&from_account)) {
            return Err(format!("spend n={n}: the key derived from the card's account is not the card's"));
        }
    }
    println!("spend keys derived from the card's account: equal to the card's own and the software vault's");
    // Under the exportable subtree (depth five and more) the private key
    // comes out, so an extended key there must not: with it, one private
    // key would give the siblings away. The parent m/43'/60'/1581'/148' is
    // ordinary to the card and its extended public key does come out; that
    // is harmless, since every bearer key below it is a hardened child.
    let bearer_key = card_path(NoteScheme::Bearer, 9);
    match sc.send(0x80, 0xC2, 0x01, 0x02, &bearer_key) {
        Ok(_) => return Err("the card exported an extended key at an exportable bearer key".into()),
        Err(e) => println!("export extended public at a bearer key: refused ({e})"),
    }

    let _ = std::fs::remove_dir_all(&dir);
    println!("\nALL CHECKS PASS");
    Ok(())
}
