//! How long a real card takes per private-note key.
//!
//! Read-only: verifies the PIN, then only exports public keys and signs a
//! fixed test message. Nothing on the card is written or changed. A wrong
//! PIN does use up one attempt, as it would anywhere.
//!
//! Times, at the spend path `m/44'/148'/1'/n'` (four hardened steps from
//! the master, which is where this applet always starts):
//! - exporting one note's public key, as a restore scan does per index;
//! - signing with one note key, as each spend does;
//! - exporting the spend account's extended public key, once, which is all
//!   an unhardened last level would need.
//!
//! Run, with the card in the reader:
//!   KENTER_CARD_PIN=123456 cargo run -p stellar-keycard --example note_key_timing

use std::time::{Duration, Instant};

use stellar_keycard::{card_identity_pubkey, parse_signature_template, SecureChannelV2, Transport};

const SELECT_AID: &[u8] = &[0x00, 0xA4, 0x04, 0x00, 0x09, 0xA0, 0x00, 0x00, 0x08, 0x04, 0x00, 0x01, 0x01, 0x01];
const ROUNDS: u32 = 10;

fn main() {
    if let Err(e) = run() {
        println!("FAILED: {e}");
        std::process::exit(1);
    }
}

fn hardened(levels: &[u32]) -> Vec<u8> {
    levels.iter().flat_map(|l| (l | 0x8000_0000).to_be_bytes()).collect()
}

fn report(what: &str, times: &[Duration]) {
    let total: Duration = times.iter().sum();
    let each = total / times.len() as u32;
    let max = times.iter().max().copied().unwrap_or_default();
    println!("{what}: {:.0} ms each on average, slowest {:.0} ms ({} rounds)", each.as_secs_f64() * 1e3, max.as_secs_f64() * 1e3, times.len());
}

fn run() -> Result<(), String> {
    let pin = std::env::var("KENTER_CARD_PIN").map_err(|_| "set KENTER_CARD_PIN to the card's PIN".to_string())?;
    let mut t = Transport::connect().map_err(|e| format!("reader/card: {e}"))?;
    let select = t.transmit(SELECT_AID).map_err(|e| e.to_string())?;
    let body = select.get(..select.len().saturating_sub(2)).unwrap_or(&[]);
    let info = stellar_keycard::transport::parse_application_info(body).map_err(|e| e.to_string())?;
    if !info.initialized {
        return Err("this card has not been set up; nothing to time".into());
    }
    let id = card_identity_pubkey(&select).map_err(|e| format!("not a Kenter card? {e}"))?;
    let mut sc = SecureChannelV2::open(&mut t, &id).map_err(|e| format!("secure channel: {e}"))?;
    sc.send(0x80, 0x20, 0x00, 0x00, pin.as_bytes()).map_err(|e| format!("PIN: {e}"))?;
    println!("card open; timing {ROUNDS} rounds of each\n");

    let message = [0x4b_u8; 32];
    let (mut publics, mut signs) = (Vec::new(), Vec::new());
    for n in 0..ROUNDS {
        let path = hardened(&[44, 148, 1, n]);
        let start = Instant::now();
        sc.send(0x80, 0xC2, 0x01, 0x01, &path).map_err(|e| format!("export public n={n}: {e}"))?;
        publics.push(start.elapsed());

        let mut data = message.to_vec();
        data.extend_from_slice(&path);
        let start = Instant::now();
        let resp = sc.send(0x80, 0xC0, 0x01, 0x00, &data).map_err(|e| format!("sign n={n}: {e}"))?;
        signs.push(start.elapsed());
        parse_signature_template(&resp).map_err(|e| format!("sign n={n}: {e}"))?;
    }
    let account = hardened(&[44, 148, 1]);
    let start = Instant::now();
    sc.send(0x80, 0xC2, 0x01, 0x02, &account).map_err(|e| format!("export extended public: {e}"))?;
    let xpub = start.elapsed();

    report("public key of one note (restore scan, per index)", &publics);
    report("signature with one note key (per spend)", &signs);
    println!("extended public key of the spend account (once): {:.0} ms", xpub.as_secs_f64() * 1e3);
    let each = publics.iter().sum::<Duration>() / publics.len() as u32;
    println!("\na restore scan of 2,000 indexes would take about {:.1} minutes on this card", each.as_secs_f64() * 2000.0 / 60.0);
    Ok(())
}
