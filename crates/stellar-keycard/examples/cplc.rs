//! Read the card's CPLC (Card Production Life Cycle) via a PIN-free
//! GlobalPlatform GET DATA. Read-only: no applet state, no PIN attempt.
//!
//! The genuineness anchor for the card-quality harness: the IC Fabricator
//! field is 0x4790 on a genuine NXP part, and the IC Type identifies the chip
//! family, so a counterfeit or relabelled card shows here.
//!
//! ```text
//! cargo run -p stellar-keycard --example cplc
//! ```

use stellar_keycard::Transport;

fn be16(b: &[u8], o: usize) -> u16 {
    ((b[o] as u16) << 8) | b[o + 1] as u16
}

fn main() -> Result<(), String> {
    let mut t = Transport::connect().map_err(|e| format!("reader/card: {e}"))?;

    // Select the ISD / card manager (empty AID) so GET DATA reaches it.
    let _ = t.transmit(&[0x00, 0xA4, 0x04, 0x00, 0x00]);

    // GET DATA, tag 9F7F = CPLC.
    let resp = t
        .transmit(&[0x80, 0xCA, 0x9F, 0x7F, 0x00])
        .map_err(|e| e.to_string())?;
    if resp.len() < 2 {
        return Err("short response".into());
    }
    let sw = ((resp[resp.len() - 2] as u16) << 8) | resp[resp.len() - 1] as u16;
    let data = &resp[..resp.len() - 2];
    println!("GET DATA 9F7F  SW={:04X}", sw);
    if sw != 0x9000 {
        return Err(format!("CPLC refused (SW={sw:04X}); some cards gate it"));
    }

    // Strip the 9F7F tag + length if present.
    let cplc = if data.len() > 3 && data[0] == 0x9F && data[1] == 0x7F {
        &data[3..]
    } else {
        data
    };
    if cplc.len() < 4 {
        return Err(format!("CPLC too short: {}", hex::encode(cplc)));
    }

    let fab = be16(cplc, 0);
    println!("CPLC ({} bytes): {}", cplc.len(), hex::encode(cplc));
    println!(
        "  IC Fabricator : {:04X}  ({})",
        fab,
        if fab == 0x4790 {
            "NXP — genuine"
        } else {
            "NOT NXP (0x4790) — suspect"
        }
    );
    println!("  IC Type       : {:04X}", be16(cplc, 2));
    if cplc.len() >= 10 {
        println!("  OS Identifier : {:04X}", be16(cplc, 4));
        println!(
            "  OS release    : date {:04X}  level {:04X}",
            be16(cplc, 6),
            be16(cplc, 8)
        );
    }
    if cplc.len() >= 16 {
        println!(
            "  IC fab date   : {:04X}   serial {}",
            be16(cplc, 10),
            hex::encode(&cplc[12..16])
        );
    }
    Ok(())
}
