//! Unblock a card whose PIN attempts are exhausted, using the PUK.
//!
//! ```text
//! KENTER_CARD_PUK=012345678901 KENTER_CARD_NEW_PIN=000000 \
//!   cargo run -p stellar-keycard --example card_unblock
//! ```
//!
//! A blocked PIN is not a dead card: the PUK sets a new PIN and restores the
//! attempts. What has no way back is exhausting the PUK as well, so this
//! sends **one** PUK attempt and reports what is left rather than guessing
//! again. `FACTORY RESET` is allowed once PIN *and* PUK are both exhausted,
//! which is a wipe, not a recovery — the seed is gone with it.
//!
//! The PIN a card holds is whatever last wrote it, and the two test harnesses
//! write different ones: the Java applet suite re-INITs a card with PIN
//! `000000`, while the Rust `on_metal` tests default to `123456`. Running one
//! after the other with the wrong PIN is what blocks a card, so read
//! `pin_retries` from the application info before sending anything.

use stellar_keycard::{StellarKeycard, Transport};

fn main() -> Result<(), String> {
    let puk = std::env::var("KENTER_CARD_PUK").unwrap_or_else(|_| "012345678901".into());
    let new_pin = std::env::var("KENTER_CARD_NEW_PIN").unwrap_or_else(|_| "000000".into());

    let t = Transport::connect().map_err(|e| format!("no card on the reader: {e}"))?;
    let mut card = StellarKeycard::connect(t).map_err(|e| e.to_string())?;

    let before = card.application_info().map_err(|e| e.to_string())?;
    println!(
        "before : initialized={} seeded={} pin_tries={:?}",
        before.initialized, before.key_initialized, before.pin_retries
    );
    if before.pin_retries.is_some_and(|n| n > 0) {
        println!("the PIN is not blocked ({:?} left) - nothing to do", before.pin_retries);
        return Ok(());
    }

    println!("unblocking with the PUK, setting PIN {new_pin}...");
    card.unblock_pin(puk.as_bytes(), new_pin.as_bytes())
        .map_err(|e| format!("{e}\nthe PUK was not accepted; do not guess again - \
                              each attempt moves the card closer to being unrecoverable"))?;

    let after = card.application_info().map_err(|e| e.to_string())?;
    println!("after  : pin_tries={:?}", after.pin_retries);
    println!("unblocked - the PIN is now {new_pin}");
    Ok(())
}
