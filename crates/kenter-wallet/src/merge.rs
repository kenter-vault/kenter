//! One store read against several mints.
//!
//! A [`TokenWallet`](crate::TokenWallet) answers for one mint. A build that
//! offers several tokens has a mint per token, so a shell opens one wallet
//! per mint over the same store, reconciles each, and merges the readings
//! here. Each note then carries the answer of the ledger it belongs to.
//!
//! A note bound to a mint is easy: every other wallet reports it as
//! [`TokenStatus::OtherMint`] without reading anything. An unbound note is
//! not, because every wallet reads it against its own ledger, and slot ids
//! restart at zero on each mint. Another mint's slot of the same number is a
//! different note, and if that one is live the reading is `Counterfeit`. So
//! one ledger's `Counterfeit` about a note no ledger has confirmed says
//! little when there are other ledgers it could belong to.

use crate::models::{ReconciledToken, TokenStatus};

/// Merge one reconciliation per mint into one answer per note.
///
/// `readings` pairs each mint's contract id with what
/// [`reconcile`](crate::TokenWallet::reconcile) returned for it, all over the
/// same store. Notes keep the order of the first reading that has them.
///
/// - A note bound to one of these mints takes that mint's answer. That
///   includes a note this very pass bound.
/// - A note bound to a mint that is not among them stays `OtherMint`.
/// - A note no mint has confirmed is `Counterfeit` only if every ledger said
///   so, and `Unbound` otherwise. When more than one ledger was asked, the
///   amount is dropped: it is the amount of whatever sits in that slot on a
///   ledger that did not confirm this note.
///
/// With a single reading the result is that reading, unchanged.
pub fn merge_readings(readings: Vec<(String, Vec<ReconciledToken>)>) -> Vec<ReconciledToken> {
    if readings.len() == 1 {
        return readings.into_iter().next().map(|(_, r)| r).unwrap_or_default();
    }

    let mut order: Vec<String> = Vec::new();
    for (_, tokens) in &readings {
        for t in tokens {
            if !order.contains(&t.held.id) {
                order.push(t.held.id.clone());
            }
        }
    }

    let mut out = Vec::with_capacity(order.len());
    for id in order {
        let entries: Vec<(&str, &ReconciledToken)> = readings
            .iter()
            .filter_map(|(mint, tokens)| {
                tokens.iter().find(|t| t.held.id == id).map(|t| (mint.as_str(), t))
            })
            .collect();

        // The note's own mint has answered.
        if let Some((_, own)) = entries.iter().find(|(mint, t)| {
            t.status != TokenStatus::OtherMint && t.held.mint.as_deref() == Some(*mint)
        }) {
            out.push((*own).clone());
            continue;
        }

        // The ledgers that actually read it. None means it is bound to a
        // mint that is not listed.
        let judged: Vec<&ReconciledToken> = entries
            .iter()
            .map(|(_, t)| *t)
            .filter(|t| t.status != TokenStatus::OtherMint)
            .collect();
        let Some(first) = judged.first() else {
            out.push(entries[0].1.clone());
            continue;
        };

        // Unbound, and nothing confirmed it.
        let mut merged = (*first).clone();
        if judged.len() > 1 {
            let all_counterfeit = judged.iter().all(|t| t.status == TokenStatus::Counterfeit);
            merged.status =
                if all_counterfeit { TokenStatus::Counterfeit } else { TokenStatus::Unbound };
            merged.on_chain_amount = None;
        }
        out.push(merged);
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::testing::note;

    const USDC: &str = "CUSDCMINT";
    const EURC: &str = "CEURCMINT";

    fn read(seed: u8, bound: Option<&str>, status: TokenStatus, amount: Option<i128>) -> ReconciledToken {
        let mut held = note(seed, 1_000);
        held.mint = bound.map(str::to_string);
        ReconciledToken { held, status, on_chain_amount: amount }
    }

    fn two(usdc: Vec<ReconciledToken>, eurc: Vec<ReconciledToken>) -> Vec<ReconciledToken> {
        merge_readings(vec![(USDC.into(), usdc), (EURC.into(), eurc)])
    }

    /// With one mint, nothing is reinterpreted.
    #[test]
    fn a_single_reading_passes_through() {
        let reading = vec![
            read(1, None, TokenStatus::Counterfeit, Some(5)),
            read(2, Some(USDC), TokenStatus::Active, Some(1_000)),
            read(3, Some("CGONE"), TokenStatus::OtherMint, None),
        ];
        let merged = merge_readings(vec![(USDC.into(), reading.clone())]);
        assert_eq!(merged.len(), 3);
        for (m, r) in merged.iter().zip(&reading) {
            assert_eq!((m.status, m.on_chain_amount, &m.held), (r.status, r.on_chain_amount, &r.held));
        }
    }

    #[test]
    fn a_bound_note_takes_its_own_mints_answer() {
        let merged = two(
            vec![read(1, Some(EURC), TokenStatus::OtherMint, None)],
            vec![read(1, Some(EURC), TokenStatus::Redeemed, None)],
        );
        assert_eq!(merged.len(), 1);
        assert_eq!(merged[0].status, TokenStatus::Redeemed);
    }

    /// The first wallet read it before the second bound it, so its snapshot
    /// is unbound and its verdict is about another note.
    #[test]
    fn a_note_bound_during_the_pass_is_not_called_counterfeit() {
        let merged = two(
            vec![read(1, None, TokenStatus::Counterfeit, Some(9_999))],
            vec![read(1, Some(EURC), TokenStatus::Active, Some(1_000))],
        );
        assert_eq!(merged[0].status, TokenStatus::Active);
        assert_eq!(merged[0].on_chain_amount, Some(1_000));
        assert_eq!(merged[0].held.mint.as_deref(), Some(EURC));
    }

    /// One ledger has some other live note in that slot; the other has
    /// nothing. Nobody confirmed it, and nobody's amount is about it.
    #[test]
    fn one_ledgers_counterfeit_does_not_condemn_an_unconfirmed_note() {
        let merged = two(
            vec![read(1, None, TokenStatus::Counterfeit, Some(9_999))],
            vec![read(1, None, TokenStatus::Unbound, None)],
        );
        assert_eq!(merged[0].status, TokenStatus::Unbound);
        assert_eq!(merged[0].on_chain_amount, None);
        assert_eq!(merged[0].trusted_amount(), 1_000);
    }

    #[test]
    fn counterfeit_on_every_ledger_is_counterfeit() {
        let merged = two(
            vec![read(1, None, TokenStatus::Counterfeit, Some(5))],
            vec![read(1, None, TokenStatus::Counterfeit, Some(7))],
        );
        assert_eq!(merged[0].status, TokenStatus::Counterfeit);
        assert_eq!(merged[0].trusted_amount(), 0);
    }

    #[test]
    fn a_note_on_an_unlisted_mint_stays_other_mint() {
        let merged = two(
            vec![read(1, Some("CGONE"), TokenStatus::OtherMint, None)],
            vec![read(1, Some("CGONE"), TokenStatus::OtherMint, None)],
        );
        assert_eq!(merged[0].status, TokenStatus::OtherMint);
    }

    /// A note forgotten between the two reads appears in one only; every
    /// note appears once, in the first reading's order.
    #[test]
    fn each_note_appears_once_in_first_seen_order() {
        let merged = two(
            vec![
                read(2, Some(USDC), TokenStatus::Active, Some(1_000)),
                read(1, Some(EURC), TokenStatus::OtherMint, None),
            ],
            vec![
                read(1, Some(EURC), TokenStatus::Active, Some(1_000)),
                read(2, Some(USDC), TokenStatus::OtherMint, None),
                read(3, Some(EURC), TokenStatus::Active, Some(1_000)),
            ],
        );
        let ids: Vec<_> = merged.iter().map(|t| t.held.id.clone()).collect();
        assert_eq!(ids, vec![note(2, 0).id, note(1, 0).id, note(3, 0).id]);
        assert!(merged.iter().all(|t| t.status == TokenStatus::Active));
    }
}
