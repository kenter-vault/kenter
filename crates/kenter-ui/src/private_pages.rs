//! The pages of a private wallet, other than the billfold.
//!
//! A child of the crate root so it builds from the same row helpers as
//! every other page; the drawings are the same ones, plus `notice`.

use std::collections::HashMap;

use taffy::prelude::*;

use super::{buttons_row, field_row, leaf, notice_band, panel_of, working_bar, Action, Skin};

/// How many notes one deposit screen makes. Each is its own transaction,
/// so a large number is a long wait and many fees; more can be made again.
pub const MAX_DEPOSIT_NOTES: u32 = 10;

/// The private deposit page.
#[derive(Debug, Clone)]
pub struct PrivateDepositView {
    /// The values a note can have, as shown ("$10.0000000"), largest first.
    pub values: Vec<String>,
    /// Which of `values` is picked.
    pub selected: usize,
    /// How many notes.
    pub count: u32,
    /// `count` notes of the picked value, as shown.
    pub total: String,
    /// The account the deposits are paid from.
    pub from: Option<String>,
    /// Said when the picked value is a fee note: when to make them.
    pub advice: Option<String>,
    pub notice: String,
    pub state: PrivateDepositState,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PrivateDepositState {
    Form { error: Option<String> },
    /// Notes deposit one after another; `landed` have.
    Working { landed: u32, total: u32, what: String },
    Done { landed: u32, total: String },
    /// Stopped. `landed` notes were deposited before it did; each is in the
    /// billfold already.
    Failed { landed: u32, message: String },
}

fn header(tree: &mut TaffyTree<()>, skins: &mut HashMap<NodeId, Skin>, title: &str, sub: &str) -> NodeId {
    leaf(
        tree,
        skins,
        Style {
            size: Size { width: percent(1.0), height: length(96.0) },
            flex_shrink: 0.0,
            ..Default::default()
        },
        Skin::new("header").text("eyebrow", "Deposit").text("title", title).text("subtitle", sub),
    )
}

pub(crate) fn deposit_page(
    tree: &mut TaffyTree<()>,
    skins: &mut HashMap<NodeId, Skin>,
    view: &PrivateDepositView,
) -> Vec<NodeId> {
    let band = notice_band(tree, skins, &view.notice);
    let mut out = vec![band];
    match &view.state {
        PrivateDepositState::Form { error } => {
            out.push(header(
                tree,
                skins,
                "Make private notes",
                "each note is a fixed value in a shared pool",
            ));
            // The values, as a row of choices: the picked one is primary.
            let picks: Vec<(String, Action, bool)> = view
                .values
                .iter()
                .enumerate()
                .map(|(i, v)| (v.clone(), Action::PickDenomination(i), i == view.selected))
                .collect();
            let picks: Vec<(&str, Action, bool)> = picks.iter().map(|(l, a, p)| (l.as_str(), *a, *p)).collect();
            out.push(buttons_row(tree, skins, &picks));
            let mut rows = vec![field_row(
                tree,
                skins,
                "notes",
                &format!(
                    "{} \u{d7} {} = {}",
                    view.count,
                    view.values.get(view.selected).map(String::as_str).unwrap_or(""),
                    view.total
                ),
            )];
            if let Some(from) = &view.from {
                rows.push(field_row(tree, skins, "paid from", from));
            }
            rows.push(field_row(
                tree,
                skins,
                "how",
                "one transaction per note, one after another; each note is kept before it is sent",
            ));
            if let Some(advice) = &view.advice {
                rows.push(field_row(tree, skins, "fee notes", advice));
            }
            if let Some(e) = error {
                rows.push(field_row(tree, skins, "", e));
            }
            out.push(buttons_row(
                tree,
                skins,
                &[
                    ("Deposit", Action::Deposit, true),
                    ("Fewer", Action::FewerNotes, false),
                    ("More", Action::MoreNotes, false),
                ],
            ));
            out.push(panel_of(tree, skins, &rows));
        }
        PrivateDepositState::Working { landed, total, what } => {
            out.push(header(tree, skins, "Depositing", &format!("{landed} of {total} landed")));
            out.push(working_bar(tree, skins));
            let rows = vec![field_row(tree, skins, "step", what)];
            out.push(panel_of(tree, skins, &rows));
        }
        PrivateDepositState::Done { landed, total } => {
            let sub = if *landed == 1 {
                "the note is in the billfold".to_string()
            } else {
                format!("{landed} notes are in the billfold")
            };
            out.push(header(tree, skins, &format!("Deposited {total}"), &sub));
            out.push(buttons_row(
                tree,
                skins,
                &[("Another", Action::Continue, false), ("Billfold", Action::Back, true)],
            ));
            let rows = vec![field_row(
                tree,
                skins,
                "backup",
                "your recovery phrase restores these notes",
            )];
            out.push(panel_of(tree, skins, &rows));
        }
        PrivateDepositState::Failed { landed, message } => {
            out.push(header(tree, skins, "Deposit did not finish", "check the reason below"));
            out.push(buttons_row(
                tree,
                skins,
                &[("Try again", Action::Continue, true), ("Billfold", Action::Back, false)],
            ));
            let mut rows = vec![field_row(tree, skins, "reason", message)];
            if *landed > 0 {
                rows.push(field_row(
                    tree,
                    skins,
                    "landed before it stopped",
                    &format!("{landed} - they are in the billfold"),
                ));
            }
            rows.push(field_row(
                tree,
                skins,
                "if a deposit was sent",
                "its note was kept first; the billfold shows it once the ledger does",
            ));
            out.push(panel_of(tree, skins, &rows));
        }
    }
    out
}

/// The private receive page.
#[derive(Debug, Clone)]
pub struct PrivateReceiveView {
    pub notice: String,
    pub state: PrivateReceiveState,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PrivateReceiveState {
    /// An amount being typed, and how it splits into notes.
    Form { typed: String, split: Option<String>, error: Option<String> },
    Working { what: String },
    /// A request, made and kept: shown until it is paid, and watched.
    Ready {
        /// What the payer is given, and what the QR encodes.
        request: String,
        total: String,
        /// How the total splits, as shown ("$10 + $1 + $1").
        split: String,
        notes: u32,
        /// How many of `notes` are in the tree.
        paid: u32,
        /// The watch, in the holder's words.
        status: String,
        copied: bool,
    },
    Failed { message: String },
}

fn receive_header(tree: &mut TaffyTree<()>, skins: &mut HashMap<NodeId, Skin>, title: &str, sub: &str) -> NodeId {
    leaf(
        tree,
        skins,
        Style {
            size: Size { width: percent(1.0), height: length(96.0) },
            flex_shrink: 0.0,
            ..Default::default()
        },
        Skin::new("header").text("eyebrow", "Accept").text("title", title).text("subtitle", sub),
    )
}

pub(crate) fn receive_page(
    tree: &mut TaffyTree<()>,
    skins: &mut HashMap<NodeId, Skin>,
    view: &PrivateReceiveView,
) -> Vec<NodeId> {
    let band = notice_band(tree, skins, &view.notice);
    let mut out = vec![band];
    match &view.state {
        PrivateReceiveState::Form { typed, split, error } => {
            out.push(receive_header(
                tree,
                skins,
                "Ask to be paid",
                "an amount, made of notes the payer's wallet pays one by one",
            ));
            out.push(buttons_row(tree, skins, &[("Make request", Action::Confirm, true)]));
            let mut rows = vec![leaf(
                tree,
                skins,
                Style {
                    size: Size { width: percent(1.0), height: length(56.0) },
                    flex_shrink: 0.0,
                    ..Default::default()
                },
                Skin::new("entry-row-large")
                    .text("label", "amount")
                    .text("value", &format!("{typed}|"))
                    .text("hint", "Enter to make the request"),
            )];
            if let Some(split) = split {
                rows.push(field_row(tree, skins, "as notes", split));
            }
            rows.push(field_row(
                tree,
                skins,
                "good for",
                "one payment; each note in it is paid once, in its own contract",
            ));
            if let Some(e) = error {
                rows.push(field_row(tree, skins, "", e));
            }
            out.push(panel_of(tree, skins, &rows));
        }
        PrivateReceiveState::Working { what } => {
            out.push(receive_header(tree, skins, "Making the request", what));
            out.push(working_bar(tree, skins));
        }
        PrivateReceiveState::Ready { request, total, split, notes, paid, status, copied } => {
            let title = if paid >= notes { format!("Paid {total}") } else { format!("Ask for {total}") };
            out.push(receive_header(tree, skins, &title, status));
            out.push(buttons_row(
                tree,
                skins,
                &[
                    (if *copied { "Copied" } else { "Copy request" }, Action::Copy, true),
                    ("New request", Action::NewReceive, false),
                ],
            ));
            // Dark modules on a white quiet zone, as the standard tag is.
            let code = match crate::qr::svg(request, "#0b0e16", "#ffffff") {
                Ok(svg) => Skin::inline_svg(svg),
                Err(e) => Skin::new("qr-unavailable").text("message", &format!("QR unavailable: {e}")),
            };
            let qr = leaf(
                tree,
                skins,
                Style { size: Size { width: length(216.0), height: length(216.0) }, flex_shrink: 0.0, ..Default::default() },
                code,
            );
            let rows = vec![
                field_row(tree, skins, "notes", &format!("{split} \u{2014} {paid} of {notes} paid")),
                qr,
                field_row(
                    tree,
                    skins,
                    "good for",
                    "one payment. Whoever sees it can tell when it is paid, but cannot spend the notes",
                ),
                field_row(tree, skins, "request", request),
            ];
            out.push(panel_of(tree, skins, &rows));
        }
        PrivateReceiveState::Failed { message } => {
            out.push(receive_header(tree, skins, "No request was made", "check the reason below"));
            out.push(buttons_row(
                tree,
                skins,
                &[("Try again", Action::NewReceive, true), ("Billfold", Action::Back, false)],
            ));
            let rows = vec![field_row(tree, skins, "reason", message)];
            out.push(panel_of(tree, skins, &rows));
        }
    }
    out
}

/// Paying a private request.
#[derive(Debug, Clone)]
pub struct PrivatePayView {
    pub notice: String,
    pub state: PrivatePayState,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PrivatePayState {
    /// The request being pasted. `shown` is what was read of it.
    Entry { shown: String, error: Option<String> },
    /// The contracts it names are being synced.
    Checking,
    /// What paying would do, before anything is sent.
    Review {
        /// "$12 as $10 + $1 + $1".
        asks: String,
        /// Facts, in order: already paid, being paid, will pay, missing.
        lines: Vec<(String, String)>,
        /// Something is left to pay and this wallet holds the notes for it.
        can_pay: bool,
    },
    /// Notes being proved and sent, one after another.
    Working { done: u32, total: u32, what: String },
    Done { paid: u32, total: String },
    /// Stopped. `paid` notes were paid before it did.
    Failed { paid: u32, message: String },
}

fn pay_header(tree: &mut TaffyTree<()>, skins: &mut HashMap<NodeId, Skin>, title: &str, sub: &str) -> NodeId {
    leaf(
        tree,
        skins,
        Style {
            size: Size { width: percent(1.0), height: length(96.0) },
            flex_shrink: 0.0,
            ..Default::default()
        },
        Skin::new("header").text("eyebrow", "Pay").text("title", title).text("subtitle", sub),
    )
}

pub(crate) fn pay_page(tree: &mut TaffyTree<()>, skins: &mut HashMap<NodeId, Skin>, view: &PrivatePayView) -> Vec<NodeId> {
    let band = notice_band(tree, skins, &view.notice);
    let mut out = vec![band];
    match &view.state {
        PrivatePayState::Entry { shown, error } => {
            out.push(pay_header(tree, skins, "Pay a request", "paste the request the payee gave you"));
            out.push(buttons_row(
                tree,
                skins,
                &[("Check", Action::Confirm, true), ("Paste", Action::Paste, false), ("Back", Action::Back, false)],
            ));
            let mut rows = vec![leaf(
                tree,
                skins,
                Style {
                    size: Size { width: percent(1.0), height: length(56.0) },
                    flex_shrink: 0.0,
                    ..Default::default()
                },
                Skin::new("entry-row")
                    .text("label", "request")
                    .text("value", &format!("{shown}|"))
                    .text("hint", "Enter to check it"),
            )];
            rows.push(field_row(
                tree,
                skins,
                "nothing is sent yet",
                "the next step shows what would be paid, and from which notes",
            ));
            if let Some(e) = error {
                rows.push(field_row(tree, skins, "", e));
            }
            out.push(panel_of(tree, skins, &rows));
        }
        PrivatePayState::Checking => {
            out.push(pay_header(tree, skins, "Checking the request", "reading the contracts it names"));
            out.push(working_bar(tree, skins));
        }
        PrivatePayState::Review { asks, lines, can_pay } => {
            out.push(pay_header(tree, skins, &format!("Pay {asks}"), "check, then pay"));
            let buttons: Vec<(&str, Action, bool)> = if *can_pay {
                vec![("Pay", Action::Confirm, true), ("Back", Action::Back, false)]
            } else {
                vec![("Back", Action::Back, true)]
            };
            out.push(buttons_row(tree, skins, &buttons));
            let rows: Vec<NodeId> = lines.iter().map(|(k, v)| field_row(tree, skins, k, v)).collect();
            out.push(panel_of(tree, skins, &rows));
        }
        PrivatePayState::Working { done, total, what } => {
            out.push(pay_header(tree, skins, "Paying", &format!("{done} of {total} notes paid")));
            out.push(working_bar(tree, skins));
            let rows = vec![
                field_row(tree, skins, "step", what),
                field_row(tree, skins, "each note", "is proved on this computer, then sent; proving takes a while"),
            ];
            out.push(panel_of(tree, skins, &rows));
        }
        PrivatePayState::Done { paid, total } => {
            let sub = if *paid == 1 { "1 note paid".to_string() } else { format!("{paid} notes paid") };
            out.push(pay_header(tree, skins, &format!("Paid {total}"), &sub));
            out.push(buttons_row(tree, skins, &[("Billfold", Action::Back, true)]));
            let rows = vec![field_row(
                tree,
                skins,
                "the payee",
                "sees the payment in the contract; there is nothing to send them",
            )];
            out.push(panel_of(tree, skins, &rows));
        }
        PrivatePayState::Failed { paid, message } => {
            out.push(pay_header(tree, skins, "The payment did not finish", "check the reason below"));
            out.push(buttons_row(
                tree,
                skins,
                &[("Check again", Action::Continue, true), ("Billfold", Action::Back, false)],
            ));
            let mut rows = vec![field_row(tree, skins, "reason", message)];
            if *paid > 0 {
                rows.push(field_row(
                    tree,
                    skins,
                    "paid before it stopped",
                    &format!("{paid} - checking the request again pays only the rest"),
                ));
            }
            out.push(panel_of(tree, skins, &rows));
        }
    }
    out
}

/// Redeeming private notes for an amount.
#[derive(Debug, Clone)]
pub struct PrivateRedeemView {
    pub notice: String,
    pub state: PrivateRedeemState,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PrivateRedeemState {
    /// The amount, and which held notes make it.
    Amount { typed: String, picked: Option<String>, error: Option<String> },
    /// Where it goes. `amount` is what was picked, as shown.
    Destination { amount: String, typed: String, error: Option<String> },
    /// What will be sent, before it is: a redemption is final, and
    /// a pasted address may not be the one meant.
    Review { amount: String, to: String, fee: Option<String>, card: Option<String> },
    Working { done: u32, total: u32, what: String },
    Done { redeemed: u32, total: String, to: String },
    Failed { redeemed: u32, message: String },
}

fn redeem_header(tree: &mut TaffyTree<()>, skins: &mut HashMap<NodeId, Skin>, title: &str, sub: &str) -> NodeId {
    leaf(
        tree,
        skins,
        Style {
            size: Size { width: percent(1.0), height: length(96.0) },
            flex_shrink: 0.0,
            ..Default::default()
        },
        Skin::new("header").text("eyebrow", "Redeem").text("title", title).text("subtitle", sub),
    )
}

fn typed_row(tree: &mut TaffyTree<()>, skins: &mut HashMap<NodeId, Skin>, label: &str, typed: &str, hint: &str) -> NodeId {
    leaf(
        tree,
        skins,
        Style {
            size: Size { width: percent(1.0), height: length(56.0) },
            flex_shrink: 0.0,
            ..Default::default()
        },
        Skin::new("entry-row").text("label", label).text("value", &format!("{typed}|")).text("hint", hint),
    )
}

pub(crate) fn redeem_page(
    tree: &mut TaffyTree<()>,
    skins: &mut HashMap<NodeId, Skin>,
    view: &PrivateRedeemView,
) -> Vec<NodeId> {
    let band = notice_band(tree, skins, &view.notice);
    let mut out = vec![band];
    match &view.state {
        PrivateRedeemState::Amount { typed, picked, error } => {
            out.push(redeem_header(tree, skins, "Redeem notes", "an amount, paid out to a Stellar account"));
            out.push(buttons_row(tree, skins, &[("Next", Action::Confirm, true), ("Back", Action::Back, false)]));
            let mut rows = vec![typed_row(tree, skins, "amount", typed, "Enter for the next step")];
            if let Some(p) = picked {
                rows.push(field_row(tree, skins, "from notes", p));
            }
            if let Some(e) = error {
                rows.push(field_row(tree, skins, "", e));
            }
            out.push(panel_of(tree, skins, &rows));
        }
        PrivateRedeemState::Destination { amount, typed, error } => {
            out.push(redeem_header(tree, skins, &format!("Redeem {amount}"), "to which Stellar account?"));
            out.push(buttons_row(
                tree,
                skins,
                &[
                    ("Redeem", Action::Confirm, true),
                    ("My account", Action::UseOwnAccount, false),
                    ("Paste", Action::Paste, false),
                    ("Back", Action::Back, false),
                ],
            ));
            let mut rows = vec![
                typed_row(tree, skins, "account", typed, "Enter to redeem"),
                field_row(
                    tree,
                    skins,
                    "what happens",
                    "each note is proved here and redeemed by its own transaction; the account receives the asset and needs a trustline for it",
                ),
                field_row(
                    tree,
                    skins,
                    "sent from",
                    "your own Stellar account, which the ledger shows beside the redemption",
                ),
            ];
            if let Some(e) = error {
                rows.push(field_row(tree, skins, "", e));
            }
            out.push(panel_of(tree, skins, &rows));
        }
        PrivateRedeemState::Review { amount, to, fee, card } => {
            out.push(redeem_header(tree, skins, &format!("Redeem {amount}?"), "check the account, then redeem"));
            out.push(buttons_row(tree, skins, &[("Redeem", Action::Confirm, true), ("Back", Action::Back, false)]));
            let ends = if to.len() > 12 { format!("starts {}, ends {}", &to[..4], &to[to.len() - 4..]) } else { to.clone() };
            let mut rows = vec![
                field_row(tree, skins, "to", to),
                field_row(tree, skins, "check", &ends),
            ];
            // Shown before the proof binds it.
            if let Some(fee) = fee {
                rows.push(field_row(tree, skins, "relayer", fee));
            }
            if let Some(card) = card {
                rows.push(field_row(tree, skins, "card", card));
            }
            rows.extend([
                field_row(tree, skins, "final", "a redemption cannot be undone; the notes are spent"),
            ]);
            out.push(panel_of(tree, skins, &rows));
        }
        PrivateRedeemState::Working { done, total, what } => {
            out.push(redeem_header(tree, skins, "Redeeming", &format!("{done} of {total} notes redeemed")));
            out.push(working_bar(tree, skins));
            let rows = vec![field_row(tree, skins, "step", what)];
            out.push(panel_of(tree, skins, &rows));
        }
        PrivateRedeemState::Done { redeemed, total, to } => {
            let sub = if *redeemed == 1 { "1 note redeemed".to_string() } else { format!("{redeemed} notes redeemed") };
            out.push(redeem_header(tree, skins, &format!("Redeemed {total}"), &sub));
            out.push(buttons_row(tree, skins, &[("Billfold", Action::Back, true)]));
            let rows = vec![field_row(tree, skins, "paid to", to)];
            out.push(panel_of(tree, skins, &rows));
        }
        PrivateRedeemState::Failed { redeemed, message } => {
            out.push(redeem_header(tree, skins, "Redeeming did not finish", "check the reason below"));
            out.push(buttons_row(tree, skins, &[("Billfold", Action::Back, true)]));
            let mut rows = vec![field_row(tree, skins, "reason", message)];
            if *redeemed > 0 {
                rows.push(field_row(
                    tree,
                    skins,
                    "redeemed before it stopped",
                    &format!("{redeemed} - redeem the rest as a new amount"),
                ));
            }
            out.push(panel_of(tree, skins, &rows));
        }
    }
    out
}
