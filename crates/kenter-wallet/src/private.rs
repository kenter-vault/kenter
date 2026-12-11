//! Private mode: what it takes to prove the spend of a note.
//!
//! A private-mode note is spent by a zero-knowledge proof that the spender
//! knows a note under the contract's tree and holds its key, without saying
//! which note. This module holds the inputs to that proof, the proof as the
//! contract takes it, and the port a shell implements to make one.
//!
//! Making the proof is heavy and native, so it is a port like the others:
//! the desktop runs the `kenter-prover` program. Building the inputs from a
//! stored note and the tree is not here yet.

use std::fmt;

use kenter_note::Field;
use kenter_vault::notekey::{NotePublic, NoteSecret};
use zeroize::{Zeroize, ZeroizeOnDrop};

/// The depth of the contract's tree, and so the length of a note's path.
pub const TREE_DEPTH: usize = 32;

/// Everything the circuit is given. The first seven are secret; `root`,
/// `nullifier` and `context` are what the proof shows publicly.
///
/// Field values are 32 bytes, big-endian. Wiped when dropped.
#[derive(Clone, PartialEq, Eq, Zeroize, ZeroizeOnDrop)]
pub struct SpendInputs {
    /// The note's nullifier key.
    pub nk: [u8; 32],
    /// The note's blinding value.
    pub blind: [u8; 32],
    /// The note's siblings up the tree, lowest first.
    pub path: [[u8; 32]; TREE_DEPTH],
    /// The note's position in the tree.
    pub position: u32,
    /// The note key's public point.
    pub pk_x: [u8; 32],
    pub pk_y: [u8; 32],
    /// The note key's signature over the spend message, r then s, s low.
    pub sig: [u8; 64],
    /// A root of the contract's tree that the note is under.
    pub root: [u8; 32],
    pub nullifier: [u8; 32],
    /// What the spend is bound to: the successor note, or the payout.
    pub context: [u8; 32],
}

impl fmt::Debug for SpendInputs {
    /// Never the secrets.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "SpendInputs {{ nullifier: {}, .. }}", hex::encode(self.nullifier))
    }
}

/// Room for the whole text of [`SpendInputs::to_prover_toml`], so that it
/// is written into one buffer that never moves. A string that grows leaves
/// its earlier, shorter copies behind in freed memory, unwiped.
const TOML_CAPACITY: usize = 4096;

fn push_field(out: &mut String, v: &[u8; 32]) {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    out.push_str("\"0x");
    for b in v {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 15) as usize] as char);
    }
    out.push('"');
}

fn push_bytes(out: &mut String, bytes: &[u8]) {
    for (i, b) in bytes.iter().enumerate() {
        if i > 0 {
            out.push_str(", ");
        }
        if *b >= 100 {
            out.push((b'0' + b / 100) as char);
        }
        if *b >= 10 {
            out.push((b'0' + (b / 10) % 10) as char);
        }
        out.push((b'0' + b % 10) as char);
    }
}

impl SpendInputs {
    /// The inputs as the prover reads them: a Noir `Prover.toml`.
    ///
    /// The text holds the secrets. Wipe it after use.
    ///
    /// Written piece by piece into one buffer, with no intermediate strings,
    /// so the returned text is this function's only copy of the secrets.
    pub fn to_prover_toml(&self) -> String {
        let mut out = String::with_capacity(TOML_CAPACITY);
        out.push_str("nk = ");
        push_field(&mut out, &self.nk);
        out.push_str("\nblind = ");
        push_field(&mut out, &self.blind);
        out.push_str("\npath = [");
        for (i, p) in self.path.iter().enumerate() {
            if i > 0 {
                out.push_str(", ");
            }
            push_field(&mut out, p);
        }
        out.push_str("]\nindex = [");
        for i in 0..TREE_DEPTH {
            if i > 0 {
                out.push_str(", ");
            }
            out.push_str(if (self.position >> i) & 1 == 1 { "true" } else { "false" });
        }
        out.push_str("]\npk_x = [");
        push_bytes(&mut out, &self.pk_x);
        out.push_str("]\npk_y = [");
        push_bytes(&mut out, &self.pk_y);
        out.push_str("]\nsig = [");
        push_bytes(&mut out, &self.sig);
        out.push_str("]\nroot = ");
        push_field(&mut out, &self.root);
        out.push_str("\nnullifier = ");
        push_field(&mut out, &self.nullifier);
        out.push_str("\ncontext = ");
        push_field(&mut out, &self.context);
        out.push('\n');
        debug_assert!(out.len() <= TOML_CAPACITY, "the buffer moved");
        out
    }

    /// Reads the text [`to_prover_toml`](Self::to_prover_toml) writes. Not
    /// a TOML reader: it takes that one layout, one `name = value` a line.
    pub fn from_prover_toml(text: &str) -> Result<Self, ProveError> {
        let bad = |what: &str| ProveError::Inputs(what.to_string());
        let value = |name: &str| -> Result<&str, ProveError> {
            text.lines()
                .find_map(|l| l.strip_prefix(name).and_then(|r| r.trim_start().strip_prefix('=')))
                .map(str::trim)
                .ok_or_else(|| bad(&format!("no `{name}`")))
        };
        let field = |s: &str| -> Result<[u8; 32], ProveError> {
            let h = s.trim().trim_matches('"');
            let h = h.strip_prefix("0x").ok_or_else(|| bad("a field value must start 0x"))?;
            let mut out = [0u8; 32];
            hex::decode_to_slice(h, &mut out).map_err(|_| bad("a field value must be 64 hex digits"))?;
            Ok(out)
        };
        let items = |s: &'_ str| -> Result<Vec<String>, ProveError> {
            let inner = s.strip_prefix('[').and_then(|r| r.strip_suffix(']')).ok_or_else(|| bad("a list was expected"))?;
            Ok(inner.split(',').map(|i| i.trim().to_string()).collect())
        };
        let bytes = |name: &str, out: &mut [u8]| -> Result<(), ProveError> {
            let list = items(value(name)?)?;
            if list.len() != out.len() {
                return Err(bad(&format!("`{name}` has the wrong length")));
            }
            for (o, i) in out.iter_mut().zip(&list) {
                *o = i.parse().map_err(|_| bad(&format!("`{name}` holds something that is not a byte")))?;
            }
            Ok(())
        };

        let mut path = [[0u8; 32]; TREE_DEPTH];
        let list = items(value("path")?)?;
        if list.len() != TREE_DEPTH {
            return Err(bad("`path` has the wrong length"));
        }
        for (p, i) in path.iter_mut().zip(&list) {
            *p = field(i)?;
        }
        let bits = items(value("index")?)?;
        if bits.len() != TREE_DEPTH {
            return Err(bad("`index` has the wrong length"));
        }
        let mut position = 0u32;
        for (i, b) in bits.iter().enumerate() {
            match b.as_str() {
                "true" => position |= 1 << i,
                "false" => {}
                _ => return Err(bad("`index` holds something that is not true or false")),
            }
        }
        let (mut pk_x, mut pk_y, mut sig) = ([0u8; 32], [0u8; 32], [0u8; 64]);
        bytes("pk_x", &mut pk_x)?;
        bytes("pk_y", &mut pk_y)?;
        bytes("sig", &mut sig)?;
        Ok(SpendInputs {
            nk: field(value("nk")?)?,
            blind: field(value("blind")?)?,
            path,
            position,
            pk_x,
            pk_y,
            sig,
            root: field(value("root")?)?,
            nullifier: field(value("nullifier")?)?,
            context: field(value("context")?)?,
        })
    }
}

/// A note this wallet can spend: its key's public point and its two
/// secrets. The key itself stays in the vault.
#[derive(Debug, Clone)]
pub struct OwnNote {
    pub public: NotePublic,
    pub nk: NoteSecret,
    pub blind: NoteSecret,
}

fn secret_field(s: &NoteSecret) -> Result<Field, ProveError> {
    Field::from_bytes(s.as_bytes()).ok_or_else(|| ProveError::Inputs("a note secret is not a field value".into()))
}

impl OwnNote {
    /// What a payer is given to pay this note to.
    pub fn owner(&self) -> Result<Field, ProveError> {
        Ok(kenter_note::owner(&self.public.x, &self.public.y, &secret_field(&self.nk)?))
    }

    /// The note's leaf in the tree.
    pub fn commitment(&self) -> Result<Field, ProveError> {
        Ok(kenter_note::commitment(&self.owner()?, &secret_field(&self.blind)?))
    }

    /// What marks the note spent.
    pub fn nullifier(&self) -> Result<Field, ProveError> {
        Ok(kenter_note::nullifier(&secret_field(&self.nk)?, &self.commitment()?))
    }
}

/// A spend with everything but the signature: what the vault is asked to
/// sign, and the inputs waiting for it.
pub struct PreparedSpend {
    /// The 32 bytes the note key signs.
    pub message: [u8; 32],
    inputs: SpendInputs,
}

impl PreparedSpend {
    /// Works out a spend of `note` against the tree made of `leaves`, bound
    /// to `context` (from `kenter_note::context_pay` or `context_redeem`).
    ///
    /// The root is the one over all of `leaves`, so the caller decides how
    /// new a root to prove against by how many leaves it passes. Pass every
    /// leaf the contract has: a proof against an old root shows the note is
    /// among the fewer leaves that existed then.
    pub fn new(note: &OwnNote, leaves: &[Field], context: &Field) -> Result<Self, ProveError> {
        let commitment = note.commitment()?;
        let position = leaves
            .iter()
            .position(|l| *l == commitment)
            .ok_or_else(|| ProveError::Inputs("the note is not among the leaves".into()))?;
        let (root, siblings) = kenter_note::tree::root_and_path(TREE_DEPTH, leaves, Some(position))
            .ok_or_else(|| ProveError::Inputs("the leaves do not fit the tree".into()))?;
        let mut path = [[0u8; 32]; TREE_DEPTH];
        for (p, s) in path.iter_mut().zip(&siblings) {
            *p = s.to_bytes();
        }
        let nullifier = note.nullifier()?;
        let message = kenter_note::message(&nullifier, context).to_bytes();
        Ok(PreparedSpend {
            message,
            inputs: SpendInputs {
                nk: *note.nk.as_bytes(),
                blind: *note.blind.as_bytes(),
                path,
                position: position as u32,
                pk_x: note.public.x,
                pk_y: note.public.y,
                sig: [0u8; 64],
                root: root.to_bytes(),
                nullifier: nullifier.to_bytes(),
                context: context.to_bytes(),
            },
        })
    }

    /// The inputs, with the note key's signature over [`message`](Self::message).
    ///
    /// The signature is checked here against the note's public key: a wrong
    /// key index, a faulty signer or an s in the upper half is refused now
    /// and by name, not seconds later by the prover.
    pub fn finish(mut self, sig: [u8; 64]) -> Result<SpendInputs, ProveError> {
        let public = NotePublic { x: self.inputs.pk_x, y: self.inputs.pk_y };
        if !kenter_vault::notekey::verifies(&public, &self.message, &sig) {
            return Err(ProveError::Inputs("the signature is not the note key's over this spend".into()));
        }
        self.inputs.sig = sig;
        Ok(self.inputs.clone())
    }

    /// The root this spend proves against.
    pub fn root(&self) -> [u8; 32] {
        self.inputs.root
    }

    pub fn nullifier(&self) -> [u8; 32] {
        self.inputs.nullifier
    }
}

/// A proof and the public values it is about, as the contract takes them.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SpendProof {
    pub proof: Vec<u8>,
    pub root: [u8; 32],
    pub nullifier: [u8; 32],
    pub context: [u8; 32],
}

/// Why no proof was made. The four cases call for different words to the
/// holder, so they are told apart here and not by message text.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ProveError {
    /// The inputs are malformed. A fault in the caller, not the holder.
    Inputs(String),
    /// The inputs are well formed but do not make a valid spend: the note
    /// is not under that root, or the key or signature is not the note's.
    /// Trying again with the same inputs will not help.
    Refused(String),
    /// The prover failed, for example for lack of memory. Trying again may
    /// help.
    Failed(String),
    /// The prover is not installed where it was looked for, or is not the
    /// program expected.
    Unavailable(String),
}

impl fmt::Display for ProveError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            ProveError::Inputs(m) => write!(f, "the spend's inputs are malformed: {m}"),
            ProveError::Refused(m) => write!(f, "these inputs do not make a valid spend: {m}"),
            ProveError::Failed(m) => write!(f, "the prover failed: {m}"),
            ProveError::Unavailable(m) => write!(f, "the prover is not available: {m}"),
        }
    }
}

impl std::error::Error for ProveError {}

/// Makes the proof for a spend. The desktop implements this by running the
/// `kenter-prover` program.
///
/// An implementation must return the public values the prover reported,
/// and must fail with [`ProveError::Failed`] if they are not the ones in
/// `inputs`: a proof about other values than the caller asked for is not
/// the caller's proof.
#[allow(async_fn_in_trait)]
pub trait SpendProver {
    async fn prove(&self, inputs: &SpendInputs) -> Result<SpendProof, ProveError>;
}

#[cfg(test)]
mod tests {
    use super::*;

    const PAY1: &str = include_str!("../../../contracts/kenter-private/contract/tests/fixtures/pay1.toml");
    const REDEEM: &str = include_str!("../../../contracts/kenter-private/contract/tests/fixtures/redeem.toml");

    /// The text written here is, to the byte, what the contract's tools
    /// write, so both give the prover the same thing.
    #[test]
    fn the_inputs_text_is_the_tools_text() {
        for text in [PAY1, REDEEM] {
            let text = text.replace("\r\n", "\n");
            let inputs = SpendInputs::from_prover_toml(&text).unwrap();
            let written = inputs.to_prover_toml();
            assert_eq!(written, text);
            assert_eq!(written.capacity(), TOML_CAPACITY, "the text was written in one buffer that did not grow");
        }
        // The redeemed note is the fourth leaf.
        assert_eq!(SpendInputs::from_prover_toml(REDEEM).unwrap().position, 3);
    }

    #[test]
    fn malformed_text_is_refused_as_inputs() {
        let short = PAY1.replace("pk_x = [", "pk_x = [1, ");
        for bad in ["", "nk = 1", &PAY1.replace("blind", "blond"), &short] {
            assert!(matches!(SpendInputs::from_prover_toml(bad), Err(ProveError::Inputs(_))));
        }
    }

    #[test]
    fn debug_does_not_show_the_secrets() {
        let inputs = SpendInputs::from_prover_toml(PAY1).unwrap();
        let shown = format!("{inputs:?}");
        assert!(!shown.contains(&hex::encode(inputs.nk)));
        assert!(!shown.contains(&hex::encode(inputs.blind)));
    }
}
