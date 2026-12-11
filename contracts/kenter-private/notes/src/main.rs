//! kenter-notes: the wallet side of the private mode, as a command-line tool.
//!
//! It holds keys in plain files and is for testnet. It does the
//! arithmetic a wallet does (keys, owner values, commitments, contexts, tree
//! paths, signatures) and writes the prover's input file. Proving is done by
//! `circuits/prove.sh` and submitting by the Stellar CLI.
//!
//! Field values are printed and read as 64 hex digits.

use k256::ecdsa::{signature::hazmat::PrehashSigner, Signature, SigningKey};
use kenter_private::{note, zeros};
use sha2::{Digest, Sha256};
use soroban_sdk::{Address, BytesN, Env, U256};
use std::{env, fs, process::exit};

const USAGE: &str = "\
kenter-notes <command>

  keygen <key file> [seed]
      Makes a note key (a secp256k1 signing key and a nullifier secret),
      writes it to the file and prints the owner value to hand to a payer.
      With a seed the key is derived from it, for repeatable tests.
  owner <key file>
      Prints the owner value of a key.
  blind [seed]
      Prints a random blinding value.
  commitment <owner> <blind>
      Prints the commitment a payer or depositor inserts.
  nullifier <key file> <blind>
      Prints the nullifier of the note made from this key and blind.
  context-pay <contract> <successor commitment>
  context-redeem <contract> <recipient> <fee> <fee recipient>
      Prints the value a spend is bound to.
  prove-inputs <key file> <blind> <depth> <leaves file> <context> <out file>
      Finds the note among the leaves (one per line, in tree order), signs
      the spend and writes the prover's inputs. Prints the root and nullifier.
  root <depth> <leaves file>
      Prints the root of a tree holding these leaves.
";

fn fail(msg: &str) -> ! {
    eprintln!("kenter-notes: {msg}");
    exit(1)
}

fn hex32(s: &str) -> [u8; 32] {
    let s = s.trim().trim_start_matches("0x");
    let v = hex::decode(s).unwrap_or_else(|_| fail(&format!("not hex: {s}")));
    v.try_into().unwrap_or_else(|_| fail(&format!("not 32 bytes: {s}")))
}

/// A field value from hex. Refuses anything not below the modulus.
fn field(e: &Env, s: &str) -> U256 {
    note::field(e, &BytesN::from_array(e, &hex32(s)))
        .unwrap_or_else(|| fail(&format!("not a field value: {s}")))
}

fn show(e: &Env, v: &U256) -> String {
    hex::encode(note::bytes(e, v).to_array())
}

fn address(e: &Env, s: &str) -> Address {
    Address::from_str(e, s)
}

/// 32 bytes: random, or from a seed and a label.
fn bytes32(seed: Option<&str>, label: &str, counter: u8) -> [u8; 32] {
    match seed {
        Some(seed) => {
            let mut h = Sha256::new();
            h.update(b"kenter-notes test seed\0");
            h.update(seed.as_bytes());
            h.update([0]);
            h.update(label.as_bytes());
            h.update([counter]);
            h.finalize().into()
        }
        None => {
            let mut b = [0u8; 32];
            getrandom::getrandom(&mut b).unwrap_or_else(|_| fail("no randomness"));
            b
        }
    }
}

/// A field value with 248 bits of entropy. The top byte is cleared, which
/// keeps it below the modulus without a biased reduction.
fn random_field(seed: Option<&str>, label: &str) -> [u8; 32] {
    let mut b = bytes32(seed, label, 0);
    b[0] = 0;
    b
}

struct Key {
    sk: SigningKey,
    nk: [u8; 32],
}

impl Key {
    fn make(seed: Option<&str>) -> Key {
        let mut counter = 0;
        let sk = loop {
            if let Ok(k) = SigningKey::from_slice(&bytes32(seed, "sk", counter)) {
                break k;
            }
            counter += 1;
        };
        Key { sk, nk: random_field(seed, "nk") }
    }

    fn load(path: &str) -> Key {
        let text = fs::read_to_string(path).unwrap_or_else(|_| fail(&format!("cannot read {path}")));
        let get = |name: &str| {
            text.lines()
                .filter_map(|l| l.split_once('='))
                .find(|(k, _)| k.trim() == name)
                .map(|(_, v)| hex32(v))
                .unwrap_or_else(|| fail(&format!("{path}: no `{name}`")))
        };
        let sk = SigningKey::from_slice(&get("sk")).unwrap_or_else(|_| fail("bad signing key"));
        let nk = get("nk");
        // A secret at or above the modulus would hash as a different value
        // here than in the circuit.
        if note::field(&Env::default(), &BytesN::from_array(&Env::default(), &nk)).is_none() {
            fail(&format!("{path}: `nk` is not a field value"));
        }
        Key { sk, nk }
    }

    fn save(&self, path: &str) {
        let text = format!(
            "# Kenter private note key. TESTNET ONLY. Whoever reads this file can spend the note.\nsk = {}\nnk = {}\n",
            hex::encode(self.sk.to_bytes()),
            hex::encode(self.nk)
        );
        fs::write(path, text).unwrap_or_else(|_| fail(&format!("cannot write {path}")));
    }

    /// The public key's two coordinates.
    fn public(&self) -> ([u8; 32], [u8; 32]) {
        let p = self.sk.verifying_key().to_encoded_point(false);
        (
            (*p.x().unwrap()).into(),
            (*p.y().unwrap()).into(),
        )
    }

    fn nk(&self, e: &Env) -> U256 {
        note::u256(e, &self.nk)
    }

    fn owner(&self, e: &Env) -> U256 {
        let (x, y) = self.public();
        note::owner(e, &x, &y, &self.nk(e))
    }

    /// Signs the 32 bytes as they are, with no further hashing, and returns
    /// r then s with s in the lower half of its range. The circuit refuses
    /// the other form.
    fn sign(&self, message: &[u8; 32]) -> [u8; 64] {
        let sig: Signature = self.sk.sign_prehash(message).unwrap_or_else(|_| fail("signing failed"));
        let sig = sig.normalize_s().unwrap_or(sig);
        sig.to_bytes().into()
    }
}

fn leaves(e: &Env, path: &str) -> Vec<U256> {
    fs::read_to_string(path)
        .unwrap_or_else(|_| fail(&format!("cannot read {path}")))
        .lines()
        .map(str::trim)
        .filter(|l| !l.is_empty())
        .map(|l| field(e, l))
        .collect()
}

/// The root of the tree holding `leaves`, and the path of the leaf at
/// `position` if one is asked for. Positions past the last leaf are empty.
fn tree(e: &Env, depth: u32, leaves: &[U256], position: Option<usize>) -> (U256, Vec<U256>) {
    if depth < 32 && leaves.len() as u64 > 1u64 << depth {
        fail("more leaves than the tree holds");
    }
    let mut nodes = leaves.to_vec();
    let mut index = position.unwrap_or(0);
    let mut path = Vec::new();
    for height in 0..depth {
        let empty = zeros::zero(e, height);
        path.push(nodes.get(index ^ 1).cloned().unwrap_or_else(|| empty.clone()));
        nodes = nodes
            .chunks(2)
            .map(|pair| note::hash2(e, &pair[0], pair.get(1).unwrap_or(&empty)))
            .collect();
        index >>= 1;
    }
    let root = nodes.first().cloned().unwrap_or_else(|| zeros::zero(e, depth));
    (root, path)
}

fn list<T: ToString>(items: impl IntoIterator<Item = T>) -> String {
    items.into_iter().map(|i| i.to_string()).collect::<Vec<_>>().join(", ")
}

fn main() {
    let args: Vec<String> = env::args().skip(1).collect();
    let args: Vec<&str> = args.iter().map(String::as_str).collect();
    let e = Env::default();
    e.cost_estimate().budget().reset_unlimited();

    match args.as_slice() {
        ["keygen", file, seed @ ..] if seed.len() <= 1 => {
            let key = Key::make(seed.first().copied());
            key.save(file);
            println!("{}", show(&e, &key.owner(&e)));
        }
        ["owner", file] => println!("{}", show(&e, &Key::load(file).owner(&e))),
        ["blind", seed @ ..] if seed.len() <= 1 => {
            println!("{}", hex::encode(random_field(seed.first().copied(), "blind")))
        }
        ["commitment", owner, blind] => {
            println!("{}", show(&e, &note::commitment(&e, &field(&e, owner), &field(&e, blind))))
        }
        ["nullifier", file, blind] => {
            let key = Key::load(file);
            let c = note::commitment(&e, &key.owner(&e), &field(&e, blind));
            println!("{}", show(&e, &note::nullifier(&e, &key.nk(&e), &c)));
        }
        ["context-pay", contract, successor] => {
            let c = note::context_pay(&e, &address(&e, contract), &field(&e, successor))
                .unwrap_or_else(|| fail("bad address"));
            println!("{}", show(&e, &c));
        }
        ["context-redeem", contract, recipient, fee, fee_to] => {
            let fee: i128 = fee.parse().unwrap_or_else(|_| fail("fee is not a number"));
            let c = note::context_redeem(
                &e,
                &address(&e, contract),
                &address(&e, recipient),
                fee,
                &address(&e, fee_to),
            )
            .unwrap_or_else(|| fail("bad address or fee"));
            println!("{}", show(&e, &c));
        }
        ["root", depth, file] => {
            let depth: u32 = depth.parse().unwrap_or_else(|_| fail("depth is not a number"));
            println!("{}", show(&e, &tree(&e, depth, &leaves(&e, file), None).0));
        }
        ["prove-inputs", file, blind, depth, leaves_file, context, out] => {
            let key = Key::load(file);
            let depth: u32 = depth.parse().unwrap_or_else(|_| fail("depth is not a number"));
            let blind = field(&e, blind);
            let context = field(&e, context);
            let all = leaves(&e, leaves_file);
            let commitment = note::commitment(&e, &key.owner(&e), &blind);
            let position = all
                .iter()
                .position(|l| *l == commitment)
                .unwrap_or_else(|| fail("this note is not among the leaves"));
            let (root, path) = tree(&e, depth, &all, Some(position));
            let nullifier = note::nullifier(&e, &key.nk(&e), &commitment);
            let message = note::bytes(&e, &note::message(&e, &nullifier, &context)).to_array();
            let sig = key.sign(&message);
            let (x, y) = key.public();
            let quoted = |v: &U256| format!("\"0x{}\"", show(&e, v));
            let text = format!(
                "nk = {}\nblind = {}\npath = [{}]\nindex = [{}]\npk_x = [{}]\npk_y = [{}]\nsig = [{}]\nroot = {}\nnullifier = {}\ncontext = {}\n",
                quoted(&key.nk(&e)),
                quoted(&blind),
                list(path.iter().map(quoted)),
                list((0..depth).map(|i| (position >> i) & 1 == 1)),
                list(x),
                list(y),
                list(sig),
                quoted(&root),
                quoted(&nullifier),
                quoted(&context),
            );
            fs::write(out, text).unwrap_or_else(|_| fail(&format!("cannot write {out}")));
            println!("root {}", show(&e, &root));
            println!("nullifier {}", show(&e, &nullifier));
            println!("position {position}");
        }
        _ => {
            eprint!("{USAGE}");
            exit(2);
        }
    }
}
