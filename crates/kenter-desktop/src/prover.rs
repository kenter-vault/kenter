//! The command line's use of the prover (`kenter_wallet::process_prover`).

use kenter_wallet::private::SpendInputs;
pub use kenter_wallet::process_prover::ProcessProver;
use zeroize::Zeroize;

/// `kenter prove-spend`: prove one spend from a file of circuit inputs.
///
/// A development command: a wallet builds the inputs itself. It exists so
/// the contract's scripts can use this program as their prover.
pub fn cmd_prove_spend(args: &[String]) -> Result<(), String> {
    let (mut inputs_file, mut out) = (None, None);
    let mut i = 0;
    while i < args.len() {
        match (args[i].as_str(), args.get(i + 1)) {
            ("--inputs-file", Some(v)) => inputs_file = Some(v.clone()),
            ("--out", Some(v)) => out = Some(v.clone()),
            _ => return Err("usage: kenter prove-spend --inputs-file <Prover.toml> --out <dir>".into()),
        }
        i += 2;
    }
    let (Some(inputs_file), Some(out)) = (inputs_file, out) else {
        return Err("usage: kenter prove-spend --inputs-file <Prover.toml> --out <dir>".into());
    };
    let mut text = std::fs::read_to_string(&inputs_file).map_err(|e| format!("{inputs_file}: {e}"))?;
    let inputs = SpendInputs::from_prover_toml(&text);
    text.zeroize();
    let inputs = inputs.map_err(|e| e.to_string())?;
    let proof = ProcessProver::installed().and_then(|p| p.prove_blocking(&inputs)).map_err(|e| e.to_string())?;
    std::fs::create_dir_all(&out).map_err(|e| format!("{out}: {e}"))?;
    std::fs::write(format!("{out}/proof"), &proof.proof).map_err(|e| format!("{out}: {e}"))?;
    let public = [proof.root, proof.nullifier, proof.context].concat();
    std::fs::write(format!("{out}/public_inputs"), public).map_err(|e| format!("{out}: {e}"))?;
    println!("proved: nullifier {}", hex::encode(proof.nullifier));
    Ok(())
}
