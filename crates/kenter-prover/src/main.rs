//! kenter-prover: proves one spend of a private-mode note.
//!
//!   kenter-prover prove [--out <dir>] [--threads <n>]  < inputs
//!
//! The inputs are read from standard input, as a Noir `Prover.toml`. They
//! hold the note's secrets, which is why they are not taken as arguments or
//! from a named file.
//!
//! With `--out`, writes the files `proof` and `public_inputs` to <dir>.
//! Without it, writes two lines to standard output, each a name, a space
//! and hex: `public_inputs` then `proof`. Neither is secret.
//!
//! Exit codes: 0 proved; 2 wrong use; 10 the inputs do not fit the circuit;
//! 11 the circuit does not hold for them; 12 the prover failed.

use std::io::Read;
use std::process::ExitCode;
use zeroize::Zeroize;

fn usage() -> ExitCode {
    eprintln!("usage: kenter-prover prove [--out <dir>] [--threads <n>]  < inputs");
    ExitCode::from(2)
}

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    if args.first().map(String::as_str) != Some("prove") {
        return usage();
    }
    let mut out = None;
    let mut threads = None;
    let mut i = 1;
    while i < args.len() {
        match (args[i].as_str(), args.get(i + 1)) {
            ("--out", Some(v)) => out = Some(v.clone()),
            ("--threads", Some(v)) => match v.parse::<u32>() {
                Ok(n) if n >= 1 => threads = Some(n),
                _ => return usage(),
            },
            _ => return usage(),
        }
        i += 2;
    }

    let mut inputs = String::new();
    if let Err(e) = std::io::stdin().read_to_string(&mut inputs) {
        eprintln!("could not read the inputs: {e}");
        return ExitCode::from(10);
    }
    let result = kenter_prover::prove(&inputs, threads);
    inputs.zeroize();
    let proof = match result {
        Ok(p) => p,
        Err(e) => {
            eprintln!("{e}");
            return ExitCode::from(match e {
                kenter_prover::Error::Inputs(_) => 10,
                kenter_prover::Error::Refused(_) => 11,
                kenter_prover::Error::Failed(_) => kenter_prover::EXIT_FAILED as u8,
            });
        }
    };
    let hex = |b: &[u8]| b.iter().map(|x| format!("{x:02x}")).collect::<String>();
    let write = || -> std::io::Result<()> {
        match &out {
            Some(out) => {
                std::fs::create_dir_all(out)?;
                std::fs::write(format!("{out}/proof"), &proof.proof)?;
                std::fs::write(format!("{out}/public_inputs"), proof.public_inputs.concat())
            }
            None => {
                use std::io::Write;
                let mut o = std::io::stdout().lock();
                writeln!(o, "public_inputs {}", hex(&proof.public_inputs.concat()))?;
                writeln!(o, "proof {}", hex(&proof.proof))?;
                o.flush()
            }
        }
    };
    if let Err(e) = write() {
        eprintln!("could not write the proof: {e}");
        return ExitCode::from(2);
    }
    // Ends the worker threads, which would otherwise wait for more work.
    std::process::exit(0);
}
