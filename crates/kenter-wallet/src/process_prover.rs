//! The prover for private-mode spends on the desktop: it runs
//! `kenter-prover`, the program installed beside the wallet.
//!
//! A separate program because it carries a WebAssembly runtime and the
//! proving system, which the wallet has no other use for, and because a
//! prover that fails or runs out of memory then cannot take the wallet with
//! it. The inputs, which hold the note's secrets, go to it on its standard
//! input, never on its command line. Shared by the command line and the
//! desktop app, so both find and check the prover the same way.

use std::io::Write;
use std::path::PathBuf;
use std::process::{Command, Stdio};

use crate::private::{ProveError, SpendInputs, SpendProof, SpendProver};
use zeroize::Zeroize;

pub struct ProcessProver {
    program: PathBuf,
}

impl ProcessProver {
    /// The prover installed with this program: `kenter-prover` in the same
    /// directory.
    ///
    /// A debug build also takes `$KENTER_PROVER_BIN`, for development. A
    /// release build does not: the prover is handed the note's secrets, so
    /// whoever could name it through the environment could read them.
    pub fn installed() -> Result<Self, ProveError> {
        let named = if cfg!(debug_assertions) { std::env::var_os("KENTER_PROVER_BIN") } else { None };
        let program = match named {
            Some(p) => PathBuf::from(p),
            None => std::env::current_exe()
                .map_err(|e| ProveError::Unavailable(e.to_string()))?
                .with_file_name(format!("kenter-prover{}", std::env::consts::EXE_SUFFIX)),
        };
        if !program.is_file() {
            return Err(ProveError::Unavailable(format!("{} is not there", program.display())));
        }
        Ok(ProcessProver { program })
    }

    /// Proves one spend, waiting for the program to finish.
    pub fn prove_blocking(&self, inputs: &SpendInputs) -> Result<SpendProof, ProveError> {
        let failed = |m: String| ProveError::Failed(m);
        let mut child = Command::new(&self.program)
            .arg("prove")
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .map_err(|e| ProveError::Unavailable(format!("{}: {e}", self.program.display())))?;
        let mut text = inputs.to_prover_toml();
        let sent = child.stdin.take().expect("piped").write_all(text.as_bytes());
        text.zeroize();
        // Dropping the pipe above is what tells the prover the inputs are
        // complete. A failed write is reported after the exit code, which
        // says more.
        let out = child.wait_with_output().map_err(|e| failed(e.to_string()))?;
        let said = String::from_utf8_lossy(&out.stderr).trim().to_string();
        match out.status.code() {
            Some(0) => {}
            Some(10) => return Err(ProveError::Inputs(said)),
            Some(11) => return Err(ProveError::Refused(said)),
            Some(12) => return Err(failed(said)),
            Some(c) => return Err(failed(format!("it ended with code {c}: {said}"))),
            None => return Err(failed("it was stopped".to_string())),
        }
        sent.map_err(|e| failed(e.to_string()))?;

        let lines = String::from_utf8(out.stdout).map_err(|_| failed("unreadable output".to_string()))?;
        let line = |name: &str| -> Result<Vec<u8>, ProveError> {
            let h = lines
                .lines()
                .find_map(|l| l.strip_prefix(name).and_then(|r| r.strip_prefix(' ')))
                .ok_or_else(|| failed(format!("no {name} in the output")))?;
            hex::decode(h.trim()).map_err(|_| failed(format!("{name} is not hex")))
        };
        let public = line("public_inputs")?;
        let proof = line("proof")?;
        // The proof must be about the values asked for, not merely a proof.
        let asked = [inputs.root, inputs.nullifier, inputs.context].concat();
        if public != asked {
            return Err(failed("the proof is about other values than the ones asked for".to_string()));
        }
        Ok(SpendProof { proof, root: inputs.root, nullifier: inputs.nullifier, context: inputs.context })
    }
}

impl SpendProver for ProcessProver {
    async fn prove(&self, inputs: &SpendInputs) -> Result<SpendProof, ProveError> {
        self.prove_blocking(inputs)
    }
}
