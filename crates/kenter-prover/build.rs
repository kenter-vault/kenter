//! Checks the fetched files against pins.txt, then compiles the prover's
//! wasm for the target so the program does not carry a compiler.
use sha2::{Digest, Sha256};
use std::collections::HashMap;
use std::path::Path;

include!("src/config.rs");

fn main() {
    let here = std::env::var("CARGO_MANIFEST_DIR").unwrap();
    let here = Path::new(&here);
    let out = std::env::var("OUT_DIR").unwrap();
    let target = std::env::var("TARGET").unwrap();
    for f in ["pins.txt", "fetched/barretenberg-threads.wasm", "fetched/bn254_g1.dat", "fetched/bn254_g2.dat", "src/config.rs"] {
        println!("cargo:rerun-if-changed={f}");
    }
    println!("cargo:rerun-if-changed=../../circuits/compiled/kenter_note_d32.json");
    println!("cargo:rerun-if-changed=../../circuits/compiled/kenter_note_d32.vk");
    println!("cargo:rustc-env=KENTER_PROVER_TARGET={target}");

    let pins: HashMap<String, String> = std::fs::read_to_string(here.join("pins.txt"))
        .expect("pins.txt")
        .lines()
        .filter(|l| !l.starts_with('#'))
        .filter_map(|l| l.split_once('='))
        .map(|(k, v)| (k.trim().to_string(), v.trim().to_string()))
        .collect();
    let pinned = |path: &Path, pin: &str| -> Vec<u8> {
        let bytes = std::fs::read(path)
            .unwrap_or_else(|_| panic!("{} is missing: run crates/kenter-prover/fetch.sh", path.display()));
        let got: String = Sha256::digest(&bytes).iter().map(|b| format!("{b:02x}")).collect();
        assert_eq!(got, pins[pin], "{} is not the file pinned as {pin}", path.display());
        bytes
    };
    let commit = std::fs::read_to_string(here.join("fetched/noir/.kenter-commit"))
        .expect("Noir's source is missing: run crates/kenter-prover/fetch.sh");
    assert_eq!(commit.trim(), pins["NOIR_COMMIT"], "Noir's source is not at the pinned commit");

    let g1 = pinned(&here.join("fetched/bn254_g1.dat"), "G1_SHA");
    assert_eq!(g1.len(), pins["G1_POINTS"].parse::<usize>().unwrap() * 64);
    pinned(&here.join("fetched/bn254_g2.dat"), "G2_SHA");
    pinned(&here.join("../../circuits/compiled/kenter_note_d32.json"), "CIRCUIT_SHA");
    pinned(&here.join("../../circuits/compiled/kenter_note_d32.vk"), "VK_SHA");
    let wasm = pinned(&here.join("fetched/barretenberg-threads.wasm"), "WASM_SHA");
    let engine = wasmtime::Engine::new(&engine_config(&target)).expect("engine");
    let compiled = engine.precompile_module(&wasm).expect("compile the prover's wasm");
    std::fs::write(Path::new(&out).join("prover.cwasm"), compiled).unwrap();
}
