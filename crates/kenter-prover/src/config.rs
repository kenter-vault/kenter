// The settings the prover's wasm is compiled with at build time and run
// with afterwards. They must be the same in both places, so build.rs and
// lib.rs both include this file.
//
// The target is named, not detected. Detecting it would compile for the
// build machine's processor, and the result would not load on a machine
// without the same features.
fn engine_config(target: &str) -> wasmtime::Config {
    let mut config = wasmtime::Config::new();
    config.target(target).expect("a target wasmtime knows");
    config.wasm_threads(true);
    config.max_wasm_stack(4 << 20);
    config
}
