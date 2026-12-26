//! Makes the proof that spends a private-mode note.
//!
//! The prover is Barretenberg's WebAssembly build, the threads build Aztec
//! publishes with each Barretenberg release, run here by wasmtime. The witness is worked out by Noir's
//! own crates. The circuit, the prover and the reference string are all
//! part of this program: `build.rs` checks each against `pins.txt` and
//! compiles the prover, so nothing is read from disk or fetched when
//! proving.
//!
//! One proof per process. The prover starts worker threads that wait for
//! more work and are not told to stop, and a failure inside one of them
//! ends the process (with [`EXIT_FAILED`]). The `kenter-prover` program is
//! the intended way to use this: a wallet runs it, gives it the inputs on
//! its standard input, and reads the result.
//!
//! The inputs hold the note's secrets. They are not written to disk. The
//! witness handed to the prover is wiped afterwards, but that is not every
//! copy: Noir's crates hold the parsed inputs and the solved circuit in
//! their own types, and the prover's memory holds the witness, and none of
//! those is wiped. They go when the process ends, which is the other reason
//! for one proof per process.

use std::io::Read;
use std::sync::atomic::{AtomicI32, Ordering};
use std::sync::Arc;
use rmpv::Value;
use wasmtime::{Engine, Instance, Linker, MemoryType, Module, SharedMemory, Store, Val};
use zeroize::Zeroize;

include!("config.rs");

/// The exit code of a process whose prover failed in a worker thread.
pub const EXIT_FAILED: i32 = 12;

const CIRCUIT: &str = include_str!("../../../circuits/compiled/kenter_note_d32.json");
/// The circuit's verification key, as `bb write_vk` writes it.
const VK: &[u8] = include_bytes!("../../../circuits/compiled/kenter_note_d32.vk");
const G1: &[u8] = include_bytes!("../fetched/bn254_g1.dat");
const G2: &[u8] = include_bytes!("../fetched/bn254_g2.dat");
const PROVER: &[u8] = include_bytes!(concat!(env!("OUT_DIR"), "/prover.cwasm"));

/// The most memory the prover may take: 1 GiB, in 64 KiB pages. A proof of
/// this circuit uses about 150 MiB.
const MAX_PAGES: u64 = 16_384;
/// The least it starts with: the wasm asks for at least 38 pages.
const MIN_PAGES: u32 = 64;

/// A proof and the public values it is about, as the contract takes them.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Proof {
    pub proof: Vec<u8>,
    /// In the circuit's order: root, nullifier, context.
    pub public_inputs: Vec<[u8; 32]>,
}

#[derive(Debug)]
pub enum Error {
    /// The inputs are not what the circuit takes: a missing or unknown
    /// name, or a value of the wrong shape.
    Inputs(String),
    /// The inputs are well formed but the circuit does not hold for them:
    /// for example the note is not under that root, or the signature is not
    /// the note key's.
    Refused(String),
    /// The prover itself failed, for example for lack of memory.
    Failed(String),
}

impl std::fmt::Display for Error {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Error::Inputs(m) => write!(f, "the inputs do not fit the circuit: {m}"),
            Error::Refused(m) => write!(f, "the circuit does not hold for these inputs: {m}"),
            Error::Failed(m) => write!(f, "the prover failed: {m}"),
        }
    }
}

impl std::error::Error for Error {}

fn failed(e: impl std::fmt::Display) -> Error {
    Error::Failed(e.to_string())
}

/// Proves one spend. `inputs_toml` is the circuit's inputs in the form of a
/// Noir `Prover.toml`. `threads` is how many threads to use; `None` uses
/// every processor, up to 16.
///
/// The public values returned are the prover's. A caller must compare them
/// with the ones it put in before using the proof.
pub fn prove(inputs_toml: &str, threads: Option<u32>) -> Result<Proof, Error> {
    let circuit: serde_json::Value = serde_json::from_str(CIRCUIT).map_err(failed)?;
    let (mut witness, public) = witness(&circuit, inputs_toml)?;
    let threads = threads
        .unwrap_or_else(|| std::thread::available_parallelism().map(|n| n.get() as u32).unwrap_or(1))
        .clamp(1, 16);
    let out = run_prover(&acir(&circuit)?, &witness, threads);
    witness.zeroize();
    let out = out?;

    let fields = |name: &str| -> Result<Vec<[u8; 32]>, Error> {
        field(&out, name)
            .and_then(Value::as_array)
            .ok_or_else(|| failed(format!("output without {name}")))?
            .iter()
            .map(|v| v.as_slice().and_then(|b| <[u8; 32]>::try_from(b).ok()).ok_or_else(|| failed(format!("{name}: not 32-byte values"))))
            .collect()
    };
    let public_inputs = fields("public_inputs")?;
    if public_inputs.len() != public {
        return Err(failed(format!("{} public values, the circuit has {public}", public_inputs.len())));
    }
    Ok(Proof { proof: fields("proof")?.concat(), public_inputs })
}

/// The value under `name` in a msgpack map.
fn field<'a>(map: &'a Value, name: &str) -> Option<&'a Value> {
    map.as_map()?.iter().find(|(k, _)| k.as_str() == Some(name)).map(|(_, v)| v)
}

/// Zeroes every byte string inside a msgpack value.
fn wipe(v: &mut Value) {
    match v {
        Value::Binary(b) => b.zeroize(),
        Value::Array(items) => items.iter_mut().for_each(wipe),
        Value::Map(entries) => entries.iter_mut().for_each(|(k, v)| {
            wipe(k);
            wipe(v)
        }),
        _ => {}
    }
}

fn map(entries: Vec<(&str, Value)>) -> Value {
    Value::Map(entries.into_iter().map(|(k, v)| (Value::from(k), v)).collect())
}

fn gunzip(bytes: &[u8]) -> Result<Vec<u8>, Error> {
    let mut out = Vec::new();
    flate2::read::GzDecoder::new(bytes).read_to_end(&mut out).map_err(failed)?;
    Ok(out)
}

fn bytecode(circuit: &serde_json::Value) -> Result<Vec<u8>, Error> {
    use base64::Engine as _;
    let text = circuit["bytecode"].as_str().ok_or_else(|| failed("circuit without bytecode"))?;
    base64::engine::general_purpose::STANDARD.decode(text).map_err(failed)
}

fn acir(circuit: &serde_json::Value) -> Result<Vec<u8>, Error> {
    gunzip(&bytecode(circuit)?)
}

/// Works out every value in the circuit from its inputs. Returns the
/// witness as Barretenberg reads it and the number of public inputs.
fn witness(circuit: &serde_json::Value, inputs_toml: &str) -> Result<(Vec<u8>, usize), Error> {
    use acvm::acir::circuit::Program;
    use acvm::acir::native_types::WitnessStack;
    use acvm::pwg::{ACVMStatus, ACVM};
    use acvm::FieldElement;

    let abi: noirc_abi::Abi = serde_json::from_value(circuit["abi"].clone()).map_err(failed)?;
    let inputs = noirc_abi::input_parser::Format::Toml
        .parse(inputs_toml, &abi)
        .map_err(|e| Error::Inputs(e.to_string()))?;
    let initial = abi.encode(&inputs, None).map_err(|e| Error::Inputs(e.to_string()))?;
    let program: Program<FieldElement> = Program::deserialize_program(&bytecode(circuit)?).map_err(failed)?;
    let [main] = &program.functions[..] else {
        return Err(failed("a circuit of one function was expected"));
    };
    let solver = bn254_blackbox_solver::Bn254BlackBoxSolver;
    let mut vm = ACVM::new(&solver, &main.opcodes, initial, &program.unconstrained_functions, &main.assert_messages);
    match vm.solve() {
        ACVMStatus::Solved => {}
        ACVMStatus::Failure(e) => return Err(Error::Refused(e.to_string())),
        other => return Err(failed(format!("the circuit stopped at {other}"))),
    }
    let public = main.public_parameters.0.len() + main.return_values.0.len();
    let stack = WitnessStack::from(vm.finalize());
    let packed = stack.serialize().map_err(failed)?;
    Ok((gunzip(&packed)?, public))
}

/// What every thread of the prover shares.
struct Shared {
    engine: Engine,
    module: Module,
    memory: SharedMemory,
    threads: u32,
    next_thread: AtomicI32,
}

fn write(memory: &SharedMemory, at: u32, bytes: &[u8]) -> wasmtime::Result<()> {
    let data = memory.data();
    let end = (at as usize).checked_add(bytes.len()).filter(|e| *e <= data.len());
    if end.is_none() {
        return Err(wasmtime::Error::msg("the prover named memory it does not have"));
    }
    // The memory is shared with the prover's threads, so it is only ever
    // touched through raw pointers. The range was checked above, and a
    // shared memory never moves.
    unsafe { std::ptr::copy_nonoverlapping(bytes.as_ptr(), data.as_ptr().add(at as usize) as *mut u8, bytes.len()) }
    Ok(())
}

fn read(memory: &SharedMemory, at: u32, len: usize) -> wasmtime::Result<Vec<u8>> {
    let data = memory.data();
    let end = (at as usize).checked_add(len).filter(|e| *e <= data.len());
    if end.is_none() {
        return Err(wasmtime::Error::msg("the prover named memory it does not have"));
    }
    let mut out = vec![0u8; len];
    unsafe { std::ptr::copy_nonoverlapping(data.as_ptr().add(at as usize) as *const u8, out.as_mut_ptr(), len) }
    Ok(out)
}

/// The few things the prover's wasm asks of its host.
fn linker(shared: &Arc<Shared>) -> wasmtime::Result<Linker<()>> {
    let mut l = Linker::new(&shared.engine);
    // Its log lines. Not shown: they are progress notes, not errors.
    l.func_wrap("env", "logstr", |_at: i32| {})?;
    // How it reports a failure it cannot return: a message, then a trap.
    let s = shared.clone();
    l.func_wrap("env", "throw_or_abort_impl", move |at: i32| -> wasmtime::Result<()> {
        let text = read(&s.memory, at as u32, 256).unwrap_or_default();
        let text = String::from_utf8_lossy(text.split(|b| *b == 0).next().unwrap_or(&[])).into_owned();
        Err(wasmtime::Error::msg(format!("it stopped: {text}")))
    })?;
    let s = shared.clone();
    l.func_wrap("env", "env_hardware_concurrency", move || -> i32 { s.threads as i32 })?;
    let s = shared.clone();
    l.func_wrap(
        "wasi_snapshot_preview1",
        "clock_time_get",
        move |_id: i32, _precision: i64, out: i32| -> wasmtime::Result<i32> {
            let now = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_nanos() as u64)
                .unwrap_or(0);
            write(&s.memory, out as u32, &now.to_le_bytes())?;
            Ok(0)
        },
    )?;
    l.func_wrap("wasi_snapshot_preview1", "proc_exit", |code: i32| -> wasmtime::Result<()> {
        Err(wasmtime::Error::msg(format!("it stopped itself with code {code}, which is what it does when it runs out of memory")))
    })?;
    let s = shared.clone();
    l.func_wrap(
        "wasi_snapshot_preview1",
        "random_get",
        move |out: i32, len: i32| -> wasmtime::Result<i32> {
            let mut bytes = vec![0u8; len as u32 as usize];
            getrandom::getrandom(&mut bytes).map_err(|e| wasmtime::Error::msg(e.to_string()))?;
            write(&s.memory, out as u32, &bytes)?;
            Ok(0)
        },
    )?;
    let s = shared.clone();
    l.func_wrap("wasi", "thread-spawn", move |arg: i32| -> i32 {
        let id = s.next_thread.fetch_add(1, Ordering::SeqCst);
        let s = s.clone();
        let started = std::thread::Builder::new().stack_size(8 << 20).spawn(move || {
            let run = || -> wasmtime::Result<()> {
                let mut store = Store::new(&s.engine, ());
                let instance = instance(&s, &mut store)?;
                instance
                    .get_typed_func::<(i32, i32), ()>(&mut store, "wasi_thread_start")?
                    .call(&mut store, (id, arg))
            };
            if let Err(e) = run() {
                // The thread that asked for this work is waiting for it and
                // would wait for ever. Nothing can be recovered.
                eprintln!("the prover failed in a worker thread: {e}");
                std::process::exit(EXIT_FAILED);
            }
        });
        // A negative answer tells the prover the thread did not start.
        if started.is_ok() { id } else { -1 }
    })?;
    Ok(l)
}

fn instance(shared: &Arc<Shared>, store: &mut Store<()>) -> wasmtime::Result<Instance> {
    let mut l = linker(shared)?;
    l.define(&mut *store, "env", "memory", shared.memory.clone())?;
    l.instantiate(&mut *store, &shared.module)
}

struct Running {
    shared: Arc<Shared>,
    store: Store<()>,
    instance: Instance,
}

impl Running {
    fn call(&mut self, name: &str, args: &[i32]) -> wasmtime::Result<()> {
        let f = self
            .instance
            .get_func(&mut self.store, name)
            .ok_or_else(|| wasmtime::Error::msg(format!("the prover has no {name}")))?;
        let args: Vec<Val> = args.iter().map(|a| Val::I32(*a)).collect();
        let mut results = vec![Val::I32(0); f.ty(&self.store).results().len()];
        f.call(&mut self.store, &args, &mut results)
    }
    fn alloc(&mut self, bytes: &[u8]) -> wasmtime::Result<i32> {
        let f = self.instance.get_typed_func::<i32, i32>(&mut self.store, "bbmalloc")?;
        let at = f.call(&mut self.store, bytes.len().max(1) as i32)?;
        write(&self.shared.memory, at as u32, bytes)?;
        Ok(at)
    }
    /// One command through Barretenberg's `bbapi`: `[[name, payload]]` in
    /// msgpack, answered with `[response name, payload]`. The input is
    /// wiped on this side once it has been copied in, the payload and its
    /// encoding both, since a proving command carries the witness.
    fn bbapi(&mut self, name: &str, payload: Value) -> wasmtime::Result<Value> {
        let mut command = Value::Array(vec![Value::Array(vec![Value::from(name), payload])]);
        let mut input = Vec::new();
        let encoded = rmpv::encode::write_value(&mut input, &command);
        wipe(&mut command);
        encoded.map_err(|e| wasmtime::Error::msg(e.to_string()))?;
        let at = self.alloc(&input);
        let len = input.len() as i32;
        input.zeroize();
        let at = at?;
        // Where it leaves the answer's address and length; zero asks it to
        // allocate the answer itself.
        let out_at = self.alloc(&[0; 4])?;
        let out_len = self.alloc(&[0; 4])?;
        self.call("bbapi", &[at, len, out_at, out_len])?;
        let m = &self.shared.memory;
        let answer_at = u32::from_le_bytes(read(m, out_at as u32, 4)?.try_into().unwrap());
        let answer_len = u32::from_le_bytes(read(m, out_len as u32, 4)?.try_into().unwrap());
        let answer = read(m, answer_at, answer_len as usize)?;
        let answer = rmpv::decode::read_value(&mut &answer[..]).map_err(|e| wasmtime::Error::msg(e.to_string()))?;
        match answer.as_array().map(Vec::as_slice) {
            Some([kind, payload]) if kind.as_str() == Some("ErrorResponse") => Err(wasmtime::Error::msg(
                field(payload, "message").and_then(Value::as_str).unwrap_or("an error without a message").to_string(),
            )),
            Some([_, payload]) => Ok(payload.clone()),
            _ => Err(wasmtime::Error::msg("an answer of an unexpected shape")),
        }
    }
}

/// A prover with its reference string loaded.
fn start(threads: u32) -> wasmtime::Result<Running> {
    let target = env!("KENTER_PROVER_TARGET");
    let engine = Engine::new(&engine_config(target))?;
    // Safe because the bytes are part of this program: build.rs made them
    // from the pinned wasm with these same settings, and wasmtime refuses
    // bytes made by another version or for another target.
    let module = unsafe { Module::deserialize(&engine, PROVER) }?;
    let memory = SharedMemory::new(&engine, MemoryType::shared(MIN_PAGES, MAX_PAGES as u32))?;
    let shared = Arc::new(Shared { engine, module, memory, threads, next_thread: AtomicI32::new(1) });
    let mut store = Store::new(&shared.engine, ());
    let instance = instance(&shared, &mut store)?;
    let mut p = Running { shared, store, instance };
    p.call("_initialize", &[])?;
    p.bbapi(
        "SrsInitSrs",
        map(vec![
            ("points_buf", Value::Binary(G1.to_vec())),
            ("num_points", Value::from((G1.len() / 64) as u32)),
            ("g2_point", Value::Binary(G2.to_vec())),
        ]),
    )?;
    Ok(p)
}

/// The zero-knowledge flavour with the Keccak transcript: what the
/// contract's verifier takes (bb's `-t evm`).
fn settings() -> Value {
    map(vec![
        ("ipa_accumulation", Value::Boolean(false)),
        ("oracle_hash_type", Value::from("keccak")),
        ("disable_zk", Value::Boolean(false)),
        ("optimized_solidity_verifier", Value::Boolean(false)),
    ])
}

fn run_prover(acir: &[u8], witness: &[u8], threads: u32) -> Result<Value, Error> {
    let go = || -> wasmtime::Result<Value> {
        let mut p = start(threads)?;
        let circuit = map(vec![
            ("name", Value::from("kenter_note")),
            ("bytecode", Value::Binary(acir.to_vec())),
            ("verification_key", Value::Binary(VK.to_vec())),
        ]);
        let witness = Value::Binary(witness.to_vec());
        p.bbapi("CircuitProve", map(vec![("circuit", circuit), ("witness", witness), ("settings", settings())]))
    };
    go().map_err(|e| failed(format!("{e:#}")))
}

/// Checks a proof with Barretenberg's own verifier and the circuit's key. A
/// wallet can use this before paying for a transaction; it is not the
/// contract's check, which the ledger makes with its own verifier.
pub fn verify(proof: &Proof) -> Result<bool, Error> {
    let fields = |bytes: &[u8]| -> Result<Value, Error> {
        if bytes.len() % 32 != 0 {
            return Err(Error::Inputs("a proof is a whole number of 32-byte values".into()));
        }
        Ok(Value::Array(bytes.chunks(32).map(|c| Value::Binary(c.to_vec())).collect()))
    };
    let request = map(vec![
        ("verification_key", Value::Binary(VK.to_vec())),
        ("public_inputs", fields(&proof.public_inputs.concat())?),
        ("proof", fields(&proof.proof)?),
        ("settings", settings()),
    ]);
    let go = || -> wasmtime::Result<Value> { start(1)?.bbapi("CircuitVerify", request) };
    let out = go().map_err(|e| failed(format!("{e:#}")))?;
    field(&out, "verified").and_then(Value::as_bool).ok_or_else(|| failed("an answer without a verdict"))
}
