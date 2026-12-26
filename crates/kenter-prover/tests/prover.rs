//! The prover against the contract's fixtures, and the reference string
//! against the verifier.

use kenter_prover::{prove, Error};

const FIXTURES: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/../../contracts/kenter-private/contract/tests/fixtures");

fn fixture(name: &str) -> Vec<u8> {
    std::fs::read(format!("{FIXTURES}/{name}")).unwrap_or_else(|_| panic!("fixture {name}"))
}

fn text(name: &str) -> String {
    String::from_utf8(fixture(name)).unwrap()
}

fn scenario(key: &str) -> [u8; 32] {
    let all = text("scenario.txt");
    let value = all.lines().find_map(|l| l.strip_prefix(&format!("{key} = "))).expect(key).trim().to_string();
    let bytes: Vec<u8> = (0..64).step_by(2).map(|i| u8::from_str_radix(&value[i..i + 2], 16).unwrap()).collect();
    bytes.try_into().unwrap()
}

/// Checks a proof with Barretenberg's verifier and the circuit's key. The
/// Soroban verifier's check of this prover's proofs is in the contract's
/// tests, on fixtures made with it (`make-fixtures.sh` with
/// `KENTER_PROVER`).
fn verifies(p: &kenter_prover::Proof) -> bool {
    kenter_prover::verify(p).unwrap()
}

/// The three spends the contract's tests replay: each proof verifies, and
/// its public values are the scenario's.
#[test]
fn it_proves_the_spends_the_contract_tests_replay() {
    for name in ["pay1", "pay2", "redeem"] {
        let p = prove(&text(&format!("{name}.toml")), None).unwrap();
        assert!(verifies(&p), "{name} does not verify");
        assert_eq!(p.public_inputs.len(), 3);
        assert_eq!(p.public_inputs[0], scenario(&format!("{name}_root")), "{name} root");
        assert_eq!(p.public_inputs[1], scenario(&format!("{name}_nullifier")), "{name} nullifier");
        assert_eq!(p.proof.len(), fixture(&format!("{name}.proof")).len(), "{name} length");
    }
}

/// Two proofs of one spend differ, as zero-knowledge proofs must, and both
/// verify. One of them is made on a single thread.
#[test]
fn proofs_are_randomised_and_one_thread_works() {
    let a = prove(&text("pay1.toml"), None).unwrap();
    let b = prove(&text("pay1.toml"), Some(1)).unwrap();
    assert_ne!(a.proof, b.proof);
    assert_eq!(a.public_inputs, b.public_inputs);
    assert!(verifies(&a) && verifies(&b));
}

/// A proof checked against another spend's public values is refused, so
/// the check above is not one that passes anything.
#[test]
fn a_proof_does_not_verify_for_other_public_values() {
    let mut p = prove(&text("pay1.toml"), None).unwrap();
    p.public_inputs[1] = scenario("pay2_nullifier");
    assert!(!verifies(&p));
}

fn with_line(inputs: &str, name: &str, line: Option<&str>) -> String {
    inputs
        .lines()
        .filter_map(|l| if l.starts_with(&format!("{name} =")) { line } else { Some(l) })
        .collect::<Vec<_>>()
        .join("\n")
}

#[test]
fn a_note_not_under_the_root_is_refused() {
    let wrong = with_line(&text("pay1.toml"), "root", Some("root = \"0x01\""));
    assert!(matches!(prove(&wrong, None), Err(Error::Refused(_))));
}

#[test]
fn another_keys_secret_is_refused() {
    let wrong = with_line(&text("pay1.toml"), "nk", Some("nk = \"0x02\""));
    assert!(matches!(prove(&wrong, None), Err(Error::Refused(_))));
}

/// A name the circuit does not have is not among these: Noir's reader
/// ignores it, and the proof is the same with or without it.
#[test]
fn inputs_of_the_wrong_shape_are_named_as_such() {
    let inputs = text("pay1.toml");
    for bad in [
        with_line(&inputs, "blind", None),
        with_line(&inputs, "blind", Some("blind = [1, 2]")),
        "this is not toml =".to_string(),
        String::new(),
    ] {
        assert!(matches!(prove(&bad, None), Err(Error::Inputs(_))), "{}", &bad[..bad.len().min(40)]);
    }
}

/// The reference string is checked two ways that do not depend on where it
/// was downloaded from.
///
/// Its second-group point must be the one written into the verifier's
/// source. And its first-group points must be the powers that go with that
/// point: 1, x, x^2, ... times the generator, for the same secret x. That
/// is checked with one pairing equation over a random combination of all of
/// them, which a wrong point anywhere would break.
#[test]
fn the_reference_string_matches_the_verifier() {
    use ark_bn254::{Bn254, Fq, Fq2, Fr, G1Affine, G1Projective, G2Affine};
    use ark_ec::pairing::Pairing;
    use ark_ec::{AffineRepr, CurveGroup, VariableBaseMSM};
    use ark_ff::{PrimeField, UniformRand};

    let fetched = concat!(env!("CARGO_MANIFEST_DIR"), "/fetched");
    let g1 = std::fs::read(format!("{fetched}/bn254_g1.dat")).unwrap();
    let g2 = std::fs::read(format!("{fetched}/bn254_g2.dat")).unwrap();

    // From rs-soroban-ultrahonk at f5b60dd, crates/ultrahonk-soroban-verifier/src/ec.rs,
    // LHS_G2_BYTES: the imaginary part of each coordinate first.
    const VERIFIER_G2: &str = "260e01b251f6f1c7e7ff4e580791dee8ea51d87a358e038b4efe30fac09383c1\
        0118c4d5b837bcc2bc89b5b398b5974e9f5944073b32078b7e231fec938883b0\
        04fc6369f7110fe3d25156c1bb9a72859cf2a04641f99ba4ee413c80da6a5fe4\
        22febda3c0c0632a56475b4214e5615e11e6dd3f96e6cea2854a87d4dacc5e55";
    let verifier: Vec<u8> = (0..256).step_by(2).map(|i| u8::from_str_radix(&VERIFIER_G2[i..i + 2], 16).unwrap()).collect();
    // The file holds the real part first.
    let reordered = [&g2[32..64], &g2[0..32], &g2[96..128], &g2[64..96]].concat();
    assert_eq!(reordered, verifier, "the second-group point is not the verifier's");

    let fq = |b: &[u8]| Fq::from_be_bytes_mod_order(b);
    let x_g2 = G2Affine::new(Fq2::new(fq(&g2[0..32]), fq(&g2[32..64])), Fq2::new(fq(&g2[64..96]), fq(&g2[96..128])));
    // `new` checks that each point is on the curve and in the right group.
    let points: Vec<G1Affine> = g1.chunks(64).map(|c| G1Affine::new(fq(&c[..32]), fq(&c[32..]))).collect();
    assert_eq!(points.len(), 65_537);
    assert_eq!(points[0], G1Affine::generator());

    let mut rng = ark_std_rng();
    let r: Vec<Fr> = (0..points.len() - 1).map(|_| Fr::rand(&mut rng)).collect();
    let low = G1Projective::msm(&points[..points.len() - 1], &r).unwrap().into_affine();
    let high = G1Projective::msm(&points[1..], &r).unwrap().into_affine();
    // high = x * low, so e(low, [x]) = e(high, [1]).
    assert_eq!(Bn254::pairing(low, x_g2), Bn254::pairing(high, G2Affine::generator()));

    fn ark_std_rng() -> impl ark_std::rand::RngCore {
        use ark_std::rand::SeedableRng;
        let mut seed = [0u8; 32];
        getrandom::getrandom(&mut seed).unwrap();
        ark_std::rand::rngs::StdRng::from_seed(seed)
    }
}
