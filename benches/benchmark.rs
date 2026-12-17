//! Pure Rust crates only.

use benchmark_simple::{Bench, Options};
use fn_dsa::{
    DOMAIN_NONE, FN_DSA_LOGN_512, FN_DSA_LOGN_1024, HASH_ID_RAW, KeyPairGenerator as _,
    KeyPairGeneratorStandard, SigningKey as _, SigningKeyStandard, VerifyingKey as _,
    VerifyingKeyStandard, sign_key_size, signature_size, vrfy_key_size,
};
use ml_dsa::{
    Generate as _, Keypair as _, MlDsa44, MlDsa65, MlDsa87, MlDsaParams, Signature, SigningKey,
};
use p256::ecdsa::{
    self,
    signature::{RandomizedSigner as _, Verifier as _},
};
use rand_core_06::OsRng;
use uov_signatures::{Params, UOV_III, UOV_IP, UOV_IS, UOV_V};

const MSG: &[u8] = &[0; 256];

fn report<S: AsRef<[u8]>>(
    bench: &Bench,
    name: &str,
    pk_len: usize,
    mut sign: impl FnMut() -> S,
    verify: impl Fn(&[u8]) -> bool,
) {
    let sig = sign();
    let sig = sig.as_ref();
    let sig_len = sig.len();
    let options = Options { iterations: 5000, ..Default::default() };
    let sign = bench.run(&options, sign).throughput(1).to_string();
    let verify = bench.run(&options, || assert!(verify(sig))).throughput(1).to_string();
    println!("| {name:11} | {pk_len:>10} | {sig_len:>9} | {sign:>11} | {verify:>11} |");
}

fn uov(bench: &Bench, name: &str, params: &'static Params) {
    let (pk, sk) = params.keypair(&mut rand::rng());
    let sign = || sk.sign(MSG, &mut rand::rng()).unwrap();
    report(bench, name, params.public_key_len(), sign, |sig| pk.verify(MSG, sig).is_ok());
}

fn ml_dsa<P: MlDsaParams>(bench: &Bench, name: &str) {
    let sk = SigningKey::<P>::generate_from_rng(&mut rand::rng());
    let pk = sk.verifying_key();
    let sign = || sk.expanded_key().sign_randomized(MSG, b"", &mut rand::rng()).unwrap().encode();
    report(bench, name, pk.encode().len(), sign, |sig| {
        pk.verify_with_context(MSG, b"", &Signature::try_from(sig).unwrap())
    });
}

fn fn_dsa(bench: &Bench, name: &str, logn: u32) {
    let (mut sk, mut pk) = (vec![0; sign_key_size(logn)], vec![0; vrfy_key_size(logn)]);
    KeyPairGeneratorStandard::default().keygen(logn, &mut OsRng, &mut sk, &mut pk);
    let mut sk = SigningKeyStandard::decode(&sk).unwrap();
    let pk = VerifyingKeyStandard::decode(&pk).unwrap();
    let sign = || {
        let mut sig = vec![0; signature_size(logn)];
        sk.sign(&mut OsRng, &DOMAIN_NONE, &HASH_ID_RAW, MSG, &mut sig).unwrap();
        sig
    };
    report(bench, name, vrfy_key_size(logn), sign, |sig| {
        pk.verify(sig, &DOMAIN_NONE, &HASH_ID_RAW, MSG)
    });
}

fn ecdsa_p256(bench: &Bench, name: &str) {
    let sk = ecdsa::SigningKey::generate_from_rng(&mut rand::rng());
    let pk = sk.verifying_key();
    let sign = || {
        let sig: ecdsa::Signature = sk.sign_with_rng(&mut rand::rng(), MSG);
        sig.to_bytes()
    };
    report(bench, name, pk.to_sec1_point(false).len(), sign, |sig| {
        pk.verify(MSG, &ecdsa::Signature::from_slice(sig).unwrap()).is_ok()
    });
}

fn main() {
    let bench = &Bench::new();
    let line = "+-------------+------------+-----------+-------------+-------------+";
    println!("{line}");
    println!("| Algorithm   | Public key | Signature |        Sign |      Verify |");
    println!("{line}");
    uov(bench, "UOV_IS", &UOV_IS);
    uov(bench, "UOV_IP", &UOV_IP);
    fn_dsa(bench, "FN-DSA-512", FN_DSA_LOGN_512);
    ml_dsa::<MlDsa44>(bench, "ML-DSA-44");
    ecdsa_p256(bench, "ECDSA-P256");

    println!("{line}");
    uov(bench, "UOV_III", &UOV_III);
    ml_dsa::<MlDsa65>(bench, "ML-DSA-65");

    println!("{line}");
    uov(bench, "UOV_V", &UOV_V);
    fn_dsa(bench, "FN-DSA-1024", FN_DSA_LOGN_1024);
    ml_dsa::<MlDsa87>(bench, "ML-DSA-87");
    println!("{line}");
}
