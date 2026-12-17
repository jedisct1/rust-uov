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
use rand::{Rng, rngs::ThreadRng};
use uov_signatures::{Params, UOV_III, UOV_IP, UOV_IS, UOV_V};

const MSG: &[u8] = &[0; 256];

struct OldRng(ThreadRng); // fn-dsa needs rand_core 0.6

impl fn_dsa::RngCore for OldRng {
    fn next_u32(&mut self) -> u32 {
        self.0.next_u32()
    }

    fn next_u64(&mut self) -> u64 {
        self.0.next_u64()
    }

    fn fill_bytes(&mut self, out: &mut [u8]) {
        self.0.fill_bytes(out);
    }

    fn try_fill_bytes(&mut self, out: &mut [u8]) -> Result<(), fn_dsa::RngError> {
        self.0.fill_bytes(out);
        Ok(())
    }
}

impl fn_dsa::CryptoRng for OldRng {}

fn report<S>(
    bench: &Bench,
    name: &str,
    [pk_len, sig_len]: [usize; 2],
    sign: impl FnMut() -> S,
    verify: impl Fn() -> bool,
) {
    let options = Options { iterations: 5000, ..Default::default() };
    let sign = bench.run(&options, sign).throughput(1).to_string();
    let verify = bench.run(&options, || assert!(verify())).throughput(1).to_string();
    println!("| {name:11} | {pk_len:>10} | {sig_len:>9} | {sign:>11} | {verify:>11} |");
}

fn uov(bench: &Bench, name: &str, params: &'static Params) {
    let (pk, sk) = params.keypair(&mut rand::rng());
    let sign = || sk.sign(MSG, &mut rand::rng()).unwrap();
    let sig = sign();
    let sizes = [params.public_key_len(), sig.len()];
    report(bench, name, sizes, sign, || pk.verify(MSG, &sig).is_ok());
}

fn ml_dsa<P: MlDsaParams>(bench: &Bench, name: &str) {
    let sk = SigningKey::<P>::generate_from_rng(&mut rand::rng());
    let pk = sk.verifying_key();
    let sign = || sk.expanded_key().sign_randomized(MSG, b"", &mut rand::rng()).unwrap().encode();
    let sig = sign();
    let sizes = [pk.encode().len(), sig.len()];
    report(bench, name, sizes, sign, || {
        pk.verify_with_context(MSG, b"", &Signature::decode(&sig).unwrap())
    });
}

fn fn_dsa(bench: &Bench, name: &str, logn: u32) {
    let (mut sk, mut pk) = (vec![0; sign_key_size(logn)], vec![0; vrfy_key_size(logn)]);
    KeyPairGeneratorStandard::default().keygen(logn, &mut OldRng(rand::rng()), &mut sk, &mut pk);
    let mut sk = SigningKeyStandard::decode(&sk).unwrap();
    let pk = VerifyingKeyStandard::decode(&pk).unwrap();
    let mut sign = || {
        let mut sig = vec![0; signature_size(logn)];
        sk.sign(&mut OldRng(rand::rng()), &DOMAIN_NONE, &HASH_ID_RAW, MSG, &mut sig).unwrap();
        sig
    };
    let sig = sign();
    let sizes = [vrfy_key_size(logn), sig.len()];
    report(bench, name, sizes, sign, || pk.verify(&sig, &DOMAIN_NONE, &HASH_ID_RAW, MSG));
}

fn ecdsa_p256(bench: &Bench, name: &str) {
    let sk = ecdsa::SigningKey::generate_from_rng(&mut rand::rng());
    let pk = sk.verifying_key();
    let sign = || {
        let sig: ecdsa::Signature = sk.sign_with_rng(&mut rand::rng(), MSG);
        sig.to_bytes()
    };
    let sig = sign();
    let sizes = [pk.to_sec1_point(false).len(), sig.len()];
    report(bench, name, sizes, sign, || {
        pk.verify(MSG, &ecdsa::Signature::from_slice(&sig).unwrap()).is_ok()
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
