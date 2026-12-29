//! Pure Rust crates only.

use benchmark_simple::{Bench, Options};
use fn_dsa::{
    DOMAIN_NONE, FN_DSA_LOGN_512, FN_DSA_LOGN_1024, HASH_ID_RAW, KeyPairGenerator as _,
    KeyPairGeneratorStandard, SigningKey as _, SigningKeyStandard, VerifyingKey as _,
    VerifyingKeyStandard, sign_key_size, signature_size, vrfy_key_size,
};
use ml_dsa::{Generate as _, MlDsa44, MlDsa65, MlDsa87, SigningKey};
use rand_core_06::OsRng;
use rsa::{
    pkcs8::{EncodePublicKey, SubjectPublicKeyInfoRef},
    pss,
    sha2::Sha256,
    signature::{Keypair, RandomizedSigner, SignatureEncoding, Verifier},
};
use std::time::Instant;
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
    let start = Instant::now();
    sign();
    let iterations = (1.0 / start.elapsed().as_secs_f64()) as u64; // 1 second of signing
    let options = Options {
        iterations,
        ..Default::default()
    };
    let sig = sig.as_ref();
    let sig_len = sig.len();
    let sign = bench.run(&options, sign).throughput(1).to_string();
    let verify = bench
        .run(&options, || assert!(verify(sig)))
        .throughput(1)
        .to_string();
    println!("| {name:11} | {pk_len:>10} | {sig_len:>9} | {sign:>11} | {verify:>11} |");
}

fn uov(bench: &Bench, name: &str, params: &'static Params) {
    let (pk, sk) = params.keypair(&mut rand::rng());
    let sign = || sk.sign(MSG, &mut rand::rng()).unwrap();
    report(bench, name, params.public_key_len(), sign, |sig| {
        pk.verify(MSG, sig).is_ok()
    });
}

fn fn_dsa(bench: &Bench, name: &str, logn: u32) {
    let (mut sk, mut pk) = (vec![0; sign_key_size(logn)], vec![0; vrfy_key_size(logn)]);
    KeyPairGeneratorStandard::default().keygen(logn, &mut OsRng, &mut sk, &mut pk);
    let mut sk = SigningKeyStandard::decode(&sk).unwrap();
    let pk = VerifyingKeyStandard::decode(&pk).unwrap();
    let sign = || {
        let mut sig = vec![0; signature_size(logn)];
        sk.sign(&mut OsRng, &DOMAIN_NONE, &HASH_ID_RAW, MSG, &mut sig)
            .unwrap();
        sig
    };
    report(bench, name, vrfy_key_size(logn), sign, |sig| {
        pk.verify(sig, &DOMAIN_NONE, &HASH_ID_RAW, MSG)
    });
}

fn rust_crypto<S: SignatureEncoding>(
    bench: &Bench,
    name: &str,
    sk: &(impl RandomizedSigner<S> + Keypair<VerifyingKey: Verifier<S> + EncodePublicKey>),
) {
    let pk = sk.verifying_key();
    let der = pk.to_public_key_der().unwrap();
    let pk_info: SubjectPublicKeyInfoRef = der.decode_msg().unwrap();
    let pk_len = pk_info.subject_public_key.raw_bytes().len();
    let sign = || sk.sign_with_rng(&mut rand::rng(), MSG).to_bytes();
    report(bench, name, pk_len, sign, |sig| {
        S::try_from(sig).is_ok_and(|sig| pk.verify(MSG, &sig).is_ok())
    });
}

fn main() {
    let bench = &Bench::new();
    let rng = &mut rand::rng();
    let line = "+-------------+------------+-----------+-------------+-------------+";
    println!("{line}");
    println!("| Algorithm   | Public key | Signature |        Sign |      Verify |");
    println!("{line}");
    uov(bench, "UOV_IS", &UOV_IS);
    uov(bench, "UOV_IP", &UOV_IP);
    fn_dsa(bench, "FN-DSA-512", FN_DSA_LOGN_512);
    let sk = SigningKey::<MlDsa44>::generate_from_rng(rng);
    rust_crypto(bench, "ML-DSA-44", sk.expanded_key());
    let sk = p256::ecdsa::SigningKey::generate_from_rng(rng);
    rust_crypto::<p256::ecdsa::Signature>(bench, "ECDSA-P256", &sk);
    rust_crypto(
        bench,
        "RSA-3072",
        &pss::SigningKey::<Sha256>::random(rng, 3072).unwrap(),
    );
    rust_crypto(
        bench,
        "RSA-4096",
        &pss::SigningKey::<Sha256>::random(rng, 4096).unwrap(),
    );

    println!("{line}");
    uov(bench, "UOV_III", &UOV_III);
    let sk = SigningKey::<MlDsa65>::generate_from_rng(rng);
    rust_crypto(bench, "ML-DSA-65", sk.expanded_key());
    let sk = p384::ecdsa::SigningKey::generate_from_rng(rng);
    rust_crypto::<p384::ecdsa::Signature>(bench, "ECDSA-P384", &sk);

    println!("{line}");
    uov(bench, "UOV_V", &UOV_V);
    fn_dsa(bench, "FN-DSA-1024", FN_DSA_LOGN_1024);
    let sk = SigningKey::<MlDsa87>::generate_from_rng(rng);
    rust_crypto(bench, "ML-DSA-87", sk.expanded_key());
    println!("{line}");
}
