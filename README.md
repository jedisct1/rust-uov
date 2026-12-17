# <img src="logo.png" width="160" alt="Fast UOV signatures for Rust">

Need to migrate from P-256 to post-quantum signatures without bloated sizes and high CPU usage? [UOV](https://www.uovsig.org) might be for you.

This crate implements UOV (Unbalanced Oil and Vinegar), a post-quantum signature scheme, in pure Rust.
It follows the [Round 3 specification](https://csrc.nist.gov/csrc/media/Projects/pqc-dig-sig/documents/UOV_Specification_R3.pdf) from the NIST competition for additional signature schemes.

Introduced in 1999, UOV is one of the oldest post-quantum signature schemes and has been studied for over 25 years.

Recent cryptanalysis has sharpened attack estimates, but no practical break of the current parameter sets is known, with or without AI assistance.

UOV is [**fast**](#benchmarks) at both signing and verification, and its signatures are tiny.

With `UOV_IS`, a signature is just **96 bytes**, only 32 bytes more than an ECDSA signature over P-256.

And that makes a big difference for [JWTs sent with every HTTP request](https://00f.net/2026/12/09/post-quantum-jwt/), and anywhere tokens have to be signed and verified on the fly.

After base64url encoding, a `UOV_IS` signature takes up 128 characters, compared to 3,227 for ML-DSA-44.

The trade-off is a large public key (412,160 bytes for `UOV_IS`). But in many real-world scenarios, a verifier can cache the public key and reuse it until the key rotates.

This compact, portable implementation is faster than the optimized `pqov` reference code in C on every CPU I tested.

## Usage

```toml
[dependencies]
uov-signatures = "0"
```

```rust
let rng = &mut rand::rng();
let (pk, sk) = uov_signatures::UOV_IS.keypair(rng);
let sig = sk.sign(b"hello", rng)?;
pk.verify(b"hello", &sig)?;
```

Randomness comes from any `rand_core::CryptoRng`, which is available in any project already using the `rand` crate.

Keys can be exported with `as_bytes()` and imported with `PublicKey::from_bytes` and `SecretKey::from_bytes`.

Secret keys are large, but you can store only the 32 bytes returned by `sk.seed()`, and get the same key pair back with `keypair_from_seed`.

## Variants

| Name      | Security level |      Public key | Signature |
| :-------- | :------------: | --------------: | --------: |
| `UOV_IS`  |  NIST level 1  |   412,160 bytes |  96 bytes |
| `UOV_IP`  |  NIST level 1  |   321,300 bytes | 135 bytes |
| `UOV_III` |  NIST level 3  | 1,347,912 bytes | 209 bytes |
| `UOV_V`   |  NIST level 5  | 3,232,320 bytes | 275 bytes |

`UOV_IS` is generally the only variant you need.

## Benchmarks

These graphs compare UOV at NIST level 1 with other signature schemes of similar strength, and with ECDSA-P384, which is at level 3.

ECDSA and RSA are here for reference, but unlike the others, they don't resist quantum computers.

All of them are pure Rust implementations.

![Signatures and verifications per second on an Apple M4](https://raw.githubusercontent.com/jedisct1/rust-uov/master/graphs/m4.svg)

![Signatures and verifications per second on an AMD Zen 5](https://raw.githubusercontent.com/jedisct1/rust-uov/master/graphs/zen5.svg)

![Signatures and verifications per second in WebAssembly, on an AMD Zen 4](https://raw.githubusercontent.com/jedisct1/rust-uov/master/graphs/webassembly.svg)

WebAssembly builds always use SIMD. On x86_64, they run even faster if you compile your application with `RUSTFLAGS="-C target-feature=+relaxed-simd"`, like we did here.

![Signature sizes in bytes](https://raw.githubusercontent.com/jedisct1/rust-uov/master/graphs/signature-size.svg)
