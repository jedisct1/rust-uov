# <img src="https://raw.githubusercontent.com/jedisct1/rust-uov/master/logo.png" width="160" alt="Fast and short UOV signatures for Rust">

Need to migrate from P-256 to post-quantum signatures without bloated sizes and high CPU usage? [UOV](https://www.uovsig.org) might be for you.

This crate implements UOV (Unbalanced Oil and Vinegar), a post-quantum signature scheme, in pure Rust.
It follows the [Round 3 specification](https://csrc.nist.gov/csrc/media/Projects/pqc-dig-sig/documents/UOV_Specification_R3.pdf) from the [NIST competition](https://csrc.nist.gov/projects/pqc-dig-sig/round-3-additional-signatures) for additional signature schemes.

Introduced in 1999, UOV is one of the oldest post-quantum signature schemes and has been studied for over 25 years.

Recent cryptanalysis has sharpened attack estimates, but no practical break of the current parameter sets is known, with or without AI assistance.

UOV is [**fast**](#benchmarks) at both signing and verification, and its signatures are tiny.

With `UOV_IS`, a signature is just **96 bytes**, only 32 bytes more than an ECDSA signature over P-256.

And that makes a big difference for [JWTs sent with every HTTP request](https://00f.net/2026/12/09/post-quantum-jwt/), and anywhere tokens have to be signed and verified on the fly.

After base64url encoding, a `UOV_IS` signature takes up 128 characters, compared to 3,227 for ML-DSA-44.

The trade-off is a large public key: 66,576 bytes for `UOV_IS`, once compressed.

But a verifier only has to load it once, and can reuse it until the key rotates.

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
# Ok::<(), uov_signatures::Error>(())
```

Randomness comes from any `rand_core::CryptoRng`, which is available in any project already using the `rand` crate.

Keys can be exported with `as_bytes()` and imported with `PublicKey::from_bytes` and `SecretKey::from_bytes`.

Secret keys are large, but you can store only the 32 bytes returned by `sk.seed()`, and get the same key pair back with `keypair_from_seed`.

### Compressed public keys

Compressed public keys are 6 to 7 times smaller, and you get exactly the same key back when you load them:

```rust
use uov_signatures::{PublicKey, UOV_IS};

let (pk, sk) = UOV_IS.keypair(&mut rand::rng());
let compressed = sk.compressed_public_key();
let restored = PublicKey::from_bytes(&UOV_IS, &compressed)?;
assert_eq!(restored, pk);
# Ok::<(), uov_signatures::Error>(())
```

This is the `pkc` format from the specification.

Load a compressed key once and cache it to avoid the decompression overhead.

### Large messages

When a message is large, most of the time is spent hashing it with SHAKE256.

So you can use a faster XOF instead, such as BLAKE3 or KT128. There's almost nothing to gain with short messages.

All you need is to implement the `Xof` trait. Here's how to do it for BLAKE3:

```rust
use uov_signatures::{UOV_IS, Xof};

#[derive(Clone, Default)]
struct Blake3(blake3::Hasher);

impl Xof for Blake3 {
    fn update(&mut self, data: &[u8]) {
        self.0.update(data);
    }

    fn finalize(self, out: &mut [u8]) {
        self.0.finalize_xof().fill(out);
    }
}

let rng = &mut rand::rng();
let (pk, sk) = UOV_IS.keypair(rng);
let sig = sk.sign_with_xof::<Blake3>(b"hello", rng)?;
pk.verify_with_xof::<Blake3>(b"hello", &sig)?;
assert!(pk.verify(b"hello", &sig).is_err());
# Ok::<(), uov_signatures::Error>(())
```

BLAKE3 and KT128 are strong enough for `UOV_IS` and `UOV_IP`.
With `UOV_III` and `UOV_V`, use TurboSHAKE256 or KT256.

You can keep the same keys, but these signatures can only be verified with the same XOF, so other UOV libraries won't accept them.

### The `signature` traits

If your code is generic over the traits of the [`signature`](https://crates.io/crates/signature) crate, version 3, enable the `signature3` feature:

```toml
[dependencies]
uov-signatures = { version = "0", features = ["signature3"] }
```

## Variants

| Name      | Security level |      Public key | Compressed public key | Signature |
| :-------- | :------------: | --------------: | --------------------: | --------: |
| `UOV_IS`  |  NIST level 1  |   412,160 bytes |          66,576 bytes |  96 bytes |
| `UOV_IP`  |  NIST level 1  |   321,300 bytes |          46,591 bytes | 135 bytes |
| `UOV_III` |  NIST level 3  | 1,347,912 bytes |         189,232 bytes | 209 bytes |
| `UOV_V`   |  NIST level 5  | 3,232,320 bytes |         446,992 bytes | 275 bytes |

`UOV_IS` is generally the only variant you need.

## Benchmarks

All of them are pure Rust implementations. WebAssembly builds were compiled with `RUSTFLAGS="-C target-feature=+relaxed-simd"`.

![Signatures and verifications per second on an AMD Zen 5](https://raw.githubusercontent.com/jedisct1/rust-uov/master/graphs/zen5.svg)

![Signatures and verifications per second in WebAssembly, on an AMD Zen 4](https://raw.githubusercontent.com/jedisct1/rust-uov/master/graphs/webassembly.svg)

![Signature sizes in bytes](https://raw.githubusercontent.com/jedisct1/rust-uov/master/graphs/signature-size.svg)
