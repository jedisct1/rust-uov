# Fast UOV signatures for Rust

A compact, portable, fast, easy-to-use, pure Rust implementation of the UOV (Unbalanced Oil and Vinegar) post-quantum signature scheme, as specified in Round 3 of the NIST competition for additional signature schemes.

This implementation is faster than the optimized `pqov` reference code in C on every CPU I tested.

UOV is one of the fastest post-quantum signature schemes and produces very small signatures, making it ideal for authentication tokens.

Public keys are large, but this is usually not an issue when keys can be cached and reused to sign or verify many tokens.

## Usage

```rust
let rng = &mut rand::rng();
let (pk, sk) = uov_signatures::UOV_IP.keypair(rng);
let sig = sk.sign(b"hello", rng)?;
pk.verify(b"hello", &sig)?;
```

Randomness comes from any `rand_core::CryptoRng`, which is available in any project already using `rand`.

Keys can be exported with `as_bytes()` and imported with `PublicKey::from_bytes` and `SecretKey::from_bytes`.

## Parameter sets

| Name      | Field   | n   | m   | Public key | Secret key | Signature |
| --------- | ------- | --- | --- | ---------- | ---------- | --------- |
| `UOV_IS`  | GF(16)  | 160 | 64  | 412,160    | 348,704    | 96        |
| `UOV_IP`  | GF(256) | 119 | 45  | 321,300    | 278,087    | 135       |
| `UOV_III` | GF(256) | 193 | 72  | 1,347,912  | 1,167,440  | 209       |
| `UOV_V`   | GF(256) | 259 | 96  | 3,232,320  | 2,801,024  | 275       |

Sizes are in bytes.

`UOV_IS` is generally the variant you want.
