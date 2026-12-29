#![doc = include_str!("../README.md")]

use aes::Aes128;
use aes::cipher::{Array, BlockCipherEncrypt, KeyInit};
use aligned::AlignedBytes;
use gf::{Backend, Multipliers};
use rand_core::CryptoRng;
use shake::Shake256;
use shake::digest::{ExtendableOutput, Update};
use std::fmt;
use std::ops::Range;

mod aligned;
mod gf;
pub mod hazmat;
#[cfg(feature = "signature3")]
mod signature_traits;

#[cfg(feature = "signature3")]
pub use signature_traits::Signature;

/// Crates used in our public API, so you can use the same versions.
pub mod reexports {
    pub use rand_core;
    #[cfg(feature = "signature3")]
    pub use signature3;
}

const SEED_LEN: usize = 32;
const PK_SEED_LEN: usize = 16;
const SALT_LEN: usize = 16;

/// A variant of UOV. Pick one that's already defined here, usually [`UOV_IS`].
#[derive(Debug, PartialEq, Eq)]
pub struct Params {
    /// The official name, such as `OV(16,160,64)-classic`.
    pub name: &'static str,
    bits: usize, // per field element
    n: usize,    // variables
    m: usize,    // equations, and oil variables
}

/// NIST level 1, with the smallest signatures: 96 bytes. Use this one if you're not sure.
pub static UOV_IS: Params = Params {
    name: "OV(16,160,64)-classic",
    bits: 4,
    n: 160,
    m: 64,
};
/// NIST level 1. Faster than [`UOV_IS`], with a smaller public key, but signatures are 135 bytes.
pub static UOV_IP: Params = Params {
    name: "OV(256,119,45)-classic",
    bits: 8,
    n: 119,
    m: 45,
};
/// NIST level 3. Slower, with much larger keys, so only use it if you need that level.
pub static UOV_III: Params = Params {
    name: "OV(256,193,72)-classic",
    bits: 8,
    n: 193,
    m: 72,
};
/// NIST level 5. The slowest, with the largest keys, so only use it if you need that level.
pub static UOV_V: Params = Params {
    name: "OV(256,259,96)-classic",
    bits: 8,
    n: 259,
    m: 96,
};

/// What can go wrong when you load a key, sign or verify.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Error {
    /// An input has the wrong length.
    InvalidLength,
    /// The signature doesn't match the message and the public key, so don't trust the message.
    InvalidSignature,
    /// Signing didn't work. The secret key is probably corrupted.
    SigningFailed,
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Error::InvalidLength => "invalid input length",
            Error::InvalidSignature => "signature doesn't match the message and public key",
            Error::SigningFailed => {
                "no invertible system after 255 vinegar attempts, so the secret key is probably corrupted"
            }
        })
    }
}

impl std::error::Error for Error {}

/// A hash function with an output of any size (a XOF), to use instead of SHAKE256.
///
/// It also hashes the secret seed, so it has to be a cryptographic one that runs in constant time.
///
/// BLAKE3, KT128, SHAKE128 and TurboSHAKE128 are strong enough for NIST level 1.
/// For levels 3 and 5, use TurboSHAKE256 or KT256.
///
/// There's an example for BLAKE3 in the [introduction](crate#large-messages).
pub trait Xof: Clone + Default {
    /// Adds more data to hash.
    fn update(&mut self, data: &[u8]);

    /// Fills the whole buffer with the hash.
    fn finalize(self, out: &mut [u8]);
}

#[derive(Clone, Default)]
struct DefaultXof(Shake256);

impl Xof for DefaultXof {
    fn update(&mut self, data: &[u8]) {
        self.0.update(data);
    }

    fn finalize(self, out: &mut [u8]) {
        self.0.finalize_xof_into(out);
    }
}

/// The key that verifies signatures. You can share it with anyone.
///
/// Load it once and keep it.
///
/// Loading it takes about as long as verifying a signature, and longer if it's compressed, especially in WebAssembly.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PublicKey {
    params: &'static Params,
    bytes: AlignedBytes,
}

/// The key that signs messages. Keep it private.
///
/// It's large, but you can save only its [`seed`](Self::seed), which is 32 bytes.
#[derive(Clone)]
pub struct SecretKey {
    params: &'static Params,
    bytes: AlignedBytes,
}

impl fmt::Debug for SecretKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SecretKey")
            .field("params", self.params)
            .finish_non_exhaustive()
    }
}

impl Params {
    /// Size of a public key, in bytes.
    pub const fn public_key_len(&self) -> usize {
        self.m * self.bits / 8 * (self.n * (self.n + 1) / 2)
    }

    /// Size of a compressed public key, in bytes.
    pub const fn compressed_public_key_len(&self) -> usize {
        PK_SEED_LEN + self.public_key_len() - self.p12_len()
    }

    const fn p12_len(&self) -> usize {
        let v = self.n - self.m;
        self.m * self.bits / 8 * (v * (v + 1) / 2 + v * self.m)
    }

    fn expand_p12(&self, pk_seed: &[u8; PK_SEED_LEN]) -> AlignedBytes {
        let mut pk = AlignedBytes::new(self.public_key_len(), &[]);
        let (blocks, _) =
            Array::slice_as_chunks_mut(&mut pk[..self.p12_len().next_multiple_of(16)]);
        for (ctr, block) in blocks.iter_mut().enumerate() {
            *block = (ctr as u128).to_be_bytes().into();
        }
        Aes128::new(pk_seed.into()).encrypt_blocks(blocks);
        pk
    }

    /// Size of a secret key, in bytes.
    pub const fn secret_key_len(&self) -> usize {
        SEED_LEN + (self.n - self.m) * self.bits / 8 * self.m + self.p12_len()
    }

    /// Size of a target for [`hazmat::derive_preimage`], in bytes.
    pub const fn target_len(&self) -> usize {
        self.m * self.bits / 8
    }

    /// Size of the preimage returned by [`hazmat::derive_preimage`], in bytes.
    pub const fn preimage_len(&self) -> usize {
        self.n * self.bits / 8
    }

    /// Size of a signature, in bytes. It's the same for all messages.
    pub const fn signature_len(&self) -> usize {
        self.preimage_len() + SALT_LEN
    }

    /// Creates a new key pair. You can use `rand::rng()` as the random generator.
    pub fn keypair(&'static self, rng: &mut (impl CryptoRng + ?Sized)) -> (PublicKey, SecretKey) {
        let mut seed = [0; SEED_LEN];
        rng.fill_bytes(&mut seed);
        self.keypair_from_seed(&seed)
    }

    /// Creates a key pair from a seed. With the same variant, the same seed always gives the same keys.
    ///
    /// Get the seed from a secure random generator such as `rand::rng()`, and keep it private: anyone who has it can sign.
    pub fn keypair_from_seed(&'static self, seed: &[u8; SEED_LEN]) -> (PublicKey, SecretKey) {
        let (v, o, mb) = (self.n - self.m, self.m, self.m * self.bits / 8);
        let h = Shake256::default()
            .chain(seed)
            .finalize_boxed(PK_SEED_LEN + v * self.bits / 8 * o);
        let (pk_seed, o_bytes) = h.split_first_chunk().unwrap();
        let p1_len = mb * (v * (v + 1) / 2);
        let mut pk = self.expand_p12(pk_seed);
        let (p12, p3) = pk.split_at_mut(self.p12_len());
        let (p1, p2) = p12.split_at(p1_len);

        let backend = Backend::available(self.bits).next().unwrap();
        let o_mat = Multipliers::new(backend, o_bytes); // stored column by column

        // a = P1 * O + P2
        let mut a = p2.to_vec();
        let mut rows = p1;
        for (i, a_row) in a.chunks_mut(o * mb).enumerate() {
            let row = rows.split_off(..(v - i) * mb).unwrap();
            o_mat.mul_add(i, v, row, a_row, mb);
        }

        // S = a + P1^T * O
        let mut sk = AlignedBytes::new(self.secret_key_len(), &[seed, o_bytes, p1, &a]);
        let s = &mut sk[SEED_LEN + o_bytes.len() + p1_len..];
        let mut column = Vec::with_capacity(v * mb);
        for (k, s_row) in s.chunks_mut(o * mb).enumerate() {
            column.clear();
            for i in 0..=k {
                column.extend(&p1[(i * (2 * v - i - 1) / 2 + k) * mb..][..mb]);
            }
            o_mat.mul_add(0, v, &column, s_row, mb);
        }

        // P3 = UT(O^T * a)
        let mut ota = vec![0; o * o * mb];
        for (j, ota_row) in ota.chunks_mut(o * mb).enumerate() {
            column.clear();
            for a_row in a.chunks(o * mb) {
                column.extend(&a_row[j * mb..][..mb]);
            }
            o_mat.mul_add(0, v, &column, ota_row, mb);
        }
        let mut entries = p3.chunks_mut(mb);
        for r in 0..o {
            for (c, entry) in (r..o).zip(&mut entries) {
                let (rc, cr) = (&ota[(r * o + c) * mb..], &ota[(c * o + r) * mb..]);
                for ((out, x), y) in entry.iter_mut().zip(rc).zip(cr) {
                    *out = if r == c { *x } else { x ^ y };
                }
            }
        }
        (
            PublicKey {
                params: self,
                bytes: pk,
            },
            SecretKey {
                params: self,
                bytes: sk,
            },
        )
    }
}

/// `out += x^T * P * x`, with the entries of P in the same order as `rows`.
fn add_quadratic_map(
    x: &Multipliers,
    n: usize,
    mut entries: &[u8],
    rows: impl Iterator<Item = (usize, Range<usize>)>,
    out: &mut [u8],
) {
    let mb = out.len();
    let mut px = vec![0; n * mb];
    for (i, columns) in rows {
        let row = entries.split_off(..columns.len() * mb).unwrap();
        x.mul_add(
            columns.start,
            columns.len(),
            row,
            &mut px[i * mb..][..mb],
            mb,
        );
    }
    x.mul_add(0, n, &px, out, mb);
}

impl PublicKey {
    /// Loads a public key, compressed or not.
    ///
    /// It only checks the size, so make sure that you got the key from someone you trust.
    pub fn from_bytes(params: &'static Params, bytes: &[u8]) -> Result<Self, Error> {
        let bytes = if bytes.len() == params.public_key_len() {
            AlignedBytes::new(bytes.len(), &[bytes])
        } else if bytes.len() == params.compressed_public_key_len() {
            let (pk_seed, p3) = bytes.split_first_chunk().unwrap();
            let mut pk = params.expand_p12(pk_seed);
            pk[params.p12_len()..].copy_from_slice(p3);
            pk
        } else {
            return Err(Error::InvalidLength);
        };
        Ok(Self { params, bytes })
    }

    /// The whole key as bytes, so you can save it or send it. The `pqov` library uses the same format.
    ///
    /// Use [`SecretKey::compressed_public_key`] if you want something smaller.
    pub fn as_bytes(&self) -> &[u8] {
        &self.bytes
    }

    /// The variant this key is for.
    pub fn params(&self) -> &'static Params {
        self.params
    }

    /// Checks the signature of a message. Only trust the message if you get `Ok(())`.
    pub fn verify(&self, msg: &[u8], sig: &[u8]) -> Result<(), Error> {
        self.verify_with_xof::<DefaultXof>(msg, sig)
    }

    /// Checks a signature made by [`SecretKey::sign_with_xof`] with the same XOF.
    pub fn verify_with_xof<X: Xof>(&self, msg: &[u8], sig: &[u8]) -> Result<(), Error> {
        self.verify_parts::<X>(&[msg], sig)
    }

    fn verify_parts<X: Xof>(&self, msg: &[&[u8]], sig: &[u8]) -> Result<(), Error> {
        let p = self.params;
        if sig.len() != p.signature_len() {
            return Err(Error::InvalidLength);
        }
        let (w, salt) = sig.split_at(p.preimage_len());
        let y = self.eval(w)?;
        let mut h = X::default();
        msg.iter().for_each(|part| h.update(part));
        h.update(salt);
        let mut digest = vec![0; p.target_len()];
        h.finalize(&mut digest);
        if ct_codecs::verify(&y, &digest) {
            Ok(())
        } else {
            Err(Error::InvalidSignature)
        }
    }

    /// Evaluates the public map in constant time with respect to the preimage `w`.
    ///
    /// `w` must be [`Params::preimage_len`] bytes long, and the output is [`Params::target_len`] bytes long.
    ///
    /// Returns [`Error::InvalidLength`] if `w` has the wrong length.
    pub fn eval(&self, w: &[u8]) -> Result<Vec<u8>, Error> {
        let p = self.params;
        if w.len() != p.preimage_len() {
            return Err(Error::InvalidLength);
        }
        let (v, n, mb) = (p.n - p.m, p.n, p.target_len());
        let w = Multipliers::new(Backend::available(p.bits).next().unwrap(), w);

        // P1, P2 and P3
        let rows = (0..v).map(|i| (i, i..v)).chain((0..v).map(|i| (i, v..n)));
        let rows = rows.chain((v..n).map(|i| (i, i..n)));
        let mut y = vec![0; mb];
        add_quadratic_map(&w, n, &self.bytes, rows, &mut y);
        Ok(y)
    }
}

impl SecretKey {
    /// Loads a secret key that was saved with [`as_bytes`](Self::as_bytes).
    ///
    /// It only checks the size, not that the key works.
    pub fn from_bytes(params: &'static Params, bytes: &[u8]) -> Result<Self, Error> {
        if bytes.len() != params.secret_key_len() {
            return Err(Error::InvalidLength);
        }
        Ok(Self {
            params,
            bytes: AlignedBytes::new(bytes.len(), &[bytes]),
        })
    }

    /// The whole key as bytes, so you can save it. Expanded keys in the `pqov` library use the same format.
    pub fn as_bytes(&self) -> &[u8] {
        &self.bytes
    }

    /// 32 bytes that you can save instead of the whole key. Keep them private too.
    ///
    /// To get both keys back, use [`Params::keypair_from_seed`] with the same variant.
    pub fn seed(&self) -> &[u8; SEED_LEN] {
        self.bytes.first_chunk().unwrap()
    }

    /// The public key in a much smaller format, so it's faster to send.
    ///
    /// Load it with [`PublicKey::from_bytes`].
    ///
    /// It's created again from the seed every time, so call this once and keep the result.
    pub fn compressed_public_key(&self) -> Vec<u8> {
        let (pk, _) = self.params.keypair_from_seed(self.seed());
        let pk_seed = Shake256::default()
            .chain(self.seed())
            .finalize_boxed(PK_SEED_LEN);
        [&pk_seed, &pk.bytes[self.params.p12_len()..]].concat()
    }

    /// The variant this key is for.
    pub fn params(&self) -> &'static Params {
        self.params
    }

    /// Signs a message. You only get the signature, so send the message along with it.
    ///
    /// If you sign the same message twice, the signatures are different, but both are valid.
    pub fn sign(&self, msg: &[u8], rng: &mut (impl CryptoRng + ?Sized)) -> Result<Vec<u8>, Error> {
        self.sign_with_xof::<DefaultXof>(msg, rng)
    }

    /// Signs a message with another XOF than SHAKE256, such as BLAKE3 or KT128.
    ///
    /// The signature can only be verified by [`PublicKey::verify_with_xof`] with the same XOF.
    pub fn sign_with_xof<X: Xof>(
        &self,
        msg: &[u8],
        rng: &mut (impl CryptoRng + ?Sized),
    ) -> Result<Vec<u8>, Error> {
        let mut salt = [0; SALT_LEN];
        rng.fill_bytes(&mut salt);
        self.sign_with_salt::<X>(&[msg], &salt)
    }

    fn sign_with_salt<X: Xof>(
        &self,
        msg: &[&[u8]],
        salt: &[u8; SALT_LEN],
    ) -> Result<Vec<u8>, Error> {
        let mut h = X::default();
        msg.iter().for_each(|part| h.update(part));
        h.update(salt);
        let mut y = vec![0; self.params.target_len()];
        h.clone().finalize(&mut y);
        h.update(self.seed());

        self.solve_preimage(&y, h, salt)
    }

    fn solve_preimage(&self, y: &[u8], h: impl Xof, suffix: &[u8]) -> Result<Vec<u8>, Error> {
        let p = self.params;
        let (v, o, mb) = (p.n - p.m, p.m, p.target_len());
        let vb = v * p.bits / 8;
        let backend = Backend::available(p.bits).next().unwrap();
        let rest = &self.bytes[SEED_LEN..];
        let (o_bytes, rest) = rest.split_at(vb * o);
        let (p1, s) = rest.split_at(mb * (v * (v + 1) / 2));

        for ctr in 0..u8::MAX {
            let mut h = h.clone();
            h.update(&[ctr]);
            let mut vinegar_bytes = vec![0; vb];
            h.finalize(&mut vinegar_bytes);
            let vinegar = Multipliers::new(backend, &vinegar_bytes);

            // L * x = y - v^T * P1 * v, where L = v^T * S
            let mut l = vec![0; (o + 1) * mb + 31];
            let start = l.as_ptr().align_offset(32);
            let l = &mut l[start..][..(o + 1) * mb];
            let (l_only, rhs) = l.split_at_mut(o * mb);
            // 16 rows at a time was the best compromise between M4 and Zen 4.
            for (i, s_rows) in s.chunks(16 * o * mb).enumerate() {
                vinegar.mul_add(16 * i, v, s_rows, l_only, o * mb);
            }
            rhs.copy_from_slice(y);
            add_quadratic_map(&vinegar, v, p1, (0..v).map(|i| (i, i..v)), rhs);
            let Some(x) = (backend.solve)(l, mb) else {
                continue;
            };

            Multipliers::new(backend, &x).mul_add(0, o, o_bytes, &mut vinegar_bytes, vb);
            return Ok([&vinegar_bytes[..], &x, suffix].concat());
        }
        Err(Error::SigningFailed)
    }
}

#[cfg(test)]
mod tests {
    use super::{Error::*, *};

    #[test]
    fn sign_and_verify() {
        let rng = &mut rand::rng();
        for p in [&UOV_IS, &UOV_IP, &UOV_III, &UOV_V] {
            let (pk, sk) = p.keypair(rng);
            let pk = PublicKey::from_bytes(p, pk.as_bytes()).unwrap();
            let sk = SecretKey::from_bytes(p, sk.as_bytes()).unwrap();
            assert!(PublicKey::from_bytes(p, &sk.compressed_public_key()).unwrap() == pk);
            let mut sig = sk.sign(b"", rng).unwrap();
            assert_eq!(pk.verify(b"", &sig), Ok(()));
            assert_eq!(pk.verify(b"x", &sig), Err(InvalidSignature));

            for i in [0, sig.len() - 1] {
                sig[i] ^= 1;
                assert_eq!(pk.verify(b"", &sig), Err(InvalidSignature));
                sig[i] ^= 1;
            }
            let zeros = vec![0; p.public_key_len() + 1];
            for diff in [-1, 1] {
                let wrong = |len: usize| &zeros[..len.wrapping_add_signed(diff)];
                assert_eq!(pk.verify(b"", wrong(p.signature_len())), Err(InvalidLength));
                for len in [p.public_key_len(), p.compressed_public_key_len()] {
                    assert_eq!(PublicKey::from_bytes(p, wrong(len)), Err(InvalidLength));
                }
                let sk = SecretKey::from_bytes(p, wrong(p.secret_key_len()));
                assert_eq!(sk.unwrap_err(), InvalidLength);
            }
            let zero = SecretKey::from_bytes(p, &zeros[..p.secret_key_len()]).unwrap();
            assert_eq!(zero.sign(b"", rng), Err(SigningFailed));
        }
    }
}
