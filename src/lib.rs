//! UOV (Unbalanced Oil and Vinegar) signatures, classic variant.

use aes::Aes128;
use aes::cipher::{Array, BlockCipherEncrypt, KeyInit};
use gf::{Backend, Multipliers};
use rand_core::CryptoRng;
use shake::Shake256;
use shake::digest::{ExtendableOutput, Update};
use std::fmt;
use std::ops::Range;

mod gf;

const SEED_LEN: usize = 32;
const PK_SEED_LEN: usize = 16;
const SALT_LEN: usize = 16;

#[derive(Debug, PartialEq, Eq)]
pub struct Params {
    pub name: &'static str,
    bits: usize, // per field element
    n: usize,    // variables
    m: usize,    // equations, and oil variables
}

/// NIST level 1, with GF(16).
pub static UOV_IS: Params = Params { name: "OV(16,160,64)-classic", bits: 4, n: 160, m: 64 };
/// NIST level 1, with GF(256).
pub static UOV_IP: Params = Params { name: "OV(256,119,45)-classic", bits: 8, n: 119, m: 45 };
/// NIST level 3, with GF(256).
pub static UOV_III: Params = Params { name: "OV(256,193,72)-classic", bits: 8, n: 193, m: 72 };
/// NIST level 5, with GF(256).
pub static UOV_V: Params = Params { name: "OV(256,259,96)-classic", bits: 8, n: 259, m: 96 };

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Error {
    InvalidLength,
    InvalidSignature,
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Error::InvalidLength => "key or signature has the wrong length for this parameter set",
            Error::InvalidSignature => "signature doesn't match the message and public key",
        })
    }
}

impl std::error::Error for Error {}

/// Encoded like in pqov.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PublicKey {
    params: &'static Params,
    bytes: Vec<u8>,
}

/// Encoded like the expanded keys of pqov.
#[derive(Clone)]
pub struct SecretKey {
    params: &'static Params,
    bytes: Vec<u8>,
}

impl Params {
    pub const fn public_key_len(&self) -> usize {
        self.m * self.bits / 8 * (self.n * (self.n + 1) / 2)
    }

    pub const fn secret_key_len(&self) -> usize {
        let (v, m) = (self.n - self.m, self.m);
        SEED_LEN + v * self.bits / 8 * m + m * self.bits / 8 * (v * (v + 1) / 2 + v * m)
    }

    pub const fn signature_len(&self) -> usize {
        self.n * self.bits / 8 + SALT_LEN
    }

    pub fn keypair(&'static self, rng: &mut (impl CryptoRng + ?Sized)) -> (PublicKey, SecretKey) {
        let mut seed = [0; SEED_LEN];
        rng.fill_bytes(&mut seed);
        self.keypair_from_seed(&seed)
    }

    pub fn keypair_from_seed(&'static self, seed: &[u8; SEED_LEN]) -> (PublicKey, SecretKey) {
        let (v, o, mb) = (self.n - self.m, self.m, self.m * self.bits / 8);
        let h = Shake256::default().chain(seed).finalize_boxed(PK_SEED_LEN + v * self.bits / 8 * o);
        let (pk_seed, o_bytes) = h.split_first_chunk().unwrap();
        let p1_len = mb * (v * (v + 1) / 2);
        let p12_len = p1_len + mb * v * o;
        let mut pk = Vec::with_capacity(self.public_key_len());
        pk.resize(p12_len.next_multiple_of(16), 0);
        let (blocks, _) = Array::slice_as_chunks_mut(&mut pk);
        for (ctr, block) in blocks.iter_mut().enumerate() {
            *block = (ctr as u128).to_be_bytes().into();
        }
        Aes128::new(pk_seed.into()).encrypt_blocks(blocks);
        pk.truncate(p12_len);
        let (p1, p2) = pk.split_at(p1_len);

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
        let mut sk = [seed, o_bytes, p1, &a].concat();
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
        for r in 0..o {
            for c in r..o {
                let (rc, cr) = (&ota[(r * o + c) * mb..][..mb], &ota[(c * o + r) * mb..][..mb]);
                pk.extend(rc.iter().zip(cr).map(|(x, y)| if r == c { *x } else { x ^ y }));
            }
        }
        (PublicKey { params: self, bytes: pk }, SecretKey { params: self, bytes: sk })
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
        x.mul_add(columns.start, columns.len(), row, &mut px[i * mb..][..mb], mb);
    }
    x.mul_add(0, n, &px, out, mb);
}

impl PublicKey {
    pub fn from_bytes(params: &'static Params, bytes: &[u8]) -> Result<Self, Error> {
        if bytes.len() != params.public_key_len() {
            return Err(Error::InvalidLength);
        }
        Ok(Self { params, bytes: bytes.to_vec() })
    }

    pub fn as_bytes(&self) -> &[u8] {
        &self.bytes
    }

    pub fn params(&self) -> &'static Params {
        self.params
    }

    pub fn verify(&self, msg: &[u8], sig: &[u8]) -> Result<(), Error> {
        let p = self.params;
        if sig.len() != p.signature_len() {
            return Err(Error::InvalidLength);
        }
        let (v, n, mb) = (p.n - p.m, p.n, p.m * p.bits / 8);
        let (w, salt) = sig.split_at(n * p.bits / 8);
        let w = Multipliers::new(Backend::available(p.bits).next().unwrap(), w);

        // P1, P2 and P3
        let rows = (0..v).map(|i| (i, i..v)).chain((0..v).map(|i| (i, v..n)));
        let rows = rows.chain((v..n).map(|i| (i, i..n)));
        let mut y = vec![0; mb];
        add_quadratic_map(&w, n, &self.bytes, rows, &mut y);
        let digest = Shake256::default().chain(msg).chain(salt).finalize_boxed(mb);
        if ct_codecs::verify(&y, &digest) { Ok(()) } else { Err(Error::InvalidSignature) }
    }
}

impl SecretKey {
    pub fn from_bytes(params: &'static Params, bytes: &[u8]) -> Result<Self, Error> {
        if bytes.len() != params.secret_key_len() {
            return Err(Error::InvalidLength);
        }
        Ok(Self { params, bytes: bytes.to_vec() })
    }

    pub fn as_bytes(&self) -> &[u8] {
        &self.bytes
    }

    pub fn params(&self) -> &'static Params {
        self.params
    }
}
