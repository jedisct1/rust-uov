//! UOV (Unbalanced Oil and Vinegar) signatures, classic variant.

use std::fmt;

#[allow(dead_code)]
mod gf;

const SEED_LEN: usize = 32;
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
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Error::InvalidLength => "key or signature has the wrong length for this parameter set",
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
