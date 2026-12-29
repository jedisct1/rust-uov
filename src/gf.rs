//! Elements can be secret: don't branch on them, and don't use them as an index.

use core::hint::black_box;

#[cfg(all(
    target_arch = "aarch64",
    target_feature = "neon",
    target_endian = "little"
))]
mod neon;
#[cfg(any(
    all(
        target_arch = "aarch64",
        target_feature = "neon",
        target_endian = "little"
    ),
    target_arch = "wasm32",
    target_arch = "x86_64"
))]
mod simd;
mod solve;
#[cfg(target_arch = "wasm32")]
mod wasm;
#[cfg(target_arch = "x86_64")]
mod x86;

/// Field elements, in the format that the backend multiplies by.
pub struct Multipliers {
    backend: Backend,
    bytes: Vec<u8>,
}

impl Multipliers {
    pub fn new(backend: Backend, packed: &[u8]) -> Self {
        let mut elems: Vec<u8> = unpack(backend.bits, packed).collect();
        elems.resize(elems.len().next_multiple_of(backend.batch), 0);
        let mut bytes = vec![0; elems.len() * backend.multiplier_len];
        (backend.prepare)(&elems, &mut bytes);
        Self { backend, bytes }
    }

    /// `C += A * B`, where `A[r][k]` is element `first + r * stride + k`.
    /// Rows of B and C have `row_len` bytes, at least 32.
    pub fn mul_add(&self, first: usize, stride: usize, b: &[u8], c: &mut [u8], row_len: usize) {
        debug_assert_eq!((b.len() % row_len, c.len() % row_len), (0, 0));
        let len = self.backend.multiplier_len;
        (self.backend.mul_add)(&self.bytes[first * len..], stride * len, b, c, row_len);
    }
}

trait Arithmetic {
    const BITS: usize;
    const MULTIPLIER_LEN: usize;
    const BATCH: usize; // `prepare` needs a multiple of this

    unsafe fn prepare(elems: &[u8], out: &mut [u8]);
    /// The stride is in bytes.
    unsafe fn mul_add(a: &[u8], stride: usize, b: &[u8], c: &mut [u8], row_len: usize);
}

#[derive(Clone, Copy)]
pub struct Backend {
    bits: usize,
    multiplier_len: usize,
    batch: usize,
    prepare: fn(elems: &[u8], out: &mut [u8]),
    mul_add: fn(a: &[u8], stride: usize, b: &[u8], c: &mut [u8], row_len: usize),
    /// The rows of `l` are the columns of the matrix, then the right-hand side.
    pub solve: fn(l: &mut [u8], row_len: usize) -> Option<Vec<u8>>,
}

/// The CPU must support the features.
macro_rules! backend {
    ($arithmetic:ty $(, $features:literal)?) => {{
        $(#[target_feature(enable = $features)])?
        unsafe fn prepare(elems: &[u8], out: &mut [u8]) {
            unsafe { <$arithmetic as Arithmetic>::prepare(elems, out) }
        }
        $(#[target_feature(enable = $features)])?
        unsafe fn mul_add(a: &[u8], stride: usize, b: &[u8], c: &mut [u8], row_len: usize) {
            unsafe { <$arithmetic as Arithmetic>::mul_add(a, stride, b, c, row_len) }
        }
        $(#[target_feature(enable = $features)])?
        unsafe fn solve(l: &mut [u8], row_len: usize) -> Option<Vec<u8>> {
            unsafe { solve::solve::<$arithmetic>(l, row_len) }
        }
        Backend {
            bits: <$arithmetic as Arithmetic>::BITS,
            multiplier_len: <$arithmetic as Arithmetic>::MULTIPLIER_LEN,
            batch: <$arithmetic as Arithmetic>::BATCH,
            prepare: |elems, out| unsafe { prepare(elems, out) },
            mul_add: |a, stride, b, c, row_len| unsafe { mul_add(a, stride, b, c, row_len) },
            solve: |l, row_len| unsafe { solve(l, row_len) },
        }
    }};
}

impl Backend {
    /// Fastest first.
    pub fn available(bits: usize) -> impl Iterator<Item = Self> {
        let backends = core::iter::empty();
        #[cfg(target_arch = "x86_64")]
        let backends = {
            let has_avx2 = is_x86_feature_detected!("avx2");
            let has_gfni = has_avx2 && is_x86_feature_detected!("gfni");
            let [gfni, avx2] = if bits == 4 {
                [
                    backend!(x86::GfniGf16, "avx2,gfni"),
                    backend!(x86::Avx2Gf16, "avx2"),
                ]
            } else {
                [
                    backend!(x86::GfniGf256, "avx2,gfni"),
                    backend!(x86::Avx2Gf256, "avx2"),
                ]
            };
            backends
                .chain(has_gfni.then_some(gfni))
                .chain(has_avx2.then_some(avx2))
        };
        #[cfg(all(
            target_arch = "aarch64",
            target_feature = "neon",
            target_endian = "little"
        ))]
        let backends = backends.chain([if bits == 4 {
            backend!(neon::Gf16, "neon")
        } else {
            backend!(neon::Gf256, "neon")
        }]);
        #[cfg(target_arch = "wasm32")]
        let backends = backends.chain([if bits == 4 {
            backend!(wasm::Simd128<4>, "simd128")
        } else {
            backend!(wasm::Simd128<8>, "simd128")
        }]);
        backends.chain([if bits == 4 {
            backend!(Portable<4>)
        } else {
            backend!(Portable<8>)
        }])
    }
}

fn unpack(bits: usize, packed: &[u8]) -> impl Iterator<Item = u8> {
    let mask = 0xff >> (8 - bits);
    (0..packed.len() * 8 / bits).map(move |i| packed[i * bits / 8] >> (i * bits % 8) & mask)
}

const TOP_BITS: [u64; 2] = [0x8888_8888_8888_8888, 0x8080_8080_8080_8080];

/// Copies bit `i` of every element to the whole element.
/// Don't use it on a single element, or LLVM may turn it into a branch.
const fn mask(t: u64, i: usize, bits: usize) -> u64 {
    let top = (t << (bits - 1 - i)) & TOP_BITS[bits / 8];
    (top << 1).wrapping_sub(top >> (bits - 1))
}

/// Returns the top bit of every element that isn't 0.
const fn nonzero(t: u64, bits: usize) -> u64 {
    let top = TOP_BITS[bits / 8];
    (((t & !top) + !top) | t) & top
}

/// Copies the only nonzero element to all the others.
#[inline(always)]
fn spread(word: u64, bits: usize) -> u64 {
    [bits % 8, 8, 16, 32]
        .iter()
        .fold(black_box(word), |word, &k| {
            word | word.rotate_left(k as u32)
        })
}

const fn double(t: u64, bits: usize) -> u64 {
    let poly = if bits == 4 {
        0x3333_3333_3333_3333
    } else {
        0x1b1b_1b1b_1b1b_1b1b
    };
    ((t & !TOP_BITS[bits / 8]) << 1) ^ (mask(t, bits - 1, bits) & poly)
}

const fn multiply(x: u64, y: u64, bits: usize) -> u64 {
    let (mut t, mut r, mut i) = (x, 0, 0);
    while i < bits {
        r ^= t & mask(y, i, bits);
        t = double(t, bits);
        i += 1;
    }
    r
}

/// A multiplier is `a`, `a * x`, `a * x^2`..., each repeated over a word.
struct Portable<const BITS: usize>;

impl<const BITS: usize> Arithmetic for Portable<BITS> {
    const BITS: usize = BITS;
    const MULTIPLIER_LEN: usize = BITS * 8;
    const BATCH: usize = 1;

    unsafe fn prepare(elems: &[u8], out: &mut [u8]) {
        for (&a, out) in elems.iter().zip(out.chunks_exact_mut(BITS * 8)) {
            let mut t = spread(a.into(), BITS);
            for word in out.as_chunks_mut().0 {
                *word = t.to_le_bytes();
                t = double(t, BITS);
            }
        }
    }

    unsafe fn mul_add(a: &[u8], stride: usize, b: &[u8], c: &mut [u8], row_len: usize) {
        for (r, c) in c.chunks_exact_mut(row_len).enumerate() {
            let a = &a[r * stride..];
            for (b, a) in b.chunks_exact(row_len).zip(a.chunks_exact(BITS * 8)) {
                let t: [u64; BITS] =
                    core::array::from_fn(|i| u64::from_le_bytes(a.as_chunks().0[i]));
                let mul = |x| (0..BITS).fold(0, |r, i| r ^ (t[i] & mask(x, i, BITS)));
                let ((c, c_tail), (b, b_tail)) = (c.as_chunks_mut(), b.as_chunks());
                for (c, b) in c.iter_mut().zip(b) {
                    *c = (u64::from_le_bytes(*c) ^ mul(u64::from_le_bytes(*b))).to_le_bytes();
                }
                if !b_tail.is_empty() {
                    // This can be a single element, so hide it from LLVM.
                    let x = black_box(b_tail.iter().rev().fold(0, |x, &b| (x << 8) | u64::from(b)));
                    c_tail
                        .iter_mut()
                        .zip(mul(x).to_le_bytes())
                        .for_each(|(c, r)| *c ^= r);
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use rand::Rng;

    #[test]
    fn solves_systems() {
        let rng = &mut rand::rng();
        for (bits, row_len) in [(4, 32), (4, 33), (8, 32), (8, 45), (8, 72), (8, 96)] {
            let unknowns = row_len * 8 / bits;
            for backend in Backend::available(bits) {
                let mut solved = 0;
                for round in 0..64 {
                    let mut l = vec![0; (unknowns + 1) * row_len];
                    rng.fill_bytes(&mut l);
                    let singular = round % 8 == 7;
                    if singular {
                        l.copy_within(..row_len, 5 * row_len);
                    }
                    if round % 2 == 0 {
                        (0..3).for_each(|i| l[i * row_len] = 0); // the first pivot is 0
                    }
                    let mut expected = l.clone();
                    let Some(x) = (backend.solve)(&mut l, row_len) else {
                        continue;
                    };
                    assert!(!singular);
                    let (matrix, right) = expected.split_at_mut(unknowns * row_len);
                    Multipliers::new(backend, &x).mul_add(0, 0, matrix, right, row_len);
                    assert!(right.iter().all(|&x| x == 0));
                    solved += 1;
                }
                assert!(solved > 20, "{bits} bits, {row_len}: {solved}");
            }
        }
    }

    #[test]
    fn all_backends_agree() {
        let rng = &mut rand::rng();
        let (rows, stride, first) = (11, 9, 2);
        for bits in [4, 8] {
            for (row_len, inner) in (32..300).flat_map(|len| [0, 1, 6, 7].map(|inner| (len, inner)))
            {
                let [mut a, mut b, mut c] =
                    [rows * stride, inner * row_len, rows * row_len].map(|len| vec![0; len]);
                [&mut a, &mut b, &mut c]
                    .into_iter()
                    .for_each(|bytes| rng.fill_bytes(bytes));
                let mut results = Backend::available(bits).map(|backend| {
                    let mut c = c.clone();
                    Multipliers::new(backend, &a).mul_add(first, stride, &b, &mut c, row_len);
                    c
                });
                let expected = results.next().unwrap();
                assert!(
                    results.all(|c| c == expected),
                    "{bits} bits, {inner} x {row_len}"
                );
            }
        }
    }
}
