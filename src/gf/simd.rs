use core::mem::zeroed;

pub trait Simd {
    const BITS: usize;
    const MULTIPLIER_LEN: usize;
    const BATCH: usize = 1;
    const WIDTH: usize = size_of::<Self::Reduced>();
    type Vector: Copy;
    type Multiplier: Copy;
    type Sum: Copy; // starts as all zeros
    type Reduced: Copy;

    unsafe fn prepare(elems: &[u8], out: &mut [u8]);
    unsafe fn load(p: *const u8) -> Self::Vector;
    unsafe fn load_multiplier(p: *const u8) -> Self::Multiplier;
    unsafe fn mul_add(sum: Self::Sum, v: Self::Vector, a: Self::Multiplier) -> Self::Sum;
    unsafe fn add(x: Self::Sum, y: Self::Sum) -> Self::Sum;
    unsafe fn reduce_add(sum: Self::Sum, p: *const u8) -> Self::Reduced;
}

impl<S: Simd> super::Arithmetic for S {
    const BITS: usize = S::BITS;
    const MULTIPLIER_LEN: usize = S::MULTIPLIER_LEN;
    const BATCH: usize = S::BATCH;

    #[inline(always)]
    unsafe fn prepare(elems: &[u8], out: &mut [u8]) {
        unsafe { S::prepare(elems, out) }
    }

    #[inline(always)]
    unsafe fn mul_add(a: &[u8], stride: usize, b: &[u8], c: &mut [u8], row_len: usize) {
        let (inner, rows) = (b.len() / row_len, c.len() / row_len);
        assert!(row_len >= S::WIDTH);
        let last_row = rows.saturating_sub(1).saturating_mul(stride);
        assert!(rows == 0 || a.len() >= last_row.saturating_add(inner * S::MULTIPLIER_LEN));
        let (a, b, c) = (a.as_ptr(), b.as_ptr(), c.as_mut_ptr());
        let p = Product {
            a,
            stride,
            b,
            inner,
            c,
            rows,
            row_len,
        };
        let mut pos = 0;
        while pos < row_len {
            // The last two vectors can overlap, so they have to be in the same call.
            let vectors = match (row_len - pos).div_ceil(S::WIDTH) {
                7 => 4,
                n => n.min(6),
            };
            // The fastest shapes on M4, Zen 4 and Zen 5.
            unsafe {
                match vectors {
                    1 => columns::<S, 1, 4, 2>(p, pos),
                    2 => columns::<S, 2, 4, 2>(p, pos),
                    3 => columns::<S, 3, 3, 2>(p, pos),
                    4 => columns::<S, 4, 1, 2>(p, pos),
                    5 => columns::<S, 5, 1, 2>(p, pos),
                    _ => columns::<S, 6, 1, 1>(p, pos),
                }
            }
            pos += vectors * S::WIDTH;
        }
    }
}

#[derive(Clone, Copy)]
struct Product {
    a: *const u8,
    stride: usize,
    b: *const u8,
    inner: usize,
    c: *mut u8,
    rows: usize,
    row_len: usize,
}

/// Updates N vectors of every row of C, R rows at a time.
/// The remaining rows split their sums in P, or the CPU would mostly wait for the previous addition.
#[inline(always)]
unsafe fn columns<S: Simd, const N: usize, const R: usize, const P: usize>(p: Product, pos: usize) {
    let last = (pos + (N - 1) * S::WIDTH).min(p.row_len - S::WIDTH);
    let mut r = 0;
    while r + R <= p.rows {
        unsafe { block::<S, N, R, 1>(p, r, pos, last) };
        r += R;
    }
    while r < p.rows {
        unsafe { block::<S, N, 1, P>(p, r, pos, last) };
        r += 1;
    }
}

#[inline(always)]
#[allow(clippy::needless_range_loop)]
unsafe fn block<S: Simd, const N: usize, const R: usize, const P: usize>(
    p: Product,
    first_row: usize,
    pos: usize,
    last: usize,
) {
    // Constant offsets are faster, but the last vector has to stay within the row.
    let at = |n: usize, row: *const u8| {
        if n + 1 < N {
            row.wrapping_add(pos + n * S::WIDTH)
        } else {
            row.wrapping_add(last)
        }
    };
    unsafe {
        let a = p.a.add(first_row * p.stride);
        let c = p.c.add(first_row * p.row_len);
        let mut sums = [[[zeroed::<S::Sum>(); N]; R]; P];
        macro_rules! add_products {
            ($k:expr, $part:expr) => {
                let b = p.b.add($k * p.row_len);
                let a = a.add($k * S::MULTIPLIER_LEN);
                if R == 1 {
                    // Loading the whole row first would need more registers.
                    let a = S::load_multiplier(a);
                    for n in 0..N {
                        sums[$part][0][n] = S::mul_add(sums[$part][0][n], S::load(at(n, b)), a);
                    }
                } else {
                    let mut row = [S::load(at(0, b)); N];
                    for n in 1..N {
                        row[n] = S::load(at(n, b));
                    }
                    for r in 0..R {
                        let a = S::load_multiplier(a.add(r * p.stride));
                        for n in 0..N {
                            sums[$part][r][n] = S::mul_add(sums[$part][r][n], row[n], a);
                        }
                    }
                }
            };
        }
        let mut k = 0;
        while k + 4 <= p.inner {
            add_products!(k, 0);
            add_products!(k + 1, 1 % P);
            add_products!(k + 2, 0);
            add_products!(k + 3, 1 % P);
            k += 4;
        }
        while k < p.inner {
            add_products!(k, 0);
            k += 1;
        }
        for r in 0..R {
            let c = c.add(r * p.row_len);
            // Vectors can overlap, so read them all first.
            let mut results = [zeroed::<S::Reduced>(); N];
            for n in 0..N {
                let mut sum = sums[0][r][n];
                for part in &sums[1..] {
                    sum = S::add(sum, part[r][n]);
                }
                results[n] = S::reduce_add(sum, at(n, c));
            }
            for n in 0..N {
                at(n, c)
                    .cast_mut()
                    .cast::<S::Reduced>()
                    .write_unaligned(results[n]);
            }
        }
    }
}
