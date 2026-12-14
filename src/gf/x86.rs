use super::{multiply, simd::Simd};
use core::arch::x86_64::*;

type Tables<const N: usize> = [[u8; 16]; N]; // [byte of the multiplier][element]

#[target_feature(enable = "avx2")]
#[inline]
fn prepare_gf16<const N: usize>(tables: &Tables<N>, elems: &[u8], out: &mut [u8]) {
    for (elems, out) in elems.as_chunks::<32>().0.iter().zip(out.chunks_exact_mut(32 * N)) {
        let a = unsafe { _mm256_loadu_si256(elems.as_ptr().cast()) };
        let mut rows = [a; N];
        for (row, table) in rows.iter_mut().zip(tables) {
            let table = unsafe { _mm_loadu_si128(table.as_ptr().cast()) };
            *row = _mm256_shuffle_epi8(_mm256_broadcastsi128_si256(table), a);
        }
        // Transpose the rows.
        for _ in 0..N.ilog2() {
            let previous = rows;
            for i in 0..N / 2 {
                let (x, y) = (previous[i], previous[i + N / 2]);
                rows[2 * i] = _mm256_unpacklo_epi8(x, y);
                rows[2 * i + 1] = _mm256_unpackhi_epi8(x, y);
            }
        }
        let (first, second) = out.split_at_mut(16 * N);
        let out = first.as_chunks_mut::<16>().0.iter_mut().zip(second.as_chunks_mut::<16>().0);
        for (row, (first, second)) in rows.into_iter().zip(out) {
            unsafe {
                _mm256_storeu2_m128i(second.as_mut_ptr().cast(), first.as_mut_ptr().cast(), row)
            };
        }
    }
}

/// A multiplier is a table of `a` times 0 to 15.
pub struct Avx2Gf16;

static PRODUCTS: Tables<16> = {
    let mut tables = [[0; 16]; 16];
    let mut i = 0;
    while i < 256 {
        tables[i / 16][i % 16] = multiply(i as u64 / 16, i as u64 % 16, 4) as u8;
        i += 1;
    }
    tables
};

impl Simd for Avx2Gf16 {
    const BITS: usize = 4;
    const MULTIPLIER_LEN: usize = 16;
    const BATCH: usize = 32;
    type Vector = [__m256i; 2];
    type Multiplier = __m256i;
    type Sum = [__m256i; 2];
    type Reduced = __m256i;

    #[inline(always)]
    unsafe fn prepare(elems: &[u8], out: &mut [u8]) {
        unsafe { prepare_gf16(&PRODUCTS, elems, out) }
    }

    #[inline(always)]
    unsafe fn load(p: *const u8) -> [__m256i; 2] {
        unsafe {
            let (v, low) = (_mm256_loadu_si256(p.cast()), _mm256_set1_epi8(0x0f));
            [_mm256_and_si256(v, low), _mm256_and_si256(_mm256_srli_epi16::<4>(v), low)]
        }
    }

    #[inline(always)]
    unsafe fn load_multiplier(p: *const u8) -> __m256i {
        unsafe { _mm256_broadcastsi128_si256(_mm_loadu_si128(p.cast())) }
    }

    #[inline(always)]
    unsafe fn mul_add(sum: Self::Sum, v: [__m256i; 2], a: __m256i) -> Self::Sum {
        unsafe {
            [
                _mm256_xor_si256(sum[0], _mm256_shuffle_epi8(a, v[0])),
                _mm256_xor_si256(sum[1], _mm256_shuffle_epi8(a, v[1])),
            ]
        }
    }

    #[inline(always)]
    unsafe fn add(x: Self::Sum, y: Self::Sum) -> Self::Sum {
        unsafe { [_mm256_xor_si256(x[0], y[0]), _mm256_xor_si256(x[1], y[1])] }
    }

    #[inline(always)]
    unsafe fn reduce_add([lo, hi]: Self::Sum, p: *const u8) -> __m256i {
        unsafe {
            let sum = _mm256_xor_si256(lo, _mm256_slli_epi16::<4>(hi));
            _mm256_xor_si256(sum, _mm256_loadu_si256(p.cast()))
        }
    }
}
