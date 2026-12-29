use super::{multiply, simd::Simd};
use core::arch::x86_64::*;

type Tables<const N: usize> = [[u8; 16]; N]; // [byte of the multiplier][element]

#[target_feature(enable = "avx2")]
#[inline]
fn prepare_gf16<const N: usize>(tables: &Tables<N>, elems: &[u8], out: &mut [u8]) {
    for (elems, out) in elems
        .as_chunks::<32>()
        .0
        .iter()
        .zip(out.chunks_exact_mut(32 * N))
    {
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
        let out = first
            .as_chunks_mut::<16>()
            .0
            .iter_mut()
            .zip(second.as_chunks_mut::<16>().0);
        for (row, (first, second)) in rows.into_iter().zip(out) {
            unsafe {
                _mm256_storeu2_m128i(second.as_mut_ptr().cast(), first.as_mut_ptr().cast(), row)
            };
        }
    }
}

pub struct GfniGf256;

impl Simd for GfniGf256 {
    const BITS: usize = 8;
    const MULTIPLIER_LEN: usize = 1;
    type Vector = __m256i;
    type Multiplier = __m256i;
    type Sum = __m256i;
    type Reduced = __m256i;

    #[inline(always)]
    unsafe fn prepare(elems: &[u8], out: &mut [u8]) {
        out.copy_from_slice(elems);
    }

    #[inline(always)]
    unsafe fn load(p: *const u8) -> __m256i {
        unsafe { _mm256_loadu_si256(p.cast()) }
    }

    #[inline(always)]
    unsafe fn load_multiplier(p: *const u8) -> __m256i {
        unsafe { _mm256_set1_epi8(p.cast::<i8>().read()) }
    }

    #[inline(always)]
    unsafe fn mul_add(sum: __m256i, v: __m256i, a: __m256i) -> __m256i {
        unsafe { _mm256_xor_si256(sum, _mm256_gf2p8mul_epi8(v, a)) }
    }

    #[inline(always)]
    unsafe fn add(x: __m256i, y: __m256i) -> __m256i {
        unsafe { _mm256_xor_si256(x, y) }
    }

    #[inline(always)]
    unsafe fn reduce_add(sum: __m256i, p: *const u8) -> __m256i {
        unsafe { _mm256_xor_si256(sum, _mm256_loadu_si256(p.cast())) }
    }
}

/// A multiplier is the 8x8 bit matrix that multiplies by `a`.
pub struct GfniGf16;

static MATRICES: Tables<8> = {
    let mut tables = [[0; 16]; 8];
    let mut a = 0;
    while a < 16 {
        let columns = multiply(0x8040_2010_0804_0201, a as u64 * 0x1111_1111_1111_1111, 4);
        let mut bit = 0;
        while bit < 64 {
            let (row, column) = (bit / 8, bit % 8);
            tables[7 - row][a] |= ((columns >> (column * 8 + row) & 1) as u8) << column;
            bit += 1;
        }
        a += 1;
    }
    tables
};

impl Simd for GfniGf16 {
    const BITS: usize = 4;
    const MULTIPLIER_LEN: usize = 8;
    const BATCH: usize = 32;
    type Vector = __m256i;
    type Multiplier = __m256i;
    type Sum = __m256i;
    type Reduced = __m256i;

    #[inline(always)]
    unsafe fn prepare(elems: &[u8], out: &mut [u8]) {
        unsafe { prepare_gf16(&MATRICES, elems, out) }
    }

    #[inline(always)]
    unsafe fn load(p: *const u8) -> __m256i {
        unsafe { _mm256_loadu_si256(p.cast()) }
    }

    #[inline(always)]
    unsafe fn load_multiplier(p: *const u8) -> __m256i {
        unsafe { _mm256_set1_epi64x(p.cast::<i64>().read_unaligned()) }
    }

    #[inline(always)]
    unsafe fn mul_add(sum: __m256i, v: __m256i, a: __m256i) -> __m256i {
        unsafe { _mm256_xor_si256(sum, _mm256_gf2p8affine_epi64_epi8::<0>(v, a)) }
    }

    #[inline(always)]
    unsafe fn add(x: __m256i, y: __m256i) -> __m256i {
        unsafe { _mm256_xor_si256(x, y) }
    }

    #[inline(always)]
    unsafe fn reduce_add(sum: __m256i, p: *const u8) -> __m256i {
        unsafe { _mm256_xor_si256(sum, _mm256_loadu_si256(p.cast())) }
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
        unsafe { load_halves(p) }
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

#[inline(always)]
unsafe fn load_halves(p: *const u8) -> [__m256i; 2] {
    unsafe {
        let (v, low) = (_mm256_loadu_si256(p.cast()), _mm256_set1_epi8(0x0f));
        [
            _mm256_and_si256(v, low),
            _mm256_and_si256(_mm256_srli_epi16::<4>(v), low),
        ]
    }
}

/// A multiplier is two tables: `a` times 0x00 to 0x0f, and `a` times 0x00 to 0xf0.
pub struct Avx2Gf256;

impl Simd for Avx2Gf256 {
    const BITS: usize = 8;
    const MULTIPLIER_LEN: usize = 32;
    const BATCH: usize = 4;
    type Vector = [__m256i; 2];
    type Multiplier = [__m256i; 2];
    type Sum = __m256i;
    type Reduced = __m256i;

    #[target_feature(enable = "avx2")]
    #[inline]
    unsafe fn prepare(elems: &[u8], out: &mut [u8]) {
        // The tables are sums of `a` times 1, 2, 4, 8, 16, 32, 64 and 128.
        let images: [__m256i; 8] = core::array::from_fn(|i| {
            let bits = 0x8040_2010_0804_0201;
            _mm256_set1_epi64x(multiply(bits, 0x0101_0101_0101_0101 << i, 8) as i64)
        });
        let selections: [__m256i; 4] = core::array::from_fn(|bit| {
            let select = |i: usize| {
                if i >> bit & 1 == 1 {
                    (bit + i / 16 * 4) as u8
                } else {
                    0x80
                }
            };
            let selection: [u8; 32] = core::array::from_fn(select);
            unsafe { _mm256_loadu_si256(selection.as_ptr().cast()) }
        });
        let elems = elems.as_chunks().0.iter();
        for (&a, out) in elems.zip(out.as_chunks_mut::<{ 4 * 32 }>().0) {
            let a = _mm256_cvtepu8_epi64(_mm_cvtsi32_si128(i32::from_le_bytes(a)));
            let mut products = _mm256_setzero_si256();
            for (i, &image) in images.iter().enumerate() {
                let bit = _mm256_set1_epi64x(1 << i);
                let mask = _mm256_cmpeq_epi64(_mm256_and_si256(a, bit), bit);
                products = _mm256_xor_si256(products, _mm256_and_si256(image, mask));
            }
            let products = [
                _mm256_permute4x64_epi64::<0x00>(products),
                _mm256_permute4x64_epi64::<0x55>(products),
                _mm256_permute4x64_epi64::<0xaa>(products),
                _mm256_permute4x64_epi64::<0xff>(products),
            ];
            for (products, out) in products.into_iter().zip(out.as_chunks_mut::<32>().0) {
                let mut table = _mm256_setzero_si256();
                for selection in selections {
                    table = _mm256_xor_si256(table, _mm256_shuffle_epi8(products, selection));
                }
                unsafe { _mm256_storeu_si256(out.as_mut_ptr().cast(), table) };
            }
        }
    }

    #[inline(always)]
    unsafe fn load(p: *const u8) -> [__m256i; 2] {
        unsafe { load_halves(p) }
    }

    #[inline(always)]
    unsafe fn load_multiplier(p: *const u8) -> [__m256i; 2] {
        unsafe {
            let (lo, hi) = (_mm_loadu_si128(p.cast()), _mm_loadu_si128(p.add(16).cast()));
            [
                _mm256_broadcastsi128_si256(lo),
                _mm256_broadcastsi128_si256(hi),
            ]
        }
    }

    #[inline(always)]
    unsafe fn mul_add(sum: __m256i, v: [__m256i; 2], a: [__m256i; 2]) -> __m256i {
        unsafe {
            let sum = _mm256_xor_si256(sum, _mm256_shuffle_epi8(a[0], v[0]));
            _mm256_xor_si256(sum, _mm256_shuffle_epi8(a[1], v[1]))
        }
    }

    #[inline(always)]
    unsafe fn add(x: __m256i, y: __m256i) -> __m256i {
        unsafe { _mm256_xor_si256(x, y) }
    }

    #[inline(always)]
    unsafe fn reduce_add(sum: __m256i, p: *const u8) -> __m256i {
        unsafe { _mm256_xor_si256(sum, _mm256_loadu_si256(p.cast())) }
    }
}
