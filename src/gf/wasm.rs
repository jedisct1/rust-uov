use super::{multiply, simd::Simd};
use core::arch::wasm32::*;
#[cfg(target_feature = "relaxed-simd")]
use i8x16_relaxed_swizzle as lookup; // faster on x86_64
#[cfg(not(target_feature = "relaxed-simd"))]
use i8x16_swizzle as lookup;

pub struct Simd128<const BITS: usize>;

impl<const BITS: usize> Simd128<BITS> {
    const POWERS: [[u8; 32]; 8] = {
        let mut tables = [[0; 32]; 8];
        let mut i = 0;
        while i < 8 * 32 {
            let (bit, entry) = (i / 32, i % 32);
            let byte = if entry < 16 { entry } else { (entry - 16) << 4 };
            let byte = if BITS == 4 { byte * 0x11 } else { byte };
            tables[bit][entry] = multiply(1 << bit, byte as u64, BITS) as u8;
            i += 1;
        }
        tables
    };
}

/// Doing this 4 times transposes the rows. A loop is a lot slower.
macro_rules! interleave {
    ($x:ident, $($i:literal)*) => {
        [$(
            u8x16_shuffle::<0, 16, 1, 17, 2, 18, 3, 19, 4, 20, 5, 21, 6, 22, 7, 23>($x[$i], $x[$i + 8]),
            u8x16_shuffle::<8, 24, 9, 25, 10, 26, 11, 27, 12, 28, 13, 29, 14, 30, 15, 31>($x[$i], $x[$i + 8]),
        )*]
    };
}

impl<const BITS: usize> Simd for Simd128<BITS> {
    const BITS: usize = BITS;
    const MULTIPLIER_LEN: usize = 32;
    const BATCH: usize = 16;
    type Vector = [v128; 2];
    type Multiplier = [v128; 2]; // a lookup table for each half of a byte
    type Sum = v128;
    type Reduced = v128;

    #[inline(always)]
    unsafe fn prepare(elems: &[u8], out: &mut [u8]) {
        for (elems, out) in elems
            .as_chunks::<16>()
            .0
            .iter()
            .zip(out.as_chunks_mut::<512>().0)
        {
            let elems = unsafe { Self::load(elems.as_ptr()) };
            for (half, powers) in Self::POWERS.as_chunks::<4>().0.iter().enumerate() {
                let mut rows = [u8x16_splat(0); 16]; // elems times every value of the half
                for (bit, power) in powers.iter().enumerate() {
                    let power = unsafe { Self::load_multiplier(power.as_ptr()) };
                    let product = unsafe { Self::mul_add(u8x16_splat(0), elems, power) };
                    for i in 0..1 << bit {
                        rows[i + (1 << bit)] = v128_xor(rows[i], product);
                    }
                }
                for _ in 0..4 {
                    rows = interleave!(rows, 0 1 2 3 4 5 6 7);
                }
                for (row, out) in rows.into_iter().zip(out.as_chunks_mut::<32>().0) {
                    unsafe { v128_store(out.as_mut_ptr().add(16 * half).cast(), row) };
                }
            }
        }
    }

    #[inline(always)]
    unsafe fn load(p: *const u8) -> [v128; 2] {
        let v = unsafe { v128_load(p.cast()) };
        [v128_and(v, u8x16_splat(0x0f)), u8x16_shr(v, 4)]
    }

    #[inline(always)]
    unsafe fn load_multiplier(p: *const u8) -> [v128; 2] {
        unsafe { [v128_load(p.cast()), v128_load(p.add(16).cast())] }
    }

    #[inline(always)]
    unsafe fn mul_add(sum: v128, v: [v128; 2], a: [v128; 2]) -> v128 {
        v128_xor(sum, v128_xor(lookup(a[0], v[0]), lookup(a[1], v[1])))
    }

    #[inline(always)]
    unsafe fn add(x: v128, y: v128) -> v128 {
        v128_xor(x, y)
    }

    #[inline(always)]
    unsafe fn reduce_add(sum: v128, p: *const u8) -> v128 {
        v128_xor(sum, unsafe { v128_load(p.cast()) })
    }
}
