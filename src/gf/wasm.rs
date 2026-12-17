use super::{multiply, simd::Simd};
use core::arch::wasm32::*;

pub struct Simd128<const BITS: usize>;

impl<const BITS: usize> Simd128<BITS> {
    const POWERS: [[u8; 32]; BITS] = {
        let mut tables = [[0; 32]; BITS];
        let mut i = 0;
        while i < BITS * 32 {
            let (bit, entry) = (i / 32, i % 32);
            let byte = if entry < 16 { entry } else { (entry - 16) << 4 };
            let power = (1 << bit) * if BITS == 4 { 0x11 } else { 1 };
            tables[bit][entry] = multiply(byte as u64, power, BITS) as u8;
            i += 1;
        }
        tables
    };
}

#[inline(always)]
fn lookup(table: v128, indices: v128) -> v128 {
    #[cfg(target_feature = "relaxed-simd")]
    return i8x16_relaxed_swizzle(table, indices); // faster on x86_64
    #[cfg(not(target_feature = "relaxed-simd"))]
    i8x16_swizzle(table, indices)
}

impl<const BITS: usize> Simd for Simd128<BITS> {
    const BITS: usize = BITS;
    const MULTIPLIER_LEN: usize = 32;
    type Vector = [v128; 2];
    type Multiplier = [v128; 2]; // a lookup table for each half of a byte
    type Sum = v128;
    type Reduced = v128;

    #[inline(always)]
    unsafe fn prepare(elems: &[u8], out: &mut [u8]) {
        for (&a, out) in elems.iter().zip(out.as_chunks_mut::<32>().0) {
            let mut tables = [u8x16_splat(0); 2];
            for (bit, power) in Self::POWERS.iter().enumerate() {
                let bit = u8x16_splat(1 << bit);
                let mask = u8x16_eq(v128_and(u8x16_splat(a), bit), bit);
                let power = unsafe { Self::load_multiplier(power.as_ptr()) };
                for (table, power) in tables.iter_mut().zip(power) {
                    *table = v128_xor(*table, v128_and(power, mask));
                }
            }
            unsafe { out.as_mut_ptr().cast::<[v128; 2]>().write_unaligned(tables) };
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
