use super::simd::Simd;
use core::arch::aarch64::*;

pub struct Gf256;

impl Simd for Gf256 {
    const BITS: usize = 8;
    const MULTIPLIER_LEN: usize = 1;
    type Vector = uint8x16_t;
    type Multiplier = uint8x16_t;
    type Sum = [uint8x16_t; 2];
    type Reduced = uint8x16_t;

    #[inline(always)]
    unsafe fn prepare(elems: &[u8], out: &mut [u8]) {
        out.copy_from_slice(elems);
    }

    #[inline(always)]
    unsafe fn load(p: *const u8) -> uint8x16_t {
        unsafe { vld1q_u8(p) }
    }

    #[inline(always)]
    unsafe fn load_multiplier(p: *const u8) -> uint8x16_t {
        unsafe { vld1q_dup_u8(p) }
    }

    #[inline(always)]
    unsafe fn mul_add(sum: Self::Sum, v: uint8x16_t, a: uint8x16_t) -> Self::Sum {
        unsafe {
            let (v, a) = (vreinterpretq_p8_u8(v), vreinterpretq_p8_u8(a));
            let lo = vreinterpretq_u8_p16(vmull_p8(vget_low_p8(v), vget_low_p8(a)));
            let hi = vreinterpretq_u8_p16(vmull_high_p8(v, a));
            [veorq_u8(sum[0], lo), veorq_u8(sum[1], hi)]
        }
    }

    #[inline(always)]
    unsafe fn reduce_add([lo, hi]: Self::Sum, p: *const u8) -> uint8x16_t {
        unsafe {
            // x^8 = 0x1b, and h * 0x1b overflows by h >> 4 and h >> 5.
            let (l, h) = (vuzp1q_u8(lo, hi), vuzp2q_u8(lo, hi));
            let h = veorq_u8(veorq_u8(h, vshrq_n_u8(h, 4)), vshrq_n_u8(h, 5));
            let h = vmulq_p8(vreinterpretq_p8_u8(h), vdupq_n_p8(0x1b));
            veorq_u8(veorq_u8(l, vreinterpretq_u8_p8(h)), vld1q_u8(p))
        }
    }
}
