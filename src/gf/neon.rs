use super::simd::Simd;
use core::arch::{aarch64::*, asm};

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

    /// Apple CPUs run `pmull` + `eor` as one instruction if the same register is overwritten.
    /// LLVM doesn't know that.
    #[inline(always)]
    unsafe fn mul_add([lo, hi]: Self::Sum, v: uint8x16_t, a: uint8x16_t) -> Self::Sum {
        let (sum_lo, sum_hi);
        unsafe {
            asm!(
                "pmull {sum_lo:v}.8h, {v:v}.8b, {a:v}.8b",
                "eor {sum_lo:v}.16b, {sum_lo:v}.16b, {lo:v}.16b",
                "pmull2 {sum_hi:v}.8h, {v:v}.16b, {a:v}.16b",
                "eor {sum_hi:v}.16b, {sum_hi:v}.16b, {hi:v}.16b",
                v = in(vreg) v,
                a = in(vreg) a,
                lo = in(vreg) lo,
                hi = in(vreg) hi,
                sum_lo = out(vreg) sum_lo,
                sum_hi = out(vreg) sum_hi,
                options(pure, nomem, nostack, preserves_flags),
            );
        }
        [sum_lo, sum_hi]
    }

    #[inline(always)]
    unsafe fn add(x: Self::Sum, y: Self::Sum) -> Self::Sum {
        unsafe { [veorq_u8(x[0], y[0]), veorq_u8(x[1], y[1])] }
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

/// A multiplier is a table of `a` times 0 to 15.
pub struct Gf16;

impl Simd for Gf16 {
    const BITS: usize = 4;
    const MULTIPLIER_LEN: usize = 16;
    type Vector = [uint8x16_t; 2];
    type Multiplier = uint8x16_t;
    type Sum = [uint8x16_t; 2];
    type Reduced = uint8x16_t;

    #[inline(always)]
    unsafe fn prepare(elems: &[u8], out: &mut [u8]) {
        unsafe {
            let all = vcombine_p8(
                vcreate_p8(0x0706_0504_0302_0100),
                vcreate_p8(0x0f0e_0d0c_0b0a_0908),
            );
            for (a, out) in elems.iter().zip(out.as_chunks_mut::<16>().0) {
                let t = vreinterpretq_u8_p8(vmulq_p8(all, vld1q_dup_p8(a)));
                let h = vshrq_n_u8(t, 4); // x^4 = x + 1
                let t = veorq_u8(vandq_u8(t, vdupq_n_u8(0x0f)), veorq_u8(h, vaddq_u8(h, h)));
                vst1q_u8(out.as_mut_ptr(), t);
            }
        }
    }

    #[inline(always)]
    unsafe fn load(p: *const u8) -> [uint8x16_t; 2] {
        unsafe {
            let v = vld1q_u8(p);
            [vandq_u8(v, vdupq_n_u8(0x0f)), vshrq_n_u8(v, 4)]
        }
    }

    #[inline(always)]
    unsafe fn load_multiplier(p: *const u8) -> uint8x16_t {
        unsafe { vld1q_u8(p) }
    }

    #[inline(always)]
    unsafe fn mul_add(sum: Self::Sum, v: [uint8x16_t; 2], a: uint8x16_t) -> Self::Sum {
        unsafe {
            [
                veorq_u8(sum[0], vqtbl1q_u8(a, v[0])),
                veorq_u8(sum[1], vqtbl1q_u8(a, v[1])),
            ]
        }
    }

    #[inline(always)]
    unsafe fn add(x: Self::Sum, y: Self::Sum) -> Self::Sum {
        unsafe { [veorq_u8(x[0], y[0]), veorq_u8(x[1], y[1])] }
    }

    #[inline(always)]
    unsafe fn reduce_add([lo, hi]: Self::Sum, p: *const u8) -> uint8x16_t {
        unsafe { veorq_u8(vsliq_n_u8(lo, hi, 4), vld1q_u8(p)) }
    }
}
