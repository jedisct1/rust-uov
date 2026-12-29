use super::{Arithmetic, mask, multiply, nonzero, spread, unpack};
use core::hint::black_box;

const fn inverses<const WORDS: usize>(bits: usize) -> [u64; WORDS] {
    let mut inverses = [0; WORDS];
    let mut i = 0;
    while i < WORDS {
        let mut square = 0x0706_0504_0302_0100 + i as u64 * 0x0808_0808_0808_0808;
        let mut inverse = 0x0101_0101_0101_0101;
        let mut bit = 1;
        while bit < bits {
            square = multiply(square, square, bits);
            inverse = multiply(inverse, square, bits);
            bit += 1;
        }
        inverses[i] = inverse; // a^(q-2)
        i += 1;
    }
    inverses
}

/// Gauss-Jordan elimination.
///
/// If a pivot is 0, another column is added to fix it.
/// We only look at 64 bits of the row to find one, which can miss it, but only once every 2^64 rows.
#[inline(always)]
pub unsafe fn solve<A: Arithmetic>(l: &mut [u8], row_len: usize) -> Option<Vec<u8>> {
    static GF16: [u64; 2] = inverses(4);
    static GF256: [u64; 32] = inverses(8);
    let inverses = if A::BITS == 4 { &GF16[..] } else { &GF256 };
    let elem_mask = 0xff >> (8 - A::BITS);
    let per_byte = 8 / A::BITS;

    let unknowns = l.len() / row_len - 1;
    let mut picks = vec![0; unknowns];
    let mut row = vec![0; (unknowns + 1).next_multiple_of(A::BATCH)];
    let mut factors = vec![0; (64 / A::BITS).next_multiple_of(A::BATCH)];
    let mut row_multipliers = vec![0; row.len() * A::MULTIPLIER_LEN];
    let mut factor_multipliers = vec![0; factors.len() * A::MULTIPLIER_LEN];
    let mut scaled = vec![0; row_len];
    let mut solvable = u64::MAX;
    for (i, pick) in picks.iter_mut().enumerate() {
        let (byte, shift) = (i * A::BITS / 8, i * A::BITS % 8);
        let columns = &mut l[i * row_len..];
        for (a, column) in row.iter_mut().zip(columns.chunks_exact(row_len)) {
            *a = column[byte] >> shift & elem_mask;
        }
        columns[byte] ^= 1 << shift; // so that eliminating also scales the row

        let candidates = (unknowns - i).min(64 / A::BITS);
        let window = row[..64 / A::BITS]
            .iter()
            .rev()
            .fold(0, |w, &a| w << A::BITS | u64::from(a));
        let window = window & (u64::MAX >> (64 - candidates * A::BITS));
        let nonzeros = nonzero(window, A::BITS);
        let first = (nonzeros & nonzeros.wrapping_neg()) >> (A::BITS - 1);
        solvable &= first | first.wrapping_neg(); // clears the top bit if first is 0
        *pick = first & !1;

        // Read the whole table, to hide the pivot.
        let pivot = spread(window & mask(first, 0, A::BITS), A::BITS);
        let pivot = pivot & u64::from_le_bytes([elem_mask; 8]);
        let inverse = inverses
            .iter()
            .enumerate()
            .fold(0, |inverse, (j, inverses)| {
                let candidates = 0x0706_0504_0302_0100 + j as u64 * 0x0808_0808_0808_0808;
                inverse | (inverses & !mask(nonzero(candidates ^ pivot, 8), 7, 8))
            });
        let scale = spread(inverse, A::BITS) & mask(*pick | 1, 0, A::BITS);
        factors
            .iter_mut()
            .zip(unpack(A::BITS, &scale.to_le_bytes()))
            .for_each(|(a, b)| *a = b);

        scaled.fill(0);
        let len = (unknowns + 1 - i).next_multiple_of(A::BATCH);
        unsafe {
            A::prepare(&factors, &mut factor_multipliers);
            A::mul_add(
                &factor_multipliers,
                0,
                &columns[..candidates * row_len],
                &mut scaled,
                row_len,
            );
            A::prepare(&row[..len], &mut row_multipliers[..len * A::MULTIPLIER_LEN]);
            A::mul_add(
                &row_multipliers[A::MULTIPLIER_LEN..],
                A::MULTIPLIER_LEN,
                &scaled,
                &mut columns[row_len..],
                row_len,
            );
        }
    }
    if black_box(solvable) >> 63 == 0 {
        return None;
    }

    // Undo the column additions.
    let mut x: Vec<u8> = unpack(A::BITS, &l[unknowns * row_len..]).collect();
    for (i, &pick) in picks.iter().enumerate().rev() {
        let changes = (spread(x[i].into(), A::BITS) & mask(pick, 0, A::BITS)).to_le_bytes();
        x[i..]
            .iter_mut()
            .zip(unpack(A::BITS, &changes))
            .for_each(|(x, change)| *x ^= change);
    }
    Some(
        x.chunks(per_byte)
            .map(|x| x.iter().rev().fold(0, |packed, a| packed << 4 | a))
            .collect(),
    )
}
