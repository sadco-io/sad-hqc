//! The duplicated Reed-Muller code dRM[640, 8, 320] built on RM(1,7) (section 3.5.3):
//! dRM.Encode and dRM.Decode with fixed control flow.
//!
//! * Encoding: each of the eight generator rows is added under a mask made from one bit
//!   of the symbol (no branch on the symbol).
//! * Decoding: ExpandAndSum adds bits at public positions; the Hadamard transform is
//!   additions and subtractions at public positions; FindPeaks scans all 128 coefficients
//!   with a masked "strictly greater" update (so the first of equal peaks is kept, as the
//!   specification's strict comparison does) and carries the peak's value along, so the
//!   sign test reads no coefficient at a secret position.

use crate::ct::{select_i32, select_u32, Barrier};
use crate::params::{N1, N1N2_WORDS, RM_MULTIPLICITY};

/// rm_generator_matrix (section 3.5.3), each row as 16 bytes read little-endian.
const ROWS: [u128; 8] = [
    u128::MAX,
    0xFFFF_FFFF_FFFF_FFFF_0000_0000_0000_0000,
    0xFFFF_FFFF_0000_0000_FFFF_FFFF_0000_0000,
    0xFFFF_0000_FFFF_0000_FFFF_0000_FFFF_0000,
    0xFF00_FF00_FF00_FF00_FF00_FF00_FF00_FF00,
    0x0F0F_0F0F_0F0F_0F0F_0F0F_0F0F_0F0F_0F0F,
    0x3333_3333_3333_3333_3333_3333_3333_3333,
    0x5555_5555_5555_5555_5555_5555_5555_5555,
];

/// RM.Encode: row i is added when bit 7 - i of the symbol is set.
#[inline(always)]
pub fn rm_encode(symbol: u8) -> u128 {
    let mut bar = Barrier::new(0xCBBB_9D5D_C105_9ED8);
    let mut cw = 0u128;
    for (i, row) in ROWS.iter().enumerate() {
        // the mask of bit 7 - i of the (secret) symbol, through the barrier
        let m = bar.bit_u32(u32::from(symbol), 7 - i as u32);
        cw ^= row & ((m as i32) as i128 as u128);
    }
    cw
}

/// dRM.Encode of the 90 Reed-Solomon symbols, as the 900 words of v's code part: symbol i
/// fills bytes 80 i .. 80 i + 80, five copies of its 16-byte RM(1,7) codeword.
#[inline(never)]
pub fn encode(out: &mut [u64; N1N2_WORDS], symbols: &[u8; N1]) {
    let (blocks, _) = out.as_chunks_mut::<{ 2 * RM_MULTIPLICITY }>();
    for (block, &sym) in blocks.iter_mut().zip(symbols.iter()) {
        let cw = rm_encode(sym);
        let (copies, _) = block.as_chunks_mut::<2>();
        for c in copies.iter_mut() {
            *c = [cw as u64, (cw >> 64) as u64];
        }
    }
}

/// Working values of the decoder for one block (secret: wiped once, by [`decode`]).
pub struct Scratch {
    bytes: [u8; 16],
    sums: [i32; 128],
    a: [i32; 128],
    b: [i32; 128],
    bar: Barrier,
}

impl Scratch {
    pub const ZERO: Scratch = Scratch {
        bytes: [0; 16],
        sums: [0; 128],
        a: [0; 128],
        b: [0; 128],
        bar: Barrier::new(0x1F83_D9AB_FB41_BD6B),
    };
}

impl zeroize::Zeroize for Scratch {
    fn zeroize(&mut self) {
        self.bytes.zeroize();
        self.sums.zeroize();
        self.a.zeroize();
        self.b.zeroize();
    }
}

/// dRM.Decode.ExpandAndSum: bit_sums[8 j + k] = number of copies whose byte j has bit
/// 7 - k set. Every shift is by a constant (the bit positions are written out), so no
/// shift amount is held in a register.
#[inline(always)]
fn expand_and_sum(sc: &mut Scratch, block: &[u64; 2 * RM_MULTIPLICITY]) {
    sc.sums = [0; 128];
    let (copies, _) = block.as_chunks::<2>();
    for c in copies.iter() {
        let (lo, hi) = sc.bytes.split_at_mut(8);
        lo.copy_from_slice(&c[0].to_le_bytes());
        hi.copy_from_slice(&c[1].to_le_bytes());
        let (rows, _) = sc.sums.as_chunks_mut::<8>();
        for (row, &byte) in rows.iter_mut().zip(sc.bytes.iter()) {
            row[0] += i32::from(byte >> 7);
            row[1] += i32::from((byte >> 6) & 1);
            row[2] += i32::from((byte >> 5) & 1);
            row[3] += i32::from((byte >> 4) & 1);
            row[4] += i32::from((byte >> 3) & 1);
            row[5] += i32::from((byte >> 2) & 1);
            row[6] += i32::from((byte >> 1) & 1);
            row[7] += i32::from(byte & 1);
        }
    }
}

/// dRM.Decode.Hadamard, as specified: seven stages of (a + b, a - b) on the pairs
/// (2 j, 2 j + 1) into (j, j + 64), then coefficient 0 less 64 x rm_multiplicity. The
/// coefficients end in `sc.a`.
#[inline(always)]
fn hadamard(sc: &mut Scratch) {
    sc.a = sc.sums;
    for stage in 0..7 {
        // even stages read a and write b, odd stages the reverse; 7 stages end in b.
        let (src, dst) = if stage % 2 == 0 {
            (&sc.a, &mut sc.b)
        } else {
            (&sc.b, &mut sc.a)
        };
        let (lo, hi) = dst.split_at_mut(64);
        let (pairs, _) = src.as_chunks::<2>();
        for ((l, h), pair) in lo.iter_mut().zip(hi.iter_mut()).zip(pairs.iter()) {
            *l = pair[0] + pair[1];
            *h = pair[0] - pair[1];
        }
    }
    sc.a = sc.b;
    sc.a[0] -= 64 * RM_MULTIPLICITY as i32;
}

/// dRM.Decode.FindPeaks: position of the first largest |coefficient|, with bit 7 set when
/// that coefficient is positive.
#[inline(always)]
fn find_peaks(coeffs: &[i32; 128], bar: &mut Barrier) -> u8 {
    let mut peak: i32 = 0;
    let mut index: u32 = 0;
    let mut value: i32 = coeffs[0];
    for (i, &c) in coeffs.iter().enumerate() {
        // |c| without the absolute-value idiom (which compilers lower to a conditional move
        // or a branch): the sign as a barrier mask
        let sign = bar.sign_u32(c as u32) as i32;
        let magnitude = (c ^ sign).wrapping_sub(sign);
        let better = bar.gt_i32(magnitude, peak);
        peak = select_i32(better, magnitude, peak);
        index = select_u32(better, i as u32, index);
        value = select_i32(better, c, value);
    }
    let positive = bar.gt_i32(value, 0);
    (index as u8) | (positive as u8 & 0x80)
}

/// Decodes one 640-bit block (80 bytes as 10 words) to its symbol.
#[inline(always)]
fn decode_block(sc: &mut Scratch, block: &[u64; 2 * RM_MULTIPLICITY]) -> u8 {
    expand_and_sum(sc, block);
    hadamard(sc);
    find_peaks(&sc.a, &mut sc.bar)
}

/// dRM.Decode: the 90 symbols from the 900 words of a received word.
#[inline(never)]
pub fn decode(symbols: &mut [u8; N1], word: &[u64; N1N2_WORDS]) {
    let mut sc = Scratch::ZERO;
    let (blocks, _) = word.as_chunks::<{ 2 * RM_MULTIPLICITY }>();
    for (s, block) in symbols.iter_mut().zip(blocks.iter()) {
        *s = decode_block(&mut sc, block);
    }
    zeroize::Zeroize::zeroize(&mut sc);
}

#[cfg(test)]
// The literal versions transcribe the specification's indexed loops on purpose.
#[allow(clippy::needless_range_loop)]
mod tests {
    use super::*;
    use crate::poly::tests::Rng;

    /// The specification's dRM.Decode for one block, literally (branches).
    fn literal_decode_block(block: &[u64; 10]) -> u8 {
        let mut bytes = [0u8; 80];
        for (i, w) in block.iter().enumerate() {
            bytes[8 * i..8 * i + 8].copy_from_slice(&w.to_le_bytes());
        }
        let mut bit_sums = [0i32; 128];
        for i in 0..RM_MULTIPLICITY {
            for j in 0..16 {
                for k in 0..8 {
                    bit_sums[8 * j + k] += ((bytes[i * 16 + j] >> (7 - k)) & 1) as i32;
                }
            }
        }
        let mut copy = bit_sums;
        let mut had = [0i32; 128];
        for i in 0..7 {
            for j in 0..64 {
                let a = copy[2 * j];
                let b = copy[2 * j + 1];
                had[j] = a + b;
                had[j + 64] = a - b;
            }
            if i != 6 {
                core::mem::swap(&mut had, &mut copy);
            }
        }
        had[0] -= 64 * RM_MULTIPLICITY as i32;
        let mut decoded = 0usize;
        let mut peak = 0;
        for i in 0..128 {
            let m = had[i].abs();
            if m > peak {
                peak = m;
                decoded = i;
            }
        }
        if had[decoded] > 0 {
            decoded |= 0x80;
        }
        decoded as u8
    }

    fn decode_one(b: &[u64; 10]) -> u8 {
        let mut sc = Scratch::ZERO;
        decode_block(&mut sc, b)
    }

    fn block_of(sym: u8) -> [u64; 10] {
        let mut words = [0u64; N1N2_WORDS];
        let mut syms = [0u8; N1];
        syms[0] = sym;
        encode(&mut words, &syms);
        let mut b = [0u64; 10];
        b.copy_from_slice(&words[..10]);
        b
    }

    #[test]
    fn literal_rm_encoding() {
        // RM.Encode as written: row i (as bytes) added when ByteToBit(m, 7 - i) = 1.
        let rows: [[u8; 16]; 8] = [
            [0xFF; 16],
            [
                0, 0, 0, 0, 0, 0, 0, 0, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF,
            ],
            [
                0, 0, 0, 0, 0xFF, 0xFF, 0xFF, 0xFF, 0, 0, 0, 0, 0xFF, 0xFF, 0xFF, 0xFF,
            ],
            [
                0, 0, 0xFF, 0xFF, 0, 0, 0xFF, 0xFF, 0, 0, 0xFF, 0xFF, 0, 0, 0xFF, 0xFF,
            ],
            [
                0, 0xFF, 0, 0xFF, 0, 0xFF, 0, 0xFF, 0, 0xFF, 0, 0xFF, 0, 0xFF, 0, 0xFF,
            ],
            [0x0F; 16],
            [0x33; 16],
            [0x55; 16],
        ];
        for m in 0..=255u8 {
            let mut cw = [0u8; 16];
            for i in 0..8 {
                if (m >> (7 - i)) & 1 == 1 {
                    for j in 0..16 {
                        cw[j] ^= rows[i][j];
                    }
                }
            }
            assert_eq!(rm_encode(m).to_le_bytes(), cw);
        }
    }

    #[test]
    fn every_symbol_decodes_and_ties_follow_the_literal_rule() {
        for s in 0..=255u8 {
            let b = block_of(s);
            assert_eq!(decode_one(&b), s);
            assert_eq!(literal_decode_block(&b), s);
        }
        let mut rng = Rng(21);
        let reps = if cfg!(debug_assertions) { 2000 } else { 50_000 };
        for k in 0..reps {
            let s = rng.next() as u8;
            let mut b = block_of(s);
            // up to 159 errors are always corrected (d = 320); around 160 ties appear;
            // more than that, anything.
            let errors = match k % 4 {
                0 => (rng.next() % 160) as usize,
                1 => 155 + (rng.next() % 12) as usize,
                2 => (rng.next() % 641) as usize,
                _ => 0,
            };
            let mut flipped = [false; 640];
            let mut e = 0;
            while e < errors {
                let p = (rng.next() % 640) as usize;
                if !flipped[p] {
                    flipped[p] = true;
                    b[p / 64] ^= 1 << (p % 64);
                    e += 1;
                }
            }
            if k % 4 == 3 {
                // arbitrary word, including all-zero and all-one patterns
                for w in b.iter_mut() {
                    *w = match rng.next() % 3 {
                        0 => 0,
                        1 => u64::MAX,
                        _ => rng.next(),
                    };
                }
            }
            let got = decode_one(&b);
            assert_eq!(got, literal_decode_block(&b));
            if errors < 160 && k % 4 != 3 {
                assert_eq!(got, s, "{errors} errors");
            }
        }
        // the all-zero word: every coefficient but the first is 0
        assert_eq!(decode_one(&[0; 10]), literal_decode_block(&[0; 10]));
    }
}
