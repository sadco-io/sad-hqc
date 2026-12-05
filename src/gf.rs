//! F_(2^8) = F2[X]/(X^8 + X^4 + X^3 + X + 1), alpha = 0x03 (section 2.1, Table 2).
//!
//! Arithmetic on secret elements uses AND, XOR, shifts by constants and subtraction only:
//! no multiply instruction, no table, no branch, and no mask made from a single secret bit
//! (which the compiler could turn into a select). Elements are processed eight at a time,
//! one per byte of a 64-bit word ([`mul8`]): the masks there are made for all eight lanes at
//! once by a subtraction, which no compiler reads as a condition. A single product is
//! [`mul8`] on one lane. Inversion is a fixed chain of 13 multiplications (a^254). Only
//! public values (powers of alpha, the generator polynomial) are kept in tables, read at
//! public positions.

/// p(X) = X^8 + X^4 + X^3 + X + 1.
pub const MODULUS: u32 = 0x11B;
/// The primitive element alpha.
pub const ALPHA: u8 = 0x03;

/// The lowest bit of every byte.
pub const LANE_LO: u64 = 0x0101_0101_0101_0101;
/// The highest bit of every byte.
pub const LANE_HI: u64 = 0x8080_8080_8080_8080;

/// x (x) X in every byte lane: shift left, then add p(X) - X^8 = 0x1B where bit 7 was set.
#[inline(always)]
fn xtime8(v: u64) -> u64 {
    // p(X) - X^8 = 0x1B in every lane whose top bit was set, by a lane mask (writing it as
    // h ^ h << 1 ^ h << 3 ^ h << 4 lets the compiler turn it into a multiplication by 27)
    ((v & !LANE_HI) << 1) ^ (spread8((v >> 7) & LANE_LO) & 0x1B1B_1B1B_1B1B_1B1B)
}

/// 0xFF in every byte lane whose value is 1, 0 where it is 0 (lanes must be 0 or 1): an OR,
/// a subtraction and two XORs, no borrow crossing a lane.
#[inline(always)]
pub fn spread8(h: u64) -> u64 {
    // lane 0x81 - 1 = 0x80, lane 0x80 - 1 = 0x7F: no borrow leaves a lane. Not (h << 8) - h,
    // which the compiler turns into a multiplication by 255.
    !(((h | LANE_HI).wrapping_sub(LANE_LO)) ^ LANE_HI)
}

/// Eight products a_i (x) b_i, lane by lane (byte i of each word).
#[inline(always)]
pub fn mul8(a: u64, b: u64) -> u64 {
    let mut acc = 0u64;
    let mut p = a;
    let mut i = 0;
    while i < 8 {
        acc ^= p & spread8((b >> i) & LANE_LO);
        p = xtime8(p);
        i += 1;
    }
    acc
}

/// The byte in every lane.
#[inline(always)]
pub fn broadcast(x: u8) -> u64 {
    // Shifted copies ORed together are a multiplication by 0x0101..01 to the compiler,
    // which emits a multiply instruction for it; the shift amount, hidden from the
    // optimiser (it is the public constant 8), keeps them shifts.
    let s = core::hint::black_box(8u32);
    let mut v = x as u64;
    v |= v << s;
    v |= v << (2 * s);
    v |= v << (4 * s);
    v
}

/// The sum (XOR) of the eight lanes.
#[inline(always)]
pub fn fold8(mut v: u64) -> u8 {
    v ^= v >> 32;
    v ^= v >> 16;
    v ^= v >> 8;
    v as u8
}

/// a (x) b.
#[inline(always)]
pub fn mul(a: u8, b: u8) -> u8 {
    mul8(a as u64, b as u64) as u8
}

/// a^-1 (0 for 0), as a^254.
#[inline]
pub fn inv(a: u8) -> u8 {
    let a2 = mul(a, a);
    let a3 = mul(a2, a);
    let a6 = mul(a3, a3);
    let a7 = mul(a6, a);
    let a14 = mul(a7, a7);
    let a15 = mul(a14, a);
    let a30 = mul(a15, a15);
    let a31 = mul(a30, a);
    let a62 = mul(a31, a31);
    let a63 = mul(a62, a);
    let a126 = mul(a63, a63);
    let a127 = mul(a126, a);
    mul(a127, a127)
}

// The table below multiplies by 3 as x * 2 + x.
const _: () = assert!(ALPHA == 3);

/// alpha^i for i in 0..255 (public).
pub const ALPHA_POW: [u8; 255] = {
    let mut t = [0u8; 255];
    let mut x: u32 = 1;
    let mut i = 0;
    while i < 255 {
        t[i] = x as u8;
        // x * 3 = x * 2 + x
        let mut d = x << 1;
        if d & 0x100 != 0 {
            d ^= MODULUS;
        }
        x = d ^ x;
        i += 1;
    }
    t
};

/// alpha^e for any e (public exponent).
#[inline(always)]
pub const fn alpha_pow(e: usize) -> u8 {
    ALPHA_POW[e % 255]
}

#[cfg(test)]
// The literal versions transcribe the specification's indexed loops on purpose.
#[allow(clippy::needless_range_loop)]
mod tests {
    use super::*;

    fn slow_mul(mut a: u8, mut b: u8) -> u8 {
        let mut r = 0u8;
        while b != 0 {
            if b & 1 == 1 {
                r ^= a;
            }
            let hi = a & 0x80;
            a <<= 1;
            if hi != 0 {
                a ^= 0x1B;
            }
            b >>= 1;
        }
        r
    }

    #[test]
    fn multiplication_and_inverse_exhaustive() {
        for a in 0..=255u8 {
            for b in 0..=255u8 {
                assert_eq!(mul(a, b), slow_mul(a, b));
            }
            if a != 0 {
                assert_eq!(mul(a, inv(a)), 1);
            }
        }
        assert_eq!(inv(0), 0);
    }

    #[test]
    fn lanes_are_independent() {
        let mut x = 0x0123_4567_89AB_CDEFu64;
        for _ in 0..2000 {
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            let y = x.rotate_left(29) ^ 0x5A5A_5A5A_A5A5_A5A5;
            let p = mul8(x, y);
            for l in 0..8 {
                let (a, b) = ((x >> (8 * l)) as u8, (y >> (8 * l)) as u8);
                assert_eq!((p >> (8 * l)) as u8, slow_mul(a, b));
            }
            assert_eq!(fold8(x), x.to_le_bytes().iter().fold(0, |a, b| a ^ b));
        }
        assert_eq!(broadcast(0xA7), 0xA7A7_A7A7_A7A7_A7A7);
    }

    #[test]
    fn alpha_is_primitive() {
        let mut seen = [false; 256];
        for &x in ALPHA_POW.iter() {
            assert!(!seen[x as usize]);
            seen[x as usize] = true;
        }
        assert!(!seen[0]);
        assert_eq!(mul(ALPHA_POW[254], ALPHA), 1);
        assert_eq!(ALPHA_POW[1], ALPHA);
    }
}
