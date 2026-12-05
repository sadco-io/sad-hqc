//! Constant-time helpers: every mask derived from secret data is made here, and only here,
//! and always leaves through [`Barrier`].
//!
//! A mask is all ones (true) or all zeros (false). The comparisons below build one by
//! arithmetic (subtraction, OR-folds, sign bits), but the compiler still recognises most such
//! formulas as comparisons and, knowing the result is 0 or all ones, may turn "AND with the
//! mask" into a select and a select into a branch: it did, to Berlekamp's barrel shifter on
//! AArch64 (docs/HISTORY.md, round 1) and to SampleSupport2's duplicate rule
//! and ComputeVectorFromSupport's word test on x86-64 (X-1 and X-2,
//! docs/HISTORY.md). So no raw mask is handed out: every comparison is a method of [`Barrier`], whose
//! result has been through `core::hint::black_box` and is therefore opaque to the optimiser.
//!
//! Every mask is made by [`Barrier::sign_u32`] (or `sign_u64`): the value whose sign is
//! wanted is hidden, its sign spread by an arithmetic shift, and the result hidden again, so
//! no comparison the optimiser could recognise exists on either side of the shift. Callers
//! compute only arithmetic (x | -x, a - b, x << k) before calling the barrier, never a 0/1
//! comparison result.
//!
//! **Why the barrier XORs a changing pad in.** `black_box` stores its argument to memory and
//! reads it back. On the Apple M5 with PSTATE.DIT clear, a load whose value repeats is
//! measurably faster than one whose value changes (docs/DIT.md: a chain
//! of store/load round trips takes 3.1 µs per 2,000 steps when the value is always the same
//! and 3.5 µs when it varies; nothing of the sort when the chain stays in registers, or with
//! DIT set). A mask that is always 0 in one case and varies in another would then make the
//! barrier itself a timing channel. The barrier stores `mask ^ pad` instead, with a pad that
//! changes at every use (a public xorshift sequence), and removes the pad after the load: the
//! values that go through memory change at every use whatever the masks are. With a fixed
//! public seed the pad sequence is the same in every call; the measurements showed that this
//! suffices (no difference at 2 x 10^4 measurements), and where a mask is used once per call,
//! the seed is taken from public input so that it changes from call to call.
//!
//! `black_box` is a hint, not a guarantee: `tools/asm-check.py` checks the compiled code of
//! both architectures at every optimisation level against `tools/asm-allow.txt`, and must be
//! run again after every compiler update.

use core::hint::black_box;

/// The only way out for a mask made from secret data (see the module notes).
pub struct Barrier {
    pad: u64,
}

impl Barrier {
    /// A barrier whose pad sequence starts from `seed` (public; zero is replaced).
    #[inline(always)]
    pub const fn new(seed: u64) -> Barrier {
        Barrier {
            pad: if seed == 0 {
                0x9E37_79B9_7F4A_7C15
            } else {
                seed
            },
        }
    }

    #[inline(always)]
    fn next(&mut self) -> u64 {
        let mut x = self.pad;
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        self.pad = x;
        x
    }

    /// The value, hidden from the optimiser; what goes through memory is `v ^ pad`.
    #[inline(always)]
    pub fn hide64(&mut self, v: u64) -> u64 {
        let p = self.next();
        black_box(v ^ p) ^ p
    }

    #[inline(always)]
    pub fn hide32(&mut self, v: u32) -> u32 {
        self.hide64(v as u64) as u32
    }

    /// The sign bit of `v` spread to all 32 bits. The input is hidden before the shift and the
    /// result after it: the optimiser sees neither the comparison the caller computed (it
    /// turned `((x | -x) >> 31) - 1` into a select on `x == 0`, and the x86-64 back end that
    /// select into a branch: X-3, docs/HISTORY.md) nor that the result is 0 or
    /// all ones. The shift in between is an arithmetic shift, which compilers keep as one
    /// instruction (it is their own canonical form of "sign as a mask").
    #[inline(always)]
    pub fn sign_u32(&mut self, v: u32) -> u32 {
        let t = self.hide32(v);
        self.hide32(((t as i32) >> 31) as u32)
    }

    /// The sign bit of `v` spread to all 64 bits (as [`Barrier::sign_u32`]).
    #[inline(always)]
    pub fn sign_u64(&mut self, v: u64) -> u64 {
        let t = self.hide64(v);
        self.hide64(((t as i64) >> 63) as u64)
    }

    /// All ones if `x == 0`, else zero. (x | -x has its top bit set exactly when x != 0.)
    #[inline(always)]
    pub fn is_zero_u64(&mut self, x: u64) -> u64 {
        !self.sign_u64(x | x.wrapping_neg())
    }

    /// All ones if `x == 0`, else zero.
    #[inline(always)]
    pub fn is_zero_u32(&mut self, x: u32) -> u32 {
        !self.sign_u32(x | x.wrapping_neg())
    }

    /// All ones if `x != 0`, else zero.
    #[inline(always)]
    pub fn nonzero_u32(&mut self, x: u32) -> u32 {
        self.sign_u32(x | x.wrapping_neg())
    }

    /// All ones if `a < b`, else zero. Both must be below 2^31.
    #[inline(always)]
    pub fn lt_u32(&mut self, a: u32, b: u32) -> u32 {
        self.sign_u32(a.wrapping_sub(b))
    }

    /// All ones if `a > b`, else zero, for signed values whose difference fits in an i32.
    #[inline(always)]
    pub fn gt_i32(&mut self, a: i32, b: i32) -> u32 {
        // b - a < 0 exactly when a > b
        self.sign_u32(b.wrapping_sub(a) as u32)
    }

    /// All ones if bit `k` (below 32) of `x` is set, else zero: bit k moved to the sign.
    #[inline(always)]
    pub fn bit_u32(&mut self, x: u32, k: u32) -> u32 {
        self.sign_u32(x << (31 - k))
    }

    /// The smaller of two signed values whose difference fits in an i32.
    #[inline(always)]
    pub fn min_i32(&mut self, a: i32, b: i32) -> i32 {
        let m = self.gt_i32(a, b);
        select_i32(m, b, a)
    }

    /// The larger of two signed values whose difference fits in an i32.
    #[inline(always)]
    pub fn max_i32(&mut self, a: i32, b: i32) -> i32 {
        let m = self.gt_i32(a, b);
        select_i32(m, a, b)
    }
}

/// A 32-bit mask from [`Barrier`] as a 64-bit mask (sign extension: one instruction; ORing
/// a shifted copy in would be compiled as a multiplication).
#[inline(always)]
pub fn widen(m: u32) -> u64 {
    (m as i32) as i64 as u64
}

/// `a` where the mask is set, `b` elsewhere. The mask must come from a [`Barrier`] (or be
/// public).
#[inline(always)]
pub fn select_u32(mask: u32, a: u32, b: u32) -> u32 {
    b ^ (mask & (a ^ b))
}

/// `a` where the mask is set, `b` elsewhere.
#[inline(always)]
pub fn select_u64(mask: u64, a: u64, b: u64) -> u64 {
    b ^ (mask & (a ^ b))
}

/// `a` where the mask is set, `b` elsewhere.
#[inline(always)]
pub fn select_i32(mask: u32, a: i32, b: i32) -> i32 {
    b ^ ((mask as i32) & (a ^ b))
}

/// `a` where the mask is set, `b` elsewhere.
#[inline(always)]
pub fn select_u8(mask: u8, a: u8, b: u8) -> u8 {
    b ^ (mask & (a ^ b))
}

/// All ones if the two byte strings are equal, else zero; reads every byte of both
/// (lengths are public; unequal lengths give zero).
pub fn eq_bytes(bar: &mut Barrier, a: &[u8], b: &[u8]) -> u64 {
    let mut diff = (a.len() ^ b.len()) as u64;
    let (aw, ar) = a.as_chunks::<8>();
    let (bw, br) = b.as_chunks::<8>();
    for (x, y) in aw.iter().zip(bw) {
        diff |= u64::from_le_bytes(*x) ^ u64::from_le_bytes(*y);
    }
    for (x, y) in ar.iter().zip(br) {
        diff |= u64::from(x ^ y);
    }
    bar.is_zero_u64(diff)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn masks() {
        let mut bar = Barrier::new(1);
        let vals = [0u32, 1, 2, 3, 57_636, 57_637, (1 << 31) - 1];
        for &a in &vals {
            for &b in &vals {
                assert_eq!(bar.lt_u32(a, b), if a < b { u32::MAX } else { 0 });
                assert_eq!(bar.nonzero_u32(a), if a != 0 { u32::MAX } else { 0 });
                assert_eq!(select_u32(u32::MAX, a, b), a);
                assert_eq!(select_u32(0, a, b), b);
                assert_eq!(select_u64(u64::MAX, a as u64, b as u64), a as u64);
                assert_eq!(select_u64(0, a as u64, b as u64), b as u64);
            }
            for k in 0..32 {
                assert_eq!(
                    bar.bit_u32(a, k),
                    if (a >> k) & 1 == 1 { u32::MAX } else { 0 }
                );
            }
        }
        for a in -300i32..300 {
            for b in -300i32..300 {
                assert_eq!(bar.gt_i32(a, b), if a > b { u32::MAX } else { 0 });
                assert_eq!(bar.min_i32(a, b), a.min(b));
                assert_eq!(bar.max_i32(a, b), a.max(b));
            }
        }
        assert_eq!(bar.is_zero_u64(0), u64::MAX);
        assert_eq!(bar.is_zero_u64(1 << 63), 0);
        assert_eq!(eq_bytes(&mut bar, &[1, 2, 3], &[1, 2, 3]), u64::MAX);
        assert_eq!(eq_bytes(&mut bar, &[1, 2, 3], &[1, 2, 4]), 0);
        assert_eq!(eq_bytes(&mut bar, &[1, 2, 3], &[1, 2]), 0);
        let a = [7u8; 37];
        let mut b = a;
        assert_eq!(eq_bytes(&mut bar, &a, &b), u64::MAX);
        for i in 0..37 {
            b[i] ^= 0x10;
            assert_eq!(eq_bytes(&mut bar, &a, &b), 0);
            b[i] ^= 0x10;
        }
        // the hidden value is the value, for every pad
        for s in [0u64, 1, u64::MAX, 0x1234_5678_9ABC_DEF0] {
            let mut bar = Barrier::new(s);
            for v in [0u64, 1, u64::MAX, 0x8000_0000_0000_0000] {
                assert_eq!(bar.hide64(v), v);
            }
        }
    }
}
