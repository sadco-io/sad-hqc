//! Vectors of R = F2[X]/(X^n - 1) and their product (section 3.4).
//!
//! A vector is 901 little-endian 64-bit words: coefficient i is bit i mod 64 of word
//! i / 64, which is bit i mod 8 of byte i / 8 of the specification's byte form
//! (ComputeVectorFromSupport). Bits n.. of the last word are always zero.
//!
//! The product never looks at sparsity (section 3.4: "performed without taking account
//! the sparsity"): both operands are dense, multiplied by Karatsuba's method down to single
//! words, and single words by [`clmul`], a carry-less product made of ordinary integer
//! multiplications with "holes" (every fifth bit), so it needs no carry-less instruction
//! and has no branch, table or shift by a variable amount. It relies on integer
//! multiplication taking a time independent of its operands, which Apple cores guarantee
//! only with DIT set and recent Intel cores only with DOITM set; two multiply-free versions
//! were measured and were no better without DIT (docs/CONSTANT-TIME.md).

use crate::params::{LAST_WORD_MASK, N, VEC_BYTES, VEC_WORDS};
use alloc::boxed::Box;

/// A vector of R.
pub type Vect = [u64; VEC_WORDS];

/// Words of a product before reduction.
pub const PROD_WORDS: usize = 2 * VEC_WORDS;

/// Scratch words Karatsuba needs for `n`-word operands.
const fn scratch_words(n: usize) -> usize {
    if n <= 1 {
        0
    } else {
        let lo = n.div_ceil(2);
        4 * lo + scratch_words(lo)
    }
}

/// Scratch words for the product of two vectors.
pub const SCRATCH_WORDS: usize = scratch_words(VEC_WORDS);

/// A zeroed array on the heap, allocated in place (a zeroed allocation: the array is never
/// built on the stack and copied).
pub fn zeroed<T: Copy + Default, const L: usize>() -> Box<[T; L]> {
    let v: Box<[T]> = alloc::vec![T::default(); L].into_boxed_slice();
    match v.try_into() {
        Ok(b) => b,
        // The length is L by construction, so this cannot happen. It diverges like an
        // allocation failure rather than building a fallback array: that would put an
        // L-element frame on the stack in every build where the branch is not removed (the
        // validator found a 0x7160-byte frame in MulWork::new at opt-level z).
        Err(_) => alloc::alloc::handle_alloc_error(core::alloc::Layout::new::<[T; L]>()),
    }
}

/// Working memory of a product (secret: wiped by its owner), on the heap.
pub struct MulWork {
    pub prod: Box<[u64; PROD_WORDS]>,
    pub scratch: Box<[u64; SCRATCH_WORDS]>,
}

impl MulWork {
    pub fn new() -> MulWork {
        MulWork {
            prod: zeroed(),
            scratch: zeroed(),
        }
    }
}

impl Default for MulWork {
    fn default() -> Self {
        Self::new()
    }
}

const fn lane64(r: u32) -> u64 {
    let mut m = 0u64;
    let mut i = r;
    while i < 64 {
        m |= 1 << i;
        i += 5;
    }
    m
}

const fn lane128(r: u32) -> u128 {
    let mut m = 0u128;
    let mut i = r;
    while i < 128 {
        m |= 1 << i;
        i += 5;
    }
    m
}

const L64: [u64; 5] = [lane64(0), lane64(1), lane64(2), lane64(3), lane64(4)];
const L128: [u128; 5] = [lane128(0), lane128(1), lane128(2), lane128(3), lane128(4)];

/// Carry-less product of two 64-bit words, as (low word, high word).
///
/// Each operand is split into five sparse parts (bits i, i+5, i+10, ...). The integer
/// product of two parts has, at each position that can receive a term, the number of
/// terms there: at most 13 (64/5 rounded up), below 2^5, so it fits in the 5 bits before
/// the next such position and no carry reaches it. Its lowest bit is then the parity, the
/// carry-less product's bit. 25 integer products of 64 x 64 -> 128 bits.
#[inline(always)]
pub fn clmul(a: u64, b: u64) -> (u64, u64) {
    let a0 = (a & L64[0]) as u128;
    let a1 = (a & L64[1]) as u128;
    let a2 = (a & L64[2]) as u128;
    let a3 = (a & L64[3]) as u128;
    let a4 = (a & L64[4]) as u128;
    let b0 = (b & L64[0]) as u128;
    let b1 = (b & L64[1]) as u128;
    let b2 = (b & L64[2]) as u128;
    let b3 = (b & L64[3]) as u128;
    let b4 = (b & L64[4]) as u128;
    let z0 = (a0 * b0) ^ (a1 * b4) ^ (a2 * b3) ^ (a3 * b2) ^ (a4 * b1);
    let z1 = (a0 * b1) ^ (a1 * b0) ^ (a2 * b4) ^ (a3 * b3) ^ (a4 * b2);
    let z2 = (a0 * b2) ^ (a1 * b1) ^ (a2 * b0) ^ (a3 * b4) ^ (a4 * b3);
    let z3 = (a0 * b3) ^ (a1 * b2) ^ (a2 * b1) ^ (a3 * b0) ^ (a4 * b4);
    let z4 = (a0 * b4) ^ (a1 * b3) ^ (a2 * b2) ^ (a3 * b1) ^ (a4 * b0);
    let r = (z0 & L128[0]) | (z1 & L128[1]) | (z2 & L128[2]) | (z3 & L128[3]) | (z4 & L128[4]);
    (r as u64, (r >> 64) as u64)
}

/// r = a * b in F2[X] (no reduction). `a` and `b` have the same length m; `r` has 2m
/// words; `scratch` has at least `scratch_words(m)`. Lengths are public; every word of
/// both operands is used the same way whatever its value.
fn karatsuba(r: &mut [u64], a: &[u64], b: &[u64], scratch: &mut [u64]) {
    let m = a.len();
    if m == 1 {
        if let (Some(&x), Some(&y), [r0, r1, ..]) = (a.first(), b.first(), r) {
            let (lo, hi) = clmul(x, y);
            *r0 = lo;
            *r1 = hi;
        }
        return;
    }
    if m == 2 {
        if let ([a0, a1], [b0, b1], [r0, r1, r2, r3, ..]) = (a, b, r) {
            let (l0, l1) = clmul(*a0, *b0);
            let (h0, h1) = clmul(*a1, *b1);
            let (m0, m1) = clmul(a0 ^ a1, b0 ^ b1);
            let mid0 = m0 ^ l0 ^ h0;
            let mid1 = m1 ^ l1 ^ h1;
            *r0 = l0;
            *r1 = l1 ^ mid0;
            *r2 = h0 ^ mid1;
            *r3 = h1;
        }
        return;
    }
    let lo = m.div_ceil(2);
    let (a0, a1) = a.split_at(lo);
    let (b0, b1) = b.split_at(lo);
    {
        let (r0, r1) = r.split_at_mut(2 * lo);
        karatsuba(r0, a0, b0, scratch);
        karatsuba(r1, a1, b1, scratch);
    }
    let (sa, rest) = scratch.split_at_mut(lo);
    let (sb, rest) = rest.split_at_mut(lo);
    let (mid, rest) = rest.split_at_mut(2 * lo);
    sa.copy_from_slice(a0);
    sb.copy_from_slice(b0);
    for (s, x) in sa.iter_mut().zip(a1) {
        *s ^= x;
    }
    for (s, x) in sb.iter_mut().zip(b1) {
        *s ^= x;
    }
    karatsuba(mid, sa, sb, rest);
    // mid = (a0 + a1)(b0 + b1) - a0 b0 - a1 b1, added at word lo.
    let (r_lo, r_hi) = r.split_at(2 * lo);
    for (x, y) in mid.iter_mut().zip(r_lo) {
        *x ^= y;
    }
    for (x, y) in mid.iter_mut().zip(r_hi) {
        *x ^= y;
    }
    if let Some(dst) = r.get_mut(lo..) {
        for (x, y) in dst.iter_mut().zip(mid.iter()) {
            *x ^= y;
        }
    }
}

/// out = a * b in R. Both inputs must have no bit set at or above n.
pub fn mul(out: &mut Vect, a: &Vect, b: &Vect, work: &mut MulWork) {
    karatsuba(&mut work.prod[..], a, b, &mut work.scratch[..]);
    // X^n = 1: the coefficient at n + i is added to the one at i. n = 64 * 900 + 37.
    let shift = N % 64;
    let base = N / 64;
    let (low, high) = work.prod.split_at(base);
    for (i, o) in out.iter_mut().enumerate() {
        let w0 = high.get(i).copied().unwrap_or(0);
        let w1 = high.get(i + 1).copied().unwrap_or(0);
        let wrapped = (w0 >> shift) | (w1 << (64 - shift));
        let own = low.get(i).copied().unwrap_or(0);
        *o = own ^ wrapped;
    }
    // Word 900 of the low part also held coefficients n.. (taken into `wrapped` above).
    if let (Some(o), Some(w0), Some(w1), Some(w2)) = (
        out.last_mut(),
        work.prod.get(base),
        work.prod.get(2 * base),
        work.prod.get(2 * base + 1),
    ) {
        *o = (w0 & LAST_WORD_MASK) ^ ((w1 >> shift) | (w2 << (64 - shift)));
        *o &= LAST_WORD_MASK;
    }
}

/// Bytes (the specification's form, ceil(n/8) of them, little-endian) to a vector. Bits at
/// or above n are dropped.
pub fn from_bytes(out: &mut Vect, bytes: &[u8; VEC_BYTES]) {
    let (words, rest) = bytes.as_chunks::<8>();
    for (o, w) in out.iter_mut().zip(words) {
        *o = u64::from_le_bytes(*w);
    }
    let mut last = [0u8; 8];
    for (l, b) in last.iter_mut().zip(rest) {
        *l = *b;
    }
    if let Some(o) = out.last_mut() {
        *o = u64::from_le_bytes(last) & LAST_WORD_MASK;
    }
}

/// A vector to its ceil(n/8) bytes.
pub fn to_bytes(out: &mut [u8; VEC_BYTES], v: &Vect) {
    let (words, rest) = out.as_chunks_mut::<8>();
    for (o, w) in words.iter_mut().zip(v.iter()) {
        *o = w.to_le_bytes();
    }
    if let Some(last) = v.last() {
        for (o, b) in rest.iter_mut().zip(last.to_le_bytes()) {
            *o = b;
        }
    }
}

/// Words to bytes, little-endian, as many as both hold.
pub fn words_to_bytes(out: &mut [u8], v: &[u64]) {
    let (chunks, _) = out.as_chunks_mut::<8>();
    for (o, w) in chunks.iter_mut().zip(v.iter()) {
        *o = w.to_le_bytes();
    }
}

#[cfg(test)]
// The literal versions transcribe the specification's indexed loops on purpose.
#[allow(clippy::needless_range_loop)]
pub(crate) mod tests {
    use super::*;

    pub fn naive_clmul(a: u64, b: u64) -> u128 {
        let mut r = 0u128;
        for i in 0..64 {
            if (b >> i) & 1 == 1 {
                r ^= (a as u128) << i;
            }
        }
        r
    }

    /// Product in R, one coefficient of `b` at a time (the definition of section 2.1).
    pub fn naive_mul(a: &Vect, b: &Vect) -> Vect {
        let mut out = [0u64; VEC_WORDS];
        // rotate a by j: (a * X^j) mod X^n - 1
        let mut rot = *a;
        for j in 0..N {
            if (b[j / 64] >> (j % 64)) & 1 == 1 {
                for (o, r) in out.iter_mut().zip(rot.iter()) {
                    *o ^= r;
                }
            }
            // rot = rot * X
            let top = (rot[VEC_WORDS - 1] >> (N % 64 - 1)) & 1;
            let mut carry = 0;
            for w in rot.iter_mut() {
                let nc = *w >> 63;
                *w = (*w << 1) | carry;
                carry = nc;
            }
            rot[VEC_WORDS - 1] &= LAST_WORD_MASK;
            rot[0] |= top;
        }
        out
    }

    pub struct Rng(pub u64);
    impl Rng {
        pub fn next(&mut self) -> u64 {
            // splitmix64
            self.0 = self.0.wrapping_add(0x9E37_79B9_7F4A_7C15);
            let mut z = self.0;
            z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
            z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
            z ^ (z >> 31)
        }
    }

    fn schoolbook(a: &[u64], b: &[u64]) -> Vec<u64> {
        let mut r = vec![0u64; a.len() + b.len()];
        for (i, &x) in a.iter().enumerate() {
            for (j, &y) in b.iter().enumerate() {
                let p = naive_clmul(x, y);
                r[i + j] ^= p as u64;
                r[i + j + 1] ^= (p >> 64) as u64;
            }
        }
        r
    }

    #[test]
    fn clmul_is_the_carry_less_product() {
        let mut rng = Rng(1);
        let special = [
            0u64,
            1,
            u64::MAX,
            1 << 63,
            0x8000_0000_0000_0001,
            L64[0],
            L64[4],
        ];
        for &a in &special {
            for &b in &special {
                let (lo, hi) = clmul(a, b);
                assert_eq!(((hi as u128) << 64) | lo as u128, naive_clmul(a, b));
            }
        }
        for _ in 0..20_000 {
            let (a, b) = (rng.next(), rng.next());
            let (lo, hi) = clmul(a, b);
            assert_eq!(((hi as u128) << 64) | lo as u128, naive_clmul(a, b));
        }
    }

    #[test]
    fn karatsuba_every_small_length() {
        let mut rng = Rng(2);
        for m in 1..=40usize {
            for _ in 0..5 {
                let a: Vec<u64> = (0..m).map(|_| rng.next()).collect();
                let b: Vec<u64> = (0..m).map(|_| rng.next()).collect();
                let mut r = vec![0u64; 2 * m];
                let mut s = vec![0u64; scratch_words(m)];
                karatsuba(&mut r, &a, &b, &mut s);
                assert_eq!(r, schoolbook(&a, &b), "m = {m}");
            }
        }
    }

    pub fn random_vect(rng: &mut Rng) -> Vect {
        let mut v = [0u64; VEC_WORDS];
        for w in v.iter_mut() {
            *w = rng.next();
        }
        v[VEC_WORDS - 1] &= LAST_WORD_MASK;
        v
    }

    #[test]
    fn product_in_r_against_the_definition() {
        let mut rng = Rng(3);
        let mut work = MulWork::new();
        let count = if cfg!(debug_assertions) { 1 } else { 3 };
        for k in 0..count {
            let a = random_vect(&mut rng);
            let mut b = random_vect(&mut rng);
            if k == 1 {
                // all coefficients set: exercises every wrap-around
                b = [u64::MAX; VEC_WORDS];
                b[VEC_WORDS - 1] = LAST_WORD_MASK;
            }
            let mut out = [0u64; VEC_WORDS];
            mul(&mut out, &a, &b, &mut work);
            assert_eq!(out, naive_mul(&a, &b));
        }
        // X^(n-1) * X^(n-1) = X^(n-2), and X * X^(n-1) = 1.
        let mut a = [0u64; VEC_WORDS];
        a[VEC_WORDS - 1] = 1 << (LAST_WORD_MASK.count_ones() - 1);
        let mut out = [0u64; VEC_WORDS];
        mul(&mut out, &a, &a, &mut work);
        let mut want = [0u64; VEC_WORDS];
        want[(N - 2) / 64] = 1 << ((N - 2) % 64);
        assert_eq!(out, want);
        let mut x = [0u64; VEC_WORDS];
        x[0] = 2;
        mul(&mut out, &x, &a, &mut work);
        let mut one = [0u64; VEC_WORDS];
        one[0] = 1;
        assert_eq!(out, one);
    }

    #[test]
    fn bytes_round_trip() {
        let mut rng = Rng(4);
        let v = random_vect(&mut rng);
        let mut b = [0u8; VEC_BYTES];
        to_bytes(&mut b, &v);
        assert_eq!(b[VEC_BYTES - 1] & 0xE0, 0);
        let mut w = [0u64; VEC_WORDS];
        from_bytes(&mut w, &b);
        assert_eq!(v, w);
        b[VEC_BYTES - 1] |= 0xE0;
        from_bytes(&mut w, &b);
        assert_eq!(v, w);
    }
}
