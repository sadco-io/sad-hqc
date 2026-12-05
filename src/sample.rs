//! Vector sampling (section 3.3): SampleVect, SampleFixedWeightVect$ (SampleSupport1, key
//! generation: x and y) and SampleFixedWeightVect (SampleSupport2, encryption: r2, e, r1),
//! and ComputeVectorFromSupport.
//!
//! None of these indexes memory by a sampled position, branches on one, or multiplies one;
//! every mask made from a sampled value leaves through [`Barrier`]:
//!
//! * ComputeVectorFromSupport visits every word of the vector for every position and ORs
//!   in the position's bit under an equality mask (omega x 901 masks per vector). The
//!   position's bit within its word is built by six shifts by constants, each kept or not
//!   by a mask: no shift by a secret amount.
//! * SampleSupport2 (fixed reads, 4 omega bytes): i + floor(r (n - i) / 2^32) with the
//!   product made by shifts and additions over the bits of the public n - i (no multiply
//!   instruction on the secret r); the duplicate rule (support[i] <- i when it equals a later
//!   entry) as an OR over all later entries and one masked select per entry.
//! * SampleSupport1 (rejection sampling): the specification reads 3-byte candidates one at
//!   a time until omega distinct valid positions are found, for y and then x from the same
//!   stream. Here a fixed number of candidates ([`KEYGEN_CANDIDATES`] = 330) is read at
//!   once and every candidate goes through the same masked steps: valid (below the
//!   threshold), reduced mod n by nine masked subtractions (no multiply, no division),
//!   compared with every slot of both vectors, and appended to the vector being filled by
//!   shifting all its slots down one place under the "take" mask (the slots start as a
//!   value no position can have, so no slot needs a secret "is it filled" mask). This
//!   consumes the stream exactly as the specification does: y takes candidates until it is
//!   full, x continues from the next one, and the candidates beyond the last one x needs are
//!   unused (the stream is not used afterwards). Only if 330 candidates were not enough (at
//!   least 67 rejected or duplicates: probability 2^-341.71, docs/CONSTANT-TIME.md) does the loop read
//!   further candidates, 32 at a time: that loop's number of rounds is the one thing here
//!   that depends on the secret stream.

use crate::ct::{select_u32, widen, Barrier};
use crate::hash::Xof;
use crate::params::{LAST_BYTE_MASK, N, OMEGA, REJECTION_THRESHOLD, VEC_BYTES};
use crate::poly::{from_bytes, Vect};
use zeroize::Zeroize;

/// Candidates read at once by the key-generation sampler.
pub const KEYGEN_CANDIDATES: usize = 330;
/// Candidates read per further round, in the (improbable) case 330 were not enough.
const MORE_CANDIDATES: usize = 32;
/// The content of a slot no candidate has filled: not a position.
const EMPTY: u32 = u32::MAX;

/// SampleVect: ceil(n/8) bytes of the stream, the bits above n cleared (h, public).
pub fn sample_vect(xof: &mut Xof, out: &mut Vect) {
    let mut bytes = crate::poly::zeroed::<u8, VEC_BYTES>();
    xof.read(&mut bytes[..]);
    if let Some(last) = bytes.last_mut() {
        *last &= LAST_BYTE_MASK;
    }
    from_bytes(out, &bytes);
}

/// c mod n for c < 2^24 (in fact c < 512 n): nine subtractions of n 2^k, k = 8 down to 0,
/// each kept when it does not go below zero (a sign mask through the barrier). No multiply,
/// no division; exact for every c < 2^24 (checked exhaustively in the tests).
#[inline(always)]
pub fn reduce_mod_n(c: u32, bar: &mut Barrier) -> u32 {
    let mut c = c;
    let mut k = 9;
    while k > 0 {
        k -= 1;
        let t = c.wrapping_sub((N as u32) << k);
        // t's top bit is set exactly when c < n 2^k (both below 2^31)
        let below = bar.sign_u32(t);
        c = select_u32(below, c, t);
    }
    c
}

/// floor(r m / 2^32) for a secret r and a public m < 2^16, by shifts and additions over the
/// bits of m (public): no multiply instruction on r.
#[inline(always)]
fn scale(r: u32, m: u32) -> u32 {
    let r = r as u64;
    let mut acc = 0u64;
    let mut k = 0;
    while k < 16 {
        acc = acc.wrapping_add((r << k) & (((m >> k) & 1) as u64).wrapping_neg());
        k += 1;
    }
    (acc >> 32) as u32
}

/// The supports of y and x (SampleFixedWeightVect$ twice on one stream, y first).
pub struct KeygenSupports {
    pub y: [u32; OMEGA],
    pub x: [u32; OMEGA],
    count_y: u32,
    count_x: u32,
    bar: Barrier,
}

impl KeygenSupports {
    pub const ZERO: KeygenSupports = KeygenSupports {
        y: [EMPTY; OMEGA],
        x: [EMPTY; OMEGA],
        count_y: 0,
        count_x: 0,
        bar: Barrier::new(0xA54F_F53A_5F1D_36F1),
    };

    /// One candidate (3 bytes, little-endian) through SampleSupport1's steps, by masks.
    #[inline(always)]
    fn candidate(&mut self, bytes: &[u8; 3]) {
        let bar = &mut self.bar;
        let c = u32::from(bytes[0]) | (u32::from(bytes[1]) << 8) | (u32::from(bytes[2]) << 16);
        let valid = bar.lt_u32(c, REJECTION_THRESHOLD);
        let pos = reduce_mod_n(c, bar);
        let filling_y = bar.lt_u32(self.count_y, OMEGA as u32);
        let filling_x = !filling_y & bar.lt_u32(self.count_x, OMEGA as u32);
        // is pos in y, in x: the top bit of d | -d is set exactly when d != 0, so the AND
        // over every slot keeps it set exactly when no slot equals pos (empty slots never
        // match). Only AND, OR and negation: no comparison result to branch on.
        let mut all_y = u32::MAX;
        let mut all_x = u32::MAX;
        for (&sy, &sx) in self.y.iter().zip(self.x.iter()) {
            let dy = sy ^ pos;
            let dx = sx ^ pos;
            all_y &= dy | dy.wrapping_neg();
            all_x &= dx | dx.wrapping_neg();
        }
        let dup_y = !bar.sign_u32(all_y);
        let dup_x = !bar.sign_u32(all_x);
        let take_y = valid & filling_y & !dup_y;
        let take_x = valid & filling_x & !dup_x;
        // append: every slot takes the next one's value, the last takes pos
        for v in [(&mut self.y, take_y), (&mut self.x, take_x)] {
            let (slots, take) = v;
            for j in 0..OMEGA - 1 {
                slots[j] = select_u32(take, slots[j + 1], slots[j]);
            }
            slots[OMEGA - 1] = select_u32(take, pos, slots[OMEGA - 1]);
        }
        self.count_y = self.count_y.wrapping_add(take_y & 1);
        self.count_x = self.count_x.wrapping_add(take_x & 1);
    }

    /// Samples y then x from the stream.
    #[inline(never)]
    pub fn sample(&mut self, xof: &mut Xof) {
        *self = KeygenSupports::ZERO;
        let mut buf = [0u8; 3 * KEYGEN_CANDIDATES];
        xof.read(&mut buf);
        let (cands, _) = buf.as_chunks::<3>();
        for c in cands {
            self.candidate(c);
        }
        buf.zeroize();
        // Probability 2^-341.71 (docs/CONSTANT-TIME.md).
        while self.count_x < OMEGA as u32 {
            let mut more = [0u8; 3 * MORE_CANDIDATES];
            xof.read(&mut more);
            let (cands, _) = more.as_chunks::<3>();
            for c in cands {
                self.candidate(c);
            }
            more.zeroize();
        }
    }
}

impl Zeroize for KeygenSupports {
    fn zeroize(&mut self) {
        self.y.zeroize();
        self.x.zeroize();
        self.count_x.zeroize();
        self.count_y.zeroize();
    }
}

/// SampleSupport2 of weight W: the support, positions distinct.
#[inline(never)]
pub fn sample_support2<const W: usize>(xof: &mut Xof, support: &mut [u32; W]) {
    let mut bar = Barrier::new(0x510E_527F_ADE6_82D1);
    let mut rnd = [[0u8; 4]; W];
    xof.read(rnd.as_flattened_mut());
    // n hidden from the optimiser: with n - i a known constant (in a peeled iteration) the
    // compiler turned the shifts and additions back into a multiply instruction (x86-64)
    let n = core::hint::black_box(N as u32);
    for (i, (s, r)) in support.iter_mut().zip(rnd.iter()).enumerate() {
        // i + floor(r (n - i) / 2^32), the product by shifts and additions
        *s = i as u32 + scale(u32::from_le_bytes(*r), n.wrapping_sub(i as u32));
    }
    rnd.as_flattened_mut().zeroize();
    // for i = W-1 down to 0: for j > i: if support[i] = support[j] then support[i] <- i.
    // Once support[i] is i it equals no later entry (support[j] >= j > i), so this is
    // "support[i] <- i if it equals any later entry".
    let mut i = W;
    while i > 0 {
        i -= 1;
        let (head, tail) = support.split_at_mut(i + 1);
        if let Some(si) = head.last_mut() {
            // the top bit of d | -d is set exactly when d != 0: the AND over every later entry
            // keeps it set exactly when none equals support[i]
            let mut all = u32::MAX;
            for &sj in tail.iter() {
                let d = *si ^ sj;
                all &= d | d.wrapping_neg();
            }
            let dup = !bar.sign_u32(all);
            *si = select_u32(dup, i as u32, *si);
        }
    }
}

/// The bit of position `p` within its word, by six masked constant shifts.
#[inline(always)]
fn onehot(p: u32, bar: &mut Barrier) -> u64 {
    let mut bit = 1u64;
    let mut k = 0;
    while k < 6 {
        let take = bar.bit_u32(p, k);
        let take = widen(take);
        bit = (bit & !take) | ((bit << (1u32 << k)) & take);
        k += 1;
    }
    bit
}

/// ComputeVectorFromSupport: every word of `out` is built from every position.
///
/// The word index of each position is held in a 16-bit lane, four positions per 64-bit
/// word, and compared with the word's number in all four lanes at once (a zero-lane test:
/// an addition and an OR, no carry leaving a lane); the resulting lane masks are widened to
/// 64 bits by constant shifts. No single comparison exists for the compiler to turn into a
/// select or a branch (X-2, docs/HISTORY.md, was that, with one comparison per
/// word and position).
#[inline(never)]
pub fn vector_from_support<const W: usize>(out: &mut Vect, support: &[u32; W]) {
    const L15: u64 = 0x7FFF_7FFF_7FFF_7FFF;
    const H15: u64 = 0x8000_8000_8000_8000;
    const L1: u64 = 0x0001_0001_0001_0001;
    // copies ORed in at constant shifts would be compiled as a multiplication: the shift
    // amounts (public constants 16 and 32) are hidden from the optimiser
    let s16 = core::hint::black_box(16u32);
    let s32 = 2 * s16;
    let mut bar = Barrier::new(0x9B05_688C_2B3E_6C1F);
    // (four word indices in lanes, the four positions' bits); unused lanes hold 0xFFFF,
    // which is no word's number, and a zero bit
    let mut groups = [(u64::MAX, [0u64; 4]); 38];
    for (g, chunk) in groups.iter_mut().zip(support.chunks(4)) {
        for (k, &p) in chunk.iter().enumerate() {
            let lane = 16 * k as u32;
            g.0 = (g.0 & !(0xFFFFu64 << lane)) | (u64::from(p >> 6) << lane);
            if let Some(b) = g.1.get_mut(k) {
                *b = onehot(p & 63, &mut bar);
            }
        }
    }
    for (w, o) in out.iter_mut().enumerate() {
        let wb = (w as u64) * 0x0001_0001_0001_0001; // public
        let mut acc = 0u64;
        for (idx, bits) in groups.iter() {
            let t = idx ^ wb;
            let nonzero = ((t & L15).wrapping_add(L15) | t) & H15;
            let zero = (!nonzero & H15) >> 15; // 1 in each lane equal to w
                                               // 0xFFFF in those lanes, by a subtraction no borrow leaves a lane ((z << 16) - z
                                               // would be compiled as a multiplication)
            let lanes = !(((zero | H15).wrapping_sub(L1)) ^ H15);
            for (k, &b) in bits.iter().enumerate() {
                let mut m = (lanes >> (16 * k)) & 0xFFFF;
                m |= m << s16;
                m |= m << s32;
                acc |= b & m;
            }
        }
        *o = acc;
    }
    for g in groups.iter_mut() {
        g.0.zeroize();
        g.1.zeroize();
    }
}

#[cfg(test)]
// The literal versions transcribe the specification's indexed loops on purpose.
#[allow(clippy::needless_range_loop)]
pub(crate) mod tests {
    use super::*;
    use crate::params::{OMEGA_R, VEC_WORDS};
    use crate::poly::tests::Rng;

    #[test]
    fn reduction_exhaustive() {
        // every value a candidate can take
        let step = if cfg!(debug_assertions) { 997 } else { 1 };
        let mut bar = Barrier::new(5);
        let mut c = 0u32;
        while c < 1 << 24 {
            assert_eq!(reduce_mod_n(c, &mut bar), c % N as u32, "{c}");
            c += step;
        }
        assert_eq!(
            reduce_mod_n((1 << 24) - 1, &mut bar),
            ((1u32 << 24) - 1) % N as u32
        );
    }

    #[test]
    fn onehot_every_position() {
        for p in 0..64u32 {
            assert_eq!(onehot(p, &mut Barrier::new(3)), 1u64 << p);
        }
    }

    /// SampleSupport1 as written (reads 3 bytes at a time, branches).
    pub fn literal_support1(xof: &mut Xof, w: usize) -> Vec<u32> {
        let mut support = vec![0u32; w];
        let mut i = 0;
        while i < w {
            let mut c = [0u8; 3];
            xof.read(&mut c);
            let cand = u32::from(c[0]) | u32::from(c[1]) << 8 | u32::from(c[2]) << 16;
            if cand >= REJECTION_THRESHOLD {
                continue;
            }
            let cand = cand % N as u32;
            if support[..i].contains(&cand) {
                continue;
            }
            support[i] = cand;
            i += 1;
        }
        support
    }

    pub fn literal_support2(xof: &mut Xof, w: usize) -> Vec<u32> {
        let mut rnd = vec![0u8; 4 * w];
        xof.read(&mut rnd);
        let mut s: Vec<u32> = (0..w)
            .map(|i| {
                let r = u32::from_le_bytes(rnd[4 * i..4 * i + 4].try_into().unwrap()) as u64;
                i as u32 + ((r * (N - i) as u64) >> 32) as u32
            })
            .collect();
        for i in (0..w).rev() {
            for j in i + 1..w {
                if s[i] == s[j] {
                    s[i] = i as u32;
                }
            }
        }
        s
    }

    pub fn literal_from_support(s: &[u32]) -> Vect {
        let mut bytes = [0u8; VEC_BYTES];
        for &p in s {
            bytes[p as usize / 8] |= 1 << (p % 8);
        }
        let mut v = [0u64; VEC_WORDS];
        from_bytes(&mut v, &bytes);
        v
    }

    #[test]
    fn keygen_sampler_matches_the_literal_algorithm() {
        let reps = if cfg!(debug_assertions) { 20 } else { 300 };
        for k in 0..reps {
            let seed = [k as u8, (k >> 8) as u8, 0x5A];
            let mut a = Xof::new(&[&seed]);
            let mut s = KeygenSupports::ZERO;
            s.sample(&mut a);
            let mut b = Xof::new(&[&seed]);
            let y = literal_support1(&mut b, OMEGA);
            let x = literal_support1(&mut b, OMEGA);
            assert_eq!(&s.y[..], &y[..]);
            assert_eq!(&s.x[..], &x[..]);
        }
    }

    #[test]
    fn keygen_sampler_with_many_rejections_and_duplicates() {
        // Feed candidates directly: invalid ones (>= threshold) and repeats, enough to need
        // the further-rounds loop's work in the masked step.
        let mut s = KeygenSupports::ZERO;
        let mut want_y = Vec::new();
        let mut want_x = Vec::new();
        let mut rng = Rng(31);
        let mut fed = 0;
        while want_x.len() < OMEGA {
            let r = rng.next();
            let c: u32 = match r % 4 {
                0 => REJECTION_THRESHOLD + (r >> 8) as u32 % ((1 << 24) - REJECTION_THRESHOLD),
                1 => (r >> 8) as u32 % 300, // many duplicates
                _ => (r >> 8) as u32 % (1 << 24),
            };
            let bytes = [c as u8, (c >> 8) as u8, (c >> 16) as u8];
            s.candidate(&bytes);
            fed += 1;
            if c < REJECTION_THRESHOLD {
                let p = c % N as u32;
                if want_y.len() < OMEGA {
                    if !want_y.contains(&p) {
                        want_y.push(p);
                    }
                } else if !want_x.contains(&p) {
                    want_x.push(p);
                }
            }
        }
        // extra candidates after both are full change nothing
        for _ in 0..50 {
            s.candidate(&[1, 2, 3]);
        }
        assert!(fed > 2 * OMEGA);
        assert_eq!(&s.y[..], &want_y[..]);
        assert_eq!(&s.x[..], &want_x[..]);
    }

    #[test]
    fn encryption_sampler_matches_the_literal_algorithm() {
        let reps = if cfg!(debug_assertions) { 20 } else { 300 };
        for k in 0..reps {
            let seed = [k as u8, (k >> 8) as u8, 0xA5];
            let mut a = Xof::new(&[&seed]);
            let mut b = Xof::new(&[&seed]);
            for _ in 0..3 {
                let mut s = [0u32; OMEGA_R];
                sample_support2(&mut a, &mut s);
                let lit = literal_support2(&mut b, OMEGA_R);
                assert_eq!(&s[..], &lit[..]);
                let mut sorted = s.to_vec();
                sorted.sort();
                sorted.dedup();
                assert_eq!(sorted.len(), OMEGA_R);
                let mut v = [0u64; VEC_WORDS];
                vector_from_support(&mut v, &s);
                assert_eq!(v, literal_from_support(&s));
                assert_eq!(
                    v.iter().map(|w| w.count_ones()).sum::<u32>(),
                    OMEGA_R as u32
                );
            }
        }
        // duplicates handled as written: a stream of zero bytes gives support[i] = i
        let mut s = [0u32; OMEGA_R];
        let mut rnd_zero = [0u32; OMEGA_R];
        for (i, r) in rnd_zero.iter_mut().enumerate() {
            *r = i as u32;
        }
        // positions at the edges of the vector
        let edge = [
            0u32,
            63,
            64,
            (N - 1) as u32,
            (N - 37) as u32,
            57_599,
            57_600,
        ];
        let mut e7 = [0u32; 7];
        e7.copy_from_slice(&edge);
        let mut v = [0u64; VEC_WORDS];
        vector_from_support(&mut v, &e7);
        assert_eq!(v, literal_from_support(&edge));
        s.copy_from_slice(&rnd_zero);
        vector_from_support(&mut v, &s);
        assert_eq!(v, literal_from_support(&s));
    }
}
