//! The shortened Reed-Solomon code sRS[90, 32, 59] over F_(2^8) (section 3.5.2): RS.Encode
//! and RS.Decode, with fixed control flow and no multiply instruction.
//!
//! The decoder computes exactly what the specification's algorithms compute (the same
//! syndromes, the same error-locator polynomial with the same degree bookkeeping, the same
//! corrections), but every loop runs its full public length and every "if" on a value
//! derived from the received word is a mask from [`Barrier`]. Polynomials and syndromes are
//! held eight coefficients to a 64-bit word and multiplied lane by lane ([`gf::mul8`]);
//! where one factor is public (powers of alpha, the generator polynomial) it is the one
//! whose bits make the masks.
//!
//! * syndromes: S = sum over the 90 received symbols r_j of r_j times the public column
//!   (alpha^((i+1) j))_i, eight syndromes per word;
//! * Berlekamp's algorithm: all 58 steps, the state (sigma, sigma_rho, the window of
//!   syndromes) in words; the update of sigma, of d and of (sigma_rho, deg_sigma_rho, rho,
//!   d_rho) computed every step and kept or dropped by masks; the shift of sigma_rho by
//!   mu - rho (a secret amount) a six-stage shifter whose stages always run; "i <= d" and
//!   "i <= deg_sigma_rho" as lane masks made by one subtraction; the syndromes kept in
//!   memory XORed with a public pad, so that the values loaded at each step change whatever
//!   the syndromes are (docs/DIT.md);
//! * error positions: sigma evaluated at all 32 message positions (lane products with the
//!   public powers);
//! * corrections: Z and sigma_odd at every message position, one inversion each, applied by
//!   mask.

use crate::ct::{select_i32, select_u64, select_u8, widen, Barrier};
use crate::gf::{self, alpha_pow, broadcast, fold8, mul8, LANE_HI, LANE_LO};
use crate::params::{K1, N1, RS_PARITY, T1};
use zeroize::Zeroize;

/// rs_generator_polynomial g5(X) of section 3.5.2, coefficients of X^0 .. X^57 (the
/// coefficient of X^58 is 1). Typed from the specification; `generator_is_the_product`
/// checks it against (X + alpha)(X + alpha^2)...(X + alpha^58).
pub const GENERATOR: [u8; RS_PARITY] = [
    35, 203, 35, 52, 165, 121, 125, 73, 136, 42, 235, 82, 232, 122, 67, 98, 51, 188, 230, 82, 164,
    117, 103, 184, 209, 218, 244, 181, 122, 10, 25, 138, 216, 182, 225, 145, 100, 244, 5, 142, 213,
    238, 15, 150, 59, 28, 244, 222, 252, 85, 125, 59, 52, 215, 180, 34, 173, 208,
];

/// Words of the 58 parity symbols or syndromes (the last word holds 2).
const SW: usize = RS_PARITY.div_ceil(8);
/// Words of a polynomial of degree at most t1 (30 coefficients, the last word holds 6).
const PW: usize = (T1 + 1).div_ceil(8);

const fn pack<const W: usize>(bytes: &[u8]) -> [u64; W] {
    let mut w = [0u64; W];
    let mut i = 0;
    while i < bytes.len() {
        w[i / 8] |= (bytes[i] as u64) << (8 * (i % 8));
        i += 1;
    }
    w
}

/// The generator's coefficients as words.
const GEN_WORDS: [u64; SW] = pack::<SW>(&GENERATOR);

/// Column j of the syndrome map: byte i is alpha^((i+1) j), i < 58.
const SYN_COL: [[u64; SW]; N1] = {
    let mut t = [[0u64; SW]; N1];
    let mut j = 0;
    while j < N1 {
        let mut col = [0u8; RS_PARITY];
        let mut i = 0;
        while i < RS_PARITY {
            col[i] = alpha_pow((i + 1) * j);
            i += 1;
        }
        t[j] = pack::<SW>(&col);
        j += 1;
    }
    t
};

/// The exponent e with alpha^e = (alpha^pos)^-1 for message position i (pos = 58 + i).
const fn inverse_point_exponent(i: usize) -> usize {
    255 - (RS_PARITY + i)
}

/// Powers of the evaluation point of message position i: byte k is alpha^(e_i k), k <= t1.
const POINT_POW: [[u64; PW]; K1] = {
    let mut t = [[0u64; PW]; K1];
    let mut i = 0;
    while i < K1 {
        let mut p = [0u8; T1 + 1];
        let mut k = 0;
        while k <= T1 {
            p[k] = alpha_pow(inverse_point_exponent(i) * k);
            k += 1;
        }
        t[i] = pack::<PW>(&p);
        i += 1;
    }
    t
};

/// A public pad for the syndromes while Berlekamp's algorithm reads them.
const SYN_PAD: [u8; RS_PARITY] = {
    let mut p = [0u8; RS_PARITY];
    let mut x: u32 = 0x2545_F491;
    let mut i = 0;
    while i < RS_PARITY {
        x ^= x << 13;
        x ^= x >> 17;
        x ^= x << 5;
        p[i] = (x >> 11) as u8;
        i += 1;
    }
    p
};

fn unpack<const N: usize>(out: &mut [u8; N], words: &[u64]) {
    for (i, o) in out.iter_mut().enumerate() {
        *o = words.get(i / 8).map_or(0, |w| (w >> (8 * (i % 8))) as u8);
    }
}

/// RS.Encode: systematic encoding by the specification's LFSR (eight cells per word);
/// parity in symbols 0..58, the message in 58..90.
#[inline(never)]
pub fn encode(codeword: &mut [u8; N1], message: &[u8; K1]) {
    let mut parity = [0u64; SW];
    for &m in message.iter().rev() {
        // gate = message[k1-1-i] + codeword[n1-k1-1] (cell 57: byte 1 of the last word)
        let gate = m ^ (parity[SW - 1] >> 8) as u8;
        // every cell takes its lower neighbour's value, cell 0 takes 0
        let mut carry = 0u64;
        for w in parity.iter_mut() {
            let next = *w >> 56;
            *w = (*w << 8) | carry;
            carry = next;
        }
        parity[SW - 1] &= 0xFFFF;
        let g = broadcast(gate);
        for (w, c) in parity.iter_mut().zip(GEN_WORDS.iter()) {
            *w ^= mul8(g, *c);
        }
    }
    let (p, msg) = codeword.split_at_mut(RS_PARITY);
    for (i, o) in p.iter_mut().enumerate() {
        *o = (parity[i / 8] >> (8 * (i % 8))) as u8;
    }
    msg.copy_from_slice(message);
    parity.zeroize();
}

/// RS.Decode.ComputeSyndromes: S_i = r(alpha^(i+1)), i = 0..58.
#[inline(never)]
pub fn syndromes(received: &[u8; N1]) -> [u8; RS_PARITY] {
    let mut s = [0u64; SW];
    for (&r, col) in received.iter().zip(SYN_COL.iter()) {
        let rb = broadcast(r);
        for (w, c) in s.iter_mut().zip(col.iter()) {
            *w ^= mul8(rb, *c);
        }
    }
    let mut out = [0u8; RS_PARITY];
    unpack(&mut out, &s);
    s.zeroize();
    out
}

/// Word k of the lane mask "byte index j <= x", given xb = broadcast(x + 1), -1 <= x <= 30:
/// byte j of (0x80 + x - j) keeps its top bit exactly when x >= j, and no borrow crosses a
/// byte. Made by subtraction for all lanes at once: not a condition the compiler can see.
#[inline(always)]
fn le_mask(xb: u64, k: usize) -> u64 {
    let j = 0x0706_0504_0302_0100u64.wrapping_add((8 * k as u64).wrapping_mul(LANE_LO));
    let t = (xb | LANE_HI).wrapping_sub(j).wrapping_sub(LANE_LO);
    gf::spread8((t & LANE_HI) >> 7)
}

/// RS.Decode.ComputeErrorLocatorPolynomial (Berlekamp), with fixed control flow.
#[inline(never)]
pub fn error_locator(syndrome: &[u8; RS_PARITY]) -> [u8; T1 + 1] {
    const T: i32 = T1 as i32;
    const LAST: u64 = 0x0000_FFFF_FFFF_FFFF; // the 6 coefficients of the last word
    let mut bar = Barrier::new(0x6A09_E667_F3BC_C908);
    // the syndromes, blinded by a public pad while in memory
    let mut blinded = [0u8; RS_PARITY];
    for ((b, &s), &p) in blinded.iter_mut().zip(syndrome.iter()).zip(SYN_PAD.iter()) {
        *b = s ^ p;
    }
    // opaque to the optimiser, so it is read from memory as written (and wiped below)
    core::hint::black_box(&mut blinded);
    let syn = |i: usize| -> u8 { blinded[i] ^ SYN_PAD[i] };

    let (mut s0, mut s1, mut s2, mut s3) = (1u64, 0u64, 0u64, 0u64); // sigma
    let (mut r0, mut r1, mut r2, mut r3) = (1u64, 0u64, 0u64, 0u64); // sigma_rho
    let mut d: i32 = 0;
    let mut deg_rho: i32 = 0;
    let mut rho: i32 = -1;
    let mut d_rho: u8 = 1;
    let mut d_mu: u8 = syn(0);
    // the window for the next discrepancy: byte i = S[mu + 1 - i] (0 below index 0)
    let (mut w0, mut w1, mut w2, mut w3) = (d_mu as u64, 0u64, 0u64, 0u64);

    for mu in 0..RS_PARITY {
        let mu_i = mu as i32;
        // d_mu != 0 decides the whole update
        let nz32 = bar.nonzero_u32(d_mu as u32);
        let nz = widen(nz32);
        let deg_mu = d;

        // f = d_mu / d_rho * sigma_rho, terms i <= deg_rho
        let coef = broadcast(gf::mul(d_mu, gf::inv(d_rho)));
        let kb = broadcast((deg_rho + 1) as u8);
        let mut f0 = mul8(coef, r0) & le_mask(kb, 0);
        let mut f1 = mul8(coef, r1) & le_mask(kb, 1);
        let mut f2 = mul8(coef, r2) & le_mask(kb, 2);
        let mut f3 = mul8(coef, r3) & le_mask(kb, 3);

        // if (mu - deg_sigma_mu) > (rho - deg_sigma_rho): sigma_rho <- sigma (before its
        // update: sigma_mu), deg_rho, rho, d_rho likewise. Done first, so no copy is kept.
        let upd32 = nz32 & bar.gt_i32(mu_i - deg_mu, rho - deg_rho);
        let upd = widen(upd32);
        r0 = select_u64(upd, s0, r0);
        r1 = select_u64(upd, s1, r1);
        r2 = select_u64(upd, s2, r2);
        r3 = select_u64(upd, s3, r3);

        // shift f up by mu - rho coefficients (1 to 59) through six stages that always run;
        // what passes t1 is dropped, which is the bound i <= t1 - (mu - rho)
        let shift = (mu_i - rho) as u32;
        macro_rules! stage_in_words {
            ($stage:expr, $bits:expr) => {{
                let t32 = bar.bit_u32(shift, $stage);
                let t = widen(t32);
                let g0 = f0 << $bits;
                let g1 = (f1 << $bits) | (f0 >> (64 - $bits));
                let g2 = (f2 << $bits) | (f1 >> (64 - $bits));
                let g3 = (f3 << $bits) | (f2 >> (64 - $bits));
                f0 = select_u64(t, g0, f0);
                f1 = select_u64(t, g1, f1);
                f2 = select_u64(t, g2, f2);
                f3 = select_u64(t, g3, f3);
            }};
        }
        stage_in_words!(0, 8);
        stage_in_words!(1, 16);
        stage_in_words!(2, 32);
        {
            // 8 coefficients: one word
            let t32 = bar.bit_u32(shift, 3);
            let t = widen(t32);
            let (g1, g2, g3) = (f0, f1, f2);
            f0 &= !t;
            f1 = select_u64(t, g1, f1);
            f2 = select_u64(t, g2, f2);
            f3 = select_u64(t, g3, f3);
        }
        {
            // 16 coefficients: two words
            let t32 = bar.bit_u32(shift, 4);
            let t = widen(t32);
            let (g2, g3) = (f0, f1);
            f0 &= !t;
            f1 &= !t;
            f2 = select_u64(t, g2, f2);
            f3 = select_u64(t, g3, f3);
        }
        {
            // 32 coefficients or more: nothing stays
            let t32 = bar.bit_u32(shift, 5);
            let keep = !(widen(t32));
            f0 &= keep;
            f1 &= keep;
            f2 &= keep;
            f3 &= keep;
        }
        f3 &= LAST;
        s0 ^= f0 & nz;
        s1 ^= f1 & nz;
        s2 ^= f2 & nz;
        s3 ^= f3 & nz;

        let grown = bar.max_i32(d, mu_i - rho + deg_rho);
        let new_d = bar.min_i32(T, grown);
        d = select_i32(nz32, new_d, d);
        deg_rho = select_i32(upd32, deg_mu, deg_rho);
        rho = select_i32(upd32, mu_i, rho);
        d_rho = select_u8(upd32 as u8, d_mu, d_rho);

        // d_mu = S[mu+1] + sum_{i=1..d} sigma[i] S[mu+1-i] (sigma[0] = 1 takes S[mu+1])
        if mu + 1 < RS_PARITY {
            w3 = (w3 << 8) | (w2 >> 56);
            w2 = (w2 << 8) | (w1 >> 56);
            w1 = (w1 << 8) | (w0 >> 56);
            w0 = (w0 << 8) | syn(mu + 1) as u64;
            let kb = broadcast((d + 1) as u8);
            let acc = mul8(s0, w0 & le_mask(kb, 0))
                ^ mul8(s1, w1 & le_mask(kb, 1))
                ^ mul8(s2, w2 & le_mask(kb, 2))
                ^ mul8(s3, w3 & le_mask(kb, 3));
            d_mu = fold8(acc);
        }
    }
    blinded.zeroize();
    let mut out = [0u8; T1 + 1];
    unpack(&mut out, &[s0, s1, s2, s3]);
    out
}

/// A polynomial of degree at most t1 at the evaluation point of message position i.
#[inline(always)]
fn evaluate_at_position(poly: &[u64; PW], i: usize) -> u8 {
    let pw = POINT_POW.get(i).copied().unwrap_or([0; PW]);
    let mut acc = 0u64;
    for (c, p) in poly.iter().zip(pw.iter()) {
        acc ^= mul8(*c, *p);
    }
    fold8(acc)
}

/// RS.Decode.ComputeErrorPositions: a mask (0xFF or 0) per message position.
#[inline(never)]
pub fn error_positions(sigma: &[u8; T1 + 1]) -> [u8; K1] {
    let mut bar = Barrier::new(0xBB67_AE85_84CA_A73B);
    let mut sw = pack::<PW>(sigma);
    let mut pos = [0u8; K1];
    for (i, p) in pos.iter_mut().enumerate() {
        let v = evaluate_at_position(&sw, i);
        *p = bar.is_zero_u32(v as u32) as u8;
    }
    sw.zeroize();
    pos
}

/// The error-evaluator polynomial z of RS.Decode.CorrectErrors:
/// z[i+1] = sum_{k=0..i} sigma[k] S[i-k] + sigma[i+1] (sigma[0] = 1).
#[inline(never)]
pub fn evaluator(syndrome: &[u8; RS_PARITY], sigma: &[u8; T1 + 1]) -> [u8; T1 + 1] {
    let mut sw = pack::<PW>(sigma);
    // the specification's z takes sigma[0] as 1
    sw[0] = (sw[0] & !0xFF) | 1;
    // window: byte k = S[i - k] (0 below index 0)
    let mut win = [0u64; PW];
    let mut z = [0u8; T1 + 1];
    z[0] = 1;
    for (i, &si) in syndrome.iter().take(T1).enumerate() {
        let mut carry = si as u64;
        for w in win.iter_mut() {
            let next = *w >> 56;
            *w = (*w << 8) | carry;
            carry = next;
        }
        let mut acc = 0u64;
        for (a, b) in sw.iter().zip(win.iter()) {
            acc ^= mul8(*a, *b);
        }
        if let (Some(zi), Some(&sg)) = (z.get_mut(i + 1), sigma.get(i + 1)) {
            *zi = fold8(acc) ^ sg;
        }
    }
    sw.zeroize();
    win.zeroize();
    z
}

/// RS.Decode.CorrectErrors.
#[inline(never)]
pub fn correct_errors(
    message: &mut [u8; K1],
    received: &[u8; N1],
    z: &[u8; T1 + 1],
    sigma: &[u8; T1 + 1],
    positions: &[u8; K1],
) {
    let mut bar = Barrier::new(0x3C6E_F372_FE94_F82B);
    // sigma_odd: the odd coefficients (bytes 1, 3, 5, ...)
    let mut so = pack::<PW>(sigma);
    for w in so.iter_mut() {
        *w &= 0xFF00_FF00_FF00_FF00;
    }
    let mut zw = pack::<PW>(z);
    for (i, (m, &is_err)) in message.iter_mut().zip(positions.iter()).enumerate() {
        let num = evaluate_at_position(&zw, i);
        let den = evaluate_at_position(&so, i);
        let den_nz = bar.nonzero_u32(den as u32) as u8;
        let fix = gf::mul(num, gf::inv(den)) & is_err & den_nz;
        *m = received.get(RS_PARITY + i).copied().unwrap_or(0) ^ fix;
    }
    so.zeroize();
    zw.zeroize();
}

/// RS.Decode: best-effort, never fails.
pub fn decode(message: &mut [u8; K1], received: &[u8; N1]) {
    let mut s = syndromes(received);
    let mut sigma = error_locator(&s);
    let mut pos = error_positions(&sigma);
    let mut z = evaluator(&s, &sigma);
    correct_errors(message, received, &z, &sigma, &pos);
    s.zeroize();
    sigma.zeroize();
    pos.zeroize();
    z.zeroize();
}

#[cfg(test)]
// The literal versions transcribe the specification's indexed loops on purpose.
#[allow(clippy::needless_range_loop)]
pub(crate) mod tests {
    use super::*;
    use crate::poly::tests::Rng;

    #[test]
    fn generator_is_the_product() {
        // (X + alpha)(X + alpha^2) ... (X + alpha^58), lowest coefficient first.
        let mut g = vec![1u8];
        for i in 1..=RS_PARITY {
            let a = alpha_pow(i);
            let mut next = vec![0u8; g.len() + 1];
            for (k, &c) in g.iter().enumerate() {
                next[k + 1] ^= c;
                next[k] ^= gf::mul(c, a);
            }
            g = next;
        }
        assert_eq!(g.len(), RS_PARITY + 1);
        assert_eq!(g[RS_PARITY], 1);
        assert_eq!(&g[..RS_PARITY], &GENERATOR[..]);
    }

    #[test]
    fn codewords_have_zero_syndromes() {
        let mut rng = Rng(11);
        for _ in 0..50 {
            let mut m = [0u8; K1];
            m.iter_mut().for_each(|b| *b = rng.next() as u8);
            let mut c = [0u8; N1];
            encode(&mut c, &m);
            assert_eq!(syndromes(&c), [0u8; RS_PARITY]);
            assert_eq!(&c[RS_PARITY..], &m[..]);
        }
    }

    /// RS.Decode exactly as written in the specification (branches, data-dependent loop
    /// bounds), to check the fixed-flow version against.
    pub fn literal_decode(received: &[u8; N1]) -> ([u8; K1], [u8; T1 + 1]) {
        let t1 = T1 as i32;
        let eval = |p: &[u8], degree: usize, point: u8| -> u8 {
            let mut pp = point;
            let mut e = p[0];
            for i in 1..=degree {
                e ^= gf::mul(p[i], pp);
                pp = gf::mul(pp, point);
            }
            e
        };
        let mut syn = [0u8; RS_PARITY];
        for i in 0..RS_PARITY {
            syn[i] = eval(received, N1 - 1, alpha_pow(i + 1));
        }
        // Berlekamp
        let mut sigma = [0u8; T1 + 1];
        let mut d: i32 = 0;
        let mut sigma_rho = [0u8; T1 + 1];
        let mut deg_rho: i32 = 0;
        sigma[0] = 1;
        let mut dmu = syn[0];
        let mut rho: i32 = -1;
        sigma_rho[0] = 1;
        let mut drho: u8 = 1;
        for mu in 0..(2 * t1) {
            if dmu != 0 {
                let sigma_mu = sigma;
                let deg_mu = d;
                let lim = deg_rho.min(t1 - (mu - rho));
                let mut i = 0;
                while i <= lim {
                    let pos = (i + mu - rho) as usize;
                    sigma[pos] ^= gf::mul(gf::mul(dmu, gf::inv(drho)), sigma_rho[i as usize]);
                    i += 1;
                }
                d = t1.min(d.max(mu - rho + deg_rho));
                if (mu - deg_mu) > (rho - deg_rho) {
                    sigma_rho = sigma_mu;
                    deg_rho = deg_mu;
                    rho = mu;
                    drho = dmu;
                }
            }
            if mu + 1 < 2 * t1 {
                dmu = syn[(mu + 1) as usize];
                for i in 1..=d {
                    dmu ^= gf::mul(sigma[i as usize], syn[(mu + 1 - i) as usize]);
                }
            }
        }
        let mut errpos = [0u8; K1];
        for i in 0..K1 {
            let pos = N1 - K1 + i;
            if eval(&sigma, T1, gf::inv(alpha_pow(pos))) == 0 {
                errpos[i] = 1;
            }
        }
        let mut z = [0u8; T1 + 1];
        z[0] = 1;
        for i in 0..T1 {
            z[i + 1] = syn[i];
            for j in 0..i {
                z[i + 1] ^= gf::mul(sigma[j + 1], syn[i - 1 - j]);
            }
            z[i + 1] ^= sigma[i + 1];
        }
        let mut so = [0u8; T1 + 1];
        let mut i = 1;
        while i <= T1 {
            so[i] = sigma[i];
            i += 2;
        }
        let mut msg = [0u8; K1];
        for i in 0..K1 {
            let pos = N1 - K1 + i;
            let pt = gf::inv(alpha_pow(pos));
            let num = eval(&z, T1, pt);
            let den = eval(&so, T1, pt);
            msg[i] = received[pos];
            if errpos[i] == 1 && den != 0 {
                msg[i] ^= gf::mul(num, gf::inv(den));
            }
        }
        (msg, sigma)
    }

    fn corrupt(c: &mut [u8; N1], count: usize, rng: &mut Rng, message_only: bool) {
        let mut chosen = [false; N1];
        let mut k = 0;
        while k < count {
            let p = if message_only {
                RS_PARITY + (rng.next() % K1 as u64) as usize
            } else {
                (rng.next() % N1 as u64) as usize
            };
            if chosen[p] {
                continue;
            }
            chosen[p] = true;
            let mut e = rng.next() as u8;
            if e == 0 {
                e = 1;
            }
            c[p] ^= e;
            k += 1;
        }
    }

    #[test]
    fn decodes_up_to_t1_errors_and_matches_the_literal_algorithm() {
        let mut rng = Rng(12);
        let reps = if cfg!(debug_assertions) { 3 } else { 20 };
        for errors in 0..=N1 {
            for r in 0..reps {
                let mut m = [0u8; K1];
                m.iter_mut().for_each(|b| *b = rng.next() as u8);
                let mut c = [0u8; N1];
                encode(&mut c, &m);
                let msg_only = errors > T1 && errors <= K1 && r % 2 == 0;
                corrupt(&mut c, errors, &mut rng, msg_only);
                let mut out = [0u8; K1];
                decode(&mut out, &c);
                let (lit, lit_sigma) = literal_decode(&c);
                assert_eq!(out, lit, "errors = {errors}");
                assert_eq!(error_locator(&syndromes(&c)), lit_sigma);
                if errors <= T1 {
                    assert_eq!(out, m, "errors = {errors}");
                }
                if msg_only {
                    // More than t1 errors, all in the message: sigma has at most t1 roots,
                    // so at most t1 symbols are changed and the message cannot come back.
                    assert_ne!(out, m, "errors = {errors}");
                }
            }
        }
    }

    #[test]
    fn literal_and_fixed_flow_agree_on_arbitrary_words() {
        let mut rng = Rng(13);
        let reps = if cfg!(debug_assertions) { 200 } else { 5000 };
        for k in 0..reps {
            let mut c = [0u8; N1];
            // random words, sparse words and words near a codeword
            match k % 3 {
                0 => c.iter_mut().for_each(|b| *b = rng.next() as u8),
                1 => {
                    for _ in 0..(rng.next() % 4) {
                        c[(rng.next() % N1 as u64) as usize] = rng.next() as u8;
                    }
                }
                _ => {
                    let mut m = [0u8; K1];
                    m.iter_mut().for_each(|b| *b = rng.next() as u8);
                    encode(&mut c, &m);
                    let e = 25 + (rng.next() % 15) as usize;
                    corrupt(&mut c, e, &mut rng, false);
                }
            }
            let mut out = [0u8; K1];
            decode(&mut out, &c);
            let (lit, lit_sigma) = literal_decode(&c);
            assert_eq!(out, lit);
            assert_eq!(error_locator(&syndromes(&c)), lit_sigma);
        }
    }
}
