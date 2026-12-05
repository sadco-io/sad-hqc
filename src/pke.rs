//! HQC-PKE (section 3.6) and the concatenated code C (section 3.5.1).

use zeroize::Zeroize;

use crate::hash::{self, Xof};
use crate::params::{K1, N1, N1N2_WORDS, OMEGA_E, OMEGA_R, SEED_BYTES};
use crate::poly::{self, zeroed, MulWork, Vect};
use crate::rm;
use crate::rs;
use crate::sample::{self, KeygenSupports};
use alloc::boxed::Box;

/// Every secret temporary of one operation, in one place, so that it is wiped as a whole
/// (on drop). Every array is allocated in place on the heap (about 82 KB in all), so none
/// of it is ever on the stack.
pub struct Work {
    pub mul: MulWork,
    pub r1: Box<Vect>,
    pub r2: Box<Vect>,
    pub e: Box<Vect>,
    pub t: Box<Vect>,
    pub sup_r1: Box<[u32; OMEGA_R]>,
    pub sup_r2: Box<[u32; OMEGA_R]>,
    pub sup_e: Box<[u32; OMEGA_E]>,
    pub keygen: Box<KeygenSupports>,
    pub word: Box<[u64; N1N2_WORDS]>,
    pub symbols: Box<[u8; N1]>,
}

impl Work {
    pub fn new() -> Box<Work> {
        Box::new(Work {
            mul: MulWork::new(),
            r1: zeroed(),
            r2: zeroed(),
            e: zeroed(),
            t: zeroed(),
            sup_r1: zeroed(),
            sup_r2: zeroed(),
            sup_e: zeroed(),
            keygen: Box::new(KeygenSupports::ZERO),
            word: zeroed(),
            symbols: zeroed(),
        })
    }
}

impl Drop for Work {
    fn drop(&mut self) {
        self.mul.prod.zeroize();
        self.mul.scratch.zeroize();
        self.r1.zeroize();
        self.r2.zeroize();
        self.e.zeroize();
        self.t.zeroize();
        self.sup_r1.zeroize();
        self.sup_r2.zeroize();
        self.sup_e.zeroize();
        self.keygen.zeroize();
        self.word.zeroize();
        self.symbols.zeroize();
    }
}

fn xor_into(dst: &mut [u64], src: &[u64]) {
    for (d, s) in dst.iter_mut().zip(src) {
        *d ^= s;
    }
}

/// (seed_PKE.dk, seed_PKE.ek) = I(seed_PKE).
pub fn split_seed(seed_pke: &[u8; SEED_BYTES], dk: &mut [u8; 32], ek: &mut [u8; 32]) {
    let mut both = [0u8; 64];
    hash::i(&[seed_pke], &mut both);
    let (a, b) = both.split_at(32);
    dk.copy_from_slice(a);
    ek.copy_from_slice(b);
    both.zeroize();
}

/// h = SampleVect(XOF(seed_PKE.ek)) (public).
pub fn expand_h(h: &mut Vect, seed_ek: &[u8; 32]) {
    let mut xof = Xof::new(&[seed_ek]);
    sample::sample_vect(&mut xof, h);
}

/// HQC-PKE.Keygen: seed_PKE.ek, s = x + h y, y and h. `work.r1` holds x afterwards.
pub fn keygen(
    seed_pke: &[u8; SEED_BYTES],
    seed_ek: &mut [u8; 32],
    s: &mut Vect,
    y: &mut Vect,
    h: &mut Vect,
    work: &mut Work,
) {
    let mut seed_dk = [0u8; 32];
    split_seed(seed_pke, &mut seed_dk, seed_ek);
    {
        let mut xof = Xof::new(&[&seed_dk]);
        work.keygen.sample(&mut xof);
    }
    seed_dk.zeroize();
    sample::vector_from_support(y, &work.keygen.y);
    sample::vector_from_support(&mut work.r1, &work.keygen.x);
    expand_h(h, seed_ek);
    poly::mul(s, h, y, &mut work.mul);
    xor_into(s, &work.r1[..]);
}

/// C.Encode(m): RS.Encode then dRM.Encode, as the 900 words of v's code part.
pub fn code_encode(out: &mut [u64; N1N2_WORDS], m: &[u8; K1], symbols: &mut [u8; N1]) {
    rs::encode(symbols, m);
    rm::encode(out, symbols);
}

/// HQC-PKE.Encrypt: u = r1 + h r2, v = C.Encode(m) + Truncate(s r2 + e). r2, e, r1 are
/// sampled in that order from XOF(theta).
pub fn encrypt(
    u: &mut Vect,
    v: &mut [u64; N1N2_WORDS],
    h: &Vect,
    s: &Vect,
    m: &[u8; K1],
    theta: &[u8; SEED_BYTES],
    work: &mut Work,
) {
    {
        let mut xof = Xof::new(&[theta]);
        sample::sample_support2(&mut xof, &mut work.sup_r2);
        sample::sample_support2(&mut xof, &mut work.sup_e);
        sample::sample_support2(&mut xof, &mut work.sup_r1);
    }
    sample::vector_from_support(&mut work.r2, &work.sup_r2);
    sample::vector_from_support(&mut work.e, &work.sup_e);
    sample::vector_from_support(&mut work.r1, &work.sup_r1);
    poly::mul(u, h, &work.r2, &mut work.mul);
    xor_into(u, &work.r1[..]);
    poly::mul(&mut work.t, s, &work.r2, &mut work.mul);
    xor_into(&mut work.t[..], &work.e[..]);
    code_encode(v, m, &mut work.symbols);
    // Truncate: the first n1 n2 bits, an exact number of words.
    xor_into(v, &work.t[..]);
}

/// HQC-PKE.Decrypt: C.Decode(v - Truncate(u y)).
pub fn decrypt(m: &mut [u8; K1], y: &Vect, u: &Vect, v: &[u64; N1N2_WORDS], work: &mut Work) {
    poly::mul(&mut work.t, u, y, &mut work.mul);
    work.word.copy_from_slice(v);
    xor_into(&mut work.word[..], &work.t[..]);
    rm::decode(&mut work.symbols, &work.word);
    rs::decode(m, &work.symbols);
}
