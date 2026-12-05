//! Every public operation and the main internal steps, each in a function with a known
//! symbol that is never inlined (`probe_*`), for reading the compiled code
//! (`tools/asm-check.py`; docs/ASSEMBLY.md):
//!
//! ```text
//! cargo build --release -p sad-hqc --example asm_probe --features unstable-internals
//! python3 -I tools/asm-check.py            # builds this probe at each level and checks it
//! ```
//!
//! Run with no argument it does nothing; with any argument it runs each probe once (so
//! the program is used and the linker keeps everything).
use std::hint::black_box;

use sad_hqc::internals as i;
use sad_hqc::{Ciphertext, DecapsulationKey, EncapsulationKey, ExpandedDecapsulationKey};

#[no_mangle]
#[inline(never)]
pub fn probe_keygen(seed: &[u8; 32]) -> (EncapsulationKey, DecapsulationKey) {
    sad_hqc::generate_key_pair(seed)
}

#[no_mangle]
#[inline(never)]
pub fn probe_expand(dk: &DecapsulationKey) -> ExpandedDecapsulationKey {
    dk.expand()
}

#[no_mangle]
#[inline(never)]
pub fn probe_encaps(ek: &EncapsulationKey, rnd: &[u8; 48]) -> Option<(Ciphertext, [u8; 32])> {
    sad_hqc::encapsulate(ek, rnd)
        .ok()
        .map(|(c, s)| (c, *s.as_bytes()))
}

#[no_mangle]
#[inline(never)]
pub fn probe_decaps(dk: &DecapsulationKey, ct: &Ciphertext) -> [u8; 32] {
    *sad_hqc::decapsulate(dk, ct).as_bytes()
}

#[no_mangle]
#[inline(never)]
pub fn probe_decaps_expanded(dk: &ExpandedDecapsulationKey, ct: &Ciphertext) -> [u8; 32] {
    *dk.decapsulate(ct).as_bytes()
}

#[no_mangle]
#[inline(never)]
pub fn probe_mul(out: &mut i::Vect, a: &i::Vect, b: &i::Vect, w: &mut i::MulWork) {
    i::mul(out, a, b, w)
}

#[no_mangle]
#[inline(never)]
pub fn probe_vector_from_support(out: &mut i::Vect, s: &[u32; i::OMEGA_R]) {
    i::vector_from_support(out, s)
}

#[no_mangle]
#[inline(never)]
pub fn probe_support2(seed: &[u8; 32], s: &mut [u32; i::OMEGA_R]) {
    i::support2(seed, s)
}

#[no_mangle]
#[inline(never)]
pub fn probe_keygen_supports(seed: &[u8; 32], s: &mut i::KeygenSupports) {
    i::keygen_supports(seed, s)
}

#[no_mangle]
#[inline(never)]
pub fn probe_rm_decode(out: &mut [u8; i::N1], w: &[u64; i::N1N2_WORDS]) {
    i::rm_decode(out, w)
}

#[no_mangle]
#[inline(never)]
pub fn probe_rs_decode(out: &mut [u8; 32], w: &[u8; i::N1]) {
    i::rs_decode(out, w)
}

fn main() {
    if std::env::args().nth(1).is_none() {
        return;
    }
    let (ek, dk) = probe_keygen(black_box(&[1; 32]));
    let x = probe_expand(&dk);
    let (ct, ss) = probe_encaps(&ek, black_box(&[2; 48])).expect("valid key");
    assert_eq!(probe_decaps(&dk, &ct), ss);
    assert_eq!(probe_decaps_expanded(&x, &ct), ss);
    let mut w = i::Work::new();
    let mut out = [0u64; i::VEC_WORDS];
    let mut s = [0u32; i::OMEGA_R];
    probe_support2(black_box(&[3; 32]), &mut s);
    probe_vector_from_support(&mut out, &s);
    let a = out;
    probe_mul(&mut out, &a, &a, &mut w.mul);
    let mut ks = i::KeygenSupports::ZERO;
    probe_keygen_supports(black_box(&[4; 32]), &mut ks);
    let mut syms = [0u8; i::N1];
    probe_rm_decode(&mut syms, black_box(&[5; i::N1N2_WORDS]));
    let mut m = [0u8; 32];
    probe_rs_decode(&mut m, &syms);
    black_box((out, m));
}
