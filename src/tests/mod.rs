//! Whole-scheme tests: round trips, altered ciphertexts and implicit rejection, the key
//! check, decoding at and beyond the code's capacity. The official vectors are in
//! `vectors.rs`.

use super::*;
use crate::params::{K1, N1, N1N2_WORDS, OMEGA, RS_PARITY, T1};
use crate::poly::tests::Rng;
use sha3::digest::{ExtendableOutput, Update, XofReader};
use sha3::{Digest, Sha3_256};

mod drbg;
mod vectors;

fn reps(release: usize) -> usize {
    if cfg!(debug_assertions) {
        release.div_ceil(10)
    } else {
        release
    }
}

fn random_bytes<const L: usize>(rng: &mut Rng) -> [u8; L] {
    core::array::from_fn(|_| rng.next() as u8)
}

/// K-bar computed with the `sha3` crate's own buffered types, apart from this crate's
/// hash module: sigma = SHAKE256(seed_KEM || 0x20) bytes 32..64, H(ek) = SHA3-256(ek || 1),
/// K-bar = SHA3-256(H(ek) || sigma || c || 3).
fn expected_rejection_key(dk: &DecapsulationKey, ek: &EncapsulationKey, ct: &[u8]) -> [u8; 32] {
    let mut x = sha3::Shake256::default();
    x.update(dk.as_bytes());
    x.update(&[32]);
    let mut out = [0u8; 64];
    x.finalize_xof().read(&mut out);
    let sigma = &out[32..];
    let mut h = Sha3_256::new();
    Digest::update(&mut h, ek.as_bytes());
    Digest::update(&mut h, [1u8]);
    let hek = h.finalize();
    let mut j = Sha3_256::new();
    Digest::update(&mut j, hek);
    Digest::update(&mut j, sigma);
    Digest::update(&mut j, ct);
    Digest::update(&mut j, [3u8]);
    j.finalize().into()
}

#[test]
fn round_trip_both_key_forms() {
    let mut rng = Rng(101);
    for _ in 0..reps(20) {
        let (ek, dk) = generate_key_pair(&random_bytes(&mut rng));
        assert!(check(&ek).is_ok());
        assert_eq!(dk.encapsulation_key(), ek);
        let x = dk.expand();
        assert_eq!(x.encapsulation_key(), ek);
        for _ in 0..3 {
            let (ct, ss) = encapsulate(&ek, &random_bytes(&mut rng)).unwrap();
            assert_eq!(decapsulate(&dk, &ct).as_bytes(), ss.as_bytes());
            assert_eq!(x.decapsulate(&ct).as_bytes(), ss.as_bytes());
            assert_eq!(dk.decapsulate(&ct).as_bytes(), ss.as_bytes());
        }
    }
}

#[test]
fn byte_forms_round_trip() {
    let (ek, dk) = generate_key_pair(&[9; 32]);
    let ek2 = EncapsulationKey::from_bytes(ek.as_bytes());
    let dk2 = DecapsulationKey::from_bytes(dk.as_bytes());
    let (ct, ss) = encapsulate(&ek2, &[1; 48]).unwrap();
    let ct2 = Ciphertext::from_bytes(ct.as_bytes());
    assert_eq!(decapsulate(&dk2, &ct2).as_bytes(), ss.as_bytes());
    assert_eq!(ek.as_bytes().len(), EK_BYTES);
    assert_eq!(dk.as_bytes().len(), DK_BYTES);
    assert_eq!(ct.as_bytes().len(), CT_BYTES);
    assert_eq!(ss.as_bytes().len(), SS_BYTES);
    assert_eq!(
        (EK_BYTES, DK_BYTES, CT_BYTES, SS_BYTES),
        (7_237, 32, 14_421, 32)
    );
}

#[test]
fn rng_forms_draw_as_the_specification() {
    // generate_key_pair_with: one 32-byte draw; encapsulate_with: m (32) then salt (16).
    let mut calls = Vec::new();
    let (ek, dk) = generate_key_pair_with(|b| {
        calls.push(b.len());
        b.fill(0x11);
    });
    assert_eq!(calls, [32]);
    assert_eq!(dk.as_bytes(), &[0x11; 32]);
    let mut calls = Vec::new();
    let mut n = 0u8;
    let (ct, ss) = encapsulate_with(&ek, |b| {
        calls.push(b.len());
        n += 1;
        b.fill(n);
    })
    .unwrap();
    assert_eq!(calls, [32, 16]);
    let mut rnd = [1u8; 48];
    rnd[32..].fill(2);
    let (ct2, ss2) = encapsulate(&ek, &rnd).unwrap();
    assert_eq!(ct, ct2);
    assert_eq!(ss.as_bytes(), ss2.as_bytes());
    assert_eq!(&ct.as_bytes()[CT_BYTES - 16..], &[2; 16]);
}

#[test]
fn altered_ciphertexts_are_rejected_implicitly() {
    let mut rng = Rng(102);
    let (ek, dk) = generate_key_pair(&random_bytes(&mut rng));
    let x = dk.expand();
    let (ct, ss) = encapsulate(&ek, &random_bytes(&mut rng)).unwrap();
    // The valid ciphertext's rejection key is not its shared secret.
    assert_ne!(
        expected_rejection_key(&dk, &ek, ct.as_bytes()),
        *ss.as_bytes()
    );
    let mut positions: Vec<(usize, u8)> = vec![
        (0, 1),                             // u, first bit
        (VEC_BYTES - 1, 0x10),              // u, coefficient n - 1
        (VEC_BYTES - 1, 0x20),              // u, a bit beyond coefficient n - 1
        (VEC_BYTES - 1, 0x80),              // u, the last bit beyond
        (VEC_BYTES, 1),                     // v, first bit
        (VEC_BYTES + N1N2_BYTES - 1, 0x80), // v, last bit
        (CT_BYTES - 16, 1),                 // salt, first bit
        (CT_BYTES - 1, 0x80),               // salt, last bit
    ];
    for _ in 0..reps(24) {
        positions.push((
            (rng.next() % CT_BYTES as u64) as usize,
            1 << (rng.next() % 8),
        ));
    }
    for (i, bit) in positions {
        let mut bad = *ct.as_bytes();
        bad[i] ^= bit;
        let bad_ct = Ciphertext::from_bytes(&bad);
        let want = expected_rejection_key(&dk, &ek, &bad);
        let got = decapsulate(&dk, &bad_ct);
        assert_eq!(got.as_bytes(), &want, "byte {i} bit {bit:#x}");
        assert_ne!(got.as_bytes(), ss.as_bytes());
        assert_eq!(x.decapsulate(&bad_ct).as_bytes(), &want);
    }
    // Whole parts replaced: random u, random v, all zero, all ones.
    for k in 0..4 {
        let mut bad = *ct.as_bytes();
        match k {
            0 => bad[..VEC_BYTES]
                .iter_mut()
                .for_each(|b| *b = rng.next() as u8),
            1 => bad[VEC_BYTES..VEC_BYTES + N1N2_BYTES]
                .iter_mut()
                .for_each(|b| *b = rng.next() as u8),
            2 => bad.fill(0),
            _ => bad.fill(0xFF),
        }
        let want = expected_rejection_key(&dk, &ek, &bad);
        assert_eq!(
            decapsulate(&dk, &Ciphertext::from_bytes(&bad)).as_bytes(),
            &want
        );
    }
    // A ciphertext for another key is rejected too.
    let (ek2, _) = generate_key_pair(&random_bytes(&mut rng));
    let (ct2, _) = encapsulate(&ek2, &random_bytes(&mut rng)).unwrap();
    assert_eq!(
        decapsulate(&dk, &ct2).as_bytes(),
        &expected_rejection_key(&dk, &ek, ct2.as_bytes())
    );
}

#[test]
fn key_check_refuses_bits_beyond_n() {
    let (ek, _) = generate_key_pair(&[3; 32]);
    for bit in [0x20u8, 0x40, 0x80, 0xE0] {
        let mut b = *ek.as_bytes();
        b[EK_BYTES - 1] |= bit;
        let bad = EncapsulationKey::from_bytes(&b);
        assert_eq!(check(&bad), Err(InvalidEncapsulationKey));
        assert_eq!(bad.check(), Err(InvalidEncapsulationKey));
        assert!(encapsulate(&bad, &[0; 48]).is_err());
        let mut drew = false;
        assert!(encapsulate_with(&bad, |_| drew = true).is_err());
        assert!(!drew, "nothing is drawn for a refused key");
    }
    // Every other byte value is accepted (the rule is about those three bits only).
    for last in 0..=0x1Fu8 {
        let mut b = *ek.as_bytes();
        b[EK_BYTES - 1] = last;
        assert!(check(&EncapsulationKey::from_bytes(&b)).is_ok());
    }
    let mut b = [0xFFu8; EK_BYTES];
    b[EK_BYTES - 1] = 0x1F;
    assert!(encapsulate(&EncapsulationKey::from_bytes(&b), &[0; 48]).is_ok());
}

#[test]
fn arbitrary_inputs_do_not_panic() {
    let mut rng = Rng(103);
    for _ in 0..reps(10) {
        let dk = DecapsulationKey::from_bytes(&random_bytes(&mut rng));
        let mut c = [0u8; CT_BYTES];
        c.iter_mut().for_each(|b| *b = rng.next() as u8);
        let _ = decapsulate(&dk, &Ciphertext::from_bytes(&c));
        let mut e = [0u8; EK_BYTES];
        e.iter_mut().for_each(|b| *b = rng.next() as u8);
        e[EK_BYTES - 1] &= 0x1F;
        let (ct, ss) =
            encapsulate(&EncapsulationKey::from_bytes(&e), &random_bytes(&mut rng)).unwrap();
        // whoever has no private key for it cannot decapsulate; just no panic and sizes right
        assert_eq!(ct.as_bytes().len(), CT_BYTES);
        assert_eq!(ss.as_bytes().len(), SS_BYTES);
    }
}

/// Decryption with t Reed-Solomon symbols replaced: each chosen 640-bit block of v gets
/// the difference between the RM codewords of the true and of a wrong symbol, so the
/// Reed-Muller decoder (which still sees the scheme's own noise x r2 - r1 y + e) returns the
/// wrong symbol there.
#[test]
fn decryption_at_and_beyond_the_correction_capacity() {
    let mut rng = Rng(104);
    let mut work = pke::Work::new();
    let mut seen_exact = [0usize; 2]; // runs with exactly t1 and exactly t1 + 1 symbol errors
    for run in 0..reps(40) {
        let (_, dk) = generate_key_pair(&random_bytes(&mut rng));
        let key = dk.expand();
        let m: [u8; K1] = random_bytes(&mut rng);
        let theta: [u8; 32] = random_bytes(&mut rng);
        let mut u = [0u64; VEC_WORDS];
        let mut v = [0u64; N1N2_WORDS];
        pke::encrypt(
            &mut u,
            &mut v,
            &key.inner.h,
            &key.inner.s,
            &m,
            &theta,
            &mut work,
        );
        let mut symbols = [0u8; N1];
        rs::encode(&mut symbols, &m);

        let t = match run % 4 {
            0 => T1,
            1 => T1 + 1,
            2 => (rng.next() % (T1 as u64 + 1)) as usize,
            _ => T1 + 1 + (rng.next() % 20) as usize,
        };
        // beyond capacity: all in the message part (so the message cannot come back)
        let pool: Vec<usize> = if t > T1 {
            (RS_PARITY..N1).collect()
        } else {
            (0..N1).collect()
        };
        let mut chosen = pool.clone();
        for i in (1..chosen.len()).rev() {
            chosen.swap(i, (rng.next() % (i as u64 + 1)) as usize);
        }
        chosen.truncate(t.min(pool.len()));
        for &p in &chosen {
            let wrong = symbols[p] ^ (1 + (rng.next() % 255) as u8);
            let d = rm::rm_encode(symbols[p]) ^ rm::rm_encode(wrong);
            for c in 0..5 {
                v[10 * p + 2 * c] ^= d as u64;
                v[10 * p + 2 * c + 1] ^= (d >> 64) as u64;
            }
        }
        // what the Reed-Muller decoder actually returns (the scheme's noise may add an
        // error of its own, rarely)
        let mut uy = [0u64; VEC_WORDS];
        poly::mul(&mut uy, &u, &key.inner.y, &mut work.mul);
        let mut w = [0u64; N1N2_WORDS];
        for (x, (a, b)) in w.iter_mut().zip(v.iter().zip(uy.iter())) {
            *x = a ^ b;
        }
        let mut got_symbols = [0u8; N1];
        rm::decode(&mut got_symbols, &w);
        let wrong_symbols = got_symbols
            .iter()
            .zip(symbols.iter())
            .filter(|(a, b)| a != b)
            .count();
        assert!(wrong_symbols >= chosen.len());
        let mut m2 = [0u8; K1];
        pke::decrypt(&mut m2, &key.inner.y, &u, &v, &mut work);
        if wrong_symbols <= T1 {
            assert_eq!(m2, m, "{wrong_symbols} symbol errors");
        }
        if chosen.len() > T1 {
            assert_ne!(m2, m, "{wrong_symbols} symbol errors");
        }
        if wrong_symbols == T1 {
            seen_exact[0] += 1;
        }
        if wrong_symbols == T1 + 1 {
            seen_exact[1] += 1;
        }
    }
    assert!(seen_exact[0] > 0 && seen_exact[1] > 0, "{seen_exact:?}");
}

#[test]
fn key_generation_weights() {
    let mut rng = Rng(105);
    let mut work = pke::Work::new();
    for _ in 0..reps(10) {
        let seed: [u8; 32] = random_bytes(&mut rng);
        let mut ek_seed = [0u8; 32];
        let (mut s, mut y, mut h) = ([0u64; VEC_WORDS], [0u64; VEC_WORDS], [0u64; VEC_WORDS]);
        pke::keygen(&seed, &mut ek_seed, &mut s, &mut y, &mut h, &mut work);
        let wy: u32 = y.iter().map(|w| w.count_ones()).sum();
        let wx: u32 = work.r1.iter().map(|w| w.count_ones()).sum();
        assert_eq!((wx, wy), (OMEGA as u32, OMEGA as u32));
    }
}
