//! The HQC team's official v5.1.0 vectors for HQC-5 (tag v5.1.0 of
//! https://gitlab.com/pqc-hqc/hqc, commit 06567ccbad10580d78dd7863b15d23f41076d57f): all 100
//! known-answer records and every value of the worked example, from the digest files in
//! `vectors/` (made by `tools/extract-digests.py`; docs/TESTS.md). When the full
//! known-answer file is present in this workspace (the validation suite keeps a copy), every
//! byte of every record is compared as well.

use super::drbg::{hex, Drbg};
use crate::params::*;
use crate::poly::{self, Vect};
use crate::sample::KeygenSupports;
use crate::{hash, pke, rm, rs, sample};
use sha3::{Digest, Sha3_256};

const KAT_DIGESTS: &str = include_str!("../../vectors/PQCkemKAT_32.rsp.digests");
const EXAMPLE_DIGESTS: &str = include_str!("../../vectors/intermediates_values.digests");
/// SHA-256 of the files the digests were made from (as docs/PROVENANCE.md gives
/// them).
const KAT_SOURCE_SHA256: &str = "e5066df4ec3dbe012d60a4a66ce5e0c2f1996d11af8a8eb66333f15b51095edb";
const EXAMPLE_SOURCE_SHA256: &str =
    "9b1f4baae29a7f6661481e694d805789e40066ddf9b0cb186cc26d4491bb2dd8";

/// A digest file's second line names its source file and that file's SHA-256, exactly as
/// `tools/extract-digests.py` writes it. This binds the shipped digests to the upstream
/// file only together with a rerun of that tool on it (docs/TESTS.md, "Verifying the known
/// answers"); the test alone checks that the header was not edited.
fn assert_source_line(digests: &str, file: &str, sha256: &str) {
    assert_eq!(
        digests.lines().nth(1),
        Some(format!("# source: {file}, SHA-256 {sha256}").as_str()),
        "the digest file's source line"
    );
}

fn sha3_hex(b: &[u8]) -> String {
    Sha3_256::digest(b)
        .iter()
        .map(|x| format!("{x:02x}"))
        .collect()
}

fn to_hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

struct Record {
    count: usize,
    seed: [u8; 48],
    pk_digest: String,
    sk: Vec<u8>,
    ct_digest: String,
    ss: Vec<u8>,
}

fn records() -> Vec<Record> {
    assert_source_line(
        KAT_DIGESTS,
        "kats/ref/hqc-5/PQCkemKAT_32.rsp",
        KAT_SOURCE_SHA256,
    );
    KAT_DIGESTS
        .lines()
        .filter(|l| !l.starts_with('#') && !l.is_empty())
        .map(|l| {
            let f: Vec<&str> = l.split(' ').collect();
            assert_eq!(f.len(), 6);
            Record {
                count: f[0].parse().unwrap(),
                seed: hex(f[1]).try_into().unwrap(),
                pk_digest: f[2].to_string(),
                sk: hex(f[3]),
                ct_digest: f[4].to_string(),
                ss: hex(f[5]),
            }
        })
        .collect()
}

/// The known-answer generator (NIST's PQCgenKAT_kem with the team's KEM): randombytes_init
/// with the record's seed; key generation draws seed_KEM (32 bytes); encapsulation draws m
/// (32) then salt (16) in two calls.
fn run_record(
    seed: &[u8; 48],
) -> (
    crate::EncapsulationKey,
    crate::DecapsulationKey,
    crate::Ciphertext,
    crate::SharedSecret,
) {
    let mut drbg = Drbg::new(seed);
    let (ek, dk) = crate::generate_key_pair_with(|b| drbg.fill(b));
    let (ct, ss) = crate::encapsulate_with(&ek, |b| drbg.fill(b)).unwrap();
    (ek, dk, ct, ss)
}

#[test]
fn kat_request_seeds_are_nists_generator() {
    // PQCgenKAT_kem: randombytes_init(0, 1, ..., 47), then 100 draws of 48 bytes.
    let entropy: [u8; 48] = core::array::from_fn(|i| i as u8);
    let mut d = Drbg::new(&entropy);
    let recs = records();
    assert_eq!(recs.len(), 100);
    for (i, r) in recs.iter().enumerate() {
        assert_eq!(r.count, i);
        let mut s = [0u8; 48];
        d.fill(&mut s);
        assert_eq!(s, r.seed, "seed {i}");
    }
}

/// How much of the Reed-Solomon decoder the official records exercise: the number of
/// symbols the Reed-Muller decoder gets wrong in each record's decryption (the scheme's own
/// noise). Deterministic; the counts are recorded in docs/TESTS.md.
#[test]
fn kat_reed_solomon_coverage() {
    let mut work = pke::Work::new();
    let mut histogram = std::collections::BTreeMap::new();
    for r in records() {
        let (ek, dk, ct, _) = run_record(&r.seed);
        let key = dk.expand();
        assert_eq!(key.encapsulation_key(), ek);
        let c = ct.as_bytes();
        let mut u = [0u64; VEC_WORDS];
        poly::from_bytes(&mut u, c[..VEC_BYTES].try_into().unwrap());
        let mut v = [0u64; N1N2_WORDS];
        for (w, b) in v
            .iter_mut()
            .zip(c[VEC_BYTES..VEC_BYTES + N1N2_BYTES].chunks(8))
        {
            *w = u64::from_le_bytes(b.try_into().unwrap());
        }
        let mut m = [0u8; 32];
        pke::decrypt(&mut m, &key.inner.y, &u, &v, &mut work);
        let mut sent = [0u8; N1];
        rs::encode(&mut sent, &m);
        let mut uy = [0u64; VEC_WORDS];
        poly::mul(&mut uy, &u, &key.inner.y, &mut work.mul);
        for (a, b) in v.iter_mut().zip(uy.iter()) {
            *a ^= b;
        }
        let mut got = [0u8; N1];
        rm::decode(&mut got, &v);
        let wrong = sent.iter().zip(got.iter()).filter(|(a, b)| a != b).count();
        *histogram.entry(wrong).or_insert(0usize) += 1;
    }
    eprintln!("symbol errors per official decryption: {histogram:?}");
    // 95 records reach the Reed-Solomon decoder without error, 5 with one wrong symbol.
    assert_eq!(histogram.into_iter().collect::<Vec<_>>(), [(0, 95), (1, 5)]);
}

#[test]
fn kat_all_100_records() {
    let mut checks = 0;
    for r in records() {
        let (ek, dk, ct, ss) = run_record(&r.seed);
        assert_eq!(sha3_hex(ek.as_bytes()), r.pk_digest, "pk {}", r.count);
        assert_eq!(dk.as_bytes().to_vec(), r.sk, "sk {}", r.count);
        assert_eq!(sha3_hex(ct.as_bytes()), r.ct_digest, "ct {}", r.count);
        assert_eq!(ss.as_bytes().to_vec(), r.ss, "ss {}", r.count);
        // the official private key decapsulates the official ciphertext, both ways
        assert_eq!(crate::decapsulate(&dk, &ct).as_bytes().to_vec(), r.ss);
        assert_eq!(dk.expand().decapsulate(&ct).as_bytes().to_vec(), r.ss);
        checks += 6;
    }
    assert_eq!(checks, 600);
}

/// Every byte of every record of the full upstream file, when the environment variable
/// `SAD_HQC_KAT_FILE` names it (the file `kats/ref/hqc-5/PQCkemKAT_32.rsp` of the HQC
/// team's tag v5.1.0; docs/TESTS.md, "Verifying the known answers"). Without it the test is
/// skipped; with `SAD_HQC_REQUIRE_FULL_KAT=1` a missing file fails it instead.
#[test]
fn kat_full_file_when_present() {
    let path = std::env::var("SAD_HQC_KAT_FILE").unwrap_or_default();
    let Ok(text) = std::fs::read_to_string(&path) else {
        assert!(
            std::env::var("SAD_HQC_REQUIRE_FULL_KAT").as_deref() != Ok("1"),
            "SAD_HQC_REQUIRE_FULL_KAT=1 and the full known-answer file is not at {path}"
        );
        eprintln!("full known-answer file not present ({path}); digests only");
        return;
    };
    eprintln!("full known-answer file: {path}");
    let mut fields = std::collections::HashMap::new();
    let mut done = 0;
    let check = |f: &std::collections::HashMap<String, String>| {
        let seed: [u8; 48] = hex(&f["seed"]).try_into().unwrap();
        let (ek, dk, ct, ss) = run_record(&seed);
        assert_eq!(ek.as_bytes().to_vec(), hex(&f["pk"]));
        assert_eq!(dk.as_bytes().to_vec(), hex(&f["sk"]));
        assert_eq!(ct.as_bytes().to_vec(), hex(&f["ct"]));
        assert_eq!(ss.as_bytes().to_vec(), hex(&f["ss"]));
        let ct_off = crate::Ciphertext::from_bytes(&hex(&f["ct"]).try_into().unwrap());
        let dk_off = crate::DecapsulationKey::from_bytes(&hex(&f["sk"]).try_into().unwrap());
        assert_eq!(
            crate::decapsulate(&dk_off, &ct_off).as_bytes().to_vec(),
            hex(&f["ss"])
        );
    };
    for line in text.lines() {
        let line = line.trim();
        if let Some((k, v)) = line.split_once(" = ") {
            if k == "count" && fields.contains_key("ss") {
                check(&fields);
                done += 1;
                fields.clear();
            }
            fields.insert(k.to_string(), v.to_lowercase());
        }
    }
    if fields.contains_key("ss") {
        check(&fields);
        done += 1;
    }
    assert_eq!(done, 100);
}

enum Val {
    Bytes(Vec<u8>),
    Text(String),
}

fn vec_bytes(v: &Vect) -> Vec<u8> {
    let mut b = [0u8; VEC_BYTES];
    poly::to_bytes(&mut b, v);
    b.to_vec()
}

fn words_bytes(v: &[u64]) -> Vec<u8> {
    let mut b = vec![0u8; 8 * v.len()];
    poly::words_to_bytes(&mut b, v);
    b
}

fn poly_text(name: &str, p: &[u8]) -> String {
    if p[0] == 1 && p[1..].iter().all(|&c| c == 0) {
        format!("{name}(x) = 1")
    } else {
        format!("{name}(x) = {p:?}")
    }
}

/// Every value of the worked example, computed here, in the order of the example's file.
fn worked_example() -> Vec<(&'static str, Val)> {
    use Val::*;
    let line = |label: &str| -> String {
        EXAMPLE_DIGESTS
            .lines()
            .find_map(|l| l.strip_prefix(&format!("{label}\t")))
            .unwrap()
            .to_string()
    };
    let seed_kem: [u8; 32] = hex(&line("seed_kem")).try_into().unwrap();
    let m: [u8; 32] = hex(&line("m")).try_into().unwrap();
    let salt: [u8; 16] = hex(&line("salt")).try_into().unwrap();

    let mut work = pke::Work::new();
    // Keygen
    let mut xof = hash::Xof::new(&[&seed_kem, &[32u8]]);
    let mut seed_pke = [0u8; 32];
    let mut sigma = [0u8; 32];
    xof.read(&mut seed_pke);
    xof.read(&mut sigma);
    let (mut seed_dk, mut seed_ek) = ([0u8; 32], [0u8; 32]);
    pke::split_seed(&seed_pke, &mut seed_dk, &mut seed_ek);
    let mut sup = KeygenSupports::ZERO;
    sup.sample(&mut hash::Xof::new(&[&seed_dk]));
    let (mut y, mut x, mut h, mut s) = (
        [0u64; VEC_WORDS],
        [0u64; VEC_WORDS],
        [0u64; VEC_WORDS],
        [0u64; VEC_WORDS],
    );
    sample::vector_from_support(&mut y, &sup.y);
    sample::vector_from_support(&mut x, &sup.x);
    let (mut s2, mut y2, mut h2, mut seed_ek2) = (
        [0u64; VEC_WORDS],
        [0u64; VEC_WORDS],
        [0u64; VEC_WORDS],
        [0u8; 32],
    );
    pke::keygen(
        &seed_pke,
        &mut seed_ek2,
        &mut s2,
        &mut y2,
        &mut h2,
        &mut work,
    );
    pke::expand_h(&mut h, &seed_ek);
    poly::mul(&mut s, &h, &y, &mut work.mul);
    for (a, b) in s.iter_mut().zip(x.iter()) {
        *a ^= b;
    }
    assert_eq!((s, y, h, seed_ek), (s2, y2, h2, seed_ek2));
    let (ek, dk) = crate::generate_key_pair(&seed_kem);
    let ek_bytes = ek.as_bytes().to_vec();
    assert_eq!(ek_bytes[..32], seed_ek);
    assert_eq!(ek_bytes[32..], vec_bytes(&s)[..]);

    // Encaps, step by step
    let mut hek = [0u8; 32];
    hash::h(&[ek.as_bytes()], &mut hek);
    let mut g = [0u8; 64];
    hash::g(&[&hek, &m, &salt], &mut g);
    let k: [u8; 32] = g[..32].try_into().unwrap();
    let theta: [u8; 32] = g[32..].try_into().unwrap();
    let mut rs_cw = [0u8; N1];
    rs::encode(&mut rs_cw, &m);
    let mut cw = [0u64; N1N2_WORDS];
    rm::encode(&mut cw, &rs_cw);
    let mut tx = hash::Xof::new(&[&theta]);
    let (mut sr2, mut se, mut sr1) = ([0u32; OMEGA_R], [0u32; OMEGA_E], [0u32; OMEGA_R]);
    sample::sample_support2(&mut tx, &mut sr2);
    sample::sample_support2(&mut tx, &mut se);
    sample::sample_support2(&mut tx, &mut sr1);
    let (mut r1, mut r2, mut e) = ([0u64; VEC_WORDS], [0u64; VEC_WORDS], [0u64; VEC_WORDS]);
    sample::vector_from_support(&mut r1, &sr1);
    sample::vector_from_support(&mut r2, &sr2);
    sample::vector_from_support(&mut e, &se);
    let mut sr2e = [0u64; VEC_WORDS];
    poly::mul(&mut sr2e, &s, &r2, &mut work.mul);
    for (a, b) in sr2e.iter_mut().zip(e.iter()) {
        *a ^= b;
    }
    let (mut u, mut v) = ([0u64; VEC_WORDS], [0u64; N1N2_WORDS]);
    pke::encrypt(&mut u, &mut v, &h, &s, &m, &theta, &mut work);
    let mut rnd = [0u8; 48];
    rnd[..32].copy_from_slice(&m);
    rnd[32..].copy_from_slice(&salt);
    let (ct, ss) = crate::encapsulate(&ek, &rnd).unwrap();
    let ct_bytes = ct.as_bytes().to_vec();
    assert_eq!(ct_bytes[..VEC_BYTES], vec_bytes(&u)[..]);
    assert_eq!(
        ct_bytes[VEC_BYTES..VEC_BYTES + N1N2_BYTES],
        words_bytes(&v)[..]
    );
    assert_eq!(ss.as_bytes(), &k);

    // Decaps, step by step
    let mut uy = [0u64; VEC_WORDS];
    poly::mul(&mut uy, &u, &y, &mut work.mul);
    let mut word = [0u64; N1N2_WORDS];
    for (w, (a, b)) in word.iter_mut().zip(v.iter().zip(uy.iter())) {
        *w = a ^ b;
    }
    let mut symbols = [0u8; N1];
    rm::decode(&mut symbols, &word);
    let syn = rs::syndromes(&symbols);
    let sig = rs::error_locator(&syn);
    let z = rs::evaluator(&syn, &sig);
    let pos = rs::error_positions(&sig);
    let mut m2 = [0u8; 32];
    rs::decode(&mut m2, &symbols);
    let mut m3 = [0u8; 32];
    pke::decrypt(&mut m3, &y, &u, &v, &mut work);
    assert_eq!(m2, m3);
    let mut g2 = [0u8; 64];
    hash::g(&[&hek, &m2, &salt], &mut g2);
    let theta2: [u8; 32] = g2[32..].try_into().unwrap();
    let mut rs_cw2 = [0u8; N1];
    rs::encode(&mut rs_cw2, &m2);
    let mut cw2 = [0u64; N1N2_WORDS];
    rm::encode(&mut cw2, &rs_cw2);
    let (mut u2, mut v2) = ([0u64; VEC_WORDS], [0u64; N1N2_WORDS]);
    pke::encrypt(&mut u2, &mut v2, &h, &s, &m2, &theta2, &mut work);
    let mut kbar = [0u8; 32];
    crate::rejection_key(&hek, &sigma, ct.as_bytes(), &mut kbar);
    let ss2 = crate::decapsulate(&dk, &ct);
    let errors = if pos.iter().all(|&p| p == 0) {
        "none (no errors detected in message positions)".to_string()
    } else {
        format!("{pos:?}")
    };
    let syn_text = syn
        .iter()
        .map(|x| x.to_string())
        .collect::<Vec<_>>()
        .join(" ");

    let b = |x: &[u8]| Bytes(x.to_vec());
    let trunc = |x: &Vect| Bytes(words_bytes(&x[..N1N2_WORDS]));
    vec![
        ("N", Text(format!("{N}   N1: {N1}   N2: {}   OMEGA: {OMEGA}   OMEGA_R: {OMEGA_R}   Failure rate: 2^-256   Sec: 256 bits", 8 * N2_BYTES))),
        ("seed_dk", b(&seed_dk)),
        ("seed_ek", b(&seed_ek)),
        ("y", b(&vec_bytes(&y))),
        ("x", b(&vec_bytes(&x))),
        ("h", b(&vec_bytes(&h))),
        ("s", b(&vec_bytes(&s))),
        ("seed_kem", b(&seed_kem)),
        ("seed_pke", b(&seed_pke)),
        ("ek_pke", b(&ek_bytes)),
        ("dk_pke", b(&seed_dk)),
        // ENCAPS
        ("Reed-Solomon code word", b(&rs_cw)),
        ("Concatenated code word", b(&words_bytes(&cw))),
        ("h", b(&vec_bytes(&h))),
        ("s", b(&vec_bytes(&s))),
        ("r1", b(&vec_bytes(&r1))),
        ("r2", b(&vec_bytes(&r2))),
        ("e", b(&vec_bytes(&e))),
        ("Truncate(s.r2 + e)", trunc(&sr2e)),
        ("u", b(&vec_bytes(&u))),
        ("v", b(&words_bytes(&v))),
        ("ek_kem", b(&ek_bytes)),
        ("m", b(&m)),
        ("salt", b(&salt)),
        ("H(ek_kem)", b(&hek)),
        ("theta", b(&theta)),
        ("c_kem", b(&ct_bytes)),
        ("K", b(ss.as_bytes())),
        // DECAPS
        ("seed_dk", b(&seed_dk)),
        ("seed_ek", b(&seed_ek)),
        ("y", b(&vec_bytes(&y))),
        ("x", b(&vec_bytes(&x))),
        ("h", b(&vec_bytes(&h))),
        ("s", b(&vec_bytes(&s))),
        ("seed_kem", b(dk.as_bytes())),
        ("seed_pke", b(&seed_pke)),
        ("sigma", b(&sigma)),
        ("ek_pke", b(dk.encapsulation_key().as_bytes())),
        ("dk_pke", b(&seed_dk)),
        ("u", b(&ct_bytes[..VEC_BYTES])),
        ("v", b(&ct_bytes[VEC_BYTES..VEC_BYTES + N1N2_BYTES])),
        ("y", b(&vec_bytes(&y))),
        ("Truncate(u.y)", trunc(&uy)),
        ("v - Truncate(u.y)", b(&words_bytes(&word))),
        ("The syndromes", Text(syn_text)),
        ("The error locator polynomial", Text(poly_text("sigma", &sig))),
        ("The polynomial", Text(poly_text("Z", &z))),
        ("Error locations / magnitudes", Text(errors)),
        ("Reed-Muller decoding result (the input for the Reed-Solomon decoding algorithm)", b(&symbols)),
        ("Reed-Solomon code word", b(&rs_cw2)),
        ("Concatenated code word", b(&words_bytes(&cw2))),
        ("h", b(&vec_bytes(&h))),
        ("s", b(&vec_bytes(&s))),
        ("r1", b(&vec_bytes(&r1))),
        ("r2", b(&vec_bytes(&r2))),
        ("e", b(&vec_bytes(&e))),
        ("Truncate(s.r2 + e)", trunc(&sr2e)),
        ("u", b(&vec_bytes(&u2))),
        ("v", b(&words_bytes(&v2))),
        ("c_kem", b(&ct_bytes)),
        ("m_prime", b(&m2)),
        ("H(ek_pke)", b(&hek)),
        ("K_prime_candidate", b(&g2[..32])),
        ("theta_prime", b(&theta2)),
        ("c_prime.u", b(&vec_bytes(&u2))),
        ("c_prime.v", b(&words_bytes(&v2))),
        ("salt_prime", b(&ct_bytes[VEC_BYTES + N1N2_BYTES..])),
        ("K_bar", b(&kbar)),
        ("K_prime", b(ss2.as_bytes())),
        ("ss_encaps", b(ss.as_bytes())),
        ("ss_decaps", b(ss2.as_bytes())),
    ]
}

#[test]
fn worked_example_every_value() {
    assert_source_line(
        EXAMPLE_DIGESTS,
        "kats/ref/hqc-5/intermediates_values",
        EXAMPLE_SOURCE_SHA256,
    );
    let ours = worked_example();
    let file: Vec<(&str, &str)> = EXAMPLE_DIGESTS
        .lines()
        .filter(|l| !l.starts_with('#'))
        .map(|l| l.split_once('\t').unwrap())
        .collect();
    assert_eq!(file.len(), 71);
    assert_eq!(ours.len(), file.len());
    for ((label, val), (flabel, fval)) in ours.iter().zip(file.iter()) {
        assert_eq!(label, flabel);
        match val {
            Val::Text(t) => assert_eq!(t, fval, "{label}"),
            Val::Bytes(b) => {
                if let Some(d) = fval.strip_prefix("sha3-256:") {
                    let (dig, len) = d.split_once(':').unwrap();
                    assert_eq!(b.len(), len.parse::<usize>().unwrap(), "{label} length");
                    assert_eq!(sha3_hex(b), dig, "{label}");
                } else {
                    assert_eq!(to_hex(b), *fval, "{label}");
                }
            }
        }
    }
}
