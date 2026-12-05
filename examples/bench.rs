//! Median times of key generation, encapsulation and decapsulation, and of their main
//! steps, on one core. A short run for docs/PERFORMANCE.md:
//! `cargo run --release -p sad-hqc --example bench --features unstable-internals [-- ROUNDS]`
//! (default 31 timed runs of each, after 3 untimed ones).
use std::hint::black_box;
use std::time::Instant;

use sad_hqc::internals as i;

fn median_us(rounds: usize, mut f: impl FnMut()) -> f64 {
    for _ in 0..3 {
        f();
    }
    let mut t: Vec<f64> = (0..rounds)
        .map(|_| {
            let s = Instant::now();
            f();
            s.elapsed().as_secs_f64() * 1e6
        })
        .collect();
    t.sort_by(|a, b| a.total_cmp(b));
    t[t.len() / 2]
}

fn main() {
    let rounds: usize = std::env::args()
        .nth(1)
        .and_then(|a| a.parse().ok())
        .unwrap_or(31)
        .max(1);
    let mut ctr = 0u8;
    let mut rng = |b: &mut [u8]| {
        for x in b.iter_mut() {
            ctr = ctr.wrapping_mul(29).wrapping_add(71);
            *x = ctr;
        }
    };
    let (ek, dk) = sad_hqc::generate_key_pair_with(&mut rng);
    let expanded = dk.expand();
    let (ct, _ss) = sad_hqc::encapsulate_with(&ek, &mut rng).expect("valid key");
    let mut seed = [7u8; 32];
    // A process on this machine runs slower for its first tenths of a second
    // (as in this project's other benchmarks): warm up for half a second first.
    let warm = Instant::now();
    while warm.elapsed().as_millis() < 500 {
        black_box(expanded.decapsulate(&ct));
    }

    let kg = median_us(rounds, || {
        seed[0] = seed[0].wrapping_add(1);
        black_box(sad_hqc::generate_key_pair(&seed));
    });
    let en = median_us(rounds, || {
        black_box(sad_hqc::encapsulate(&ek, &[seed[0]; 48]).expect("valid key"));
    });
    let de = median_us(rounds, || {
        black_box(sad_hqc::decapsulate(&dk, &ct));
    });
    let dx = median_us(rounds, || {
        black_box(expanded.decapsulate(&ct));
    });
    let ex = median_us(rounds, || {
        black_box(dk.expand());
    });

    let mut work = i::Work::new();
    let mut a = [0u64; i::VEC_WORDS];
    let mut b = [0u64; i::VEC_WORDS];
    for (k, (x, y)) in a.iter_mut().zip(b.iter_mut()).enumerate() {
        *x = (k as u64).wrapping_mul(0x9E37_79B9_7F4A_7C15);
        *y = (k as u64).wrapping_mul(0xBF58_476D_1CE4_E5B9);
    }
    a[i::VEC_WORDS - 1] &= (1 << 37) - 1;
    b[i::VEC_WORDS - 1] &= (1 << 37) - 1;
    let mut out = [0u64; i::VEC_WORDS];
    let mul = median_us(rounds, || {
        i::mul(&mut out, black_box(&a), black_box(&b), &mut work.mul);
    });
    let mut ks = i::KeygenSupports::ZERO;
    let s1 = median_us(rounds, || {
        i::keygen_supports(black_box(&seed), &mut ks);
    });
    let mut sup = [0u32; i::OMEGA_R];
    let s2 = median_us(rounds, || {
        i::support2(black_box(&seed), &mut sup);
    });
    let vfs = median_us(rounds, || {
        i::vector_from_support(&mut out, black_box(&sup));
    });
    let word = [0x5A5A_5A5A_5A5A_5A5Au64; i::N1N2_WORDS];
    let mut syms = [0u8; i::N1];
    let rmd = median_us(rounds, || {
        i::rm_decode(&mut syms, black_box(&word));
    });
    let mut msg = [0u8; 32];
    let rsd = median_us(rounds, || {
        i::rs_decode(&mut msg, black_box(&syms));
    });

    println!("median of {rounds} runs, microseconds");
    println!("keygen                       {kg:9.1}");
    println!("encapsulate                  {en:9.1}");
    println!("decapsulate (32-byte key)    {de:9.1}");
    println!("decapsulate (expanded key)   {dx:9.1}");
    println!("expand key                   {ex:9.1}");
    println!("  product in R               {mul:9.1}");
    println!("  SampleSupport1 (y and x)   {s1:9.1}");
    println!("  SampleSupport2 (one)       {s2:9.1}");
    println!("  vector from support (150)  {vfs:9.1}");
    println!("  dRM decode (90 blocks)     {rmd:9.1}");
    println!("  RS decode                  {rsd:9.1}");
}
