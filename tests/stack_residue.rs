//! What the crate's operations leave on the stack (docs/WIPING.md).
//!
//! Each probe paints the stack below it, runs one operation in a function of its own, copies
//! the 64 KB below the caller's frame to the heap, and only then computes the secrets of that
//! operation itself (SHA-3 from the `sha3` crate, along the specification's chain) and looks
//! for them. So nothing it finds is the test's own copy: the painted region held no secret
//! before the operation, and the test's frame is above what is read.
//!
//! It looks for the 32-byte values of the chain (seed_KEM, seed_PKE, σ, seed_PKE.dk, m, K,
//! θ, K̄), the two SHAKE256 output streams the samplers read (XOF(seed_PKE.dk), from which y
//! and x are sampled, and XOF(θ), from which r2, e and r1 are), which are also what Keccak's
//! state holds after each squeeze, and, with `unstable-internals`, the supports of y, x and
//! r2. And it measures how deep each operation wrote: an operation that writes further below
//! its caller than the overwrite at its end reaches has left something there that the probe
//! may not recognise. That is what an unoptimised `sha3` or `keccak` does (README,
//! "Warnings: what the caller must do"), which the build script cannot see.
//!
//! The probes read memory below the stack pointer, which only a test may do (`unsafe`, and
//! outside the language's rules; this file is not part of the library, which forbids
//! `unsafe`). What they find depends on the compiler, the target and the profile: docs/WIPING.md
//! states the builds this was run in, and what this test cannot see (registers, the
//! caller's own copies, and anything beyond 64 KB below the caller).
//!
//! Adapted from the probes written for the crate's two independent reviews.
#![cfg(not(miri))]

use sad_hqc::{
    decapsulate, encapsulate, encapsulate_with, generate_key_pair, generate_key_pair_with,
    Ciphertext, DecapsulationKey, EncapsulationKey, ExpandedDecapsulationKey, SharedSecret,
};
use sha3::digest::{ExtendableOutput, Update, XofReader};
use sha3::{Digest, Sha3_256, Sha3_512, Shake256};
use std::collections::HashMap;

/// The window: how far below the caller the probe paints and reads.
const DEPTH: usize = 64 * 1024;
const PAINT: u8 = 0xA5;
/// A run of this many bytes of a secret counts as found.
const FOUND: usize = 8;
/// The overwrite at the end of each operation (`SCRUB_WORDS` 64-bit words in `src/lib.rs`):
/// keep the two equal.
const OVERWRITE: usize = 8 * 1024;
/// How far below its caller an operation may write: the overwrite, plus the operation's own
/// frame and the probe's wrapper above it (0.1 to 0.9 KB measured, docs/WIPING.md), with
/// margin. An operation that writes deeper has frames below what the overwrite reached.
const REACH: usize = OVERWRITE + 2 * 1024;

/// Overwrites the stack below the caller with a pattern.
#[inline(never)]
fn paint() {
    let mut a = [0u8; DEPTH + 8192];
    for b in a.iter_mut() {
        // SAFETY: a write to a live local.
        unsafe { core::ptr::write_volatile(b, PAINT) };
    }
    core::hint::black_box(&a);
}

/// Copies the `DEPTH` bytes below this function's marker (the stack grows downwards on
/// every target this runs on): the frames of calls that have returned.
#[inline(never)]
fn dead_stack(out: &mut [u8]) {
    let marker = 0u8;
    let top = core::hint::black_box(&marker as *const u8 as usize);
    for (i, o) in out.iter_mut().enumerate() {
        // SAFETY: none in the language's sense. `paint` touched these pages, so the reads
        // do not fault.
        *o = unsafe { core::ptr::read_volatile((top - 1 - i) as *const u8) };
    }
    out.reverse();
}

/// One operation: paint, run, copy what is below.
#[inline(never)]
fn snapshot(op: impl FnOnce()) -> Vec<u8> {
    let mut dead = vec![0u8; DEPTH];
    paint();
    op();
    dead_stack(&mut dead);
    dead
}

/// How far below the probe the deepest rewritten byte is.
fn deepest(dead: &[u8]) -> usize {
    dead.len() - dead.iter().position(|&b| b != PAINT).unwrap_or(dead.len())
}

/// The longest run of `needle` (from any of its offsets) found anywhere in `hay`: its
/// length, and how far below the probe it is.
fn longest_run(hay: &[u8], needle: &[u8]) -> (usize, usize) {
    if needle.len() < FOUND {
        return (0, 0);
    }
    let mut at: HashMap<&[u8], Vec<usize>> = HashMap::new();
    for (i, w) in hay.windows(FOUND).enumerate() {
        at.entry(w).or_default().push(i);
    }
    let mut best = (0, 0);
    for (j, w) in needle.windows(FOUND).enumerate() {
        for &i in at.get(w).map(Vec::as_slice).unwrap_or(&[]) {
            let n = hay[i..]
                .iter()
                .zip(&needle[j..])
                .take_while(|(a, b)| a == b)
                .count();
            if n > best.0 {
                best = (n, hay.len() - i);
            }
        }
    }
    best
}

fn shake(parts: &[&[u8]], out: &mut [u8]) {
    let mut x = Shake256::default();
    parts.iter().for_each(|p| Update::update(&mut x, p));
    x.finalize_xof().read(out);
}

fn sha512(parts: &[&[u8]]) -> [u8; 64] {
    let mut h = Sha3_512::new();
    parts.iter().for_each(|p| Digest::update(&mut h, p));
    h.finalize().into()
}

fn sha256(parts: &[&[u8]]) -> [u8; 32] {
    let mut h = Sha3_256::new();
    parts.iter().for_each(|p| Digest::update(&mut h, p));
    h.finalize().into()
}

/// The secrets of one key and one encapsulation: (name, bytes).
type Secrets = Vec<(&'static str, Vec<u8>)>;

/// By the specification's chain. The XOF streams are longer than what the samplers read
/// (2 x 330 x 3 bytes for y and x; 3 x 150 x 4 for r2, e and r1).
fn secrets(seed_kem: &[u8; 32], ek: &[u8], m: &[u8; 32], salt: &[u8; 16], ct: &[u8]) -> Secrets {
    let mut st = [0u8; 64];
    shake(&[seed_kem, &[32]], &mut st);
    let i = sha512(&[&st[..32], &[2]]);
    // seed_PKE.ek is the key's first 32 bytes: the chain here is the crate's
    assert_eq!(&i[32..], &ek[..32], "seed_PKE.ek");
    let hek = sha256(&[ek, &[1]]);
    let g = sha512(&[&hek, m, salt, &[0]]);
    let k_bar = sha256(&[&hek, &st[32..], ct, &[3]]);
    let mut xof_dk = vec![0u8; 15 * 136];
    shake(&[&i[..32]], &mut xof_dk);
    let mut xof_theta = vec![0u8; 20 * 136];
    shake(&[&g[32..]], &mut xof_theta);
    let mut s = vec![
        ("seed_KEM", seed_kem.to_vec()),
        ("seed_PKE", st[..32].to_vec()),
        ("sigma", st[32..].to_vec()),
        ("seed_PKE.dk", i[..32].to_vec()),
        ("m", m.to_vec()),
        ("K", g[..32].to_vec()),
        ("theta", g[32..].to_vec()),
        ("K-bar", k_bar.to_vec()),
        ("XOF(seed_PKE.dk)", xof_dk),
        ("XOF(theta)", xof_theta),
    ];
    supports(&mut s);
    s
}

/// The supports of y, x and r2, as 32-bit positions, 16-bit lanes and 16-bit word indices,
/// from the crate's own samplers (run after the copy was taken).
#[cfg(feature = "unstable-internals")]
fn supports(s: &mut Secrets) {
    use sad_hqc::internals::{keygen_supports, support2, KeygenSupports, OMEGA_R};
    let le32 = |v: &[u32]| -> Vec<u8> { v.iter().flat_map(|x| x.to_le_bytes()).collect() };
    let le16 = |v: &[u32], shift: u32| -> Vec<u8> {
        v.iter()
            .flat_map(|x| ((x >> shift) as u16).to_le_bytes())
            .collect()
    };
    let value = |name: &str| s.iter().find(|(n, _)| *n == name).expect(name).1.clone();
    let (seed_dk, theta) = (value("seed_PKE.dk"), value("theta"));
    let mut ks = Box::new(KeygenSupports::ZERO);
    keygen_supports(seed_dk[..].try_into().expect("32"), &mut ks);
    let mut r2 = [0u32; OMEGA_R];
    support2(theta[..].try_into().expect("32"), &mut r2);
    s.extend([
        ("y u32", le32(&ks.y)),
        ("y u16", le16(&ks.y, 0)),
        ("y word index u16", le16(&ks.y, 6)),
        ("x u32", le32(&ks.x)),
        ("x u16", le16(&ks.x, 0)),
        ("r2 u32", le32(&r2)),
        ("r2 u16", le16(&r2, 0)),
        ("r2 word index u16", le16(&r2, 6)),
    ]);
}

#[cfg(not(feature = "unstable-internals"))]
fn supports(_: &mut Secrets) {}

/// The values of key generation, and of an encapsulation.
const KEY: &[&str] = &[
    "seed_KEM",
    "seed_PKE",
    "sigma",
    "seed_PKE.dk",
    "XOF(seed_PKE.dk)",
    "y u32",
    "y u16",
    "y word index u16",
    "x u32",
    "x u16",
];
const ENC: &[&str] = &[
    "m",
    "K",
    "theta",
    "XOF(theta)",
    "r2 u32",
    "r2 u16",
    "r2 word index u16",
];
const REJ: &[&str] = &["K-bar"];

/// What one operation left: its name, how deep it wrote, and each value's longest run.
struct Left {
    op: &'static str,
    deepest: usize,
    runs: Vec<(&'static str, usize)>,
}

/// Prints one line for the operation and returns what it left.
fn report(op: &'static str, dead: &[u8], s: &Secrets, names: &[&[&str]]) -> Left {
    let rewritten = dead.iter().filter(|&&b| b != PAINT).count();
    let deepest = deepest(dead);
    let mut line = format!("{op}: {rewritten} B rewritten, to {deepest} B below the probe;");
    let mut runs = Vec::new();
    for (name, value) in s
        .iter()
        .filter(|(n, _)| names.iter().any(|l| l.contains(n)))
    {
        let (run, below) = longest_run(dead, value);
        if run >= FOUND {
            line += &format!(" FOUND {name} {run}/{} ({below} B below)", value.len());
        }
        runs.push((*name, run));
    }
    if runs.iter().all(|&(_, run)| run < FOUND) {
        line += " nothing";
    }
    println!("{line}");
    Left { op, deepest, runs }
}

/// What is wrong with what the operations left, one line each: a value found, an operation
/// that wrote beyond the overwrite's reach, or one that wrote to the end of the window.
fn problems(left: &[Left]) -> Vec<String> {
    let mut wrong = Vec::new();
    for l in left {
        for &(name, run) in &l.runs {
            if run >= FOUND {
                wrong.push(format!("{run} consecutive bytes of {name} after {}", l.op));
            }
        }
        if l.deepest + 1024 >= DEPTH {
            wrong.push(format!(
                "{} wrote to the end of the {DEPTH} B window: the probe cannot see all it left",
                l.op
            ));
        } else if l.deepest > REACH {
            wrong.push(format!(
                "{} wrote {} B below its caller, beyond the {OVERWRITE} B overwrite's reach \
                 (about {REACH} B): is sha3 or keccak compiled at opt-level 0? (README, \
                 \"Warnings: what the caller must do\")",
                l.op, l.deepest
            ));
        }
    }
    wrong
}

// The operations, each in a function of its own. "Moved": the result is moved to the heap,
// as a caller does who keeps it in a structure. "In place": the result is used where the
// operation returned it and dropped there, which wipes it: what is found after that was
// left by the crate's own frames.

type Pair = (EncapsulationKey, DecapsulationKey);

#[inline(never)]
fn keygen_moved(seed: &[u8; 32], out: &mut Option<Box<Pair>>) {
    *out = Some(Box::new(generate_key_pair(seed)));
}

#[inline(never)]
fn keygen_in_place(seed: &[u8; 32], out: &mut [u8]) {
    let pair = generate_key_pair(seed);
    out.copy_from_slice(&pair.0.as_bytes()[..32]);
}

/// The generator's bytes come from the heap, so the test puts no copy of them on the stack.
#[inline(never)]
fn keygen_with_in_place(source: &[u8], out: &mut [u8]) {
    let pair = generate_key_pair_with(|b| b.copy_from_slice(&source[..b.len()]));
    out.copy_from_slice(&pair.0.as_bytes()[..32]);
}

#[inline(never)]
fn from_bytes_expand_in_place(seed: &[u8; 32], out: &mut [u8]) {
    let key = DecapsulationKey::from_bytes(seed).expand();
    out.copy_from_slice(&key.encapsulation_key().as_bytes()[..32]);
}

#[inline(never)]
fn expand_moved(dk: &DecapsulationKey, out: &mut Option<Box<ExpandedDecapsulationKey>>) {
    *out = Some(Box::new(dk.expand()));
}

#[inline(never)]
fn encapsulation_key_in_place(dk: &DecapsulationKey, out: &mut [u8]) {
    out.copy_from_slice(&dk.encapsulation_key().as_bytes()[..32]);
}

#[inline(never)]
fn encaps_moved(
    ek: &EncapsulationKey,
    r: &[u8; 48],
    out: &mut Option<Box<(Ciphertext, SharedSecret)>>,
) {
    *out = Some(Box::new(encapsulate(ek, r).expect("valid key")));
}

#[inline(never)]
fn encaps_in_place(ek: &EncapsulationKey, r: &[u8; 48], out: &mut [u8]) {
    let result = encapsulate(ek, r);
    if let Ok(pair) = &result {
        out.copy_from_slice(pair.1.as_bytes());
    }
}

/// m and the salt come from the heap, in the two calls the crate makes.
#[inline(never)]
fn encaps_with_in_place(ek: &EncapsulationKey, source: &[u8], out: &mut [u8]) {
    let mut at = 0;
    let result = encapsulate_with(ek, |b| {
        b.copy_from_slice(&source[at..at + b.len()]);
        at += b.len();
    });
    if let Ok(pair) = &result {
        out.copy_from_slice(pair.1.as_bytes());
    }
}

#[inline(never)]
fn encaps_refused(ek: &EncapsulationKey, r: &[u8; 48], out: &mut [u8]) {
    out[0] = encapsulate(ek, r).is_err() as u8;
}

#[inline(never)]
fn decaps_moved(dk: &DecapsulationKey, ct: &Ciphertext, out: &mut Option<Box<SharedSecret>>) {
    *out = Some(Box::new(decapsulate(dk, ct)));
}

#[inline(never)]
fn decaps_in_place(dk: &DecapsulationKey, ct: &Ciphertext, out: &mut [u8]) {
    let ss = decapsulate(dk, ct);
    out.copy_from_slice(ss.as_bytes());
}

#[inline(never)]
fn decaps_method_in_place(dk: &DecapsulationKey, ct: &Ciphertext, out: &mut [u8]) {
    out.copy_from_slice(dk.decapsulate(ct).as_bytes());
}

#[inline(never)]
fn expanded_decaps_in_place(key: &ExpandedDecapsulationKey, ct: &Ciphertext, out: &mut [u8]) {
    let ss = key.decapsulate(ct);
    out.copy_from_slice(ss.as_bytes());
}

#[inline(never)]
fn expanded_decaps_moved(
    key: &ExpandedDecapsulationKey,
    ct: &Ciphertext,
    out: &mut Option<Box<SharedSecret>>,
) {
    *out = Some(Box::new(key.decapsulate(ct)));
}

const SEED: [u8; 32] = [
    0x9c, 0x1f, 0x4e, 0xa3, 0x55, 0xd0, 0x7b, 0x26, 0xe8, 0x31, 0x0a, 0xc4, 0x6f, 0x92, 0xbd, 0x17,
    0x48, 0xf5, 0x23, 0x8e, 0xd9, 0x60, 0x3b, 0xa7, 0x14, 0xcb, 0x72, 0x05, 0xee, 0x39, 0x86, 0x5d,
];

fn randomness() -> [u8; 48] {
    core::array::from_fn(|i| (i as u8).wrapping_mul(0x9D) ^ 0x3C)
}

/// What each public operation leaves below its caller: every entry point, both key forms,
/// moved and in-place results, a refused key and rejected ciphertexts.
fn probe() -> Vec<Left> {
    let r = randomness();
    let heap_seed = SEED.to_vec();
    let heap_r = r.to_vec();
    let mut pair = None;
    let mut small = vec![0u8; 32];

    let d_keygen_moved = snapshot(|| keygen_moved(&SEED, &mut pair));
    let (ek, dk) = *pair.take().expect("key pair");
    let d_keygen = snapshot(|| keygen_in_place(&SEED, &mut small));
    let d_keygen_with = snapshot(|| keygen_with_in_place(&heap_seed, &mut small));
    let d_expand = snapshot(|| from_bytes_expand_in_place(&SEED, &mut small));
    let mut expanded = None;
    let d_expand_moved = snapshot(|| expand_moved(&dk, &mut expanded));
    let expanded = expanded.take().expect("expanded key");
    let d_ek = snapshot(|| encapsulation_key_in_place(&dk, &mut small));
    assert_eq!(&small[..], &ek.as_bytes()[..32]);

    let mut enc = None;
    let d_encaps_moved = snapshot(|| encaps_moved(&ek, &r, &mut enc));
    let (ct, ss) = *enc.take().expect("ciphertext");
    let d_encaps = snapshot(|| encaps_in_place(&ek, &r, &mut small));
    assert_eq!(&small[..], ss.as_bytes());
    let d_encaps_with = snapshot(|| encaps_with_in_place(&ek, &heap_r, &mut small));
    assert_eq!(&small[..], ss.as_bytes());
    let mut bad = *ek.as_bytes();
    *bad.last_mut().expect("byte") |= 0x80;
    let bad = EncapsulationKey::from_bytes(&bad);
    let d_refused = snapshot(|| encaps_refused(&bad, &r, &mut small));
    assert_eq!(small[0], 1, "the key with a bit beyond n is refused");

    let mut out = None;
    let d_decaps_moved = snapshot(|| decaps_moved(&dk, &ct, &mut out));
    let d_decaps = snapshot(|| decaps_in_place(&dk, &ct, &mut small));
    assert_eq!(&small[..], ss.as_bytes());
    let d_decaps_method = snapshot(|| decaps_method_in_place(&dk, &ct, &mut small));
    let d_expanded = snapshot(|| expanded_decaps_in_place(&expanded, &ct, &mut small));
    assert_eq!(&small[..], ss.as_bytes());
    let mut out2 = None;
    let d_expanded_moved = snapshot(|| expanded_decaps_moved(&expanded, &ct, &mut out2));
    // rejected ciphertexts: one bit of u, and one bit of v, flipped
    let mut wrong_u = *ct.as_bytes();
    wrong_u[0] ^= 1;
    let wrong_u = Ciphertext::from_bytes(&wrong_u);
    let mut wrong_v = *ct.as_bytes();
    wrong_v[9000] ^= 0x10;
    let wrong_v = Ciphertext::from_bytes(&wrong_v);
    let d_rejected = snapshot(|| decaps_in_place(&dk, &wrong_u, &mut small));
    let rejected_u = small.clone();
    let d_rejected_expanded =
        snapshot(|| expanded_decaps_in_place(&expanded, &wrong_v, &mut small));
    let rejected_v = small.clone();

    // Only now are the secrets computed.
    let m: [u8; 32] = r[..32].try_into().expect("32");
    let salt: [u8; 16] = r[32..].try_into().expect("16");
    let s = secrets(&SEED, ek.as_bytes(), &m, &salt, ct.as_bytes());
    let su = secrets(&SEED, ek.as_bytes(), &m, &salt, wrong_u.as_bytes());
    let sv = secrets(&SEED, ek.as_bytes(), &m, &salt, wrong_v.as_bytes());
    let value = |s: &Secrets, name: &str| s.iter().find(|(n, _)| *n == name).expect(name).1.clone();
    assert_eq!(
        &value(&s, "K")[..],
        ss.as_bytes(),
        "K: the chain here is the crate's"
    );
    assert_eq!(
        value(&su, "K-bar"),
        rejected_u,
        "a flipped bit of u is rejected"
    );
    assert_eq!(
        value(&sv, "K-bar"),
        rejected_v,
        "a flipped bit of v is rejected"
    );

    /// (operation, what it left, its secrets, the names to look for)
    type Row<'a> = (&'static str, &'a [u8], &'a Secrets, &'a [&'a [&'a str]]);
    #[rustfmt::skip]
    let table: [Row; 17] = [
        ("generate_key_pair, result moved", &d_keygen_moved, &s, &[KEY]),
        ("generate_key_pair, in place", &d_keygen, &s, &[KEY]),
        ("generate_key_pair_with, in place", &d_keygen_with, &s, &[KEY]),
        ("from_bytes then expand, in place", &d_expand, &s, &[KEY]),
        ("expand, result moved", &d_expand_moved, &s, &[KEY]),
        ("DecapsulationKey::encapsulation_key", &d_ek, &s, &[KEY]),
        ("encapsulate, result moved", &d_encaps_moved, &s, &[ENC]),
        ("encapsulate, in place", &d_encaps, &s, &[ENC]),
        ("encapsulate_with, in place", &d_encaps_with, &s, &[ENC]),
        ("encapsulate to a refused key", &d_refused, &s, &[ENC]),
        ("decapsulate, result moved", &d_decaps_moved, &s, &[KEY, ENC, REJ]),
        ("decapsulate, in place", &d_decaps, &s, &[KEY, ENC, REJ]),
        ("DecapsulationKey::decapsulate, in place", &d_decaps_method, &s, &[KEY, ENC, REJ]),
        ("expanded key's decapsulate, in place", &d_expanded, &s, &[KEY, ENC, REJ]),
        ("expanded key's decapsulate, result moved", &d_expanded_moved, &s, &[KEY, ENC, REJ]),
        ("decapsulate of a rejected ciphertext (u), in place", &d_rejected, &su, &[KEY, ENC, REJ]),
        ("expanded key's decapsulate of a rejected ciphertext (v)", &d_rejected_expanded, &sv, &[KEY, ENC, REJ]),
    ];
    table
        .into_iter()
        .map(|(op, d, sec, names)| report(op, d, sec, names))
        .collect()
}

/// After every public operation: no run of 8 bytes or more of any of the secrets below the
/// caller, moved results included, and no write deeper than the overwrite reaches.
///
/// - the key types and the shared secret hold their bytes on the heap, so a move copies a
///   pointer (seed_KEM after a moved key pair, K after a moved result);
/// - θ and K̄ are written into buffers that are wiped, not returned by value;
/// - every public operation ends by overwriting the stack below it (`scrub_stack`), where
///   the compiler's spills of Keccak's state and of the decoders' registers were (seed_PKE
///   and K̄ among them), and this holds only if none of its frames went deeper.
///
/// The lines printed give how deep each operation wrote and what was found, so a failure
/// says what came back.
#[test]
fn what_the_operations_leave_below_their_caller() {
    let wrong = problems(&probe());
    assert!(
        wrong.is_empty(),
        "the stack below the caller (docs/WIPING.md): {wrong:#?}"
    );
}

// ---- a caller's generator that panics ----

/// The test's generator copies one byte at a time with volatile accesses, so that it leaves
/// at most one byte of what it wrote in a register; its source is made the same way. What
/// a caller leaves in registers is the caller's: the unwinder saves the registers on the
/// stack, below, and when the test's own copies went through vector registers
/// (`copy_from_slice`, `to_vec`) 8 bytes of m or seed_KEM were found there, 9 to 13 KB below
/// (docs/WIPING.md).
fn fill(b: &mut [u8], source: &[u8]) {
    for (d, s) in b.iter_mut().zip(source) {
        // SAFETY: a read of a live byte and a write to a live byte.
        unsafe { core::ptr::write_volatile(d, core::ptr::read_volatile(s)) };
    }
}

/// `n` bytes on the heap, byte i = i * 0x9D ^ `x`, written one at a time (volatile).
fn source(n: usize, x: u8) -> Vec<u8> {
    let mut v = vec![0u8; n];
    for (i, b) in v.iter_mut().enumerate() {
        // SAFETY: a write to a live byte.
        unsafe { core::ptr::write_volatile(b, (i as u8).wrapping_mul(0x9D) ^ x) };
    }
    v
}

/// Runs `f` 4 KB below the caller. What runs after `catch_unwind` has caught the panic (the
/// payload's drop, the allocator) reuses the stack just below it, where the operation's frame
/// was; this puts that frame out of its reach, so that what the probe sees is what the
/// unwinding left.
#[inline(never)]
fn below<R>(f: impl FnOnce() -> R) -> R {
    let pad = [0u8; 4096];
    core::hint::black_box(&pad);
    let r = f();
    core::hint::black_box(&pad);
    r
}

#[inline(never)]
fn encaps_with_panicking_rng(ek: &EncapsulationKey, source: &[u8]) -> bool {
    let mut calls = 0;
    std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        below(|| {
            encapsulate_with(ek, |b| {
                calls += 1;
                assert!(calls == 1, "the generator fails after m was drawn");
                fill(b, source);
            })
        })
    }))
    .is_err()
}

#[inline(never)]
fn keygen_with_panicking_rng(source: &[u8]) -> bool {
    std::panic::catch_unwind(|| {
        below(|| {
            generate_key_pair_with(|b| {
                fill(b, source);
                panic!("the generator fails after filling the seed");
            })
        })
    })
    .is_err()
}

/// A caller's generator that panics after it has written m (encapsulation) or seed_KEM (key
/// generation) into the crate's buffer: the buffer is wiped as the stack unwinds. Nothing
/// of the scheme has run yet, so these are the only secrets there.
#[test]
fn a_panicking_generator_leaves_no_randomness() {
    let (ek, _) = generate_key_pair(&SEED);
    // m and seed_KEM: values no code of this process has handled before
    let (heap_r, heap_seed) = (source(48, 0x5E), source(32, 0xC1));
    let previous = std::panic::take_hook();
    std::panic::set_hook(Box::new(|_| {}));
    let mut unwound = (false, false);
    let d_encaps = snapshot(|| unwound.0 = encaps_with_panicking_rng(&ek, &heap_r));
    let d_keygen = snapshot(|| unwound.1 = keygen_with_panicking_rng(&heap_seed));
    std::panic::set_hook(previous);
    assert_eq!(unwound, (true, true), "both generators panicked");
    let s: Secrets = vec![("m", heap_r[..32].to_vec()), ("seed_KEM", heap_seed)];
    let left = [
        report(
            "encapsulate_with, generator panics",
            &d_encaps,
            &s,
            &[&["m"]],
        ),
        report(
            "generate_key_pair_with, generator panics",
            &d_keygen,
            &s,
            &[&["seed_KEM"]],
        ),
    ];
    let found: Vec<_> = left
        .iter()
        .flat_map(|l| l.runs.iter().map(move |r| (l.op, r)))
        .filter(|(_, &(_, run))| run >= FOUND)
        .collect();
    assert!(found.is_empty(), "left after unwinding: {found:?}");
}

// ---- Reed-Solomon decoding alone (needs the `unstable-internals` feature) ----

#[cfg(feature = "unstable-internals")]
mod reed_solomon {
    use super::{longest_run, snapshot, PAINT};
    use sad_hqc::internals::rs_decode;

    fn gf_mul(mut a: u8, mut b: u8) -> u8 {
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

    /// The systematic codeword of `m`: parity (m(X) X^58 mod g(X)) in symbols 0..58, the
    /// message in 58..90, g(X) = (X + alpha)...(X + alpha^58), alpha = 0x03.
    fn encode(m: &[u8; 32]) -> [u8; 90] {
        let mut g = vec![1u8];
        let mut a = 1u8;
        for _ in 0..58 {
            a = gf_mul(a, 3);
            let mut next = vec![0u8; g.len() + 1];
            for (k, &c) in g.iter().enumerate() {
                next[k + 1] ^= c;
                next[k] ^= gf_mul(c, a);
            }
            g = next;
        }
        let mut rem = [0u8; 90];
        rem[58..].copy_from_slice(m);
        for top in (58..90).rev() {
            let c = rem[top];
            if c != 0 {
                for (k, &gk) in g.iter().enumerate() {
                    rem[top - 58 + k] ^= gf_mul(c, gk);
                }
            }
        }
        let mut cw = [0u8; 90];
        cw[..58].copy_from_slice(&rem[..58]);
        cw[58..].copy_from_slice(m);
        cw
    }

    /// S_i = r(alpha^(i+1)), i = 0..58.
    fn syndromes(r: &[u8; 90]) -> [u8; 58] {
        let mut out = [0u8; 58];
        let mut point = 1u8;
        for s in out.iter_mut() {
            point = gf_mul(point, 3);
            let mut acc = 0u8;
            for &c in r.iter().rev() {
                acc = gf_mul(acc, point) ^ c;
            }
            *s = acc;
        }
        out
    }

    /// The crate's public pad for the syndromes (src/rs.rs, SYN_PAD), recomputed.
    fn pad() -> [u8; 58] {
        let mut p = [0u8; 58];
        let mut x: u32 = 0x2545_F491;
        for b in p.iter_mut() {
            x ^= x << 13;
            x ^= x >> 17;
            x ^= x << 5;
            *b = (x >> 11) as u8;
        }
        p
    }

    #[inline(never)]
    fn rs_decode_in_place(received: &[u8; 90], out: &mut [u8]) {
        let mut m = [0u8; 32];
        rs_decode(&mut m, received);
        out.copy_from_slice(&m);
    }

    /// `rs::error_locator` keeps the 58 syndromes XORed with a public pad in a stack array,
    /// and wipes it before it returns. Neither the syndromes nor the padded syndromes may
    /// remain after RS.Decode.
    #[test]
    fn what_reed_solomon_decoding_leaves_below_its_caller() {
        const ERRORS: [(usize, u8); 5] =
            [(3, 0x51), (17, 0xA7), (40, 0x0C), (66, 0xFF), (89, 0x01)];
        let m: [u8; 32] = core::array::from_fn(|i| (i as u8).wrapping_mul(0x3B) ^ 0xC5);
        let cw = encode(&m);
        assert_eq!(syndromes(&cw), [0u8; 58], "a codeword's syndromes are zero");
        let mut r = cw;
        for (p, e) in ERRORS {
            r[p] ^= e;
        }
        let mut got = vec![0u8; 32];
        let dead = snapshot(|| rs_decode_in_place(&r, &mut got));
        assert_eq!(got, m, "five errors are corrected");

        let s = syndromes(&r);
        assert!(
            s.iter().filter(|&&b| b != 0).count() > 50,
            "the word has errors"
        );
        let padded: Vec<u8> = s.iter().zip(pad()).map(|(a, b)| a ^ b).collect();
        let painted = dead.iter().filter(|&&b| b == PAINT).count();
        let (plain, blinded) = (longest_run(&dead, &s).0, longest_run(&dead, &padded).0);
        println!(
            "rs_decode: {} B rewritten; syndromes {plain}/58, padded syndromes {blinded}/58",
            dead.len() - painted,
        );
        assert!(
            plain < 8 && blinded < 8,
            "syndromes remain below the caller of RS.Decode: {plain}, padded {blinded}"
        );
    }
}
