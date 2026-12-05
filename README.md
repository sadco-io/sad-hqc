# sad-hqc

HQC-5 ("HQC-256", NIST security category 5) key encapsulation, as the HQC team's
specification **version 5.1 of 2026-11-09** defines it, in portable Rust: `no_std` (with
`alloc`), `#![forbid(unsafe_code)]`, two dependencies (`sha3`, `zeroize`). It is written to
run in constant time; on Apple silicon that needs the caller to set DIT, and on recent Intel
cores the operating system to set DOITM. **Version 0.0.1, not audited, two timing tests
open** (below).

| | Bytes |
|---|---|
| Encapsulation key `ek` = seed_PKE.ek ‖ s | 7,237 |
| Decapsulation key `dk` = seed_KEM (the v5.1 default form) | 32 |
| Ciphertext = u ‖ v ‖ salt | 14,421 |
| Shared secret | 32 |

## Usage

```toml
[dependencies]
sad-hqc = "0.0.1"

# Required in the Cargo.toml of your workspace root (see "Warnings: what the caller must do"):
[profile.dev.package.sad-hqc]
opt-level = 3
[profile.dev.package.sha3]
opt-level = 3
[profile.dev.package.keccak]
opt-level = 3
```

```rust,ignore
// `fill` must fill the slice from a cryptographically secure generator,
// for example `|b: &mut [u8]| getrandom::fill(b).unwrap()`.
let (ek, dk) = sad_hqc::generate_key_pair_with(&mut fill);

// The sender, from the encapsulation key's bytes.
let ek = sad_hqc::EncapsulationKey::from_bytes(ek.as_bytes());
let (ct, ss_sender) = sad_hqc::encapsulate_with(&ek, &mut fill)?; // refuses an invalid key

// The receiver. Decapsulation never fails: a bad ciphertext gives an unrelated secret.
let ss_receiver = sad_hqc::decapsulate(&dk, &ct);
assert_eq!(ss_sender.as_bytes(), ss_receiver.as_bytes());
```

## Status

HQC was selected by NIST in March 2025; there is no FIPS 207, not even a draft. This crate
implements the team's v5.1 text. If FIPS 207 differs, this crate will not interoperate with
it, and a new version will follow the standard. One reviewer, who wrote none of the crate,
reviewed it three times within the project, and a fourth, outside review re-examined the
product's timing findings; no person outside the project has reviewed it, and there is no
audit. Not for production use without your own review.

| Evidence | Result | Where |
|---|---|---|
| Official known answers, HQC-5 v5.1.0 | all 100 records, every byte of the full file, all 71 values of the worked example | [TESTS.md](docs/TESTS.md) (check them yourself) |
| Differential against an independently written v5.1 implementation | 1,818,068,092 comparisons, 0 mismatches, at this version's code; parts rerun on AArch64 macOS give byte-identical outputs | [HISTORY.md](docs/HISTORY.md) |
| Literal transcriptions of the specification's algorithms | every part (samplers, codes, product, F_256) agrees | [TESTS.md](docs/TESTS.md) |
| Assembly check: every branch, select, indexed access, register shift and multiply reached from the operations has a checked reason | 15,266 entries, 0 problems: AArch64 macOS, x86-64 cross build, x86-64 Linux (also natively, 5,553 items, on this package), six optimisation levels, rustc 1.100.0; one secret-dependent branch (probability 2^-341.71) | [ASSEMBLY.md](docs/ASSEMBLY.md) |
| Stack probe after every operation (17 paths) | no secret run of 8 bytes or more below the caller, in release (five levels) and the prescribed debug profile, AArch64 macOS and x86-64 Linux, natively on this package | [WIPING.md](docs/WIPING.md) |
| Whole-operation timing, 21 tests, AMD EPYC 9R45, 276 processes | no difference; a class slower throughout by about 40 ns (key generation, 1.33 ms), 55 ns (encapsulation, 2.44 ms), 60 to 95 ns (decapsulation, 3.6 to 5.0 ms) would have been flagged | [TIMING.md](docs/TIMING.md) |
| Step timing: Reed-Solomon and Reed-Muller decoding, vector from a support, samplers | no difference detected; each decoding and vector test with its planted control seen (the samplers had no planted control) | [TIMING.md](docs/TIMING.md) |
| **Step timing: the carry-less product** | **open**: the fixed inputs about 60 to 90 ns slower (of 1.03 ms) in two sessions, about 15 ns slower in two later phases of the second, no difference detected in the other runs and phases | [TIMING.md](docs/TIMING.md#the-carry-less-product-open) |

The timing figures are measurements inside one process on one processor model. A difference
below those stated is not excluded, and none of this is a proof of constant-time behaviour.

## Warnings: what the caller must do

Every operation on the decapsulation key, the message, the shared secret and the
intermediate values of decapsulation runs with fixed control flow and fixed memory
addresses, with no division and no shift by a secret amount. The one exception: key
generation's sampler continues past its fixed 330 candidates with probability 2^-341.71. On
some processors that is not enough. **Around every call that handles a secret** (key
generation, `DecapsulationKey::expand`, encapsulation, decapsulation):

- **Apple silicon (macOS, iOS): set PSTATE.DIT.** Without it, Reed-Solomon decoding's time
  varies by up to about 20 ns of 11 µs with the number of errors it corrects, and the
  product's multiplications are not guaranteed constant-time. Call
  `timingsafe_enable_if_supported()` and afterwards `timingsafe_restore_if_supported()`
  (macOS 15.2, iOS 18.2 and later), or, when `hw.optional.arm.FEAT_DIT` is 1, run `msr DIT,
  #1` and a speculation barrier, and restore the previous value afterwards. This version's
  decoder has not been measured with DIT set ([DIT.md](docs/DIT.md)).
- **Other AArch64 (Linux):** the same with `msr DIT, #1` when `getauxval(AT_HWCAP)` has
  `HWCAP_DIT`.
- **x86-64, Intel from Ice Lake and Gracemont:** integer multiplication and the other
  instructions used are data-independent only with `IA32_UARCH_MISC_CTL[DOITM]` set, which
  is the operating system's choice. Only one AMD processor model was measured.
- **Compile this crate, `sha3` and `keccak` with optimisation: the three profile lines under
  "Usage", in every debug profile.** Cargo compiles dependencies at opt-level 0 by default,
  and then the operations leave secrets on the stack below what the crate overwrites. The
  crate refuses to compile itself at opt-level 0, but it cannot see how `sha3` and `keccak`
  are compiled: run `cargo test -p sad-hqc` in your workspace, whose stack probe fails if
  they are unoptimised. The guard, what it cannot see, its opt-out (a `--cfg`, never for
  real keys), and `cargo doc`, `cargo package` and `cargo publish` with it:
  [BUILD.md](docs/BUILD.md).
- **Give each call at least 10 KB of free stack below the caller's frame.** Each operation
  ends by overwriting the 8 KB below its own frame with zeros. On a target without stack
  probes (bare-metal Arm, among others) nothing checks that the stack is that deep
  ([WIPING.md](docs/WIPING.md)).
- **Other architectures** (32-bit Arm, RISC-V and others) have not been examined. Some cores
  multiply in a data-dependent time (Cortex-M3, for one).
- **Another compiler, or other dependency versions than those under "Dependencies":** rerun
  `cargo test -p sad-hqc` and the assembly check (`tools/asm-check.py`). The check covers
  each profile as cargo builds it by default; other profile settings (codegen units, LTO,
  `target-cpu`, or a debug build with incremental compilation off, `CARGO_INCREMENTAL=0`,
  as some CI setups set it) compile other code, which nobody has reviewed
  ([ASSEMBLY.md](docs/ASSEMBLY.md#the-builds)).
  `core::hint::black_box`, which keeps masks from becoming branches, is a hint, not a
  guarantee.

The crate does not set DIT for you: that needs `unsafe`, which it forbids. A guard to write
in your application is described in [DIT.md](docs/DIT.md#setting-dit).

## Known limits

- **The carry-less product's two step tests are open.** In the release-candidate session the
  product took about 60 to 90 ns longer (of 1.03 ms, across several thresholds, including
  near the median) for an all-zero operand than for a random one, and for a clustered support
  than for a spread one. The rerun in a new session with the same binary detected no
  difference, nor did the two earlier sessions whose control was seen. A diagnostic in a
  further new session found it again at the same size in its first phase, then about 15 ns
  in the next two, then no difference detected. The rule written before the runs keeps the
  tests open until the difference is explained. Its cause is not identified. The product
  has no operand-dependent branch, address or shift, but it is not excluded that its time
  depends on the positions of a secret support. Decapsulation of a ciphertext with u = 0 or
  with one nonzero word of u, which a sender can make, passed its tests, but in a phase
  where the product's own tests also showed nothing ([TIMING.md](docs/TIMING.md)).
- **One x86-64 processor model** (AMD EPYC 9R45, Zen 5, boost off), rustc 1.100.0, one
  operating system. No Intel core, with or without DOITM.
- **DIT is not set by the crate**, and this decoder has not been measured with DIT set.
- **Each operation needs 10 KB of stack** and 119 to 169 KB of heap.
- **What is not wiped:** values left in registers, the caller's own buffers and copies (the
  seed and randomness it passes, what it copies out of `as_bytes()`), and anything when the
  process aborts (`panic = "abort"`, allocation failure) ([WIPING.md](docs/WIPING.md)).
- **The opt-level guard is incomplete**: it sees only this crate's own level.
- **The checks covered the dependency versions below**; a dependent gets what cargo
  resolves.
- **Not audited.** Only HQC-5. No RustCrypto `kem` traits yet. No link test on a bare-metal
  target. The full list: [LIMITS.md](docs/LIMITS.md).

## Interface

```rust,ignore
pub fn generate_key_pair(seed_kem: &[u8; 32]) -> (EncapsulationKey, DecapsulationKey);
pub fn generate_key_pair_with(rng: impl FnMut(&mut [u8])) -> (EncapsulationKey, DecapsulationKey);
pub fn check(ek: &EncapsulationKey) -> Result<(), InvalidEncapsulationKey>;
pub fn encapsulate(ek: &EncapsulationKey, m_and_salt: &[u8; 48])
    -> Result<(Ciphertext, SharedSecret), InvalidEncapsulationKey>;
pub fn encapsulate_with(ek: &EncapsulationKey, rng: impl FnMut(&mut [u8]))
    -> Result<(Ciphertext, SharedSecret), InvalidEncapsulationKey>;
pub fn decapsulate(dk: &DecapsulationKey, ct: &Ciphertext) -> SharedSecret;
// DecapsulationKey::expand gives an ExpandedDecapsulationKey (about 29 KB) for repeated use.
```

- Randomness comes from a closure that must fill the slice from a cryptographically secure
  generator. Key generation is deterministic in its 32-byte seed.
- `check`, which encapsulation applies first, refuses a key whose last byte has any of its
  top three bits set (coefficients beyond n). Decapsulation never fails: a ciphertext that
  does not re-encrypt to itself gives the implicit-rejection secret.
- No function panics on any input. Secret types are not `Clone`, keep their bytes on the
  heap, wipe themselves on drop, and print no byte in `Debug`.
- Feature `unstable-internals` (off by default) exposes internal steps for the examples and
  tests. It is not a stable interface; never enable it in a product build.
- Full description: [INTERFACE.md](docs/INTERFACE.md).

## Dependencies

- `sha3` 0.10.9 or later 0.10 (without default features, with `zeroize`, without `asm`) and
  `zeroize` 1.7 or later 1.x (without default features).
- **Checked with:** `sha3` 0.10.9, `keccak` 0.1.6, `zeroize` 1.9.2, `digest` 0.10.7,
  `block-buffer` 0.10.4, `crypto-common` 0.1.7, `generic-array` 0.14.7, `typenum` 1.20.1,
  `cpufeatures` 0.2.17 and `libc` 0.2.191 on AArch64, `version_check` 0.9.5 at build time.
  The tests also pass with `zeroize` 1.7.0. Cargo gives a dependent the newest compatible
  releases; their compiled code was not read here. To build exactly what was checked, pin
  them in your own `Cargo.lock` (`cargo update -p keccak --precise 0.1.6`, and so on).
- `#![forbid(unsafe_code)]` covers this crate only; `zeroize`, `keccak` and `generic-array`
  contain `unsafe` code, which was not examined (the assembly check reads the compiled code
  of theirs that the operations reach).

**Minimum Rust version:** 1.88.

## Provenance

Written from the v5.1 specification. No HQC implementation's code was read, nor any code
under any licence for the constant-time techniques; nothing GPL, LGPL or AGPL was read or
used. The known answers ship as digests of the team's public-domain files at tag `v5.1.0`;
their hashes, and every shipped file's origin, are in [PROVENANCE.md](docs/PROVENANCE.md)
and [NOTICE](NOTICE). The points of the text that needed a decision are in
[SPEC-NOTES.md](docs/SPEC-NOTES.md).

## Documentation and reports

[docs/](docs/README.md) holds the detail behind this README. The per-run timing reports, the
rules written before each run, and the commands to reproduce them are in the repository's
`validation/` directory, which is not in this package. Security reports:
[SECURITY.md](SECURITY.md). Changes: [CHANGELOG.md](CHANGELOG.md).

## License

Licensed under either of the MIT license ([LICENSE-MIT](LICENSE-MIT)) or the Apache License,
Version 2.0 ([LICENSE-APACHE](LICENSE-APACHE)), at your option. The files in `vectors/` are
derived from the HQC team's public-domain release (`vectors/LICENSE`).

Unless you explicitly state otherwise, any contribution intentionally submitted for
inclusion in the work by you, as defined in the Apache-2.0 license, shall be dual licensed
as above, without any additional terms or conditions.
