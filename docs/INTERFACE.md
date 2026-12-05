# Interface

```rust
pub const EK_BYTES: usize = 7_237;  DK_BYTES = 32;  CT_BYTES = 14_421;  SS_BYTES = 32;
pub const SEED_BYTES: usize = 32;   ENCAPS_RANDOMNESS_BYTES = 48;

pub fn generate_key_pair(seed_kem: &[u8; 32]) -> (EncapsulationKey, DecapsulationKey);
pub fn generate_key_pair_with(rng: impl FnMut(&mut [u8])) -> (EncapsulationKey, DecapsulationKey);
pub fn check(ek: &EncapsulationKey) -> Result<(), InvalidEncapsulationKey>;
pub fn encapsulate(ek: &EncapsulationKey, m_and_salt: &[u8; 48])
    -> Result<(Ciphertext, SharedSecret), InvalidEncapsulationKey>;
pub fn encapsulate_with(ek: &EncapsulationKey, rng: impl FnMut(&mut [u8]))
    -> Result<(Ciphertext, SharedSecret), InvalidEncapsulationKey>;
pub fn decapsulate(dk: &DecapsulationKey, ct: &Ciphertext) -> SharedSecret;

DecapsulationKey::{from_bytes, as_bytes, expand, encapsulation_key, decapsulate}
ExpandedDecapsulationKey::{decapsulate, encapsulation_key}
EncapsulationKey::{from_bytes, as_bytes, check}, Ciphertext::{from_bytes, as_bytes},
SharedSecret::as_bytes
```

- **Key generation is deterministic in seed_KEM.** seed_KEM is the specification's only
  key-generation randomness (HQC-KEM.Keygen step 1). `generate_key_pair_with` draws those 32
  bytes in one call.
- **Encapsulation randomness** is m (32 bytes), then salt (16 bytes): the specification's
  order. `encapsulate_with` draws them in two calls, as NIST's known-answer generator does.
- **Randomness** comes from a closure `FnMut(&mut [u8])`, which must fill the slice from a
  cryptographically secure generator, for example `|b| rng.fill_bytes(b)` with a `rand_core`
  generator, or `getrandom::fill`. If it panics, the bytes it has written into this crate's
  buffer are wiped as the stack unwinds ("[Wiping](WIPING.md)").
- **`check`** refuses an encapsulation key whose last byte has any of its top three bits
  set. Those bits would be coefficients n, n+1 and n+2 of s, which do not exist. The
  specification says nothing about them, and implementations differ, so refusing such keys
  makes the behaviour the same everywhere. `encapsulate` and `encapsulate_with` apply the
  check first, and draw no randomness for a refused key. Keys from `generate_key_pair`
  always pass. In a ciphertext, the same three bits of u are ignored by decryption. The
  re-encryption has them clear, so such a ciphertext is rejected implicitly: it decapsulates
  to J(H(ek), σ, c).
- **Two forms of decapsulation key.**
  - `DecapsulationKey` is the 32-byte seed. Decapsulating with it repeats key generation
    first (HQC-KEM.Decaps steps 1 to 6: one product in R and the samplers, about 0.50 ms).
  - `DecapsulationKey::expand` does that once and returns an `ExpandedDecapsulationKey` for
    repeated use. It holds ek, H(ek), σ, y, h and s, about 29 KB on the heap. The
    specification suggests exactly this ("can be mitigated by caching expanded keys").
  - Both forms give the same results (tested).
- **Decapsulation never fails.** A ciphertext that does not re-encrypt to itself gives the
  implicit-rejection secret J(H(ek), σ, c). To anyone without the key, it is
  indistinguishable from a real shared secret.
- **No function panics on any input.** The types fix every length, and every index is a
  constant or a loop counter over a fixed range. The compiled code does have panic paths:
  for bounds checks that cannot fail, and for allocation failure.
- **Secret types** (`DecapsulationKey`, `ExpandedDecapsulationKey`, `SharedSecret`) are not
  `Clone`. Their bytes live on the heap, so moving one moves a pointer. They wipe themselves
  on drop (`ZeroizeOnDrop`), and their `Debug` output is redacted. Public types
  (`EncapsulationKey`, `Ciphertext`) are `Clone + Eq`, and their bytes live on the heap.
- **Features:** none by default.
  - `unstable-internals` exposes the product, the samplers and the decoders, for the two
    examples and for step-level tests. It is not a stable interface and may change in any
    release. Cargo features are unified across a build, so any crate that enables it exposes
    these to every other crate of that build. Never enable it in a product build.
  - No feature turns the opt-level guard off, so `--all-features` enables
    `unstable-internals` only. The guard's opt-out is a rustc `--cfg`
    ("[Warnings](../README.md#warnings-what-the-caller-must-do)").
- **MSRV:** Rust 1.88.

There is no implementation of the RustCrypto `kem` traits yet (see "[What is not
done](LIMITS.md)").
