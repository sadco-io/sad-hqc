//! HQC-5 ("HQC-256", NIST security category 5) key encapsulation, exactly as the HQC team's
//! specification **version 5.1 of 2026-11-09** defines it (HQC-KEM over HQC-PKE, section 3,
//! with the parameters of section 4), in portable Rust: `no_std` (with `alloc`),
//! `#![forbid(unsafe_code)]` (this crate only), no direct dependency but `sha3` and
//! `zeroize`. It refuses to compile at opt-level 0, and it needs `sha3` and `keccak`
//! optimised too: in a debug profile, set opt-level 3 for all three packages (below, "Any
//! target").
//!
//! | | Bytes |
//! |---|---|
//! | [`EncapsulationKey`] (public) = seed_PKE.ek ‖ s | [`EK_BYTES`] = 7,237 |
//! | [`DecapsulationKey`] (secret) = seed_KEM, the v5.1 default form | [`DK_BYTES`] = 32 |
//! | [`Ciphertext`] = u ‖ v ‖ salt | [`CT_BYTES`] = 14,421 |
//! | [`SharedSecret`] | [`SS_BYTES`] = 32 |
//!
//! **Status: not audited.** HQC has no NIST standard yet (FIPS 207 has no draft); this crate
//! implements the team's v5.1 text and passes its official known answers. A FIPS 207 that
//! differs from v5.1 will not interoperate with it. Read the README's "Status" before use.
//!
//! # Example
//!
//! ```
//! // In a real program the randomness comes from the operating system's CSPRNG.
//! # let mut counter = 0u8;
//! # let mut os_random = |buf: &mut [u8]| for b in buf { counter = counter.wrapping_add(41); *b = counter; };
//! let (ek, dk) = sad_hqc::generate_key_pair_with(&mut os_random);
//!
//! // The sender: from the encapsulation key alone.
//! let ek = sad_hqc::EncapsulationKey::from_bytes(ek.as_bytes());
//! let (ct, ss_sender) = sad_hqc::encapsulate_with(&ek, &mut os_random)?;
//!
//! // The receiver.
//! let ct = sad_hqc::Ciphertext::from_bytes(ct.as_bytes());
//! let ss_receiver = sad_hqc::decapsulate(&dk, &ct);
//! assert_eq!(ss_sender.as_bytes(), ss_receiver.as_bytes());
//! # Ok::<(), sad_hqc::InvalidEncapsulationKey>(())
//! ```
//!
//! # Interface
//!
//! - [`generate_key_pair`] from a 32-byte seed_KEM (deterministic: seed_KEM is the only
//!   randomness of key generation), or [`generate_key_pair_with`] drawing it from a closure.
//! - [`encapsulate`] with the 48 random bytes m ‖ salt (32 + 16, drawn in that order by the
//!   specification and by its known-answer generator), or [`encapsulate_with`]. Both apply
//!   [`check`] to the key first and refuse a key that fails it.
//! - [`decapsulate`] with the 32-byte key, which expands it first (key generation again: one
//!   product in R and the samplers), or [`ExpandedDecapsulationKey::decapsulate`] with a key
//!   expanded once by [`DecapsulationKey::expand`] for repeated use. Decapsulation never
//!   fails: a ciphertext that does not re-encrypt to itself gives the implicit-rejection
//!   secret J(H(ek), σ, c), indistinguishable from a real one to whoever lacks the key.
//! - Randomness is taken from a closure `FnMut(&mut [u8])` that must fill the slice with
//!   bytes from a cryptographically secure generator (for example
//!   `|b| rng.fill_bytes(b)` with any `rand_core` generator, or `getrandom::fill`).
//!
//! # The key check
//!
//! [`check`] refuses an encapsulation key whose last byte has any of its top three bits set:
//! those bits would be coefficients n, n+1, n+2 of s, which a vector of length n = 57,637
//! does not have. The specification does not say what to do with them, implementations
//! differ, and whoever holds the private key rejects every ciphertext made with such a key;
//! refusing it makes the behaviour independent of the implementation. In a ciphertext the
//! same bits of u are ignored by decryption, and as the re-encryption has them clear, the
//! ciphertext is rejected implicitly.
//!
//! # Constant time: what the caller must do
//!
//! Every operation on the decapsulation key, the message, the shared secret, the sampled
//! vectors and the values of decapsulation runs with fixed control flow and fixed memory
//! addresses, and uses no division and no shift by a secret amount; every mask made from
//! secret data leaves through one barrier. The one exception is the key-generation
//! sampler's continuation loop, which runs with probability 2^-341.71. The compiled code is
//! checked instruction by instruction (docs/ASSEMBLY.md) for AArch64 macOS, an
//! x86-64 cross build and x86-64 Linux at opt-levels 1, 2, 3, s and z and the dev profile
//! prescribed below ("Any target"), with one compiler version (rustc 1.100.0): every branch, select,
//! indexed access, shift by a register and multiply in every function the operations
//! reach (this crate's, and the parts of `keccak`, `sha3`, `zeroize` and the standard
//! library they run) has a reason the check accepts. It does not enter the allocator,
//! `memcpy`/`memset`, the panic functions or unwinding; docs/ASSEMBLY.md says what that leaves.
//!
//! That is not enough on every processor. **The caller must, around every call into this
//! crate that handles a secret** (key generation, [`DecapsulationKey::expand`],
//! encapsulation, decapsulation):
//!
//! - **Apple silicon (macOS, iOS): set PSTATE.DIT.** Without it the cores' timing depends on
//!   data values: measured on an Apple M5, Reed-Solomon decoding takes up to about 20 ns
//!   (of 11 µs) more or less depending on how many symbol errors it corrects, in diagnostic
//!   runs of 2 x 10^4 measurements (docs/DIT.md), and the integer
//!   multiplications of the carry-less product are not guaranteed constant-time. This
//!   version's decoder has not been measured with DIT set. Use
//!   `timingsafe_enable_if_supported()` and `timingsafe_restore_if_supported()` (macOS 15.2,
//!   iOS 18.2 and later), or `msr DIT, #1` followed by a speculation barrier when
//!   `hw.optional.arm.FEAT_DIT` is 1, and restore the previous value afterwards (docs/DIT.md,
//!   "Setting DIT").
//! - **Other AArch64 (Linux):** the same with `msr DIT, #1` when `getauxval(AT_HWCAP)` has
//!   `HWCAP_DIT`. Whether a given core needs it is not known here; set it.
//! - **x86-64, Intel from Ice Lake and Gracemont:** integer multiplication and the other
//!   instructions used are data-independent only with `IA32_UARCH_MISC_CTL[DOITM]` set, which
//!   is the operating system's choice. Older Intel cores need nothing. AMD: no public
//!   statement was found; what one AMD EPYC (Zen 5) showed is in docs/TIMING.md (and
//!   docs/LIMITS.md).
//! - **Any target:** compile this crate, `sha3` and `keccak` with optimisation. Cargo's debug
//!   profile compiles dependencies at opt-level 0. Unoptimised, they are not checked, and the
//!   operations write 18 to 19 KB below their caller instead of about 4 KB, beyond the
//!   overwrite at their end ("Wiping"), where the probe finds the samplers' XOF output. In
//!   the `Cargo.toml` of your workspace root set (the test profile inherits it):
//!
//!   ```toml
//!   [profile.dev.package.sad-hqc]
//!   opt-level = 3
//!   [profile.dev.package.sha3]
//!   opt-level = 3
//!   [profile.dev.package.keccak]
//!   opt-level = 3
//!   ```
//!
//!   This crate refuses to compile at opt-level 0: its build script sees the profile's level
//!   and an opt-level in `RUSTFLAGS`. It cannot see the level of `sha3` and `keccak`; this
//!   crate's stack probe, `cargo test -p sad-hqc` in your workspace, fails when they are
//!   unoptimised. docs/BUILD.md says what else the guard cannot see, and gives the
//!   opt-out for debugging this crate, `--cfg sad_hqc_dangerous_allow_opt_level_0`.
//! - **Stack:** each operation needs about 9 KB of free stack below its caller's frame,
//!   8 KB of it the overwrite at its end ("Wiping"). On a target without stack probes
//!   (bare-metal Arm, for one) less than that means memory below the stack is overwritten
//!   with zeros. docs/WIPING.md gives the measured figures.
//! - **Other architectures** (32-bit Arm, RISC-V, others): not examined. The source has no
//!   secret-dependent branch or index, but nothing checked the compiled code, and some cores
//!   (Cortex-M3, for one) multiply in a data-dependent time.
//!
//! Safe Rust can neither set DIT nor control which secret values the compiler keeps in
//! memory, so this crate does not do it for you.
//!
//! # Wiping
//!
//! Wiped (with `zeroize`, volatile writes): a [`DecapsulationKey`] and an
//! [`ExpandedDecapsulationKey`] when dropped (seed, σ, y; and the copies of public values
//! beside them); a [`SharedSecret`] when dropped; every secret buffer this crate owns in an
//! operation (the sampled supports and vectors, products, decoded words and symbols, the
//! message, θ, K and the rejection key, the XOF output buffers and the hash input buffers)
//! before the operation returns; the Keccak states (by `sha3`'s `zeroize` feature). The
//! secret types hold their bytes on the heap, so a move copies a pointer.
//!
//! The compiler also keeps copies of secrets in registers and in stack slots it spills them
//! to, which safe Rust cannot wipe. So each public operation ends by overwriting the 8 KB of
//! stack below its frame. That this covers what the operations leave is shown by a probe
//! (`tests/stack_residue.rs`) in the builds docs/WIPING.md names, with `sha3` and
//! `keccak` optimised ("Any target"), not guaranteed by the language. If the caller's
//! generator panics in [`generate_key_pair_with`] or [`encapsulate_with`], the bytes it has
//! written are wiped as the stack unwinds. Not wiped: registers, the caller's buffers
//! (seeds, randomness), and anything when the process aborts (`panic = "abort"`, allocation
//! failure). Encapsulation keys and ciphertexts are public and are not wiped.
//!
//! # Features
//!
//! None by default. `unstable-internals` exposes the product, the samplers and the decoders
//! for the examples and for step-level tests; it is not a stable interface and must never be
//! enabled in a product build. No feature turns the opt-level guard off ("Any target").
#![cfg_attr(not(test), no_std)]
#![forbid(unsafe_code)]

// The opt-level guard (build.rs). Not under rustdoc, so that this crate's documentation
// builds are not refused. The opt-out is a rustc flag, not a feature, so that no dependency
// and no `--all-features` can turn it on.
#[cfg(all(
    not(sad_hqc_opt_level_checked),
    not(sad_hqc_dangerous_allow_opt_level_0),
    not(doc)
))]
compile_error!(
    "sad-hqc's build script did not run, so nothing checked that this crate is compiled with \
     optimisation (it does not support opt-level 0). Build it with cargo, or, in a build \
     system that does not run build scripts, compile sad-hqc, sha3 and keccak at opt-level 1 \
     or above and pass  --cfg sad_hqc_opt_level_checked  to sad-hqc to say so. See \
     sad-hqc's README, \"Warnings: what the caller must do\"."
);
#[cfg(all(
    sad_hqc_opt_level_0 = "profile",
    not(sad_hqc_dangerous_allow_opt_level_0),
    not(doc)
))]
compile_error!(
    "sad-hqc is being compiled at opt-level 0, which it does not support: unoptimised code \
     leaves secrets on the stack beyond what the crate overwrites, and it is not checked. A \
     debug profile compiles dependencies at opt-level 0 unless told otherwise, so add all three \
     of these to the Cargo.toml of your workspace root (the test profile inherits them):  \
     [profile.dev.package.sad-hqc] opt-level = 3  [profile.dev.package.sha3] opt-level = 3  \
     [profile.dev.package.keccak] opt-level = 3  , or build with --release. This check sees \
     only sad-hqc's own level: sha3 and keccak at opt-level 0 are not refused, and leave \
     secrets on the stack. See sad-hqc's README, \"Warnings: what the caller must do\"."
);
#[cfg(all(
    sad_hqc_opt_level_0 = "rustflags",
    not(sad_hqc_dangerous_allow_opt_level_0),
    not(doc)
))]
compile_error!(
    "sad-hqc is being compiled at opt-level 0, which it does not support, because the last \
     opt-level flag in RUSTFLAGS (or build.rustflags, or a [target] rustflags) is \
     -C opt-level=0, and rustc takes the last one. Remove it. See sad-hqc's README, \
     \"Warnings: what the caller must do\"."
);

extern crate alloc;

use alloc::boxed::Box;
use zeroize::Zeroize;

mod ct;
mod gf;
mod hash;
mod params;
mod pke;
mod poly;
mod rm;
mod rs;
mod sample;

#[cfg(test)]
mod tests;

use params::{MSG_BYTES, N1N2_BYTES, N1N2_WORDS, SALT_BYTES, VEC_BYTES, VEC_WORDS};
use poly::{zeroed, Vect};

/// Bytes of an encapsulation key: seed_PKE.ek || s.
pub const EK_BYTES: usize = params::EK_BYTES;
/// Bytes of a decapsulation key: seed_KEM.
pub const DK_BYTES: usize = params::DK_BYTES;
/// Bytes of a ciphertext: u || v || salt.
pub const CT_BYTES: usize = params::CT_BYTES;
/// Bytes of a shared secret.
pub const SS_BYTES: usize = params::SS_BYTES;
/// Bytes of the key-generation seed (seed_KEM).
pub const SEED_BYTES: usize = params::SEED_BYTES;
/// Bytes of the encapsulation randomness: m (32) || salt (16).
pub const ENCAPS_RANDOMNESS_BYTES: usize = MSG_BYTES + SALT_BYTES;

/// An encapsulation key (public): seed_PKE.ek (32 bytes) || s (7,205 bytes).
#[derive(Clone, PartialEq, Eq)]
pub struct EncapsulationKey {
    bytes: Box<[u8; EK_BYTES]>,
}

/// A decapsulation key in the specification's v5.1 form: seed_KEM (secret), held on the
/// heap so that moving the key moves a pointer. Wiped when dropped. Any 32 bytes are a valid
/// key.
pub struct DecapsulationKey {
    seed: Box<[u8; DK_BYTES]>,
}

/// A decapsulation key expanded for repeated use (about 29 KB on the heap): the
/// encapsulation key and H(ek), σ, y, h and s. Wiped when dropped. Made by
/// [`DecapsulationKey::expand`]; it gives the same results as the 32-byte key, without
/// repeating key generation in every decapsulation.
pub struct ExpandedDecapsulationKey {
    inner: Box<Expanded>,
}

struct Expanded {
    ek: Box<[u8; EK_BYTES]>,
    hek: [u8; 32],
    sigma: [u8; MSG_BYTES],
    y: Box<Vect>,
    h: Box<Vect>,
    s: Box<Vect>,
}

impl Drop for Expanded {
    fn drop(&mut self) {
        self.ek.zeroize();
        self.hek.zeroize();
        self.sigma.zeroize();
        self.y.zeroize();
        self.h.zeroize();
        self.s.zeroize();
    }
}

/// A ciphertext (public): u (7,205 bytes) || v (7,200 bytes) || salt (16 bytes).
#[derive(Clone, PartialEq, Eq)]
pub struct Ciphertext {
    bytes: Box<[u8; CT_BYTES]>,
}

/// A shared secret (32 bytes, held on the heap so that moving it moves a pointer). Wiped
/// when dropped. Compare shared secrets in constant time if you compare them at all: this
/// type has no `==`.
pub struct SharedSecret {
    bytes: Box<[u8; SS_BYTES]>,
}

/// [`check`] refused an encapsulation key: its last byte has bits set beyond coefficient
/// n - 1 of s. The only error of this crate.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct InvalidEncapsulationKey;

impl core::fmt::Display for InvalidEncapsulationKey {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("HQC-5 encapsulation key has bits set beyond coefficient n - 1")
    }
}

impl core::error::Error for InvalidEncapsulationKey {}

impl core::fmt::Debug for DecapsulationKey {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("DecapsulationKey(..)")
    }
}

impl core::fmt::Debug for ExpandedDecapsulationKey {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("ExpandedDecapsulationKey(..)")
    }
}

impl core::fmt::Debug for SharedSecret {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("SharedSecret(..)")
    }
}

impl zeroize::ZeroizeOnDrop for DecapsulationKey {}
impl zeroize::ZeroizeOnDrop for ExpandedDecapsulationKey {}
impl zeroize::ZeroizeOnDrop for SharedSecret {}

impl core::fmt::Debug for EncapsulationKey {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("EncapsulationKey(..)")
    }
}

impl core::fmt::Debug for Ciphertext {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("Ciphertext(..)")
    }
}

impl EncapsulationKey {
    /// The key as received. Not checked here: [`check`] (which [`encapsulate`] applies).
    #[must_use]
    pub fn from_bytes(bytes: &[u8; EK_BYTES]) -> Self {
        let mut b = zeroed::<u8, EK_BYTES>();
        b.copy_from_slice(bytes);
        EncapsulationKey { bytes: b }
    }

    /// The key's bytes, seed_PKE.ek ‖ s.
    #[must_use]
    pub fn as_bytes(&self) -> &[u8; EK_BYTES] {
        &self.bytes
    }

    /// Same as [`check`].
    ///
    /// # Errors
    ///
    /// [`InvalidEncapsulationKey`] if bits beyond coefficient n - 1 of s are set.
    pub fn check(&self) -> Result<(), InvalidEncapsulationKey> {
        check(self)
    }
}

/// The public-key validity rule (crate documentation, "The key check"): the bits of s
/// beyond coefficient n - 1 (the top three bits of the key's last byte) must be zero.
/// Encapsulation keys made by [`generate_key_pair`] always pass. Runs on public data only.
///
/// # Errors
///
/// [`InvalidEncapsulationKey`] if any of those bits is set.
pub fn check(ek: &EncapsulationKey) -> Result<(), InvalidEncapsulationKey> {
    match ek.bytes.last() {
        Some(&b) if b & !params::LAST_BYTE_MASK == 0 => Ok(()),
        _ => Err(InvalidEncapsulationKey),
    }
}

impl DecapsulationKey {
    /// The key from its 32 bytes (seed_KEM). Every value is valid. The caller's array is
    /// not wiped.
    #[must_use]
    pub fn from_bytes(seed_kem: &[u8; DK_BYTES]) -> Self {
        let mut seed = zeroed::<u8, DK_BYTES>();
        seed.copy_from_slice(seed_kem);
        DecapsulationKey { seed }
    }

    /// The key's 32 bytes (secret).
    #[must_use]
    pub fn as_bytes(&self) -> &[u8; DK_BYTES] {
        &self.seed
    }

    /// Recomputes the key pair from the seed (key generation: one product in R), for
    /// repeated decapsulation. Handles the secret: see the crate documentation, "Constant
    /// time: what the caller must do".
    #[must_use]
    pub fn expand(&self) -> ExpandedDecapsulationKey {
        let mut work = pke::Work::new();
        let key = expand(&self.seed, &mut work);
        drop(work);
        scrub_stack();
        key
    }

    /// The matching encapsulation key (recomputed: key generation again).
    #[must_use]
    pub fn encapsulation_key(&self) -> EncapsulationKey {
        self.expand().encapsulation_key()
    }

    /// Same as [`decapsulate`].
    #[must_use]
    pub fn decapsulate(&self, ct: &Ciphertext) -> SharedSecret {
        decapsulate(self, ct)
    }
}

impl Drop for DecapsulationKey {
    fn drop(&mut self) {
        self.seed.zeroize();
    }
}

impl ExpandedDecapsulationKey {
    /// The matching encapsulation key (a copy).
    #[must_use]
    pub fn encapsulation_key(&self) -> EncapsulationKey {
        EncapsulationKey {
            bytes: self.inner.ek.clone(),
        }
    }

    /// HQC-KEM.Decaps after its step 5 (the key pair is already expanded), with implicit
    /// rejection as [`decapsulate`].
    #[must_use]
    pub fn decapsulate(&self, ct: &Ciphertext) -> SharedSecret {
        let mut work = pke::Work::new();
        let ss = decaps_expanded(&self.inner, &ct.bytes, &mut work);
        drop(work);
        scrub_stack();
        ss
    }
}

impl Ciphertext {
    /// The ciphertext as received. Every value is accepted; one that was not made by
    /// encapsulation to the matching key decapsulates to the implicit-rejection secret.
    #[must_use]
    pub fn from_bytes(bytes: &[u8; CT_BYTES]) -> Self {
        let mut b = zeroed::<u8, CT_BYTES>();
        b.copy_from_slice(bytes);
        Ciphertext { bytes: b }
    }

    /// The ciphertext's bytes, u ‖ v ‖ salt.
    #[must_use]
    pub fn as_bytes(&self) -> &[u8; CT_BYTES] {
        &self.bytes
    }
}

impl SharedSecret {
    /// The secret's 32 bytes.
    #[must_use]
    pub fn as_bytes(&self) -> &[u8; SS_BYTES] {
        &self.bytes
    }
}

impl Drop for SharedSecret {
    fn drop(&mut self) {
        self.bytes.zeroize();
    }
}

/// HQC-KEM.Keygen with the given seed_KEM: (ek_KEM, dk_KEM = seed_KEM). The seed must be 32
/// uniformly random bytes from a cryptographically secure generator; the caller's array is
/// not wiped. Handles a secret: see the crate documentation, "Constant time: what the caller
/// must do".
#[must_use]
pub fn generate_key_pair(seed_kem: &[u8; SEED_BYTES]) -> (EncapsulationKey, DecapsulationKey) {
    let dk = DecapsulationKey::from_bytes(seed_kem);
    let ek = dk.encapsulation_key();
    (ek, dk)
}

/// HQC-KEM.Keygen drawing seed_KEM (32 bytes, one call) from `rng`, which must fill the
/// slice it is given with bytes from a cryptographically secure generator.
#[must_use]
pub fn generate_key_pair_with(
    mut rng: impl FnMut(&mut [u8]),
) -> (EncapsulationKey, DecapsulationKey) {
    // Wiped when dropped, also when `rng` panics and the stack unwinds.
    let mut seed = zeroize::Zeroizing::new([0u8; SEED_BYTES]);
    rng(&mut seed[..]);
    generate_key_pair(&seed)
}

/// HQC-KEM.Encaps with the given randomness m (bytes 0..32) and salt (bytes 32..48), which
/// must be fresh uniformly random bytes for every call (the same randomness and key give
/// the same ciphertext and secret). Handles a secret: see the crate documentation,
/// "Constant time: what the caller must do".
///
/// # Errors
///
/// [`InvalidEncapsulationKey`] if the key fails [`check`]; nothing is computed then.
pub fn encapsulate(
    ek: &EncapsulationKey,
    randomness: &[u8; ENCAPS_RANDOMNESS_BYTES],
) -> Result<(Ciphertext, SharedSecret), InvalidEncapsulationKey> {
    check(ek)?;
    let (m, salt) = randomness.split_at(MSG_BYTES);
    let mut mm = [0u8; MSG_BYTES];
    let mut ss = [0u8; SALT_BYTES];
    mm.copy_from_slice(m);
    ss.copy_from_slice(salt);
    let mut work = pke::Work::new();
    let out = encaps(&ek.bytes, &mm, &ss, &mut work);
    mm.zeroize();
    drop(work);
    scrub_stack();
    Ok(out)
}

/// HQC-KEM.Encaps drawing m (32 bytes) and then salt (16 bytes) from `rng`, in two calls;
/// `rng` must fill the slice it is given with bytes from a cryptographically secure
/// generator.
///
/// # Errors
///
/// [`InvalidEncapsulationKey`] if the key fails [`check`]; nothing is drawn then.
pub fn encapsulate_with(
    ek: &EncapsulationKey,
    mut rng: impl FnMut(&mut [u8]),
) -> Result<(Ciphertext, SharedSecret), InvalidEncapsulationKey> {
    check(ek)?;
    // Wiped when dropped, also when `rng` panics after m is drawn and the stack unwinds.
    let mut r = zeroize::Zeroizing::new([0u8; ENCAPS_RANDOMNESS_BYTES]);
    let (m, salt) = r.split_at_mut(MSG_BYTES);
    rng(m);
    rng(salt);
    encapsulate(ek, &r)
}

/// HQC-KEM.Decaps with implicit rejection: the shared secret, or J(H(ek), σ, c_KEM) when
/// the ciphertext does not re-encrypt to itself. Never fails. Repeats key generation first;
/// for repeated use expand the key once ([`DecapsulationKey::expand`]). Handles the secret:
/// see the crate documentation, "Constant time: what the caller must do".
#[must_use]
pub fn decapsulate(dk: &DecapsulationKey, ct: &Ciphertext) -> SharedSecret {
    let mut work = pke::Work::new();
    let key = expand(&dk.seed, &mut work);
    let ss = decaps_expanded(&key.inner, &ct.bytes, &mut work);
    drop(key);
    drop(work);
    scrub_stack();
    ss
}

/// Words of stack that [`scrub_stack`] overwrites (8 KB). What decides the figure: it must
/// reach below every frame that an operation's callees used, and those include the frames of
/// `sha3` and `keccak`, which this crate does not compile. Measured without the overwrite
/// (docs/WIPING.md), the operations write at most 3.3 KB below their caller on AArch64 and
/// 4.3 KB on x86-64 Linux, in the prescribed debug profile and in release at opt-levels 1,
/// 2, 3, s and z: 8 KB is 2.5 and 1.9 times that, the margin being for those frames growing
/// with another compiler or another release of `sha3` and `keccak`. With `sha3` and `keccak`
/// unoptimised the operations write about 19 KB, which no figure of this size covers; the
/// build script cannot see that, and `tests/stack_residue.rs` fails then. Its `OVERWRITE`
/// must equal this.
const SCRUB_WORDS: usize = 1024;

/// Overwrites with zeros (volatile writes) the stack just below the caller, where the
/// frames of the operation it has just finished were: the compiler's spills of secrets
/// there (Keccak's state, the decoders' registers) are not otherwise wiped. Safe Rust gives
/// no guarantee where this array is placed; `tests/stack_residue.rs` checks that it covers
/// what the operations leave, in the builds docs/WIPING.md names. It costs 8 KB of stack below
/// the caller's frame, no stack probe on bare metal (README, "Warnings: what the caller must do").
#[inline(never)]
fn scrub_stack() {
    let mut area = [0u64; SCRUB_WORDS];
    area.zeroize();
    core::hint::black_box(&area);
}

/// HQC-KEM.Decaps steps 1 to 6 (and the parts of Keygen they repeat).
fn expand(seed_kem: &[u8; DK_BYTES], work: &mut pke::Work) -> ExpandedDecapsulationKey {
    let mut inner = Box::new(Expanded {
        ek: zeroed(),
        hek: [0; 32],
        sigma: [0; MSG_BYTES],
        y: zeroed(),
        h: zeroed(),
        s: zeroed(),
    });
    let mut seed_pke = [0u8; SEED_BYTES];
    {
        // XOF(seed_KEM || k/8): seed_PKE, then sigma. k/8 = 32 is one byte.
        let mut xof = hash::Xof::new(&[seed_kem, &[(MSG_BYTES) as u8]]);
        xof.read(&mut seed_pke);
        xof.read(&mut inner.sigma);
    }
    let mut seed_ek = [0u8; 32];
    {
        let e = &mut *inner;
        pke::keygen(&seed_pke, &mut seed_ek, &mut e.s, &mut e.y, &mut e.h, work);
        let (ek_seed, ek_s) = e.ek.split_at_mut(SEED_BYTES);
        ek_seed.copy_from_slice(&seed_ek);
        if let Ok(s_bytes) = <&mut [u8; VEC_BYTES]>::try_from(ek_s) {
            poly::to_bytes(s_bytes, &e.s);
        }
        hash::h(&[&e.ek[..]], &mut e.hek);
    }
    seed_pke.zeroize();
    ExpandedDecapsulationKey { inner }
}

/// (K, theta) = G(H(ek) || m || salt), written into the caller's buffers (which the caller
/// wipes): returning theta by value would leave a copy in this function's frame.
fn derive(
    hek: &[u8; 32],
    m: &[u8; MSG_BYTES],
    salt: &[u8; SALT_BYTES],
    k: &mut [u8; 32],
    theta: &mut [u8; 32],
) {
    let mut g = [0u8; 64];
    hash::g(&[hek, m, salt], &mut g);
    let (a, b) = g.split_at(32);
    k.copy_from_slice(a);
    theta.copy_from_slice(b);
    g.zeroize();
}

/// u || v as bytes.
fn ciphertext_body(out: &mut [u8], u: &Vect, v: &[u64; N1N2_WORDS]) {
    let (ub, vb) = out.split_at_mut(VEC_BYTES);
    if let Ok(ub) = <&mut [u8; VEC_BYTES]>::try_from(ub) {
        poly::to_bytes(ub, u);
    }
    poly::words_to_bytes(vb.get_mut(..N1N2_BYTES).unwrap_or(&mut []), v);
}

/// HQC-KEM.Encaps (key already checked).
fn encaps(
    ek: &[u8; EK_BYTES],
    m: &[u8; MSG_BYTES],
    salt: &[u8; SALT_BYTES],
    work: &mut pke::Work,
) -> (Ciphertext, SharedSecret) {
    let mut hek = [0u8; 32];
    hash::h(&[ek], &mut hek);
    let mut ss = SharedSecret { bytes: zeroed() };
    let mut theta = [0u8; 32];
    derive(&hek, m, salt, &mut ss.bytes, &mut theta);
    let (mut h, mut s) = (zeroed::<u64, VEC_WORDS>(), zeroed::<u64, VEC_WORDS>());
    let (seed_ek, s_bytes) = ek.split_at(SEED_BYTES);
    let mut seed = [0u8; 32];
    seed.copy_from_slice(seed_ek);
    pke::expand_h(&mut h, &seed);
    if let Ok(s_bytes) = <&[u8; VEC_BYTES]>::try_from(s_bytes) {
        poly::from_bytes(&mut s, s_bytes);
    }
    let (mut u, mut v) = (zeroed::<u64, VEC_WORDS>(), zeroed::<u64, N1N2_WORDS>());
    pke::encrypt(&mut u, &mut v, &h, &s, m, &theta, work);
    let mut ct = Ciphertext { bytes: zeroed() };
    ciphertext_body(&mut ct.bytes[..], &u, &v);
    if let Some(dst) = ct.bytes.get_mut(VEC_BYTES + N1N2_BYTES..) {
        dst.copy_from_slice(salt);
    }
    theta.zeroize();
    // u and v are public (they are the ciphertext); r1, r2, e are in `work`.
    (ct, ss)
}

/// The rejection key K-bar = J(H(ek) || sigma || c_KEM).
fn rejection_key(hek: &[u8; 32], sigma: &[u8; MSG_BYTES], ct: &[u8; CT_BYTES], out: &mut [u8; 32]) {
    hash::j(&[hek, sigma, ct], out);
}

/// HQC-KEM.Decaps steps 7 to 16.
fn decaps_expanded(key: &Expanded, ct: &[u8; CT_BYTES], work: &mut pke::Work) -> SharedSecret {
    // Parse c_KEM = (u, v, salt). u's bits at and above n are dropped.
    let (mut u, mut v) = (zeroed::<u64, VEC_WORDS>(), zeroed::<u64, N1N2_WORDS>());
    let (u_bytes, rest) = ct.split_at(VEC_BYTES);
    let (v_bytes, salt_bytes) = rest.split_at(N1N2_BYTES);
    if let Ok(u_bytes) = <&[u8; VEC_BYTES]>::try_from(u_bytes) {
        poly::from_bytes(&mut u, u_bytes);
    }
    let (v_words, _) = v_bytes.as_chunks::<8>();
    for (w, b) in v.iter_mut().zip(v_words) {
        *w = u64::from_le_bytes(*b);
    }
    let mut salt = [0u8; SALT_BYTES];
    salt.copy_from_slice(salt_bytes.get(..SALT_BYTES).unwrap_or(&[0; SALT_BYTES]));

    // K-bar first: the hashing leaves register spills of its last state (the 32 bytes of
    // K-bar among them) in stack slots below this frame, which the deeper calls that follow
    // overwrite. Computed last, half of K-bar stayed after the return (docs/WIPING.md);
    // `scrub_stack` would also cover it.
    let mut kbar = [0u8; 32];
    rejection_key(&key.hek, &key.sigma, ct, &mut kbar);

    // m' = Decrypt(dk, c_PKE); (K', theta') = G(H(ek) || m' || salt).
    let mut m = [0u8; MSG_BYTES];
    pke::decrypt(&mut m, &key.y, &u, &v, work);
    let mut k = [0u8; 32];
    let mut theta = [0u8; 32];
    derive(&key.hek, &m, &salt, &mut k, &mut theta);

    // c' = Encrypt(ek, m', theta') || salt, compared with c in full, without early exit.
    let (mut u2, mut v2) = (zeroed::<u64, VEC_WORDS>(), zeroed::<u64, N1N2_WORDS>());
    let mut bytes = zeroed::<u8, { VEC_BYTES + N1N2_BYTES }>();
    pke::encrypt(&mut u2, &mut v2, &key.h, &key.s, &m, &theta, work);
    ciphertext_body(&mut bytes[..], &u2, &v2);
    // the barrier's pad starts from the (public) salt, so it changes from one ciphertext to
    // the next: the one mask of this call is never stored twice in the same form
    let mut bar = ct::Barrier::new(u64::from_le_bytes(
        salt.get(..8)
            .and_then(|b| b.try_into().ok())
            .unwrap_or([0; 8]),
    ));
    let same = ct::eq_bytes(
        &mut bar,
        &bytes[..],
        ct.get(..VEC_BYTES + N1N2_BYTES).unwrap_or(&[]),
    );

    let mask = same as u8;
    let mut out = SharedSecret { bytes: zeroed() };
    for ((o, &a), &b) in out.bytes.iter_mut().zip(k.iter()).zip(kbar.iter()) {
        *o = ct::select_u8(mask, a, b);
    }

    m.zeroize();
    k.zeroize();
    theta.zeroize();
    kbar.zeroize();
    u2.zeroize();
    v2.zeroize();
    bytes.zeroize();
    out
}

/// Internal steps, for timing and for reading the compiled code (`unstable-internals` feature).
#[cfg(feature = "unstable-internals")]
#[doc(hidden)]
pub mod internals {
    pub use crate::params::{N1, N1N2_WORDS, OMEGA, OMEGA_R, VEC_WORDS};
    pub use crate::pke::Work;
    pub use crate::poly::{mul, MulWork, Vect};
    pub use crate::rm::decode as rm_decode;
    pub use crate::rs::decode as rs_decode;
    pub use crate::sample::{sample_support2, vector_from_support, KeygenSupports};

    /// SampleSupport1 twice (y, x) from XOF(seed).
    pub fn keygen_supports(seed: &[u8; 32], s: &mut KeygenSupports) {
        let mut xof = crate::hash::Xof::new(&[seed]);
        s.sample(&mut xof);
    }

    /// SampleSupport2 of weight omega_r from XOF(seed).
    pub fn support2(seed: &[u8; 32], s: &mut [u32; OMEGA_R]) {
        let mut xof = crate::hash::Xof::new(&[seed]);
        sample_support2(&mut xof, s);
    }
}
