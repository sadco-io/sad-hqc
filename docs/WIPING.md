# Wiping

What the code does, then what a probe of the stack finds.

- **Wiped on drop** (`zeroize`, volatile writes): `DecapsulationKey` (the seed);
  `ExpandedDecapsulationKey` (σ and y, and with them ek, H(ek), h and s); `SharedSecret`.
  All three hold their bytes on the heap, so moving one copies a pointer, not the secret.
- **Wiped before each operation returns**, in the buffers this crate owns:
  - the working area (`pke::Work`, about 82 KB of zeroed heap allocations: the product's
    buffers, r1, r2, e, x, the products, the supports and the sampler's state, the decoded
    word and symbols);
  - seed_PKE and seed_PKE.dk;
  - the outputs of I and G (θ, K, K', K̄), and m'. θ and K̄ are written into buffers that
    are then wiped, never returned by value;
  - the re-encryption (u', v' and their bytes);
  - the XOF output buffers and the candidates read from them;
  - the hash functions' input blocks (this crate drives `sha3`'s core types and wipes the
    block buffers itself);
  - the decoders' scratch (bit sums, Hadamard coefficients, sigma, z, syndromes, error
    positions);
  - the lane copies of the supports.
- **The Keccak states wipe themselves** (`sha3`'s `zeroize` feature).
- **Arrays are allocated zeroed on the heap in place**, with no copy through the stack:
  every array of the working area, the expanded key, the temporaries of encapsulation and
  decapsulation, and the bytes of keys and ciphertexts.
- **Wiped as the stack unwinds:** the buffer that `generate_key_pair_with` and
  `encapsulate_with` hand to the caller's generator (seed_KEM; m and salt) is a
  `zeroize::Zeroizing`, so it is wiped when the generator panics, not only when the
  operation returns.
- **The stack below each operation is overwritten when it ends.** The arrays above are not
  the only copies: the compiler keeps secrets in registers and spills them to stack slots it
  chooses (Keccak's state, the decoders' and the products' registers), and safe Rust cannot
  wipe those. So every public operation (key generation, `DecapsulationKey::expand`,
  encapsulation, both decapsulations) ends by calling one function that writes 8 KB of zeros
  (volatile writes) below its own frame, where the frames of the operation's callees were.
  Safe Rust does not guarantee where the compiler places that array; the probe below checks
  that it covers what the operations leave.
- **Why 8 KB.** It must reach below every frame of the operation's callees, and those
  include the frames of `sha3` and `keccak`, which this crate does not compile. Measured
  with the overwrite taken out, the operations write 2.5 to 3.3 KB below their caller on
  AArch64 macOS and 3.5 to 4.3 KB on x86-64 Linux, in the debug profile of
  "[Warnings](../README.md#warnings-what-the-caller-must-do)" and in release at opt-levels
  1, 2, 3, s and z. 8 KB is 2.5 and 1.9 times the deepest; the margin is for those frames
  growing with another compiler or another release of `sha3` and `keccak`. With `sha3` and
  `keccak` unoptimised the operations write 18 to 19 KB, which no overwrite of this size
  covers: hence the three settings of
  "[Warnings](../README.md#warnings-what-the-caller-must-do)".
- **Stack use.** The largest frame of a `sad_hqc` function at opt 3, 2, 1, s and z is 1.2 to
  1.9 KB on both architectures (1.6 KB on `thumbv7em-none-eabihf`, release). With the
  overwrite, an operation writes 8.3 to 9.1 KB below its caller (AArch64) and 8.3 to 9.0 KB
  (x86-64 Linux). What that requires of the caller is under
  "[Warnings](../README.md#warnings-what-the-caller-must-do)".

**What a probe finds** (`tests/stack_residue.rs`, adapted from the probes of the two first
two independent reviews). It paints 72 KB of stack, runs one operation in a function of its
own, copies the 64 KB below the caller, and only then computes that operation's secrets with
the `sha3` crate: seed_KEM, seed_PKE, σ, seed_PKE.dk, m, K, θ and K̄, and the two SHAKE256
streams the samplers read, XOF(seed_PKE.dk) (y and x) and XOF(θ) (r2, e, r1), which are also
what Keccak's state holds after each squeeze. With `unstable-internals` it also looks for
the supports of y, x and r2 (as 32-bit positions, 16-bit lanes and 16-bit word indices). It
runs 17 paths: every public entry point, both key forms, results used in place and moved to
the heap, a refused key, and two rejected ciphertexts. It fails if it finds any run of 8
bytes or more of any value, if an operation writes more than 10 KB below its caller (the 8
KB overwrite, the operation's own frame, and margin: something is then below what the
overwrite reached), or if an operation writes to the end of the window. A second test makes
the caller's generator panic after it has written m, and after it has written seed_KEM, and
looks for them once the panic is caught; a third looks for the syndromes after RS.Decode
(`unstable-internals`). Run with rustc 1.100.0, all with `unstable-internals`:

| Build | Found |
|---|---|
| AArch64 macOS, the debug profile of "[Warnings](../README.md#warnings-what-the-caller-must-do)" (this crate, `sha3`, `keccak` at 3; `zeroize` and the test at 0) | nothing; 8.3 to 8.7 KB written below the caller |
| AArch64 macOS, release at opt-levels 1, 2, 3, s and z | nothing; 8.3 to 9.1 KB |
| x86-64 Linux (a `linux/amd64` container, emulated), the same six builds | nothing; 8.3 to 9.0 KB |
| AArch64 macOS and the x86-64 Linux container, the debug profile with only this crate at 3 (`sha3`, `keccak`, `zeroize` at 0: what the README prescribed before) | **the test fails**: 8 bytes of XOF(seed_PKE.dk) or XOF(θ), 17 to 18 KB below the caller, after 16 of the 17 operations (all but the refused key); each of those writes 18.0 to 19.0 KB below the caller |
| AArch64, this crate at opt-level 0 (with the opt-out), `sha3` and `keccak` at 3 | **the test fails**: the operations write as far as the end of the 64 KB window |
| x86-64 Linux natively (the AMD EPYC of [TIMING.md](TIMING.md), in `rust:1.100.0-bookworm`): release, and the debug profile of "[Warnings](../README.md#warnings-what-the-caller-must-do)", in a workspace and in this version's package, unpacked | nothing; 8.3 to 9.0 KB (9.6 KB when the generator panics) |
| x86-64 Linux natively, as above: release profile, the earlier version of this probe (16 KB, the eight 32-byte values) | nothing; the longest run of any value is 1 byte (2 bytes of seed_PKE.dk once), and of the syndromes 1 byte; 8,271 to 8,878 bytes rewritten below the caller per operation |

`cargo test -p sad-hqc` in a workspace runs this probe in that workspace's profile, so it is
the check to rerun with another compiler, target or profile. Before the fixes of the first
review the probe found, in the builds that review ran: all of θ after encapsulation
(AArch64, test profile), half of K̄ after every decapsulation, all of seed_KEM where a key
pair was moved from, half of seed_PKE (AArch64 release), and half of seed_KEM and 8 bytes of
σ (x86-64). Each fix was taken back out to see the test fail:

- unboxing the seed brings back seed_KEM; unboxing the shared secret brings back K; removing
  the syndromes' wipe brings back all 58 blinded syndromes (opt-level 0);
- removing the overwrite brings back 16 bytes of seed_PKE (release opt 2 and 3) and of σ
  (opt 2), or 8 to 17 bytes of XOF(seed_PKE.dk) (debug profile, opt 1, s) on AArch64, and 8
  bytes of σ (opt 2, 3) or of XOF(seed_PKE.dk) (debug profile, opt 1, z) on x86-64 Linux. At
  AArch64 z and x86-64 s the probe finds nothing without it;
- wiping the generator's buffer by a statement instead of on drop brings back all 32 bytes
  of m and of seed_KEM after the panic, at all six levels (AArch64);
- `sha3` and `keccak` at opt-level 0 fail it (above), by the depth and by the XOF bytes; a
  window cut to 16 KB fails it as written to its end.

**What remains, or is not shown:**

- values in registers when an operation returns;
- the caller's own buffers (the seed and randomness arrays it passes), and any copy the
  caller makes of `as_bytes()`;
- what the caller's code leaves in registers when its generator panics: the unwinder saves
  registers on the stack. When the test's own copies of m and seed_KEM went through vector
  registers, 8 bytes of them were found 9 to 13 KB below the caller (AArch64);
- anything more than 8 KB below an operation's frame: none was found at the supported
  levels, as measured above, and the probe fails at more than 10 KB. Between the end of the
  overwrite (8.3 to 9.1 KB) and 10 KB only the search for the values guards. Also anything
  the probe cannot see: more than 64 KB below the caller, values it does not look for
  (Keccak's other lanes, among others), other compilers, targets and profiles;
- **a panic inside an operation**, or an allocation failure that unwinds (only with the
  unstable `-Zoom=panic`): the heap buffers and the secret types are still wiped by their
  drops, but the stack temporaries that the operation wipes by statement, and the overwrite,
  are skipped. No such panic is reachable ("[Interface](INTERFACE.md)": no function panics
  on any input);
- **when the process aborts**, nothing is wiped: `panic = "abort"`, and allocation failure,
  which goes to `handle_alloc_error` and aborts by default;
- the `unstable-internals` functions do not overwrite the stack when they return.

**Public values are not wiped:** the encapsulation key, h, s, u, v and the ciphertext,
except inside `ExpandedDecapsulationKey`, where they are wiped with the rest.

## The stack each operation needs: 10 KB below its caller

Each operation ends by overwriting the 8 KB below its own frame ("Wiping" above). Measured
from the caller, the operations write 8.3 to 9.1 KB below it on AArch64 macOS and 8.3 to 9.0
KB on x86-64 Linux (9.6 KB when the caller's generator panics), in the debug profile of
[BUILD.md](BUILD.md) and in release at opt-levels 1, 2, 3, s and z; without the overwrite
they would need at most 3.3 and 4.3 KB. Give every caller at least 10 KB of free stack below
its frame. The operations also take 119 to 169 KB of heap
([PERFORMANCE.md](PERFORMANCE.md)).

- On the hosted targets measured, the overwrite's frame is probed page by page, so a stack
  that is too small ends in the guard page and an abort, after the operation.
- **On a target without stack probes** (bare-metal Arm such as `thumbv7em-none-eabihf`,
  among others), nothing checks the 8 KB. There, the overwrite's frame is 8,216 bytes (read
  from the compiled code), below the public function's own frame. If a task has less free
  stack than that below the call, the memory below its stack, whatever it holds, is
  overwritten with zeros. Give every task that calls into this crate at least 10 KB of free
  stack below the call. This was read from the compiled code, not run on a bare-metal
  target.
- There is no setting to shrink or remove the overwrite. Without it, what the compiler
  spilled stays: in the probe, up to 16 bytes of seed_PKE or σ, or up to 17 bytes of the XOF
  output, after the operations that run key generation, at five of six levels on each
  architecture. A target that cannot spare 10 KB of stack could not give an operation its
  119 to 169 KB of heap either.
