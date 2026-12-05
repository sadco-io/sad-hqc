# Project history

This section records how the crate came to be. It is not needed to use it. The finding
numbers (F-n) refer to the reports of the validation project the crate was written for;
those reports are not published.

**Two authors.** A second, independent implementation of v5.1 (the "reference") was written
by another author as part of a validation suite. Neither its source nor its HQC tests were
read while this crate was written, or afterwards. What this crate's author did read from the
suite:

- the sources and hashes of the vectors;
- the known-answer generator's order of draws (seed_KEM in one 32-byte call, then m and
  salt);
- the vector files themselves;
- the plumbing of its node runs;
- the header of its assembly scanner;
- three points of the v5.1 text that its author said "needed reading": little-endian
  integers, the bit order of vectors, and "seedKEM ‖ k/8" as one byte of value 32;
- from round 2 on, the validator's findings, and, to run its step tests, its timing module
  and its calls into this crate.

**First pass of the official vectors: 2026-12-02, 17:51 UTC.** This was the first run of the
vector tests, with no change to the algorithm. All 100 known-answer records passed, along
with every byte of the full file and all 71 values of the worked example. In this first
version (round 1), the compiler had turned a mask of Berlekamp's barrel shifter into a
branch on AArch64. That is why masks are hidden from the optimiser.

**Round 2.** The validator compared the two implementations and found no mismatch in
1,957,750 comparisons (F-11), of the code of that round. It found two secret-dependent
branches in the x86-64 build (F-13):

- X-1: SampleSupport2's duplicate rule, `cmp; je` at opt 3, 2, 1 and s;
- X-2: ComputeVectorFromSupport's word test, `cmp; jne` at opt 1, s and z.

Both were masks that had not gone through a barrier. The fixes:

- **The barrier.** `ct::Barrier` was introduced, and every comparison on secret data now
  goes through it.
- **No multiplications on secret data outside the carry-less product.** The Barrett
  reduction in SampleSupport1 and Lemire's product in SampleSupport2 were replaced (F-15).
- **The working memory moved to the heap.** Stack use went from 118 to 146 KiB to about 3 KB
  per operation (F-17).
- **The RS decoder was rewritten**, after the DIT-clear timing finding (F-14). Its mean
  difference went from 300 to 500 ns to 0 to 31 ns.

**Round 3.** The validator found a third secret-dependent branch, **X-3**, in the x86-64
release build only:

- **The branch.** `rs::error_positions` compiled the "σ vanishes here" mask to `xor bl, bh;
  mov r8d, 0xffffffff; je …`. That branch was taken exactly at the positions the decoder
  corrects.
- **Its cause.** `ct.rs` computed `((x | -x) >> 31) - 1` before the barrier, so LLVM saw a
  select on `x == 0`.
- **How it got through.** This crate's own assembly check had accepted it, because
  `--update` gave every new branch the reason "public" by rule.

The fixes:

- **The masks.** Every mask is now made in one place, hidden on both sides of the sign
  shift.
- **The check.** `--update` never writes a branch reason. The check fails on TODO, and on
  any reason without a code and a text (F-16, F-19, F-22).
- **A dead stack path.** The fallback in `poly::zeroed` kept a 0x7160-byte frame at
  opt-level z (F-19). That path was removed.

**Release preparation.**

- **The assembly check.**
  - It was rebuilt so that a stranger can rerun it. The scanner is built in, contexts are
    layout-free, and a native `x86_64-linux` build was added.
  - The data-flow analysis was made conservative for calls and landing pads (the README then
    called it "sound"; see below).
  - Every entry at every level was reviewed (the groups above), where 1,414 had been left
    TODO.
  - The `dev` level was redefined as the dev profile with this crate optimised, which is the
    profile the documentation requires.
  - Opt-level 0 was dropped as unsupported.
- **Packaging and documentation.** The licences, the public documentation and the
  verification steps were added.
- **The differential at the release commit** (node-7): 1,818,068,092 comparisons with the
  independent implementation, no mismatch. The changes below compute nothing differently
  (the known answers and every test are unchanged), but the differential was not rerun on
  them.

**Independent review, and this version.** A reviewer within the project who wrote none of
the crate examined it before publication. It found no fault in what the code computes: a
third, literal implementation agreed on all 100 records, 26 intermediate values and 182
adversarial cases. It found the README saying more than the evidence in three places, and
the code was changed where it could be:

- **The assembly check's coverage** ("every instruction"). It listed only functions named in
  this crate, and nothing inside outlined bodies: 13 flagged instructions in outlined code
  called from the crate (AArch64 `oz`) had no entry, and Keccak's permutation was never
  listed. It now lists everything the probes reach, outlined bodies in their callers, and
  records where it stops.
- **The checker's rules** accepted reasons of the wrong kind or for another object, and kept
  a reason when the tested value changed (the review gave ten such cases). Codes are now
  tied to kinds and functions, an entry's identity includes the data slice of what it tests,
  and the ten cases are part of `--self-test`.
- **The data-flow model** had gaps (stores through frame pointers, x86 flag instructions,
  shortcuts for allocator results and panic paths). They were closed; what it could then no
  longer show was read and given group reasons. "Made sound", as an earlier version of the
  README said, was too strong.
- **Recorded reasons that did not describe their instruction** (all of one group, 63
  branches said to lead to a panic call, and 8 of an 80-entry sample) were corrected.
- **Stack residue.** The README listed θ, seed_PKE and K̄ as wiped, but a probe found them,
  or half of them, below the caller, and `DecapsulationKey` held its seed by value. The key
  and the shared secret moved to the heap, θ and K̄ are written into wiped buffers, the
  syndromes' blinded copy is wiped, and each operation now overwrites the stack below it
  ("[Wiping](WIPING.md)").
- **Opt-level 0**, which a dependent's debug build gives by default, was documented as
  unsupported but built silently. It is now refused at compile time
  ("[Warnings](../README.md#warnings-what-the-caller-must-do)").
- **The x86-64 timing statements** were wider than the runs and had three wrong numbers;
  "[What is not done](LIMITS.md)" now says only what the runs show.
- `internals` was renamed `unstable-internals`; the full known-answer test no longer looks
  outside the package.

**Second independent review** (the same reviewer). It found nothing wrong in what the code
computes, and eight things to fix (J-1 to J-8):

- **J-1.** The debug profile the README prescribed left `sha3` and `keccak` unoptimised, and
  then the operations wrote 18 to 19 KB below the caller and left XOF output there. The
  README now prescribes three settings, and the assembly check's `dev` level is exactly that
  profile.
- **J-2.** Timing statements were corrected against the records.
- **J-3.** The shipped assembly check failed from an unpacked package (a page offset of 0
  was not masked). Fixed; the unpacked package passes from directories of different path
  lengths and with spaces.
- **J-4.** Functions reached only by a conditional tail call were not entered. They are now.
- **J-5.** The opt-level guard also reads the opt-level flags cargo adds to rustc's command
  line, and refuses a build whose build script did not run.
- **J-6.** The stack the 8 KB overwrite needs is stated, with the bare-metal warning, and
  the buffers handed to the caller's generator are wiped when it panics.
- **J-7.** The checker's reasons: a branch to a panic call needs a person's reason by group
  (G41 to G49), and the data-flow premise for arguments is a reviewed list (`ARGS_PUBLIC`).
- **J-8.** The interface's facts are tested (`tests/api.rs`).

**The release-candidate campaign** (node-13) ran every claim again on this version's code
and on the package itself: the known answers, the differential (1,818,068,092 comparisons,
no mismatch), the crate's tests and stack probe in release and the prescribed debug profile,
the assembly check natively, and the timing ([TIMING.md](TIMING.md)). Two step tests of the
carry-less product showed a difference; the rerun the rule required did not; they are open.

**Third independent review** (the same reviewer). Verdict: fit to publish as 0.0.1 with the
README's warnings, once the README says what the data shows. No defect in what the code
computes, no secret-dependent branch or address, every finding of the second review fixed or
stated. Its findings (K-1 to K-10) concerned statements and packaging, not code:

- **K-1.** The open product difference is a shift of the whole distribution by about 60 to
  90 ns, not "about 20 ns at the median and 65 to 85 ns in the tail": the statistic reads a
  constant shift at a fraction of its size in the lower crops. Rechecked here with two other
  estimators before the text was changed.
- **K-2.** "One session of five, none in the other four" was wrong: node-10 gives no result,
  and an earlier diagnostic with no control seen had the all-zero test over the plain rule with
  the same sign. The all-zero test's control was seen by 4.73 against 4.5.
- **K-3.** The "resolution" figures understate, by 1.1 to 2 times, the slowdown of one class
  that would have been flagged; [TIMING.md](TIMING.md) now gives the latter.
- **K-4.** No whole-operation test had a product with a near-zero operand, which a sender
  can supply to decapsulation (u = 0). Four tests for it ran in node-14 and passed, in a
  phase where the product's own tests also showed nothing.
- **K-5.** The diagnostic proposed for the open rows was amended before any run. It ran as
  node-14 ([TIMING.md](TIMING.md#the-carry-less-product-open)): the difference again in a
  new session, then smaller, then none, from phase to phase; no cause recorded.
- **K-6.** The repeated-ciphertext difference varies across the stored ciphertexts, not only
  the first.
- **K-7.** The dependency versions the checks covered are stated, and the declared minimum
  of `zeroize` was raised from 1.5, which was never built, to 1.7, which was; that of `sha3`
  to 0.10.9, the only release built.
- **K-8.** The crate's description no longer says "constant-time by construction".
- **K-9, K-10.** Small inconsistencies; and the package to publish is made again after the
  last edit and compared file by file with the one tested. The source comments now point at
  `docs/`, and the stack figure in `src/lib.rs` reads 18 to 19 KB (comments only; the
  release binary is byte-identical).

**Fourth review, from outside** (another AI model, not the earlier reviewer, given the crate,
the timing harness, the validation documents and the summary archives of node-13 and
node-14). It recomputed the product rows of both sessions and the four chosen-u rows from the
archives and reproduced the published figures to their displayed precision. It found no
defect, and a 0.0.1 release with the open item disclosed defensible. Its corrections of
precision, each checked against the records here:

- The product's difference was large in two sessions (node-13, node-14's first phase) and
  smaller in two phases; the README's table said "one session". Quiet runs read "no
  difference detected".
- The "median" figures are displacements estimated at the warm-up's p50 cutoff, not medians
  of the measured distribution; the p99.9 differences are now given beside them, "across the
  whole distribution" became "across several thresholds, including near the median", and
  no constancy within a phase is claimed beyond what three rounds resolve.
- A real y's positions are sampled, so it is overwhelmingly likely, not always, to be
  spread; node-14's fifth phase ran another binary.
- The whole-operation tests take 2,000 measurements per process in all (16,000 in one),
  about half per class, not 2,000 per class.
- The samplers' step tests had no planted control.
- The chosen-u rows' 55 to 60 and 28 to 30 ns are sensitivity scales, not guaranteed
  detection thresholds.

It proposed two experiments, recorded as planned, not run
([TIMING.md](TIMING.md#the-carry-less-product-open)).
