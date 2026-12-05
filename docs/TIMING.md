# Timing evidence

What was measured on x86-64, how to read the numbers, and what is open. The Apple silicon
results and why the caller must set DIT there are in [DIT.md](DIT.md). The per-run reports,
the rules written before each run and the commands to reproduce them are in the repository's
`validation/` directory (not in this package). Rerunning or recomputing a measurement needs
the timing harness and the raw results, which are not yet published (`validation/README.md`,
"Not yet published").

## Method

- **Machine.** One AMD EPYC 9R45 (Zen 5, 96 cores, no SMT), Linux 7.0.0, frequency boost
  off, `performance` governor, `rust:1.100.0-bookworm` (rustc 1.100.0). One process pinned
  to each of 92 cores, three rounds.
- **Tests.** Each test times one operation, or one internal step, on two classes of input (a
  fixed class against a random one, or two constructed classes), interleaved at random, in
  276 processes. Each process uses its own key and inputs.
- **Statistic.** Per process and per crop (the measurements below a common threshold taken
  at p100, p99.9, p99, p95, p90, p80, p70, p60 and p50 of the warm-up), the difference of
  the two classes' means. Across processes, Z of the mean difference, and Welch's t pooled.
- **Rule, written before each run.** A test shows a difference when max |t| or max |Z| over
  the crops is at least 4.5 (Z winsorised at 4.5), and also against the same test run on
  identical inputs in both classes (its A/A run). A step test carries a planted difference
  as its control; a session whose control is not seen gives that test no result.
- **What a number below means.**
  - The statistic reads a constant slowdown d of one class at a fraction of d: the slower
    class loses more of its measurements to each cut. At p99.9 it reads nearly all of d; at
    p50 0.3 to 0.45 d for the whole operations and 0.24 to 0.6 d for the product.
  - "Would flag" is the slowdown of one class, throughout its distribution, that would have
    reached the threshold (the third review's recomputation, two methods; the larger is
    given). It is a sensitivity scale, about 4.5 standard errors over processes, for a
    persistent shift with comparable variance, not a guaranteed detection threshold. The
    p50 figure the records call "resolution" (4.5 standard errors of the statistic at p50)
    is smaller by a factor of 1.1 to 2 and is not a bound on a slowdown.
  - A difference smaller than "would flag" is not excluded. These are measurements in one
    process on one processor model; they are not a proof of constant-time behaviour.

## Whole operations: no difference (node-13, this version's code)

21 tests, one session, 276 processes. Each process takes 2,000 measurements of a test
(16,000 in one, expanded-key decapsulation with the repeated ciphertext drawn per process),
the class of each drawn at random, so about half in each class: 552,000 measurements per
test, 4,416,000 in that one. The classes vary the seed, the key (drawn per process from 32),
the encapsulation coins, the ciphertext (valid, altered, random,
constructed with 0, 1, 29 or 90 wrong Reed-Solomon symbols or 159 Reed-Muller errors), and
the repeated ciphertext (drawn per process from the harness's eight stored ones).
`generate_key_pair_with` and `encapsulate_with` are among them.

| Operation | Time | Tests | Largest \|Z\| | Would flag |
|---|---|---|---|---|
| key generation, `generate_key_pair_with` | 1.33 ms | 2 | 2.26 | 38 to 42 ns |
| encapsulation, `encapsulate_with` | 2.44 ms | 3 | 1.97 | 52 to 58 ns |
| decapsulation from the 32-byte key | 4.97 ms | 8 | 1.94 | 63 to 94 ns |
| decapsulation with an expanded key | 3.63 ms | 7 | 2.69 | 58 to 70 ns |
| the same, the repeated ciphertext drawn, 16,000 per process | 3.64 ms | 1 | 2.09 | 24 to 29 ns |

Every test also passes against its A/A run, and no round's Z exceeds 2.8. The first campaign
(node-7, the code before the first review's fixes) found the same for 18 of its 19 tests
(the nineteenth: below).

**A ciphertext with a chosen u.** None of the tests above has a product in R with a
near-zero operand, the condition of the open rows below. Decapsulation multiplies the
ciphertext's u, which a sender chooses, by the secret y before any check, so a sender can
make one (u = 0, or a u with one nonzero word). Four rows test it (node-14, phase E: u = 0
and one nonzero word, each against a random ciphertext, from the seed and with the expanded
key, 276 processes): **all four pass**, by the rule and against their A/A runs. Their
sensitivity scale is about 55 to 60 ns (from the seed, 4.95 ms) or 28 to 30 ns (expanded
key, 3.63 ms): about 4.5 standard errors over processes at p99.9, the size of a persistent
shift with comparable variance that would be expected to flag, not a guaranteed detection
threshold. **But they ran in a phase where the product's own tests also showed nothing**,
so they do not show what decapsulation does in a session where the product's difference is
present (below).

## One repeated stored ciphertext

Earlier sessions showed one difference: decapsulation with an expanded key, one valid
ciphertext repeated against varied valid ciphertexts of the same key, the repeated one
slower by about 20 to 80 ns of 3.6 ms. Each session up to node-10 passed the rule written
for it (node-7 over the plain rule only), but the sign was the same in all five sessions
that ran it (Z +8.58 over the five, +6.66 against the A/A runs); node-12 flagged it by both
rules (Z +5.03), at about 20 ns.

- **What it goes with** (node-12). The harness stores eight valid ciphertexts per key and
  repeated the first. Repeating another of the eight showed nothing (largest |Z| 1.71), and
  so did cycling through eight (1.93). Repeating the first against repeating the second
  showed the difference, the first slower by about 23 ns (Z +5.41). Both met no wrong
  Reed-Solomon symbol in nearly every process. So it is not repetition and not decryption's
  errors.
- **It varies across the stored ciphertexts** (node-13). The tests now draw the repeated
  ciphertext, or key, per process from all of them, and in that form show nothing (the last
  row of the table). Split by the slot drawn, the per-slot means run from −40 to +46 ns
  (chi-square 27.2 on 7 degrees of freedom; 7.7 in its A/A run), and line up with the stored
  ciphertext's offset in its 4 KB page (a grouping chosen after seeing the data). Entry 0
  against entry 1 was slower again by +23 to +28 ns, over the plain threshold (Z +6.04) but
  not against its A/A run (4.32), so the rule does not count it; node-12 and node-13
  together give Z +7.97 (+6.34 against the A/A runs).
- **What is not known.** Each process had its own key and ciphertexts, and the effect was
  alike across them; what a slot has in common across processes is its place in the
  harness's memory, not a value from a key or a message. How that slows the call is not
  shown. A part of up to about 30 ns that varies from one ciphertext to another is not
  excluded.
- **For a user.** As read, the difference does not depend on a secret value. That is an
  argument from the readings, not a measurement of the mechanism.

## Single steps

In a harness that prepares both classes alike (the symmetric form), each with a planted
difference as its control.

### The carry-less product: open

The product in R (`poly::mul`, 1.03 ms per product on this machine), with one operand
varied: **all-zero against random**, and **a support of the secret's weight inside three
words (clustered) against one spread over all 901 words**. No key has a zero y, and a real y
has a fixed weight with its positions sampled at random, so it is overwhelmingly likely to be
spread: these tests show whether the product's time depends on the content of its operand at
all, not how much two real keys differ.

| Session | Per process | All-zero against random | Clustered against spread | Control |
|---|---|---|---|---|
| node-8 (diagnostic) | 10^4 | over the plain rule (3.12 / 5.37; A/A 1.36 / 3.02), same sign, about +12 to +16 ns in the upper crops | — | planted twin not seen: no result |
| node-9, builds A and B | 3 x 10^4 | none (−0.0, −3.6 ns at p99.9) | none in B; no result in A | 13 steps, seen (A marginal) |
| node-10 | 3 x 10^4 | no result (+5.0) | no result (+4.0) | 13 steps, not seen |
| node-11 | 6 x 10^4 | none (+1.5) | none (+2.3) | 52 steps, seen (Z −63, −57) |
| **node-13** (this version) | 3 x 10^4 | **shown**: Z +49.3 | **shown**: Z +41.7 | 52 steps, seen |
| rerun (new session, node-13's binary) | 3 x 10^4 | none (−4.2) | none (+1.4) | 52 steps, seen (Z −31, −33) |
| node-11's binary, in the rerun's session | 6 x 10^4 | none (+0.5) | none (+2.3) | 52 steps, seen (Z −65, −64) |
| node-14 A: a new session, the rows alone and first (node-13's binary) | 3 x 10^4 | **shown**: +74.0 (Z +40.5) | **shown**: +63.6 (Z +39.5) | 52 steps, seen |
| node-14 D and B: later in that session | 3 x 10^4 | shown, small: +16.5, +16.2 | shown, small: +14.2, +17.1 | 52 steps, seen |
| node-14 C and E: later still | 3 x 10^4 | none (+1.6, +2.3) | none (+1.1, −0.6) | 52 steps, seen |

(Differences of the cropped means at p99.9, fixed class slower = +; "none" means no
difference detected. Node-10, node-11 and node-13 ran the same instructions for the product
and the tests, compared in their binaries; node-14's first four phases ran node-13's
binary.)

- **Node-13.** In both tests the fixed class (all-zero; clustered) was slower, **by about 60
  to 90 ns of 1.03 ms across several thresholds, including near the median** (about 200
  cycles): the cropped means differ by +82.5 and +65.9 ns at p99.9, and the displacement
  estimated from the counts below the warm-up's p50 cutoff is +88 ± 3.4 and +72 ± 3.5 ns.
  That estimate is taken at a threshold fixed by the warm-up, not at the median of the
  measured distribution, and its error (one standard error over processes, within this run)
  leaves out that of the local-density approximation; it supports a broad shift, not an
  equal shift at every quantile. The cropped means read +22.8 and +20.1 ns at p50, as the
  same statistic reads a constant 70 ns plant as 17 to 42 ns at p50. It was in
  every round, on every group of cores and in most processes on their own; the A/A runs
  pass. The controls were seen; for the all-zero test only by 4.73 against 4.5, because the
  difference cancels most of the plant.
- **The rerun**, which the rule written before the run requires (a new session, the same
  binary and archive, other inputs), showed nothing in either test; a class slower by about
  10 ns throughout would have been flagged. Node-11's binary, run again in that session,
  showed nothing either.
- **The rule:** a difference in either run leaves the test open. So these tests are open,
  and this document gives the difference with its size and sign until it is explained.
- **The quiet sessions are not exactly zero.** The clustered test read +4.0, +2.3, +1.4 and
  +2.3 ns at p99.9 in node-10, node-11, the rerun and node-11's binary again: +2.6 ± 0.65 ns
  together, below the threshold, the sign of node-13. The all-zero test differs between
  sessions by more than its errors.
- **Node-14, a diagnostic in one new session** (five phases, each a fresh build in new
  containers: node-13's binary, `386f9dd9…`, in the first four; in the fifth a binary whose
  harness differs, `8a027668…`). The rows run alone and first showed the difference again at
  node-13's size: **+74.0 and +63.6 ns at p99.9; displacements at the warm-up's p50 cutoff
  +81 ± 3.4 and +76 ± 3.2 ns**, the fixed class later, positive at p99.9 in 97 and 98 % of
  processes. Later phases of the same session (node-13's names and inputs; node-13's whole
  campaign) showed about +14 to +19 ns, and the last two no difference detected. No phase's
  three rounds show a consistent decline (the clustered test in the first phase: +77, +64,
  +86 ns); with three rounds per phase, gaps between them and a fixed order of phases, the
  records give distinct phase averages, not when or how the size changed. The rerun of round
  15, also a new session with the rows first and the same inputs as node-14's first phase,
  detected none, so neither the time since boot nor the inputs alone decide it.
- **What is known.** The instructions of the product and of the tests were the same in the
  sessions whose binaries were compared (three; node-14's first four phases ran one of those
  binaries). The same binary, on the same inputs, showed the difference in some runs and not
  in others, at sizes from about 15 to 90 ns, always with the same sign, and with no
  consistent change within a run at the records' resolution (three rounds). The records
  name no cause: the processor state, physical memory placement and the binary's file pages were not
  recorded; faults, context switches and frequency did not vary with it.
- **For a secret.** The product's instructions have no operand-dependent branch, address or
  shift (the assembly check, code K); its multiplications take secret operands, and their
  timing is the processor's. Which support a secret vector has is secret: a product time
  that depends on where a support's positions lie would bear on the key, and that is not
  excluded. A sender chooses the u that decapsulation multiplies by the secret y, so a
  product whose time depends on its operands' content could be a chosen-ciphertext timing
  channel on the key. Whether node-13's difference is of that kind is not known.
- **Next steps, planned, not run** (the fourth review's proposals). (1) In a session that
  shows the shift, one against two products per timed interval on the same prepared
  buffers, with a concurrent one-product baseline: a shift that doubles points to every
  product, one that stays the same to the first call or its preparation (the second call
  runs on warmer buffers, so neither result separates the multiplier from the memory
  system). (2) The expanded-key chosen-u decapsulation rows, read only where the product's
  tests show the shift at the same time; a further pass in a quiet phase adds no evidence.

### Reed-Solomon decoding: no difference with this decoder

- With the decoder before the first review's fixes (node-5, 7 and 8), the four Reed-Solomon
  step tests shared a sign: the class with more wrong symbols slower, by 0.03 to 0.06 ns of
  22.4 µs, in the harness that prepares the classes from different memory.
- With the current decoder (node-12: new inputs, four times the measurements), neither
  harness form shows a difference in any of the four tests (about 0.02 to 0.03 ns at p95),
  the planted control of about 2 ns seen in each. Node-13 (this version, symmetric form)
  found the same at about 0.02 ns at p50.
- The decoder's compiled code does not let the number of errors change a branch, an address,
  a shift amount or a multiplication. A smaller dependence on data values than the
  measurements resolve is not excluded.

### The other steps

| Step | Sessions with no difference | Statistic's resolution at p50 (over the crops) |
|---|---|---|
| Reed-Muller decoding, exact codewords against blocks at the decision boundary | node-9, node-10, node-13, control seen in each | 0.2 to 2.6 ns of 139 to 140 µs |
| the vector made from a support | node-8, node-10, node-13, control seen in each | 0.1 to 1.6 ns of 103 µs |
| SampleSupport1, SampleSupport2 | node-13 | 0.15 ns of 41.6 µs; 0.007 ns of 6.8 µs |

- **Earlier flags.** In earlier runs the harness prepared the two classes from different
  memory. For the vector from a support, a session that ran both forms showed that
  preparation to be the cause. For the product, the sign reversed between two sessions of
  the same binary on the same inputs. For Reed-Muller decoding the cause is not identified;
  the session run to show it (node-10) flagged nothing in either form.
- The Reed-Solomon test with 29 errors against random was over the plain rule in two
  sessions and within its A/A run in both; its rerun with other inputs, and that of
  Reed-Muller decoding's asymmetric test, pass.

## Not tested

Other x86-64 processors (Intel with or without DOITM, other AMD), boost on, other compilers,
other versions of `sha3`, `keccak` and `zeroize` than those in the README's "Dependencies",
other operating systems, and any measurement outside the process (what a network attacker
could observe). Smaller differences than those stated are not excluded.
