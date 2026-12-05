# Timing and correctness evidence: the node runs

This directory holds the results of the x86-64 campaigns run on `sad-hqc` before its first
release. Each subdirectory is one run: a `README.md` with its configuration, result and the
hashes of its raw results, and `records/` with the small files the validation project kept
(readings, merge logs, per-round figures, host and machine descriptions, queue logs). The
summary of what they show, with the numbers, is `../docs/TIMING.md`; this file gives the
method, the limits, what is not published and how a run is reproduced.

## What is claimed

For `sad-hqc` 0.0.1, on one AMD EPYC 9R45 (Zen 5), boost off, rustc 1.100.0:

- **The whole operations show no difference.** 21 tests of key generation, encapsulation
  and decapsulation (from the 32-byte key and with an expanded key), `generate_key_pair_with`
  and `encapsulate_with` among them, pass the rule written before the run and their A/A
  runs, in the release-candidate session. A class slower throughout by about 40 ns (key
  generation, 1.33 ms), 55 ns (encapsulation, 2.44 ms) or 60 to 95 ns (decapsulation, 3.6 to
  5.0 ms) would have been flagged; 25 to 30 ns in the longest test.
- **Reed-Solomon decoding, Reed-Muller decoding, the vector from a support and the samplers
  show no difference** in the symmetric harness, each decoding and vector test with its
  planted control seen (the samplers had no planted control).
- **Correctness on the package itself.** The crate's tests (the full known-answer file
  among them), the stack probe in release and the prescribed debug profile, and the assembly
  check (`x86_64-linux`, six levels, 5,553 items, 0 problems) pass natively on the unpacked
  `.crate` that was tested. The differential against an independently written
  implementation: 1,818,068,092 comparisons, 0 mismatches.

## What is not claimed

- **The carry-less product's two step tests are open.** In the release-candidate session
  both flagged, the fixed class (an all-zero operand; a clustered support) later by about 60
  to 90 ns of 1.03 ms across several thresholds, including near the median. The rerun the
  rule required, in a new session with the same binary, detected no difference. The rule
  ("a difference in either run: open") was written before the run, and is applied as
  written. A diagnostic in a third session (node-14) showed it again at the same size when
  the tests ran first, then about 15 ns, then no difference detected, from one phase to the
  next; cause not recorded.
- **Decapsulation of a chosen u only where the product showed nothing.** A sender can make
  decapsulation multiply by a near-zero operand (u = 0, or one nonzero word). Four tests of
  it passed in node-14, in a phase where the product tests also showed nothing; in a
  session where the product's difference is present, that case is untested.
- **The stored-ciphertext difference.** One whole-operation test in its earlier form
  (decapsulation, one stored ciphertext repeated) showed a difference of about 20 to 80 ns
  that went with which stored ciphertext was repeated (its place in memory), not with a
  secret. The form that draws the repeated ciphertext per process shows nothing; the
  mechanism is not identified.
- **One configuration.** One processor model and machine type, boost off, one compiler, one
  operating system, the dependency versions of the README. No Intel core, with or without
  DOITM. No measurement on Apple silicon at full size (`../docs/DIT.md`).
- **In-process timing.** The clock is read inside the measuring process. Nothing here
  measures what a network attacker could observe. A difference smaller than those stated is
  not excluded, and none of this is a proof of constant-time behaviour.

## Method

- **The harness** is the timing module of the validation project the crate was written in,
  on that project's shared kit (not published: see "Not yet published" below; a dudect-style
  measurement: the two classes interleaved at
  random, `rdtsc`-based timing calibrated against the TSC rate, a warm-up that fixes the
  crop thresholds). Each test is a unit run by one process pinned to one core; 92 cores
  (2 to 93) in three rounds give 276 processes per test, each with its own seed, key and
  inputs.
- **The statistic.** Per process and crop (p100, p99.9, p99, p95, p90, p80, p70, p60, p50
  of the warm-up), the difference of the two classes' means below the threshold. Across
  processes: Z of the mean difference (winsorised at 4.5 per process), and Welch's t on the
  pooled measurements.
- **What it reads.** A class slower by d throughout reads as nearly d at p99.9 and as 0.24
  to 0.6 d at p50. The records' "resolution" is 4.5 standard errors at p50; the slowdown
  that would have been flagged is 1.1 to 2 times that (`../docs/TIMING.md`, "Method").
- **The rule, written before each run** (in the plan's addenda, committed before the run
  started): a test flags when max |t| or max |Z| over the crops is at least 4.5, and also
  against its A/A run (the same test with identical inputs in both classes). Whole
  operations read P (passes), H (the plain rule only), F (flags) or V (void: a control not
  as required). Step tests read V, N (no difference), S (the symmetric form flags) or H; each
  carries a planted difference as its control, and a session whose control is not seen
  gives no result.
- **The rerun rule** (release candidate): a flag is rerun once in a new session with the
  same binary and other inputs; "F in either run: open. The README says the row shows a
  difference, with its size and sign, until it is explained."
- **What the record numbers mean.** `records/readings.txt` gives, per test, "plain / against
  A/A" as max |t| / max |Z|, the largest Z and its crop, the time per operation, and the
  resolution. `records/plant-size.txt` gives each control's size; `records/rounds.txt` the
  Z per round; `records/merge-timing.txt` the merge's full listing.

## Runs

| Directory | Code | What it ran | Result |
|---|---|---|---|
| [`2026-12-04-0636-node-7-release-campaign`](2026-12-04-0636-node-7-release-campaign/) | before the first review's fixes | everything | 18 of 19 operations pass; 3 steps flagged |
| [`2026-12-04-0843-node-8-step-diagnostic`](2026-12-04-0843-node-8-step-diagnostic/) | as node-7 | the three flagged steps, both forms | the vector from a support: the harness; product: no result |
| [`2026-12-04-0957-node-9-two-layouts`](2026-12-04-0957-node-9-two-layouts/) | as node-7, two layouts | the open steps | no difference (one build's clustered test: no result) |
| [`2026-12-04-1306-node-10-both-forms`](2026-12-04-1306-node-10-both-forms/) | after the first review's fixes | both forms, owed reruns, stack probe, assembly check | product: no result; others none; checks pass |
| [`2026-12-04-1501-node-11-product-control`](2026-12-04-1501-node-11-product-control/) | as node-10 | the product, 52-step control | no difference |
| [`2026-12-04-1555-node-12-two-differences`](2026-12-04-1555-node-12-two-differences/) | as node-10 | the two unexplained differences | stored ciphertext: goes with entry 0; Reed-Solomon: not reproduced |
| [`2026-12-04-2103-node-13-release-candidate`](2026-12-04-2103-node-13-release-candidate/) | **0.0.1** | everything, on the package | operations pass; **product flags**; all checks pass |
| [`2026-12-04-2329-node-13-rerun-1`](2026-12-04-2329-node-13-rerun-1/) | **0.0.1**, same binary | the rule's rerun of the product | no difference: **open** by the rule |
| [`2026-12-04-2342-node-13-ctl-2`](2026-12-04-2342-node-13-ctl-2/) | node-11's binary | node-11's run again (diagnostic) | no difference |
| [`2026-12-05-0303-node-14-context`](2026-12-05-0303-node-14-context/) | **0.0.1**, same binary; a harness with two more tests | the product in five phases of one session; decapsulation of a chosen u | product: difference, then smaller, then none; **open**; chosen u: pass |

## Findings cited in `../docs/`

The validation project numbers its findings (its report is not published). Those the
documentation cites:

| | What |
|---|---|
| F-46 | Reed-Solomon decoding's compiled code: the number of errors changes no branch, address, shift amount or multiplication |
| F-48 | node-11: the product's tests, no difference, with a 52-step control of 26 to 69 ns |
| F-49 | node-12: the repeated-ciphertext difference goes with the harness's entry 0 |
| F-50 | node-12: the Reed-Solomon tests' earlier common sign is not reproduced with the current decoder |
| F-51 | node-13: the slot-0 diagnostics; entry 0 slower again over the plain rule only; varies across the stored entries |
| F-52 | node-13 and its rerun: the product's tests flag, then show nothing; open by the rule |
| F-53 | node-14: the product's tests flag in a new session run first (reading XA) |
| F-54 | node-14: the size by phase and by time; no consistent change within a phase at three rounds' resolution; no cause recorded |
| F-55 | node-14: decapsulation of u = 0 and of a one-word u, four tests pass |

## Not yet published

The timing harness and its reading tools, the queue scripts that ran each session, the input
archives (the harness, its vendored dependencies, the code under test, and the independently
written HQC implementation the differential compares against), the raw results (the summary
and full tarballs), and the validation project's plan (the rule of each run, written as a
numbered addendum before it ran) and report (its rounds and numbered findings) are **not in
this repository and not yet published**. Whether and where they are published is an open
item ([LIMITS.md](../docs/LIMITS.md)). What that means for each claim:

| Claim | Can be checked from this repository |
|---|---|
| Known answers, the crate's tests, the stack probe, the assembly check | yes: rerun them (`../docs/TESTS.md`, `../docs/WIPING.md`, `../docs/ASSEMBLY.md`; the CI runs all but the stack probe's x86-64 native figures) |
| The differential (1,818,068,092 comparisons, no mismatch) | no: it needs the independent implementation |
| Timing: the readings and sizes in `../docs/TIMING.md` | they can be compared with each run's `records/` (the readings as printed, per-round figures, merge listings, logs); they cannot be recomputed, which needs the per-process records in the summary tarballs, nor rerun, which needs the harness and an input archive. The hashes of both are in each run's README |

The records are kept as they were written, so they name things that are not here: paths of
the harness's tools (`crates/sad-kem-validate/tools/…`), the plan's addenda (`kem-plan.md`),
the report (`kem.md`, its rounds and findings), the container's copy of an input archive
(`/work/kem-validation/…`), and commit ids of the validation project's history. None of
these is in this repository.

## Reproducing a run (with the harness and an input archive)

For whoever holds them. Requirements: an otherwise idle x86-64 Linux machine with 96 cores
(the runs used cores 2 to 93), Docker, the image `rust:1.100.0-bookworm`
(`sha256:75d26c23c24cc6ea1cdabf0714a6bff8fd7bf3248716043fd7ae86dac7f41b94`), root to turn
frequency boost off, and about 10 GB of disk. The release candidate takes about 2 hours.
`<harness>` below is the harness crate's directory inside the unpacked input archive.

```sh
# the run's input archive, with its .sha256, in an empty directory
sha256sum -c kem-x86-rc.tar.gz.sha256
# the queue script is inside the archive, in <harness>/tools/hqc-rc-queue.sh; copy it out
echo 0 | sudo tee /sys/devices/system/cpu/cpufreq/boost
setsid nohup sh hqc-rc-queue.sh > hqc-rc-queue.log 2>&1 < /dev/null &
# afterwards: results-hqc-x86-summary.tar.gz, results-hqc-x86-full.tar.gz, rc-binaries.txt
# reading, from the unpacked summary (the harness's reading tool):
python3 -I <harness>/tools/rc-readings.py <results>/results-hqc-x86
python3 -I records/product-shift-check.py <results>/results-hqc-x86 step-mul-
# the rule's rerun, in a new directory and a new boot:
KEM_RERUN="sad-hqc:30000:step-mul-zero-vs-random-sym sad-hqc:30000:step-mul-clustered-vs-spread-sym" \
    setsid nohup sh hqc-rc-queue.sh > hqc-rc-queue.log 2>&1 < /dev/null &
# node-14, in a new directory and a new boot: kem-x86-rc.tar.gz, kem-x86-ctx.tar.gz (each
# with its .sha256) and the harness's context queue script (hqc-context-queue.sh) beside them
setsid nohup sh hqc-context-queue.sh > hqc-context-queue.log 2>&1 < /dev/null &
# reading: unpack each phase's full tarball in its directory first, then
for d in */; do (cd "$d" && tar xzf results-hqc-x86-full.tar.gz); done
python3 -I <harness>/tools/ctx-readings.py <run-dir>
```

- **What builds what.** The queue script builds the harness inside the image from the
  archive, with `--network none` and the archive's vendored dependencies, and records the
  binary's SHA-256 (`rc-binaries.txt`). A rebuild from the same archive gives the same
  binary; the hashes are in each run's README.
- **Numbers will differ from run to run.** The inputs are drawn from each run's seed
  offset; the conclusions are what is compared.

## Environment

| | |
|---|---|
| Machine | one cloud instance type, bare metal: AMD EPYC 9R45, 96 cores, no SMT; a new boot for each session |
| OS | Linux 7.0.0, Docker 29.1.3 |
| CPU settings | `performance` governor, frequency boost off (checked at the start, before and after timing, at the end) |
| Clock | `rdtsc` in the measuring process, calibrated at 2.59999 ticks per ns |
| Compiler | rustc 1.100.0 in `rust:1.100.0-bookworm`, release profile |
| Not recorded | the physical host; the microcode revision before node-14 (node-14: `0xb002176`) |

## Raw results

Not in the repository and not yet published ("Not yet published" above). SHA-256 and
sizes, per run, in each run's README; all of them together:

| What | Files | Bytes |
|---|---|---|
| Input archives (harness, vendored dependencies, the code under test) | 8 | 247,303,732 |
| Summary tarballs (per-process records, readings, logs) | 16 | 129,898,064 |
| Full results tarballs | 16 | 128,199,008 |
| node-7's queue log | 1 | 12,144 |

The summary tarballs would be enough to recompute every number in `../docs/TIMING.md` from
the per-process records. The release candidate's three (node-13, rerun-1, ctl-2) are 32,009,415
bytes.
