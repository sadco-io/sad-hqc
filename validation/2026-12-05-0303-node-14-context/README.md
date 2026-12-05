# node-14: the product tests' context, and decapsulation of a chosen u

See [`../README.md`](../README.md) for the method, the machine, the rules and how to
reproduce a run. `records/` holds this run's small files as the validation project kept
them; the raw results are not in the repository (hashes below).

## Configuration

- **Run:** a new boot of the same machine type, 2026-12-05 03:03:18Z to 05:24:30Z (2 h 21
  min), uptime 48.7 s at the start; five phases in one session, each exit 0, 0 units failed.
  Boost 0 throughout. Recorded this time: microcode `0xb002176` on all 96 CPUs, a hashed
  instance identity (`263d1367bd8e3053`, unchanged through the run), THP `madvise`, and per
  unit minor faults, context switches and frequency (`records/session.txt`,
  `records/*/load-samples-timing.txt`).
- **The rule, written before the run:** the plan's addendum 16, amended before any run
  (validity: the 52-step control seen as control minus the symmetric test; readings XV,
  XA the session, XN node-13's names and inputs, XC the campaign, X0 not reproduced, XU;
  sizes by the count method; the chosen-u tests by the whole-operation rule, rerun once if
  not P). Whatever it read, the product tests stay open.
- **Phases** (each a fresh build of its binary in new containers):

| Phase | What | Binary | Units | Result |
|---|---|---|---|---|
| A | the product tests alone, first (rerun-1's names and seeds) | node-13's, `386f9dd9…` | 3,036 | **difference**, +81 and +76 ns |
| D | the same under node-13's names and seeds | `386f9dd9…` | 3,036 | difference, +14 ns |
| B | node-13's whole campaign, without the differential | `386f9dd9…` | 22,356 | difference, +18 and +19 ns |
| C | as A | `386f9dd9…` | 3,036 | none |
| E | instrumented: buffer placement; u = 0 and one-word u in decapsulation | `8a027668…` (only the harness differs; sad-hqc source unchanged) | 5,244 | product: none; chosen u: **pass** |

(Product sizes: the displacement at the warm-up's p50 cutoff by the count method, fixed
class slower; `records/readings.txt`, which gives the p99.9 differences beside it.)

## Result

- **The reading is XA, the session itself.** Run first and alone in a new session, both
  product tests flagged at node-13's size (+80.8 ± 3.4 and +75.7 ± 3.2 ns of 1.03 ms; Z
  +40.5 and +39.5; 28.7 and 27.6 against their A/A runs), the difference positive in 97 and
  98 % of the 276 processes. Every phase was valid.
- **By phase, not by time.** No phase shows a consistent decline over its three rounds or
  with each process's start time; the phase averages differ: about +80, then about +15 for
  the next 80 minutes, then no difference detected (`records/product-by-time.txt`). With
  three rounds per phase, gaps between them and a fixed order of phases, the records do not
  say when or how the size changed. Rerun-1,
  also a new boot with the rows first and the same inputs as phase A, showed none; so the
  time since boot does not explain it, nor do the inputs or the test names.
- **No cause is recorded.** Microcode, settings and kernel were the same in every phase;
  faults, context switches and frequency per unit did not vary with the difference. The
  product buffers' place within their pages was the same for both classes in every process.
  The physical memory placement and the processor's internal state were not recorded.
- **Decapsulation of a chosen u: all four tests pass** (u = 0 and one nonzero word against
  a random ciphertext, from the seed and with the expanded key; no rerun owed). Their
  sensitivity scale, about 4.5 standard errors over processes at p99.9, is about 55 to 60 ns
  (seed) or 28 to 30 ns (expanded key); not a guaranteed detection threshold.
  They ran in phase E, where the product tests also showed nothing.
- **The sampler's "cannot open /proc/…/cmdline" lines** (344 in the queue log) are processes
  that exited between listing and reading; every product and chosen-u unit was sampled
  (`records/sampler-check.txt`).
- **The product tests stay open.**

## Raw results (not in the repository)

| Phase | Summary (bytes) | Full (bytes) |
|---|---|---|
| A | `b69a3f973ed9a0bf20e3fe088aae5f22f81f51ebd3583f79c6a9251390e8aff3` (2,330,720) | `cb6c564c50dfe3bccb5fb70a325b427090eba947fafcf37058a59dbf22270508` (2,315,971) |
| D | `bd6f1e6a1d76665f42a5e15966f584a950baf753e7cb984178d0ad36ec843c5f` (2,313,184) | `e6097e5689fc1ec3bcf513151a80af8dc665911ee6b6d2c4c6836e0015150389` (2,281,963) |
| B | `ad23627e765e79b195eb9a1c52dd8ead6f4389e337e8f41711c32e15e9730644` (26,757,809) | `0c6db42530f879857d6d26c10d98ae1adb5a9ae417800243a23f97e85b676511` (26,404,560) |
| C | `2ec9297526fb99f8f5b4d0de4fa0a938a1a6f1ab2ee3bf68c0636b42a7644973` (2,337,971) | `bdc200705279642fd483a274287a946f35d733835e24324a395eaabae2cd8c66` (2,321,959) |
| E | `fb5aa1c322b7172e9a94f8c4f423648090e57fd47e3246ae5329344cdb17bfa3` (4,416,312) | `78bd7fdbd535b2ffcba1e3ca0604fc9f8e55d7880c3e15b98515614f1b962052` (4,326,625) |

Inputs: `kem-x86-rc.tar.gz` `5ed087bd0fcb204a831c7d8ecba7e4b12aa4301c8ba5ff4ce320a8ea32e92983`
(node-13's, 31,494,726 bytes) and `kem-x86-ctx.tar.gz`
`443eee6e71a32df98b9dd96859d5987878a3370b1e46ef281e5f66c76fa74b97` (31,516,389 bytes).

To read the full results, unpack each phase's full tarball in its directory first
(`tar xzf results-hqc-x86-full.tar.gz`); the reading tool says so if it is missing.
