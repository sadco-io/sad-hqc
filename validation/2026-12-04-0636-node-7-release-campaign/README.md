# node-7: the first release campaign (code before the first review's fixes)

See [`../README.md`](../README.md) for the method, the machine, the rules and how to
reproduce a run. `records/` holds this run's small files as the validation project kept
them; the raw results are not in the repository (hashes below).

## Configuration

- **Run:** 2026-12-04 06:36:26Z to 07:48:19Z, exit 0
- **Code under test:** development commit `13503b9` (sad-hqc before the first review's
  fixes)
- **Input:** `kem-x86.tar.gz`
  `801cbc116c5cde832dcc15eeefa055928cefbd3d0cf55b53073b552a0a18c0cb` (30,575,049 bytes)

## Result

- Crate tests with the full known-answer file: 71 passed. Vectors: 0 failures.
- Differential: 1,818,068,092 comparisons with the independent implementation, 0 mismatches.
  Crosscheck digests the same on AArch64 macOS.
- Assembly check `x86_64-linux` (the list of that time): exit 0, 4,202 items at six levels.
- Timing: controls as required; 19 whole-operation tests pass (one, the repeated stored
  ciphertext, as the harness: see `../../docs/TIMING.md`); three step tests flagged, which
  later sessions traced to the harness or left open (the product).
- 17,388 timing units, 0 failed.

## Raw results (not in the repository)

- summary `results-hqc-x86-summary.tar.gz`
  `9d57c494ce7ccf9344d0543487950007a9fc678b606843ef25d068e89d6bbe77` (18,117,247 bytes)
- full `results-hqc-x86-full.tar.gz`
  `4be9e5d7612b8f8ab272725fa7b9a6c543338f3d382ae9d8c824ed43c7d0712c` (17,890,048 bytes)
