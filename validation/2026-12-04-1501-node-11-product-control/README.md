# node-11: the product's tests with a control with margin

See [`../README.md`](../README.md) for the method, the machine, the rules and how to
reproduce a run. `records/` holds this run's small files as the validation project kept
them; the raw results are not in the repository (hashes below).

## Configuration

- **Run:** 2026-12-04 15:01:03Z to 15:30:58Z, exit 0
- **Code under test:** development commit `a448c38`
- **Input:** `kem-x86-ctl.tar.gz`
  `b7d3b0dd154b05bad8f2a3d01c9e6814badf1bb696e619ace59767b2074b5420` (30,834,658 bytes);
  binary `33f8961e…32f0` (`records/ctl-binaries.txt`)

## Result

- Both product tests: no difference (1.08 / 2.40 and 1.88 / 2.43, also against their A/A
  runs). The 52-step control seen by both rules (Z −63.11 and −57.09), 7 to 14 times the
  resolution of the p50 crop.
- 3,588 timing units, 0 failed.

## Raw results (not in the repository)

- summary `9cd674c4a8267fe4784d2626c843e123481e8bf1b53210acc8a34b375119f485` (2,854,742
  bytes)
- full `d5a0d496f6c0e53c6faf7a22e04edacc6c0ca8f59d516fc29b33725c12c58426` (2,827,116 bytes)
