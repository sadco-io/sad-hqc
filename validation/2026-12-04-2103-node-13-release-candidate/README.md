# node-13: the release candidate (this version's code and package)

See [`../README.md`](../README.md) for the method, the machine, the rules and how to
reproduce a run. `records/` holds this run's small files as the validation project kept
them; the raw results are not in the repository (hashes below).

## Configuration

- **Run:** 2026-12-04 21:03:52Z to 22:58:35Z, exit 0
- **Code under test:** development commit `9d504bc`; the package tested,
  `sad-hqc-0.0.1.crate` `3f56b4ca3e4ca26172e98e83ada0004a42c2c6f5072bb73e002c3d5508f9925d`,
  is inside the input archive
- **Input:** `kem-x86-rc.tar.gz`
  `5ed087bd0fcb204a831c7d8ecba7e4b12aa4301c8ba5ff4ce320a8ea32e92983` (31,494,726 bytes);
  binary `386f9dd92bcd06fd2e7912cfc8190a29f28aed871dabd56c0ce4e2ae611be8a9`

## Result

- All 21 whole-operation tests pass, by the plan's rule and against their A/A runs
  (`records/readings.txt`).
- Steps: Reed-Solomon decoding (four tests), Reed-Muller decoding and the vector from a
  support show no difference, their plants seen; the samplers pass.
- **The product's two tests show a difference** (Z +49.32 and +41.65), the fixed class later
  by about 60 to 90 ns of 1.03 ms across the whole distribution
  (`records/product-shift-check.txt`). The rule required a rerun: next directory.
- Slot 0: entry 0 against entry 1 over the plain rule (Z +6.04) but not against its A/A run
  (4.32).
- Correctness: crate tests in release and the prescribed debug profile, the stack probe in
  both (nothing found), vectors, the assembly check `x86_64-linux` natively (5,553 items, 0
  problems), the unpacked `.crate` (all its checks, the guard refusing opt-level 0), the
  differential at full size (1,818,068,092 comparisons, 0 mismatches), crosscheck digests
  equal on AArch64 macOS.
- 22,356 timing units, 0 failed.

## Raw results (not in the repository)

- summary `0dc250140275651877b6a98c330adb9ae575a07dfba27cdfdf15763abc68adae` (26,827,411
  bytes)
- full `1e92d11397b70217699a759a6de656413f4c06e050ce2463ad3ef5d0593a43b8` (26,475,646 bytes)
