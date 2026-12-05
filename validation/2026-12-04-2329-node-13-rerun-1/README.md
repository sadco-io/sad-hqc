# node-13 rerun-1: the rerun the rule required (the product's two tests)

See [`../README.md`](../README.md) for the method, the machine, the rules and how to
reproduce a run. `records/` holds this run's small files as the validation project kept
them; the raw results are not in the repository (hashes below).

## Configuration

- **Run:** a new boot of the same machine type, 2026-12-04 23:29:24Z to 23:42:16Z, exit 0
- **Code under test:** the same archive and binary as node-13
- **Input:** `kem-x86-rc.tar.gz` `5ed087bd…2983`; binary `386f9dd9…be8a9`;
  `KEM_RERUN="sad-hqc:30000:step-mul-zero-vs-random-sym
  sad-hqc:30000:step-mul-clustered-vs-spread-sym"`

## Result

- Both product tests: no difference (1.95 / 2.67 and 0.72 / 1.35; against their A/A runs
  1.83 / 2.67 and 0.83 / 1.68). A class slower by about 10 ns throughout would have been
  flagged. Controls seen (Z −31.01, −32.57).
- By the rule: a difference in either run leaves the test open. **Open.**
- 3,036 units, 0 failed.

## Raw results (not in the repository)

- summary `5b6466335365b8ffa58b48b70eefbb9a5dd93050a7313fa4cc83535b1be65b12` (2,333,783
  bytes)
- full `f0e3768207a75b0abe7b1af39a1df60683378342634ecf79672a1c000c4e2ed9` (2,318,898 bytes)
