# node-8: diagnostic of node-7's three flagged step tests

See [`../README.md`](../README.md) for the method, the machine, the rules and how to
reproduce a run. `records/` holds this run's small files as the validation project kept
them; the raw results are not in the repository (hashes below).

## Configuration

- **Run:** D 2026-12-04 08:43:26Z to 09:06:43Z, R 09:06:44Z to 09:18:07Z, both exit 0
- **Code under test:** development commit `0fe9e41` (D); node-7's archive (R)
- **Input:** `kem-x86-diag.tar.gz`
  `c7c28f67f8b4a3c2b7f9e09b72cee3a60aea28d1d6489a88a0a9c092fb5f2bc1` (30,580,518 bytes) and
  node-7's `kem-x86.tar.gz`; binaries D `49b0bf90…8b73`, R `7e459afe…de93`

## Result

- The vector from a support: the asymmetric preparation of the classes ("the harness") is
  the cause; the symmetric form passes with its planted twin seen.
- The product's two tests: no reading (the planted twin was not seen). In the symmetric
  form the all-zero test was over the plain rule (reported, not judged) with the fixed class
  slower (3.12 / 5.37, against its A/A run 1.36 / 3.02; about +12 to +16 ns in the upper
  crops).
- R: the all-zero product test flagged with the sign opposite to node-7's; Reed-Muller
  decoding's asymmetric test flagged (rerun later: passes).
- D 8,832 units, R 6,900, 0 failed.

## Raw results (not in the repository)

- D summary `36834049462876776aa077ebb73c94f610d21471289bade24147127a8f99ece7` (7,517,823
  bytes), full `9adc0314631a6c19421dbf21f282a9913e32f0b6044353845dc3af1aa9545c07` (7,407,632
  bytes)
- R summary `c5363677632e361c6f0296721d12da148ef42bbb6fab1fa55bf1a59a167b8fa0` (5,657,872
  bytes), full `e586f36d4c3a426bcf08b6658209f6a3ea95834056c210bb504bf0d1a8ef764e` (5,587,925
  bytes)
