# node-9: the open step tests in two code layouts

See [`../README.md`](../README.md) for the method, the machine, the rules and how to
reproduce a run. `records/` holds this run's small files as the validation project kept
them; the raw results are not in the repository (hashes below).

## Configuration

- **Run:** A 2026-12-04 09:57:20Z to 10:12:22Z, B 10:12:22Z to 10:27:22Z, both exit 0
- **Code under test:** development commit `1151b98`, two builds A and B
- **Input:** `kem-x86-settle.tar.gz`
  `a3fcfedd9f91673572112faa0a7ff5f90b57777ad3e40a38f19be18b1004a49d` (30,585,379 bytes);
  binaries A `edd2db11…34bb5`, B `b65c6dbd…28f9`

## Result

- The product's two tests and Reed-Muller decoding's boundary test: no difference in the
  symmetric form, the 13-step planted controls seen; by the strict rule the clustered
  product test in build A has no result (its control marginal).
- Crate tests: 67 passed per build. 3,864 units per build, 0 failed.

## Raw results (not in the repository)

- A summary `ed058af03574a4fa566e00ed268295958708f8fb4276e2871fa23096d42c9cab` (3,161,279
  bytes), full `66edda67442e3ff5577d2c0f282a21cb3350b4d193b61092f56259746650c591` (3,132,963
  bytes)
- B summary `dac7077a0c3725b4ce2f98ecb89d60684acc2946c603527469df5082cbb0d3d5` (3,152,586
  bytes), full `8428585e2d7fdcbd009838613ad6b5c1b570ba2d4dd5b74cd080b51604c3a46b` (3,123,549
  bytes)
