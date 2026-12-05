# node-10: both harness forms in one session, the owed reruns, the stack probe and the assembly check natively

See [`../README.md`](../README.md) for the method, the machine, the rules and how to
reproduce a run. `records/` holds this run's small files as the validation project kept
them; the raw results are not in the repository (hashes below).

## Configuration

- **Run:** 2026-12-04 13:06:48Z to 13:42:20Z, exit 0
- **Code under test:** development commit `aa6448b` (after the first review's fixes)
- **Input:** `kem-x86-both.tar.gz`
  `8622c56b933b22be63c605bcb7c8fe34ead74d0d074e3cfb752c0dbb7141c222` (30,830,438 bytes);
  binary `7c0e0624af28602cba29da6ac4b19e72ae761f96c04701e62b5b2004a1da927f`

## Result

- The product's two tests: no result (the 13-step control was not seen).
- Reed-Muller decoding and the vector from a support: no difference in either form.
- The owed reruns pass. Crate tests pass natively with the full known-answer file; the stack
  probe finds nothing natively; the assembly check `x86_64-linux`, six levels, 5,553 items,
  0 problems.
- 8,832 timing units, 0 failed.

## Raw results (not in the repository)

- summary `2d08fc73c63d41e6ec53f350f5a2de86f7bd237c77848a7bb61036c93b38a713` (11,293,295
  bytes)
- full `02c97ade215b179fe6dc02d31a59eb286069b5c44406bbbb4ac6ea8ed92a19ad` (11,137,737 bytes)
