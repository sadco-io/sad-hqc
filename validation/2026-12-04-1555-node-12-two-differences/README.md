# node-12: what the two unexplained differences go with

See [`../README.md`](../README.md) for the method, the machine, the rules and how to
reproduce a run. `records/` holds this run's small files as the validation project kept
them; the raw results are not in the repository (hashes below).

## Configuration

- **Run:** 2026-12-04 15:55:24Z to 16:40:39Z, exit 0
- **Code under test:** development commit `30dec6f`
- **Input:** `kem-x86-why.tar.gz`
  `5e43193e7c6b17198d9ccc230d2a06bc6a7de00aee0f5284d9ff8a1cb5e62c33` (30,886,575 bytes);
  binary `11f090a2…` (`records/why-binaries.txt`)

## Result

- Decapsulation with an expanded key, one stored ciphertext repeated: flagged by both rules
  (Z +5.03); it goes with the harness's first stored ciphertext (entry 0 against entry 1, Z
  +5.41), not with repetition or decryption's errors.
- Reed-Solomon decoding, four tests, both forms: no difference with the current decoder
  (about 0.02 to 0.03 ns at p95), the planted controls seen (Z −74).
- Crate tests and the stack probe pass natively. 9,660 timing units, 0 failed.

## Raw results (not in the repository)

- summary `70eec12579094ed01730a1f02382780bf30597be7418f0a2752d2b39fcb990b6` (7,977,809
  bytes)
- full `4930866eb68568b5c9527dc376b759e30c56ff410bcc3fa1832d86801583fbfd` (7,824,929 bytes)
