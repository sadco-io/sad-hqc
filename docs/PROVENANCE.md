# Files and provenance

Everything was written from the v5.1 specification. No HQC implementation's code was read:
not the team's reference code, nor any other. No code under any licence was read for the
constant-time techniques either. Those techniques are standard, and were written here from
their description:

- the carry-less product with "holes": integer multiplication of operands with spaced-out
  bits, the idea behind BearSSL's `ghash_ctmul`;
- the masked selections;
- the barrel shifter;
- the masked reduction.

Nothing GPL, LGPL or AGPL was read or used.

| Shipped file | What | Provenance |
|---|---|---|
| `src/lib.rs` | interface; HQC-KEM (Keygen, Encaps, Decaps with implicit rejection); the key check | written here from the specification |
| `src/params.rs` | the HQC-5 parameters (Tables 2, 4, 6 to 9), with compile-time checks of the sizes | written here; constants from the specification (below) |
| `src/pke.rs` | HQC-PKE and the concatenated code; the wiped working memory | written here |
| `src/poly.rs` | vectors of F2[X]/(X^n - 1), the carry-less product, Karatsuba | written here |
| `src/sample.rs` | SampleVect, SampleSupport1, SampleSupport2, ComputeVectorFromSupport | written here |
| `src/rs.rs`, `src/gf.rs` | Reed-Solomon sRS[90, 32, 59] over F_256 = F2[X]/(X^8+X^4+X^3+X+1) | written here; g5(X) typed from section 3.5.2 |
| `src/rm.rs` | duplicated Reed-Muller dRM[640, 8, 320] on RM(1,7) | written here; the generator matrix typed from section 3.5.3 |
| `src/hash.rs` | XOF = SHAKE256, G and I = SHA3-512, H and J = SHA3-256, with their separators | written here over `sha3`'s core types |
| `src/ct.rs` | the barrier and the selections | written here |
| `src/tests/mod.rs`, `src/tests/vectors.rs` | the tests | written here |
| `src/tests/drbg.rs` | NIST's known-answer AES-256 CTR_DRBG, on an AES-256 whose S-box is computed from its definition; test only, not constant-time, never used by the library | written here from FIPS 197 and SP 800-90A; checked with FIPS 197 appendix C.3's vector and the 100 official request seeds |
| `vectors/PQCkemKAT_32.rsp.digests`, `vectors/intermediates_values.digests` | the official vectors as digests | made by `tools/extract-digests.py` from the team's files (below); reproducible ("[Verifying the known answers](TESTS.md#verifying-the-known-answers)") |
| `vectors/LICENSE` | the team's repository's licence, for the vectors | copied unchanged from the tag (below) |
| `tools/extract-digests.py` | makes the digest files | written here |
| `tools/asm-check.py`, `tools/asm-review.py` | the assembly check and its review aid | written here; the built-in scanner is a port of the validation kit's scanner, from the same authors |
| `tools/asm-allow.txt`, `tools/asm-reasons.txt` | the reviewed list, and the group reasons | made by the tools above and written by a person ("[Assembly check](ASSEMBLY.md)") |
| `examples/bench.rs` | median times (`--features unstable-internals`) | written here |
| `examples/asm_probe.rs` | every operation behind a known symbol, for the assembly check | written here |
| `build.rs` | refuses opt-level 0 ("[Warnings](../README.md#warnings-what-the-caller-must-do)") | written here |
| `tests/stack_residue.rs` | the stack probe ("[Wiping](WIPING.md)"); test only, with `unsafe` | adapted from the probes written for the crate's first two independent reviews (same project, other author) |
| `tests/api.rs` | the public types' traits and sizes | adapted from the second independent review's test of the same name |
| `tests/opt_level_guard.rs` | the build script's reading of rustc flags | written here |
| `LICENSE-MIT`, `LICENSE-APACHE` | the crate's licences | standard texts |
| `README.md`, `docs/*.md`, `SECURITY.md`, `CHANGELOG.md`, `NOTICE` | the documentation | written here |

| Source | Address, version | SHA-256 | Its notice |
|---|---|---|---|
| HQC specification v5.1 (72 pages) | `https://pqc-hqc.org/doc/hqc_specifications_v5.1.pdf`, "Version 5.1 (2026/11/09)", linked from `https://pqc-hqc.org/resources.html`, fetched 2026-12-02 | `45be0bc16b6a44836a5f6d9f7bafbaf39e368d0bceac6aa1fea64d1320471b2f` | The document carries no licence or copyright statement. Only facts were taken from it: algorithms, parameters and constants |
| Known answers `kats/ref/hqc-5/PQCkemKAT_32.rsp` (100 records) | `https://gitlab.com/pqc-hqc/hqc`, tag `v5.1.0` = commit `06567ccbad10580d78dd7863b15d23f41076d57f` ("Release v5.1.0", 2026-10-26) | `e5066df4ec3dbe012d60a4a66ce5e0c2f1996d11af8a8eb66333f15b51095edb` (4,358,399 bytes) | the repository's `LICENSE` |
| Worked example `kats/ref/hqc-5/intermediates_values` | same tag | `9b1f4baae29a7f6661481e694d805789e40066ddf9b0cb186cc26d4491bb2dd8` (579,892 bytes) | the same |
| `LICENSE` (copied to `vectors/LICENSE`) | same tag | `b13ac4224f66fac9f0bd9f1bbee6e102c1d28e86d3ba27ac2e5c5de7036658e0` | "This software is released into the public domain. You are free to use, modify, and distribute this software for any purpose, with or without fee, and without any warranty." It then names the public-domain FIPS 202 code that the team's software includes |
| FIPS 197 appendix C.3 (one AES-256 vector, in the test DRBG) | NIST | — | US government publication |

| Constant | Source |
|---|---|
| n = 57,637, n1 = 90, k1 = 32, t1 = 29, n2 = 80 bytes, multiplicity 5, ω = 132, ω_r = ω_e = 150, sizes | Tables 6 to 9; `params.rs` checks the derived sizes at compile time (7,205, 7,237, 14,421, 37 bits in the last word) |
| rejection_threshold = 16,772,367, mask_n = 0x1F | Table 4 (the threshold is checked to be 291 n, the largest multiple of n below 2^24) |
| Separators G 0x00, H 0x01, I 0x02, J 0x03 | Tables 2 and 3 |
| p(X) = X^8+X^4+X^3+X+1, α = 0x03 | section 2.1 and Table 2; α is checked to be primitive |
| g5(X), the generator of sRS[90, 32, 59] | typed from section 3.5.2; `generator_is_the_product` checks that it equals (X+α)(X+α^2)...(X+α^58) |
| rm_generator_matrix | typed from section 3.5.3 (its 8 x 16-byte form); `literal_rm_encoding` checks RM.Encode against the table as printed, for all 256 symbols |
| Hadamard stages 7, register size 64, correction 64 x 5 | Table 2 and dRM.Decode.Hadamard |
