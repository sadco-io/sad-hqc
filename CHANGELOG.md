# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.0.0/), and this
project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [0.0.1] - unreleased

The first release.

### Added

- HQC-5 key encapsulation as the HQC team's specification version 5.1 of 2026-11-09
  defines it: key generation from a 32-byte seed or a caller's generator, the
  encapsulation-key check, encapsulation, and decapsulation with implicit rejection, from
  the 32-byte key or an expanded key. `no_std` with `alloc`, `#![forbid(unsafe_code)]`.
- The official known answers of HQC-5 v5.1.0 as digests, checked by the tests; a tool to
  make the digests again from the team's files.
- The assembly check (`tools/asm-check.py`) and its reviewed list for rustc 1.100.0. It
  builds each optimisation level as cargo's profile builds it by default, whatever the
  environment sets (the `dev` level incrementally); other profile settings are not covered.
  GNU objdump's listings from binutils 2.40 and 2.46 read the same.
- A stack probe (`tests/stack_residue.rs`) and an 8 KB stack overwrite at the end of every
  public operation.
- A build-time guard that refuses opt-level 0.
- A check that every citation of a document's section, path into the tree and link
  resolves (`tools/check-citations.py`, run by the CI).

### Security

- **Evidence for this release** (`README.md`, "Status"; `docs/`): all 100 known-answer
  records, every byte of the full file and all 71 worked-example values pass;
  1,818,068,092 comparisons with an independently written implementation, no mismatch; the
  assembly check passes for three builds at six optimisation levels; the stack probe finds
  nothing after any operation in the supported builds.
- **Timing, measured on one AMD EPYC 9R45** (`docs/TIMING.md`): the 21 whole-operation
  tests show no difference. **Two step tests of the carry-less product are open**: a
  difference of about 60 to 90 ns of 1.03 ms in one session, no difference detected on the
  required rerun, and in a third session the same size, then about 15 ns, then no
  difference detected. Decapsulation of a sender-chosen u = 0 or one-word u passed, in a
  phase where that difference was absent.
- Three reviews within the project, by a reviewer who wrote none of the crate, and an
  outside review of the product's timing findings. Not audited.
