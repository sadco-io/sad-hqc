# node-13 ctl-2: node-11's run repeated in the rerun's session (a diagnostic, not a test)

See [`../README.md`](../README.md) for the method, the machine, the rules and how to
reproduce a run. `records/` holds this run's small files as the validation project kept
them; the raw results are not in the repository (hashes below).

## Configuration

- **Run:** 2026-12-04 23:42:16Z to 2026-12-05 00:12:08Z, exit 0
- **Code under test:** node-11's archive and binary, unchanged
- **Input:** `kem-x86-ctl.tar.gz` `b7d3b0dd…5420`; binary `33f8961e…32f0`

## Result

- Both product tests: no difference (2.19 / 2.21 and 2.18 / 2.59); 52-step plants −65.22 and
  −64.42. No rule was written for this run, so it is reported, not counted.
- 3,588 units, 0 failed.

## Raw results (not in the repository)

- summary `1ef78c97325524610df72114e82827e6c17980a4c7730b2cf9cb496987da0eef` (2,848,221
  bytes)
- full `3e3ab4e268ee19d31ecfc56de6fbf16fd5a6a162b445e4f87032f1f42621f3fe` (2,821,487 bytes)
