# sad-hqc documentation

The crate's README is short. The detail it summarises is here, in the package.

| File | What |
|---|---|
| [TIMING.md](TIMING.md) | the x86-64 timing evidence: method, what the numbers mean, the whole operations, the open product tests, the steps |
| [DIT.md](DIT.md) | Apple silicon without DIT, and how to set DIT |
| [CONSTANT-TIME.md](CONSTANT-TIME.md) | the rules the code follows, each secret-dependent step, the multiplications on secret data |
| [ASSEMBLY.md](ASSEMBLY.md) | the assembly check: what it reads, its reason codes, its counts, how to rerun it |
| [WIPING.md](WIPING.md) | what is wiped, the stack probe and what it finds, the stack each operation needs |
| [BUILD.md](BUILD.md) | the three profile settings, the opt-level guard, packaging and publishing |
| [INTERFACE.md](INTERFACE.md) | the public interface in full |
| [TESTS.md](TESTS.md) | the tests, and how to check the known answers against the HQC team's files |
| [PERFORMANCE.md](PERFORMANCE.md) | timings on an Apple M5, stack and heap per operation |
| [SPEC-NOTES.md](SPEC-NOTES.md) | the points of the v5.1 text that needed a decision, and what confirms each |
| [PROVENANCE.md](PROVENANCE.md) | where every shipped file and constant comes from |
| [LIMITS.md](LIMITS.md) | what is not done |
| [HISTORY.md](HISTORY.md) | how the crate came to be, and the three reviews |

The per-run timing reports, with the rules written before each run and the commands to
reproduce them, are in the repository's `validation/` directory, which is not in the
package.

## Citations

The source, the tools and these files cite a section as the file and its heading, exactly as
written: `README.md, "Warnings: what the caller must do"`, `docs/ASSEMBLY.md, "The reason
codes"`, or a link with the heading's anchor. `tools/check-citations.py` checks that every
such citation, every path into the tree and every link to a file of it resolves; the CI runs
it. Earlier versions cited sections of a longer README that no longer exist; none of those
citations is left.
