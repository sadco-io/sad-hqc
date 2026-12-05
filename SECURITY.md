# Security Policy

## Supported Versions

| Version | Supported | Notes |
|---|---|---|
| Latest `0.0.x` | Yes | The only release line. Security fixes ship as a new `0.0.x` release. |
| Earlier releases | No | Upgrade to the latest `0.0.x`. |

`sad-hqc` implements the HQC team's specification version 5.1 of 2026-11-09. When NIST
publishes FIPS 207, a new release line will follow the standard; if the standard differs
from v5.1, the two will not interoperate.

## Scope

`sad-hqc` implements HQC-5 key generation (`generate_key_pair`, `generate_key_pair_with`,
`DecapsulationKey::expand`), the encapsulation-key check (`check`), encapsulation
(`encapsulate`, `encapsulate_with`) and decapsulation with implicit rejection
(`decapsulate`, `DecapsulationKey::decapsulate`, `ExpandedDecapsulationKey::decapsulate`),
and the byte forms of its keys and ciphertexts.

- **In scope:** results that differ from the v5.1 specification or its official known
  answers; a panic, a hang or excessive memory use on any input; a decapsulation result
  that reveals whether a ciphertext was rejected; secret values left in memory that the
  documentation says are wiped (`docs/WIPING.md`); and timing or other side channels in
  operations on secret data, under the conditions the README's "Warnings: what the caller must do" sets (DIT on
  Apple silicon, DOITM on Intel, the three profile settings).
- **Out of scope:** builds the README warns against (opt-level 0 of `sha3` or `keccak`, the
  `sad_hqc_dangerous_allow_opt_level_0` opt-out, the `unstable-internals` feature in a
  product build), timing without DIT on Apple silicon or without DOITM on Intel cores that
  need it, a caller-supplied generator that is not cryptographically secure, side channels
  confined to the caller's own code or buffers, attacks on HQC itself, and vulnerabilities
  in dependencies such as `sha3`, `keccak` or `zeroize` (they belong to those crates,
  though a release will follow when needed).
- **Known and open:** the timing results that are open, and the limits listed in the
  README's "Known limits" and `docs/LIMITS.md`, are known. A report that adds evidence to
  them (another processor, a cause, a measurement through a whole operation) is welcome.

## Timing tests on releases

The evidence for 0.0.1 is in `docs/TIMING.md`, with the per-run reports in the repository's
`validation/` directory: the rules were written before each run, and a result that the rule
leaves open is reported as open. [Owner decision, not yet made: whether every release is
timed on the reference machine before it is published, as for `sad-rsa`. Until it is
decided, each release's CHANGELOG entry says whether its timing was rerun.]

## Reporting a Vulnerability

If you have discovered a security vulnerability in this project, please report
it privately. **Do not disclose it as a public issue.** This gives us time to
work with you to fix the issue before public exposure, reducing the chance that
the exploit will be used before a patch is released.

Please disclose it at [security advisory](https://github.com/sadco-io/sad-hqc/security/advisories/new).

This project is maintained by a team of volunteers on a reasonable-effort basis.
As such, please give us at least 90 days to work on a fix before public exposure.

For each security fix we will publish an advisory and request a RustSec advisory; fixed
versions are listed there and in `CHANGELOG.md`.
