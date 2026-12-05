# DIT: timing on Apple silicon and other AArch64

## Timing without DIT

**On Apple silicon with DIT clear, Reed-Solomon decoding still leaks a little timing.** Its
time depends on how many symbol errors it corrects.

**The current code.** The step tests of the validation suite this crate was developed with
(`step-rs-*`; the suite is not part of this package), with DIT clear, 2 x 10^4 measurements,
three seeds each, give these maximum |t| values (the test's limit is 4.5). These are
diagnostics: the runs at full size, with DIT clear and set, have not been made.

| Step test | max \|t\| |
|---|---|
| step-rs-0-vs-29 | 0.87, 5.40, 6.92 |
| step-rs-0-vs-1 | 3.26, 2.72, 2.20 |
| step-rs-1-vs-29 | 3.28, 4.03, 5.90 |
| step-rm-exact-vs-boundary | 3.38 |

The mean differences are 0 to 21 ns of 11 µs. Some runs exceed 4.5. With DIT set, the RS
step tests passed (|t| 1.3 to 2.0) on the previous round's decoder. **This version's decoder
has not been measured with DIT set.**

**Where it comes from.** The experiments below were run on an Apple M5, using the
`timing::dudect` harness of a validation kit, with 2 x 10^4 measurements:

| Experiment | DIT clear: max \|t\|, mean difference | DIT set |
|---|---|---|
| an early RS.Decode, 0 against 1 wrong symbol | 27.5, +260 ns | 1.2 |
| its steps: syndromes / error locator / positions / evaluator / corrections | 2.5 / **120.7, +176 ns** / 1.6 / 3.9 / 2.1 | all below 3 |
| a loop-carried value through `black_box` (a store and a load), always 0 against varying | **31.6, +337 ns** | 1.5 |
| the same, always 0x5A against varying | **37.8, +283 ns** | 2.1 |
| the same chain kept in registers | 3.0, +1 ns | 0.5 |
| the memory chain with the value XORed with a changing pad (the barrier) | 1.1 (fixed pad sequence), 0.9 (per-call seed) | — |
| `gf::mul8` in registers, zero against random operands | 2.1 and 2.5 | 0.5 and 1.8 |

So on these cores without DIT, **a store-then-reload chain runs faster when the value
repeats than when it changes.** In registers there is no difference. This fits Apple's
documentation that DIT also turns off data-dependent optimisations (load value prediction is
one candidate), but **the mechanism has not been demonstrated.** What follows is consistent
with it:

- In the early decoder, the values that repeated were the masks going through `black_box`
  and the state held in memory. With no error every mask is 0 and sigma stays 1, step after
  step.
- The rewrite keeps Berlekamp's state in registers, blinds every barrier value and the
  syndromes in memory, and uses no multiply. That cut the mean difference from 300 to 500 ns
  to 0 to 31 ns.

**What is still in memory** was identified statically, but not timed. In the AArch64 release
build (rustc 1.100.0), the data-flow analysis of `tools/asm-review.py` finds that
`rs::error_locator` reloads 56 non-public values from stack slots:

- 14 of them are the barrier's round trips, which are blinded by the pad;
- 42 are register spills of the decoder state, which are not blinded.

The other steps reload far fewer: `rs::correct_errors` 23 (vector spills), `rs::evaluator`
3, `rs::error_positions` 3, `rs::syndromes` none. The x86-64 build has 85 such reloads in
`rs::error_locator`.

Safe Rust cannot prevent these spills. Every variant tried, such as blinding the whole state
at every step or keeping it in registers by hand, moved the dependence around without
removing it.

**Conclusion: on Apple silicon the caller must set DIT** around every call that handles a
secret (see "[Warnings](../README.md#warnings-what-the-caller-must-do)"). The same applies
to DOITM on Intel cores from Ice Lake and Gracemont.


## Setting DIT

This crate does not set DIT, and does not depend on a crate that does:

- Setting DIT needs `unsafe` (inline assembly or FFI), which this crate forbids.
- A guard is the application's choice: per thread, or around a whole protocol step.

**A guard.** The repository this crate was developed in has one, `sad-dit`: an RAII guard
that sets DIT for the thread that holds it and restores the previous state when dropped. On
macOS and iOS it calls `timingsafe_enable_if_supported` and
`timingsafe_restore_if_supported`; on Linux on AArch64 it reads DIT and writes it with `msr`
when the processor reports the feature; elsewhere it does nothing and says so. Used like
this:

```rust,ignore
let _dit = sad_dit::Guard::new(); // DIT on for this thread until the end of the scope
let ss = sad_hqc::decapsulate(&dk, &ct);
```

**It is not published, and is not ready to be.** Publishing it would need:

- its own review: it is the `unsafe` code (two FFI calls, two system-register accesses);
- a decision for macOS older than 15.2, where the two functions do not exist: they are
  linked as ordinary symbols, so a program using the guard would not load there (not
  tested);
- whether a barrier is needed after the `msr` on Linux: the guard writes none, while the
  advice above follows the write with a speculation barrier;
- its rule that guards are dropped in the reverse order of their making, which nothing
  enforces;
- it needs `std` (for the feature detection), where this crate is `no_std`;
- a README, licence files, `rust-version`, documentation that does not refer to the
  repository's internal reports, and a `publish` setting.

Until then, write the guard in your application with the two mechanisms of
"[Warnings](../README.md#warnings-what-the-caller-must-do)", around every call that handles
a secret.
