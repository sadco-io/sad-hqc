# What is not done

The README's "Known limits" in full.

- **No audit, and no review by a person outside the project.** Three independent reviews
  were made within the project, by one reviewer who wrote none of the crate, and a fourth,
  outside review re-examined the product's timing findings; this version answers them
  ([HISTORY.md](HISTORY.md)).
- **Two timing tests are open.** The carry-less product's step tests showed a difference of
  about 60 to 90 ns of 1.03 ms in one session and no difference was detected on the rerun the
  rule required; a diagnostic in a third session showed it at that size, then about 15 ns,
  then no difference detected, from one phase to the next. By the rule they stay open; no
  cause is recorded ([TIMING.md](TIMING.md#the-carry-less-product-open)). Decapsulation of a
  ciphertext with u = 0 or one nonzero word of u (which a sender can supply) passed its four
  tests, but in a phase where the product's difference was absent; in a session where it is
  present, that case is untested. Two experiments are planned, not run: one against two
  products per timed interval in a session that shows the shift, and the expanded-key
  chosen-u rows beside a product baseline that shows it at the same time.
- **The timing harness, its input archives and the raw results are not yet published**, nor
  is the independent implementation the differential compared against. The timing and
  differential results can be read in the repository's `validation/` directory, and compared
  with each run's records, but a third party cannot yet recompute or rerun them
  (`validation/README.md`, "Not yet published"). The correctness checks need none of it.
- **Timing on x86-64: one processor model** (AMD EPYC 9R45, Zen 5), boost off, rustc
  1.100.0, one operating system. Intel cores, with or without DOITM, other AMD cores, boost
  on, other compilers and other dependency versions are not measured
  ([TIMING.md](TIMING.md)).
- **DIT is not set by the crate.** On Apple silicon the Reed-Solomon step tests fail with
  DIT clear: |t| up to 6.9 in diagnostics of 2 x 10^4 measurements, with mean differences up
  to 21 ns ([DIT.md](DIT.md#timing-without-dit)). Which of the spilled values carry the
  remainder has not been shown. This version's decoder has not been measured with DIT set,
  and the runs at full size have not been made. The guard of [DIT.md](DIT.md#setting-dit) is
  not published.
- **The assembly check covers one compiler version** (rustc 1.100.0), the dependency
  versions named in the README, three builds and two architectures. 32-bit Arm, RISC-V and
  others have not been examined. The `x86_64-linux` entries were made in a `linux/amd64`
  container on an AArch64 host (emulated, GNU objdump 2.40). This version also passed on
  native x86-64 hardware (the EPYC above), in a workspace and in this version's package,
  unpacked: 5,553 items at six levels, no problem.
- **The data-flow analysis is a review aid, not a proof.** It has no model of what memory
  outside the frame holds. Its premise for arguments is a reviewed list of functions
  (`ARGS_PUBLIC`), read against their signatures; a mistake in that list would make an
  argument public that is not. 217 entries rest on the assumption that a function's stores
  into its own buffers do not reach its spilled counters (groups G38 to G40, read in the
  code), and a stricter model would lose 317 of its 4,812 entries in the `aarch64` and
  `x86_64` builds (measured before the second review's changes; [ASSEMBLY.md](ASSEMBLY.md)).
  The group arguments, the structure groups G41 to G49 among them, were read on a sample of
  each shape, not entry by entry, and a person's reason is checked for its kind and
  function, not its truth. For a structure group the check confirms only that the branch
  still leads to a panic call; the value ranges its text states were worked out from the
  source, not by the tools.
- **The assembly check does not enter** the allocator, the C library's `memcpy`, `memset`
  and `bzero`, the panic functions and unwinding, and does not check code that no probe
  reaches. A call to a C library comparison (`bcmp`, `memcmp`) or to a function the listing
  does not name has no acceptable reason, so it fails the check.
- **Register spills are overwritten, not wiped where they are made.** The 8 KB overwrite at
  the end of each operation is what removes them ([WIPING.md](WIPING.md)). It is shown by
  the probe in the builds named there, not guaranteed by the language; values in registers
  are not touched. It reaches the frames of `sha3` and `keccak` only when they are
  optimised.
- **The opt-level guard is not complete** ([BUILD.md](BUILD.md)). It refuses this crate at
  opt-level 0 from cargo's profile or from `RUSTFLAGS`, and refuses a build that skips the
  build script, but it cannot see the level of `sha3` and `keccak` (the stack probe, run in
  the user's profile, can), flags given to this crate alone, or a `RUSTC_WRAPPER`. No stable
  compiler setting tells a crate its real opt-level, or another crate's.
- **Dependencies are what cargo resolves.** The checks ran with the versions the README
  names. A dependent's build gets the newest compatible releases, whose compiled code and
  stack frames no check here has read; rerun `cargo test -p sad-hqc` (the stack probe) and
  the assembly check with them.
- **No RustCrypto `kem` trait implementations.**
  - The traits (`Encapsulate`, `Decapsulate`) take `rand_core` generators and generic-array
    sizes, and their 0.3 line is not yet stable.
  - The closure interface here has no dependency.
  - An optional `kem` feature can add the impls without changing the API.
- **Only HQC-5.** No vector or carry-less-multiply instructions (PMULL, PCLMUL).
- **No `no_std` link test on a bare-metal target.** The library builds for two such targets.
  What the overwrite needs there (8 KB with no stack probe; the README's "Warnings: what the caller must do") was
  read from the compiled code, not run.
- **Performance work.** The barriers and lane comparisons cost 10 to 15% against the first
  version, which had neither. This has not been optimised further.
