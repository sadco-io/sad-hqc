# Building: optimisation and the opt-level guard

## Compile this crate, `sha3` and `keccak` with optimisation (any target)

Cargo compiles dependencies at opt-level 0 in its debug profile (`cargo build`, `cargo run`,
`cargo test`, `cargo check`, `cargo clippy`). Unoptimised code is not checked, and it writes
far deeper into the stack than the 8 KB that this crate overwrites when an operation ends
([WIPING.md](WIPING.md)). With `sha3` and `keccak` at opt-level 0, the operations write 18
to 19 KB below their caller instead of at most 4.3 KB, and the stack probe finds 8 bytes of
the samplers' XOF output 17 to 18 KB down after 16 of its 17 operations (AArch64 macOS and
x86-64 Linux). Put all three settings in the `Cargo.toml` of your workspace root (the test
profile inherits them):

```toml
[profile.dev.package.sad-hqc]
opt-level = 3
[profile.dev.package.sha3]
opt-level = 3
[profile.dev.package.keccak]
opt-level = 3
```

The assembly check covers this profile (level `dev`), and opt-levels 1, 2, 3, s and z.

## What the guard refuses

This crate's build script reads the opt-level that cargo's profile gives this crate, and the
last opt-level flag in the flags cargo adds to rustc's (`RUSTFLAGS`, `build.rustflags` or
`[target] rustflags`, which cargo passes to the build script as `CARGO_ENCODED_RUSTFLAGS`).
Rustc takes the last opt-level flag (`-C opt-level=`, `-Copt-level=`, `--codegen
opt-level=`, `-O`), and cargo puts those flags after the profile's, so they decide the level
when present. At opt-level 0 the crate stops with an error that says what to do. It also
stops when its build script did not run.

## What the guard cannot see

- **The level of `sha3` and `keccak`.** A build script sees only its own package's level,
  and nothing at compile time tells one crate how another is compiled. Leave out their two
  settings and the build goes through. To check your profile, run `cargo test -p sad-hqc` in
  your workspace: it builds with your profile, and the stack probe fails when an operation
  writes beyond the overwrite's reach, which is what unoptimised `sha3` or `keccak` does.
- **Flags given to this crate alone:** `cargo rustc -p sad-hqc -- -C opt-level=0`, and the
  unstable profile `rustflags` (both tried: they build). And what a `RUSTC_WRAPPER` changes.
- **Build systems that do not run build scripts** are refused. To build this crate with one,
  compile it, `sha3` and `keccak` at opt-level 1 or above and pass `--cfg
  sad_hqc_opt_level_checked` to this crate to say that you have. Nothing checks that you
  did.

## The opt-out

For debugging this crate and never for a build that handles real keys: the rustc flag `--cfg
sad_hqc_dangerous_allow_opt_level_0`, for example `RUSTFLAGS="--cfg
sad_hqc_dangerous_allow_opt_level_0" cargo test`. It is not a Cargo feature: no dependency
can turn it on for your build, and `--all-features` does not.

## Documentation, packaging, publishing

- This crate's own `cargo doc` is not refused. On docs.rs, which sets `DOCS_RS`, neither is
  the documentation of a crate that depends on it. Locally, a dependent's `cargo doc`
  compiles this crate as `cargo check` does, so it needs the three settings above. `DOCS_RS`
  set by hand turns the refusal off, as the opt-out does.
- `cargo package` and `cargo publish` verify the package with a build in the dev profile,
  which the guard refuses. Give both the same setting: `cargo package --config
  'profile.dev.package.sad-hqc.opt-level=3'`, and `cargo publish --config
  'profile.dev.package.sad-hqc.opt-level=3'`.
- In an unpacked copy, test with `cargo test --release`, or in the dev profile with all
  three settings given as `--config`: without the last two, the stack probe fails.
