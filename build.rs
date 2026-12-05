//! The opt-level guard (docs/BUILD.md). It tells `src/lib.rs`, by cfgs:
//!
//! - `sad_hqc_opt_level_checked`: this script ran. `src/lib.rs` refuses to compile without
//!   it, so a build system that skips build scripts is refused, not silently unguarded.
//! - `sad_hqc_opt_level_0 = "profile"`: cargo's profile compiles this crate at opt-level 0.
//! - `sad_hqc_opt_level_0 = "rustflags"`: the flags cargo adds to rustc's command line
//!   (`RUSTFLAGS`, `build.rustflags`, `[target] rustflags`, given to this script as
//!   `CARGO_ENCODED_RUSTFLAGS`) set opt-level 0 last. Cargo puts them after the profile's
//!   `-C opt-level`, and rustc takes the last one, so they decide the level when present.
//!
//! `src/lib.rs` then stops the build with `compile_error!`, unless
//! `--cfg sad_hqc_dangerous_allow_opt_level_0` is given (a rustc flag, not a feature: no
//! dependency can set it, and `--all-features` does not). On docs.rs (`DOCS_RS` set) nothing
//! is compiled to run, so no level is refused there.
//!
//! What a build script cannot see: the opt-level of other packages (`sha3`, `keccak`, which
//! README.md, "Warnings: what the caller must do", requires at 3 too), flags given to one
//! crate (`cargo rustc -- ...`), and what a `RUSTC_WRAPPER` changes. A build script cannot
//! warn a dependent either (cargo hides the warnings of registry dependencies), so the
//! signal is an error.
//!
//! Standard library only, so it adds no dependency; it runs on the build host, so it does
//! not affect `no_std` targets. `tests/opt_level_guard.rs` tests `rustflags_opt_level`.

fn main() {
    println!("cargo::rerun-if-changed=build.rs");
    println!("cargo::rerun-if-env-changed=DOCS_RS");
    println!("cargo::rustc-check-cfg=cfg(sad_hqc_opt_level_checked)");
    println!("cargo::rustc-check-cfg=cfg(sad_hqc_opt_level_0, values(\"profile\", \"rustflags\"))");
    println!("cargo::rustc-check-cfg=cfg(sad_hqc_dangerous_allow_opt_level_0)");
    println!("cargo::rustc-cfg=sad_hqc_opt_level_checked");

    let flags = std::env::var("CARGO_ENCODED_RUSTFLAGS").unwrap_or_default();
    // OPT_LEVEL is the opt-level of cargo's profile for this crate: "0" to "3", "s" or "z".
    let profile = std::env::var("OPT_LEVEL").unwrap_or_default();
    let refused = match rustflags_opt_level(&flags) {
        Some(level) if level == "0" => Some("rustflags"),
        Some(_) => None,
        None if profile == "0" => Some("profile"),
        None => None,
    };
    if std::env::var_os("DOCS_RS").is_some() {
        return;
    }
    if let Some(source) = refused {
        println!("cargo::rustc-cfg=sad_hqc_opt_level_0=\"{source}\"");
        if std::env::var_os("CARGO_CFG_SAD_HQC_DANGEROUS_ALLOW_OPT_LEVEL_0").is_some() {
            println!(
                "cargo::warning=sad-hqc is compiled at opt-level 0 because \
                 --cfg sad_hqc_dangerous_allow_opt_level_0 is set: for debugging this crate \
                 only, never with real keys"
            );
        }
    }
}

/// The opt-level that the last opt-level flag of `flags` (cargo's encoding: arguments
/// separated by 0x1F) sets, as rustc reads them: `-C opt-level=N`, `-Copt-level=N`,
/// `--codegen opt-level=N`, `--codegen=opt-level=N`, the spelling `opt_level`, and `-O`
/// (level 3). `None` if no flag sets one. (`pub(crate)` for the test, which includes this
/// file as a module.)
pub(crate) fn rustflags_opt_level(flags: &str) -> Option<String> {
    let mut level = None;
    let mut args = flags.split('\x1f');
    while let Some(arg) = args.next() {
        let option = if arg == "-C" || arg == "--codegen" {
            args.next()
        } else if let Some(rest) = arg.strip_prefix("--codegen=") {
            Some(rest)
        } else if let Some(rest) = arg.strip_prefix("-C") {
            Some(rest)
        } else {
            if arg == "-O" {
                level = Some("3".to_string());
            }
            None
        };
        if let Some((key, value)) = option.and_then(|o| o.split_once('=')) {
            if key == "opt-level" || key == "opt_level" {
                level = Some(value.to_string());
            }
        }
    }
    level
}
