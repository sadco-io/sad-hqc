//! The opt-level guard's reading of rustc flags (`build.rs`, docs/BUILD.md): the level
//! that the last opt-level flag in cargo's `CARGO_ENCODED_RUSTFLAGS` sets, in every spelling
//! rustc accepts. Whether a level is refused is decided from this and from the profile's
//! level; the builds themselves are tried by the review's `guard_routes.sh`.

#[allow(dead_code)]
#[path = "../build.rs"]
mod build_script;

use build_script::rustflags_opt_level as level;

/// Cargo's encoding: arguments separated by 0x1F.
fn enc(args: &[&str]) -> String {
    args.join("\x1f")
}

#[test]
fn every_spelling_of_opt_level_0_is_read() {
    for args in [
        &["-C", "opt-level=0"][..],
        &["-Copt-level=0"],
        &["--codegen", "opt-level=0"],
        &["--codegen=opt-level=0"],
        &["-C", "opt_level=0"],
        &["-Copt_level=0"],
    ] {
        assert_eq!(level(&enc(args)).as_deref(), Some("0"), "{args:?}");
    }
}

#[test]
fn the_last_opt_level_counts() {
    let cases: [(&[&str], Option<&str>); 9] = [
        (&["-C", "opt-level=3", "-C", "opt-level=0"], Some("0")),
        (&["-C", "opt-level=0", "-C", "opt-level=3"], Some("3")),
        (&["-O", "-Copt-level=0"], Some("0")),
        (&["-Copt-level=0", "-O"], Some("3")),
        (&["-O"], Some("3")),
        (
            &["-Copt-level=1", "--cfg", "x", "-Ctarget-cpu=native"],
            Some("1"),
        ),
        (&["-Copt-level=s", "-Cdebuginfo=0"], Some("s")),
        (&["-Ctarget-cpu=native", "--cfg", "opt_level=0"], None),
        (&[], None),
    ];
    for (args, want) in cases {
        assert_eq!(level(&enc(args)).as_deref(), want, "{args:?}");
    }
    assert_eq!(level(""), None);
}
