//! The commit this binary is built from, for `wasp --version` and for
//! `wasp upgrade`'s check that a bundle holds the build it is named for.
//! It comes from `GIT_COMMIT` (7 to 40 hex digits), which the release
//! builds set; without it the binary names no commit. A change to
//! `GIT_COMMIT` rebuilds the crate, so a build never keeps another
//! commit's name.

fn main() {
    println!("cargo:rerun-if-env-changed=GIT_COMMIT");
    let commit = std::env::var("GIT_COMMIT").unwrap_or_default();
    let commit = commit.trim().to_ascii_lowercase();
    let commit =
        if (7..=40).contains(&commit.len()) && commit.bytes().all(|b| b.is_ascii_hexdigit()) {
            commit
        } else {
            String::new()
        };
    println!("cargo:rustc-env=WASP_COMMIT={commit}");
}
