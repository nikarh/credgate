use std::env;

fn main() {
    // The version credgate reports: Cargo.toml's, with a suffix for builds of main (e.g. -dev.205+abc1234: the
    // commits up to it, and the commit), so a bug report tells which build it was.
    println!("cargo:rerun-if-env-changed=CREDGATE_VERSION_SUFFIX");
    println!(
        "cargo:rustc-env=CREDGATE_VERSION={}{}",
        env::var("CARGO_PKG_VERSION").unwrap_or_default(),
        env::var("CREDGATE_VERSION_SUFFIX").unwrap_or_default()
    );
}
