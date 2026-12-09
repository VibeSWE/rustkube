//! Link the multicall `rustkube` executable with packed relative relocations
//! (`-z pack-relative-relocs`, `DT_RELR`) on Linux/glibc (F-096).
//!
//! The one shipped executable is also every node's anchor and rt
//! (`rustkube __anchor`, `rustkube __rt`), so whatever the dynamic loader
//! touches before `main` is paid once per runtime process, not once per
//! node. As a ~50 MiB PIE it carries ~37k `R_X86_64_RELATIVE` relocations:
//! with plain `RELA` the loader reads all of `.rela.dyn` (~870 KiB, 24 B per
//! entry), and those pages stay mapped in anchor and rt for their whole
//! life. `DT_RELR` encodes the same relocations as address bitmaps (a few
//! KiB), and the loader applies them identically, so the program is unchanged.
//! The image stays a full-RELRO, `BIND_NOW` PIE (what
//! `tools/release-artifact-qualify` checks).
//!
//! Scope: only this package's binaries (`rustc-link-arg-bins`), not tests,
//! not other crates. Requires glibc >= 2.36 at run time, because the loader
//! must understand `DT_RELR`; the binary records this as a
//! `GLIBC_ABI_DT_RELR` version need, so an older loader refuses it at exec
//! with a clear error instead of misbehaving. Every supported host qualifies:
//! Fedora 44, Debian 12 (2.36), Ubuntu 24.04 (2.39), and the build runtimes.
//! It also requires GNU ld >= 2.38 or lld >= 15 at link time.
//! musl and non-Linux targets are left alone.

fn main() {
    println!("cargo:rerun-if-changed=build.rs");
    let os = std::env::var("CARGO_CFG_TARGET_OS").unwrap_or_default();
    let env = std::env::var("CARGO_CFG_TARGET_ENV").unwrap_or_default();
    if os == "linux" && env == "gnu" {
        println!("cargo:rustc-link-arg-bins=-Wl,-z,pack-relative-relocs");
    }
}
