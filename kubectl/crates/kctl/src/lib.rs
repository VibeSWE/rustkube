//! Independent high-performance Rust `kubectl` (`kctl`) CLI entry primitives.
//!
//! Enforces RustKube's cold/hot split and zero-allocation argv routing so
//! `kctl version --client` and shell completions complete in `< 3 ms`.

#![forbid(unsafe_code)]
#![deny(clippy::indexing_slicing)]
#![warn(missing_docs)]

use std::fmt;
use std::io::Write;
use std::path::Path;

use kctl_kustomize::{BuildOptions, LoadRestrictions, build_yaml};

/// Client version metadata reported by `kctl version --client`.
pub const CLIENT_VERSION: &str = env!("CARGO_PKG_VERSION");

/// Default maximum retained capacity for [`ScratchBuf`] before shrinking.
pub const SCRATCH_MAX_RETAIN_BYTES: usize = 64 * 1024;

/// Compact boxed error (`<= 24 B`) keeping hot `Result` paths small.
#[derive(Debug)]
pub struct KctlError(Box<KctlErrorInner>);

#[derive(Debug)]
struct KctlErrorInner {
    exit_code: u8,
    detail: String,
}

const _: () = assert!(core::mem::size_of::<KctlError>() <= 24);

impl KctlError {
    /// Exit code to return to the OS shell.
    #[must_use]
    pub fn exit_code(&self) -> u8 {
        self.0.exit_code
    }
}

impl fmt::Display for KctlError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0.detail)
    }
}

impl std::error::Error for KctlError {}

#[cold]
#[inline(never)]
fn err_cold(exit_code: u8, detail: impl Into<String>) -> KctlError {
    KctlError(Box::new(KctlErrorInner {
        exit_code,
        detail: detail.into(),
    }))
}

/// Reusable byte buffer that caps retained capacity at [`SCRATCH_MAX_RETAIN_BYTES`].
#[derive(Debug, Default)]
pub struct ScratchBuf(Vec<u8>);

const _: () = assert!(core::mem::size_of::<ScratchBuf>() <= 24);

impl ScratchBuf {
    /// Creates an empty scratch buffer without allocating.
    #[must_use]
    pub const fn new() -> Self {
        Self(Vec::new())
    }

    /// Clears the buffer and drops oversized allocations above 64 KiB.
    pub fn reset(&mut self) {
        self.0.clear();
        if self.0.capacity() > SCRATCH_MAX_RETAIN_BYTES {
            self.0 = Vec::new();
        }
    }

    /// Mutable access to the underlying byte buffer.
    #[must_use]
    pub fn as_mut_vec(&mut self) -> &mut Vec<u8> {
        &mut self.0
    }

    /// Current buffered bytes.
    #[must_use]
    pub fn as_slice(&self) -> &[u8] {
        &self.0
    }
}

/// Top-level statically dispatched command (zero `clap` eager tree init).
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub enum Command<'a> {
    /// Print top-level usage text.
    Help,
    /// Print client version (`--client`).
    VersionClient,
    /// Build a Kustomize v5 target directory natively (`kctl kustomize [dir]`).
    Kustomize {
        /// Target kustomization directory (defaults to `.`).
        dir: &'a str,
        /// Path load restriction policy (`LoadRestrictionsRootOnly` default).
        load_restrictions: LoadRestrictions,
    },
}

const _: () = assert!(core::mem::size_of::<Command<'_>>() <= 32);

/// Parses CLI arguments without heap allocation on the happy path.
///
/// # Errors
/// Returns a cold boxed [`KctlError`] on unsupported commands or flags.
pub fn parse_args<'a>(args: &'a [&'a str]) -> Result<Command<'a>, KctlError> {
    let Some((&cmd, rest)) = args.split_first() else {
        return Ok(Command::Help);
    };
    match cmd {
        "-h" | "--help" | "help" => Ok(Command::Help),
        "version" => {
            if rest.is_empty() || rest == ["--client"] || rest == ["--client=true"] {
                Ok(Command::VersionClient)
            } else {
                Err(err_cold(
                    2,
                    format!("unsupported `version` arguments: {}", rest.join(" ")),
                ))
            }
        }
        "kustomize" => parse_kustomize_args(rest),
        other => Err(err_cold(
            1,
            format!("unknown or unimplemented command `{other}`"),
        )),
    }
}

fn parse_kustomize_args<'a>(rest: &'a [&'a str]) -> Result<Command<'a>, KctlError> {
    let mut dir: Option<&'a str> = None;
    let mut load_restrictions = LoadRestrictions::RootOnly;
    let mut idx = 0usize;
    while let Some(&arg) = rest.get(idx) {
        if arg == "-h" || arg == "--help" {
            return Ok(Command::Help);
        } else if let Some(val) = arg.strip_prefix("--load-restrictor=") {
            load_restrictions = parse_load_restrictor(val)?;
            idx += 1;
        } else if arg == "--load-restrictor" {
            let Some(&val) = rest.get(idx + 1) else {
                return Err(err_cold(2, "--load-restrictor requires a value"));
            };
            load_restrictions = parse_load_restrictor(val)?;
            idx += 2;
        } else if arg.starts_with('-') {
            return Err(err_cold(2, format!("unknown flag `{arg}` for `kustomize`")));
        } else if dir.is_none() {
            dir = Some(arg);
            idx += 1;
        } else {
            return Err(err_cold(
                2,
                format!("unexpected extra argument `{arg}` for `kustomize`"),
            ));
        }
    }
    Ok(Command::Kustomize {
        dir: dir.unwrap_or("."),
        load_restrictions,
    })
}

fn parse_load_restrictor(val: &str) -> Result<LoadRestrictions, KctlError> {
    match val {
        "LoadRestrictionsRootOnly" => Ok(LoadRestrictions::RootOnly),
        "LoadRestrictionsNone" => Ok(LoadRestrictions::None),
        other => Err(err_cold(
            2,
            format!(
                "invalid --load-restrictor `{other}` (expected LoadRestrictionsRootOnly or LoadRestrictionsNone)"
            ),
        )),
    }
}

/// Executes a parsed [`Command`] into the provided output stream.
///
/// # Errors
/// Returns a cold boxed [`KctlError`] if command execution or writing to `out` fails.
pub fn execute(cmd: Command<'_>, out: &mut impl Write) -> Result<(), KctlError> {
    match cmd {
        Command::Help => writeln!(
            out,
            "kctl {CLIENT_VERSION} — independent Rust kubectl (Day-1 Kustomize)\n\
             Usage:\n  kctl kustomize [dir] [--load-restrictor=LoadRestrictionsRootOnly|LoadRestrictionsNone]\n  kctl version --client\n  kctl --help"
        )
        .map_err(|e| err_cold(1, format!("write failed: {e}"))),
        Command::VersionClient => writeln!(out, "Client Version: v{CLIENT_VERSION} (kctl)")
            .map_err(|e| err_cold(1, format!("write failed: {e}"))),
        Command::Kustomize {
            dir,
            load_restrictions,
        } => {
            let mut buf = kctl_dyndoc::ScratchBuf::new();
            let opts = BuildOptions {
                load_restrictions,
                ..BuildOptions::default()
            };
            build_yaml(Path::new(dir), opts, &mut buf)
                .map_err(|e| err_cold(1, format!("kustomize build failed: {e}")))?;
            out.write_all(buf.as_slice())
                .map_err(|e| err_cold(1, format!("write failed: {e}")))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_help_version_and_kustomize_without_panic() {
        assert_eq!(parse_args(&[]).unwrap(), Command::Help);
        assert_eq!(parse_args(&["--help"]).unwrap(), Command::Help);
        assert_eq!(
            parse_args(&["version", "--client"]).unwrap(),
            Command::VersionClient
        );
        assert_eq!(
            parse_args(&["kustomize", "overlays/prod"]).unwrap(),
            Command::Kustomize {
                dir: "overlays/prod",
                load_restrictions: LoadRestrictions::RootOnly,
            }
        );
        assert_eq!(
            parse_args(&[
                "kustomize",
                "--load-restrictor=LoadRestrictionsNone",
                "overlays/prod"
            ])
            .unwrap(),
            Command::Kustomize {
                dir: "overlays/prod",
                load_restrictions: LoadRestrictions::None,
            }
        );
        assert_eq!(parse_args(&["bogus"]).unwrap_err().exit_code(), 1);
    }

    #[test]
    fn scratch_buf_shrinks_above_64kib() {
        let mut buf = ScratchBuf::new();
        buf.as_mut_vec().resize(SCRATCH_MAX_RETAIN_BYTES + 1, b'x');
        buf.reset();
        assert_eq!(buf.as_slice().len(), 0);
        assert_eq!(buf.as_mut_vec().capacity(), 0);
    }
}
