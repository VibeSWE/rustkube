//! Native `kctl kustomize` command backed by `kctl-kustomize`.

use std::path::PathBuf;

use kctl_dyndoc::ScratchBuf;
use kctl_kustomize::{BuildOptions, build_yaml};

use crate::error::{CmdError, CmdErrorKind, err_cold};
use crate::manifest::parse_load_restrictor;

/// Arguments for the `kustomize` command.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct KustomizeArgs {
    /// Target Kustomize directory.
    pub dir: Option<PathBuf>,
    /// Optional `--load-restrictor` value (`RootOnly` or `None`).
    pub load_restrictor: Option<String>,
}

/// Builds a Kustomize tree and writes canonical multi-document YAML to `out`.
///
/// # Errors
/// Returns a command error for argument, load restriction, build, YAML, or I/O failures.
pub fn run_kustomize(args: &KustomizeArgs, out: &mut impl std::io::Write) -> Result<(), CmdError> {
    let dir = args
        .dir
        .as_deref()
        .unwrap_or_else(|| std::path::Path::new("."));
    if args.dir.is_none() && !dir.is_dir() {
        return Err(err_cold(
            CmdErrorKind::Usage,
            "kustomize requires a target directory",
        ));
    }
    let restrictions = parse_load_restrictor(args.load_restrictor.as_deref())?;
    let options = BuildOptions {
        load_restrictions: restrictions,
        ..BuildOptions::default()
    };
    let mut buffer = ScratchBuf::new();
    build_yaml(dir, options, &mut buffer)?;
    out.write_all(buffer.as_slice())
        .map_err(|error| err_cold(CmdErrorKind::Io, format!("failed to write output: {error}")))
}
