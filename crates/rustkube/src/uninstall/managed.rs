//! Managed supervisors survive an ordinary server stop outside the pod
//! cgroups. A live or unobservable supervisor is a veto only. Neither a
//! name in runtime-bin-dir nor argv gives us permission to signal a PID.

use std::fs;
use std::io::{self, Read as _};
use std::os::unix::ffi::OsStrExt as _;
use std::path::Path;

use super::Layout;

/// Check the pre-stop unit cgroup as well as the managed command line.
/// Adoption can retain an older image and a different unit cgroup.
pub(super) fn check(layout: &Layout, procfs: &Path) -> Result<(), String> {
    let Some(group) = layout.server_unit_group.as_deref() else {
        return Ok(());
    };
    let entries = fs::read_dir(procfs).map_err(|e| format!("list runtime processes: {e}"))?;
    let mut buf = Vec::new();
    for entry in entries {
        let entry = entry.map_err(|e| format!("list runtime processes: {e}"))?;
        let Some(pid) = entry
            .file_name()
            .to_str()
            .and_then(|s| s.parse::<u32>().ok())
        else {
            continue;
        };
        let path = entry.path();
        buf.clear();
        // Only an initial prefix is needed. Linux paths in the managed
        // argv fit here, including all three sibling paths and both roots.
        let read =
            fs::File::open(path.join("cmdline")).and_then(|f| f.take(65536).read_to_end(&mut buf));
        if let Err(e) = read {
            if disappeared(&path, &e) {
                continue;
            }
            return Err(format!("cannot check runtime process {pid}: {e}"));
        }
        if supervisor(layout, &buf) {
            return Err(format!("managed supervisor PID {pid} still running"));
        }
    }
    // The server's unit is distinct from the pod subtree. Its recursive
    // population count also catches an exec or a respawn during the scan.
    match fs::read_to_string(group.join("cgroup.events")) {
        Ok(s) if s.lines().any(|line| line == "populated 0") => Ok(()),
        Ok(_) => Err(format!("{} populated or state unknown", group.display())),
        Err(e) if disappeared(group, &e) => Ok(()),
        Err(e) => Err(format!("cannot check {}: {e}", group.display())),
    }
}

fn disappeared(path: &Path, e: &io::Error) -> bool {
    matches!(
        e.kind(),
        io::ErrorKind::NotFound | io::ErrorKind::NotADirectory
    ) && path
        .symlink_metadata()
        .is_err_and(|e| e.kind() == io::ErrorKind::NotFound)
}

/// Both standalone and multicall forms from managed_rt::anchor_argv_for.
/// The socket name and run directory survive executable moves. A different
/// host's paths or an unrelated utility beside the binary do not match.
fn supervisor(layout: &Layout, cmd: &[u8]) -> bool {
    let mut args = cmd.split(|b| *b == 0);
    let Some(program) = args.next() else {
        return false;
    };
    let mut flag = args.next();
    if flag == Some(b"__rt") || flag == Some(b"__anchor") {
        flag = args.next();
    }
    let name = match flag {
        Some(b"--socket") => "rustkube-anchor",
        Some(b"--anchor") => "rustkube-rt",
        _ => return false,
    };
    let Some(owner) = args
        .next()
        .and_then(|s| s.strip_prefix(b"rustkube-anchor-"))
    else {
        return false;
    };
    if owner.is_empty() || !owner.iter().all(u8::is_ascii_digit) {
        return false;
    }
    if layout
        .managed_bin_dir
        .as_ref()
        .is_some_and(|d| d.join(name).as_os_str().as_bytes() == program)
    {
        return true;
    }
    // Self-exec uses /proc/self/exe, and a separately located runtime
    // may also have been adopted from an older binary directory.
    while let Some(arg) = args.next() {
        if arg == b"--run-dir" {
            return args.next().is_some_and(|run| {
                layout
                    .run_dirs
                    .iter()
                    .any(|d| d.as_os_str().as_bytes() == run)
            });
        }
    }
    false
}
