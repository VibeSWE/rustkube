//! Test-gate helper: appends stdin lines to a CRI log through the runtime's own
//! [`rustkube_rt::crilog::CriLog`], i.e. the code that names, rotates and prunes the
//! log files of a real `rustkube-rt` container.
//!
//! ```text
//! crilog_writer <log-root> <log-path> <max-size-bytes> <max-files>
//! ```
//!
//! Every line read from stdin becomes one complete `stdout` record, appended (and
//! rotated) exactly as the runtime's log pump does. After each record is on disk the
//! helper prints the number of rotations so far on its stdout, so a gate that has no
//! real container (`rustkube server --fake-runtime`) still follows log files produced
//! by the shipped rotation code, and knows when a rotation happened.

use std::io::{BufRead, Write};
use std::path::Path;
use std::process::ExitCode;
use std::time::SystemTime;

use rustkube_rt::crilog::{CriLog, RotationPolicy, StreamKind, push_cri_line};

fn run() -> Result<(), String> {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let [root, path, max_size, max_files] = args.as_slice() else {
        return Err(
            "usage: crilog_writer <log-root> <log-path> <max-size-bytes> <max-files>".to_owned(),
        );
    };
    let policy = RotationPolicy {
        max_size: max_size.parse().map_err(|e| format!("max-size: {e}"))?,
        max_files: max_files.parse().map_err(|e| format!("max-files: {e}"))?,
    };
    let mut log = CriLog::open(Path::new(root), Path::new(path), policy)
        .map_err(|e| format!("open {path}: {e}"))?;
    let mut record = Vec::new();
    for line in std::io::stdin().lock().lines() {
        let line = line.map_err(|e| format!("stdin: {e}"))?;
        let now = SystemTime::now();
        record.clear();
        push_cri_line(&mut record, now, StreamKind::Stdout, true, line.as_bytes());
        log.append(&record, now)
            .map_err(|e| format!("append: {e}"))?;
        let mut out = std::io::stdout().lock();
        writeln!(out, "{}", log.rotations)
            .and_then(|()| out.flush())
            .map_err(|e| format!("stdout: {e}"))?;
    }
    Ok(())
}

fn main() -> ExitCode {
    match run() {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            drop(writeln!(std::io::stderr().lock(), "crilog_writer: {e}"));
            ExitCode::FAILURE
        }
    }
}
