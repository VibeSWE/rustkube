//! Binary-size probe, baseline: the same std I/O as the codec probes with no codec at all.
//! Subtract its size from `size_fielddesc` / `size_prost` to get the codec's own footprint.

#![allow(clippy::print_stderr, clippy::exit)]

use std::io::Write as _;

fn main() {
    let Some(path) = std::env::args().nth(1) else {
        eprintln!("usage: size_baseline <file>");
        std::process::exit(2);
    };
    match std::fs::read(&path) {
        Ok(mut data) => {
            data.push(b'\n');
            if let Err(e) = std::io::stdout().write_all(&data) {
                eprintln!("stdout: {e}");
                std::process::exit(1);
            }
        }
        Err(e) => {
            eprintln!("{path}: {e}");
            std::process::exit(1);
        }
    }
}
