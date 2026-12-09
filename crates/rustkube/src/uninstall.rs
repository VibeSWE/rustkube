//! `rustkube uninstall [--dry-run] [--keep-data] [--bin PATH] [-o json]`:
//! removes everything a RustKube install put on this Linux host.

pub mod planner;
pub mod scan;

pub use planner::*;

#[cfg(test)]
mod tests;
