//! `rk-stream` integration tests in one binary (AGENTS.md: 1–2 test binaries
//! per crate). `go_interop` stays its own binary because CI and
//! `tests/interop_go/README.md` run it as `--test go_interop`.

mod hardening;
mod loopback;
mod proptest_wire;
