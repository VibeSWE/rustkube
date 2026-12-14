//! DO NOT LAND: F-324 r8 negative control (R7-7) on r7b.

use super::*;

/// R7-7: the input reader blocks on a FIFO without a writer (an env or
/// config path swapped for one stalls install and uninstall).
#[test]
fn nc_r7_7_an_input_fifo_blocks_the_reader() {
    let tmp = tempfile::tempdir().unwrap();
    let fifo = tmp.path().join("agent.env");
    rustix::fs::mknodat(
        rustix::fs::CWD,
        &fifo,
        rustix::fs::FileType::Fifo,
        rustix::fs::Mode::from_raw_mode(0o600),
        0,
    )
    .unwrap();
    let (tx, rx) = std::sync::mpsc::channel();
    let p = fifo.clone();
    std::thread::spawn(move || drop(tx.send(read_file(&p).map_err(|e| e.to_string()))));
    let got = rx.recv_timeout(std::time::Duration::from_secs(5));
    assert!(
        got.is_ok(),
        "R7-7 DEFECT: read_file({}) (a FIFO without a writer) blocked for 5 s",
        fifo.display()
    );
}
