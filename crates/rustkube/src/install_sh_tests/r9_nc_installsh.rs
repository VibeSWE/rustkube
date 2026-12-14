//! DO-NOT-LAND: the r9 install.sh defect test (R8-3) on the r8 head,
//! expected to FAIL with its `R8-3 DEFECT` message.

use std::fs;
use std::path::Path;

use super::{STUB_OK, run_sh, write_exec};

/// F-324 R8-3: an existing config.yaml that is a FIFO without a writer, or
/// a symlink, is refused at once, before anything is staged or written,
/// even when the staged binary's checks would pass.
#[test]
fn nc_r8_3_install_sh_refuses_a_special_config_before_any_change() {
    let config = |root: &Path| {
        let c = root.join("etc/rustkube/config.yaml");
        fs::remove_file(&c).unwrap();
        c
    };
    let fifo = |root: &Path| {
        rustix::fs::mknodat(
            rustix::fs::CWD,
            &config(root),
            rustix::fs::FileType::Fifo,
            rustix::fs::Mode::from_raw_mode(0o644),
            0,
        )
        .unwrap();
    };
    let link = |root: &Path| {
        write_exec(&root.join("src/other.yaml"), "disable-agent: true\n", 0o644);
        std::os::unix::fs::symlink(root.join("src/other.yaml"), config(root)).unwrap();
    };
    let args = "--binary @/src/rustkube --bin-dir @/bin --no-start";
    for (case, setup) in [("a FIFO", &fifo as &dyn Fn(&Path)), ("a symlink", &link)] {
        let r = run_sh(&[], args, STUB_OK, setup);
        assert!(
            !r.blocked && r.changed.is_empty() && !r.success,
            "R8-3 DEFECT (config.yaml is {case}): install.sh did not refuse before any change \
             (blocked: {}, changed: {:?})\n{}\n{}",
            r.blocked,
            r.changed,
            r.stderr,
            r.calls
        );
        assert!(
            r.stderr.contains("is not a regular file") && !r.calls.contains("stub install-service"),
            "{case}: {}\n{}",
            r.stderr,
            r.calls
        );
    }
}
