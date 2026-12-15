//! DO NOT LAND. 67ea23a41 selected-unit scan loop, unit_active,
//! stop-unit arm and quiescent. Only the manager I/O is synthetic.
use super::*;
use std::process::Stdio;
thread_local! {static TRACE: std::cell::RefCell<Vec<String>> = const {std::cell::RefCell::new(Vec::new())};}
fn systemd_booted() -> bool {
    true
}
fn systemctl(args: &[&str]) -> Result<(), String> {
    assert_eq!(args, ["stop", service::SERVER_UNIT]);
    TRACE.with(|t| t.borrow_mut().push(args.join(" ")));
    Ok(())
}
struct Command(String);
impl Command {
    fn new(prog: &str) -> Self {
        assert_eq!(prog, "systemctl");
        Self(String::new())
    }
    fn args(mut self, args: [&str; 2]) -> Self {
        assert_eq!(args, ["is-active", service::SERVER_UNIT]);
        self.0 = args.join(" ");
        self
    }
    fn stdin(self, _: Stdio) -> Self {
        self
    }
    fn stderr(self, _: Stdio) -> Self {
        self
    }
    fn output(self) -> std::io::Result<std::process::Output> {
        TRACE.with(|t| t.borrow_mut().push(self.0));
        Err(std::io::Error::new(
            std::io::ErrorKind::ConnectionRefused,
            "recorded manager query failure after stop",
        ))
    }
}
fn unit_active(unit: &str) -> bool {
    Command::new("systemctl")
        .args(["is-active", unit])
        .stdin(Stdio::null())
        .stderr(Stdio::null())
        .output()
        .is_ok_and(|o| {
            matches!(
                String::from_utf8_lossy(&o.stdout).trim(),
                "active" | "activating" | "deactivating" | "reloading" | "refreshing"
            )
        })
}
pub fn quiescent(stops: &[Step], results: &[Result<(), String>], sc: &Scan) -> Result<(), String> {
    let failed = results.iter().any(Result::is_err);
    if !failed && sc.active_units.is_empty() && sc.stray_pids.is_empty() {
        return Ok(());
    }
    let mut lines: Vec<String> = stops
        .iter()
        .zip(results)
        .map(|(st, r)| match r {
            Ok(()) => format!("{} {}: ok", st.action(), st.target()),
            Err(e) => format!("{} {}: failed: {e}", st.action(), st.target()),
        })
        .collect();
    if !sc.active_units.is_empty() {
        lines.push(format!(
            "still active after the stop: {}",
            sc.active_units.join(", ")
        ));
    }
    if !sc.stray_pids.is_empty() {
        let pids: Vec<String> = sc.stray_pids.iter().map(u32::to_string).collect();
        lines.push(format!(
            "processes of the binary still running: {}",
            pids.join(",")
        ));
    }
    Err(format!(
        "the installed roles did not stop ({}): nothing was removed (data, units and state are \
         kept); stop them (`systemctl stop rustkube rustkube-agent rustkube-agent-rt`), then \
         rerun",
        lines.join("; ")
    ))
}

#[test]
fn r10_7_selected_unit_query_failure_after_stop_blocks_removal() {
    let tmp = tempfile::tempdir().unwrap();
    let layout = Layout {
        unit_dir: tmp.path().to_owned(),
        units: vec![service::SERVER_UNIT.to_owned()],
        keep_node_network: true,
        ..Layout::default()
    };
    let stops = [Step::StopUnit(service::SERVER_UNIT.to_owned())];
    let results = stops
        .iter()
        .map(|st| match st {
            Step::StopUnit(u) => systemctl(&["stop", u]),
            _ => unreachable!(),
        })
        .collect::<Vec<_>>();
    assert_eq!(results, [Ok(())]);
    let mut s = Scan::default();
    for unit in service::ALL_UNITS
        .iter()
        .copied()
        .filter(|u| layout.units.iter().any(|l| l == u))
    {
        if layout.unit_file(unit).symlink_metadata().is_ok() {
            s.unit_files.push(unit.to_owned());
        }
        if systemd_booted() && unit_active(unit) {
            s.active_units.push(unit.to_owned());
        }
    }

    TRACE.with(|t| {
        assert_eq!(
            *t.borrow(),
            ["stop rustkube.service", "is-active rustkube.service"]
        )
    });
    let r = quiescent(&stops, &results, &s);
    assert!(
        r.is_err(),
        "R10-7 DEFECT: a failed selected-unit query after stop admitted removal: {r:?}"
    );
}
