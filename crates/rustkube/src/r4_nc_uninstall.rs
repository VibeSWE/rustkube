//! DO NOT LAND: install-service r4 negative control for R3-3 (uninstall
//! side); must FAIL on r3 (be26a3f24) with "R3-3 DEFECT".

use super::*;

#[test]
fn nc_r3_3_keep_data_never_removes_a_kept_root() {
    // Voter data /srv/voter with runtime-socket /srv/rk/rt.sock (claimed as
    // a run dir), worker --data-dir /srv/rk/worker.
    let mut layout = Layout::defaults();
    layout.data_dirs.push(pb("/srv/voter"));
    layout.run_dirs.push(pb("/srv/rk"));
    layout.add_agent(&crate::hostroles::AgentFacts {
        data_dir: pb("/srv/rk/worker"),
        env_files: Vec::new(),
        args: Vec::new(),
        backend: None,
    });
    layout.scope(Role::All, None);
    let scan = Scan {
        existing: vec![pb("/srv/voter"), pb("/srv/rk"), pb("/srv/rk/worker")],
        ..Scan::default()
    };
    let p = plan(&layout, &scan, Options { keep_data: true });
    let kept = Path::new("/srv/rk/worker");
    let removed: Vec<&PathBuf> = p
        .steps
        .iter()
        .filter_map(|s| match s {
            Step::RemoveTree(t) if kept.starts_with(t) => Some(t),
            _ => None,
        })
        .collect();
    assert!(
        removed.is_empty(),
        "R3-3 DEFECT: `uninstall --keep-data` keeps {} but removes {removed:?}",
        kept.display()
    );
}
