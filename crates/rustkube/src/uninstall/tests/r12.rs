//! R12 controls only inspect private trees and synthetic service evidence.
use super::*;

/// Exercise the actual plan, pin, stage, rollback, retry and record
/// retirement on private ordinary storage. The basename has to work on
/// bpffs too. A real bpffs mount is separate verifier coverage.
#[test]
fn r11_3_proxy_pin_root_stages_without_a_dot_and_retries() {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path().canonicalize().unwrap();
    let pins = root.join("rustkube-proxy");
    std::fs::create_dir(&pins).unwrap();
    let sibling = root.join("rk-uninstall-other");
    std::fs::create_dir(&sibling).unwrap();
    let l = Layout {
        bpf_pin_roots: vec![pins.clone()],
        bin: root.join("bin/rustkube"),
        etc_dir: root.join("etc"),
        unit_dir: root.join("units"),
        ..Layout::default()
    };
    let sc = Scan {
        existing: vec![pins.clone()],
        ..Scan::default()
    };
    for keep_data in [false, true] {
        let steps = plan(&l, &sc, Options { keep_data }).steps;
        assert_eq!(steps, [Step::RemoveTree(pins.clone())]);
        let h = open_handles(&l).unwrap();
        let p = h.pin_plan(&l, &steps, &mountinfo());
        let pin = p.get(0).unwrap().as_ref().unwrap();
        let parent = root.clone();
        let hook = crate::testhook::set(move |point| {
            if point == "u11-staged" || point == "u11-rmdir" {
                let staged = std::fs::read_dir(&parent)
                    .unwrap()
                    .map(|e| e.unwrap().path())
                    .find(|p| p.file_name().unwrap() != "rk-uninstall-other")
                    .unwrap();
                assert!(
                    !staged.file_name().unwrap().to_string_lossy().contains('.'),
                    "R11-3 DEFECT: staging component contains a dot: {staged:?}"
                );
                if !keep_data && point == "u11-rmdir" {
                    std::fs::write(staged.join("late"), b"pin").unwrap();
                }
            }
        });
        let result = h.act_pinned(pin, handles::Op::RemoveTree);
        drop(hook);
        if keep_data {
            result.unwrap();
            assert!(!pins.exists());
        } else {
            assert!(result.unwrap_err().contains("rmdir"));
            assert!(pins.join("late").exists());
        }
        assert!(sibling.is_dir());
        pending::check().unwrap();
    }
}

#[test]
fn r11_5_retry_reports_surviving_masks_without_empty_removal_commands() {
    let worker = service::AGENT_UNIT;
    let units = crate::hostroles::parse_show(
        &format!(
            "Id={worker}\nLoadState=masked\nActiveState=inactive\nMainPID=0\nFragmentPath=/dev/null\n"
        ),
        &[worker],
    );
    let record = pending::Record::prepare(
        Path::new("/fixture/original"),
        Path::new("/fixture/staged"),
        &handles::Ident {
            dev: 1,
            ino: 2,
            mnt: 3,
        },
    )
    .unwrap();
    assert!(pending::check().is_err());
    // Simulate the manual reconciliation of a record before the rename.
    record.cancel().unwrap();
    pending::check().unwrap();
    for keep in [false, true] {
        let (r, _) = resolved(Role::All, keep, Ok((units.clone(), Default::default())));
        let message = r.unwrap_err();
        assert!(
            message.contains("reboot")
                && message.contains(crate::quiesce::MASK_DIR)
                && message.contains("masks set by others")
                && !message.contains("rm -f")
                && !message.contains("disable --now"),
            "R11-5 DEFECT: masked worker recovery guidance: {message}"
        );
    }
    let guidance = service::remove_worker_units(&crate::hostroles::Roles::default());
    assert!(!guidance.contains("disable --now") && !guidance.contains("rm -f"));
}
