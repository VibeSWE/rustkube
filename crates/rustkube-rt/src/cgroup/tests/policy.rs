//! OOM group policy of a leaf.

use super::*;

#[test]
fn oom_policy_resets_on_reused_leaf() {
    let dir = ScratchDir::new("oom-group").unwrap();
    let group = dir.path().join("memory.oom.group");
    std::fs::write(&group, "0").unwrap();
    std::fs::write(dir.path().join("memory.max"), "max").unwrap();
    for (single_process_oom_kill, expected) in [(false, "1"), (true, "0"), (false, "1")] {
        let limits = LeafLimits {
            single_process_oom_kill,
            memory_max: 32 << 20,
            ..LeafLimits::default()
        };
        apply(dir.path(), &limits).unwrap();
        assert_eq!(std::fs::read_to_string(&group).unwrap(), expected);
    }
}
