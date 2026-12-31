//! OOM group and swap policy of a leaf.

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

#[test]
fn no_swap_is_independent_of_memory_limit() {
    let dir = ScratchDir::new("noswap").unwrap();
    let swap = dir.path().join("memory.swap.max");
    let memory = dir.path().join("memory.max");
    std::fs::write(&memory, "max").unwrap();
    for memory_max in [0, 32 << 20] {
        std::fs::write(&swap, "max").unwrap();
        let limits = LeafLimits {
            memory_max,
            ..LeafLimits::default()
        };
        let bits = apply(dir.path(), &limits).unwrap();
        assert_eq!(std::fs::read_to_string(&swap).unwrap(), "0");
        assert_eq!(bits & applied::MEMORY_MAX != 0, memory_max != 0);
    }
    std::fs::remove_file(&swap).unwrap();
    apply(dir.path(), &LeafLimits::default()).unwrap();
    std::fs::create_dir(&swap).unwrap();
    assert!(apply(dir.path(), &LeafLimits::default()).is_err());
}
