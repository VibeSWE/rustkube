use super::*;

#[test]
fn no_swap_is_independent_of_the_memory_limit() {
    let d = ScratchDir::new("noswap").unwrap();
    let leaf = d.path();
    let swap = leaf.join("memory.swap.max");
    let memory = leaf.join("memory.max");
    let limits = LeafLimits::default();
    // Kernels without swap accounting do not have this interface.
    assert_eq!(apply(leaf, &limits).unwrap(), 0);
    assert!(!swap.exists());
    std::fs::write(&memory, "max").unwrap();
    std::fs::write(&swap, "max").unwrap();
    assert_eq!(apply(leaf, &limits).unwrap(), 0);
    assert_eq!(std::fs::read_to_string(&swap).unwrap(), "0");
    assert_eq!(std::fs::read_to_string(&memory).unwrap(), "max");

    std::fs::write(&swap, "max").unwrap();
    let limited = LeafLimits {
        memory_max: 4096,
        ..limits.clone()
    };
    assert_eq!(apply(leaf, &limited).unwrap(), applied::MEMORY_MAX);
    assert_eq!(std::fs::read_to_string(&swap).unwrap(), "0");
    std::fs::remove_file(&swap).unwrap();
    std::os::unix::fs::symlink(&memory, &swap).unwrap();
    assert!(apply(leaf, &limits).is_err());
    assert_eq!(std::fs::read_to_string(&memory).unwrap(), "4096");
}
