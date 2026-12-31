/// Joined a cgroup leaf.
pub const LEAF: u32 = 1 << 7;
/// `memory.max` written (+ `memory.oom.group = 1`, `memory.swap.max = 0`).
pub const MEMORY_MAX: u32 = 1 << 8;
/// `pids.max` written.
pub const PIDS_MAX: u32 = 1 << 9;
/// `cpu.max` written.
pub const CPU_MAX: u32 = 1 << 10;
/// `cpu.weight` written.
pub const CPU_WEIGHT: u32 = 1 << 11;
/// Default-deny device program attached (F-301, [`crate::devcg`]).
pub const DEVICES: u32 = 1 << 19;
