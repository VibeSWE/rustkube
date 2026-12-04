//! Firewall mark (`skb->mark` / `fwmark`) bit-allocation & isolation proof
//! between RustKube (`rk-proxy`) and Tailscale (`tailscaled` / Tailscale Operator).
//!
//! Per Track 08 (§2.3), ADR-008, ADR-023, and upstream Tailscale
//! (`tailscale/tsconst/linuxfw.go`):
//! * RustKube reserves **bit 14** (`0x0000_4000`, mask `0x0000_4000`) exclusively
//!   for scoped SNAT/masquerade signaling between DNAT (`prerouting`/`output`)
//!   and SNAT (`postrouting`).
//! * Tailscale reserves **bits 16..=23** (`0x00ff_0000`), using:
//!   - `0x0004_0000` (bit 18, [`TAILSCALE_SUBNET_MARK`]) for subnet-router
//!     forwarding & masquerade (`TailscaleSubnetMark`), and
//!   - `0x0008_0000` (bit 19, [`TAILSCALE_BYPASS_MARK`]) for Tailscale bypass /
//!     loop prevention (`TailscaleBypassMark`).
//! * Every RustKube rule MUST mutate `meta mark` via bitwise read-modify-write
//!   (`meta mark set meta mark | 0x4000` to set, `meta mark set meta mark & ~0x4000`
//!   to clear) and test via masked bit equality (`(meta mark & 0x4000) == 0x4000`),
//!   NEVER via whole-word overwrite (`meta mark set 0x4000`) or unmasked equality.

/// RustKube masquerade mark bit (bit 14: `0x0000_4000`).
pub const RUSTKUBE_MASQ_MARK: u32 = 0x0000_4000;

/// RustKube masquerade mask (`0x0000_4000`).
pub const RUSTKUBE_MASQ_MASK: u32 = 0x0000_4000;

/// Tailscale subnet-router forwarding/SNAT mark (bit 18: `0x0004_0000`,
/// upstream `tailscale/tsconst/linuxfw.go` `TailscaleSubnetMark`).
pub const TAILSCALE_SUBNET_MARK: u32 = 0x0004_0000;

/// Tailscale bypass/direct-route mark (bit 19: `0x0008_0000`,
/// upstream `tailscale/tsconst/linuxfw.go` `TailscaleBypassMark`).
pub const TAILSCALE_BYPASS_MARK: u32 = 0x0008_0000;

/// Tailscale reserved fwmark bitmask (bits 16..=23: `0x00ff_0000`).
pub const TAILSCALE_MASK: u32 = 0x00ff_0000;

/// Combined mark carried by a Tailscale subnet-marked packet (`0x40000`) that has
/// also been flagged for RustKube masquerade (`0x4000`): `0x0004_4000`.
pub const COMBINED_SUBNET_AND_RUSTKUBE_MARK: u32 = TAILSCALE_SUBNET_MARK | RUSTKUBE_MASQ_MARK;

/// Combined mark carried by a Tailscale bypass-marked packet (`0x80000`) that has
/// also been flagged for RustKube masquerade (`0x4000`): `0x0008_4000`.
pub const COMBINED_BYPASS_AND_RUSTKUBE_MARK: u32 = TAILSCALE_BYPASS_MARK | RUSTKUBE_MASQ_MARK;

// Compile-time bit-disjointness invariants (ADR-008 / ADR-023 / linuxfw.go).
const _: () = assert!(
    (RUSTKUBE_MASQ_MASK & TAILSCALE_MASK) == 0,
    "RustKube masquerade mask must be strictly bit-disjoint from Tailscale mask 0x00ff0000"
);
const _: () = assert!(
    (RUSTKUBE_MASQ_MARK & !RUSTKUBE_MASQ_MASK) == 0,
    "RustKube mark must sit strictly inside its mask"
);
const _: () = assert!(
    (TAILSCALE_SUBNET_MARK & TAILSCALE_MASK) == TAILSCALE_SUBNET_MARK,
    "Tailscale subnet mark 0x40000 must sit inside Tailscale mask 0x00ff0000"
);
const _: () = assert!(
    (TAILSCALE_BYPASS_MARK & TAILSCALE_MASK) == TAILSCALE_BYPASS_MARK,
    "Tailscale bypass mark 0x80000 must sit inside Tailscale mask 0x00ff0000"
);
const _: () = assert!(
    (TAILSCALE_SUBNET_MARK & TAILSCALE_BYPASS_MARK) == 0,
    "Tailscale subnet (0x40000) and bypass (0x80000) bits must be disjoint"
);
const _: () = assert!(
    (COMBINED_SUBNET_AND_RUSTKUBE_MARK & RUSTKUBE_MASQ_MASK) == RUSTKUBE_MASQ_MARK
        && (COMBINED_SUBNET_AND_RUSTKUBE_MARK & TAILSCALE_SUBNET_MARK) == TAILSCALE_SUBNET_MARK,
    "Combined 0x44000 mark must satisfy both RustKube and Tailscale subnet masked checks"
);
const _: () = assert!(
    (COMBINED_BYPASS_AND_RUSTKUBE_MARK & RUSTKUBE_MASQ_MASK) == RUSTKUBE_MASQ_MARK
        && (COMBINED_BYPASS_AND_RUSTKUBE_MARK & TAILSCALE_BYPASS_MARK) == TAILSCALE_BYPASS_MARK,
    "Combined 0x84000 mark must satisfy both RustKube and Tailscale bypass masked checks"
);

/// Apply RustKube's masquerade bit via bitwise OR (`mark | 0x4000`), leaving all
/// other bits (including Tailscale's `0x00ff_0000`) untouched.
///
/// In `nf_tables` `NFT_BITWISE_MASK_XOR` (`dreg = (sreg & mask) ^ xor`):
/// `mask = !RUSTKUBE_MASQ_MARK` (`0xffff_bfff`), `xor = RUSTKUBE_MASQ_MARK` (`0x0000_4000`).
#[inline]
#[must_use]
pub const fn set_rustkube_masq(mark: u32) -> u32 {
    (mark & !RUSTKUBE_MASQ_MARK) ^ RUSTKUBE_MASQ_MARK
}

/// Clear ONLY RustKube's masquerade bit (`mark & !0x4000`), leaving all other
/// bits (including Tailscale's `0x00ff_0000`) untouched.
#[inline]
#[must_use]
pub const fn clear_rustkube_masq(mark: u32) -> u32 {
    mark & !RUSTKUBE_MASQ_MARK
}

/// Test whether RustKube's masquerade bit is set (`(mark & 0x4000) == 0x4000`).
#[inline]
#[must_use]
pub const fn has_rustkube_masq(mark: u32) -> bool {
    (mark & RUSTKUBE_MASQ_MASK) == RUSTKUBE_MASQ_MARK
}

/// Apply Tailscale's subnet-router mark (`0x40000`) via bitwise OR.
#[inline]
#[must_use]
pub const fn set_tailscale_subnet_mark(mark: u32) -> u32 {
    (mark & !TAILSCALE_SUBNET_MARK) ^ TAILSCALE_SUBNET_MARK
}

/// Test whether Tailscale's subnet-router mark bit is set (`(mark & 0x40000) == 0x40000`).
#[inline]
#[must_use]
pub const fn has_tailscale_subnet_mark(mark: u32) -> bool {
    (mark & TAILSCALE_SUBNET_MARK) == TAILSCALE_SUBNET_MARK
}

/// Apply Tailscale's bypass mark (`0x80000`) via bitwise OR.
#[inline]
#[must_use]
pub const fn set_tailscale_bypass_mark(mark: u32) -> u32 {
    (mark & !TAILSCALE_BYPASS_MARK) ^ TAILSCALE_BYPASS_MARK
}

/// Test whether Tailscale's bypass mark bit is set (`(mark & 0x80000) == 0x80000`).
#[inline]
#[must_use]
pub const fn has_tailscale_bypass_mark(mark: u32) -> bool {
    (mark & TAILSCALE_BYPASS_MARK) == TAILSCALE_BYPASS_MARK
}

/// Return the `(mask, xor)` pair used by `nf_tables` `NFT_BITWISE_MASK_XOR`
/// (`dreg = (sreg & mask) ^ xor`) to OR `bits` into a 32-bit host-order mark.
#[inline]
#[must_use]
pub const fn nft_bitwise_or_params(bits: u32) -> (u32, u32) {
    (!bits, bits)
}

/// Return the `(mask, xor)` pair used by `nf_tables` `NFT_BITWISE_MASK_XOR`
/// to isolate `mask` (`dreg = sreg & mask`) prior to a `cmp` check.
#[inline]
#[must_use]
pub const fn nft_bitwise_and_params(mask: u32) -> (u32, u32) {
    (mask, 0)
}

#[cfg(test)]
mod tests {
    use proptest::prelude::*;

    use super::*;

    #[test]
    fn rustkube_and_tailscale_marks_match_upstream_linuxfw_bits() {
        assert_eq!(RUSTKUBE_MASQ_MARK, 1 << 14);
        assert_eq!(TAILSCALE_SUBNET_MARK, 1 << 18); // 0x40000
        assert_eq!(TAILSCALE_BYPASS_MARK, 1 << 19); // 0x80000
        assert_eq!(RUSTKUBE_MASQ_MASK & TAILSCALE_MASK, 0);

        let subnet_plus_rk = set_rustkube_masq(set_tailscale_subnet_mark(0));
        assert_eq!(subnet_plus_rk, 0x0004_4000);
        assert!(has_tailscale_subnet_mark(subnet_plus_rk));
        assert!(!has_tailscale_bypass_mark(subnet_plus_rk));
        assert!(has_rustkube_masq(subnet_plus_rk));

        let bypass_plus_rk = set_rustkube_masq(set_tailscale_bypass_mark(0));
        assert_eq!(bypass_plus_rk, 0x0008_4000);
        assert!(has_tailscale_bypass_mark(bypass_plus_rk));
        assert!(!has_tailscale_subnet_mark(bypass_plus_rk));
        assert!(has_rustkube_masq(bypass_plus_rk));
    }

    #[test]
    fn combined_subnet_bypass_and_rustkube_bits_preserve_independently() {
        // Both Tailscale bits plus RustKube bit simultaneously: masked bit checks all hold.
        let all_three = set_rustkube_masq(set_tailscale_bypass_mark(set_tailscale_subnet_mark(0)));
        assert_eq!(all_three, 0x000c_4000);
        assert!(has_tailscale_subnet_mark(all_three));
        assert!(has_tailscale_bypass_mark(all_three));
        assert!(has_rustkube_masq(all_three));

        let after_clear = clear_rustkube_masq(all_three);
        assert_eq!(after_clear, 0x000c_0000);
        assert!(has_tailscale_subnet_mark(after_clear));
        assert!(has_tailscale_bypass_mark(after_clear));
        assert!(!has_rustkube_masq(after_clear));
    }

    #[test]
    fn nft_mask_xor_formula_matches_bitwise_or() {
        let (mask, xor) = nft_bitwise_or_params(RUSTKUBE_MASQ_MARK);
        for input in [
            0u32,
            TAILSCALE_SUBNET_MARK,
            TAILSCALE_BYPASS_MARK,
            TAILSCALE_SUBNET_MARK | TAILSCALE_BYPASS_MARK,
            0xffff_ffff,
        ] {
            assert_eq!((input & mask) ^ xor, input | RUSTKUBE_MASQ_MARK);
        }
    }

    proptest! {
        #[test]
        fn rustkube_mark_ops_never_perturb_tailscale_or_foreign_bits(initial in any::<u32>()) {
            let foreign_before = initial & !RUSTKUBE_MASQ_MASK;
            let ts_bits_before = initial & TAILSCALE_MASK;

            let after_set = set_rustkube_masq(initial);
            prop_assert!(has_rustkube_masq(after_set));
            prop_assert_eq!(after_set & !RUSTKUBE_MASQ_MASK, foreign_before);
            prop_assert_eq!(after_set & TAILSCALE_MASK, ts_bits_before);
            prop_assert_eq!(
                has_tailscale_subnet_mark(after_set),
                has_tailscale_subnet_mark(initial)
            );
            prop_assert_eq!(
                has_tailscale_bypass_mark(after_set),
                has_tailscale_bypass_mark(initial)
            );

            let after_clear = clear_rustkube_masq(after_set);
            prop_assert!(!has_rustkube_masq(after_clear));
            prop_assert_eq!(after_clear & TAILSCALE_MASK, ts_bits_before);
            prop_assert_eq!(after_clear, foreign_before);
        }

        #[test]
        fn nft_bitwise_helpers_match_rust_ops_for_all_u32(val in any::<u32>(), bits in any::<u32>()) {
            let (or_mask, or_xor) = nft_bitwise_or_params(bits);
            prop_assert_eq!((val & or_mask) ^ or_xor, val | bits);

            let (and_mask, and_xor) = nft_bitwise_and_params(bits);
            prop_assert_eq!((val & and_mask) ^ and_xor, val & bits);
        }
    }
}
