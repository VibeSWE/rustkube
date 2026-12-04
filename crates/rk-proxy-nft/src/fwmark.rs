//! Firewall mark (`skb->mark` / `fwmark`) bit-allocation & Tailscale isolation
//! invariants (proven live on Linux 7.0 in `rk-proxy-spike`, ADR-008 / ADR-023).

pub use rk_proxy_model::{RUSTKUBE_MASQ_MARK, RUSTKUBE_MASQ_MASK, TAILSCALE_RESERVED_MASK};

/// Tailscale subnet-router forwarding/SNAT mark (bit 18: `0x0004_0000`).
pub const TAILSCALE_SUBNET_MARK: u32 = 0x0004_0000;

/// Tailscale bypass/direct-route mark (bit 19: `0x0008_0000`).
pub const TAILSCALE_BYPASS_MARK: u32 = 0x0008_0000;

const _: () = assert!(
    (RUSTKUBE_MASQ_MASK & TAILSCALE_RESERVED_MASK) == 0,
    "RustKube masquerade mask must be strictly bit-disjoint from Tailscale mask 0x00ff_0000"
);
const _: () = assert!(
    (TAILSCALE_SUBNET_MARK & TAILSCALE_RESERVED_MASK) == TAILSCALE_SUBNET_MARK
        && (TAILSCALE_BYPASS_MARK & TAILSCALE_RESERVED_MASK) == TAILSCALE_BYPASS_MARK
        && (TAILSCALE_SUBNET_MARK & TAILSCALE_BYPASS_MARK) == 0,
    "Tailscale subnet and bypass marks must sit disjointly inside 0x00ff_0000"
);

/// Returns the `(mask, xor)` pair for `nf_tables` `NFT_BITWISE_MASK_XOR`
/// (`dreg = (sreg & mask) ^ xor`) to OR `bits` into a 32-bit host-order mark
/// without disturbing foreign (Tailscale) bits.
#[inline]
#[must_use]
pub const fn nft_bitwise_or_params(bits: u32) -> (u32, u32) {
    (!bits, bits)
}

/// Returns the `(mask, xor)` pair for `nf_tables` `NFT_BITWISE_MASK_XOR`
/// to isolate `mask` (`dreg = sreg & mask`) prior to a masked equality `cmp`.
#[inline]
#[must_use]
pub const fn nft_bitwise_and_params(mask: u32) -> (u32, u32) {
    (mask, 0)
}
