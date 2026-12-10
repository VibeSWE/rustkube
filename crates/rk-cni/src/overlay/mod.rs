//! `NETLINK_ROUTE` codecs and calls for the VXLAN pod-network overlay
//! (Flannel's kernel `vxlan` mode), zero `unsafe`, no `ip`/`bridge` subprocesses.
//!
//! Per node the overlay is one `vxlan` device with no address of its own
//! ([`encode_vxlan_create`]); the node agent finds it again with
//! [`parse_link_dump`] and reconciles owned per-peer kernel entries around it.
//!
//! Every request encoder emits exactly the bytes `iproute2` sends for the same
//! command (attribute order included); the golden tests hold them to captured
//! `ip` requests, and the decoders to captured kernel dumps.

#![deny(clippy::indexing_slicing)]

use crate::error::CniError;
use crate::netlink::{next_seq, open_route_socket, send_and_expect_ack};

mod link;

#[cfg(test)]
pub(crate) mod golden;

pub use link::*;

const NLM_F_EXCL: u16 = 0x0200;

/// An Ethernet (link-layer) address.
pub type MacAddr = [u8; 6];

fn invalid(ctx: &str, msg: impl Into<String>) -> CniError {
    CniError::netlink(ctx, msg)
}

fn index_i32(ctx: &str, index: u32) -> Result<i32, CniError> {
    i32::try_from(index).map_err(|e| invalid(ctx, format!("interface index {index}: {e}")))
}

fn mac(payload: &[u8]) -> Option<MacAddr> {
    <MacAddr>::try_from(payload).ok()
}

fn request(
    ctx: &str,
    build: impl FnOnce(u32) -> Result<Vec<u8>, CniError>,
) -> Result<(), CniError> {
    let sock = open_route_socket()?;
    let seq = next_seq();
    let msg = build(seq)?;
    send_and_expect_ack(&sock, &msg, seq, ctx)
}
