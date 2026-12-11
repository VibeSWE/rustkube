//! # `rk-lb` — bare-metal `type: LoadBalancer` Services
//!
//! RustKube's built-in load balancer: what a cloud provider's load balancer
//! or MetalLB does for `type: LoadBalancer` Services, without either. The
//! data plane already exists (`rk-proxy` routes `status.loadBalancer.ingress`
//! addresses to endpoints, honours `loadBalancerSourceRanges`,
//! `externalTrafficPolicy` and `healthCheckNodePort`); this crate is the
//! pure core of the two missing jobs:
//!
//! 1. **Allocate**: [`pool`] parses and validates the operator's address
//!    pools and [`ipam`] decides which pool address each Service holds,
//!    restart-safe and with MetalLB-compatible sharing; [`svc`] reads what a
//!    Service asks for (MetalLB's annotations included).
//!
//! 2. **Make the addresses reachable**: [`nodeip`] plans `--lb-mode=node-ip`
//!    (the Service's addresses are its nodes' addresses, K3s ServiceLB's
//!    model), and for `--lb-mode=l2` [`elect`] picks the one node that
//!    announces each address, from the nodes [`liveness`] sees renewing
//!    their leases; [`announce`] is what each node's speaker answers for.
//!
//! 3. **Answer on the wire** (Linux): [`wire`] parses and builds ARP and
//!    NDP frames, [`responder`] answers for the announced addresses on one
//!    interface through the crate's only unsafe module, [`sys`] (raw
//!    `AF_PACKET` sockets), and [`route`] finds the interface an address
//!    lives on.
//!
//! The `rk-controller-manager` `service-lb-controller` drives it; the
//! property tests in `tests/suite` pin the invariants (no address held
//! twice except by compatible sharers, nothing leaked on release, a restart
//! rebuilds the same holds, allocation is deterministic).

#![deny(unsafe_code)]
#![deny(clippy::indexing_slicing)]
#![warn(missing_docs)]

pub mod announce;
pub mod elect;
pub mod ipam;
pub mod liveness;
pub mod mode;
pub mod nodeip;
pub mod pool;
#[cfg(target_os = "linux")]
pub mod responder;
pub mod route;
pub mod svc;
#[cfg(target_os = "linux")]
pub mod sys;
pub mod wire;

pub use ipam::{AllocError, FamilyPolicy, Ipam, PoolUsage, PortKey, Protocol, Request, SvcKey};
pub use liveness::Liveness;
pub use mode::LbMode;
pub use nodeip::{NodeView, PortBook, PortError};
pub use pool::{DEFAULT_POOL, Family, IpRange, Pool, PoolError, PoolSet};
