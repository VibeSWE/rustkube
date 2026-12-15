//! IPv4 CIDR block type shared across `rustkube server` crates.

use core::fmt;
use core::net::Ipv4Addr;
use core::str::FromStr;

use crate::error::{ServerError, err_config};

/// An IPv4 CIDR block (`10.96.0.0/12`).
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Ipv4Cidr {
    /// Network address (host bits zero).
    pub addr: Ipv4Addr,
    /// Prefix length (`0..=32`).
    pub prefix: u8,
}

const _: () = assert!(core::mem::size_of::<Ipv4Cidr>() <= 8);

impl Ipv4Cidr {
    fn mask(self) -> u32 {
        if self.prefix == 0 {
            0
        } else {
            u32::MAX << (32 - u32::from(self.prefix))
        }
    }

    /// First usable host address (`network + 1`): the `kubernetes` Service
    /// ClusterIP for a service CIDR.
    #[must_use]
    pub fn first_host(self) -> Ipv4Addr {
        self.nth_host(1)
    }

    /// `offset`-th host address (`network + offset`), e.g. `+10` for `kube-dns`
    /// (`10.96.0.10` in `10.96.0.0/12`).
    #[must_use]
    pub fn nth_host(self, offset: u32) -> Ipv4Addr {
        Ipv4Addr::from(u32::from(self.addr).wrapping_add(offset))
    }

    /// `true` if `other` lies entirely inside `self`.
    #[must_use]
    pub fn contains_cidr(self, other: Self) -> bool {
        other.prefix >= self.prefix && (u32::from(other.addr) & self.mask()) == u32::from(self.addr)
    }
}

impl fmt::Display for Ipv4Cidr {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}/{}", self.addr, self.prefix)
    }
}

impl FromStr for Ipv4Cidr {
    type Err = ServerError;

    fn from_str(s: &str) -> Result<Self, ServerError> {
        let (ip, bits) = s
            .split_once('/')
            .ok_or_else(|| err_config(format!("invalid CIDR {s:?}: missing '/<prefix>'")))?;
        let addr: Ipv4Addr = ip
            .parse()
            .map_err(|e| err_config(format!("invalid CIDR {s:?}: {e}")))?;
        let prefix: u8 = bits
            .parse()
            .ok()
            .filter(|p| *p <= 32)
            .ok_or_else(|| err_config(format!("invalid CIDR {s:?}: prefix must be 0..=32")))?;
        let cidr = Self { addr, prefix };
        if u32::from(addr) & !cidr.mask() != 0 {
            return Err(err_config(format!(
                "invalid CIDR {s:?}: host bits set (did you mean {}/{prefix}?)",
                Ipv4Addr::from(u32::from(addr) & cidr.mask())
            )));
        }
        Ok(cidr)
    }
}
