//! F-209: the VTEP advertisement of an API server without a Node.
//!
//! Workers must only send pod traffic through the overlay to an API server
//! that actually runs it with THEIR VNI and UDP port. Anything else (a voter
//! whose device is not up, one that refused its overlay, one on another
//! backend or other `--vxlan-*` settings) would swallow pod→API traffic.
//! The kubernetes Service DNATs to the voter addresses, and the reply-path
//! rule sends anything from the pod range to a peer through the tunnel.
//! So the advertisement fails safe: no record, no entries.
//!
//! * The voter's node network ([`crate::node_network`]) sets its
//!   [`VtepRecord`] in its [`VtepAdvert`] only after a pass brought the
//!   device up AND installed its routes to the worker pod ranges without an
//!   error. Any failing pass withdraws it.
//! * The voter's apiserver lease reconciler ([`crate::apiserver_leases`])
//!   renews its OWN lease record with it (lease annotation
//!   [`LEASE_ANNOTATION_VXLAN_VTEP`], the same raw record voters already
//!   write, so no new grant). It then publishes the live records of the
//!   listed addresses as [`ANNOTATION_VXLAN_VTEPS`] on
//!   `Endpoints/default/kubernetes`.
//! * A worker trusts a record only for an address that object currently
//!   lists, and peers only on its own VNI and port. Otherwise it keeps the
//!   voter on the underlay and removes any entries it had (diffed each pass).
//!
//! * F-248 (RC7-07): a worker uses a voter's overlay only once that voter
//!   routes back to it. With the record, a voter publishes the InternalIPs
//!   of the Nodes it has a return route to ([`VtepAdvert::set_peers`]; its
//!   reconciler keeps them in a per-voter storage key written only on
//!   change, and lists them as [`ANNOTATION_VXLAN_VTEP_PEERS`]). A worker
//!   not listed by a voter that publishes a list (even an empty one) stays
//!   on the underlay to it; a voter without a list (an older binary) is
//!   trusted on its record alone, as before. Otherwise a worker whose
//!   device came up before the voter saw its annotation would send pod ->
//!   API traffic through the overlay while the voter's replies to its pods
//!   still have no route back.
//!
//! Ordering: the voter's node network changes nothing on the host (device
//! create / recreate / teardown) before its reconciler has published once
//! ([`VtepAdvert::published_once`]). That first publish carries no record,
//! so a record left by an earlier process is withdrawn before its device
//! can change.

use std::collections::BTreeMap;
use std::net::Ipv4Addr;
use std::sync::Arc;

use rk_cni::overlay::MAX_VNI;
use tokio::sync::watch;

use super::VxlanSettings;

/// Annotation of an apiserver lease record: that voter's `<vni>:<port>`.
pub const LEASE_ANNOTATION_VXLAN_VTEP: &str = "rustkube.io/vxlan-vtep";
/// `Endpoints/default/kubernetes` annotation: `<ip>=<vni>:<port>` of every
/// listed API server whose overlay is up, comma-separated, sorted by address.
pub const ANNOTATION_VXLAN_VTEPS: &str = "rustkube.io/vxlan-vteps";

/// F-248: `Endpoints/default/kubernetes` annotation:
/// `<voter ip>=<peer ip>+<peer ip>...` per voter that publishes its routed
/// peers (an empty list: `<voter ip>=`), comma-separated, sorted by voter
/// address ([`format_vtep_peers`]).
pub const ANNOTATION_VXLAN_VTEP_PEERS: &str = "rustkube.io/vxlan-vtep-peers";
/// F-248: the largest [`ANNOTATION_VXLAN_VTEP_PEERS`] value published; a
/// longer one is not published at all (every voter is then trusted on its
/// record alone, as before F-248), with a warning.
pub const MAX_VTEP_PEERS_BYTES: usize = 128 * 1024;
// Under the 256 KiB total annotation size limit, with room for the others.
const _: () = assert!(MAX_VTEP_PEERS_BYTES <= 256 * 1024 / 2);

/// The wire settings an API server's overlay runs with (its VTEP address is
/// the address `default/kubernetes` lists for it).
#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub struct VtepRecord {
    /// VXLAN network identifier.
    pub vni: u32,
    /// UDP destination port.
    pub port: u16,
}

impl VtepRecord {
    /// The record of a device running `s`.
    #[must_use]
    pub const fn of(s: &VxlanSettings) -> Self {
        Self {
            vni: s.vni,
            port: s.port,
        }
    }

    /// `<vni>:<port>`.
    #[must_use]
    pub fn encode(self) -> String {
        format!("{}:{}", self.vni, self.port)
    }

    /// Parses [`Self::encode`]; `None` for anything else (a VNI outside
    /// `1..=MAX_VNI`, port 0, extra text).
    #[must_use]
    pub fn parse(s: &str) -> Option<Self> {
        let (vni, port) = s.trim().split_once(':')?;
        let vni = vni
            .parse::<u32>()
            .ok()
            .filter(|v| (1..=MAX_VNI).contains(v))?;
        let port = port.parse::<u16>().ok().filter(|&p| p != 0)?;
        Some(Self { vni, port })
    }
}

/// [`ANNOTATION_VXLAN_VTEPS`] value of `vteps` (empty: no annotation).
#[must_use]
pub fn format_vteps(vteps: &[(Ipv4Addr, VtepRecord)]) -> String {
    let mut sorted = vteps.to_vec();
    sorted.sort_unstable();
    sorted.dedup_by_key(|v| v.0);
    sorted
        .iter()
        .map(|(ip, r)| format!("{ip}={}", r.encode()))
        .collect::<Vec<_>>()
        .join(",")
}

/// One voter's routed peers: `<ip>+<ip>...`, sorted, duplicates dropped
/// (empty: none).
#[must_use]
pub fn format_peer_ips(peers: &[Ipv4Addr]) -> String {
    let mut sorted = peers.to_vec();
    sorted.sort_unstable();
    sorted.dedup();
    sorted
        .iter()
        .map(ToString::to_string)
        .collect::<Vec<_>>()
        .join("+")
}

/// Parses [`format_peer_ips`]; `None` when any item is malformed (never
/// trusted: no peer at all).
#[must_use]
pub fn parse_peer_ips(s: &str) -> Option<Vec<Ipv4Addr>> {
    let s = s.trim();
    if s.is_empty() {
        return Some(Vec::new());
    }
    let mut out = s
        .split('+')
        .map(|i| i.trim().parse::<Ipv4Addr>().ok())
        .collect::<Option<Vec<_>>>()?;
    out.sort_unstable();
    out.dedup();
    Some(out)
}

/// [`ANNOTATION_VXLAN_VTEP_PEERS`] value of `voters` (each voter's routed
/// peers; empty: no annotation).
#[must_use]
pub fn format_vtep_peers(voters: &[(Ipv4Addr, Vec<Ipv4Addr>)]) -> String {
    let mut sorted: Vec<&(Ipv4Addr, Vec<Ipv4Addr>)> = voters.iter().collect();
    sorted.sort_unstable_by_key(|v| v.0);
    sorted.dedup_by_key(|v| v.0);
    sorted
        .iter()
        .map(|(ip, peers)| format!("{ip}={}", format_peer_ips(peers)))
        .collect::<Vec<_>>()
        .join(",")
}

/// Parses [`ANNOTATION_VXLAN_VTEP_PEERS`]. A voter listed with a malformed
/// list, or listed twice, gets an empty list (it publishes one, so it is
/// never trusted on its record alone); a malformed voter address is
/// dropped.
#[must_use]
pub fn parse_vtep_peers(s: &str) -> BTreeMap<Ipv4Addr, Vec<Ipv4Addr>> {
    let mut out: BTreeMap<Ipv4Addr, Vec<Ipv4Addr>> = BTreeMap::new();
    let mut twice = Vec::new();
    for item in s.split(',').filter(|i| !i.trim().is_empty()) {
        let Some((voter, peers)) = item.split_once('=') else {
            continue;
        };
        let Ok(voter) = voter.trim().parse::<Ipv4Addr>() else {
            continue;
        };
        let peers = parse_peer_ips(peers).unwrap_or_default();
        if out.insert(voter, peers).is_some() {
            twice.push(voter);
        }
    }
    for voter in twice {
        out.insert(voter, Vec::new());
    }
    out
}

/// Parses [`ANNOTATION_VXLAN_VTEPS`]: malformed items and addresses listed
/// twice are dropped (never trusted).
#[must_use]
pub fn parse_vteps(s: &str) -> BTreeMap<Ipv4Addr, VtepRecord> {
    let mut out = BTreeMap::new();
    let mut twice = Vec::new();
    for item in s.split(',').filter(|i| !i.trim().is_empty()) {
        let parsed = item
            .split_once('=')
            .and_then(|(ip, r)| Some((ip.trim().parse::<Ipv4Addr>().ok()?, VtepRecord::parse(r)?)));
        if let Some((ip, r)) = parsed {
            if out.insert(ip, r).is_some() {
                twice.push(ip);
            }
        }
    }
    for ip in twice {
        out.remove(&ip);
    }
    out
}

#[derive(Debug, Default)]
struct AdvertState {
    /// What the node network wants advertised.
    want: Option<VtepRecord>,
    /// F-248: the Nodes (InternalIPs) it routes back to, sorted.
    peers: Vec<Ipv4Addr>,
    /// What the reconciler last published for this voter (`None`: nothing
    /// published yet by this process).
    published: Option<Option<VtepRecord>>,
}

/// Shared between one voter's node network (writer of the record) and its
/// apiserver lease reconciler (publisher).
#[derive(Clone, Debug)]
pub struct VtepAdvert(Arc<watch::Sender<AdvertState>>);

impl Default for VtepAdvert {
    fn default() -> Self {
        Self::new()
    }
}

impl VtepAdvert {
    /// Nothing wanted, nothing published yet.
    #[must_use]
    pub fn new() -> Self {
        Self(Arc::new(watch::Sender::new(AdvertState::default())))
    }

    /// Sets the wanted record; `true` when it changed (wakes the reconciler).
    pub fn set(&self, record: Option<VtepRecord>) -> bool {
        self.0.send_if_modified(|s| {
            let changed = s.want != record;
            s.want = record;
            changed
        })
    }

    /// The wanted record.
    #[must_use]
    pub fn wanted(&self) -> Option<VtepRecord> {
        self.0.borrow().want
    }

    /// F-248: sets the Nodes (InternalIPs) this voter has a return route
    /// to; `true` when the set changed (wakes the reconciler).
    pub fn set_peers(&self, mut peers: Vec<Ipv4Addr>) -> bool {
        peers.sort_unstable();
        peers.dedup();
        self.0.send_if_modified(|s| {
            let changed = s.peers != peers;
            s.peers = peers;
            changed
        })
    }

    /// F-248: the routed peers ([`Self::set_peers`]).
    #[must_use]
    pub fn wanted_peers(&self) -> Vec<Ipv4Addr> {
        self.0.borrow().peers.clone()
    }

    /// Records what the reconciler published for this voter.
    pub fn mark_published(&self, record: Option<VtepRecord>) {
        self.0.send_if_modified(|s| {
            let changed = s.published != Some(record);
            s.published = Some(record);
            changed
        });
    }

    /// Whether the reconciler published this voter's state at least once.
    #[must_use]
    pub fn published_once(&self) -> bool {
        self.0.borrow().published.is_some()
    }

    /// What the reconciler last published (`None`: nothing yet).
    #[must_use]
    pub fn published(&self) -> Option<Option<VtepRecord>> {
        self.0.borrow().published
    }

    /// A receiver that wakes on every change.
    #[must_use]
    pub fn subscribe(&self) -> VtepAdvertChanges {
        VtepAdvertChanges(self.0.subscribe())
    }
}

/// Change notifications of a [`VtepAdvert`].
#[derive(Debug)]
pub struct VtepAdvertChanges(watch::Receiver<AdvertState>);

impl VtepAdvertChanges {
    /// Resolves on the next change; never once every [`VtepAdvert`] is gone.
    pub async fn changed(&mut self) {
        if self.0.changed().await.is_err() {
            core::future::pending::<()>().await;
        }
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    fn ip(s: &str) -> Ipv4Addr {
        s.parse().unwrap()
    }

    const R: VtepRecord = VtepRecord { vni: 1, port: 8472 };

    #[test]
    fn records_round_trip_and_reject_anything_else() {
        assert_eq!(VtepRecord::parse(&R.encode()), Some(R));
        assert_eq!(VtepRecord::of(&VxlanSettings::default()), R);
        for bad in [
            "",
            "1",
            "0:8472",
            "16777216:8472",
            "1:0",
            "1:65536",
            "1:8472:9",
            "x:1",
        ] {
            assert_eq!(VtepRecord::parse(bad), None, "{bad:?}");
        }
    }

    #[test]
    fn vtep_lists_are_sorted_and_ambiguous_or_malformed_items_are_dropped() {
        let b = VtepRecord { vni: 7, port: 4789 };
        let s = format_vteps(&[(ip("10.0.0.2"), b), (ip("10.0.0.1"), R)]);
        assert_eq!(s, "10.0.0.1=1:8472,10.0.0.2=7:4789");
        let back = parse_vteps(&s);
        assert_eq!(back.get(&ip("10.0.0.1")), Some(&R));
        assert_eq!(back.get(&ip("10.0.0.2")), Some(&b));
        assert!(format_vteps(&[]).is_empty() && parse_vteps("").is_empty());
        let messy = parse_vteps("10.0.0.1=1:8472, junk,10.0.0.3=0:1,10.0.0.4=1:1,10.0.0.4=2:2");
        assert_eq!(messy.len(), 1, "{messy:?}");
        assert_eq!(messy.get(&ip("10.0.0.1")), Some(&R));
    }

    #[test]
    fn the_advert_tracks_want_and_first_publication() {
        let a = VtepAdvert::new();
        assert!(!a.published_once() && a.wanted().is_none());
        assert!(a.set(Some(R)) && !a.set(Some(R)));
        assert_eq!(a.wanted(), Some(R));
        a.mark_published(None);
        assert!(a.published_once());
        assert_eq!(a.published(), Some(None));
        assert!(a.set(None));
        assert!(a.wanted_peers().is_empty());
        assert!(a.set_peers(vec![ip("10.0.0.2"), ip("10.0.0.1"), ip("10.0.0.2")]));
        assert!(!a.set_peers(vec![ip("10.0.0.1"), ip("10.0.0.2")]));
        assert_eq!(a.wanted_peers(), [ip("10.0.0.1"), ip("10.0.0.2")]);
        assert!(a.set_peers(Vec::new()));
    }

    /// F-248: an empty list ("pending for everyone") is distinct from no
    /// entry (an older voter); bad lists are empty, never trusted.
    #[test]
    fn peer_lists_round_trip_and_an_empty_list_differs_from_none() {
        let (v1, v2, w1, w2) = (
            ip("10.0.0.1"),
            ip("10.0.0.2"),
            ip("192.0.2.1"),
            ip("192.0.2.2"),
        );
        assert_eq!(format_peer_ips(&[w2, w1, w2]), "192.0.2.1+192.0.2.2");
        assert_eq!(parse_peer_ips("192.0.2.2+192.0.2.1"), Some(vec![w1, w2]));
        assert_eq!(parse_peer_ips(""), Some(Vec::new()));
        assert_eq!(parse_peer_ips("192.0.2.1+junk"), None);
        let s = format_vtep_peers(&[(v2, Vec::new()), (v1, vec![w2, w1])]);
        assert_eq!(s, "10.0.0.1=192.0.2.1+192.0.2.2,10.0.0.2=");
        let back = parse_vtep_peers(&s);
        assert_eq!(back.get(&v1), Some(&vec![w1, w2]));
        assert_eq!(back.get(&v2), Some(&Vec::new()), "an empty list is listed");
        assert_eq!(back.get(&ip("10.0.0.3")), None, "no entry: an older voter");
        assert!(format_vtep_peers(&[]).is_empty() && parse_vtep_peers("").is_empty());
        let messy = parse_vtep_peers(
            "10.0.0.1=192.0.2.1+x, junk,bad=192.0.2.1,10.0.0.2=192.0.2.1,10.0.0.2=",
        );
        assert_eq!(messy.get(&v1), Some(&Vec::new()), "malformed list: empty");
        assert_eq!(messy.get(&v2), Some(&Vec::new()), "listed twice: empty");
        assert_eq!(messy.len(), 2, "{messy:?}");
    }
}
