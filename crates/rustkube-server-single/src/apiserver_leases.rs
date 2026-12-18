//! HA apiserver endpoint leases: upstream's lease endpoint reconciler
//! (`--endpoint-reconciler-type=lease`, `pkg/controlplane/reconcilers/lease.go`).
//!
//! Every HA voter with a reachable advertise address
//! ([`crate::config::ServerConfig::kubernetes_endpoint_ip`]):
//!
//! 1. renews ITS OWN lease record every [`MASTER_LEASE_RENEW_INTERVAL`]
//!    (upstream `--endpoint-reconciler` interval, 10 s) with a
//!    [`MASTER_LEASE_TTL`] storage TTL (upstream `MasterLeaseTTL`, 15 s);
//! 2. reconciles `Endpoints` and `EndpointSlice` `default/kubernetes` to the
//!    sorted union of the unexpired lease addresses, writing only on change
//!    (periodically, and at once when the lease set changes). Each address is
//!    published on the port its lease records: voters normally share one
//!    port (one subset, one slice — upstream's shape); voters on different
//!    ports get one `Endpoints` subset per port (ascending) and one slice per
//!    port, the common port keeping `kubernetes` and every other port its own
//!    `kubernetes-<port>` slice (deleted again when that port group goes away);
//! 3. on clean shutdown deletes its own lease and reconciles once
//!    (upstream `RemoveEndpoints`), so routing drops it immediately.
//!
//! A `kubernetes-<port>` name already held by a slice another manager owns
//! (an administrator's object) is never overwritten; that port's voters are
//! then missing from the EndpointSlices (still listed in `Endpoints`), which
//! is reported once per blocking object as a WARN log plus a Warning Event
//! [`REASON_ENDPOINT_SLICE_CONFLICT`] on `Service/default/kubernetes` (F-221).
//! While the conflict persists the Event is re-posted under its same name
//! every [`conflict_event_refresh_interval`] (F-224), so it never ages out
//! of `--event-ttl` silently; refreshing stops once the conflict clears.
//!
//! The backend set never goes empty while a voter is alive: a voter only
//! reconciles right after its own renewal committed (so its own address is
//! in the union), and an empty union is never written (upstream refuses to
//! "erase all endpoints for the kubernetes service" too).
//!
//! # Storage choice
//! Lease records are raw storage keys `/registry/masterleases/<ip>`, exactly
//! where upstream keeps them, NOT user-visible API objects: they are
//! apiserver-internal liveness state that no client may forge or delete, and
//! the migration tooling already skips this prefix (K3s re-creates its own).
//! The replicated store supports per-key TTLs natively (the Event TTL path,
//! [`rk_store_api::WriteOp::Put`] `ttl_secs`): expiry is proposed by the Raft
//! leader on its MONOTONIC clock from the time it applied the last renewal and
//! replicated as an ordinary delete, so wall-clock skew between voters never
//! shortens or extends a lease. On a restart / snapshot install a lease gets
//! a full fresh TTL (never a premature expiry).
//!
//! As a backstop for a record the store never expires (e.g. one written
//! without a TTL), every reconciler also treats a record whose `mod_rev` it
//! has observed unchanged for longer than `TTL + STALE_GRACE` on ITS OWN
//! monotonic clock as expired, leaves it out, and deletes it with an exact
//! `mod_rev` precondition (never racing a concurrent renewal). That age is
//! measured from the first observation, which is never earlier than the
//! commit, so the backstop can only be later than the store TTL, never
//! earlier — again independent of wall clocks.
//!
//! # Durability / write load
//! Each voter adds ONE single-key put per renew interval to the replicated
//! store (3 voters: 0.3 Raft entries/s, each a normal quorum-`fdatasync`ed WAL
//! record of ~0.2 KiB, grouped with concurrent writes by group commit), plus
//! one replicated delete when a lease expires and `Endpoints`/`EndpointSlice`
//! updates only when the live set changes. Every write takes the unchanged
//! durable commit path; no durability or consistency guarantee is relaxed.
//! Single-node servers run none of this (their `Endpoints` stay exactly their
//! own address, reconciled at boot).
//!
//! # VXLAN VTEP records (F-209)
//! A voter whose overlay is up carries its VNI and port in its own lease
//! record ([`LEASE_ANNOTATION_VXLAN_VTEP`], from its [`VtepAdvert`]); the
//! reconciler publishes the records of the listed addresses as
//! [`crate::pod_overlay::ANNOTATION_VXLAN_VTEPS`] on the same
//! `Endpoints/default/kubernetes` it already writes (no new writer, no new
//! grant). A change of the wanted record renews at once. See
//! [`crate::pod_overlay::VtepAdvert`] for why workers need it.
//!
//! # Routed peers (F-248)
//! A voter with an advert also keeps the Nodes it routes back to in its
//! own storage key [`VTEP_PEERS_PREFIX`]`<ip>` (no TTL), written only when
//! that set changes (and once per process, before its first lease write,
//! so a restarted voter never carries its predecessor's set), never on a
//! plain renewal. Its lease carries the record only while that key holds
//! the wanted set: a failed write withdraws the record (fail safe). The
//! reconciler lists those keys next to the leases and publishes the sets
//! of the voters it lists with a record as
//! [`crate::pod_overlay::ANNOTATION_VXLAN_VTEP_PEERS`] (F-258: within
//! [`crate::pod_overlay::MAX_VTEP_PEERS_BYTES`], a voter whose list does not
//! fit is published as overflowed, `<ip>=*`, and workers keep it on the
//! underlay; with a warning). A voter removes its key
//! with its lease; the key of a voter that died stays until an apiserver
//! at that address starts again (it is read only for a live lease).
//!
//! Residual: a voter rolled back to a binary that predates F-248 keeps
//! renewing its lease and record but never rewrites or removes its key, so
//! the key it last wrote is published with that record until the voter is
//! upgraded again or an operator deletes the key, at
//! `/registry/masterleases-vtep-peers/<ip>`. Workers it no longer routes
//! back to then trust its record as before F-248 (no worse than a
//! pre-F-248 cluster); a per-process nonce tying the key to the lease would
//! close it if that ever matters.
//!
//! Durability: one more replicated single-key put per voter per change of
//! its routed set (a worker joining or leaving the overlay), through the
//! same durable commit path; the per-renewal write load is unchanged. No
//! durability or consistency guarantee is relaxed.
//!
//! # Voter settings agreement (F-240)
//!
//! The elected controller manager publishes ITS cluster settings
//! (`kube-system/rustkube-node-config`: DNS, domain, pod CIDR and mask,
//! NetworkPolicy mode, pod network backend, VXLAN VNI and port), so voters
//! started with different flags make workers follow whichever one leads.
//! Each voter carries a versioned fingerprint of its own settings in its
//! lease (`v<N>:<id>=<8 hex>,…`: per-setting short hashes, never the
//! values; each voter logs its values at start, `node_config_settings`).
//! Every reconcile pass compares the live voters' fingerprints of this
//! binary's version only (an older voter carries none, a newer one may use
//! another key set); a disagreement that persisted two renew intervals (a
//! flag change rolled voter by voter is not reported) is logged and posted
//! as ONE `ClusterSettingsDisagree` Warning Event on `Service/default/
//! kubernetes` naming the differing settings and the voter groups, under a
//! deterministic name and re-posted like the slice-conflict Event (F-224).
//! It only reports: nothing is refused or rewritten. Durability: about 100
//! bytes more per renewal put, same commit path; nothing is relaxed.

use std::collections::BTreeMap;
use std::net::Ipv4Addr;
use std::time::{Duration, Instant};

use bytes::Bytes;
use rk_api_core::{Event, EventSource, ObjectReference};
use rk_client_api::{
    CreateOptions, GetOptions, NamespaceScope, RequestContext, RkClient, USER_AGENT_KUBE_APISERVER,
};
use rk_controller_manager::Kube;
use rk_informer::ShutdownSignal;
use rk_store_api::{ExpectRev, KvEntry, KvStore, Revision, TxnRequest, TxnReturnFlags, WriteOp};

use crate::authz::bootstrap_identity;
use crate::bootstrap::VxlanAnnotations;
use crate::bootstrap::{
    EndpointSliceObj, KUBERNETES_SLICE_NAME, KubernetesSliceOutcome, ServiceObj,
    delete_stale_kubernetes_port_slices, ensure_kubernetes_endpoint_slice_for,
    ensure_kubernetes_endpoint_slice_named, ensure_kubernetes_endpoints_for,
    ensure_kubernetes_endpoints_grouped, kubernetes_port_slice_name,
};
use crate::error::{ServerError, err_storage};
use crate::node_config;
use crate::pod_overlay::{
    LEASE_ANNOTATION_VXLAN_VTEP, MAX_VTEP_PEERS_BYTES, VtepAdvert, VtepAdvertChanges, VtepRecord,
    format_peer_ips, format_vtep_peers_capped, format_vteps, parse_peer_ips,
};

/// Storage prefix of the apiserver lease records (upstream `/masterleases/`
/// under the `/registry` storage prefix).
pub(crate) const MASTER_LEASE_PREFIX: &[u8] = b"/registry/masterleases/";
/// F-240: annotation of a voter's lease record: its cluster settings
/// fingerprint ([`node_config::fingerprint`]).
pub(crate) const LEASE_ANNOTATION_SETTINGS_FINGERPRINT: &str =
    "rustkube.io/node-config-fingerprint";
/// F-240: Warning Event reason on `Service/default/kubernetes` while the
/// voters' cluster settings disagree.
pub(crate) const REASON_SETTINGS_DISAGREE: &str = "ClusterSettingsDisagree";
/// F-240: how long a disagreement must persist before it is reported (an
/// operator rolling a flag change voter by voter is not warned).
const DISAGREE_GRACE: Duration = Duration::from_secs(2 * MASTER_LEASE_RENEW_INTERVAL.as_secs());
/// F-248: storage prefix of each voter's routed-peers record
/// (`<prefix><ip>` = [`format_peer_ips`]); outside [`MASTER_LEASE_PREFIX`].
pub(crate) const VTEP_PEERS_PREFIX: &[u8] = b"/registry/masterleases-vtep-peers/";
/// Storage TTL of one lease record (upstream `DefaultEndpointReconcilerTTL`).
pub(crate) const MASTER_LEASE_TTL: Duration = Duration::from_secs(15);
/// Renew period for this voter's raw master lease (upstream `DefaultEndpointReconcilerInterval`).
pub(crate) const MASTER_LEASE_RENEW_INTERVAL: Duration = Duration::from_secs(10);
/// Periodic drift-repair interval for forcing re-read/re-publish of
/// `default/kubernetes` `Endpoints` and `EndpointSlice`s even when the observed
/// lease union matches `self.published`. Startup, lease/VTEP changes, and prior
/// reconcile errors still publish immediately on the watch/renew path.
pub(crate) const MASTER_LEASE_FULL_RECONCILE_INTERVAL: Duration = Duration::from_secs(60);
const _: () = assert!(
    MASTER_LEASE_FULL_RECONCILE_INTERVAL.as_secs() >= MASTER_LEASE_RENEW_INTERVAL.as_secs()
);
/// Extra local-observation age beyond [`MASTER_LEASE_TTL`] before the
/// backstop treats an unchanged record as expired (see the module docs).
const STALE_GRACE: Duration = Duration::from_secs(5);
/// Bound on the shutdown lease removal + final reconcile (a voter that lost
/// quorum must still stop promptly; its lease then simply expires).
const REMOVE_TIMEOUT: Duration = Duration::from_secs(3);
/// Attempts per pass to publish a backend set (a lost race with another
/// voter writing the same set is a 409 that one re-read resolves).
const PUBLISH_ATTEMPTS: usize = 4;
/// Warning Event reason on `Service/default/kubernetes` when a per-port slice
/// name is held by a slice another manager owns (F-221).
pub(crate) const REASON_ENDPOINT_SLICE_CONFLICT: &str = "EndpointSliceConflict";
/// Event source / reporting component of [`REASON_ENDPOINT_SLICE_CONFLICT`]
/// (the slices' `managed-by` value).
const EVENT_COMPONENT: &str = "rustkube-apiserver";
/// Cap of [`conflict_event_refresh_interval`].
const CONFLICT_EVENT_REFRESH_MAX: Duration = Duration::from_secs(30 * 60);

const _: () = assert!(MASTER_LEASE_RENEW_INTERVAL.as_secs() < CONFLICT_EVENT_REFRESH_MAX.as_secs());

const _: () = assert!(MASTER_LEASE_RENEW_INTERVAL.as_secs() < MASTER_LEASE_TTL.as_secs());

/// `u32` storage TTL of [`MASTER_LEASE_TTL`].
#[allow(clippy::cast_possible_truncation)]
const MASTER_LEASE_TTL_SECS: u32 = MASTER_LEASE_TTL.as_secs() as u32;

/// The live voters serving on one port: sorted, de-duplicated addresses.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct PortGroup {
    pub(crate) port: u16,
    pub(crate) ips: Vec<Ipv4Addr>,
}

/// The published backend set: every live voter, grouped by its serving port.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Backends {
    /// One non-empty group per distinct port, ascending by port.
    pub(crate) groups: Vec<PortGroup>,
    /// The common port (most voters, ties to the lowest): its group keeps
    /// `EndpointSlice/default/kubernetes`.
    pub(crate) common_port: u16,
    /// The VXLAN VTEP records of the listed voters (F-209), sorted by
    /// address.
    pub(crate) vteps: Vec<(Ipv4Addr, VtepRecord)>,
    /// F-248: the routed peers of the voters with a record that keep them,
    /// sorted by address.
    pub(crate) vtep_peers: Vec<(Ipv4Addr, Vec<Ipv4Addr>)>,
}

impl Backends {
    /// Every published address, sorted.
    #[cfg(test)]
    #[must_use]
    pub(crate) fn ips(&self) -> Vec<Ipv4Addr> {
        let mut ips: Vec<Ipv4Addr> = self
            .groups
            .iter()
            .flat_map(|g| g.ips.iter().copied())
            .collect();
        ips.sort_unstable();
        ips
    }

    /// The published VTEP record of `ip` (`None`: none).
    fn vtep_of(&self, ip: Ipv4Addr) -> Option<VtepRecord> {
        self.vteps.iter().find(|v| v.0 == ip).map(|v| v.1)
    }

    /// Whether the voters serve on more than one port.
    #[must_use]
    pub(crate) fn mixed_ports(&self) -> bool {
        self.groups.len() > 1
    }
}

impl core::fmt::Display for Backends {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        for (i, g) in self.groups.iter().enumerate() {
            let sep = if i == 0 { "" } else { " " };
            write!(f, "{sep}{}:{:?}", g.port, g.ips)?;
        }
        Ok(())
    }
}

/// Name of the [`REASON_ENDPOINT_SLICE_CONFLICT`] Event about slice `name` /
/// `uid`: `kubernetes.<FNV-1a 64 of name + uid>`, identical on every voter
/// and build, so one blocking object yields one Event cluster-wide.
#[must_use]
fn conflict_event_name(name: &str, uid: &str) -> String {
    let mut h: u64 = 0xcbf2_9ce4_8422_2325;
    for b in name.bytes().chain([0]).chain(uid.bytes()) {
        h ^= u64::from(b);
        h = h.wrapping_mul(0x0000_0100_0000_01b3);
    }
    format!("kubernetes.{h:016x}")
}

/// F-224: how often a voter re-posts the [`REASON_ENDPOINT_SLICE_CONFLICT`]
/// Event of a conflict that persists, for an Event storage TTL of
/// `event_ttl` (`--event-ttl`): half the TTL, capped at 30 min, never more
/// often than the forced reconcile passes ([`MASTER_LEASE_RENEW_INTERVAL`]).
/// `None` for `event_ttl == 0` (Events never expire: posted once).
///
/// The private loopback may only `create` Events (no get/update/patch), so a
/// refresh is a create under the same deterministic name: `AlreadyExists`
/// while the Event lives (left as is), a new Event (count 1) once it expired.
/// An expired Event is therefore missing for at most one interval.
#[must_use]
pub(crate) fn conflict_event_refresh_interval(event_ttl: Duration) -> Option<Duration> {
    if event_ttl.is_zero() {
        return None;
    }
    Some((event_ttl / 2).clamp(MASTER_LEASE_RENEW_INTERVAL, CONFLICT_EVENT_REFRESH_MAX))
}

/// How a Warning Event create ended ([`REASON_ENDPOINT_SLICE_CONFLICT`],
/// [`REASON_SETTINGS_DISAGREE`]).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum EventDelivery {
    /// Created.
    Delivered,
    /// Already created (by another voter, or an earlier pass or start): the
    /// deterministic name makes a retry idempotent.
    AlreadyExists,
    /// Not created (logged): F-233, never remembered as reported.
    Failed,
}

/// The Event / WARN message about the foreign slice `meta` holding our
/// slice `name` (backends on `port`, `ips`).
fn conflict_message(
    meta: &rk_api_meta::ObjectMeta,
    name: &str,
    port: u16,
    ips: &[Ipv4Addr],
) -> String {
    let uid = &meta.uid;
    let manager = meta
        .labels
        .as_ref()
        .and_then(|l| l.get("endpointslice.kubernetes.io/managed-by"))
        .map_or("<none>", String::as_str);
    format!(
        "EndpointSlice default/{name} (uid {uid}, managed-by {manager}) is not managed by {EVENT_COMPONENT}: the API servers serving on port {port} {ips:?} are not published in any EndpointSlice until it is deleted"
    )
}

fn warn_conflict(name: &str, uid: &str, port: u16, reposted: bool, message: &str) {
    crate::log::warn(
        "apiserver-leases",
        "endpointslice_conflict",
        format!(
            "slice=default/{name} uid={uid} port={port} reposted={reposted} message={}",
            crate::log::quote_value(message)
        ),
    );
}

fn warn_disagreement(d: &SettingsDisagreement, reposted: bool, message: &str) {
    crate::log::warn(
        "apiserver-leases",
        "cluster_settings_disagree",
        format!(
            "settings={} reposted={reposted} message={}",
            d.settings.join(","),
            crate::log::quote_value(message)
        ),
    );
}

/// F-221/F-234: reports the foreign slice `meta` holding our slice `name`
/// (backends on `port`, `ips`, published in no EndpointSlice meanwhile) as
/// a WARN plus a Warning Event on `Service/default/kubernetes`. The slice is
/// never touched.
pub(crate) async fn report_slice_conflict<C: RkClient>(
    client: &C,
    ctx: &RequestContext,
    meta: &rk_api_meta::ObjectMeta,
    name: &str,
    port: u16,
    ips: &[Ipv4Addr],
) -> EventDelivery {
    let message = conflict_message(meta, name, port, ips);
    warn_conflict(name, &meta.uid, port, false, &message);
    Box::pin(post_conflict_event(client, ctx, name, &meta.uid, message)).await
}

/// Creates the [`REASON_ENDPOINT_SLICE_CONFLICT`] Warning Event about slice
/// `name` / `uid` on `Service/default/kubernetes`.
async fn post_conflict_event<C: RkClient>(
    client: &C,
    ctx: &RequestContext,
    name: &str,
    uid: &str,
    message: String,
) -> EventDelivery {
    let event = conflict_event_name(name, uid);
    let subject = format!("slice=default/{name}");
    let reason = REASON_ENDPOINT_SLICE_CONFLICT;
    Box::pin(post_warning_event(
        client, ctx, event, reason, &subject, message,
    ))
    .await
}

/// Creates the Warning Event `event` (`reason`, `message`) on
/// `Service/default/kubernetes`: an EndpointSlice conflict (F-221) or a
/// voter settings disagreement (F-240). `subject` names it in the WARN of a
/// failed create.
async fn post_warning_event<C: RkClient>(
    client: &C,
    ctx: &RequestContext,
    event: String,
    reason: &str,
    subject: &str,
    message: String,
) -> EventDelivery {
    let svc_uid = Box::pin(client.get_typed::<ServiceObj>(
        ctx,
        NamespaceScope::Namespaced("default".to_owned()),
        "kubernetes",
        &GetOptions::default(),
    ))
    .await
    .map(|s| s.0.metadata.uid)
    .unwrap_or_default();
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default();
    let at = rk_api_meta::Time::from_unix_seconds(i64::try_from(now.as_secs()).unwrap_or(i64::MAX));
    let mut ev = Event::default();
    ev.metadata.name = event;
    "default".clone_into(&mut ev.metadata.namespace);
    ev.involved_object = ObjectReference {
        kind: "Service".to_owned(),
        namespace: "default".to_owned(),
        name: "kubernetes".to_owned(),
        uid: svc_uid,
        api_version: "v1".to_owned(),
        ..ObjectReference::default()
    };
    ev.reason = reason.to_owned();
    ev.message = message;
    ev.source = EventSource {
        component: EVENT_COMPONENT.to_owned(),
        host: String::new(),
    };
    ev.first_timestamp = at;
    ev.last_timestamp = at;
    ev.count = 1;
    "Warning".clone_into(&mut ev.type_);
    EVENT_COMPONENT.clone_into(&mut ev.reporting_component);
    let ev = Kube::new(ev);
    let opts = CreateOptions::default();
    match Box::pin(client.create_typed(ctx, &ev, &opts)).await {
        Ok(_) => EventDelivery::Delivered,
        Err(e) if e.is_already_exists() => EventDelivery::AlreadyExists,
        Err(e) => {
            crate::log::warn(
                "apiserver-leases",
                "event_failed",
                format!(
                    "reason={reason} {subject} error={}",
                    crate::log::quote_value(&e.to_string())
                ),
            );
            EventDelivery::Failed
        }
    }
}

/// One reported conflict: the blocking slice's `uid` and when this voter
/// last posted (or re-posted) its Event.
#[derive(Clone, Debug)]
struct ConflictReport {
    uid: String,
    posted_at: Instant,
}

/// F-248: storage key of `ip`'s routed-peers record.
#[must_use]
pub(crate) fn peers_key(ip: Ipv4Addr) -> Bytes {
    let mut key = VTEP_PEERS_PREFIX.to_vec();
    key.extend_from_slice(ip.to_string().as_bytes());
    Bytes::from(key)
}

/// F-248: the [`crate::pod_overlay::ANNOTATION_VXLAN_VTEP_PEERS`] value of
/// `voters` within [`MAX_VTEP_PEERS_BYTES`], and how many voters were
/// published as overflowed (F-258: never dropped as a whole, which read as
/// record-only trust; see [`format_vtep_peers_capped`]).
#[must_use]
pub(crate) fn capped_vtep_peers(voters: &[(Ipv4Addr, Vec<Ipv4Addr>)]) -> (String, usize) {
    format_vtep_peers_capped(voters, MAX_VTEP_PEERS_BYTES)
}

/// F-248: the routed-peer sets in `entries` (under [`VTEP_PEERS_PREFIX`]) of
/// the voters `listed` (those with a published record); a malformed set is
/// empty (never trusted on the record alone).
#[must_use]
fn vtep_peers_of(
    entries: &[KvEntry],
    listed: &[(Ipv4Addr, VtepRecord)],
) -> Vec<(Ipv4Addr, Vec<Ipv4Addr>)> {
    let mut out: Vec<(Ipv4Addr, Vec<Ipv4Addr>)> = entries
        .iter()
        .filter_map(|e| {
            let ip = core::str::from_utf8(e.key.strip_prefix(VTEP_PEERS_PREFIX)?)
                .ok()?
                .parse::<Ipv4Addr>()
                .ok()?;
            listed.iter().any(|v| v.0 == ip).then(|| {
                let peers = core::str::from_utf8(&e.value)
                    .ok()
                    .and_then(parse_peer_ips)
                    .unwrap_or_default();
                (ip, peers)
            })
        })
        .collect();
    out.sort_unstable_by_key(|v| v.0);
    out.dedup_by_key(|v| v.0);
    out
}

/// Storage key of `ip`'s lease record.
#[must_use]
pub(crate) fn lease_key(ip: Ipv4Addr) -> Bytes {
    let mut key = MASTER_LEASE_PREFIX.to_vec();
    key.extend_from_slice(ip.to_string().as_bytes());
    Bytes::from(key)
}

/// One live lease record.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Lease {
    pub(crate) ip: Ipv4Addr,
    pub(crate) port: u16,
    /// Its VXLAN VTEP record (F-209; `None`: no overlay up there).
    pub(crate) vtep: Option<VtepRecord>,
}

/// A lease record value without a settings fingerprint.
#[cfg(test)]
#[must_use]
fn lease_value(ip: Ipv4Addr, port: u16, vtep: Option<VtepRecord>) -> Bytes {
    lease_value_with(ip, port, vtep, None)
}

/// Lease record value: upstream's shape (an `Endpoints` with one address and
/// the apiserver port) so operators reading raw storage see the same thing,
/// plus the voter's VTEP record as an annotation while its overlay is up,
/// and its settings `fingerprint` (F-240; only `[a-z0-9:=,]` is written, so
/// no JSON escaping is needed).
#[must_use]
fn lease_value_with(
    ip: Ipv4Addr,
    port: u16,
    vtep: Option<VtepRecord>,
    fingerprint: Option<&str>,
) -> Bytes {
    let mut pairs = Vec::new();
    if let Some(r) = vtep {
        pairs.push(format!(
            r#""{LEASE_ANNOTATION_VXLAN_VTEP}":"{}""#,
            r.encode()
        ));
    }
    if let Some(f) = fingerprint.filter(|f| f.bytes().all(fingerprint_byte)) {
        pairs.push(format!(
            r#""{LEASE_ANNOTATION_SETTINGS_FINGERPRINT}":"{f}""#
        ));
    }
    let annotations = if pairs.is_empty() {
        String::new()
    } else {
        format!(r#","annotations":{{{}}}"#, pairs.join(","))
    };
    Bytes::from(format!(
        r#"{{"kind":"Endpoints","apiVersion":"v1","metadata":{{"creationTimestamp":null{annotations}}},"subsets":[{{"addresses":[{{"ip":"{ip}"}}],"ports":[{{"port":{port},"protocol":"TCP"}}]}}]}}"#
    ))
}

/// F-240: a byte a settings fingerprint may hold.
const fn fingerprint_byte(b: u8) -> bool {
    b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b':' | b'=' | b',')
}

/// F-240: the settings fingerprint of a lease record (`None`: none, an
/// older voter, or unreadable).
#[must_use]
fn lease_fingerprint(entry: &KvEntry) -> Option<String> {
    let value: serde_json::Value = serde_json::from_slice(&entry.value).ok()?;
    value
        .pointer("/metadata/annotations")?
        .get(LEASE_ANNOTATION_SETTINGS_FINGERPRINT)?
        .as_str()
        .map(str::to_owned)
}

/// F-240: two or more live voters of this binary's fingerprint version
/// whose cluster settings flags differ.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct SettingsDisagreement {
    /// The voters per distinct fingerprint, sorted.
    pub(crate) groups: Vec<Vec<Ipv4Addr>>,
    /// The ids of the settings that differ ([`node_config::FINGERPRINT_IDS`]).
    pub(crate) settings: Vec<String>,
}

impl SettingsDisagreement {
    /// The Event message.
    fn message(&self) -> String {
        let groups = self
            .groups
            .iter()
            .map(|g| format!("{g:?}"))
            .collect::<Vec<_>>()
            .join(" vs ");
        format!(
            "the API servers run with different cluster settings ({}): {groups}; the elected \
             controller manager publishes its own in {}/{} each term, so workers follow \
             whichever voter leads: give every voter the same --cluster-dns, --cluster-domain, \
             --pod-cidr, --node-cidr-mask-size, --network-policy, --pod-network-backend, \
             --vxlan-vni, --vxlan-port and --service-node-port-range (each logs its own at start: \
             node_config_settings)",
            self.settings.join(", "),
            node_config::NAMESPACE,
            node_config::NAME
        )
    }
}

/// F-240: the disagreement among `voters` (`(address, fingerprint)` of the
/// live leases that carry one), comparing only fingerprints of this
/// binary's [`node_config::FINGERPRINT_VERSION`] (an older or newer voter
/// with another key set is never a disagreement). `None`: they agree.
#[must_use]
pub(crate) fn settings_disagreement(voters: &[(Ipv4Addr, String)]) -> Option<SettingsDisagreement> {
    let mut by_fp: BTreeMap<String, Vec<Ipv4Addr>> = BTreeMap::new();
    let mut parsed = BTreeMap::new();
    for (ip, fp) in voters {
        let Some((version, ids)) = node_config::parse_fingerprint(fp) else {
            continue;
        };
        if version != node_config::FINGERPRINT_VERSION {
            continue;
        }
        by_fp.entry(fp.clone()).or_default().push(*ip);
        parsed.insert(fp.clone(), ids);
    }
    if by_fp.len() < 2 {
        return None;
    }
    let maps: Vec<&BTreeMap<String, String>> = parsed.values().collect();
    let mut settings: Vec<String> = maps
        .iter()
        .flat_map(|a| {
            maps.iter()
                .flat_map(|b| node_config::fingerprint_diff(a, b))
        })
        .collect();
    settings.sort();
    settings.dedup();
    let mut groups: Vec<Vec<Ipv4Addr>> = by_fp
        .into_values()
        .map(|mut g| {
            g.sort_unstable();
            g
        })
        .collect();
    groups.sort();
    Some(SettingsDisagreement { groups, settings })
}

/// A lease record: the address from the key, the port (and VTEP record) from
/// the value. `None` for a key or value this binary cannot read; an
/// unreadable VTEP record is no record (never trusted).
#[must_use]
fn parse_lease(entry: &KvEntry) -> Option<Lease> {
    let ip = core::str::from_utf8(entry.key.strip_prefix(MASTER_LEASE_PREFIX)?)
        .ok()?
        .parse::<Ipv4Addr>()
        .ok()?;
    let value: serde_json::Value = serde_json::from_slice(&entry.value).ok()?;
    let port = value
        .pointer("/subsets/0/ports/0/port")?
        .as_u64()
        .and_then(|p| u16::try_from(p).ok())
        .filter(|&p| p != 0)?;
    let vtep = value
        .get("metadata")
        .and_then(|m| m.get("annotations"))
        .and_then(|a| a.get(LEASE_ANNOTATION_VXLAN_VTEP))
        .and_then(serde_json::Value::as_str)
        .and_then(VtepRecord::parse);
    Some(Lease { ip, port, vtep })
}

/// The backend set for the live leases, or `None` when there is none (an
/// empty set is never published).
///
/// Every live voter is listed on the port its lease records (each address
/// has one lease, so one port). All voters normally share one port; if they
/// do not, every reconciler derives the same groups and the same common port
/// (the most common one, ties to the lowest) deterministically, so voters
/// never flap the objects and never route to a wrong port.
#[must_use]
pub(crate) fn desired_backends(live: &[Lease]) -> Option<Backends> {
    let mut by_port: BTreeMap<u16, Vec<Ipv4Addr>> = BTreeMap::new();
    for l in live {
        by_port.entry(l.port).or_default().push(l.ip);
    }
    let groups: Vec<PortGroup> = by_port
        .into_iter()
        .map(|(port, mut ips)| {
            ips.sort_unstable();
            ips.dedup();
            PortGroup { port, ips }
        })
        .collect();
    let common_port = groups
        .iter()
        .max_by(|a, b| a.ips.len().cmp(&b.ips.len()).then(b.port.cmp(&a.port)))?
        .port;
    // Every live voter is listed, so every record is published.
    let mut vteps: Vec<(Ipv4Addr, VtepRecord)> =
        live.iter().filter_map(|l| Some((l.ip, l.vtep?))).collect();
    vteps.sort_unstable();
    vteps.dedup_by_key(|v| v.0);
    Some(Backends {
        groups,
        common_port,
        vteps,
        vtep_peers: Vec::new(),
    })
}

/// Live leases and expired-but-undeleted records of one observation.
#[derive(Debug, Default)]
struct Observed {
    live: Vec<Lease>,
    stale: Vec<(Bytes, Revision)>,
    /// F-240: `(address, settings fingerprint)` of the live leases that
    /// carry one.
    fingerprints: Vec<(Ipv4Addr, String)>,
}

/// Local-monotonic staleness backstop (see the module docs): remembers when
/// each record's current `mod_rev` was first observed.
#[derive(Debug, Default)]
struct LeaseTracker {
    seen: BTreeMap<Bytes, (Revision, Instant)>,
}

impl LeaseTracker {
    fn observe(&mut self, entries: &[KvEntry], now: Instant) -> Observed {
        let mut out = Observed::default();
        let mut next = BTreeMap::new();
        for e in entries {
            let first = match self.seen.get(&e.key) {
                Some(&(rev, at)) if rev == e.mod_rev => at,
                _ => now,
            };
            next.insert(e.key.clone(), (e.mod_rev, first));
            if now.saturating_duration_since(first) > MASTER_LEASE_TTL + STALE_GRACE {
                out.stale.push((e.key.clone(), e.mod_rev));
            } else if let Some(lease) = parse_lease(e) {
                if let Some(fp) = lease_fingerprint(e) {
                    out.fingerprints.push((lease.ip, fp));
                }
                out.live.push(lease);
            }
        }
        self.seen = next;
        out
    }
}

/// One voter's lease renewer + `default/kubernetes` backend reconciler.
pub(crate) struct ApiserverLeaseReconciler<S, C> {
    store: S,
    client: C,
    ctx: RequestContext,
    ip: Ipv4Addr,
    port: u16,
    tracker: LeaseTracker,
    published: Option<Backends>,
    /// Slice name (`kubernetes` or per-port) -> the foreign slice blocking
    /// it, as last reported (F-221: one WARN + Event per blocking object;
    /// F-224: re-posted every `event_refresh` while it persists; F-233:
    /// recorded only once its Event was delivered).
    conflicts: BTreeMap<String, ConflictReport>,
    /// [`conflict_event_refresh_interval`] of the Event TTL.
    event_refresh: Option<Duration>,
    /// This voter's VTEP advertisement (F-209; `None`: no overlay here).
    advert: Option<VtepAdvert>,
    /// F-248: the routed-peer set this process last committed to its
    /// [`peers_key`] (`None`: none yet, or the last write failed).
    peers_written: std::sync::Mutex<Option<Vec<Ipv4Addr>>>,
    /// F-240: this voter's cluster settings fingerprint, carried in its
    /// lease (`None`: not carried).
    fingerprint: Option<String>,
    /// F-240: the disagreement being watched, since when, and when its
    /// Event was last posted.
    disagree: Option<(SettingsDisagreement, Instant, Option<Instant>)>,
    /// True when the last publish hit a foreign-managed slice, pending
    /// finalization, active conflict tracking, or an error, so unforced
    /// reconciles keep retrying promptly instead of waiting for the 60 s
    /// full drift-repair interval.
    needs_repair: bool,
}

impl<S: KvStore, C: RkClient> ApiserverLeaseReconciler<S, C> {
    /// Reconciler publishing `ip:port` through `client` (the private
    /// `default/kubernetes` loopback) with lease records in `store`.
    pub(crate) fn new(store: S, client: C, ip: Ipv4Addr, port: u16) -> Self {
        Self {
            store,
            client,
            ctx: RequestContext::new(bootstrap_identity())
                .with_user_agent(USER_AGENT_KUBE_APISERVER),
            ip,
            port,
            tracker: LeaseTracker::default(),
            published: None,
            conflicts: BTreeMap::new(),
            event_refresh: conflict_event_refresh_interval(crate::config::DEFAULT_EVENT_TTL),
            advert: None,
            peers_written: std::sync::Mutex::new(None),
            fingerprint: None,
            disagree: None,
            needs_repair: false,
        }
    }

    /// Sets the Event storage TTL (`--event-ttl`, which `client` must apply
    /// too) that the conflict Event refresh is paced by (F-224).
    #[must_use]
    pub(crate) fn with_event_ttl(mut self, event_ttl: Duration) -> Self {
        self.event_refresh = conflict_event_refresh_interval(event_ttl);
        self
    }

    /// Carries `advert`'s record in this voter's lease (F-209).
    #[must_use]
    pub(crate) fn with_advert(mut self, advert: Option<VtepAdvert>) -> Self {
        self.advert = advert;
        self
    }

    /// F-240: carries this voter's cluster settings `fingerprint`
    /// ([`node_config::fingerprint`]) in its lease.
    #[must_use]
    pub(crate) fn with_fingerprint(mut self, fingerprint: Option<String>) -> Self {
        self.fingerprint = fingerprint;
        self
    }

    /// The VTEP record this voter's node network wants advertised.
    fn wanted_vtep(&self) -> Option<VtepRecord> {
        self.advert.as_ref().and_then(VtepAdvert::wanted)
    }

    /// F-248: the routed peers this voter's node network wants published
    /// (`None`: no advert here).
    fn wanted_peers(&self) -> Option<Vec<Ipv4Addr>> {
        self.advert.as_ref().map(VtepAdvert::wanted_peers)
    }

    /// F-248: commits the wanted routed peers to [`peers_key`] when they
    /// differ from what this process last committed; whether the stored set
    /// is the wanted one (always without an advert).
    async fn sync_peers(&self) -> bool {
        let Some(want) = self.wanted_peers() else {
            return true;
        };
        let current = self
            .peers_written
            .lock()
            .is_ok_and(|w| w.as_ref() == Some(&want));
        if current {
            return true;
        }
        let req = TxnRequest::put(peers_key(self.ip), format_peer_ips(&want));
        let res = Box::pin(self.store.txn(req)).await;
        let ok = res.is_ok();
        if let Err(e) = res {
            crate::log::warn(
                "apiserver-leases",
                "vxlan_vtep_peers_write_failed",
                format!(
                    "error={} (the VTEP record is withheld until it is written)",
                    crate::log::quote_value(&e.to_string())
                ),
            );
        }
        if let Ok(mut w) = self.peers_written.lock() {
            *w = ok.then_some(want);
        }
        ok
    }

    /// Writes this voter's lease record with a fresh [`MASTER_LEASE_TTL`]
    /// (with the wanted VTEP record, which it returns). F-248: the record is
    /// carried only once the routed peers are committed ([`Self::sync_peers`],
    /// first).
    ///
    /// # Errors
    /// [`ServerError`] when the replicated write did not commit.
    pub(crate) async fn renew(&self) -> Result<Option<VtepRecord>, ServerError> {
        let vtep = self.wanted_vtep();
        let carried = if Box::pin(self.sync_peers()).await {
            vtep
        } else {
            None
        };
        let req = TxnRequest {
            key: lease_key(self.ip),
            expect: ExpectRev::Any,
            op: WriteOp::Put {
                value: lease_value_with(self.ip, self.port, carried, self.fingerprint.as_deref()),
                ttl_secs: Some(MASTER_LEASE_TTL_SECS),
                rv_offset: None,
            },
            // Nothing reads the outcome: skip materializing prev / current.
            return_flags: TxnReturnFlags {
                return_prev: false,
                return_current: false,
            },
        };
        Box::pin(self.store.txn(req))
            .await
            .map(|_| vtep)
            .map_err(|e| err_storage(format!("renew apiserver lease {}: {e}", self.ip)))
    }

    /// [`Self::renew`], logging a failure: `Some(record)` once committed.
    async fn renew_logged(&self) -> Option<Option<VtepRecord>> {
        match self.renew().await {
            Ok(w) => Some(w),
            Err(e) => {
                crate::log::warn(
                    "apiserver-leases",
                    "renew_failed",
                    format!("error={}", crate::log::quote_value(&e.to_string())),
                );
                None
            }
        }
    }

    /// Lists the leases, garbage-collects expired records, and converges the
    /// `default/kubernetes` backends on the live set. With `force == false`
    /// the API objects are only touched when the set differs from the one
    /// this reconciler last published. Returns the live set (`None`: no live
    /// lease, nothing written).
    ///
    /// # Errors
    /// [`ServerError`] on a storage or API failure (retried by the caller).
    pub(crate) async fn reconcile_once(
        &mut self,
        now: Instant,
        force: bool,
    ) -> Result<Option<Backends>, ServerError> {
        let page = Box::pin(self.store.list_page(MASTER_LEASE_PREFIX, None, 0, None))
            .await
            .map_err(|e| err_storage(format!("list apiserver leases: {e}")))?;
        let observed = self.tracker.observe(&page.entries, now);
        for (key, rev) in observed.stale {
            // Exact `mod_rev`: a renewal committed meanwhile wins.
            let gc = Box::pin(self.store.txn(TxnRequest::delete(key.clone(), Some(rev))));
            if gc.await.is_ok() {
                crate::log::warn(
                    "apiserver-leases",
                    "expired_lease_deleted",
                    format!("key={}", String::from_utf8_lossy(&key)),
                );
            }
        }
        let Some(mut desired) = desired_backends(&observed.live) else {
            return Ok(None);
        };
        let peers = Box::pin(self.store.list_page(VTEP_PEERS_PREFIX, None, 0, None))
            .await
            .map_err(|e| err_storage(format!("list vxlan vtep peers: {e}")))?;
        desired.vtep_peers = vtep_peers_of(&peers.entries, &desired.vteps);
        Box::pin(self.report_disagreement(&observed.fingerprints, now)).await;
        if !force && !self.needs_repair && self.published.as_ref() == Some(&desired) {
            self.mark_published(&desired);
            return Ok(Some(desired));
        }
        // Every voter sees the same lease change and converges on the same set
        // at once, so losing a write race (409) is expected: re-read and
        // compare (usually a no-op now) a bounded number of times.
        let mut res: Result<(Vec<(String, u16)>, bool), ServerError> = Ok((Vec::new(), false));
        for _ in 0..PUBLISH_ATTEMPTS {
            res = Box::pin(self.publish(&desired)).await;
            if res.is_ok() {
                break;
            }
        }
        let (blocked, pending_finalization) = match res {
            Ok(v) => v,
            Err(e) => {
                // Invalidate cached success so a partial publication failure
                // or rollback is retried promptly on the next pass.
                self.published = None;
                self.needs_repair = true;
                return Err(e);
            }
        };
        Box::pin(self.report_conflicts(&desired, &blocked, now)).await;
        self.needs_repair =
            pending_finalization || !blocked.is_empty() || !self.conflicts.is_empty();
        if self.published.as_ref() != Some(&desired) {
            crate::log::info(
                "apiserver-leases",
                "kubernetes_endpoints_published",
                format!(
                    "groups={desired} common_port={} vxlan_vteps={}",
                    desired.common_port,
                    crate::log::quote_value(&format_vteps(&desired.vteps))
                ),
            );
            if desired.mixed_ports() {
                // Once per change: discovery still lists every voter, but a
                // shared advertise port is the supported configuration.
                crate::log::warn(
                    "apiserver-leases",
                    "mixed_apiserver_ports",
                    format!(
                        "groups={desired} common_port={} (each voter is published on its own port; configure one port on every voter)",
                        desired.common_port
                    ),
                );
            }
        }
        self.mark_published(&desired);
        self.published = Some(desired.clone());
        Ok(Some(desired))
    }

    /// Tells this voter's [`VtepAdvert`] what `desired` (now published)
    /// carries for it.
    fn mark_published(&self, desired: &Backends) {
        if let Some(a) = &self.advert {
            a.mark_published(desired.vtep_of(self.ip));
        }
    }

    /// Converges `Endpoints` + `EndpointSlice`s of `default/kubernetes` on
    /// `desired` (each written only when it differs). Slices go per-port
    /// first, then `kubernetes`, then stale per-port deletes, so an address
    /// that changes slice is never in none. Returns `(slice name, port)` of
    /// every slice name held by a foreign-managed slice: a per-port
    /// `kubernetes-<port>`, or `kubernetes` itself (F-234).
    async fn publish(&self, desired: &Backends) -> Result<(Vec<(String, u16)>, bool), ServerError> {
        let groups: Vec<(u16, &[Ipv4Addr])> = desired
            .groups
            .iter()
            .map(|g| (g.port, g.ips.as_slice()))
            .collect();
        let vteps = format_vteps(&desired.vteps);
        let (peers, overflowed) = capped_vtep_peers(&desired.vtep_peers);
        if overflowed > 0 {
            warn_peers_capped(overflowed);
        }
        let vxlan = VxlanAnnotations {
            vteps: &vteps,
            peers: &peers,
        };
        Box::pin(ensure_kubernetes_endpoints_grouped(
            &self.client,
            &self.ctx,
            &groups,
            Some(vxlan),
        ))
        .await?;
        // A pending owned-slice finalization (`PendingFinalization`) is simply
        // retried on the next pass.
        let mut extra_ports = Vec::with_capacity(desired.groups.len());
        let mut blocked = Vec::new();
        let mut pending_finalization = false;
        let mut common: &[Ipv4Addr] = &[];
        for g in &desired.groups {
            if g.port == desired.common_port {
                common = &g.ips;
                continue;
            }
            extra_ports.push(g.port);
            let name = kubernetes_port_slice_name(g.port);
            let outcome = Box::pin(ensure_kubernetes_endpoint_slice_named(
                &self.client,
                &self.ctx,
                &name,
                &g.ips,
                g.port,
            ))
            .await?;
            if outcome == KubernetesSliceOutcome::ForeignManaged {
                blocked.push((name, g.port));
            } else if outcome == KubernetesSliceOutcome::PendingFinalization {
                pending_finalization = true;
            }
        }
        let outcome = Box::pin(ensure_kubernetes_endpoint_slice_for(
            &self.client,
            &self.ctx,
            common,
            desired.common_port,
        ))
        .await?;
        if outcome == KubernetesSliceOutcome::ForeignManaged {
            // F-234: the common-port backends are in no EndpointSlice either.
            blocked.push((KUBERNETES_SLICE_NAME.to_owned(), desired.common_port));
        } else if outcome == KubernetesSliceOutcome::PendingFinalization {
            pending_finalization = true;
        }
        Box::pin(delete_stale_kubernetes_port_slices(
            &self.client,
            &self.ctx,
            &extra_ports,
        ))
        .await?;
        Ok((blocked, pending_finalization))
    }

    /// F-221: reports each foreign slice blocking one of our slice names
    /// (per-port, or `kubernetes` itself, F-234) once per slice `uid` as a
    /// WARN plus a Warning Event on `Service/default/kubernetes`; the slice
    /// itself is never touched. The Event name is derived from the slice
    /// name + `uid`, so every voter reporting the same object creates ONE
    /// Event (the others get `AlreadyExists`). F-224: while the same object
    /// keeps blocking, the Event is re-posted under that name once per
    /// `event_refresh` (at most one create per blocking object per interval
    /// per voter; a conflict that cleared is forgotten, so its refresh
    /// stops). Best-effort: a failed read is decided again on the next pass;
    /// a failed Event create is never recorded as posted (F-233), so the
    /// next pass retries it (a first report from scratch, a refresh still
    /// due from its last delivered post).
    async fn report_conflicts(
        &mut self,
        desired: &Backends,
        blocked: &[(String, u16)],
        now: Instant,
    ) {
        let mut next = BTreeMap::new();
        for (name, port) in blocked {
            let (name, port) = (name.clone(), *port);
            let get = Box::pin(self.client.get_typed::<EndpointSliceObj>(
                &self.ctx,
                NamespaceScope::Namespaced("default".to_owned()),
                &name,
                &GetOptions::default(),
            ))
            .await;
            let slice = match get {
                Ok(slice) => slice.0,
                Err(_) => {
                    // Gone or unreadable: decided again on the next pass.
                    if let Some(prev) = self.conflicts.remove(&name) {
                        next.insert(name, prev);
                    }
                    continue;
                }
            };
            let uid = slice.metadata.uid.clone();
            let refresh = match self.conflicts.remove(&name) {
                Some(prev) if prev.uid == uid => {
                    let due = self.event_refresh.is_some_and(|every| {
                        now.saturating_duration_since(prev.posted_at) >= every
                    });
                    if !due {
                        next.insert(name, prev);
                        continue;
                    }
                    Some(prev)
                }
                _ => None,
            };
            let ips: &[Ipv4Addr] = desired
                .groups
                .iter()
                .find(|g| g.port == port)
                .map_or(&[][..], |g| g.ips.as_slice());
            let delivery = if refresh.is_some() {
                let message = conflict_message(&slice.metadata, &name, port, ips);
                let delivery = Box::pin(post_conflict_event(
                    &self.client,
                    &self.ctx,
                    &name,
                    &uid,
                    message.clone(),
                ))
                .await;
                if delivery == EventDelivery::Delivered {
                    // The previous Event expired (or was deleted) while the
                    // conflict persisted: log it again, once per re-post.
                    warn_conflict(&name, &uid, port, true, &message);
                }
                delivery
            } else {
                Box::pin(report_slice_conflict(
                    &self.client,
                    &self.ctx,
                    &slice.metadata,
                    &name,
                    port,
                    ips,
                ))
                .await
            };
            if delivery == EventDelivery::Failed {
                // F-233: not posted. A refresh keeps its last delivered
                // post (still due); a first report stays unrecorded.
                if let Some(prev) = refresh {
                    next.insert(name, prev);
                }
                continue;
            }
            next.insert(
                name,
                ConflictReport {
                    uid,
                    posted_at: now,
                },
            );
        }
        self.conflicts = next;
    }

    /// F-240: watches `fingerprints` (the live voters'); a disagreement that
    /// persisted [`DISAGREE_GRACE`] is logged and posted as a
    /// [`REASON_SETTINGS_DISAGREE`] Warning Event (one deterministic name
    /// per disagreement, cluster-wide), re-posted every `event_refresh`
    /// while it lasts (F-224). A failed create is never recorded as posted
    /// (F-233), so the next pass retries it.
    async fn report_disagreement(&mut self, fingerprints: &[(Ipv4Addr, String)], now: Instant) {
        let Some((d, refresh)) = self.disagreement_due(fingerprints, now) else {
            return;
        };
        let message = d.message();
        if !refresh {
            warn_disagreement(&d, false, &message);
        }
        let name = conflict_event_name("cluster-settings", &format!("{d:?}"));
        let subject = format!("settings={}", d.settings.join(","));
        let post = post_warning_event(
            &self.client,
            &self.ctx,
            name,
            REASON_SETTINGS_DISAGREE,
            &subject,
            message.clone(),
        );
        let delivery = Box::pin(post).await;
        if refresh && delivery == EventDelivery::Delivered {
            // The previous Event expired (or was deleted) meanwhile.
            warn_disagreement(&d, true, &message);
        }
        self.disagreement_posted(delivery, now);
    }

    /// F-240: tracks the disagreement among `fingerprints` at `now`; returns
    /// it when its Event is due (`true`: a refresh of a delivered one): it
    /// persisted [`DISAGREE_GRACE`] and was never posted, or its last post is
    /// `event_refresh` old. A changed disagreement starts over.
    fn disagreement_due(
        &mut self,
        fingerprints: &[(Ipv4Addr, String)],
        now: Instant,
    ) -> Option<(SettingsDisagreement, bool)> {
        let Some(d) = settings_disagreement(fingerprints) else {
            self.disagree = None;
            return None;
        };
        let (since, posted) = match self.disagree.take() {
            Some((prev, since, posted)) if prev == d => (since, posted),
            _ => (now, None),
        };
        let due = now.saturating_duration_since(since) >= DISAGREE_GRACE
            && posted.is_none_or(|at| {
                self.event_refresh
                    .is_some_and(|every| now.saturating_duration_since(at) >= every)
            });
        self.disagree = Some((d.clone(), since, posted));
        due.then_some((d, posted.is_some()))
    }

    /// F-240 x F-233: records the due Event as posted at `now` unless its
    /// create failed (the last delivered post is kept: still due).
    fn disagreement_posted(&mut self, delivery: EventDelivery, now: Instant) {
        if delivery == EventDelivery::Failed {
            return;
        }
        if let Some((_, _, posted)) = &mut self.disagree {
            *posted = Some(now);
        }
    }

    /// Clean shutdown (upstream `RemoveEndpoints`): deletes this voter's lease
    /// and reconciles once, so the backends drop it without waiting for the
    /// TTL. The last live voter stays listed (never an empty set).
    ///
    /// # Errors
    /// [`ServerError`] on a storage or API failure.
    pub(crate) async fn remove(&mut self) -> Result<Option<Backends>, ServerError> {
        Box::pin(self.store.txn(TxnRequest::delete(lease_key(self.ip), None)))
            .await
            .map_err(|e| err_storage(format!("remove apiserver lease {}: {e}", self.ip)))?;
        if self.advert.is_some() {
            // F-248: after the lease (and its record) went; best effort.
            let del = Box::pin(self.store.txn(TxnRequest::delete(peers_key(self.ip), None)));
            if let Err(e) = del.await {
                crate::log::warn(
                    "apiserver-leases",
                    "vxlan_vtep_peers_remove_failed",
                    format!(
                        "ip={} error={}",
                        self.ip,
                        crate::log::quote_value(&e.to_string())
                    ),
                );
            }
        }
        self.reconcile_once(Instant::now(), true).await
    }
}

/// F-248: the routed-peer lists exceed [`MAX_VTEP_PEERS_BYTES`] (logged on
/// each publication of a changed backend set); `overflowed` voters were
/// published as overflowed (F-258).
#[cold]
#[inline(never)]
fn warn_peers_capped(overflowed: usize) {
    crate::log::warn(
        "apiserver-leases",
        "vxlan_vtep_peers_capped",
        format!(
            "overflowed={overflowed} the routed-peer lists exceed {MAX_VTEP_PEERS_BYTES} bytes: \
             {overflowed} API server(s) published as overflowed; workers keep pod to API traffic \
             to them on the underlay (their return path cannot be confirmed)"
        ),
    );
}

/// Waits for the next change under [`MASTER_LEASE_PREFIX`] (coalescing a
/// burst); never resolves without a watch. A broken watch is dropped and
/// re-subscribed by the caller on its next tick.
async fn next_lease_change<W: rk_store_api::WatchCursor>(watch: &mut Option<W>) {
    let Some(w) = watch.as_mut() else {
        return core::future::pending().await;
    };
    if w.next_event().await.is_err() {
        *watch = None;
        return;
    }
    loop {
        match w.try_next() {
            Ok(Some(_)) => {}
            Ok(None) => return,
            Err(_) => {
                *watch = None;
                return;
            }
        }
    }
}

/// Waits for the next change of the voter's [`VtepAdvert`]; never without one.
async fn next_advert_change(changes: &mut Option<VtepAdvertChanges>) {
    match changes.as_mut() {
        Some(c) => c.changed().await,
        None => core::future::pending().await,
    }
}

/// F-209 on a single (non-HA) route-only server, which has no leases: keeps
/// its own VTEP record (from `advert`) in the
/// [`crate::pod_overlay::ANNOTATION_VXLAN_VTEPS`] annotation of the
/// `default/kubernetes` it published at boot (`ip:port`), on every change
/// and every [`MASTER_LEASE_RENEW_INTERVAL`] (a failed write is retried).
pub(crate) async fn run_single_vtep_publisher<C: RkClient>(
    client: C,
    ip: Ipv4Addr,
    port: u16,
    advert: VtepAdvert,
    mut shutdown: ShutdownSignal,
) {
    let ctx = RequestContext::new(bootstrap_identity()).with_user_agent(USER_AGENT_KUBE_APISERVER);
    let mut changes = Some(advert.subscribe());
    let ips = [ip];
    loop {
        let want = advert.wanted();
        let vteps = format_vteps(want.map(|r| (ip, r)).as_slice());
        // F-248: its routed peers, with its record (no lease: no key).
        let routed: Vec<(Ipv4Addr, Vec<Ipv4Addr>)> = want
            .map(|_| (ip, advert.wanted_peers()))
            .into_iter()
            .collect();
        let (peers, overflowed) = capped_vtep_peers(&routed);
        if overflowed > 0 {
            warn_peers_capped(overflowed);
        }
        let vxlan = VxlanAnnotations {
            vteps: &vteps,
            peers: &peers,
        };
        let publish = ensure_kubernetes_endpoints_for(&client, &ctx, &ips, port, Some(vxlan));
        let res = tokio::select! {
            () = shutdown.cancelled() => break,
            r = Box::pin(publish) => r,
        };
        match res {
            Ok(()) => advert.mark_published(want),
            Err(e) => crate::log::warn(
                "apiserver-leases",
                "vxlan_vtep_publish_failed",
                format!("error={}", crate::log::quote_value(&e.to_string())),
            ),
        }
        tokio::select! {
            () = shutdown.cancelled() => break,
            () = tokio::time::sleep(MASTER_LEASE_RENEW_INTERVAL) => {}
            () = next_advert_change(&mut changes) => {}
        }
    }
}

/// Runs `reconciler` until `shutdown`, then removes its lease (bounded by
/// [`REMOVE_TIMEOUT`]). A changed VTEP record renews at once.
#[allow(clippy::cognitive_complexity)]
pub(crate) async fn run_apiserver_lease_reconciler<S, C>(
    mut reconciler: ApiserverLeaseReconciler<S, C>,
    mut shutdown: ShutdownSignal,
) where
    S: KvStore + 'static,
    S::Watch: 'static,
    C: RkClient,
{
    let mut watch: Option<S::Watch> = None;
    let mut changes = reconciler.advert.as_ref().map(VtepAdvert::subscribe);
    let mut next_tick = tokio::time::Instant::now();
    let mut next_full_reconcile = next_tick + MASTER_LEASE_FULL_RECONCILE_INTERVAL;
    let mut renewed = false;
    // The VTEP record the last renewal attempt carried (a failed attempt is
    // retried by the next tick, never in a busy loop).
    let mut renewed_with: Option<Option<VtepRecord>> = None;
    // F-248: the routed peers the last renewal attempt was for (a failed
    // write is retried by the next tick).
    let mut renewed_peers: Option<Option<Vec<Ipv4Addr>>> = None;
    loop {
        let now_inst = tokio::time::Instant::now();
        let tick_due = now_inst >= next_tick;
        let force_reconcile = now_inst >= next_full_reconcile;
        let want = reconciler.wanted_vtep();
        let want_peers = reconciler.wanted_peers();
        if tick_due {
            next_tick = now_inst + MASTER_LEASE_RENEW_INTERVAL;
        }
        if tick_due || renewed_with != Some(want) || renewed_peers.as_ref() != Some(&want_peers) {
            let res = tokio::select! {
                () = shutdown.cancelled() => break,
                r = reconciler.renew_logged() => r,
            };
            renewed_with = Some(res.unwrap_or(want));
            renewed_peers = Some(want_peers);
            renewed = res.is_some();
        }
        // (Re-)subscribe only on a tick: a watch that keeps failing at once
        // never turns this into a busy loop.
        if tick_due && watch.is_none() {
            let rev = tokio::select! {
                () = shutdown.cancelled() => break,
                r = reconciler.store.read_index() => r,
            };
            watch = rev
                .and_then(|rev| reconciler.store.subscribe(MASTER_LEASE_PREFIX, rev))
                .ok();
        }
        // Only right after this voter's own renewal committed: its address is
        // then in the union, so the published set is never empty.
        if renewed {
            let res = tokio::select! {
                () = shutdown.cancelled() => break,
                r = reconciler.reconcile_once(Instant::now(), force_reconcile) => r,
            };
            if let Err(e) = res {
                crate::log::warn(
                    "apiserver-leases",
                    "reconcile_failed",
                    format!("error={}", crate::log::quote_value(&e.to_string())),
                );
                // Avoid busy-spinning if `next_full_reconcile` is already past.
                next_full_reconcile = next_tick;
            } else if reconciler.needs_repair {
                let repair_interval = reconciler
                    .event_refresh
                    .map_or(MASTER_LEASE_RENEW_INTERVAL, |r| {
                        r.clamp(Duration::from_secs(1), MASTER_LEASE_RENEW_INTERVAL)
                    });
                next_full_reconcile = tokio::time::Instant::now() + repair_interval;
            } else if force_reconcile {
                next_full_reconcile =
                    tokio::time::Instant::now() + MASTER_LEASE_FULL_RECONCILE_INTERVAL;
            }
        }
        let next_wake = if renewed {
            next_tick.min(next_full_reconcile)
        } else {
            next_tick
        };
        tokio::select! {
            () = shutdown.cancelled() => break,
            () = tokio::time::sleep_until(next_wake) => {}
            () = next_lease_change(&mut watch) => {}
            () = next_advert_change(&mut changes) => {}
        }
    }
    match tokio::time::timeout(REMOVE_TIMEOUT, reconciler.remove()).await {
        Ok(Ok(_)) => crate::log::info(
            "apiserver-leases",
            "lease_removed",
            format!("ip={}", reconciler.ip),
        ),
        Ok(Err(e)) => crate::log::warn(
            "apiserver-leases",
            "lease_remove_failed",
            format!("error={}", crate::log::quote_value(&e.to_string())),
        ),
        Err(_elapsed) => crate::log::warn(
            "apiserver-leases",
            "lease_remove_timeout",
            format!("timeout_ms={}", REMOVE_TIMEOUT.as_millis()),
        ),
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::indexing_slicing)]
mod tests {
    use std::sync::Arc;
    use std::sync::atomic::{AtomicU64, Ordering};

    use rk_apiserver::{ApiPipeline, LoopbackClient};
    use rk_client_api::{GetOptions, NamespaceScope};
    use rk_raft_store::{MemCheckpointStore, RaftConfig, RaftStore};
    use rk_wal::{Geometry, MemStore};

    use super::*;
    use crate::authz::BootstrapPlan;
    use crate::bootstrap::{
        EndpointSliceObj, EndpointsObj, ServiceObj, bootstrap_cluster_with_outcome,
        publish_boot_endpoints, reconcile_kubernetes_service,
    };
    use crate::config::ServerConfig;

    /// Injected monotonic clock driving the store's TTL expiry.
    #[derive(Clone, Default)]
    struct TestClock(Arc<AtomicU64>);

    impl rk_store_api::Clock for TestClock {
        fn now_monotonic_ns(&self) -> u64 {
            self.0.load(Ordering::SeqCst)
        }
        fn now_wall_ns(&self) -> u64 {
            self.0.load(Ordering::SeqCst)
        }
    }

    impl TestClock {
        fn advance(&self, d: Duration) {
            let ns = u64::try_from(d.as_nanos()).unwrap();
            self.0.fetch_add(ns, Ordering::SeqCst);
        }
    }

    type Client = LoopbackClient<RaftStore>;
    type Voter = ApiserverLeaseReconciler<RaftStore, Client>;

    /// Server config of simulated voter `192.0.2.<last_octet>:6443`.
    fn voter_config(last_octet: u8) -> ServerConfig {
        let mut cfg = ServerConfig::for_tests("/tmp/rk-unused");
        cfg.disable_agent = true;
        cfg.bind_addr = std::net::SocketAddr::from((ip(last_octet), 6443));
        cfg
    }

    /// One replicated store shared by every simulated voter (each voter's
    /// view of the HA store is linearizable, so one store models them all),
    /// bootstrapped by voter `.11` (which published only itself).
    async fn cluster() -> (RaftStore, Client, TestClock) {
        let clock = TestClock::default();
        clock.advance(Duration::from_secs(1_000));
        let geo = Geometry {
            segment_len: 4 << 20,
            slots: 4,
        };
        let (store, _) = RaftStore::open_with_clock(
            MemStore::new(geo).unwrap(),
            MemCheckpointStore::default(),
            RaftConfig::default(),
            clock.clone(),
        )
        .unwrap();
        let client = LoopbackClient::new(Arc::new(ApiPipeline::new(store.clone())));
        Box::pin(bootstrap_cluster_with_outcome(
            &client,
            &store,
            &voter_config(11),
            6443,
            BootstrapPlan::Full,
        ))
        .await
        .unwrap();
        (store, client, clock)
    }

    fn ip(last_octet: u8) -> Ipv4Addr {
        Ipv4Addr::new(192, 0, 2, last_octet)
    }

    fn voter(store: &RaftStore, client: &Client, last_octet: u8) -> Voter {
        ApiserverLeaseReconciler::new(store.clone(), client.clone(), ip(last_octet), 6443)
    }

    async fn has_lease(store: &RaftStore, last_octet: u8) -> bool {
        let key = lease_key(ip(last_octet));
        store.get(&key, None).await.unwrap().0.is_some()
    }

    /// Published `Endpoints` addresses (asserted identical in the slice) and
    /// the `Endpoints` resourceVersion.
    async fn published(client: &Client) -> (Vec<String>, String) {
        let ctx = RequestContext::new(bootstrap_identity());
        let ns = || NamespaceScope::Namespaced("default".to_owned());
        let get = GetOptions::default();
        let ep = client.get_typed::<EndpointsObj>(&ctx, ns(), "kubernetes", &get);
        let ep = ep.await.unwrap();
        let ep_ips: Vec<String> =
            ep.0.subsets
                .iter()
                .flat_map(|s| &s.addresses)
                .map(|a| a.ip.clone())
                .collect();
        let slice = client.get_typed::<EndpointSliceObj>(&ctx, ns(), "kubernetes", &get);
        let slice = slice.await.unwrap().0.endpoints.unwrap_or_default();
        let slice_ips: Vec<String> = slice
            .into_iter()
            .flat_map(|e| e.addresses.unwrap_or_default())
            .collect();
        assert_eq!(ep_ips, slice_ips, "Endpoints and EndpointSlice disagree");
        (ep_ips, ep.0.metadata.resource_version)
    }

    async fn ips_of(client: &Client) -> Vec<String> {
        published(client).await.0
    }

    fn ips(octets: &[u8]) -> Vec<String> {
        octets.iter().map(|&o| ip(o).to_string()).collect()
    }

    async fn renew_and_reconcile<C: RkClient>(
        v: &mut ApiserverLeaseReconciler<RaftStore, C>,
    ) -> Option<Backends> {
        v.renew().await.unwrap();
        v.reconcile_once(Instant::now(), true).await.unwrap()
    }

    /// Voter `192.0.2.<last_octet>` serving on `port`, publishing through the
    /// production private loopback (its narrow authorizer included).
    fn voter_on(
        store: &RaftStore,
        last_octet: u8,
        port: u16,
    ) -> ApiserverLeaseReconciler<RaftStore, crate::audit::AuditingLoopback<RaftStore>> {
        voter_on_ttl(store, last_octet, port, crate::config::DEFAULT_EVENT_TTL)
    }

    /// [`voter_on`] with `--event-ttl` `event_ttl` (loopback + refresh).
    fn voter_on_ttl(
        store: &RaftStore,
        last_octet: u8,
        port: u16,
        event_ttl: Duration,
    ) -> ApiserverLeaseReconciler<RaftStore, crate::audit::AuditingLoopback<RaftStore>> {
        let audit = Arc::new(crate::audit::AuditSink::new(64, None).unwrap());
        let alloc = voter_config(last_octet).service_alloc_config();
        let client =
            crate::server::kubernetes_service_endpoints_loopback(store, alloc, &audit, event_ttl);
        ApiserverLeaseReconciler::new(store.clone(), client, ip(last_octet), port)
            .with_event_ttl(event_ttl)
    }

    /// `(port, addresses)` of every `Endpoints/default/kubernetes` subset, in
    /// stored order.
    async fn endpoint_groups(client: &Client) -> Vec<(i32, Vec<String>)> {
        let ctx = RequestContext::new(bootstrap_identity());
        let ns = NamespaceScope::Namespaced("default".to_owned());
        let get = GetOptions::default();
        let ep = client.get_typed::<EndpointsObj>(&ctx, ns, "kubernetes", &get);
        let ep = ep.await.unwrap();
        ep.0.subsets
            .iter()
            .map(|s| {
                assert_eq!(s.ports.len(), 1, "one port per subset: {s:?}");
                assert_eq!(s.ports[0].name, "https");
                let ips = s.addresses.iter().map(|a| a.ip.clone()).collect();
                (s.ports[0].port, ips)
            })
            .collect()
    }

    /// `(name, port, addresses)` of every `kubernetes.io/service-name=kubernetes`
    /// slice, sorted by name.
    async fn slice_groups(client: &Client) -> Vec<(String, i32, Vec<String>)> {
        let ctx = RequestContext::new(bootstrap_identity());
        let ns = NamespaceScope::Namespaced("default".to_owned());
        let opts = rk_client_api::ListOptions {
            label_selector: "kubernetes.io/service-name=kubernetes".to_owned(),
            ..rk_client_api::ListOptions::default()
        };
        let list = client.list_typed::<EndpointSliceObj>(&ctx, ns, &opts);
        let mut out: Vec<_> = list
            .await
            .unwrap()
            .items
            .into_iter()
            .map(|s| {
                let ports = s.0.ports.unwrap_or_default();
                assert_eq!(ports.len(), 1, "one port per slice: {ports:?}");
                assert_eq!(ports[0].name.as_deref(), Some("https"));
                let ips = s.0.endpoints.unwrap_or_default();
                let ips = ips
                    .into_iter()
                    .flat_map(|e| e.addresses.unwrap_or_default());
                (s.0.metadata.name, ports[0].port.unwrap(), ips.collect())
            })
            .collect();
        out.sort();
        out
    }

    /// `resourceVersion`s of `Endpoints/default/kubernetes` and of every slice
    /// of the Service (by name).
    async fn resource_versions(client: &Client) -> Vec<String> {
        let ctx = RequestContext::new(bootstrap_identity());
        let ns = || NamespaceScope::Namespaced("default".to_owned());
        let get = GetOptions::default();
        let ep = client.get_typed::<EndpointsObj>(&ctx, ns(), "kubernetes", &get);
        let mut out = vec![ep.await.unwrap().0.metadata.resource_version];
        let opts = rk_client_api::ListOptions {
            label_selector: "kubernetes.io/service-name=kubernetes".to_owned(),
            ..rk_client_api::ListOptions::default()
        };
        let list = client.list_typed::<EndpointSliceObj>(&ctx, ns(), &opts);
        let mut slices: Vec<_> = list
            .await
            .unwrap()
            .items
            .into_iter()
            .map(|s| s.0.metadata)
            .collect();
        slices.sort_by(|a, b| a.name.cmp(&b.name));
        out.extend(
            slices
                .into_iter()
                .map(|m| format!("{}={}", m.name, m.resource_version)),
        );
        out
    }

    #[tokio::test]
    async fn mixed_port_voters_are_all_published_grouped_by_their_real_port() {
        let (store, client, _clock) = cluster().await;
        let mut v1 = voter_on(&store, 11, 6443);
        let mut v2 = voter_on(&store, 12, 6443);
        let mut v3 = voter_on(&store, 13, 7443);
        for v in [&mut v3, &mut v2, &mut v1] {
            renew_and_reconcile(v).await;
        }
        // Every live voter is discoverable, each on the port it serves.
        let want_ep = vec![(6443, ips(&[11, 12])), (7443, ips(&[13]))];
        assert_eq!(endpoint_groups(&client).await, want_ep);
        let want_slices = vec![
            ("kubernetes".to_owned(), 6443, ips(&[11, 12])),
            ("kubernetes-7443".to_owned(), 7443, ips(&[13])),
        ];
        assert_eq!(slice_groups(&client).await, want_slices);
        // Every voter converges on the same objects without rewriting them.
        let rvs = resource_versions(&client).await;
        for v in [&mut v1, &mut v2, &mut v3] {
            renew_and_reconcile(v).await;
        }
        assert_eq!(resource_versions(&client).await, rvs);

        // The odd-port voter leaves: its per-port slice is deleted.
        v3.remove().await.unwrap();
        assert_eq!(endpoint_groups(&client).await, [(6443, ips(&[11, 12]))]);
        let only_common = vec![("kubernetes".to_owned(), 6443, ips(&[11, 12]))];
        assert_eq!(slice_groups(&client).await, only_common);

        // The majority moves to 7443: the `kubernetes` slice follows it, the
        // minority gets its own slice, and no stale port slice is left.
        for o in [13, 14, 15] {
            renew_and_reconcile(&mut voter_on(&store, o, 7443)).await;
        }
        let want_ep = vec![(6443, ips(&[11, 12])), (7443, ips(&[13, 14, 15]))];
        assert_eq!(endpoint_groups(&client).await, want_ep);
        let want_slices = vec![
            ("kubernetes".to_owned(), 7443, ips(&[13, 14, 15])),
            ("kubernetes-6443".to_owned(), 6443, ips(&[11, 12])),
        ];
        assert_eq!(slice_groups(&client).await, want_slices);
    }

    #[tokio::test]
    async fn uniform_port_publication_is_exactly_the_single_port_objects() {
        let (store, client, _clock) = cluster().await;
        for o in [13, 11, 12] {
            renew_and_reconcile(&mut voter_on(&store, o, 6443)).await;
        }
        let all = [ip(11), ip(12), ip(13)];
        let ctx = RequestContext::new(bootstrap_identity());
        let ns = || NamespaceScope::Namespaced("default".to_owned());
        let get = GetOptions::default();
        let ep = client.get_typed::<EndpointsObj>(&ctx, ns(), "kubernetes", &get);
        let ep = ep.await.unwrap().0;
        let want = crate::bootstrap::kubernetes_endpoints_for(&all, 6443).0;
        assert_eq!(ep.subsets, want.subsets);
        assert_eq!(ep.metadata.labels, want.metadata.labels);
        let slice = client.get_typed::<EndpointSliceObj>(&ctx, ns(), "kubernetes", &get);
        let slice = slice.await.unwrap().0;
        let want = crate::bootstrap::kubernetes_endpoint_slice_for(&all, 6443).0;
        assert_eq!(slice.address_type, want.address_type);
        assert_eq!(slice.endpoints, want.endpoints);
        assert_eq!(slice.ports, want.ports);
        assert_eq!(slice.metadata.labels, want.metadata.labels);
        // ... and no other slice exists for the Service.
        let names: Vec<String> = slice_groups(&client)
            .await
            .into_iter()
            .map(|s| s.0)
            .collect();
        assert_eq!(names, ["kubernetes"]);
    }

    /// Names of every `kubernetes.io/service-name=kubernetes` slice, sorted.
    async fn slice_names(client: &Client) -> Vec<String> {
        slice_groups(client)
            .await
            .into_iter()
            .map(|s| s.0)
            .collect()
    }

    /// Creates a look-alike slice of the `kubernetes` Service named `name`
    /// with `managed-by` `manager` (an administrator's object).
    async fn create_lookalike_slice(client: &Client, name: &str, manager: &str) {
        let ctx = RequestContext::new(bootstrap_identity());
        let mut slice = crate::bootstrap::kubernetes_endpoint_slice_for(&[ip(50)], 9443);
        slice.0.metadata.name = name.to_owned();
        let labels = slice.0.metadata.labels.as_mut().unwrap();
        labels.insert(
            "endpointslice.kubernetes.io/managed-by".to_owned(),
            manager.to_owned(),
        );
        let opts = rk_client_api::CreateOptions::default();
        client.create_typed(&ctx, &slice, &opts).await.unwrap();
    }

    /// F-220: an HA cluster restarted as one single-node server deletes the
    /// per-port slices its voters left behind at startup (through the
    /// production internal bootstrap chain, gate up), and only those.
    #[tokio::test]
    async fn single_node_start_deletes_only_the_owned_per_port_slices_left_by_ha() {
        let (store, client, _clock) = cluster().await;
        for (o, port) in [(11, 6443), (12, 6443), (13, 7443)] {
            renew_and_reconcile(&mut voter_on(&store, o, port)).await;
        }
        // An administrator's slice on a per-port name, and an owned-label
        // slice under a non-canonical name: neither is ever ours to delete.
        create_lookalike_slice(&client, "kubernetes-9443", "admin-tool").await;
        create_lookalike_slice(&client, "kubernetes-08443", "rustkube-apiserver").await;
        let before = [
            "kubernetes",
            "kubernetes-08443",
            "kubernetes-7443",
            "kubernetes-9443",
        ];
        assert_eq!(slice_names(&client).await, before);

        let set = crate::authz::build_authorizer_with(
            store.clone(),
            "single".to_owned(),
            Arc::new(core::sync::atomic::AtomicBool::new(false)),
            Arc::new(core::sync::atomic::AtomicBool::new(false)),
            false,
        )
        .unwrap();
        let pipeline = ApiPipeline::new(store.clone()).with_authorizer(set.internal_bootstrap);
        let boot = LoopbackClient::new(Arc::new(pipeline));
        let ctx = RequestContext::new(bootstrap_identity());
        {
            let _active = set.bootstrap_gate.activate();
            Box::pin(publish_boot_endpoints(
                &boot,
                &ctx,
                false,
                Some(ip(11)),
                6443,
            ))
            .await
            .unwrap();
        }
        let after = ["kubernetes", "kubernetes-08443", "kubernetes-9443"];
        assert_eq!(
            slice_names(&client).await,
            after,
            "kubernetes-7443 left behind"
        );
        assert_eq!(endpoint_groups(&client).await, [(6443, ips(&[11]))]);
        let main = slice_groups(&client).await.into_iter().next().unwrap();
        assert_eq!(main, ("kubernetes".to_owned(), 6443, ips(&[11])));
    }

    /// Every `EndpointSliceConflict` Event in `default`.
    async fn conflict_events(client: &Client) -> Vec<rk_api_core::Event> {
        events_with_reason(client, "EndpointSliceConflict").await
    }

    /// Every Event in `default` with `reason`.
    async fn events_with_reason(client: &Client, reason: &str) -> Vec<rk_api_core::Event> {
        let ctx = RequestContext::new(bootstrap_identity());
        let ns = NamespaceScope::Namespaced("default".to_owned());
        let opts = rk_client_api::ListOptions::default();
        let list =
            client.list_typed::<rk_controller_manager::Kube<rk_api_core::Event>>(&ctx, ns, &opts);
        list.await
            .unwrap()
            .items
            .into_iter()
            .map(|e| e.0)
            .filter(|e| e.reason == reason)
            .collect()
    }

    /// F-221: an administrator's slice holding a per-port name is never
    /// overwritten, and is reported as ONE Warning Event on the `kubernetes`
    /// Service (across voters and passes) per blocking object.
    #[tokio::test]
    async fn a_foreign_per_port_slice_is_kept_and_reported_once_per_blocking_object() {
        let (store, client, _clock) = cluster().await;
        create_lookalike_slice(&client, "kubernetes-7443", "admin-tool").await;
        let mut voters = [(11, 6443), (12, 6443), (13, 7443)].map(|(o, p)| voter_on(&store, o, p));
        for _pass in 0..2 {
            for v in &mut voters {
                renew_and_reconcile(v).await;
            }
        }
        let want = vec![
            ("kubernetes".to_owned(), 6443, ips(&[11, 12])),
            ("kubernetes-7443".to_owned(), 9443, ips(&[50])),
        ];
        assert_eq!(
            slice_groups(&client).await,
            want,
            "foreign slice overwritten"
        );
        let want_ep = vec![(6443, ips(&[11, 12])), (7443, ips(&[13]))];
        assert_eq!(endpoint_groups(&client).await, want_ep);

        let ctx = RequestContext::new(bootstrap_identity());
        let ns = || NamespaceScope::Namespaced("default".to_owned());
        let get = GetOptions::default();
        let blocker = client.get_typed::<EndpointSliceObj>(&ctx, ns(), "kubernetes-7443", &get);
        let blocker = blocker.await.unwrap().0.metadata;
        let svc = client.get_typed::<ServiceObj>(&ctx, ns(), "kubernetes", &get);
        let svc_uid = svc.await.unwrap().0.metadata.uid;
        let events = conflict_events(&client).await;
        assert_eq!(
            events.len(),
            1,
            "no EndpointSliceConflict Event: {events:?}"
        );
        let ev = &events[0];
        assert_eq!(ev.type_, "Warning");
        assert_eq!(ev.involved_object.kind, "Service");
        assert_eq!(ev.involved_object.namespace, "default");
        assert_eq!(ev.involved_object.name, "kubernetes");
        assert_eq!(ev.involved_object.uid, svc_uid);
        assert!(
            ev.message.contains("default/kubernetes-7443"),
            "{}",
            ev.message
        );
        assert!(ev.message.contains(&blocker.uid), "{}", ev.message);
        assert!(ev.message.contains("admin-tool"), "{}", ev.message);

        // The administrator replaces it: a new blocking object is a change,
        // reported once more.
        let opts = crate::bootstrap::observed_delete_preconditions(&blocker);
        let del = client.delete_typed::<EndpointSliceObj>(&ctx, ns(), "kubernetes-7443", &opts);
        del.await.unwrap();
        create_lookalike_slice(&client, "kubernetes-7443", "admin-tool").await;
        for _pass in 0..2 {
            for v in &mut voters {
                renew_and_reconcile(v).await;
            }
        }
        assert_eq!(conflict_events(&client).await.len(), 2);
        assert_eq!(slice_groups(&client).await[1].1, 9443, "still untouched");
    }

    /// One pass at `now`: every voter renews first (so no voter sees another's
    /// record unchanged), then each reconciles (forced, as every interval).
    async fn pass_at<C: RkClient>(
        voters: &mut [ApiserverLeaseReconciler<RaftStore, C>],
        now: Instant,
    ) {
        for v in voters.iter() {
            v.renew().await.unwrap();
        }
        for v in voters.iter_mut() {
            v.reconcile_once(now, true).await.unwrap();
        }
    }

    /// Names of every `EndpointSliceConflict` Event in `default`, sorted.
    async fn conflict_event_names(client: &Client) -> Vec<String> {
        let mut names: Vec<String> = conflict_events(client)
            .await
            .into_iter()
            .map(|e| e.metadata.name)
            .collect();
        names.sort();
        names
    }

    /// F-240: the settings fingerprint of voter `last_octet`, with
    /// `--vxlan-vni` `vni`.
    fn voter_fingerprint(last_octet: u8, vni: u32) -> String {
        let mut cfg = voter_config(last_octet);
        cfg.pod_overlay.vxlan.vni = vni;
        node_config::fingerprint(&node_config::NodeClusterConfig::from_server(&cfg).unwrap())
    }

    /// F-240: only fingerprints of this binary's version are compared, and
    /// the disagreement names the differing settings and the voter groups.
    #[test]
    fn settings_disagree_only_within_one_fingerprint_version() {
        let (a, b) = (voter_fingerprint(11, 1), voter_fingerprint(11, 2));
        let newer = format!("v{}:vni=00000000", node_config::FINGERPRINT_VERSION + 1);
        let agree = [
            (ip(11), a.clone()),
            (ip(12), a.clone()),
            (ip(13), newer.clone()),
        ];
        assert_eq!(settings_disagreement(&agree), None);
        assert_eq!(
            settings_disagreement(&[(ip(11), a.clone()), (ip(12), "junk".into())]),
            None
        );
        let voters = [
            (ip(13), b),
            (ip(11), a.clone()),
            (ip(12), a.clone()),
            (ip(14), newer),
        ];
        let d = settings_disagreement(&voters).expect("vni differs");
        assert_eq!(d.settings, ["vni"]);
        assert_eq!(d.groups, [vec![ip(11), ip(12)], vec![ip(13)]]);
        let m = d.message();
        assert!(m.contains("(vni)") && m.contains("--vxlan-vni"), "{m}");
        assert!(
            m.contains("[192.0.2.11, 192.0.2.12] vs [192.0.2.13]"),
            "{m}"
        );

        // The lease record carries it; a malformed one is never written.
        let entry = |value: Bytes| KvEntry {
            key: lease_key(ip(11)),
            value,
            create_rev: Revision(1),
            mod_rev: Revision(1),
            version: 1,
        };
        let with = entry(lease_value_with(ip(11), 6443, None, Some(&a)));
        assert_eq!(lease_fingerprint(&with), Some(a));
        assert_eq!(parse_lease(&with).map(|l| l.port), Some(6443));
        assert_eq!(
            lease_fingerprint(&entry(lease_value(ip(11), 6443, None))),
            None
        );
        let bad = entry(lease_value_with(ip(11), 6443, None, Some("v1:x=\"}")));
        assert_eq!(lease_fingerprint(&bad), None);
        assert!(parse_lease(&bad).is_some());
    }

    /// F-240: voters whose cluster settings differ are reported as ONE
    /// `ClusterSettingsDisagree` Warning Event on `Service/default/kubernetes`
    /// once the disagreement outlived the grace; an older voter (no
    /// fingerprint) is never part of it, and agreeing voters post nothing.
    #[tokio::test]
    async fn voters_with_different_cluster_settings_are_reported_after_the_grace() {
        let (store, client, _clock) = cluster().await;
        let mut voters = [11, 12, 13, 14].map(|o| voter_on(&store, o, 6443));
        for (v, o) in voters.iter_mut().zip([11, 12, 13]) {
            v.fingerprint = Some(voter_fingerprint(o, if o == 13 { 7 } else { 1 }));
        }
        let events = || events_with_reason(&client, REASON_SETTINGS_DISAGREE);
        let t0 = Instant::now();
        pass_at(&mut voters, t0).await;
        pass_at(&mut voters, t0 + MASTER_LEASE_RENEW_INTERVAL).await;
        assert!(events().await.is_empty(), "reported within the grace");

        pass_at(&mut voters, t0 + DISAGREE_GRACE).await;
        pass_at(
            &mut voters,
            t0 + DISAGREE_GRACE + MASTER_LEASE_RENEW_INTERVAL,
        )
        .await;
        let got = events().await;
        assert_eq!(got.len(), 1, "one Event cluster-wide: {got:?}");
        let ev = &got[0];
        assert_eq!(ev.type_, "Warning");
        assert_eq!(
            (
                ev.involved_object.kind.as_str(),
                ev.involved_object.name.as_str()
            ),
            ("Service", "kubernetes")
        );
        assert!(ev.message.contains("(vni)"), "{}", ev.message);
        assert!(
            ev.message
                .contains("[192.0.2.11, 192.0.2.12] vs [192.0.2.13]"),
            "older voter .14 listed or groups wrong: {}",
            ev.message
        );

        // Voter .13 is restarted with the cluster's settings: settled.
        voters[2].fingerprint = Some(voter_fingerprint(13, 1));
        pass_at(&mut voters, t0 + 3 * DISAGREE_GRACE).await;
        assert!(voters.iter().all(|v| v.disagree.is_none()));
        assert_eq!(events().await.len(), 1);
    }

    /// F-240 x F-233: a disagreement whose Event create failed is not
    /// recorded as posted, so the next pass retries it (a first report, and
    /// a due refresh that keeps its last delivered post); a delivered or
    /// already existing one waits for `event_refresh`.
    #[tokio::test]
    async fn a_failed_settings_event_is_retried_on_the_next_pass() {
        let (store, client, _clock) = cluster().await;
        let mut v = voter(&store, &client, 11).with_event_ttl(Duration::from_secs(120));
        let every = v.event_refresh.unwrap();
        let fps = [
            (ip(11), voter_fingerprint(11, 1)),
            (ip(12), voter_fingerprint(12, 7)),
        ];
        let t0 = Instant::now();
        assert_eq!(v.disagreement_due(&fps, t0), None, "within the grace");
        let t1 = t0 + DISAGREE_GRACE;
        assert_eq!(v.disagreement_due(&fps, t1).map(|d| d.1), Some(false));
        v.disagreement_posted(EventDelivery::Failed, t1);
        let t2 = t1 + MASTER_LEASE_RENEW_INTERVAL;
        let retry = v.disagreement_due(&fps, t2);
        assert_eq!(
            retry.map(|d| d.1),
            Some(false),
            "failed first post not retried"
        );
        v.disagreement_posted(EventDelivery::AlreadyExists, t2);
        assert_eq!(
            v.disagreement_due(&fps, t2 + MASTER_LEASE_RENEW_INTERVAL),
            None
        );

        let t3 = t2 + every;
        assert_eq!(v.disagreement_due(&fps, t3).map(|d| d.1), Some(true));
        v.disagreement_posted(EventDelivery::Failed, t3);
        let t4 = t3 + MASTER_LEASE_RENEW_INTERVAL;
        let retry = v.disagreement_due(&fps, t4);
        assert_eq!(retry.map(|d| d.1), Some(true), "failed refresh not retried");
        v.disagreement_posted(EventDelivery::Delivered, t4);
        assert_eq!(
            v.disagreement_due(&fps, t4 + MASTER_LEASE_RENEW_INTERVAL),
            None
        );
        assert!(v.disagreement_due(&fps, t4 + every).is_some());

        // The full pass posts it once delivery works.
        Box::pin(v.report_disagreement(&fps, t4 + 2 * every)).await;
        let got = events_with_reason(&client, REASON_SETTINGS_DISAGREE).await;
        assert_eq!(got.len(), 1, "{got:?}");
    }

    #[test]
    fn conflict_event_refresh_interval_is_half_the_ttl_capped_and_floored() {
        let s = Duration::from_secs;
        assert_eq!(conflict_event_refresh_interval(Duration::ZERO), None);
        assert_eq!(conflict_event_refresh_interval(s(3600)), Some(s(1800)));
        assert_eq!(conflict_event_refresh_interval(s(24 * 3600)), Some(s(1800)));
        assert_eq!(conflict_event_refresh_interval(s(900)), Some(s(450)));
        assert_eq!(conflict_event_refresh_interval(s(120)), Some(s(60)));
        assert_eq!(
            conflict_event_refresh_interval(s(5)),
            Some(MASTER_LEASE_RENEW_INTERVAL)
        );
        for ttl in [1, 20, 21, 59, 61, 3599, 7200, u64::from(u32::MAX)] {
            let every = conflict_event_refresh_interval(s(ttl)).unwrap();
            assert!(every >= MASTER_LEASE_RENEW_INTERVAL, "{ttl}");
            assert!(every <= CONFLICT_EVENT_REFRESH_MAX, "{ttl}");
            assert!(ttl < 20 || every <= s(ttl) / 2, "{ttl}");
        }
    }

    /// F-224: while a foreign slice keeps blocking a per-port name, its
    /// Warning Event is re-posted under the SAME name once the old one
    /// expired (`--event-ttl`), never before the refresh interval, and no
    /// longer once the conflict cleared.
    #[tokio::test]
    async fn a_persisting_conflict_event_is_reposted_under_the_same_name_after_it_expires() {
        let (store, client, clock) = cluster().await;
        let ttl = Duration::from_secs(120);
        let every = conflict_event_refresh_interval(ttl).unwrap();
        create_lookalike_slice(&client, "kubernetes-7443", "admin-tool").await;
        let mut voters =
            [(11, 6443), (12, 6443), (13, 7443)].map(|(o, p)| voter_on_ttl(&store, o, p, ttl));
        let t0 = Instant::now();
        pass_at(&mut voters, t0).await;
        let first = conflict_event_names(&client).await;
        assert_eq!(first.len(), 1, "{first:?}");

        // The Event ages out of its storage TTL; the conflict persists.
        clock.advance(ttl + Duration::from_secs(1));
        for v in &voters {
            v.renew().await.unwrap();
        }
        store.wake_ttl_sweep();
        let deadline = Instant::now() + Duration::from_secs(10);
        while !conflict_event_names(&client).await.is_empty() {
            assert!(Instant::now() < deadline, "Event never expired");
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        // Not before the refresh interval (no per-pass write storm).
        pass_at(&mut voters, t0 + every - Duration::from_secs(1)).await;
        assert_eq!(conflict_event_names(&client).await, Vec::<String>::new());
        pass_at(&mut voters, t0 + every).await;
        assert_eq!(
            conflict_event_names(&client).await,
            first,
            "the persisting conflict's Event was not re-posted under the same name"
        );
        let ev = conflict_events(&client).await.remove(0);
        assert_eq!(ev.type_, "Warning");
        assert!(
            ev.message.contains("default/kubernetes-7443"),
            "{}",
            ev.message
        );

        // The conflict clears: the per-port slice becomes ours, and the
        // refresh stops (a deleted Event stays gone).
        let ctx = RequestContext::new(bootstrap_identity());
        let ns = || NamespaceScope::Namespaced("default".to_owned());
        let get = GetOptions::default();
        let blocker = client.get_typed::<EndpointSliceObj>(&ctx, ns(), "kubernetes-7443", &get);
        let blocker = blocker.await.unwrap().0.metadata;
        let opts = crate::bootstrap::observed_delete_preconditions(&blocker);
        let del = client.delete_typed::<EndpointSliceObj>(&ctx, ns(), "kubernetes-7443", &opts);
        del.await.unwrap();
        pass_at(&mut voters, t0 + every + Duration::from_secs(1)).await;
        let groups = slice_groups(&client).await;
        assert_eq!(groups[1], ("kubernetes-7443".to_owned(), 7443, ips(&[13])));
        let opts = rk_client_api::DeleteOptions::default();
        let del = client.delete_typed::<Kube<Event>>(&ctx, ns(), &first[0], &opts);
        del.await.unwrap();
        for k in 2..5 {
            pass_at(&mut voters, t0 + every * k).await;
        }
        assert_eq!(conflict_event_names(&client).await, Vec::<String>::new());
    }

    /// F-224: with `--event-ttl 0` Events never expire, so the conflict
    /// Event is posted once and never refreshed.
    #[tokio::test]
    async fn a_conflict_event_without_an_event_ttl_is_posted_once() {
        let (store, client, _clock) = cluster().await;
        create_lookalike_slice(&client, "kubernetes-7443", "admin-tool").await;
        let mut voters =
            [(11, 6443), (13, 7443)].map(|(o, p)| voter_on_ttl(&store, o, p, Duration::ZERO));
        let t0 = Instant::now();
        pass_at(&mut voters, t0).await;
        let first = conflict_event_names(&client).await;
        assert_eq!(first.len(), 1, "{first:?}");
        let ctx = RequestContext::new(bootstrap_identity());
        let ns = NamespaceScope::Namespaced("default".to_owned());
        let opts = rk_client_api::DeleteOptions::default();
        let del = client.delete_typed::<Kube<Event>>(&ctx, ns, &first[0], &opts);
        del.await.unwrap();
        pass_at(&mut voters, t0 + Duration::from_secs(10 * 24 * 3600)).await;
        assert_eq!(conflict_event_names(&client).await, Vec::<String>::new());
    }

    #[test]
    fn desired_backends_groups_every_voter_by_port_and_picks_the_common_port() {
        let g = |port, o: &[u8]| PortGroup {
            port,
            ips: o.iter().map(|&o| ip(o)).collect(),
        };
        let be = |groups, common_port| {
            Some(Backends {
                groups,
                common_port,
                vteps: Vec::new(),
                vtep_peers: Vec::new(),
            })
        };
        let l = |o, port| Lease {
            ip: ip(o),
            port,
            vtep: None,
        };
        assert_eq!(desired_backends(&[]), None);
        let dup = [l(3, 6443), l(1, 6443), l(3, 6443)];
        assert_eq!(desired_backends(&dup), be(vec![g(6443, &[1, 3])], 6443));
        // Every voter stays listed on its own port; the majority port is the
        // common one and a tie goes to the lowest port.
        let split = [l(3, 7443), l(1, 6443), l(2, 7443)];
        let want = vec![g(6443, &[1]), g(7443, &[2, 3])];
        assert_eq!(desired_backends(&split), be(want, 7443));
        let tie = desired_backends(&[l(3, 7443), l(1, 6443)]).unwrap();
        assert_eq!(tie, be(vec![g(6443, &[1]), g(7443, &[3])], 6443).unwrap());
        assert_eq!(tie.ips(), vec![ip(1), ip(3)]);
        assert!(tie.mixed_ports());
        assert_eq!(tie.to_string(), "6443:[192.0.2.1] 7443:[192.0.2.3]");
        // F-209: every listed voter's record is published, whatever its port.
        let r = VtepRecord { vni: 1, port: 8472 };
        let with = |o, port| Lease {
            vtep: Some(r),
            ..l(o, port)
        };
        let got = desired_backends(&[with(3, 7443), with(1, 6443), l(2, 7443)]).unwrap();
        assert_eq!(got.vteps, vec![(ip(1), r), (ip(3), r)]);
    }

    #[test]
    fn per_port_slice_names_round_trip_in_canonical_form_only() {
        use crate::bootstrap::kubernetes_port_slice_name as name;
        assert_eq!(name(7443), "kubernetes-7443");
        let port = crate::bootstrap::kubernetes_port_slice_port;
        assert_eq!(port("kubernetes-7443"), Some(7443));
        for bad in [
            "kubernetes",
            "kubernetes-",
            "kubernetes-07443",
            "kubernetes-x",
            "kubernetes-70000",
            "kube-1",
            "kubernetes-0",
        ] {
            assert_eq!(port(bad), None, "{bad}");
        }
        // The stale-slice `list` selector is exactly the owned slices' labels.
        let slice = crate::bootstrap::kubernetes_endpoint_slice_for(&[ip(1)], 6443).0;
        let want = slice.metadata.labels.unwrap();
        let sel: BTreeMap<String, String> = crate::bootstrap::KUBERNETES_OWNED_SLICES_SELECTOR
            .split(',')
            .map(|kv| kv.split_once('=').unwrap())
            .map(|(k, v)| (k.to_owned(), v.to_owned()))
            .collect();
        assert_eq!(sel, want);
    }

    #[test]
    fn lease_record_round_trips_and_rejects_foreign_keys() {
        let entry = |key: Bytes, value: Bytes| KvEntry {
            key,
            value,
            create_rev: Revision(1),
            mod_rev: Revision(1),
            version: 1,
        };
        let lease = |vtep| Lease {
            ip: ip(7),
            port: 6443,
            vtep,
        };
        let good = entry(lease_key(ip(7)), lease_value(ip(7), 6443, None));
        assert_eq!(parse_lease(&good), Some(lease(None)));
        let r = VtepRecord {
            vni: 4096,
            port: 8473,
        };
        let vtep = entry(lease_key(ip(7)), lease_value(ip(7), 6443, Some(r)));
        assert_eq!(parse_lease(&vtep), Some(lease(Some(r))));
        // An unreadable record is no record, never a guess.
        let junk = Bytes::from(
            String::from_utf8_lossy(&lease_value(ip(7), 6443, Some(r))).replace("4096:", "0:"),
        );
        assert_eq!(
            parse_lease(&entry(lease_key(ip(7)), junk)),
            Some(lease(None))
        );
        let bad_key = Bytes::from_static(b"/registry/masterleases/not-an-ip");
        let bad = entry(bad_key, lease_value(ip(7), 6443, None));
        assert_eq!(parse_lease(&bad), None);
        let bad_value = entry(lease_key(ip(7)), Bytes::from_static(b"{}"));
        assert_eq!(parse_lease(&bad_value), None);
    }

    #[tokio::test]
    async fn every_renewing_voter_is_published_and_unchanged_sets_are_not_rewritten() {
        let (store, client, _clock) = cluster().await;
        let mut voters = [11, 12, 13].map(|o| voter(&store, &client, o));
        for v in voters.iter_mut().rev() {
            renew_and_reconcile(v).await;
        }
        let (ep, rv) = published(&client).await;
        assert_eq!(ep, ips(&[11, 12, 13]));
        // Steady renewals of the same set never rewrite the objects.
        for v in &mut voters {
            renew_and_reconcile(v).await;
        }
        assert_eq!(published(&client).await.1, rv);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 3)]
    async fn voters_racing_on_the_same_change_all_converge_without_errors() {
        let (store, client, _clock) = cluster().await;
        let voters = [11, 12, 13].map(|o| voter(&store, &client, o));
        for v in &voters {
            v.renew().await.unwrap();
        }
        let mut tasks = tokio::task::JoinSet::new();
        for mut v in voters {
            tasks.spawn(async move { v.reconcile_once(Instant::now(), true).await });
        }
        while let Some(res) = tasks.join_next().await {
            assert_eq!(
                res.unwrap().unwrap().unwrap().ips(),
                vec![ip(11), ip(12), ip(13)]
            );
        }
        assert_eq!(ips_of(&client).await, ips(&[11, 12, 13]));
    }

    #[tokio::test]
    async fn a_voter_that_stops_renewing_is_dropped_after_the_ttl() {
        let (store, client, clock) = cluster().await;
        let [mut v1, mut v2, mut v3] = [11, 12, 13].map(|o| voter(&store, &client, o));
        for v in [&mut v1, &mut v2, &mut v3] {
            renew_and_reconcile(v).await;
        }
        // v3 dies; v1 and v2 keep renewing every interval. Inside v3's TTL it
        // stays listed.
        clock.advance(MASTER_LEASE_RENEW_INTERVAL);
        v1.renew().await.unwrap();
        renew_and_reconcile(&mut v2).await;
        assert_eq!(ips_of(&client).await, ips(&[11, 12, 13]));

        // Past v3's TTL the leader-driven sweep deletes its record only.
        clock.advance(MASTER_LEASE_TTL - MASTER_LEASE_RENEW_INTERVAL + Duration::from_secs(1));
        store.wake_ttl_sweep();
        let deadline = Instant::now() + Duration::from_secs(10);
        while has_lease(&store, 13).await {
            assert!(Instant::now() < deadline, "lease never expired");
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        assert!(has_lease(&store, 11).await && has_lease(&store, 12).await);
        let set = v2.reconcile_once(Instant::now(), false).await.unwrap();
        assert_eq!(set.unwrap().ips(), vec![ip(11), ip(12)]);
        assert_eq!(ips_of(&client).await, ips(&[11, 12]));
    }

    #[tokio::test]
    async fn the_set_follows_a_voter_stopping_rejoining_and_a_new_voter() {
        let (store, client, _clock) = cluster().await;
        let [mut v1, mut v2, mut v3] = [11, 12, 13].map(|o| voter(&store, &client, o));
        for v in [&mut v1, &mut v2, &mut v3] {
            renew_and_reconcile(v).await;
        }
        v3.remove().await.unwrap();
        assert_eq!(ips_of(&client).await, ips(&[11, 12]));
        // v3 restarts: its first renewal + pass publishes it again.
        let mut v3 = voter(&store, &client, 13);
        renew_and_reconcile(&mut v3).await;
        assert_eq!(ips_of(&client).await, ips(&[11, 12, 13]));
        // A fourth voter joins; every voter converges on the same set.
        let mut v4 = voter(&store, &client, 14);
        renew_and_reconcile(&mut v4).await;
        assert_eq!(ips_of(&client).await, ips(&[11, 12, 13, 14]));
        let set = v1.reconcile_once(Instant::now(), false).await.unwrap();
        assert_eq!(set.unwrap().ips(), vec![ip(11), ip(12), ip(13), ip(14)]);
    }

    #[tokio::test]
    async fn clean_shutdown_removes_the_voter_at_once_but_never_empties_the_set() {
        let (store, client, _clock) = cluster().await;
        let [mut v1, mut v2] = [11, 12].map(|o| voter(&store, &client, o));
        renew_and_reconcile(&mut v1).await;
        renew_and_reconcile(&mut v2).await;
        assert_eq!(ips_of(&client).await, ips(&[11, 12]));

        v2.remove().await.unwrap();
        assert!(!has_lease(&store, 12).await);
        assert_eq!(ips_of(&client).await, ips(&[11]));
        // The last voter leaving keeps itself listed rather than erase routing.
        assert_eq!(v1.remove().await.unwrap(), None);
        assert_eq!(ips_of(&client).await, ips(&[11]));
    }

    #[tokio::test]
    async fn a_new_controller_manager_term_does_not_shrink_the_set_to_itself() {
        let (store, client, _clock) = cluster().await;
        for mut v in [11, 12, 13].map(|o| voter(&store, &client, o)) {
            renew_and_reconcile(&mut v).await;
        }
        // v2 takes the kube-controller-manager Lease: its term re-points the
        // Service at its listener port and touches nothing else.
        let cfg = voter_config(12);
        Box::pin(reconcile_kubernetes_service(&client, &cfg, 7443))
            .await
            .unwrap();
        let ctx = RequestContext::new(bootstrap_identity());
        let ns = NamespaceScope::Namespaced("default".to_owned());
        let get = GetOptions::default();
        let svc = client.get_typed::<ServiceObj>(&ctx, ns, "kubernetes", &get);
        let port = svc.await.unwrap().0.spec.ports[0].target_port.clone();
        assert_eq!(port, rk_api_meta::IntOrString::from_int(7443));
        assert_eq!(ips_of(&client).await, ips(&[11, 12, 13]));

        // A restarting HA voter's bootstrap only creates absent backends ...
        Box::pin(publish_boot_endpoints(
            &client,
            &ctx,
            true,
            Some(ip(13)),
            6443,
        ))
        .await
        .unwrap();
        assert_eq!(ips_of(&client).await, ips(&[11, 12, 13]));
        // ... while single-node keeps exactly its own address, as always.
        Box::pin(publish_boot_endpoints(
            &client,
            &ctx,
            false,
            Some(ip(13)),
            6443,
        ))
        .await
        .unwrap();
        assert_eq!(ips_of(&client).await, ips(&[13]));
    }

    #[tokio::test]
    async fn a_record_the_store_never_expires_is_dropped_and_collected() {
        let (store, client, _clock) = cluster().await;
        let mut v1 = voter(&store, &client, 11);
        // A lease-less record (no storage TTL) of a long-gone apiserver.
        let ghost = TxnRequest::put(lease_key(ip(99)), lease_value(ip(99), 6443, None));
        store.txn(ghost).await.unwrap();
        let t0 = Instant::now();
        v1.renew().await.unwrap();
        let first = v1.reconcile_once(t0, true).await.unwrap().unwrap();
        assert_eq!(first.ips(), vec![ip(11), ip(99)]);

        // v1 renews every interval; the ghost's mod_rev never moves.
        let later = t0 + MASTER_LEASE_TTL + STALE_GRACE + Duration::from_secs(1);
        v1.renew().await.unwrap();
        let set = v1.reconcile_once(later, true).await.unwrap().unwrap();
        assert_eq!(set.ips(), vec![ip(11)]);
        assert!(!has_lease(&store, 99).await);
        assert_eq!(ips_of(&client).await, ips(&[11]));
    }

    /// The published `Endpoints` VTEP annotation (`None`: absent).
    async fn vteps_of(client: &Client) -> Option<String> {
        let ctx = RequestContext::new(bootstrap_identity());
        let ns = NamespaceScope::Namespaced("default".to_owned());
        let get = GetOptions::default();
        let ep = client.get_typed::<EndpointsObj>(&ctx, ns, "kubernetes", &get);
        let ep = ep.await.unwrap();
        let a = ep.0.metadata.annotations.unwrap_or_default();
        a.get(crate::pod_overlay::ANNOTATION_VXLAN_VTEPS).cloned()
    }

    #[tokio::test]
    async fn vtep_records_follow_the_advert_and_leave_with_the_lease() {
        let (store, client, clock) = cluster().await;
        let r = VtepRecord { vni: 1, port: 8472 };
        let a1 = VtepAdvert::new();
        let mut v1 = voter(&store, &client, 11).with_advert(Some(a1.clone()));
        let mut v2 = voter(&store, &client, 12);
        renew_and_reconcile(&mut v1).await;
        renew_and_reconcile(&mut v2).await;
        // Nothing wanted yet: no record, and that (first) state is published.
        assert_eq!(vteps_of(&client).await, None);
        assert_eq!(a1.published(), Some(None));
        // Wanted: published for v1 only, and kept by v2's passes.
        a1.set(Some(r));
        renew_and_reconcile(&mut v1).await;
        let one = Some("192.0.2.11=1:8472".to_owned());
        assert_eq!(vteps_of(&client).await, one);
        assert_eq!(a1.published(), Some(Some(r)));
        renew_and_reconcile(&mut v2).await;
        assert_eq!(vteps_of(&client).await, one);
        // Withdrawn: gone with v1's next renewal.
        a1.set(None);
        renew_and_reconcile(&mut v1).await;
        assert_eq!(vteps_of(&client).await, None);
        assert_eq!(a1.published(), Some(None));
        // Re-advertised, then v1 dies: its record leaves with its lease.
        a1.set(Some(r));
        renew_and_reconcile(&mut v1).await;
        assert_eq!(vteps_of(&client).await, one);
        clock.advance(MASTER_LEASE_RENEW_INTERVAL);
        v2.renew().await.unwrap();
        clock.advance(MASTER_LEASE_TTL - MASTER_LEASE_RENEW_INTERVAL + Duration::from_secs(1));
        store.wake_ttl_sweep();
        let deadline = Instant::now() + Duration::from_secs(10);
        while has_lease(&store, 11).await {
            assert!(Instant::now() < deadline, "lease never expired");
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        let set = v2.reconcile_once(Instant::now(), false).await.unwrap();
        assert_eq!(set.unwrap().ips(), vec![ip(12)]);
        assert_eq!(vteps_of(&client).await, None);
    }

    async fn peers_of(client: &Client) -> Option<String> {
        let ctx = RequestContext::new(bootstrap_identity());
        let ns = NamespaceScope::Namespaced("default".to_owned());
        let get = GetOptions::default();
        let ep = client.get_typed::<EndpointsObj>(&ctx, ns, "kubernetes", &get);
        let ep = ep.await.unwrap();
        let a = ep.0.metadata.annotations.unwrap_or_default();
        a.get(crate::pod_overlay::ANNOTATION_VXLAN_VTEP_PEERS)
            .cloned()
    }

    async fn peers_rev(store: &RaftStore, last_octet: u8) -> Option<Revision> {
        let got = store.get(&peers_key(ip(last_octet)), None).await.unwrap();
        got.0.map(|e| e.mod_rev)
    }

    /// F-248: a voter's routed peers live in their own key, written only on
    /// change, and are published with its record; a voter publishing an
    /// empty list is listed (pending for every worker), an older voter
    /// (record, no key) is not (trusted on its record alone).
    #[tokio::test]
    async fn routed_peers_live_in_their_own_key_and_follow_the_record() {
        let (store, client, _clock) = cluster().await;
        let r = VtepRecord { vni: 1, port: 8472 };
        let a1 = VtepAdvert::new();
        let mut v1 = voter(&store, &client, 11).with_advert(Some(a1.clone()));
        let older = TxnRequest::put(lease_key(ip(13)), lease_value(ip(13), 6443, Some(r)));
        store.txn(older).await.unwrap();
        a1.set(Some(r));
        renew_and_reconcile(&mut v1).await;
        assert_eq!(
            vteps_of(&client).await.as_deref(),
            Some("192.0.2.11=1:8472,192.0.2.13=1:8472")
        );
        assert_eq!(peers_of(&client).await.as_deref(), Some("192.0.2.11="));
        a1.set_peers(vec![ip(21), ip(20)]);
        renew_and_reconcile(&mut v1).await;
        let both = Some("192.0.2.11=192.0.2.20+192.0.2.21");
        assert_eq!(peers_of(&client).await.as_deref(), both);
        // A plain renewal never rewrites the key.
        let rev = peers_rev(&store, 11).await;
        assert!(rev.is_some());
        renew_and_reconcile(&mut v1).await;
        assert_eq!(peers_rev(&store, 11).await, rev);
        assert_eq!(peers_of(&client).await.as_deref(), both);
        // Record withdrawn: its list goes with it (the older voter has none).
        a1.set(None);
        renew_and_reconcile(&mut v1).await;
        assert_eq!(peers_of(&client).await, None);
        // Removed with the lease.
        a1.set(Some(r));
        renew_and_reconcile(&mut v1).await;
        assert_eq!(peers_of(&client).await.as_deref(), both);
        v1.remove().await.unwrap();
        assert_eq!(peers_rev(&store, 11).await, None);
    }

    /// F-248 x F-258 (RC8-02): lists above the cap are never dropped as a
    /// whole (no annotation read as record-only trust): the voter whose
    /// list does not fit is published as overflowed, the others in full.
    #[test]
    fn routed_peer_lists_above_the_cap_mark_the_overflowed_voter() {
        let v = |n: u32| Ipv4Addr::from(0x0a00_0000 + n);
        let small = [(ip(11), vec![v(1), v(2)])];
        assert_eq!(
            capped_vtep_peers(&small),
            ("192.0.2.11=10.0.0.1+10.0.0.2".to_owned(), 0)
        );
        let many: Vec<Ipv4Addr> = (0..20_000).map(v).collect();
        let big = [(ip(12), many), (ip(11), vec![v(1)])];
        let (value, overflowed) = capped_vtep_peers(&big);
        assert_eq!(
            (value.as_str(), overflowed),
            ("192.0.2.11=10.0.0.1,192.0.2.12=*", 1)
        );
        assert!(value.len() <= MAX_VTEP_PEERS_BYTES);
    }

    #[tokio::test]
    async fn a_single_server_publishes_its_own_record_and_withdraws_it() {
        let (_store, client, _clock) = cluster().await;
        let advert = VtepAdvert::new();
        let ctl = rk_informer::ShutdownController::new();
        let sig = ctl.signal();
        let task = tokio::spawn(run_single_vtep_publisher(
            client.clone(),
            ip(11),
            6443,
            advert.clone(),
            sig,
        ));
        let wait_for = |want: Option<Option<VtepRecord>>| {
            let advert = advert.clone();
            async move {
                let deadline = Instant::now() + Duration::from_secs(10);
                while advert.published() != want {
                    assert!(Instant::now() < deadline, "never published {want:?}");
                    tokio::time::sleep(Duration::from_millis(5)).await;
                }
            }
        };
        wait_for(Some(None)).await;
        assert_eq!(vteps_of(&client).await, None);
        let r = VtepRecord { vni: 1, port: 8472 };
        advert.set(Some(r));
        wait_for(Some(Some(r))).await;
        assert_eq!(
            vteps_of(&client).await.as_deref(),
            Some("192.0.2.11=1:8472")
        );
        assert_eq!(ips_of(&client).await, ips(&[11]));
        advert.set(None);
        wait_for(Some(None)).await;
        assert_eq!(vteps_of(&client).await, None);
        ctl.shutdown();
        task.await.unwrap();
    }

    /// F-233: a loopback whose core Event creates fail while `fail` is
    /// positive (each failure decrements it); `attempts` counts them all.
    #[derive(Clone)]
    struct FailEvents {
        inner: Client,
        fail: Arc<AtomicU64>,
        attempts: Arc<AtomicU64>,
    }

    mod fail_events_client {
        use std::future::Future;

        use rk_client_api::{
            ClientError, CollectionRef, ContentFormat, CreateOptions, DeleteCollectionOptions,
            DeleteCollectionResult, DeleteOptions, DeleteResult, EncodedBody, GetOptions,
            ListOptions, ListResult, NamespaceScope, ObjectRef, PatchBody, PatchOptions, RawObject,
            RequestContext, ResourceObject, RkClient, Subresource, UpdateOptions, WatchOptions,
        };

        use super::{FailEvents, Ordering};

        impl RkClient for FailEvents {
            type Watch = <super::Client as RkClient>::Watch;
            type TypedWatch<T: ResourceObject> = <super::Client as RkClient>::TypedWatch<T>;

            fn preferred_format(&self) -> ContentFormat {
                self.inner.preferred_format()
            }

            fn get(
                &self,
                ctx: &RequestContext,
                target: &ObjectRef,
                opts: &GetOptions,
            ) -> impl Future<Output = Result<RawObject, ClientError>> + Send {
                self.inner.get(ctx, target, opts)
            }

            fn list(
                &self,
                ctx: &RequestContext,
                collection: &CollectionRef,
                opts: &ListOptions,
            ) -> impl Future<Output = Result<ListResult<RawObject>, ClientError>> + Send
            {
                self.inner.list(ctx, collection, opts)
            }

            fn create(
                &self,
                ctx: &RequestContext,
                collection: &CollectionRef,
                body: EncodedBody,
                opts: &CreateOptions,
            ) -> impl Future<Output = Result<RawObject, ClientError>> + Send {
                let event = collection.gvr.group.is_empty() && collection.gvr.resource == "events";
                let fail = event && {
                    self.attempts.fetch_add(1, Ordering::SeqCst);
                    // Single-threaded test: load then decrement.
                    let left = self.fail.load(Ordering::SeqCst);
                    if left > 0 {
                        self.fail.store(left - 1, Ordering::SeqCst);
                    }
                    left > 0
                };
                let inner = self.inner.create(ctx, collection, body, opts);
                async move {
                    if fail {
                        return Err(ClientError::transport("injected Event create failure"));
                    }
                    inner.await
                }
            }

            fn update(
                &self,
                ctx: &RequestContext,
                target: &ObjectRef,
                body: EncodedBody,
                opts: &UpdateOptions,
            ) -> impl Future<Output = Result<RawObject, ClientError>> + Send {
                self.inner.update(ctx, target, body, opts)
            }

            fn patch(
                &self,
                ctx: &RequestContext,
                target: &ObjectRef,
                patch: PatchBody,
                opts: &PatchOptions,
            ) -> impl Future<Output = Result<RawObject, ClientError>> + Send {
                self.inner.patch(ctx, target, patch, opts)
            }

            fn delete(
                &self,
                ctx: &RequestContext,
                target: &ObjectRef,
                opts: &DeleteOptions,
            ) -> impl Future<Output = Result<DeleteResult<RawObject>, ClientError>> + Send
            {
                self.inner.delete(ctx, target, opts)
            }

            fn delete_collection(
                &self,
                ctx: &RequestContext,
                collection: &CollectionRef,
                opts: &DeleteCollectionOptions,
            ) -> impl Future<Output = Result<DeleteCollectionResult, ClientError>> + Send
            {
                self.inner.delete_collection(ctx, collection, opts)
            }

            fn watch(
                &self,
                ctx: &RequestContext,
                collection: &CollectionRef,
                opts: &WatchOptions,
            ) -> impl Future<Output = Result<Self::Watch, ClientError>> + Send {
                self.inner.watch(ctx, collection, opts)
            }

            fn get_subresource(
                &self,
                ctx: &RequestContext,
                target: &ObjectRef,
                subresource: &Subresource,
                opts: &GetOptions,
            ) -> impl Future<Output = Result<RawObject, ClientError>> + Send {
                self.inner.get_subresource(ctx, target, subresource, opts)
            }

            fn update_subresource(
                &self,
                ctx: &RequestContext,
                target: &ObjectRef,
                subresource: &Subresource,
                body: EncodedBody,
                opts: &UpdateOptions,
            ) -> impl Future<Output = Result<RawObject, ClientError>> + Send {
                self.inner
                    .update_subresource(ctx, target, subresource, body, opts)
            }

            fn patch_subresource(
                &self,
                ctx: &RequestContext,
                target: &ObjectRef,
                subresource: &Subresource,
                patch: PatchBody,
                opts: &PatchOptions,
            ) -> impl Future<Output = Result<RawObject, ClientError>> + Send {
                self.inner
                    .patch_subresource(ctx, target, subresource, patch, opts)
            }

            fn create_subresource(
                &self,
                ctx: &RequestContext,
                target: &ObjectRef,
                subresource: &Subresource,
                body: EncodedBody,
                opts: &CreateOptions,
            ) -> impl Future<Output = Result<RawObject, ClientError>> + Send {
                self.inner
                    .create_subresource(ctx, target, subresource, body, opts)
            }

            fn watch_typed<T: ResourceObject>(
                &self,
                ctx: &RequestContext,
                namespace: NamespaceScope,
                opts: &WatchOptions,
            ) -> impl Future<Output = Result<Self::TypedWatch<T>, ClientError>> + Send {
                self.inner.watch_typed(ctx, namespace, opts)
            }
        }
    }

    /// F-233: a failed `EndpointSliceConflict` Event create is not
    /// remembered as reported: the next pass retries and posts it, once.
    #[tokio::test]
    async fn a_failed_conflict_event_is_retried_on_the_next_pass() {
        let (store, client, _clock) = cluster().await;
        create_lookalike_slice(&client, "kubernetes-7443", "admin-tool").await;
        // Two voters on the common port renew only (they never report).
        for o in [11, 12] {
            voter(&store, &client, o).renew().await.unwrap();
        }
        let failing = FailEvents {
            inner: client.clone(),
            fail: Arc::new(AtomicU64::new(1)),
            attempts: Arc::new(AtomicU64::new(0)),
        };
        let mut v = ApiserverLeaseReconciler::new(store.clone(), failing.clone(), ip(13), 7443);
        renew_and_reconcile(&mut v).await;
        assert_eq!(
            failing.attempts.load(Ordering::SeqCst),
            1,
            "Event attempted"
        );
        assert_eq!(failing.fail.load(Ordering::SeqCst), 0, "and failed");
        assert!(conflict_events(&client).await.is_empty());

        renew_and_reconcile(&mut v).await;
        let events = conflict_events(&client).await;
        assert_eq!(
            events.len(),
            1,
            "the failed Event must be retried on the next pass: {events:?}"
        );
        assert!(events[0].message.contains("default/kubernetes-7443"));
        assert_eq!(failing.attempts.load(Ordering::SeqCst), 2);

        // Delivered now: deduplicated from here on.
        renew_and_reconcile(&mut v).await;
        assert_eq!(failing.attempts.load(Ordering::SeqCst), 2, "reported once");
        assert_eq!(conflict_events(&client).await.len(), 1);
    }

    /// An administrator takes over `default/kubernetes` itself.
    async fn make_main_slice_foreign(client: &Client) -> String {
        let ctx = RequestContext::new(bootstrap_identity());
        let ns = || NamespaceScope::Namespaced("default".to_owned());
        let get = GetOptions::default();
        let mut slice = client
            .get_typed::<EndpointSliceObj>(&ctx, ns(), "kubernetes", &get)
            .await
            .unwrap();
        slice
            .0
            .metadata
            .labels
            .get_or_insert_with(Default::default)
            .insert(
                "endpointslice.kubernetes.io/managed-by".to_owned(),
                "admin-tool".to_owned(),
            );
        let opts = rk_client_api::UpdateOptions::default();
        let slice = client.update_typed(&ctx, &slice, &opts).await.unwrap();
        slice.0.metadata.uid
    }

    /// The single `EndpointSliceConflict` Event naming `default/kubernetes`
    /// (the main slice, uid `uid`) and the port.
    async fn assert_one_main_slice_event(client: &Client, uid: &str, port: u16) {
        let events = conflict_events(client).await;
        assert_eq!(
            events.len(),
            1,
            "a foreign default/kubernetes must be reported once: {events:?}"
        );
        let ev = &events[0];
        assert_eq!(ev.type_, "Warning");
        assert_eq!(ev.involved_object.name, "kubernetes");
        let m = &ev.message;
        assert!(m.contains("EndpointSlice default/kubernetes (uid "), "{m}");
        assert!(m.contains(uid), "{m}");
        assert!(m.contains("admin-tool"), "{m}");
        assert!(m.contains(&format!("port {port}")), "{m}");
    }

    /// F-234 (HA): a foreign-managed `default/kubernetes` is kept untouched
    /// and reported as ONE Warning Event across voters and passes, like a
    /// per-port slice.
    #[tokio::test]
    async fn a_foreign_main_slice_is_kept_and_reported_once_by_ha_voters() {
        let (store, client, _clock) = cluster().await;
        let uid = make_main_slice_foreign(&client).await;
        let before = slice_groups(&client).await;
        let mut voters = [11, 12].map(|o| voter_on(&store, o, 6443));
        for _pass in 0..2 {
            for v in &mut voters {
                renew_and_reconcile(v).await;
            }
        }
        assert_eq!(
            slice_groups(&client).await,
            before,
            "foreign slice overwritten"
        );
        assert_eq!(endpoint_groups(&client).await, [(6443, ips(&[11, 12]))]);
        assert_one_main_slice_event(&client, &uid, 6443).await;
    }

    /// F-234 (single node): the start (production internal bootstrap chain,
    /// gate up) keeps a foreign-managed `default/kubernetes` and reports it
    /// as ONE Warning Event, also across restarts.
    #[tokio::test]
    async fn a_foreign_main_slice_is_kept_and_reported_by_a_single_node_start() {
        let (store, client, _clock) = cluster().await;
        let uid = make_main_slice_foreign(&client).await;
        let before = slice_groups(&client).await;
        let set = crate::authz::build_authorizer_with(
            store.clone(),
            "single".to_owned(),
            Arc::new(core::sync::atomic::AtomicBool::new(false)),
            Arc::new(core::sync::atomic::AtomicBool::new(false)),
            false,
        )
        .unwrap();
        let pipeline = ApiPipeline::new(store.clone()).with_authorizer(set.internal_bootstrap);
        let boot = LoopbackClient::new(Arc::new(pipeline));
        let ctx = RequestContext::new(bootstrap_identity());
        for _start in 0..2 {
            let _active = set.bootstrap_gate.activate();
            let outcome = Box::pin(publish_boot_endpoints(
                &boot,
                &ctx,
                false,
                Some(ip(11)),
                6443,
            ))
            .await
            .unwrap();
            assert_eq!(outcome.slice, KubernetesSliceOutcome::ForeignManaged);
        }
        assert_eq!(
            slice_groups(&client).await,
            before,
            "foreign slice overwritten"
        );
        assert_one_main_slice_event(&client, &uid, 6443).await;
    }

    /// F-233 x F-224: a due refresh whose Event create fails keeps its last
    /// delivered post, so it is retried on the very next pass (not a whole
    /// refresh interval later).
    #[tokio::test]
    async fn a_failed_conflict_event_refresh_is_retried_on_the_next_pass() {
        let (store, client, _clock) = cluster().await;
        create_lookalike_slice(&client, "kubernetes-7443", "admin-tool").await;
        // Voters 11/12 hold the common port and renew every pass (else
        // their unchanged leases expire and 7443 becomes the common port).
        let common = [11, 12].map(|o| voter(&store, &client, o));
        let ttl = Duration::from_secs(120);
        let every = conflict_event_refresh_interval(ttl).unwrap();
        let failing = FailEvents {
            inner: client.clone(),
            fail: Arc::new(AtomicU64::new(0)),
            attempts: Arc::new(AtomicU64::new(0)),
        };
        let mut v = ApiserverLeaseReconciler::new(store.clone(), failing.clone(), ip(13), 7443)
            .with_event_ttl(ttl);
        let t0 = Instant::now();
        for c in &common {
            c.renew().await.unwrap();
        }
        v.renew().await.unwrap();
        v.reconcile_once(t0, true).await.unwrap();
        let first = conflict_event_names(&client).await;
        assert_eq!(first.len(), 1, "{first:?}");

        // The Event is gone (expired) while the conflict persists, and the
        // due refresh fails.
        let ctx = RequestContext::new(bootstrap_identity());
        let ns = NamespaceScope::Namespaced("default".to_owned());
        let opts = rk_client_api::DeleteOptions::default();
        let del = client.delete_typed::<Kube<Event>>(&ctx, ns, &first[0], &opts);
        del.await.unwrap();
        failing.fail.store(1, Ordering::SeqCst);
        for c in &common {
            c.renew().await.unwrap();
        }
        v.renew().await.unwrap();
        v.reconcile_once(t0 + every, true).await.unwrap();
        assert_eq!(
            failing.attempts.load(Ordering::SeqCst),
            2,
            "refresh attempted"
        );
        assert_eq!(failing.fail.load(Ordering::SeqCst), 0, "and failed");
        assert_eq!(conflict_event_names(&client).await, Vec::<String>::new());

        for c in &common {
            c.renew().await.unwrap();
        }
        v.renew().await.unwrap();
        v.reconcile_once(t0 + every + Duration::from_secs(1), true)
            .await
            .unwrap();
        assert_eq!(
            conflict_event_names(&client).await,
            first,
            "a failed refresh must be retried on the next pass"
        );
    }

    #[tokio::test]
    async fn reconcile_once_unforced_skips_republish_when_unchanged() {
        let (store, client, _clock) = cluster().await;
        let mut v = voter(&store, &client, 11);
        let t0 = Instant::now();
        v.renew().await.unwrap();
        v.reconcile_once(t0, false).await.unwrap();
        assert_eq!(ips_of(&client).await, ips(&[11]));

        // Simulate out-of-band deletion of `Endpoints/default/kubernetes`.
        let ctx = RequestContext::new(bootstrap_identity());
        let ns = NamespaceScope::Namespaced("default".to_owned());
        client
            .delete_typed::<Kube<rk_api_core::Endpoints>>(
                &ctx,
                ns.clone(),
                "kubernetes",
                &rk_client_api::DeleteOptions::default(),
            )
            .await
            .unwrap();

        // Unforced reconcile on an unchanged lease set skips publish (no GET/PUT/LIST).
        v.renew().await.unwrap();
        v.reconcile_once(t0 + MASTER_LEASE_RENEW_INTERVAL, false)
            .await
            .unwrap();
        assert!(
            client
                .get_typed::<Kube<rk_api_core::Endpoints>>(
                    &ctx,
                    ns,
                    "kubernetes",
                    &rk_client_api::GetOptions::default(),
                )
                .await
                .unwrap_err()
                .is_not_found()
        );

        // Forced periodic drift-repair reconcile heals it (keeping the lease
        // within its TTL via a fresh renewal before advancing to `t0 + 60s`).
        v.renew().await.unwrap();
        v.reconcile_once(t0 + MASTER_LEASE_FULL_RECONCILE_INTERVAL, true)
            .await
            .unwrap();
        assert_eq!(ips_of(&client).await, ips(&[11]));
        assert!(MASTER_LEASE_FULL_RECONCILE_INTERVAL > MASTER_LEASE_RENEW_INTERVAL);
    }

    /// F-252: the standalone per-port slice clean-up retry.
    mod port_slice_cleanup;
    mod repair_tests;
}
