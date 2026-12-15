//! F-223: DaemonSets that keep a legacy pod-CIDR holder from emptying.
//!
//! The re-registration steps ([`crate::node_ipam::legacy_pod_cidr_steps`])
//! taint the holder `rustkube.io/pod-cidr-migration=:NoSchedule` so
//! DaemonSets stop re-creating their pods there, evict what is left, and
//! wait for zero pods. A DaemonSet whose pod template tolerates that taint
//! (typically a toleration with `operator: Exists` and no key, as CNI,
//! kube-proxy and node agents carry) ignores it: an evicted pod comes back
//! at once and the wait never ends.
//!
//! The guidance for such a DaemonSet is an explicit, opt-in operator edit
//! that RustKube never makes itself: a `kubernetes.io/hostname NotIn
//! [<holder>]` requirement added to EVERY existing
//! `requiredDuringSchedulingIgnoredDuringExecution` term (the terms are
//! ORed, so one term without it would still select the node; nothing
//! existing is replaced), as an exact RFC 6902 patch with its exact undo
//! patch for after the node is back ([`exclusion_patches`]). Once the
//! template no longer selects the node, the DaemonSet controller removes
//! its pod there itself (as it does for any node it stops selecting, and as
//! upstream `NodeShouldRunDaemonPod` does), so no pod is force-deleted and
//! no PodDisruptionBudget check is skipped by these steps.
//!
//! Only pods with `hostNetwork: true` may be left out of the zero-pods
//! count, and only when the operator names their DaemonSet: the kubelet
//! makes no CNI `ADD` for a hostNetwork pod (`rk-kubelet` `pod_worker`
//! skips `ensure_network`), so rk-cni's host-local IPAM never reserves an
//! address for one.
//!
//! [`scan_tolerating_daemonsets`] lists, read-only, the tolerating
//! DaemonSets with a pod on the holder; the rendered text stays
//! deterministic (sorted by namespace/name) and bounded
//! ([`MAX_NAMED_DAEMONSETS`] names with their patches, then "and K more").
//!
//! F-223b: the exclusion needs the holder's real `kubernetes.io/hostname`
//! label value; a `NotIn` on any other value leaves the node selected (a
//! silent no-op). When the Node get fails nothing is guessed: a WARN names
//! the holder and the error class, the DaemonSets are reported
//! [`DaemonSetScan::Unverified`] (named, not classified for step (4)) and
//! their patches carry [`HOSTNAME_PLACEHOLDER`] for the operator to fill in
//! from `kubectl get node <holder> -L kubernetes.io/hostname`.
//!
//! F-223c: a Node that exists but has no (or an empty)
//! `kubernetes.io/hostname` label is the same case with its own
//! [`UnverifiedReason`]: a `NotIn` requirement matches a node without the
//! label, so no value (the holder name least of all) excludes it. Nothing
//! is guessed: a WARN names the holder and the reason, the DaemonSets are
//! unverified and unclassified, and the steps tell the operator to label
//! the node first (a value on no other node) or edit the affinity by hand.
//!
//! F-249: a required term with neither `matchExpressions` nor
//! `matchFields`, like a required selector with no terms, matches no node
//! (upstream `nodeaffinity`), so it is left as it is: an exclusion added to
//! it would turn it into an ORed branch selecting nearly every other node.
//! And no patch is printed unless proven ([`prove_exclusion`]): applied by
//! the API server's own JSON-patch engine to the DaemonSet as read, it must
//! leave the DaemonSet controller's placement (`node_should_run`) unchanged
//! on every listed Node but the holder, which it must no longer select.
//! Otherwise ([`Projection::Unproven`]) the text says why and asks for a
//! hand edit instead.

use core::fmt::Write as _;
use std::collections::BTreeMap;

use rk_api_apps::DaemonSet;
use rk_api_core::{Affinity, Node, NodeSelectorRequirement, Pod, Taint, Toleration};
use rk_client_api::{
    ContentFormat, EncodedBody, GetOptions, ListOptions, NamespaceScope, RequestContext,
    ResourceObject, RkClient,
};
use rk_controller_manager::Kube;
use rk_controller_manager::util::controller_ref;
use rk_controller_manager::workloads::common::tolerates_taint;
use rk_controller_manager::workloads::daemonset::node_should_run;
use rk_kubelet::api::NodeObj;
use serde_json::{Value, json};

/// Key of the `NoSchedule` taint step (3) puts on the holder.
pub const MIGRATION_TAINT_KEY: &str = "rustkube.io/pod-cidr-migration";
/// At most this many DaemonSets are named (with their patches); the rest
/// are counted ("and K more").
pub const MAX_NAMED_DAEMONSETS: usize = 5;
/// Node label the exclusion matches (upstream well-known label).
pub const HOSTNAME_LABEL: &str = "kubernetes.io/hostname";
/// F-223b: stands for the holder's unread hostname label value in the
/// patches of a [`DaemonSetScan::Unverified`] scan.
pub const HOSTNAME_PLACEHOLDER: &str = "<hostname-label-value>";
const AFFINITY: &str = "/spec/template/spec/affinity";
const REQUIRED: &str =
    "/spec/template/spec/affinity/nodeAffinity/requiredDuringSchedulingIgnoredDuringExecution";
const PAGE_LIMIT: i64 = 500;
const MAX_PAGES: usize = 20;
/// Lists every DaemonSet with the columns that show a tolerate-all toleration.
pub const LIST_DAEMONSETS_CMD: &str = "kubectl get daemonsets -A -o \
    custom-columns=NS:.metadata.namespace,NAME:.metadata.name,\
    HOSTNETWORK:.spec.template.spec.hostNetwork,TOLERATIONS:.spec.template.spec.tolerations";

/// The exact opt-in edit for one DaemonSet and its exact undo.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Exclusion {
    /// RFC 6902 patch adding the exclusion (`None`: every required term
    /// already excludes the node).
    pub patch: Option<String>,
    /// RFC 6902 patch removing exactly what `patch` adds (guarded by
    /// `test` ops, so a changed DaemonSet refuses it instead of losing an
    /// unrelated requirement).
    pub undo: String,
}

/// A DaemonSet with a pod on the holder whose template tolerates the
/// migration taint.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ToleratingDaemonSet {
    /// Namespace.
    pub namespace: String,
    /// Name.
    pub name: String,
    /// `spec.template.spec.hostNetwork`: its pods hold no pod-CIDR address.
    pub host_network: bool,
    /// The opt-in nodeAffinity exclusion of the holder.
    pub exclusion: Exclusion,
    /// F-249: whether `exclusion.patch` was proven against the listed
    /// Nodes ([`prove_exclusions`]); an unproven patch is not printed.
    pub projection: Projection,
}

/// F-249: whether an [`Exclusion`] patch was proven to deselect exactly
/// the holder ([`prove_exclusion`]).
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum Projection {
    /// Proven over every listed Node.
    Proven,
    /// Not proven (why); the patch is not printed.
    Unproven(String),
}

/// What [`scan_tolerating_daemonsets`] found.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum DaemonSetScan {
    /// Listed: the tolerating DaemonSets, sorted by namespace/name.
    Listed(Vec<ToleratingDaemonSet>),
    /// F-223b: listed (sorted, non-empty), but the holder's hostname label
    /// is unknown ([`UnverifiedReason`]): each exclusion carries
    /// [`HOSTNAME_PLACEHOLDER`] and step (4) does not classify them.
    Unverified {
        /// The tolerating DaemonSets.
        found: Vec<ToleratingDaemonSet>,
        /// Why the label is unknown.
        reason: UnverifiedReason,
    },
    /// The lists failed (the text keeps only the listing command).
    Failed(String),
}

/// Why a [`DaemonSetScan::Unverified`] scan has no hostname label value.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum UnverifiedReason {
    /// F-223b: the Node get failed; its error class ([`error_class`]: no
    /// message text).
    NodeLookupFailed(String),
    /// F-223c: the Node has no (or an empty) `kubernetes.io/hostname`
    /// label; a `NotIn` matches a node without the label.
    NoHostnameLabel,
}

impl UnverifiedReason {
    /// The reason for logs and step (4), without the error class.
    #[must_use]
    pub const fn summary(&self) -> &'static str {
        match self {
            Self::NodeLookupFailed(_) => "node lookup failed",
            Self::NoHostnameLabel => "node has no kubernetes.io/hostname label",
        }
    }
}

/// F-223b: a client error's class for logs and steps: its kind and, for an
/// API status, the HTTP code (never the message, which may echo request
/// data).
#[must_use]
pub fn error_class(e: &rk_client_api::ClientError) -> String {
    match e.status_code() {
        Some(code) => format!("{} {code}", e.kind()),
        None => e.kind().to_string(),
    }
}

/// `true` when `tolerations` tolerate the migration taint (upstream
/// `ToleratesTaint`: an `Exists` toleration without key matches it).
#[must_use]
pub fn tolerates_migration_taint(tolerations: &[Toleration]) -> bool {
    let taint = Taint {
        key: MIGRATION_TAINT_KEY.to_owned(),
        effect: "NoSchedule".to_owned(),
        ..Taint::default()
    };
    tolerations.iter().any(|t| tolerates_taint(t, &taint))
}

/// The DaemonSets controlling a pod on `holder` whose template tolerates
/// the migration taint, sorted by namespace/name. `hostname` is the
/// holder's `kubernetes.io/hostname` label value.
#[must_use]
pub fn tolerating_daemonsets(
    holder: &str,
    hostname: &str,
    daemonsets: &[DaemonSet],
    pods: &[Pod],
) -> Vec<ToleratingDaemonSet> {
    let by_key: BTreeMap<(&str, &str), &DaemonSet> = daemonsets
        .iter()
        .map(|d| ((d.metadata.namespace.as_str(), d.metadata.name.as_str()), d))
        .collect();
    let mut found: BTreeMap<(&str, &str), &DaemonSet> = BTreeMap::new();
    for p in pods.iter().filter(|p| p.spec.node_name == holder) {
        let Some(owner) = controller_ref(&p.metadata) else {
            continue;
        };
        if owner.kind != "DaemonSet" || !owner.api_version.starts_with("apps/") {
            continue;
        }
        let key = (p.metadata.namespace.as_str(), owner.name.as_str());
        let Some(&ds) = by_key.get(&key) else {
            continue;
        };
        let same_uid =
            owner.uid.is_empty() || ds.metadata.uid.is_empty() || owner.uid == ds.metadata.uid;
        if same_uid && tolerates_migration_taint(&ds.spec.template.spec.tolerations) {
            found.insert(key, ds);
        }
    }
    found
        .into_iter()
        .map(|((ns, name), ds)| ToleratingDaemonSet {
            namespace: ns.to_owned(),
            name: name.to_owned(),
            host_network: ds.spec.template.spec.host_network,
            exclusion: exclusion_patches(
                ds.spec.template.spec.affinity.as_deref(),
                hostname,
                ds.metadata.generation,
            ),
            projection: Projection::Unproven("not checked against the node list".to_owned()),
        })
        .collect()
}

/// F-249: proves `patch` on `ds` as read: applied by the API server's
/// JSON-patch engine, the patched template must leave the DaemonSet
/// controller's placement ([`node_should_run`], upstream
/// `NodeShouldRunDaemonPod`) unchanged on every node in `nodes` except
/// `holder`, which it must no longer select. `nodes` must hold `holder`.
///
/// # Errors
/// Why the projection is not proven (the patch is then not printed).
pub fn prove_exclusion(
    ds: &DaemonSet,
    patch: &str,
    holder: &str,
    nodes: &[Node],
) -> Result<(), String> {
    if !nodes.iter().any(|n| n.metadata.name == holder) {
        return Err(format!("{holder} is not in the node list"));
    }
    let doc = Kube::new(ds.clone())
        .encode(ContentFormat::Json)
        .map_err(|e| format!("encode: {e}"))?;
    let (patched, _) = rk_apiserver::patch::apply_untyped(
        rk_apiserver::patch::PatchKind::Json,
        doc.as_slice(),
        patch.as_bytes(),
        rk_wire::FieldValidation::Strict,
    )
    .map_err(|e| format!("the patch does not apply: {e}"))?;
    let patched = Kube::<DaemonSet>::decode(&EncodedBody::json(patched))
        .map_err(|e| format!("decode: {e}"))?
        .0;
    for n in nodes {
        let name = n.metadata.name.as_str();
        let before = node_should_run(ds, n);
        let want = if name == holder {
            (false, false)
        } else {
            before
        };
        if node_should_run(&patched, n) != want {
            return Err(if name == holder {
                format!("it would leave {holder} selected")
            } else {
                format!("it would also change node {name}")
            });
        }
    }
    Ok(())
}

/// F-249: sets each found DaemonSet's [`Projection`] by
/// [`prove_exclusion`] against `nodes` (`Err`: why they are not listed).
pub fn prove_exclusions(
    holder: &str,
    found: &mut [ToleratingDaemonSet],
    daemonsets: &[DaemonSet],
    nodes: Result<&[Node], &str>,
) {
    for d in found {
        let Some(patch) = d.exclusion.patch.as_deref() else {
            continue;
        };
        let ds = daemonsets
            .iter()
            .find(|x| x.metadata.namespace == d.namespace && x.metadata.name == d.name);
        d.projection = match (ds, nodes) {
            (_, Err(why)) => Projection::Unproven(why.to_owned()),
            (None, Ok(_)) => Projection::Unproven("DaemonSet not in the list".to_owned()),
            (Some(ds), Ok(nodes)) => match prove_exclusion(ds, patch, holder, nodes) {
                Ok(()) => Projection::Proven,
                Err(why) => Projection::Unproven(why),
            },
        };
    }
}

/// `{"key":"kubernetes.io/hostname","operator":"NotIn","values":[hostname]}`.
#[must_use]
pub fn exclusion_expr(hostname: &str) -> Value {
    json!({"key": HOSTNAME_LABEL, "operator": "NotIn", "values": [hostname]})
}

fn is_exclusion(e: &NodeSelectorRequirement, hostname: &str) -> bool {
    e.key == HOSTNAME_LABEL && e.operator == "NotIn" && e.values == [hostname]
}

fn op(op: &str, path: &str, value: Option<Value>) -> Value {
    match value {
        Some(v) => json!({"op": op, "path": path, "value": v}),
        None => json!({"op": op, "path": path}),
    }
}

fn ops(v: Vec<Value>) -> String {
    Value::Array(v).to_string()
}

/// Adds `value` at the absent `path`; the undo checks it is unchanged and
/// removes it.
fn whole(path: &str, value: &Value, guard: Option<Value>) -> Exclusion {
    let mut add: Vec<Value> = guard.into_iter().collect();
    add.push(op("add", path, Some(value.clone())));
    Exclusion {
        patch: Some(ops(add)),
        undo: ops(vec![
            op("test", path, Some(value.clone())),
            op("remove", path, None),
        ]),
    }
}

/// The exact patch adding `kubernetes.io/hostname NotIn [hostname]` to
/// every required node-affinity term of a DaemonSet template with
/// `affinity`, and its exact undo. F-249: a term with neither
/// `matchExpressions` nor `matchFields`, and a required selector with no
/// terms, match no node and are left as they are. The patch first `test`s
/// `metadata.generation` (when set), so one computed from a stale read is
/// refused rather than applied to other terms.
#[must_use]
pub fn exclusion_patches(
    affinity: Option<&Affinity>,
    hostname: &str,
    generation: i64,
) -> Exclusion {
    let expr = exclusion_expr(hostname);
    let selector = json!({"nodeSelectorTerms": [{"matchExpressions": [expr.clone()]}]});
    let guard =
        (generation > 0).then(|| op("test", "/metadata/generation", Some(json!(generation))));
    let Some(aff) = affinity else {
        let v =
            json!({"nodeAffinity": {"requiredDuringSchedulingIgnoredDuringExecution": selector}});
        return whole(AFFINITY, &v, guard);
    };
    let Some(na) = aff.node_affinity.as_deref() else {
        let v = json!({"requiredDuringSchedulingIgnoredDuringExecution": selector});
        return whole(&format!("{AFFINITY}/nodeAffinity"), &v, guard);
    };
    let Some(sel) = na
        .required_during_scheduling_ignored_during_execution
        .as_deref()
    else {
        return whole(REQUIRED, &selector, guard);
    };
    let terms = sel.node_selector_terms.as_deref().unwrap_or_default();
    let (mut add, mut undo, mut present) = (Vec::new(), Vec::new(), Vec::new());
    for (i, t) in terms.iter().enumerate() {
        if t.match_expressions.is_empty() && t.match_fields.is_empty() {
            continue;
        }
        let list = format!("{REQUIRED}/nodeSelectorTerms/{i}/matchExpressions");
        if let Some(k) = t
            .match_expressions
            .iter()
            .position(|e| is_exclusion(e, hostname))
        {
            let at = format!("{list}/{k}");
            present.push(op("test", &at, Some(expr.clone())));
            present.push(op("remove", &at, None));
        } else if t.match_expressions.is_empty() {
            let v = json!([expr.clone()]);
            add.push(op("add", &list, Some(v.clone())));
            undo.push(op("test", &list, Some(v)));
            undo.push(op("remove", &list, None));
        } else {
            let at = format!("{list}/{}", t.match_expressions.len());
            add.push(op("add", &format!("{list}/-"), Some(expr.clone())));
            undo.push(op("test", &at, Some(expr.clone())));
            undo.push(op("remove", &at, None));
        }
    }
    if add.is_empty() {
        return Exclusion {
            patch: None,
            undo: ops(present),
        };
    }
    let mut patch: Vec<Value> = guard.into_iter().collect();
    patch.extend(add);
    Exclusion {
        patch: Some(ops(patch)),
        undo: ops(undo),
    }
}

fn patch_cmd(d: &ToleratingDaemonSet, patch: &str) -> String {
    format!(
        "`kubectl patch daemonset {} -n {} --type=json -p '{patch}'`",
        d.name, d.namespace
    )
}

fn names<'a>(it: impl Iterator<Item = &'a ToleratingDaemonSet>) -> String {
    let v: Vec<String> = it.map(|d| format!("{}/{}", d.namespace, d.name)).collect();
    if v.is_empty() {
        "none".to_owned()
    } else {
        v.join(", ")
    }
}

fn shown(found: &[ToleratingDaemonSet]) -> (&[ToleratingDaemonSet], usize) {
    let n = found.len().min(MAX_NAMED_DAEMONSETS);
    (found.get(..n).unwrap_or_default(), found.len() - n)
}

/// F-249: the patch printed for `d`: `Ok(None)` none needed, `Err(why)`
/// unproven. An unverified scan's patches carry [`HOSTNAME_PLACEHOLDER`]
/// and its text already says to fill in and check them.
fn offered<'a>(
    scan: &DaemonSetScan,
    d: &'a ToleratingDaemonSet,
) -> Result<Option<&'a str>, &'a str> {
    match (d.exclusion.patch.as_deref(), &d.projection) {
        (None, _) => Ok(None),
        (Some(p), _) if matches!(scan, DaemonSetScan::Unverified { .. }) => Ok(Some(p)),
        (Some(p), Projection::Proven) => Ok(Some(p)),
        (Some(_), Projection::Unproven(why)) => Err(why),
    }
}

fn and_more(rest: usize) -> String {
    if rest == 0 {
        String::new()
    } else {
        format!(" and {rest} more (the listing command shows them)")
    }
}

/// Step (3) guidance for tolerate-all DaemonSets, valid without any lookup
/// (the listing command, the patch and undo shapes). F-223b: after an
/// [`DaemonSetScan::Unverified`] scan the shapes carry
/// [`HOSTNAME_PLACEHOLDER`] instead of `holder`.
#[must_use]
pub fn step3_guidance(holder: &str, scan: Option<&DaemonSetScan>) -> String {
    let read = format!("kubectl get node {holder} -L {HOSTNAME_LABEL}");
    let (value, which) = match scan {
        Some(DaemonSetScan::Unverified {
            reason: UnverifiedReason::NoHostnameLabel,
            ..
        }) => (
            HOSTNAME_PLACEHOLDER,
            format!(
                "{holder} has no {HOSTNAME_LABEL} label: label it first with a value on no \
                 other node and fill that in"
            ),
        ),
        Some(DaemonSetScan::Unverified { .. }) => (
            HOSTNAME_PLACEHOLDER,
            format!("fill in {holder}'s {HOSTNAME_LABEL} label value from `{read}`"),
        ),
        _ => (
            holder,
            format!("use {holder}'s {HOSTNAME_LABEL} label value, `{read}`, where it differs"),
        ),
    };
    let expr = exclusion_expr(value);
    let fresh = exclusion_patches(None, value, 0);
    let add_term = op(
        "add",
        &format!("{REQUIRED}/nodeSelectorTerms/I/matchExpressions/-"),
        Some(expr.clone()),
    );
    let at = format!("{REQUIRED}/nodeSelectorTerms/I/matchExpressions/K");
    let undo_term = format!(
        "{},{}",
        op("test", &at, Some(expr.clone())),
        op("remove", &at, None)
    );
    format!(
        "; a DaemonSet whose pods tolerate every taint (a toleration with operator Exists and no \
         key, typical of CNI, kube-proxy and node agents) or this one ignores the taint and \
         re-creates an evicted pod at once, so the zero-pods wait below would never end: list \
         them with `{LIST_DAEMONSETS_CMD}` (a TOLERATIONS entry with operator:Exists and no key, \
         or key {MIGRATION_TAINT_KEY}) and, for each with a pod on {holder}, as an explicit \
         opt-in edit of that DaemonSet that RustKube never makes for you (agree it with its \
         owner), exclude only this node: add {expr} ({which}) to every \
         term of its spec.template.spec.affinity.nodeAffinity.\
         requiredDuringSchedulingIgnoredDuringExecution.nodeSelectorTerms (they are ORed, so \
         each needs it; a term with no matchExpressions and no matchFields, like an empty \
         nodeSelectorTerms list, matches no node and stays as it is; existing terms and \
         expressions stay) with `kubectl patch daemonset \
         NAME -n NS --type=json -p 'PATCH'`, PATCH holding per term I `{add_term}` (a term \
         without matchExpressions: path .../I/matchExpressions, value [the expression]) or, \
         with no affinity at all, `{patch}`; write down its exact undo patch first: per term \
         `{undo_term}` (K: that term's matchExpressions count before the patch), or `{undo}`; \
         the edit changes the pod template, so the DaemonSet replaces its pods on every node \
         as its updateStrategy says (again on the undo), and its controller then removes its \
         own pod on {holder}",
        patch = fresh.patch.unwrap_or_default(),
        undo = fresh.undo,
    )
}

/// Step (3) text naming what [`scan_tolerating_daemonsets`] found, with
/// each named DaemonSet's exact exclusion patch.
#[must_use]
pub fn step3_detected(holder: &str, scan: &DaemonSetScan) -> String {
    let found = match scan {
        DaemonSetScan::Failed(e) => {
            return format!(
                ". The server could not list them when this was written ({e}): use the \
                 listing command"
            );
        }
        DaemonSetScan::Listed(found) if found.is_empty() => {
            return format!(
                ". When this was written no DaemonSet with a pod on {holder} tolerated the \
                 taint (list again before waiting for zero pods)"
            );
        }
        DaemonSetScan::Listed(found) | DaemonSetScan::Unverified { found, .. } => found,
    };
    let (named, rest) = shown(found);
    let mut s = format!(
        ". When this was written these DaemonSets with a pod on {holder} tolerated the taint: \
         {}{} (list again if this is stale)",
        names(named.iter()),
        and_more(rest)
    );
    let written = match scan {
        DaemonSetScan::Unverified {
            reason: UnverifiedReason::NodeLookupFailed(class),
            ..
        } => write!(
            s,
            "; they are unverified (node lookup failed: {class}): {holder}'s \
             {HOSTNAME_LABEL} label unread; check `kubectl get node {holder} -L \
             {HOSTNAME_LABEL}` and put that value in place of {HOSTNAME_PLACEHOLDER} in each \
             patch and undo below before applying any"
        ),
        DaemonSetScan::Unverified {
            reason: UnverifiedReason::NoHostnameLabel,
            ..
        } => write!(
            s,
            "; they are unverified (node has no {HOSTNAME_LABEL} label): a NotIn on that \
             label matches a node without it, so no exclusion is built from a guess; label \
             {holder} first (`kubectl label node {holder} {HOSTNAME_LABEL}=VALUE --overwrite`, \
             VALUE on no other node: check `kubectl get nodes -L {HOSTNAME_LABEL}`) and put \
             VALUE in place of {HOSTNAME_PLACEHOLDER} in each patch and undo below, or edit \
             each affinity by hand to exclude only {holder}, before applying any"
        ),
        DaemonSetScan::Listed(_) | DaemonSetScan::Failed(_) => Ok(()),
    };
    debug_assert!(written.is_ok());
    s.push_str("; their exact opt-in exclusions: ");
    for (i, d) in named.iter().enumerate() {
        let sep = if i == 0 { "" } else { "; " };
        let written = match offered(scan, d) {
            Ok(Some(p)) => write!(s, "{sep}{}/{}: {}", d.namespace, d.name, patch_cmd(d, p)),
            Ok(None) => write!(
                s,
                "{sep}{}/{}: already excludes {holder} in every required term that can match \
                 a node",
                d.namespace, d.name
            ),
            Err(why) => write!(
                s,
                "{sep}{}/{}: unverified ({why}), no patch printed: edit its required node \
                 affinity by hand so it selects exactly the nodes it selects now except \
                 {holder}, and write down how to undo that edit",
                d.namespace, d.name
            ),
        };
        debug_assert!(written.is_ok());
    }
    s
}

/// Step (4): which pods may stay out of the zero-pods count.
#[must_use]
pub const fn step4_guidance() -> &'static str {
    " other than pods of a DaemonSet you explicitly name as excluded from this count, \
     allowed only for one that tolerates the migration taint, runs its pods with hostNetwork: \
     true (the kubelet makes no CNI ADD for a hostNetwork pod, so rk-cni's host-local IPAM \
     holds no address for it) and is selected by no PodDisruptionBudget (a pod still bound \
     when the Node is deleted is removed by pod garbage collection, outside the Eviction API); \
     write down each DaemonSet you exclude, every other pod must be gone"
}

/// Step (4) text naming, per found DaemonSet, whether it may be excluded
/// from the zero-pods count (hostNetwork) or must have no pod left.
#[must_use]
pub fn step4_detected(scan: &DaemonSetScan) -> String {
    let found = match scan {
        DaemonSetScan::Failed(_) => return String::new(),
        DaemonSetScan::Unverified { found, reason } => {
            let (named, rest) = shown(found);
            return format!(
                " (unverified ({}), not classified here: {}{}; check each by the rule above \
                 with the listing command before excluding it from the count)",
                reason.summary(),
                names(named.iter()),
                and_more(rest)
            );
        }
        DaemonSetScan::Listed(found) => found,
    };
    if found.is_empty() {
        return String::new();
    }
    let (named, rest) = shown(found);
    let mut s = format!(
        " (of the DaemonSets named above, only these run with hostNetwork and may be excluded \
         from the count, each by name: {}; no pod of these may remain: {}",
        names(named.iter().filter(|d| d.host_network)),
        names(named.iter().filter(|d| !d.host_network)),
    );
    if rest > 0 {
        let written = write!(
            s,
            "; check the {rest} more from the listing command the same way"
        );
        debug_assert!(written.is_ok());
    }
    s.push(')');
    s
}

/// Step (6) guidance: undo every exclusion made in step (3).
#[must_use]
pub const fn step6_guidance() -> &'static str {
    "; then apply the undo patch of each nodeAffinity exclusion you made in (3), so those \
     DaemonSets run there again"
}

/// Step (6) text with each named DaemonSet's exact undo patch.
#[must_use]
pub fn step6_detected(scan: &DaemonSetScan) -> String {
    let found = match scan {
        DaemonSetScan::Failed(_) => return String::new(),
        DaemonSetScan::Listed(found) | DaemonSetScan::Unverified { found, .. } => found,
    };
    if found.is_empty() {
        return String::new();
    }
    let (named, rest) = shown(found);
    let mut s = String::from(": ");
    if matches!(scan, DaemonSetScan::Unverified { .. }) {
        let written = write!(
            s,
            "(with the same {HOSTNAME_LABEL} value in place of {HOSTNAME_PLACEHOLDER}) "
        );
        debug_assert!(written.is_ok());
    }
    for (i, d) in named.iter().enumerate() {
        let sep = if i == 0 { "" } else { "; " };
        if offered(scan, d).is_err() {
            let written = write!(
                s,
                "{sep}{}/{}: undo your hand edit from (3)",
                d.namespace, d.name
            );
            debug_assert!(written.is_ok());
            continue;
        }
        let when = if d.exclusion.patch.is_some() {
            ""
        } else {
            " (only if that exclusion was added for this procedure)"
        };
        let written = write!(
            s,
            "{sep}{}/{}{when}: {}",
            d.namespace,
            d.name,
            patch_cmd(d, &d.exclusion.undo)
        );
        debug_assert!(written.is_ok());
    }
    if rest > 0 {
        let written = write!(
            s,
            "; and the undo patch you wrote down for each of the {rest} more"
        );
        debug_assert!(written.is_ok());
    }
    s
}

async fn list_pages<C: RkClient, T: ResourceObject>(
    client: &C,
    ctx: &RequestContext,
    field_selector: &str,
    what: &str,
) -> Result<Vec<T>, String> {
    let mut out = Vec::new();
    let mut token = String::new();
    for _ in 0..MAX_PAGES {
        let opts = ListOptions {
            limit: PAGE_LIMIT,
            continue_: token,
            field_selector: field_selector.to_owned(),
            ..ListOptions::default()
        };
        let page = Box::pin(client.list_typed::<T>(ctx, NamespaceScope::Cluster, &opts))
            .await
            .map_err(|e| format!("list {what}: {e}"))?;
        out.extend(page.items);
        if page.metadata.continue_.is_empty() {
            return Ok(out);
        }
        token = page.metadata.continue_;
    }
    Err(format!("list {what}: more than {MAX_PAGES} pages"))
}

/// Read-only: the DaemonSets with a pod on `holder` whose template
/// tolerates the migration taint (two lists and one Node get, plus F-249's
/// Node list to prove each patch; nothing is written). F-223b: when the Node get fails, a WARN names `holder` and the
/// error class and the result is [`DaemonSetScan::Unverified`] (the holder
/// name is never used as its hostname label). F-223c: likewise, with a
/// WARN naming `holder` and the reason, when the Node has no (or an empty)
/// hostname label.
pub async fn scan_tolerating_daemonsets<C: RkClient>(
    client: &C,
    ctx: &RequestContext,
    holder: &str,
) -> DaemonSetScan {
    let node = Box::pin(client.get_typed::<NodeObj>(
        ctx,
        NamespaceScope::Cluster,
        holder,
        &GetOptions::default(),
    ))
    .await;
    let (hostname, unverified) = match node {
        Ok(n) => match n
            .0
            .metadata
            .labels
            .and_then(|mut l| l.remove(HOSTNAME_LABEL))
            .filter(|h| !h.is_empty())
        {
            Some(h) => (h, None),
            None => {
                let reason = UnverifiedReason::NoHostnameLabel;
                crate::log::warn(
                    "node-ipam",
                    "migration_node_hostname_unlabeled",
                    format!(
                        "node={} reason={} effect={}",
                        crate::log::quote_value(holder),
                        crate::log::quote_value(reason.summary()),
                        crate::log::quote_value(
                            "tolerating DaemonSets reported unverified; no hostname exclusion \
                             offered"
                        )
                    ),
                );
                (HOSTNAME_PLACEHOLDER.to_owned(), Some(reason))
            }
        },
        Err(e) => {
            let class = error_class(&e);
            crate::log::warn(
                "node-ipam",
                "migration_node_lookup_failed",
                format!(
                    "node={} error_class={} effect={}",
                    crate::log::quote_value(holder),
                    crate::log::quote_value(&class),
                    crate::log::quote_value(
                        "tolerating DaemonSets reported unverified; hostname label unread"
                    )
                ),
            );
            (
                HOSTNAME_PLACEHOLDER.to_owned(),
                Some(UnverifiedReason::NodeLookupFailed(class)),
            )
        }
    };
    let selector = format!("spec.nodeName={holder}");
    let pods = match Box::pin(list_pages::<C, Kube<Pod>>(client, ctx, &selector, "pods")).await {
        Ok(p) => p,
        Err(e) => return DaemonSetScan::Failed(e),
    };
    let pods: Vec<Pod> = pods.into_iter().map(|k| k.0).collect();
    let dss = match Box::pin(list_pages::<C, Kube<DaemonSet>>(
        client,
        ctx,
        "",
        "daemonsets",
    ))
    .await
    {
        Ok(d) => d,
        Err(e) => return DaemonSetScan::Failed(e),
    };
    let dss: Vec<DaemonSet> = dss.into_iter().map(|k| k.0).collect();
    let mut found = tolerating_daemonsets(holder, &hostname, &dss, &pods);
    if unverified.is_none() && found.iter().any(|d| d.exclusion.patch.is_some()) {
        let nodes = Box::pin(list_pages::<C, Kube<Node>>(client, ctx, "", "nodes")).await;
        let nodes: Result<Vec<Node>, String> = nodes.map(|v| v.into_iter().map(|k| k.0).collect());
        prove_exclusions(
            holder,
            &mut found,
            &dss,
            nodes.as_deref().map_err(String::as_str),
        );
    }
    match unverified {
        Some(reason) if !found.is_empty() => DaemonSetScan::Unverified { found, reason },
        _ => DaemonSetScan::Listed(found),
    }
}

#[cfg(test)]
#[path = "pod_cidr_migration_tests.rs"]
mod tests;
