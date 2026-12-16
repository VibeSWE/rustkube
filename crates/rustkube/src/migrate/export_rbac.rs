//! ROLLBACK-RBAC-RESIDUE / ROLLBACK-RESIDUE-STORAGECLASS /
//! ROLLBACK-RESIDUE-NODECONFIG: what a rollback export does with the objects
//! of [`RESIDUES`](super::import_baseline::RESIDUES): RBAC,
//! `kube-system/extension-apiserver-authentication`, the `local-csi`
//! StorageClass and `kube-system/rustkube-node-config`.
//!
//! K3s never removes what RustKube's bootstrap left behind (see
//! [`super::import_baseline`]), so the export returns these objects to the
//! import baseline plus the legitimate changes of the RustKube window:
//!
//! * **RustKube's own grant** — listed in
//!   [`rustkube_server_single::control_plane_rbac`], absent from the baseline,
//!   matching its generated contents and labelled as bootstrap
//!   creates it: dropped. A listed name without the label is an object an
//!   administrator created: kept, and reported.
//! * **A built-in object RustKube's bootstrap edited** — listed and in the
//!   baseline, changed only in ways RustKube's bootstrap changes it (rules or
//!   subjects added by a reconciling writer, or an exact managed rewrite): exported as its baseline bytes. Any other
//!   change is an administrator's edit RustKube cannot tell apart from its
//!   own, so the export refuses, naming the object and the field.
//! * **Everything else** (an object the baseline holds unchanged, one an
//!   administrator created or changed during the window that RustKube does
//!   not own): exported as it is.
//! * **Published ConfigMaps**: restore only publisher changes using
//!   recorded source objects. Drop disposable generated copies only with
//!   complete history. Cluster CA restoration is independent of aggregation.
//! * **StorageClass**: only the unmodified built-in class may be dropped.
//!
//! Every drop is reported with its kind, name and reason. Unknown history
//! cannot establish that a labelled grant was generated.

mod maps;

use std::collections::{BTreeMap, BTreeSet};

use rk_api_meta::{ObjectMeta, TypeMeta};
use rk_apiserver::kind::types::StorageClass;
use rk_apiserver::registry::ResourceId;
use rustkube_server_single::control_plane_rbac::{
    AggregationRule, ClusterRole, ClusterRoleBinding, ControlPlaneRbac, PolicyRule, Role,
    RoleBinding, RoleRef, Subject, control_plane_rbac,
};

use super::import_baseline::{Baseline, Coverage, Owner, Residue, residue};
use super::plan::decode_typed;

/// Label every control-plane grant is created with.
const BOOTSTRAPPING: (&str, &str) = ("kubernetes.io/bootstrapping", "rbac-defaults");

/// What the export does with one RBAC object (or the trust ConfigMap).
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum Decision {
    /// Exported as stored.
    Live,
    /// Exported as its import-baseline bytes.
    Baseline,
    /// Publisher fields reversed on the live object.
    Rewrite(Vec<u8>),
    /// Not exported: RustKube's own residue (reported with its kind, name
    /// and reason).
    Drop(&'static Residue),
    /// A listed name without RustKube's label: exported as stored, reported.
    KeepUnlabelled,
    /// Mandatory reject.
    Refuse(String),
}

/// The recorded history and the control-plane list for rollback.
pub(crate) struct RbacRollback {
    baseline: Baseline,
    owned: ControlPlaneRbac,
    converged: BTreeSet<String>,
    publications: BTreeMap<String, Vec<u8>>,
}

enum Obj {
    Cr(ClusterRole),
    Crb(ClusterRoleBinding),
    R(Role),
    Rb(RoleBinding),
}

struct View<'a> {
    meta: &'a ObjectMeta,
    rules: Option<&'a [PolicyRule]>,
    agg: Option<&'a AggregationRule>,
    subjects: &'a [Subject],
    role_ref: Option<&'a RoleRef>,
}

impl Obj {
    fn decode(id: ResourceId, raw: &[u8]) -> Option<Self> {
        Some(match id {
            ResourceId::ClusterRoles => Self::Cr(decode_typed::<ClusterRole>(raw).ok()?.0),
            ResourceId::ClusterRoleBindings => {
                Self::Crb(decode_typed::<ClusterRoleBinding>(raw).ok()?.0)
            }
            ResourceId::Roles => Self::R(decode_typed::<Role>(raw).ok()?.0),
            ResourceId::RoleBindings => Self::Rb(decode_typed::<RoleBinding>(raw).ok()?.0),
            _ => return None,
        })
    }

    fn view(&self) -> View<'_> {
        match self {
            Self::Cr(r) => View {
                meta: &r.metadata,
                rules: Some(r.rules.as_deref().unwrap_or_default()),
                agg: r.aggregation_rule.as_deref(),
                subjects: &[],
                role_ref: None,
            },
            Self::R(r) => View {
                meta: &r.metadata,
                rules: Some(r.rules.as_deref().unwrap_or_default()),
                agg: None,
                subjects: &[],
                role_ref: None,
            },
            Self::Crb(b) => View {
                meta: &b.metadata,
                rules: None,
                agg: None,
                subjects: &b.subjects,
                role_ref: Some(&b.role_ref),
            },
            Self::Rb(b) => View {
                meta: &b.metadata,
                rules: None,
                agg: None,
                subjects: &b.subjects,
                role_ref: Some(&b.role_ref),
            },
        }
    }
}

fn has_label(meta: &ObjectMeta, (k, v): (&str, &str)) -> bool {
    meta.labels
        .as_ref()
        .and_then(|l| l.get(k))
        .is_some_and(|got| got == v)
}

/// A class with only what an operator can set, so a class the server
/// stored on bootstrap's create compares equal to bootstrap's own object:
/// type meta and every server-filled metadata field (`uid`,
/// `resourceVersion`, `creationTimestamp`, `generation`, `managedFields`,
/// and the rest of `ObjectMeta` but name, labels, annotations, finalizers
/// and owner references) are ignored; empty label, annotation and
/// parameter maps read as absent; and the spec defaults upstream's
/// `SetDefaults_StorageClass` applies on create (`reclaimPolicy: Delete`,
/// `volumeBindingMode: Immediate`) are filled in on both sides. RustKube's
/// apiserver defaults neither today and bootstrap sets both, so this only
/// keeps a future defaulter from turning the match off.
fn comparable(mut sc: StorageClass) -> StorageClass {
    let m = &mut sc.metadata;
    *m = ObjectMeta {
        name: core::mem::take(&mut m.name),
        labels: m.labels.take().filter(|l| !l.is_empty()),
        annotations: m.annotations.take().filter(|a| !a.is_empty()),
        finalizers: core::mem::take(&mut m.finalizers),
        owner_references: core::mem::take(&mut m.owner_references),
        ..ObjectMeta::default()
    };
    sc.type_meta = TypeMeta::default();
    sc.parameters = sc.parameters.filter(|p| !p.is_empty());
    sc.reclaim_policy.get_or_insert_with(|| "Delete".to_owned());
    sc.volume_binding_mode
        .get_or_insert_with(|| "Immediate".to_owned());
    sc
}

/// Whether `live` carries the mark of `owner` (a `StorageClass` or a
/// ConfigMap; a value that does not decode is not RustKube's).
///
/// A `StorageClass` is RustKube's only when it matches this binary's
/// bootstrap class exactly ([`comparable`]). A version-drifted bootstrap
/// class, made by an older RustKube with other labels, annotations or spec,
/// is therefore KEPT: that fails safe (it leaves residue on K3s and never
/// loses an operator's class), and is a known `[parity]` follow-up.
fn marked(id: ResourceId, owner: Owner, live: &[u8]) -> bool {
    match (id, owner) {
        (ResourceId::StorageClasses, Owner::BuiltinStorageClass(p)) => {
            decode_typed::<StorageClass>(live).is_ok_and(|(sc, _)| {
                let builtin = rustkube_server_single::csi_provisioner::default_storage_classes()
                    .into_iter()
                    .find(|b| b.metadata.name == sc.metadata.name && b.provisioner == p);
                builtin.is_some_and(|b| comparable(b) == comparable(sc))
            })
        }
        _ => false,
    }
}

/// A rule in a canonical form (every list sorted and deduplicated), so the
/// same grant compares equal however it was written.
fn rule_key(r: &PolicyRule) -> String {
    let sorted = |v: &[String]| -> Vec<String> {
        let s: BTreeSet<&String> = v.iter().collect();
        s.into_iter().cloned().collect()
    };
    format!(
        "{:?}|{:?}|{:?}|{:?}|{:?}",
        sorted(r.verbs.as_deref().unwrap_or_default()),
        sorted(&r.api_groups),
        sorted(&r.resources),
        sorted(&r.resource_names),
        sorted(&r.non_resource_urls),
    )
}

/// Mirror bootstrap::policy_rule_covered. Each atomic permission may be
/// covered by a different rule, including a rule appended earlier in the pass.
fn policy_rule_covered(existing: &[PolicyRule], desired: &PolicyRule) -> bool {
    if existing.contains(desired) {
        return true;
    }
    let verbs = desired.verbs.as_deref().unwrap_or_default();
    let resources = !desired.api_groups.is_empty() && !desired.resources.is_empty();
    if verbs.is_empty() || (!resources && desired.non_resource_urls.is_empty()) {
        return false;
    }
    let covers = |values: &[String], value: &str| values.iter().any(|v| v == "*" || v == value);
    for verb in verbs {
        let grants = || {
            existing
                .iter()
                .filter(|r| covers(r.verbs.as_deref().unwrap_or_default(), verb))
        };
        for group in &desired.api_groups {
            for resource in &desired.resources {
                let sub = resource.split_once('/').map(|(_, sub)| sub);
                let owners = || {
                    grants().filter(|r| {
                        covers(&r.api_groups, group)
                            && (covers(&r.resources, resource)
                                || sub.is_some_and(|sub| {
                                    r.resources
                                        .iter()
                                        .any(|v| v.strip_prefix("*/") == Some(sub))
                                }))
                    })
                };
                if desired.resource_names.is_empty() {
                    if !owners().any(|r| r.resource_names.is_empty()) {
                        return false;
                    }
                } else if !desired.resource_names.iter().all(|name| {
                    owners().any(|r| r.resource_names.is_empty() || r.resource_names.contains(name))
                }) {
                    return false;
                }
            }
        }
        for url in &desired.non_resource_urls {
            if !grants().any(|r| {
                r.non_resource_urls.iter().any(|v| {
                    v == url
                        || v.strip_suffix('*')
                            .is_some_and(|prefix| url.starts_with(prefix))
                })
            }) {
                return false;
            }
        }
    }
    true
}

/// Replay the additive writer, preserving the operator's original entries
/// and their order. A subset of the desired additions is insufficient.
fn reconciled(base: &View<'_>, live: &View<'_>, desired: &View<'_>) -> bool {
    if let (Some(original), Some(current), Some(stock)) = (base.rules, live.rules, desired.rules) {
        let mut merged = original.to_vec();
        for rule in stock {
            if !policy_rule_covered(&merged, rule) {
                merged.push(rule.clone());
            }
        }
        return current == merged;
    }
    if live.role_ref != desired.role_ref {
        return false;
    }
    let mut merged = base.subjects.to_vec();
    for subject in desired.subjects {
        if !merged.contains(subject) {
            merged.push(subject.clone());
        }
    }
    live.subjects == merged
}

/// Use the actual migration constructors. A grant, fenced grant or verified
/// binding alone never authorizes an edit to an imported object.
fn additive_delta(
    id: ResourceId,
    name: &str,
    base: &View<'_>,
    live: &View<'_>,
    exp: &View<'_>,
) -> bool {
    use rustkube_server_single::authz::{
        ROLE_NETWORK_POLICY_AGENT, ROLE_NODE_CONTROLLER, ROLE_RESOURCE_CLAIM_CONTROLLER,
        ROLE_SA_CONTROLLER,
    };
    use rustkube_server_single::rbac_migration::{MIGRATIONS, Step};
    if !matches!(
        id,
        ResourceId::ClusterRoles | ResourceId::ClusterRoleBindings
    ) || base
        .meta
        .annotations
        .as_ref()
        .and_then(|m| m.get("rbac.authorization.kubernetes.io/autoupdate"))
        .is_some_and(|v| v == "false")
    {
        return false;
    }
    if matches!(
        name,
        ROLE_NODE_CONTROLLER
            | ROLE_SA_CONTROLLER
            | ROLE_RESOURCE_CLAIM_CONTROLLER
            | ROLE_NETWORK_POLICY_AGENT
    ) && reconciled(base, live, exp)
    {
        return true;
    }
    MIGRATIONS.iter().flat_map(|row| row.steps).any(|step| {
        let Step::Reconcile { role, binding } = step else {
            return false;
        };
        let desired = if id == ResourceId::ClusterRoles {
            Obj::Cr(role())
        } else {
            Obj::Crb(binding())
        };
        let view = desired.view();
        view.meta.name == name && reconciled(base, live, &view)
    })
}

#[derive(Clone, Copy)]
struct GrantProof {
    generated: bool,
    converged: bool,
    node_binding_proven: bool,
}

fn is_node_user_prefix(s: &Subject) -> bool {
    s.kind == "User" && s.name.starts_with("system:node:")
}

fn is_valid_writer_node_user(s: &Subject) -> bool {
    s.kind == "User"
        && s.namespace.is_empty()
        && s.api_group == "rbac.authorization.k8s.io"
        && s.name
            .strip_prefix("system:node:")
            .is_some_and(|n| !n.is_empty())
}

/// True when `live` matches `reconcile_system_node_binding`'s exact
/// filtered-non-node-plus-optional-single-active-node result from `base`,
/// including reordering an imported node user behind operator subjects.
fn matches_node_binding_writer_shape(base: &[Subject], live: &[Subject]) -> bool {
    let non_node: Vec<&Subject> = base.iter().filter(|s| !is_node_user_prefix(s)).collect();
    if live.len() == non_node.len() {
        live.iter().zip(non_node).all(|(l, b)| l == b)
    } else if live.len() == non_node.len() + 1 {
        live.split_last().is_some_and(|(last, rest)| {
            is_valid_writer_node_user(last) && rest.iter().zip(non_node).all(|(l, b)| l == b)
        })
    } else {
        false
    }
}

/// Match the writer, including what it cannot remove. Namespaced bootstrap
/// grants and ordinary cluster grants are create-only.
fn rustkube_delta(
    id: ResourceId,
    name: &str,
    base: &View<'_>,
    live: &View<'_>,
    exp: &View<'_>,
    proof: GrantProof,
) -> Result<(), String> {
    use rustkube_server_single::authz::{ROLE_BOOTSTRAP, ROLE_RBAC_SYNCER};
    if live.meta.name != exp.meta.name
        || live.meta.namespace != exp.meta.namespace
        || base.meta.name != live.meta.name
        || base.meta.namespace != live.meta.namespace
        || live.meta.uid.is_empty()
        || (!proof.generated && base.meta.uid != live.meta.uid)
    {
        return Err("metadata identity or UID".to_owned());
    }
    for (field, b, l) in [
        ("labels", &base.meta.labels, &live.meta.labels),
        (
            "annotations",
            &base.meta.annotations,
            &live.meta.annotations,
        ),
    ] {
        let (b, l) = (b.as_ref(), l.as_ref());
        for k in b.into_iter().chain(l).flat_map(|m| m.keys()) {
            if b.and_then(|m| m.get(k)) != l.and_then(|m| m.get(k)) {
                return Err(format!("metadata.{field}[{k}]"));
            }
        }
    }
    if base.meta.owner_references != live.meta.owner_references
        || base.meta.finalizers != live.meta.finalizers
        || base.meta.generate_name != live.meta.generate_name
        || base.meta.deletion_timestamp != live.meta.deletion_timestamp
        || base.meta.deletion_grace_period_seconds != live.meta.deletion_grace_period_seconds
    {
        return Err("metadata".to_owned());
    }
    if base.agg != live.agg {
        return Err("aggregationRule".to_owned());
    }
    if base.role_ref != live.role_ref {
        return Err("roleRef".to_owned());
    }
    let additive = || !proof.generated && additive_delta(id, name, base, live, exp);
    if let (Some(b), Some(l), Some(e)) = (base.rules, live.rules, exp.rules) {
        let set = |rules: &[PolicyRule]| rules.iter().map(rule_key).collect::<BTreeSet<_>>();
        let cluster = id == ResourceId::ClusterRoles && !proof.generated;
        let rewrite = cluster
            && matches!(name, "system:node" | ROLE_RBAC_SYNCER | ROLE_BOOTSTRAP)
            && set(l) == set(e);
        let aggregate = id == ResourceId::ClusterRoles && live.agg.is_some() && proof.converged;
        let unchanged = if proof.generated {
            set(b) == set(l)
        } else {
            b == l
        };
        if !unchanged && !rewrite && !aggregate && !additive() {
            return Err("rules".to_owned());
        }
    }
    let is_system_node_binding = id == ResourceId::ClusterRoleBindings && name == "system:node";
    if is_system_node_binding && proof.generated {
        // Generated system:node bindings require writer publication proof so
        // an unproven or operator-edited binding is never dropped by guess.
        if live.role_ref != exp.role_ref
            || !proof.node_binding_proven
            || !matches_node_binding_writer_shape(base.subjects, live.subjects)
        {
            return Err("subjects".to_owned());
        }
    } else if base.subjects != live.subjects {
        // The node writer strips ALL node users, then appends at most the active
        // local node user. Require durable writer publication proof bound to
        // this exact UID and predecessor so operator replacements, disable-agent
        // additions and unproven old grants fail closed.
        let node = is_system_node_binding
            && live.role_ref == exp.role_ref
            && proof.node_binding_proven
            && matches_node_binding_writer_shape(base.subjects, live.subjects);
        if !node && !additive() {
            return Err("subjects".to_owned());
        }
    }
    Ok(())
}

impl RbacRollback {
    pub(crate) fn new(baseline: Baseline) -> Self {
        Self {
            baseline,
            owned: control_plane_rbac(),
            converged: BTreeSet::new(),
            publications: BTreeMap::new(),
        }
    }

    pub(super) fn index_publications(&mut self, src: &super::export::RkSnapSource) {
        use rk_apiserver::pipeline::publication::is_record_key;
        for kv in &src.kvs {
            if !src.ttls.contains_key(&kv.key) {
                if let Ok(key) = core::str::from_utf8(&kv.key) {
                    if is_record_key(key) {
                        self.publications.insert(key.to_owned(), kv.value.clone());
                    }
                }
            }
        }
    }

    /// Compute from the entire live graph, before filtering generated roles.
    /// An incomplete graph cannot prove convergence. Use the controller's
    /// ordered expansion, including nested selectors and user contributors.
    pub(super) fn index_roles(&mut self, src: &super::export::RkSnapSource) {
        use rk_controller_manager::clusterroleaggregation::rules_to_write;
        let mut roles = Vec::new();
        for kv in &src.kvs {
            let Some(name) = kv.key.strip_prefix(b"/registry/clusterroles/") else {
                continue;
            };
            let Ok((role, _)) = decode_typed::<ClusterRole>(&kv.value) else {
                return;
            };
            if role.metadata.name.as_bytes() != name
                || !role.metadata.namespace.is_empty()
                || src.ttls.contains_key(&kv.key)
            {
                return;
            }
            roles.push(role);
        }
        for role in &roles {
            let name = &role.metadata.name;
            if role.aggregation_rule.is_some()
                && self.owned.cluster_roles.contains_key(name)
                && rules_to_write(&roles, name).is_none()
            {
                self.converged.insert(name.clone());
            }
        }
    }

    /// The import-baseline bytes of the object at `key`.
    pub(crate) fn baseline_value(&self, key: &str) -> Option<&[u8]> {
        self.baseline.objects.get(key).map(Vec::as_slice)
    }

    fn expected(&self, id: ResourceId, ns: &str, name: &str) -> Option<Obj> {
        let nn = (ns.to_owned(), name.to_owned());
        Some(match id {
            ResourceId::ClusterRoles => Obj::Cr(self.owned.cluster_roles.get(name)?.clone()),
            ResourceId::ClusterRoleBindings => {
                Obj::Crb(self.owned.cluster_role_bindings.get(name)?.clone())
            }
            ResourceId::Roles => Obj::R(self.owned.roles.get(&nn)?.clone()),
            ResourceId::RoleBindings => Obj::Rb(self.owned.role_bindings.get(&nn)?.clone()),
            _ => return None,
        })
    }

    /// The decision for the object of resource `id` stored at `key` as
    /// `live` (see the module documentation). A value that does not decode
    /// is left to the normal export path, which rejects it.
    pub(crate) fn decide(
        &self,
        id: ResourceId,
        key: &str,
        ns: &str,
        name: &str,
        live: &[u8],
    ) -> Decision {
        let base = self.baseline.objects.get(key);
        if base.is_some_and(|b| b.as_slice() == live) {
            return Decision::Live;
        }
        let Some(entry) = residue(id, key) else {
            return Decision::Live;
        };
        match (entry.owner, base) {
            (Owner::ControlPlaneGrant, base) => self.decide_grant(entry, ns, name, base, live),
            (Owner::ServerTrust | Owner::Label(..) | Owner::ClusterCa, base) => maps::decide(
                entry,
                self.baseline.coverage,
                base,
                live,
                ns,
                name,
                &self.publications,
            ),
            (owner, None)
                if self.baseline.coverage != Coverage::Unknown && marked(id, owner, live) =>
            {
                Decision::Drop(entry)
            }
            _ => Decision::Live,
        }
    }

    fn node_binding_proven(&self, name: &str, base: Option<&Obj>, live: &Obj) -> bool {
        if name != "system:node" {
            return false;
        }
        let Obj::Crb(live_crb) = live else {
            return false;
        };
        let base_crb = match base {
            Some(Obj::Crb(b)) => Some(b),
            Some(_) => return false,
            None => None,
        };
        self.publications
            .get(rk_apiserver::pipeline::publication::NODE_BINDING_KEY)
            .is_some_and(|receipt| {
                rk_apiserver::pipeline::publication::proves_node_binding(
                    base_crb, live_crb, receipt,
                )
            })
    }

    /// [`Self::decide`] for an RBAC object.
    fn decide_grant(
        &self,
        entry: &'static Residue,
        ns: &str,
        name: &str,
        base: Option<&Vec<u8>>,
        live: &[u8],
    ) -> Decision {
        let id = entry.id;
        let Some(exp) = self.expected(id, ns, name) else {
            return Decision::Live;
        };
        let Some(live_obj) = Obj::decode(id, live) else {
            return Decision::Refuse(format!(
                "{} {name}: unreadable grant; repair before rollback",
                entry.kind
            ));
        };
        let Some(base) = base else {
            if !has_label(live_obj.view().meta, BOOTSTRAPPING) {
                return Decision::KeepUnlabelled;
            }
            if self.baseline.coverage == Coverage::Unknown {
                return Decision::Refuse(format!(
                    "{} {name}: missing or incomplete rollback baseline; recover the original import history before exporting",
                    entry.kind
                ));
            }
            let proof = GrantProof {
                generated: true,
                converged: self.converged.contains(name),
                node_binding_proven: self.node_binding_proven(name, None, &live_obj),
            };
            return match rustkube_delta(id, name, &exp.view(), &live_obj.view(), &exp.view(), proof)
            {
                Ok(()) => Decision::Drop(entry),
                Err(field) => Decision::Refuse(format!(
                    "{} {name}: {field} differs from the generated grant; reconcile this edit before rollback",
                    entry.kind
                )),
            };
        };
        let Some(base_obj) = Obj::decode(id, base) else {
            return Decision::Refuse("its import baseline record does not decode".to_owned());
        };
        let proof = GrantProof {
            generated: false,
            converged: self.converged.contains(name),
            node_binding_proven: self.node_binding_proven(name, Some(&base_obj), &live_obj),
        };
        match rustkube_delta(
            id,
            name,
            &base_obj.view(),
            &live_obj.view(),
            &exp.view(),
            proof,
        ) {
            Ok(()) => Decision::Baseline,
            Err(field) => {
                let obj = if ns.is_empty() {
                    format!("{}/{name}", entry.kind)
                } else {
                    format!("{}/{ns}/{name}", entry.kind)
                };
                Decision::Refuse(format!(
                    "{obj} was changed during the RustKube window beyond what RustKube's \
                     bootstrap changes (in `{field}`): the rollback can neither restore its \
                     import baseline nor keep it as RustKube left it. Revert the edit or delete \
                     the object, then export again (ROLLBACK-RBAC-RESIDUE)"
                ))
            }
        }
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;
    use crate::migrate::import_baseline::EXTENSION_AUTH_KEY;
    use rk_api_core::ConfigMap;

    const CR: &str = "/registry/clusterroles/";
    const CRB: &str = "/registry/clusterrolebindings/";

    fn json<M: rk_api_meta::schema::Message>(m: &M) -> Vec<u8> {
        let mut out = Vec::new();
        rk_wire::encode_json(m, &mut out).unwrap();
        out
    }

    fn rollback(base: &[(String, Vec<u8>)]) -> RbacRollback {
        RbacRollback::new(Baseline {
            coverage: crate::migrate::import_baseline::Coverage::All,
            objects: base.iter().cloned().collect(),
        })
    }

    fn rule(verb: &str, resource: &str) -> PolicyRule {
        PolicyRule {
            verbs: Some(vec![verb.to_owned()]),
            api_groups: vec![String::new()],
            resources: vec![resource.to_owned()],
            ..PolicyRule::default()
        }
    }

    fn owned_role(name: &str) -> ClusterRole {
        let mut role = control_plane_rbac()
            .cluster_roles
            .get(name)
            .unwrap()
            .clone();
        role.metadata.uid = "uid-role".to_owned();
        role
    }

    /// `name` as K3s would have stored it: without one of RustKube's rules
    /// and with one of its own that RustKube's default leaves out.
    fn k3s_form(name: &str) -> ClusterRole {
        let mut r = owned_role(name);
        let rules = r.rules.get_or_insert_with(Vec::new);
        rules.pop();
        rules.push(rule("deletecollection", "k3s-only-things"));
        r
    }

    fn decide(rb: &RbacRollback, id: ResourceId, key: &str, live: &[u8]) -> Decision {
        let name = key.rsplit('/').next().unwrap();
        rb.decide(id, key, "", name, live)
    }

    #[test]
    fn reconciliation_distinguishes_grant_fenced_and_v19_rows() {
        use rustkube_server_single::authz::{
            ROLE_CONTROLLER_MANAGER_REST, ROLE_STORAGE_PROTECTION, ROLE_VAP_STATUS_CONTROLLER,
        };
        for name in [
            ROLE_STORAGE_PROTECTION,
            ROLE_CONTROLLER_MANAGER_REST,
            ROLE_VAP_STATUS_CONTROLLER,
        ] {
            let stock = owned_role(name);
            let mut base = stock.clone();
            base.rules = Some(vec![rule("get", "user-granted")]);
            let key = format!("{CR}{name}");
            let rb = rollback(&[(key.clone(), json(&base))]);
            let check =
                |live: &ClusterRole| decide(&rb, ResourceId::ClusterRoles, &key, &json(live));
            let mut live = base;
            live.rules.as_mut().unwrap().extend(stock.rules.unwrap());
            if name == ROLE_VAP_STATUS_CONTROLLER {
                assert_eq!(check(&live), Decision::Baseline);
                let mut partial = live.clone();
                partial.rules.as_mut().unwrap().pop();
                assert!(matches!(check(&partial), Decision::Refuse(_)));
                live.rules
                    .as_mut()
                    .unwrap()
                    .push(rule("patch", "user-granted"));
            }
            assert!(matches!(check(&live), Decision::Refuse(_)), "{name}");
            let mut binding = control_plane_rbac()
                .cluster_role_bindings
                .remove(name)
                .unwrap();
            binding.metadata.uid = "uid-binding".to_owned();
            let mut source = binding.clone();
            source.subjects.clear();
            let key = format!("{CRB}{name}");
            let rb = rollback(&[(key.clone(), json(&source))]);
            let result = decide(&rb, ResourceId::ClusterRoleBindings, &key, &json(&binding));
            if name == ROLE_VAP_STATUS_CONTROLLER {
                assert_eq!(result, Decision::Baseline);
            } else {
                assert!(matches!(result, Decision::Refuse(_)), "{name}");
            }
        }
    }

    #[test]
    fn reconciliation_checks_names_subresources_and_url_prefixes() {
        let mut desired = rule("get", "pods/status");
        desired.resource_names = vec!["one".to_owned(), "two".to_owned()];
        desired.non_resource_urls = vec!["/example/check".to_owned()];
        let mut owner = rule("*", "*/status");
        owner.api_groups = vec!["*".to_owned()];
        owner.resource_names = vec!["one".to_owned()];
        owner.non_resource_urls = vec!["/example/*".to_owned()];
        let mut other = owner.clone();
        other.resource_names = vec!["two".to_owned()];
        assert!(!policy_rule_covered(std::slice::from_ref(&owner), &desired));
        let owners = [owner, other];
        assert!(policy_rule_covered(&owners, &desired));
        desired.non_resource_urls.push("/other".to_owned());
        assert!(!policy_rule_covered(&owners, &desired));
        desired.non_resource_urls.clear();
        desired.resource_names.clear();
        assert!(!policy_rule_covered(&owners, &desired));
    }

    #[test]
    fn a_labelled_rustkube_grant_absent_from_the_baseline_is_dropped() {
        let rb = rollback(&[]);
        let live = json(&owned_role("system:node"));
        let key = format!("{CR}system:node");
        assert!(matches!(
            decide(&rb, ResourceId::ClusterRoles, &key, &live),
            Decision::Drop(_)
        ));
    }

    #[test]
    fn a_listed_name_without_the_bootstrap_label_is_kept() {
        let rb = rollback(&[]);
        let mut role = owned_role("system:node");
        role.metadata.labels = None;
        let key = format!("{CR}system:node");
        assert_eq!(
            decide(&rb, ResourceId::ClusterRoles, &key, &json(&role)),
            Decision::KeepUnlabelled
        );
    }

    #[test]
    fn a_built_in_role_rustkube_rewrote_goes_back_as_its_baseline() {
        let key = format!("{CR}system:node");
        let rb = rollback(&[(key.clone(), json(&k3s_form("system:node")))]);
        let live = json(&owned_role("system:node"));
        assert_eq!(
            decide(&rb, ResourceId::ClusterRoles, &key, &live),
            Decision::Baseline
        );
        assert_eq!(
            rb.baseline_value(&key),
            Some(json(&k3s_form("system:node")).as_slice())
        );
    }

    #[test]
    fn a_user_edit_to_a_built_in_role_is_refused_naming_object_and_field() {
        let key = format!("{CR}system:node");
        let rb = rollback(&[(key.clone(), json(&k3s_form("system:node")))]);
        let mut live = owned_role("system:node");
        live.rules
            .get_or_insert_with(Vec::new)
            .push(rule("create", "user-granted"));
        let Decision::Refuse(why) = decide(&rb, ResourceId::ClusterRoles, &key, &json(&live))
        else {
            panic!("a user edit must be refused");
        };
        assert!(why.contains("ClusterRole/system:node"), "{why}");
        assert!(why.contains("`rules`"), "{why}");
        assert!(
            why.contains("Revert the edit or delete the object"),
            "{why}"
        );

        let mut live = owned_role("system:node");
        live.metadata
            .labels
            .get_or_insert_with(BTreeMap::new)
            .insert("team".to_owned(), "ops".to_owned());
        let Decision::Refuse(why) = decide(&rb, ResourceId::ClusterRoles, &key, &json(&live))
        else {
            panic!("a user label must be refused");
        };
        assert!(why.contains("metadata.labels[team]"), "{why}");
    }

    #[test]
    fn aggregate_changes_require_convergence() {
        let key = format!("{CR}admin");
        let mut base = owned_role("admin");
        assert!(base.aggregation_rule.is_some());
        base.rules = Some(vec![rule("get", "pods")]);
        let rb = rollback(&[(key.clone(), json(&base))]);
        let mut live = owned_role("admin");
        live.rules = Some(vec![rule("list", "secrets"), rule("get", "nodes")]);
        assert!(matches!(
            decide(&rb, ResourceId::ClusterRoles, &key, &json(&live)),
            Decision::Refuse(_)
        ));
    }

    fn owned_node_binding() -> ClusterRoleBinding {
        let mut owned = control_plane_rbac()
            .cluster_role_bindings
            .get("system:node")
            .cloned()
            .expect("RustKube writes a system:node binding");
        owned.metadata.uid = "uid-binding".to_owned();
        owned
    }

    fn node_user_subject(name: &str) -> Subject {
        Subject {
            kind: "User".to_owned(),
            api_group: "rbac.authorization.k8s.io".to_owned(),
            name: format!("system:node:{name}"),
            namespace: String::new(),
        }
    }

    fn group_subject(name: &str) -> Subject {
        Subject {
            kind: "Group".to_owned(),
            api_group: "rbac.authorization.k8s.io".to_owned(),
            name: name.to_owned(),
            namespace: String::new(),
        }
    }

    #[test]
    fn the_node_binding_may_gain_the_local_node_user() {
        use rk_apiserver::pipeline::publication::{NODE_BINDING_KEY, record_node_binding};

        let key = format!("{CRB}system:node");
        let owned = owned_node_binding();

        // Zero-node baseline: unproven append must refuse; proven append restores baseline.
        let mut base = owned;
        base.subjects = vec![group_subject("system:nodes")];
        let mut live_a = base.clone();
        live_a.subjects.push(node_user_subject("node-a"));
        let mut rb = rollback(&[(key.clone(), json(&base))]);
        assert!(matches!(
            decide(&rb, ResourceId::ClusterRoleBindings, &key, &json(&live_a)),
            Decision::Refuse(_)
        ));
        rb.publications.insert(
            NODE_BINDING_KEY.to_owned(),
            record_node_binding(Some(&base), &live_a, None),
        );
        assert_eq!(
            decide(&rb, ResourceId::ClusterRoleBindings, &key, &json(&live_a)),
            Decision::Baseline
        );

        // Replacing node-a with node-b against node-a's receipt refuses.
        let mut live_b = base;
        live_b.subjects.push(node_user_subject("node-b"));
        let Decision::Refuse(why) =
            decide(&rb, ResourceId::ClusterRoleBindings, &key, &json(&live_b))
        else {
            panic!("operator replacement of sole node user must refuse");
        };
        assert!(why.contains("`subjects`"), "{why}");

        // Extra operator subject refuses.
        let mut extra = live_a;
        extra.subjects.push(group_subject("user-team"));
        let Decision::Refuse(why) =
            decide(&rb, ResourceId::ClusterRoleBindings, &key, &json(&extra))
        else {
            panic!("a user subject must be refused");
        };
        assert!(why.contains("`subjects`"), "{why}");
    }

    #[test]
    fn generated_and_reordered_node_bindings_require_writer_proof() {
        use rk_apiserver::pipeline::publication::{NODE_BINDING_KEY, record_node_binding};

        let key = format!("{CRB}system:node");
        let owned = owned_node_binding();

        // Proven writer reorder ([node-a, ops] -> [ops, node-a]) restores baseline;
        // unproven reorder refuses.
        let mut reorder_base = owned.clone();
        reorder_base.subjects = vec![node_user_subject("node-a"), group_subject("ops")];
        let mut reordered = owned.clone();
        reordered.subjects = vec![group_subject("ops"), node_user_subject("node-a")];
        let mut rb_reorder = rollback(&[(key.clone(), json(&reorder_base))]);
        assert!(matches!(
            decide(
                &rb_reorder,
                ResourceId::ClusterRoleBindings,
                &key,
                &json(&reordered)
            ),
            Decision::Refuse(_)
        ));
        rb_reorder.publications.insert(
            NODE_BINDING_KEY.to_owned(),
            record_node_binding(Some(&reorder_base), &reordered, None),
        );
        assert_eq!(
            decide(
                &rb_reorder,
                ResourceId::ClusterRoleBindings,
                &key,
                &json(&reordered)
            ),
            Decision::Baseline
        );

        // Generated system:node binding requires writer proof for both [] and [node-a].
        let mut gen_a = owned.clone();
        gen_a.subjects = vec![node_user_subject("node-a")];
        let mut gen_empty = owned;
        gen_empty.subjects.clear();
        for gen_obj in [&gen_a, &gen_empty] {
            let mut rb_gen = rollback(&[]);
            assert!(matches!(
                decide(
                    &rb_gen,
                    ResourceId::ClusterRoleBindings,
                    &key,
                    &json(gen_obj)
                ),
                Decision::Refuse(_)
            ));
            rb_gen.publications.insert(
                NODE_BINDING_KEY.to_owned(),
                record_node_binding(None, gen_obj, None),
            );
            assert!(matches!(
                decide(
                    &rb_gen,
                    ResourceId::ClusterRoleBindings,
                    &key,
                    &json(gen_obj)
                ),
                Decision::Drop(_)
            ));
        }
    }

    #[test]
    fn unlisted_and_unchanged_objects_are_exported_as_stored() {
        let mut user = ClusterRole::default();
        user.metadata.name = "window-user-role".to_owned();
        user.rules = Some(vec![rule("get", "pods")]);
        let key = format!("{CR}window-user-role");
        let rb = rollback(&[]);
        assert_eq!(
            decide(&rb, ResourceId::ClusterRoles, &key, &json(&user)),
            Decision::Live
        );
        let k = format!("{CR}system:node");
        let same = json(&k3s_form("system:node"));
        let rb = rollback(&[(k.clone(), same.clone())]);
        assert_eq!(
            decide(&rb, ResourceId::ClusterRoles, &k, &same),
            Decision::Live
        );
    }

    #[test]
    fn incomplete_trust_is_not_discarded_or_mixed() {
        let live = br#"{"metadata":{"name":"extension-apiserver-authentication","namespace":"kube-system"},"data":{"client-ca-file":"incomplete"}}"#;
        for rb in [
            rollback(&[]),
            rollback(&[(EXTENSION_AUTH_KEY.to_owned(), b"invalid".to_vec())]),
        ] {
            assert!(matches!(
                decide_ns(&rb, ResourceId::ConfigMaps, EXTENSION_AUTH_KEY, live),
                Decision::Refuse(_)
            ));
        }
    }

    const SC: &str = "/registry/storageclasses/local-csi";
    const NODE_CM: &str = "/registry/configmaps/kube-system/rustkube-node-config";

    /// An edit to a stored class.
    type Edit = Box<dyn FnOnce(&mut StorageClass)>;

    /// The built-in `local-csi` class as bootstrap creates it (stored with
    /// a UID), after `edit`.
    fn storage_class(edit: impl FnOnce(&mut StorageClass)) -> Vec<u8> {
        let mut sc = rustkube_server_single::csi_provisioner::default_storage_classes()
            .into_iter()
            .find(|c| c.metadata.name == "local-csi")
            .unwrap();
        sc.metadata.uid = "uid-sc-builtin".to_owned();
        sc.metadata.resource_version = "7".to_owned();
        edit(&mut sc);
        json(&sc)
    }

    fn node_config(label: Option<(&str, &str)>) -> Vec<u8> {
        let mut cm = rustkube_server_single::node_config::NodeClusterConfig::from_server(
            &rustkube_server_single::ServerConfig::for_tests("unused"),
        )
        .unwrap()
        .object()
        .0;
        cm.metadata.uid = "uid-node-config".to_owned();
        cm.metadata.labels = label.map(|(k, v)| [(k.to_owned(), v.to_owned())].into());
        json(&cm)
    }

    fn decide_ns(rb: &RbacRollback, id: ResourceId, key: &str, live: &[u8]) -> Decision {
        let mut parts = key.rsplit('/');
        let name = parts.next().unwrap();
        let ns = if id == ResourceId::ConfigMaps {
            parts.next().unwrap()
        } else {
            ""
        };
        rb.decide(id, key, ns, name, live)
    }

    /// ROLLBACK-RESIDUE-STORAGECLASS: RustKube's class as bootstrap made it
    /// is dropped (and reported as a StorageClass); an operator's class of
    /// that name, the built-in once edited or held (F-099/F-123), or any
    /// class the baseline holds, is kept as stored.
    #[test]
    fn the_local_csi_class_is_dropped_only_when_rustkube_s_and_not_baselined() {
        let none = rollback(&[]);
        let ours = storage_class(|_| {});
        let Decision::Drop(r) = decide_ns(&none, ResourceId::StorageClasses, SC, &ours) else {
            panic!("RustKube's local-csi class must be dropped");
        };
        assert_eq!((r.kind, r.name), ("StorageClass", Some(("", "local-csi"))));
        // Server-filled metadata and upstream create defaults do not count.
        let served = storage_class(|sc| {
            sc.metadata.creation_timestamp =
                rk_api_meta::wellknown::Time::from_unix(1_800_000_000, 0);
            sc.metadata.generation = 1;
            sc.metadata.managed_fields = vec![rk_api_meta::ManagedFieldsEntry {
                manager: "rustkube".to_owned(),
                operation: "Update".to_owned(),
                ..Default::default()
            }];
        });
        assert!(matches!(
            decide_ns(&none, ResourceId::StorageClasses, SC, &served),
            Decision::Drop(_)
        ));
        let builtin = || {
            rustkube_server_single::csi_provisioner::default_storage_classes()
                .into_iter()
                .find(|c| c.metadata.name == "local-csi")
                .unwrap()
        };
        let mut undefaulted = builtin();
        undefaulted.reclaim_policy = None;
        assert_eq!(comparable(undefaulted), comparable(builtin()));
        let kept: [(&str, Edit); 4] = [
            (
                "operator",
                Box::new(|sc| sc.provisioner = "example.com/nfs".to_owned()),
            ),
            (
                "edited",
                Box::new(|sc| sc.mount_options = vec!["noatime".to_owned()]),
            ),
            (
                "held",
                Box::new(|sc| sc.metadata.finalizers = vec!["review.example/retain".to_owned()]),
            ),
            (
                "labelled",
                Box::new(|sc| {
                    sc.metadata.labels = Some([("team".to_owned(), "ops".to_owned())].into());
                }),
            ),
        ];
        for (what, edit) in kept {
            let live = storage_class(edit);
            assert_eq!(
                decide_ns(&none, ResourceId::StorageClasses, SC, &live),
                Decision::Live,
                "{what}"
            );
        }
        let based = rollback(&[(SC.to_owned(), storage_class(|sc| sc.metadata.uid.clear()))]);
        assert_eq!(
            decide_ns(&based, ResourceId::StorageClasses, SC, &ours),
            Decision::Live
        );
        let other = "/registry/storageclasses/local-path";
        assert_eq!(
            decide_ns(&none, ResourceId::StorageClasses, other, &ours),
            Decision::Live
        );
    }

    /// ROLLBACK-RESIDUE-NODECONFIG: dropped only with RustKube's label and
    /// absent from the baseline.
    #[test]
    fn the_node_config_map_is_dropped_only_when_labelled_and_not_baselined() {
        let ours = node_config(Some(("rustkube.io/addon", "node-config")));
        let mut published = rollback(&[]);
        let node = decode_typed::<ConfigMap>(&ours).unwrap().0;
        let key = rk_apiserver::pipeline::publication::key(&node);
        assert!(matches!(
            decide_ns(&published, ResourceId::ConfigMaps, NODE_CM, &ours),
            Decision::Refuse(_)
        ));
        published.publications.insert(
            key.clone(),
            rk_apiserver::pipeline::publication::record(None, &node, None),
        );
        let Decision::Drop(r) = decide_ns(&published, ResourceId::ConfigMaps, NODE_CM, &ours)
        else {
            panic!("RustKube's node-config must be dropped");
        };
        assert_eq!(r.kind, "ConfigMap");
        let unlabelled = node_config(None);
        assert_eq!(
            decide_ns(&rollback(&[]), ResourceId::ConfigMaps, NODE_CM, &unlabelled),
            Decision::Live
        );
        let mut based = rollback(&[(NODE_CM.to_owned(), node_config(None))]);
        let previous = decode_typed::<ConfigMap>(&node_config(None)).unwrap().0;
        based.publications.insert(
            key,
            rk_apiserver::pipeline::publication::record(Some(&previous), &node, None),
        );
        assert!(matches!(
            decide_ns(&based, ResourceId::ConfigMaps, NODE_CM, &ours),
            Decision::Rewrite(_)
        ));
    }

    #[test]
    fn namespace_ca_requires_complete_history_and_only_publisher_fields() {
        use rk_controller_manager::rootca::{DESCRIPTION, DESCRIPTION_ANNOTATION};
        let key = "/registry/configmaps/team-a/kube-root-ca.crt";
        let mut cm = ConfigMap::default();
        cm.metadata.name = "kube-root-ca.crt".to_owned();
        cm.metadata.namespace = "team-a".to_owned();
        cm.metadata.uid = "uid-ca".to_owned();
        cm.metadata.annotations =
            Some([(DESCRIPTION_ANNOTATION.to_owned(), DESCRIPTION.to_owned())].into());
        cm.data = Some(
            [(
                "ca.crt".to_owned(),
                "-----BEGIN CERTIFICATE-----\nUlVTVEtVQkUtQ0E=\n-----END CERTIFICATE-----"
                    .to_owned(),
            )]
            .into(),
        );
        let check = |rb: &RbacRollback, cm: &ConfigMap| {
            decide_ns(rb, ResourceId::ConfigMaps, key, &json(cm))
        };
        let mut known = rollback(&[]);
        assert!(matches!(check(&known, &cm), Decision::Refuse(_)));
        known.publications.insert(
            rk_apiserver::pipeline::publication::key(&cm),
            rk_apiserver::pipeline::publication::record(None, &cm, None),
        );
        assert!(matches!(check(&known, &cm), Decision::Drop(_)));
        for coverage in [Coverage::Unknown, Coverage::Legacy] {
            let rb = RbacRollback::new(Baseline {
                coverage,
                ..Baseline::default()
            });
            assert!(matches!(check(&rb, &cm), Decision::Refuse(_)));
        }
        cm.metadata.finalizers.push("example.org/hold".to_owned());
        assert!(matches!(check(&known, &cm), Decision::Refuse(_)));
    }
}
