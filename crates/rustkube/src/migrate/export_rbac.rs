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
//! * **`extension-apiserver-authentication`**: its baseline bytes (K3s's
//!   `ClusterAuthenticationTrustController` would otherwise keep trusting
//!   RustKube's front-proxy CA), or nothing when the source had none (K3s
//!   publishes it on start).
//! * **The `local-csi` StorageClass and `rustkube-node-config`**: dropped
//!   when absent from the baseline and marked RustKube's (the class exactly
//!   as bootstrap creates it, provisioner `local.csi.rustkube.io`; the label
//!   `rustkube.io/addon=node-config`); kept as stored otherwise (an
//!   operator's class of that name, the built-in once edited or held by a
//!   finalizer or owner, or anything the baseline holds).
//!
//! * **Every namespace's `kube-root-ca.crt`** (ROLLBACK-RESIDUE-KUBE-ROOT-CA):
//!   dropped when its `ca.crt` is exactly RustKube's cluster CA, baseline or
//!   not, so no pod on K3s builds its in-cluster config (client-go reads
//!   `ca.crt` once) from a CA K3s does not serve; K3s's root-CA publisher
//!   recreates it within seconds, and a pod mounting it before then waits in
//!   `ContainerCreating`. A copy with any other CA goes back as stored.
//!
//! Every drop is reported with its kind, name and reason.
//!
//! Unknown history cannot establish that a labelled grant was generated.

use std::collections::BTreeSet;

use rk_api_meta::{ObjectMeta, TypeMeta};
use rk_apiserver::kind::types::{ConfigMap, StorageClass};
use rk_apiserver::registry::ResourceId;
use rustkube_server_single::control_plane_rbac::{
    AggregationRule, ClusterRole, ClusterRoleBinding, ControlPlaneRbac, PolicyRule, Role,
    RoleBinding, RoleRef, Subject, control_plane_rbac,
};

use super::import_baseline::{Baseline, Coverage, EXTENSION_AUTH_KEY, Owner, Residue, residue};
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
    /// Not exported: RustKube's own residue (reported with its kind, name
    /// and reason).
    Drop(&'static Residue),
    /// A listed name without RustKube's label: exported as stored, reported.
    KeepUnlabelled,
    /// Mandatory reject.
    Refuse(String),
}

/// The baseline, the control-plane list and RustKube's cluster CA a
/// rollback export decides by.
pub(crate) struct RbacRollback {
    baseline: Baseline,
    owned: ControlPlaneRbac,
    cluster_ca: Option<BTreeSet<String>>,
}

/// The certificates of a PEM bundle, each as its base64 body without
/// whitespace (so wrapping and line endings do not matter).
fn pem_certs(pem: &str) -> BTreeSet<String> {
    const BEGIN: &str = "-----BEGIN CERTIFICATE-----";
    const END: &str = "-----END CERTIFICATE-----";
    let mut out = BTreeSet::new();
    let mut rest = pem;
    while let Some((_, after)) = rest.split_once(BEGIN) {
        let Some((body, tail)) = after.split_once(END) else {
            break;
        };
        out.insert(body.split_whitespace().collect());
        rest = tail;
    }
    out
}

/// ROLLBACK-RESIDUE-KUBE-ROOT-CA: RustKube's cluster CA, from the source's
/// live `kube-system/extension-apiserver-authentication` `client-ca-file`
/// (every RustKube API server publishes its cluster CA there; the root-CA
/// publisher writes the same CA into `kube-root-ca.crt`). `None` when the
/// source has no such ConfigMap or no certificate in it.
pub(crate) fn cluster_ca<'a>(
    mut kvs: impl Iterator<Item = (&'a [u8], &'a [u8])>,
) -> Option<BTreeSet<String>> {
    let (_, value) = kvs.find(|(key, _)| *key == EXTENSION_AUTH_KEY.as_bytes())?;
    let (cm, _) = decode_typed::<ConfigMap>(value).ok()?;
    let certs = pem_certs(cm.data.as_ref()?.get("client-ca-file")?);
    (!certs.is_empty()).then_some(certs)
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
        (ResourceId::ConfigMaps, Owner::Label(k, v)) => {
            decode_typed::<ConfigMap>(live).is_ok_and(|(_, d)| has_label(&d.meta, (k, v)))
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

/// Match the writer, including what it cannot remove. Namespaced bootstrap
/// grants and ordinary cluster grants are create-only.
fn rustkube_delta(
    id: ResourceId,
    name: &str,
    base: &View<'_>,
    live: &View<'_>,
    exp: &View<'_>,
    generated: bool,
) -> Result<(), String> {
    use rustkube_server_single::authz::{
        ROLE_BOOTSTRAP, ROLE_NETWORK_POLICY_AGENT, ROLE_NODE_CONTROLLER, ROLE_RBAC_SYNCER,
        ROLE_RESOURCE_CLAIM_CONTROLLER, ROLE_SA_CONTROLLER,
    };
    if live.meta.name != exp.meta.name
        || live.meta.namespace != exp.meta.namespace
        || base.meta.name != live.meta.name
        || base.meta.namespace != live.meta.namespace
        || live.meta.uid.is_empty()
        || (!generated && base.meta.uid != live.meta.uid)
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
    let reconcile = !generated
        && matches!(
            name,
            ROLE_NODE_CONTROLLER
                | ROLE_SA_CONTROLLER
                | ROLE_RESOURCE_CLAIM_CONTROLLER
                | ROLE_NETWORK_POLICY_AGENT
        )
        && !base
            .meta
            .annotations
            .as_ref()
            .and_then(|m| m.get("rbac.authorization.kubernetes.io/autoupdate"))
            .is_some_and(|v| v == "false");
    if let (Some(b), Some(l), Some(e)) = (base.rules, live.rules, exp.rules) {
        let set = |rules: &[PolicyRule]| rules.iter().map(rule_key).collect::<BTreeSet<_>>();
        let (b, l, e) = (set(b), set(l), set(e));
        let cluster = id == ResourceId::ClusterRoles && !generated;
        let rewrite =
            cluster && matches!(name, "system:node" | ROLE_RBAC_SYNCER | ROLE_BOOTSTRAP) && l == e;
        let aggregate = cluster && live.agg.is_some() && live.agg == exp.agg;
        let additive =
            cluster && reconcile && b.is_subset(&l) && l.difference(&b).all(|r| e.contains(r));
        if b != l && !rewrite && !aggregate && !additive {
            return Err("rules".to_owned());
        }
    }
    if base.subjects != live.subjects {
        let binding = id == ResourceId::ClusterRoleBindings && live.role_ref == exp.role_ref;
        let node = binding && name == "system:node";
        let mut added = live.subjects.iter().filter(|s| !base.subjects.contains(s));
        if !binding
            || !base.subjects.iter().all(|s| live.subjects.contains(s))
            || (node && added.clone().count() > 1)
            || !added.all(|s| {
                (reconcile && exp.subjects.contains(s))
                    || (node
                        && s.kind == "User"
                        && s.namespace.is_empty()
                        && s.api_group == "rbac.authorization.k8s.io"
                        && s.name
                            .strip_prefix("system:node:")
                            .is_some_and(|n| !n.is_empty()))
            })
        {
            return Err("subjects".to_owned());
        }
    }
    Ok(())
}

impl RbacRollback {
    pub(crate) fn new(baseline: Baseline, cluster_ca: Option<BTreeSet<String>>) -> Self {
        Self {
            baseline,
            owned: control_plane_rbac(),
            cluster_ca,
        }
    }

    /// Whether the ConfigMap `live` carries exactly RustKube's cluster CA as
    /// its `ca.crt`.
    fn holds_cluster_ca(&self, live: &[u8]) -> bool {
        let Some(ca) = &self.cluster_ca else {
            return false;
        };
        decode_typed::<ConfigMap>(live).is_ok_and(|(cm, _)| {
            cm.data
                .as_ref()
                .and_then(|d| d.get("ca.crt"))
                .is_some_and(|pem| pem_certs(pem) == *ca)
        })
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
            (Owner::ServerTrust, Some(_)) => Decision::Baseline,
            (Owner::ServerTrust, None) => Decision::Drop(entry),
            (Owner::ClusterCa, _) if self.holds_cluster_ca(live) => Decision::Drop(entry),
            (owner, None) if marked(id, owner, live) => Decision::Drop(entry),
            _ => Decision::Live,
        }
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
            return match rustkube_delta(id, name, &exp.view(), &live_obj.view(), &exp.view(), true)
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
        match rustkube_delta(
            id,
            name,
            &base_obj.view(),
            &live_obj.view(),
            &exp.view(),
            false,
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
    use std::collections::BTreeMap;

    use super::*;

    const CR: &str = "/registry/clusterroles/";
    const CRB: &str = "/registry/clusterrolebindings/";

    fn json<M: rk_api_meta::schema::Message>(m: &M) -> Vec<u8> {
        let mut out = Vec::new();
        rk_wire::encode_json(m, &mut out).unwrap();
        out
    }

    fn rollback(base: &[(String, Vec<u8>)]) -> RbacRollback {
        RbacRollback::new(
            Baseline {
                coverage: crate::migrate::import_baseline::Coverage::All,
                objects: base.iter().cloned().collect(),
            },
            None,
        )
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
    fn aggregated_roles_ignore_controller_owned_rules() {
        let key = format!("{CR}admin");
        let mut base = owned_role("admin");
        assert!(base.aggregation_rule.is_some());
        base.rules = Some(vec![rule("get", "pods")]);
        let rb = rollback(&[(key.clone(), json(&base))]);
        let mut live = owned_role("admin");
        live.rules = Some(vec![rule("list", "secrets"), rule("get", "nodes")]);
        assert_eq!(
            decide(&rb, ResourceId::ClusterRoles, &key, &json(&live)),
            Decision::Baseline
        );
    }

    #[test]
    fn the_node_binding_may_gain_the_local_node_user() {
        let key = format!("{CRB}system:node");
        let mut owned = control_plane_rbac()
            .cluster_role_bindings
            .get("system:node")
            .cloned()
            .expect("RustKube writes a system:node binding");
        owned.metadata.uid = "uid-binding".to_owned();
        let mut base = owned.clone();
        base.subjects.clear();
        let rb = rollback(&[(key.clone(), json(&base))]);
        let mut live = owned;
        live.subjects.push(Subject {
            kind: "User".to_owned(),
            api_group: "rbac.authorization.k8s.io".to_owned(),
            name: "system:node:node-a".to_owned(),
            namespace: String::new(),
        });
        assert_eq!(
            decide(&rb, ResourceId::ClusterRoleBindings, &key, &json(&live)),
            Decision::Baseline
        );
        live.subjects.push(Subject {
            kind: "Group".to_owned(),
            api_group: "rbac.authorization.k8s.io".to_owned(),
            name: "user-team".to_owned(),
            namespace: String::new(),
        });
        let Decision::Refuse(why) =
            decide(&rb, ResourceId::ClusterRoleBindings, &key, &json(&live))
        else {
            panic!("a user subject must be refused");
        };
        assert!(why.contains("`subjects`"), "{why}");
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
    fn the_trust_config_map_goes_back_as_its_baseline_or_not_at_all() {
        let live = br#"{"metadata":{"name":"extension-apiserver-authentication"}}"#;
        let rb = rollback(&[(EXTENSION_AUTH_KEY.to_owned(), b"{\"k3s\":1}".to_vec())]);
        let d = rb.decide(
            ResourceId::ConfigMaps,
            EXTENSION_AUTH_KEY,
            "kube-system",
            "extension-apiserver-authentication",
            live,
        );
        assert_eq!(d, Decision::Baseline);
        let rb = rollback(&[]);
        let d = rb.decide(
            ResourceId::ConfigMaps,
            EXTENSION_AUTH_KEY,
            "kube-system",
            "extension-apiserver-authentication",
            live,
        );
        assert!(matches!(d, Decision::Drop(_)));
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
        let mut cm = ConfigMap::default();
        cm.metadata.name = "rustkube-node-config".to_owned();
        cm.metadata.namespace = "kube-system".to_owned();
        cm.metadata.labels =
            label.map(|(k, v)| [(k.to_owned(), v.to_owned())].into_iter().collect());
        cm.data = Some(
            [("clusterDNS".to_owned(), "10.43.0.10".to_owned())]
                .into_iter()
                .collect(),
        );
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
        let Decision::Drop(r) = decide_ns(&rollback(&[]), ResourceId::ConfigMaps, NODE_CM, &ours)
        else {
            panic!("RustKube's node-config must be dropped");
        };
        assert_eq!(r.kind, "ConfigMap");
        let unlabelled = node_config(None);
        assert_eq!(
            decide_ns(&rollback(&[]), ResourceId::ConfigMaps, NODE_CM, &unlabelled),
            Decision::Live
        );
        let based = rollback(&[(NODE_CM.to_owned(), node_config(None))]);
        assert_eq!(
            decide_ns(&based, ResourceId::ConfigMaps, NODE_CM, &ours),
            Decision::Live
        );
    }

    const RUSTKUBE_CA: &str =
        "-----BEGIN CERTIFICATE-----\nUlVTVEtVQkUt\nQ0E=\n-----END CERTIFICATE-----\n";
    const K3S_CA: &str = "-----BEGIN CERTIFICATE-----\nSzNTLUNB\n-----END CERTIFICATE-----\n";

    fn config_map(ns: &str, name: &str, data: &[(&str, &str)]) -> Vec<u8> {
        let mut cm = ConfigMap::default();
        cm.metadata.name = name.to_owned();
        cm.metadata.namespace = ns.to_owned();
        cm.data = Some(
            data.iter()
                .map(|(k, v)| ((*k).to_owned(), (*v).to_owned()))
                .collect(),
        );
        json(&cm)
    }

    /// ROLLBACK-RESIDUE-KUBE-ROOT-CA: a `kube-root-ca.crt` holding exactly
    /// RustKube's cluster CA (learned from the trust ConfigMap) is dropped
    /// in every namespace, baseline or not; another CA, a bundle with more
    /// than RustKube's CA, another ConfigMap name, or a source whose CA is
    /// unknown, is kept as stored.
    #[test]
    fn a_kube_root_ca_with_rustkube_s_cluster_ca_is_dropped_in_any_namespace() {
        let trust = config_map(
            "kube-system",
            "extension-apiserver-authentication",
            &[("client-ca-file", RUSTKUBE_CA)],
        );
        let ca = cluster_ca([(EXTENSION_AUTH_KEY.as_bytes(), trust.as_slice())].into_iter());
        assert_eq!(ca.as_ref().map(BTreeSet::len), Some(1));
        let decide_cm = |rb: &RbacRollback, ns: &str, name: &str, pem: &str| {
            let key = format!("/registry/configmaps/{ns}/{name}");
            rb.decide(
                ResourceId::ConfigMaps,
                &key,
                ns,
                name,
                &config_map(ns, name, &[("ca.crt", pem)]),
            )
        };
        let rb = RbacRollback::new(Baseline::default(), ca.clone());
        let rewrapped = RUSTKUBE_CA.replace('\n', "\r\n");
        for ns in ["default", "team-a"] {
            let Decision::Drop(r) = decide_cm(&rb, ns, "kube-root-ca.crt", &rewrapped) else {
                panic!("{ns}: RustKube's CA must not go back to K3s");
            };
            assert_eq!(r.kind, "ConfigMap");
        }
        let both = format!("{RUSTKUBE_CA}{K3S_CA}");
        for pem in [K3S_CA, both.as_str(), ""] {
            assert_eq!(
                decide_cm(&rb, "default", "kube-root-ca.crt", pem),
                Decision::Live,
                "{pem:?}"
            );
        }
        assert_eq!(
            decide_cm(&rb, "default", "operator-ca", RUSTKUBE_CA),
            Decision::Live
        );
        let unknown = RbacRollback::new(Baseline::default(), None);
        assert_eq!(
            decide_cm(&unknown, "default", "kube-root-ca.crt", RUSTKUBE_CA),
            Decision::Live
        );
        let key = "/registry/configmaps/default/kube-root-ca.crt".to_owned();
        let k3s_copy = config_map("default", "kube-root-ca.crt", &[("ca.crt", K3S_CA)]);
        let based = RbacRollback::new(
            Baseline {
                coverage: crate::migrate::import_baseline::Coverage::All,
                objects: [(key, k3s_copy)].into_iter().collect(),
            },
            ca,
        );
        assert!(matches!(
            decide_cm(&based, "default", "kube-root-ca.crt", RUSTKUBE_CA),
            Decision::Drop(_)
        ));
    }
}
