//! ROLLBACK-RBAC-RESIDUE: what a rollback export does with RBAC and with
//! `kube-system/extension-apiserver-authentication`.
//!
//! K3s never removes what RustKube's bootstrap left behind (see
//! [`super::import_baseline`]), so the export returns these objects to the
//! import baseline plus the legitimate changes of the RustKube window:
//!
//! * **RustKube's own grant** — listed in
//!   [`rustkube_server_single::control_plane_rbac`], absent from the baseline,
//!   and labelled `kubernetes.io/bootstrapping=rbac-defaults` as bootstrap
//!   creates it: dropped. A listed name without the label is an object an
//!   administrator created: kept, and reported.
//! * **A built-in object RustKube's bootstrap edited** — listed and in the
//!   baseline, changed only in ways RustKube's bootstrap changes it (rules or
//!   subjects its own default holds, rules its default leaves out removed,
//!   its labels and annotations): exported as its baseline bytes. Any other
//!   change is an administrator's edit RustKube cannot tell apart from its
//!   own, so the export refuses, naming the object and the field.
//! * **Everything else** (an object the baseline holds unchanged, one an
//!   administrator created or changed during the window that RustKube does
//!   not own): exported as it is.
//! * **`extension-apiserver-authentication`**: its baseline bytes (K3s's
//!   `ClusterAuthenticationTrustController` would otherwise keep trusting
//!   RustKube's front-proxy CA), or nothing when the source had none (K3s
//!   publishes it on start).
//!
//! A source without a complete baseline (a cluster RustKube created, never
//! imported) is decided against an empty one: RustKube's labelled grants and
//! the trust ConfigMap are left out, and K3s creates its own defaults on
//! start (`ensureRBACPolicy`, storage_rbac.go:209-212).

use std::collections::BTreeSet;

use rk_api_meta::ObjectMeta;
use rk_apiserver::registry::ResourceId;
use rustkube_server_single::control_plane_rbac::{
    AggregationRule, ClusterRole, ClusterRoleBinding, ControlPlaneRbac, PolicyRule, Role,
    RoleBinding, RoleRef, Subject, control_plane_rbac,
};

use super::import_baseline::{Baseline, EXTENSION_AUTH_KEY};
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
    /// Not exported (the reason is reported as a skip).
    Drop(&'static str),
    /// A listed name without RustKube's label: exported as stored, reported.
    KeepUnlabelled,
    /// Mandatory reject.
    Refuse(String),
}

/// The baseline and the control-plane list a rollback export decides by.
pub(crate) struct RbacRollback {
    baseline: Baseline,
    owned: ControlPlaneRbac,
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

fn kind(id: ResourceId) -> &'static str {
    match id {
        ResourceId::ClusterRoles => "ClusterRole",
        ResourceId::ClusterRoleBindings => "ClusterRoleBinding",
        ResourceId::Roles => "Role",
        _ => "RoleBinding",
    }
}

fn labelled(meta: &ObjectMeta) -> bool {
    meta.labels
        .as_ref()
        .and_then(|l| l.get(BOOTSTRAPPING.0))
        .is_some_and(|v| v == BOOTSTRAPPING.1)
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

fn subject_key(s: &Subject) -> String {
    format!("{}|{}|{}|{}", s.kind, s.api_group, s.namespace, s.name)
}

/// Whether `live` differs from `base` only as RustKube's bootstrap changes
/// a built-in object whose default is `exp`; else the first field that
/// differs otherwise.
fn rustkube_delta(
    name: &str,
    base: &View<'_>,
    live: &View<'_>,
    exp: &View<'_>,
) -> Result<(), String> {
    for (field, b, l, e) in [
        (
            "labels",
            &base.meta.labels,
            &live.meta.labels,
            &exp.meta.labels,
        ),
        (
            "annotations",
            &base.meta.annotations,
            &live.meta.annotations,
            &exp.meta.annotations,
        ),
    ] {
        let (b, l, e) = (b.as_ref(), l.as_ref(), e.as_ref());
        let get = |m: Option<&std::collections::BTreeMap<String, String>>, k: &str| {
            m.and_then(|m| m.get(k)).cloned()
        };
        let keys: BTreeSet<&String> = b.into_iter().chain(l).flat_map(|m| m.keys()).collect();
        for k in keys {
            let lv = get(l, k);
            if get(b, k) != lv && (lv.is_none() || get(e, k) != lv) {
                return Err(format!("metadata.{field}[{k}]"));
            }
        }
    }
    if base.meta.owner_references != live.meta.owner_references {
        return Err("metadata.ownerReferences".to_owned());
    }
    if base.meta.finalizers != live.meta.finalizers {
        return Err("metadata.finalizers".to_owned());
    }
    if base.agg != live.agg && live.agg != exp.agg {
        return Err("aggregationRule".to_owned());
    }
    // An aggregated role's rules belong to the aggregation controller
    // (upstream recomputes them from the selectors on K3s as well).
    let aggregated = base.agg.is_some() && live.agg.is_some();
    if let (Some(b), Some(l), Some(e), false) = (base.rules, live.rules, exp.rules, aggregated) {
        let set = |v: &[PolicyRule]| v.iter().map(rule_key).collect::<BTreeSet<_>>();
        let (b, l, e) = (set(b), set(l), set(e));
        if l.difference(&b).any(|r| !e.contains(r)) || b.difference(&l).any(|r| e.contains(r)) {
            return Err("rules".to_owned());
        }
    }
    let set = |v: &[Subject]| v.iter().map(subject_key).collect::<BTreeSet<_>>();
    let (b, l, e) = (set(base.subjects), set(live.subjects), set(exp.subjects));
    // `system:node` is bound to the local node's user, which the list
    // leaves out (it is per node).
    let node_user = |s: &String| {
        name == "system:node" && s.starts_with("User|rbac.authorization.k8s.io||system:node:")
    };
    if l.difference(&b).any(|s| !e.contains(s) && !node_user(s))
        || b.difference(&l).any(|s| e.contains(s))
    {
        return Err("subjects".to_owned());
    }
    if base.role_ref != live.role_ref && live.role_ref != exp.role_ref {
        return Err("roleRef".to_owned());
    }
    Ok(())
}

impl RbacRollback {
    pub(crate) fn new(baseline: Baseline) -> Self {
        Self {
            baseline,
            owned: control_plane_rbac(),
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
        if key == EXTENSION_AUTH_KEY {
            return if base.is_some() {
                Decision::Baseline
            } else {
                Decision::Drop("RustKube's front-proxy trust; K3s publishes its own on start")
            };
        }
        let (Some(live_obj), Some(exp)) = (Obj::decode(id, live), self.expected(id, ns, name))
        else {
            return Decision::Live;
        };
        let Some(base) = base else {
            return if labelled(live_obj.view().meta) {
                Decision::Drop("RustKube control-plane RBAC, absent from the import baseline")
            } else {
                Decision::KeepUnlabelled
            };
        };
        let Some(base_obj) = Obj::decode(id, base) else {
            return Decision::Refuse("its import baseline record does not decode".to_owned());
        };
        match rustkube_delta(name, &base_obj.view(), &live_obj.view(), &exp.view()) {
            Ok(()) => Decision::Baseline,
            Err(field) => {
                let obj = if ns.is_empty() {
                    format!("{}/{name}", kind(id))
                } else {
                    format!("{}/{ns}/{name}", kind(id))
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
        RbacRollback::new(Baseline {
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
        control_plane_rbac()
            .cluster_roles
            .get(name)
            .unwrap()
            .clone()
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
        let owned = control_plane_rbac()
            .cluster_role_bindings
            .get("system:node")
            .cloned()
            .expect("RustKube writes a system:node binding");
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
}
