//! The bootstrap policy equals upstream's
//! `plugin/pkg/auth/authorizer/rbac/bootstrappolicy/testdata/*.yaml`
//! (`cluster-roles`, `cluster-role-bindings`, `namespace-roles`,
//! `namespace-role-bindings`; Kubernetes v1.38.0, default feature gates),
//! rule order included. The fixture holds one line per object, rule and
//! subject:
//!
//! ```text
//! <Kind> [<namespace>/]<name> [labels=..] [aggregates=..] [-> <Kind> <role>]
//!   <verbs> [urls=..] [<apiGroups> <resources>] [names=..]
//!   <subject kind> [<namespace>/]<name>
//! ```

use std::collections::BTreeMap;
use std::fmt::Write as _;

use rk_api_meta::ObjectMeta;
use rk_api_rbac::{PolicyRule, RoleRef, Subject};
use rk_authz::bootstrap::{self, AUTOUPDATE_ANNOTATION, BOOTSTRAPPING_LABEL};

const GOLDEN: &str = include_str!("bootstrap_v1_38.txt");

fn qualified(namespace: &str, name: &str) -> String {
    if namespace.is_empty() {
        name.to_owned()
    } else {
        format!("{namespace}/{name}")
    }
}

/// `<Kind> <name>` plus the labels beyond the common bootstrap label.
fn head(kind: &str, meta: &ObjectMeta) -> String {
    let labels = meta.labels.as_ref().expect("bootstrap label");
    assert_eq!(
        labels.get(BOOTSTRAPPING_LABEL).map(String::as_str),
        Some("rbac-defaults")
    );
    let annotations = meta.annotations.as_ref().expect("autoupdate");
    assert_eq!(annotations.len(), 1);
    assert_eq!(
        annotations.get(AUTOUPDATE_ANNOTATION).map(String::as_str),
        Some("true")
    );
    let mut out = format!("{kind} {}", qualified(&meta.namespace, &meta.name));
    let extra: Vec<&str> = labels
        .iter()
        .filter(|(k, _)| *k != BOOTSTRAPPING_LABEL)
        .map(|(k, v)| {
            assert_eq!(v, "true");
            k.as_str()
        })
        .collect();
    if !extra.is_empty() {
        write!(out, " labels={}", extra.join(",")).unwrap();
    }
    out
}

fn rules(rules: Option<&Vec<PolicyRule>>) -> Vec<String> {
    rules
        .into_iter()
        .flatten()
        .map(|r| {
            let mut out = format!("  {}", r.verbs.as_deref().unwrap_or_default().join(","));
            if !r.non_resource_urls.is_empty() {
                write!(out, " urls={}", r.non_resource_urls.join(",")).unwrap();
            }
            if !r.resources.is_empty() {
                let groups: Vec<&str> = r
                    .api_groups
                    .iter()
                    .map(|g| if g.is_empty() { "\"\"" } else { g.as_str() })
                    .collect();
                write!(out, " {} {}", groups.join(","), r.resources.join(",")).unwrap();
            }
            if !r.resource_names.is_empty() {
                write!(out, " names={}", r.resource_names.join(",")).unwrap();
            }
            out
        })
        .collect()
}

fn role_ref(r: &RoleRef) -> String {
    assert_eq!(r.api_group, "rbac.authorization.k8s.io");
    format!(" -> {} {}", r.kind, r.name)
}

fn subjects(subjects: &[Subject]) -> Vec<String> {
    subjects
        .iter()
        .map(|s| {
            let group = if s.kind == "ServiceAccount" {
                ""
            } else {
                "rbac.authorization.k8s.io"
            };
            assert_eq!(s.api_group, group, "{s:?}");
            format!("  {} {}", s.kind, qualified(&s.namespace, &s.name))
        })
        .collect()
}

type Objects = BTreeMap<String, Vec<String>>;

fn ours() -> Objects {
    let mut out = Objects::new();
    for r in bootstrap::cluster_roles() {
        let mut key = head("ClusterRole", &r.metadata);
        if let Some(agg) = &r.aggregation_rule {
            let selected: Vec<&str> = agg
                .cluster_role_selectors
                .iter()
                .flat_map(|s| s.match_labels.iter().flatten())
                .map(|(k, _)| k.as_str())
                .collect();
            write!(key, " aggregates={}", selected.join(",")).unwrap();
        }
        out.insert(key, rules(r.rules.as_ref()));
    }
    for b in bootstrap::cluster_role_bindings() {
        let mut key = head("ClusterRoleBinding", &b.metadata);
        key.push_str(&role_ref(&b.role_ref));
        out.insert(key, subjects(&b.subjects));
    }
    for r in bootstrap::roles() {
        out.insert(head("Role", &r.metadata), rules(r.rules.as_ref()));
    }
    for b in bootstrap::role_bindings() {
        let mut key = head("RoleBinding", &b.metadata);
        key.push_str(&role_ref(&b.role_ref));
        out.insert(key, subjects(&b.subjects));
    }
    out
}

fn golden() -> Objects {
    let mut out = Objects::new();
    let mut key = "";
    for line in GOLDEN.lines() {
        if line.starts_with("  ") {
            out.get_mut(key).expect("object line").push(line.to_owned());
        } else {
            key = line;
            assert!(out.insert(line.to_owned(), Vec::new()).is_none(), "{line}");
        }
    }
    out
}

/// `TestBootstrapClusterRoles`, `TestBootstrapClusterRoleBindings`,
/// `TestBootstrapNamespaceRoles`, `TestBootstrapNamespaceRoleBindings`.
#[test]
fn bootstrap_policy_equals_upstream_v1_38_testdata() {
    let (ours, golden) = (ours(), golden());
    assert_eq!(golden.len(), 59);
    assert_eq!(
        ours.keys().collect::<Vec<_>>(),
        golden.keys().collect::<Vec<_>>()
    );
    for (key, want) in &golden {
        assert_eq!(ours.get(key), Some(want), "{key}");
    }
}
