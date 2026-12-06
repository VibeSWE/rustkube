//! The RBAC migration table (`rustkube_server_single::rbac_migration`)
//! against INDEPENDENT historical fixtures, for every bootstrap plan.
//!
//! `tests/fixtures/rbac/controller-manager-role.<commit>.json` is
//! `ClusterRole/system:rk-controller-manager` exactly as the server built
//! from `<commit>` stored it (recorded from that binary with `kubectl get
//! -o json`; `127db85` is no longer buildable, so its file is the only
//! surviving record of the R1 role). Nothing in these files is derived from
//! today's code, so a frozen literal that drifts from what old servers
//! really wrote fails here.
//!
//! Every case rewinds one durable store to a historical state (bootstrap
//! marker, migration marker, role, binding, controller identities), restarts
//! the server on it — the upgrade boot — and checks what the migration did;
//! one more restart checks the result is stable.

use std::path::Path;

use rk_api_rbac::PolicyRule;
use rustkube_server_single::authz::{
    KEY_RBAC_MIGRATION_MARKER, KEY_RBAC_V9_PRESERVED_LEGACY_CONTROLLER_ROLES,
    LEGACY_ROLE_GARBAGE_COLLECTOR, LEGACY_ROLE_NAMESPACE_CONTROLLER, LEGACY_USER_GARBAGE_COLLECTOR,
    LEGACY_USER_NAMESPACE_CONTROLLER, MIGRATION_V9_PRIVATE_CONTROLLER_IDENTITIES,
    ROLE_CONTROLLER_MANAGER, ROLE_GARBAGE_COLLECTOR, ROLE_NAMESPACE_CONTROLLER,
    USER_GARBAGE_COLLECTOR, USER_NAMESPACE_CONTROLLER, controller_manager_cluster_role,
    controller_manager_cluster_role_binding, garbage_collector_cluster_role,
    garbage_collector_cluster_role_binding, legacy_v6_garbage_collector_cluster_role,
    legacy_v6_garbage_collector_cluster_role_binding, legacy_v6_namespace_controller_cluster_role,
    legacy_v6_namespace_controller_cluster_role_binding, namespace_controller_cluster_role,
    namespace_controller_cluster_role_binding,
};
use rustkube_server_single::rbac_migration::{
    controller_manager_rules_r1, controller_manager_rules_v4, controller_manager_rules_v5,
    controller_manager_rules_v8, latest_marker,
};

use super::*;

fn fixture_role(file: &str) -> ClusterRole {
    let path = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests/fixtures/rbac")
        .join(file);
    let bytes = std::fs::read(&path).unwrap_or_else(|e| panic!("read {}: {e}", path.display()));
    let mut warnings = Vec::new();
    rk_wire::decode(
        &bytes,
        rk_wire::WireFormat::Json,
        &rk_wire::DecodeOptions::default(),
        &mut warnings,
    )
    .unwrap_or_else(|e| panic!("decode {}: {e}", path.display()))
}

fn fixture_rules(file: &str) -> Vec<PolicyRule> {
    let role = fixture_role(file);
    assert_eq!(role.metadata.name, ROLE_CONTROLLER_MANAGER, "{file}");
    role.rules.unwrap()
}

fn rule(verbs: &[&str], groups: &[&str], resources: &[&str]) -> PolicyRule {
    let strs = |v: &[&str]| v.iter().map(|s| (*s).to_owned()).collect::<Vec<_>>();
    PolicyRule {
        verbs: Some(strs(verbs)),
        api_groups: strs(groups),
        resources: strs(resources),
        resource_names: Vec::new(),
        non_resource_urls: Vec::new(),
    }
}

/// The v8 default (marker `v8-workload-controllers`), written out here
/// independently of the server's code: the recorded `bbdcad8` role's
/// garbage-collector / RBAC rules, then the `create`, status-subresource and
/// `*/scale` rules the DaemonSet, StatefulSet, Disruption and NodeLifecycle
/// controllers need on top of the v5 ones.
fn v8_rules() -> Vec<PolicyRule> {
    let mut rules = fixture_rules("controller-manager-role.bbdcad8.json");
    rules.truncate(12);
    rules.extend([
        rule(
            &["create"],
            &[""],
            &["configmaps", "events", "persistentvolumeclaims", "pods"],
        ),
        rule(
            &["create"],
            &["apps"],
            &["controllerrevisions", "replicasets"],
        ),
        rule(&["create"], &["discovery.k8s.io"], &["endpointslices"]),
        rule(&["create"], &["events.k8s.io"], &["events"]),
        rule(
            &["patch", "update"],
            &[""],
            &[
                "namespaces/finalize",
                "namespaces/status",
                "nodes/status",
                "pods/status",
            ],
        ),
        rule(
            &["patch", "update"],
            &["apps"],
            &[
                "daemonsets/status",
                "deployments/status",
                "replicasets/status",
                "statefulsets/status",
            ],
        ),
        rule(&["patch", "update"], &["batch"], &["jobs/status"]),
        rule(
            &["patch", "update"],
            &["policy"],
            &["poddisruptionbudgets/status"],
        ),
        rule(&["get"], &["*"], &["*/scale"]),
    ]);
    rules
}

/// The frozen literals of the table equal what the old servers stored, and
/// the two new roles equal upstream v1.37.3
/// `plugin/pkg/auth/authorizer/rbac/bootstrappolicy/testdata/controller-roles.yaml`.
#[test]
fn frozen_defaults_equal_the_recorded_roles_and_new_roles_equal_upstream() {
    let (r1, v4, v5) = (
        fixture_rules("controller-manager-role.127db85.json"),
        fixture_rules("controller-manager-role.381ebd1.json"),
        fixture_rules("controller-manager-role.bbdcad8.json"),
    );
    assert_eq!(controller_manager_rules_r1(), r1);
    assert_eq!(controller_manager_rules_v4(), v4);
    assert_eq!(controller_manager_rules_v5(), v5);
    assert!(r1 != v4 && v4 != v5 && r1 != v5);
    // This server creates the v8 role: a fresh store and a migrated one hold
    // the same role.
    let v8 = v8_rules();
    assert_eq!(controller_manager_rules_v8(), v8);
    assert!(v8 != v5);
    assert_eq!(controller_manager_cluster_role().rules, Some(v8));

    assert_eq!(
        garbage_collector_cluster_role().rules.unwrap(),
        [
            rule(
                &["delete", "get", "list", "patch", "update", "watch"],
                &["*"],
                &["*"]
            ),
            rule(
                &["create", "patch", "update"],
                &["", "events.k8s.io"],
                &["events"]
            ),
        ]
    );
    assert_eq!(
        namespace_controller_cluster_role().rules.unwrap(),
        [
            rule(&["delete", "get", "list", "watch"], &[""], &["namespaces"]),
            rule(
                &["update"],
                &[""],
                &["namespaces/finalize", "namespaces/status"]
            ),
            rule(
                &["delete", "deletecollection", "get", "list", "watch"],
                &["*"],
                &["*"]
            ),
        ]
    );
    for (binding, role, user) in [
        (
            garbage_collector_cluster_role_binding(),
            ROLE_GARBAGE_COLLECTOR,
            USER_GARBAGE_COLLECTOR,
        ),
        (
            namespace_controller_cluster_role_binding(),
            ROLE_NAMESPACE_CONTROLLER,
            USER_NAMESPACE_CONTROLLER,
        ),
        (
            legacy_v6_garbage_collector_cluster_role_binding(),
            LEGACY_ROLE_GARBAGE_COLLECTOR,
            LEGACY_USER_GARBAGE_COLLECTOR,
        ),
        (
            legacy_v6_namespace_controller_cluster_role_binding(),
            LEGACY_ROLE_NAMESPACE_CONTROLLER,
            LEGACY_USER_NAMESPACE_CONTROLLER,
        ),
    ] {
        assert_eq!(binding.role_ref.name, role);
        assert_eq!(binding.role_ref.kind, "ClusterRole");
        assert_eq!(binding.subjects.len(), 1);
        assert_eq!(binding.subjects[0].kind, "User");
        assert_eq!(binding.subjects[0].name, user);
    }
}

/// The controller-manager role of a store before (or expected after) the
/// upgrade boot.
#[derive(Clone, Debug, PartialEq)]
enum RoleState {
    Absent,
    Rules(Vec<PolicyRule>),
}

struct Case {
    name: &'static str,
    /// Bootstrap marker of the store (which bootstrap plan the boot takes).
    bootstrap: &'static [u8],
    /// Stored migration marker (`None`: never written).
    marker: Option<&'static [u8]>,
    /// `ClusterRole/system:rk-controller-manager` before the boot.
    role: RoleState,
    /// Whether its binding exists before the boot.
    binding: bool,
    /// Whether the GC / Namespace controller roles + bindings exist before.
    identities: bool,
    want_role: RoleState,
    want_binding: bool,
    want_identities: bool,
    want_marker: Option<&'static [u8]>,
}

async fn set_object<T: ResourceObject + Clone>(remote: &RemoteClient, name: &str, want: Option<T>) {
    let ctx = RequestContext::new(Identity::apiserver());
    let existing = remote
        .get_typed::<T>(&ctx, NamespaceScope::Cluster, name, &GetOptions::default())
        .await;
    match (existing, want) {
        (Ok(_), None) => {
            remote
                .delete_typed::<T>(
                    &ctx,
                    NamespaceScope::Cluster,
                    name,
                    &DeleteOptions::default(),
                )
                .await
                .unwrap();
        }
        (Ok(have), Some(mut want)) => {
            want.metadata_mut().resource_version = have.metadata().resource_version.clone();
            remote
                .update_typed(&ctx, &want, &UpdateOptions::default())
                .await
                .unwrap();
        }
        (Err(e), None) => assert!(e.is_not_found(), "{e}"),
        (Err(e), Some(want)) => {
            assert!(e.is_not_found(), "{e}");
            remote
                .create_typed(&ctx, &want, &CreateOptions::default())
                .await
                .unwrap();
        }
    }
}

async fn role_state(remote: &RemoteClient, name: &str) -> RoleState {
    let ctx = RequestContext::new(Identity::apiserver());
    match remote
        .get_typed::<CrObj>(&ctx, NamespaceScope::Cluster, name, &GetOptions::default())
        .await
    {
        Ok(r) => RoleState::Rules(r.0.rules.unwrap_or_default()),
        Err(e) => {
            assert!(e.is_not_found(), "{e}");
            RoleState::Absent
        }
    }
}

async fn binding_exists(remote: &RemoteClient, name: &str) -> bool {
    let ctx = RequestContext::new(Identity::apiserver());
    match remote
        .get_typed::<CrbObj>(&ctx, NamespaceScope::Cluster, name, &GetOptions::default())
        .await
    {
        Ok(_) => true,
        Err(e) => {
            assert!(e.is_not_found(), "{e}");
            false
        }
    }
}

/// Whether BOTH controller identities are fully granted (`None`: mixed).
async fn identities(remote: &RemoteClient) -> Option<bool> {
    let gc = role_state(remote, ROLE_GARBAGE_COLLECTOR).await;
    let ns = role_state(remote, ROLE_NAMESPACE_CONTROLLER).await;
    let bindings = (
        binding_exists(remote, ROLE_GARBAGE_COLLECTOR).await,
        binding_exists(remote, ROLE_NAMESPACE_CONTROLLER).await,
    );
    let granted = RoleState::Rules(garbage_collector_cluster_role().rules.unwrap()) == gc
        && RoleState::Rules(namespace_controller_cluster_role().rules.unwrap()) == ns
        && bindings == (true, true);
    let absent = gc == RoleState::Absent && ns == RoleState::Absent && bindings == (false, false);
    match (granted, absent) {
        (true, _) => Some(true),
        (_, true) => Some(false),
        _ => None,
    }
}

#[allow(clippy::too_many_lines)]
fn cases() -> Vec<Case> {
    const V3: &[u8] = b"v3-controller-manager";
    const V4: &[u8] = b"v4-controller-manager";
    const V5: &[u8] = b"v5-controller-manager";
    const V6: &[u8] = b"v6-controller-identities";
    const V7: &[u8] = b"v7-storage-protection";
    const V8: &[u8] = b"v8-workload-controllers";
    const V9: &[u8] = MIGRATION_V9_PRIVATE_CONTROLLER_IDENTITIES;
    const FUTURE: &[u8] = b"v99-from-the-future";
    let r1 = fixture_rules("controller-manager-role.127db85.json");
    let v4 = fixture_rules("controller-manager-role.381ebd1.json");
    let v5 = fixture_rules("controller-manager-role.bbdcad8.json");
    // An operator narrowed (dropped the last rule) and extended each default.
    let edited = |base: &[PolicyRule]| {
        let mut rules = base.to_vec();
        rules.pop();
        rules.push(rule(&["get"], &["example.com"], &["widgets"]));
        rules
    };
    let rules = |r: &[PolicyRule]| RoleState::Rules(r.to_vec());
    let steady = MARKER_V3_COMPLETE;
    let case = |name,
                bootstrap,
                marker,
                role: &RoleState,
                binding,
                identities,
                want_role: &RoleState,
                want_binding,
                want_identities,
                want_marker| Case {
        name,
        bootstrap,
        marker,
        role: role.clone(),
        binding,
        identities,
        want_role: want_role.clone(),
        want_binding,
        want_identities,
        want_marker,
    };
    // `stored_v5`: the role a `bbdcad8`..v7 server left in the store;
    // `now`: the current (v8) default every untouched role ends at.
    let (absent, now, stored_v5) = (RoleState::Absent, rules(&v8_rules()), rules(&v5));
    vec![
        // --- no migration marker: stores older than `12500f7` -------------
        case(
            "pre-controller-manager store (v3-complete, Steady): granted once",
            steady,
            None,
            &absent,
            false,
            false,
            &now,
            true,
            true,
            Some(V9),
        ),
        case(
            "pre-controller-manager store (v2-complete, MigrateV3): granted once",
            MARKER_V2_COMPLETE,
            None,
            &absent,
            false,
            false,
            &now,
            true,
            true,
            Some(V9),
        ),
        case(
            "127db85 store, untouched R1 role: R1 -> v4 -> v5",
            steady,
            None,
            &rules(&r1),
            true,
            false,
            &now,
            true,
            true,
            Some(V9),
        ),
        case(
            "127db85 store, operator-edited R1 role: preserved",
            steady,
            None,
            &rules(&edited(&r1)),
            true,
            false,
            &rules(&edited(&r1)),
            true,
            true,
            Some(V9),
        ),
        // --- v3 marker: `12500f7` (granted, R1 not upgraded) ---------------
        case(
            "12500f7 store still holding the R1 role: upgraded",
            steady,
            Some(V3),
            &rules(&r1),
            true,
            false,
            &now,
            true,
            true,
            Some(V9),
        ),
        case(
            "12500f7 store with its own (v4) role: v4 -> v5",
            steady,
            Some(V3),
            &rules(&v4),
            true,
            false,
            &now,
            true,
            true,
            Some(V9),
        ),
        case(
            "12500f7 store, role and binding deleted by the operator: not recreated",
            steady,
            Some(V3),
            &absent,
            false,
            false,
            &absent,
            false,
            true,
            Some(V9),
        ),
        case(
            "12500f7 store, operator-edited role: preserved",
            steady,
            Some(V3),
            &rules(&edited(&v4)),
            true,
            false,
            &rules(&edited(&v4)),
            true,
            true,
            Some(V9),
        ),
        // --- v4 marker: `381ebd1` -----------------------------------------
        case(
            "381ebd1 store, untouched v4 role: v4 -> v5",
            steady,
            Some(V4),
            &rules(&v4),
            true,
            false,
            &now,
            true,
            true,
            Some(V9),
        ),
        case(
            "381ebd1 store whose operator put the R1 rules back: preserved (R1 only matches before v4)",
            steady,
            Some(V4),
            &rules(&r1),
            true,
            false,
            &rules(&r1),
            true,
            true,
            Some(V9),
        ),
        case(
            "381ebd1 store, operator-edited role: preserved",
            steady,
            Some(V4),
            &rules(&edited(&v4)),
            true,
            false,
            &rules(&edited(&v4)),
            true,
            true,
            Some(V9),
        ),
        case(
            "381ebd1 store, role deleted by the operator: not recreated",
            steady,
            Some(V4),
            &absent,
            true,
            false,
            &absent,
            true,
            true,
            Some(V9),
        ),
        // --- v5 marker: `bbdcad8` -----------------------------------------
        case(
            "bbdcad8 store: v5 role upgraded to v8, controller identities granted",
            steady,
            Some(V5),
            &stored_v5,
            true,
            false,
            &now,
            true,
            true,
            Some(V9),
        ),
        case(
            "bbdcad8 store whose operator went back to the v4 rules: preserved",
            steady,
            Some(V5),
            &rules(&v4),
            true,
            false,
            &rules(&v4),
            true,
            true,
            Some(V9),
        ),
        case(
            "bbdcad8 store, operator-edited role: preserved",
            steady,
            Some(V5),
            &rules(&edited(&v5)),
            true,
            false,
            &rules(&edited(&v5)),
            true,
            true,
            Some(V9),
        ),
        // --- v6 store: v7 and v8 still to apply ----------------------------
        case(
            "v6 store: advances to v8, its untouched v5 role upgraded",
            steady,
            Some(V6),
            &stored_v5,
            true,
            true,
            &now,
            true,
            true,
            Some(V9),
        ),
        case(
            "v6 store: operator deleted the controller identities and narrowed the role: kept on v8",
            steady,
            Some(V6),
            &rules(&v4),
            false,
            false,
            &rules(&v4),
            false,
            false,
            Some(V9),
        ),
        // --- v7 -> v8 upgrade: the workload controllers' grants ----------
        case(
            "v7 store, untouched v5 role: v5 -> v8",
            steady,
            Some(V7),
            &stored_v5,
            true,
            true,
            &now,
            true,
            true,
            Some(V9),
        ),
        case(
            "v7 store, operator-edited v5 role: preserved",
            steady,
            Some(V7),
            &rules(&edited(&v5)),
            true,
            true,
            &rules(&edited(&v5)),
            true,
            true,
            Some(V9),
        ),
        case(
            "v7 store whose operator went back to the v4 rules: preserved (v4 only matches before v5)",
            steady,
            Some(V7),
            &rules(&v4),
            true,
            true,
            &rules(&v4),
            true,
            true,
            Some(V9),
        ),
        case(
            "v7 store, role deleted by the operator: not recreated",
            steady,
            Some(V7),
            &absent,
            true,
            true,
            &absent,
            true,
            true,
            Some(V9),
        ),
        case(
            "v8 store: migrates untouched V6 pairs to private V9 identities",
            steady,
            Some(V8),
            &now,
            true,
            true,
            &now,
            true,
            true,
            Some(V9),
        ),
        case(
            "v8 store, operator-edited v8 role: preserved, V6 pairs migrated to V9",
            steady,
            Some(V8),
            &rules(&edited(&v8_rules())),
            true,
            true,
            &rules(&edited(&v8_rules())),
            true,
            true,
            Some(V9),
        ),
        case(
            "steady (v9): nothing is touched",
            steady,
            Some(V9),
            &now,
            true,
            true,
            &now,
            true,
            true,
            Some(V9),
        ),
        case(
            "steady (v9), operator deleted private identities and upstream system:controller:*: private stay absent, upstream recreated",
            steady,
            Some(V9),
            &now,
            true,
            false,
            &now,
            true,
            false,
            Some(V9),
        ),
        // --- a marker this server does not know ----------------------------
        case(
            "unknown newer marker: nothing runs, the marker is not rewritten",
            steady,
            Some(FUTURE),
            &rules(&r1),
            false,
            false,
            &rules(&r1),
            false,
            false,
            Some(FUTURE),
        ),
        case(
            "empty marker value: unknown too",
            steady,
            Some(b""),
            &rules(&v4),
            true,
            false,
            &rules(&v4),
            true,
            false,
            Some(b""),
        ),
        // --- full bootstrap resumed over an existing store -----------------
        case(
            "resumed full bootstrap, operator-edited role: preserved",
            MARKER_IN_PROGRESS,
            None,
            &rules(&edited(&v5)),
            true,
            false,
            &rules(&edited(&v5)),
            true,
            true,
            Some(V9),
        ),
        case(
            "resumed full bootstrap started by a 381ebd1 server: v4 -> v5",
            MARKER_IN_PROGRESS,
            None,
            &rules(&v4),
            true,
            false,
            &now,
            true,
            true,
            Some(V9),
        ),
        case(
            "resumed full bootstrap, nothing created yet: created",
            MARKER_IN_PROGRESS,
            None,
            &absent,
            false,
            false,
            &now,
            true,
            true,
            Some(V9),
        ),
        case(
            "resumed full bootstrap under an unknown marker: the role survives",
            MARKER_IN_PROGRESS,
            Some(FUTURE),
            &rules(&edited(&r1)),
            true,
            false,
            &rules(&edited(&r1)),
            true,
            false,
            Some(FUTURE),
        ),
        case(
            "resumed full bootstrap under an unknown marker, deleted role/binding: not recreated",
            MARKER_IN_PROGRESS,
            Some(FUTURE),
            &absent,
            false,
            false,
            &absent,
            false,
            false,
            Some(FUTURE),
        ),
    ]
}

/// Finding 5 (P0): the role migration never overwrites an operator's role.
/// Each historical default is matched only after its own marker, unknown
/// markers stop the migration, and a resumed full bootstrap follows the
/// same rule.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn role_migration_table_preserves_operator_edits_for_every_plan() {
    let dir = TempDir::new().unwrap();
    let durable = || {
        let mut cfg = ServerConfig::for_tests(dir.path());
        cfg.storage = StorageMode::Durable;
        cfg
    };
    let template = controller_manager_cluster_role();

    // Fresh boot (Full plan on an empty store): everything at its current
    // default, the latest marker recorded.
    let mut h = Some(SingleNodeServer::start(durable()).await.unwrap());
    {
        let srv = h.as_ref().unwrap();
        let remote = RemoteClient::from_kubeconfig_file(srv.kubeconfig_path()).unwrap();
        assert_eq!(
            role_state(&remote, ROLE_CONTROLLER_MANAGER).await,
            RoleState::Rules(v8_rules()),
            "fresh"
        );
        assert!(binding_exists(&remote, ROLE_CONTROLLER_MANAGER).await);
        assert_eq!(identities(&remote).await, Some(true), "fresh");
        assert_eq!(
            bootstrap_and_migration_markers(srv.store()).await,
            (
                Some(MARKER_V3_COMPLETE.to_vec()),
                Some(latest_marker().to_vec())
            )
        );
    }

    for case in cases() {
        let name = case.name;
        let prev = h.take().unwrap();
        // Rewind the running store to the historical state.
        let remote = RemoteClient::from_kubeconfig_file(prev.kubeconfig_path()).unwrap();
        let role = match &case.role {
            RoleState::Absent => None,
            RoleState::Rules(rules) => {
                let mut r = template.clone();
                r.rules = Some(rules.clone());
                Some(CrObj(r))
            }
        };
        Box::pin(set_object(&remote, ROLE_CONTROLLER_MANAGER, role)).await;
        Box::pin(set_object(
            &remote,
            ROLE_CONTROLLER_MANAGER,
            case.binding
                .then(|| CrbObj(controller_manager_cluster_role_binding())),
        ))
        .await;
        let on = case.identities;
        let is_legacy_v6_to_v8 = matches!(
            case.marker,
            Some(
                b"v6-controller-identities" | b"v7-storage-protection" | b"v8-workload-controllers"
            )
        );
        let is_pre_v6 = matches!(
            case.marker,
            None | Some(
                b"v3-controller-manager" | b"v4-controller-manager" | b"v5-controller-manager"
            )
        );
        if is_legacy_v6_to_v8 {
            // Historical V6..V8 store: legacy `system:controller:*` User-bound
            // pairs (present iff `on`); private `system:rk-*` did not exist yet.
            Box::pin(set_object(
                &remote,
                LEGACY_ROLE_GARBAGE_COLLECTOR,
                on.then(|| CrObj(legacy_v6_garbage_collector_cluster_role())),
            ))
            .await;
            Box::pin(set_object(
                &remote,
                LEGACY_ROLE_GARBAGE_COLLECTOR,
                on.then(|| CrbObj(legacy_v6_garbage_collector_cluster_role_binding())),
            ))
            .await;
            Box::pin(set_object(
                &remote,
                LEGACY_ROLE_NAMESPACE_CONTROLLER,
                on.then(|| CrObj(legacy_v6_namespace_controller_cluster_role())),
            ))
            .await;
            Box::pin(set_object(
                &remote,
                LEGACY_ROLE_NAMESPACE_CONTROLLER,
                on.then(|| CrbObj(legacy_v6_namespace_controller_cluster_role_binding())),
            ))
            .await;
            for priv_name in [ROLE_GARBAGE_COLLECTOR, ROLE_NAMESPACE_CONTROLLER] {
                Box::pin(set_object::<CrObj>(&remote, priv_name, None)).await;
                Box::pin(set_object::<CrbObj>(&remote, priv_name, None)).await;
            }
        } else if is_pre_v6 {
            // Pre-V6 store: neither legacy V6 nor private V9 identities existed yet.
            for name in [
                LEGACY_ROLE_GARBAGE_COLLECTOR,
                LEGACY_ROLE_NAMESPACE_CONTROLLER,
                ROLE_GARBAGE_COLLECTOR,
                ROLE_NAMESPACE_CONTROLLER,
            ] {
                Box::pin(set_object::<CrObj>(&remote, name, None)).await;
                Box::pin(set_object::<CrbObj>(&remote, name, None)).await;
            }
        } else {
            // V9 or unknown-newer store: private `system:rk-*` match `on`; when
            // `!on` also delete upstream `system:controller:*` to verify Wave 6
            // recreates upstream defaults while deleted private grants stay absent.
            Box::pin(set_object(
                &remote,
                ROLE_GARBAGE_COLLECTOR,
                on.then(|| CrObj(garbage_collector_cluster_role())),
            ))
            .await;
            Box::pin(set_object(
                &remote,
                ROLE_GARBAGE_COLLECTOR,
                on.then(|| CrbObj(garbage_collector_cluster_role_binding())),
            ))
            .await;
            Box::pin(set_object(
                &remote,
                ROLE_NAMESPACE_CONTROLLER,
                on.then(|| CrObj(namespace_controller_cluster_role())),
            ))
            .await;
            Box::pin(set_object(
                &remote,
                ROLE_NAMESPACE_CONTROLLER,
                on.then(|| CrbObj(namespace_controller_cluster_role_binding())),
            ))
            .await;
            if !on {
                for up_name in [
                    LEGACY_ROLE_GARBAGE_COLLECTOR,
                    LEGACY_ROLE_NAMESPACE_CONTROLLER,
                ] {
                    Box::pin(set_object::<CrObj>(&remote, up_name, None)).await;
                    Box::pin(set_object::<CrbObj>(&remote, up_name, None)).await;
                }
            }
        }
        let _ignored = prev
            .store()
            .txn(TxnRequest::delete(
                KEY_RBAC_V9_PRESERVED_LEGACY_CONTROLLER_ROLES,
                None,
            ))
            .await;
        let marker = match case.marker {
            Some(m) => TxnRequest::put(KEY_RBAC_MIGRATION_MARKER, m.to_vec()),
            None => TxnRequest::delete(KEY_RBAC_MIGRATION_MARKER, None),
        };
        prev.store().txn(marker).await.unwrap();
        prev.store()
            .txn(TxnRequest::put(
                KEY_BOOTSTRAP_MARKER,
                case.bootstrap.to_vec(),
            ))
            .await
            .unwrap();
        prev.shutdown().await.unwrap();

        // The upgrade boot, then one more restart: same result both times.
        for boot in ["upgrade boot", "restart after it"] {
            let cur = SingleNodeServer::start(durable()).await.unwrap();
            let remote = RemoteClient::from_kubeconfig_file(cur.kubeconfig_path()).unwrap();
            assert_eq!(
                role_state(&remote, ROLE_CONTROLLER_MANAGER).await,
                case.want_role,
                "{name}: role ({boot})"
            );
            assert_eq!(
                binding_exists(&remote, ROLE_CONTROLLER_MANAGER).await,
                case.want_binding,
                "{name}: binding ({boot})"
            );
            assert_eq!(
                identities(&remote).await,
                Some(case.want_identities),
                "{name}: private controller identities ({boot})"
            );
            // Upstream `system:controller:{generic-garbage-collector,namespace-controller}`
            // are always reconciled by Wave 6 with ServiceAccount subjects.
            for (up_name, sa_name) in [
                (LEGACY_ROLE_GARBAGE_COLLECTOR, "generic-garbage-collector"),
                (LEGACY_ROLE_NAMESPACE_CONTROLLER, "namespace-controller"),
            ] {
                let ctx = RequestContext::new(Identity::apiserver());
                assert!(
                    remote
                        .get_typed::<CrObj>(
                            &ctx,
                            NamespaceScope::Cluster,
                            up_name,
                            &GetOptions::default()
                        )
                        .await
                        .is_ok(),
                    "{name}: upstream ClusterRole/{up_name} must exist ({boot})"
                );
                let crb = remote
                    .get_typed::<CrbObj>(
                        &ctx,
                        NamespaceScope::Cluster,
                        up_name,
                        &GetOptions::default(),
                    )
                    .await
                    .unwrap_or_else(|e| {
                        panic!(
                            "{name}: upstream ClusterRoleBinding/{up_name} must exist ({boot}): {e}"
                        )
                    });
                assert_eq!(
                    crb.0.subjects.len(),
                    1,
                    "{name}: upstream binding {up_name} subjects ({boot}): {:?}",
                    crb.0.subjects
                );
                assert_eq!(crb.0.subjects[0].kind, "ServiceAccount");
                assert_eq!(crb.0.subjects[0].namespace, "kube-system");
                assert_eq!(crb.0.subjects[0].name, sa_name);
            }
            assert_eq!(
                bootstrap_and_migration_markers(cur.store()).await,
                (
                    Some(MARKER_V3_COMPLETE.to_vec()),
                    case.want_marker.map(<[u8]>::to_vec)
                ),
                "{name}: markers ({boot})"
            );
            if boot == "upgrade boot" {
                cur.shutdown().await.unwrap();
            } else {
                h = Some(cur);
            }
        }
    }
    if let Some(last) = h.take() {
        last.shutdown().await.unwrap();
    }
}
