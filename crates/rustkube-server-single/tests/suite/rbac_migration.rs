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
    KEY_RBAC_MIGRATION_MARKER, KEY_RBAC_PRIVATE_ID_PRESERVED_LEGACY_ROLES,
    LEGACY_ROLE_GARBAGE_COLLECTOR, LEGACY_ROLE_NAMESPACE_CONTROLLER, LEGACY_USER_GARBAGE_COLLECTOR,
    LEGACY_USER_NAMESPACE_CONTROLLER, MIGRATION_V14_PRIVATE_CONTROLLER_IDENTITIES,
    ROLE_CONTROLLER_MANAGER, ROLE_GARBAGE_COLLECTOR, ROLE_NAMESPACE_CONTROLLER,
    ROLE_STORAGE_PROTECTION, ROLE_VOLUME_CONTROLLERS, USER_GARBAGE_COLLECTOR,
    USER_NAMESPACE_CONTROLLER, controller_manager_cluster_role,
    controller_manager_cluster_role_binding, garbage_collector_cluster_role,
    garbage_collector_cluster_role_binding, legacy_v6_garbage_collector_cluster_role,
    legacy_v6_garbage_collector_cluster_role_binding, legacy_v6_namespace_controller_cluster_role,
    legacy_v6_namespace_controller_cluster_role_binding, namespace_controller_cluster_role,
    namespace_controller_cluster_role_binding, storage_protection_cluster_role,
    volume_controllers_cluster_role, volume_controllers_cluster_role_binding,
};
use rustkube_server_single::rbac_migration::{
    controller_manager_rules_r1, controller_manager_rules_v4, controller_manager_rules_v5,
    controller_manager_rules_v8, latest_marker,
};
use rustkube_server_single::volume_controllers::{
    VOLUME_CONTROLLERS_USER, volume_controllers_identity,
};
use serde_json::{Value, json};

use super::served_r2::Https;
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
    const V9: &[u8] = b"v9-volume-controllers";
    const V10: &[u8] = b"v10-device-taint-eviction";
    const V11: &[u8] = b"v11-controllers-rest";
    const V12: &[u8] = b"v12-csr-autoapprove";
    const V13: &[u8] = b"v13-storage-version-migrator";
    const LATEST: &[u8] = MIGRATION_V14_PRIVATE_CONTROLLER_IDENTITIES;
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
            Some(LATEST),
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
            Some(LATEST),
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
            Some(LATEST),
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
            Some(LATEST),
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
            Some(LATEST),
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
            Some(LATEST),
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
            Some(LATEST),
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
            Some(LATEST),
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
            Some(LATEST),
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
            Some(LATEST),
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
            Some(LATEST),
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
            Some(LATEST),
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
            Some(LATEST),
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
            Some(LATEST),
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
            Some(LATEST),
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
            Some(LATEST),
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
            Some(LATEST),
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
            Some(LATEST),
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
            Some(LATEST),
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
            Some(LATEST),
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
            Some(LATEST),
        ),
        case(
            "v8 store: v8 role untouched, v9/v10 grant own roles, latest migrates legacy pairs",
            steady,
            Some(V8),
            &now,
            true,
            true,
            &now,
            true,
            true,
            Some(LATEST),
        ),
        case(
            "v8 store, operator-edited v8 role: preserved by v9, v10, and latest",
            steady,
            Some(V8),
            &rules(&edited(&v8_rules())),
            true,
            true,
            &rules(&edited(&v8_rules())),
            true,
            true,
            Some(LATEST),
        ),
        case(
            "v9 store: v10..v13 grant own roles, latest migrates untouched legacy pairs",
            steady,
            Some(V9),
            &now,
            true,
            true,
            &now,
            true,
            true,
            Some(LATEST),
        ),
        case(
            "v10 store: v11..v13 grant own roles, latest migrates untouched legacy pairs",
            steady,
            Some(V10),
            &now,
            true,
            true,
            &now,
            true,
            true,
            Some(LATEST),
        ),
        case(
            "v11 store: v12..v13 grant own roles, latest migrates untouched legacy pairs",
            steady,
            Some(V11),
            &now,
            true,
            true,
            &now,
            true,
            true,
            Some(LATEST),
        ),
        case(
            "v12 store: v13 grants storage-version-migrator, latest migrates untouched legacy pairs",
            steady,
            Some(V12),
            &now,
            true,
            true,
            &now,
            true,
            true,
            Some(LATEST),
        ),
        case(
            "v13 store: migrates untouched legacy pairs to private identities",
            steady,
            Some(V13),
            &now,
            true,
            true,
            &now,
            true,
            true,
            Some(LATEST),
        ),
        case(
            "steady (latest): nothing is touched",
            steady,
            Some(LATEST),
            &now,
            true,
            true,
            &now,
            true,
            true,
            Some(LATEST),
        ),
        case(
            "steady (latest), operator deleted private identities and upstream system:controller:*: private stay absent, upstream recreated",
            steady,
            Some(LATEST),
            &now,
            true,
            false,
            &now,
            true,
            false,
            Some(LATEST),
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
            Some(LATEST),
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
            Some(LATEST),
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
            Some(LATEST),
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
        let is_legacy_v6_to_v13 = matches!(
            case.marker,
            Some(
                b"v6-controller-identities"
                    | b"v7-storage-protection"
                    | b"v8-workload-controllers"
                    | b"v9-volume-controllers"
                    | b"v10-device-taint-eviction"
                    | b"v11-controllers-rest"
                    | b"v12-csr-autoapprove"
                    | b"v13-storage-version-migrator"
            )
        );
        let is_pre_v6 = matches!(
            case.marker,
            None | Some(
                b"v3-controller-manager" | b"v4-controller-manager" | b"v5-controller-manager"
            )
        );
        if is_legacy_v6_to_v13 {
            // Historical V6..V13 store: legacy `system:controller:*` User-bound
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
                KEY_RBAC_PRIVATE_ID_PRESERVED_LEGACY_ROLES,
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

/// rk-csi-local (R6): the upgrade from a store at the v8 marker
/// (`v8-workload-controllers`) through `v9-volume-controllers` to
/// [`latest_marker`].
///
/// The v9 row only GRANTS the PV binder / attach-detach controllers' own
/// role and binding (created only when absent), so every operator decision
/// survives the upgrade boot and the restart after it: an edited
/// controller-manager role, a revoked storage-protection binding, a
/// pre-created (narrowed) volume-controllers role, and — once v9 is recorded
/// — a deleted or narrowed volume-controllers role / binding.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[allow(clippy::too_many_lines, clippy::cognitive_complexity)]
async fn v8_store_upgrades_to_v9_volume_controllers_preserving_operator_choices() {
    const V8: &[u8] = b"v8-workload-controllers";
    const V9: &[u8] = b"v9-volume-controllers";
    // V10..V12 and the private controller-identity migration run on top and
    // never touch the volume controllers' role.
    assert_eq!(latest_marker(), MIGRATION_V14_PRIVATE_CONTROLLER_IDENTITIES);
    let dir = TempDir::new().unwrap();
    let durable = || {
        let mut cfg = ServerConfig::for_tests(dir.path());
        cfg.storage = StorageMode::Durable;
        cfg
    };
    let template = volume_controllers_cluster_role();
    let granted = RoleState::Rules(template.rules.clone().unwrap());
    // The operator revoked the VolumeAttachment writes (last rule) and
    // added an unrelated read.
    let narrowed = {
        let mut rules = template.rules.clone().unwrap();
        rules.pop();
        rules.push(rule(&["get"], &["example.com"], &["widgets"]));
        RoleState::Rules(rules)
    };
    let edited_cm = {
        let mut rules = v8_rules();
        rules.pop();
        rules.push(rule(&["list"], &["example.com"], &["gadgets"]));
        rules
    };
    let as_role = |state: &RoleState| match state {
        RoleState::Absent => None,
        RoleState::Rules(rules) => {
            let mut r = template.clone();
            r.rules = Some(rules.clone());
            Some(CrObj(r))
        }
    };
    let absent = RoleState::Absent;
    // (name, stored marker, volume role, volume binding, want role, want binding)
    type MigrationCase<'a> = (&'a str, &'a [u8], &'a RoleState, bool, &'a RoleState, bool);
    let cases: [MigrationCase<'_>; 5] = [
        (
            "v8 store: volume role + binding granted once",
            V8,
            &absent,
            false,
            &granted,
            true,
        ),
        (
            "v8 store, operator pre-created a narrowed volume role: kept, binding added",
            V8,
            &narrowed,
            false,
            &narrowed,
            true,
        ),
        (
            "v8 store, operator pre-bound the default role: both kept",
            V8,
            &granted,
            true,
            &granted,
            true,
        ),
        (
            "v9 store, operator revoked role + binding: never recreated",
            V9,
            &absent,
            false,
            &absent,
            false,
        ),
        (
            "v9 store, operator narrowed the volume role: preserved",
            V9,
            &narrowed,
            true,
            &narrowed,
            true,
        ),
    ];

    // Fresh boot: the role and binding exist at their default, latest recorded.
    let mut h = Some(SingleNodeServer::start(durable()).await.unwrap());
    {
        let srv = h.as_ref().unwrap();
        let remote = RemoteClient::from_kubeconfig_file(srv.kubeconfig_path()).unwrap();
        assert_eq!(role_state(&remote, ROLE_VOLUME_CONTROLLERS).await, granted);
        assert!(binding_exists(&remote, ROLE_VOLUME_CONTROLLERS).await);
        assert_eq!(
            bootstrap_and_migration_markers(srv.store()).await,
            (
                Some(MARKER_V3_COMPLETE.to_vec()),
                Some(latest_marker().to_vec()),
            )
        );
    }

    for (name, marker, role, binding, want_role, want_binding) in cases {
        let prev = h.take().unwrap();
        let remote = RemoteClient::from_kubeconfig_file(prev.kubeconfig_path()).unwrap();
        // Operator decisions elsewhere that the v9 row must never touch.
        let mut cm = controller_manager_cluster_role();
        cm.rules = Some(edited_cm.clone());
        Box::pin(set_object(
            &remote,
            ROLE_CONTROLLER_MANAGER,
            Some(CrObj(cm)),
        ))
        .await;
        Box::pin(set_object::<CrObj>(
            &remote,
            ROLE_STORAGE_PROTECTION,
            Some(CrObj(storage_protection_cluster_role())),
        ))
        .await;
        Box::pin(set_object::<CrbObj>(&remote, ROLE_STORAGE_PROTECTION, None)).await;
        // The volume controllers' own role / binding in the case's state.
        Box::pin(set_object(&remote, ROLE_VOLUME_CONTROLLERS, as_role(role))).await;
        Box::pin(set_object(
            &remote,
            ROLE_VOLUME_CONTROLLERS,
            binding.then(|| CrbObj(volume_controllers_cluster_role_binding())),
        ))
        .await;
        prev.store()
            .txn(TxnRequest::put(KEY_RBAC_MIGRATION_MARKER, marker.to_vec()))
            .await
            .unwrap();
        prev.shutdown().await.unwrap();

        for boot in ["upgrade boot", "restart after it"] {
            let cur = SingleNodeServer::start(durable()).await.unwrap();
            let remote = RemoteClient::from_kubeconfig_file(cur.kubeconfig_path()).unwrap();
            assert_eq!(
                role_state(&remote, ROLE_VOLUME_CONTROLLERS).await,
                *want_role,
                "{name}: volume role ({boot})"
            );
            assert_eq!(
                binding_exists(&remote, ROLE_VOLUME_CONTROLLERS).await,
                want_binding,
                "{name}: volume binding ({boot})"
            );
            assert_eq!(
                role_state(&remote, ROLE_CONTROLLER_MANAGER).await,
                RoleState::Rules(edited_cm.clone()),
                "{name}: controller-manager role ({boot})"
            );
            assert_eq!(
                role_state(&remote, ROLE_STORAGE_PROTECTION).await,
                RoleState::Rules(storage_protection_cluster_role().rules.unwrap()),
                "{name}: storage-protection role ({boot})"
            );
            assert!(
                !binding_exists(&remote, ROLE_STORAGE_PROTECTION).await,
                "{name}: revoked storage-protection binding recreated ({boot})"
            );
            assert_eq!(
                bootstrap_and_migration_markers(cur.store()).await,
                (
                    Some(MARKER_V3_COMPLETE.to_vec()),
                    Some(latest_marker().to_vec()),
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

/// Static class of the V9 revocation test: `Immediate`, no provisioner, so
/// only the PV binder (never the local CSI provisioner) can bind its claims.
const V9_STATIC_CLASS: &str = "rm-v9-static";

fn v9_static_pv(name: &str) -> Value {
    json!({
        "apiVersion": "v1",
        "kind": "PersistentVolume",
        "metadata": {"name": name},
        "spec": {
            "capacity": {"storage": "1Gi"},
            "accessModes": ["ReadWriteOnce"],
            "persistentVolumeReclaimPolicy": "Retain",
            "storageClassName": V9_STATIC_CLASS,
            "csi": {"driver": "csi.example.com", "volumeHandle": name},
        },
    })
}

fn v9_static_claim(name: &str) -> Value {
    json!({
        "apiVersion": "v1",
        "kind": "PersistentVolumeClaim",
        "metadata": {"name": name},
        "spec": {
            "storageClassName": V9_STATIC_CLASS,
            "accessModes": ["ReadWriteOnce"],
            "resources": {"requests": {"storage": "1Gi"}},
        },
    })
}

/// `(status.phase, spec.volumeName)` of claim `default/<name>`.
async fn v9_claim_state(admin: &Https, name: &str) -> (String, String) {
    let c = admin
        .get(&format!(
            "/api/v1/namespaces/default/persistentvolumeclaims/{name}"
        ))
        .await
        .expect(200)
        .json;
    (
        c["status"]["phase"].as_str().unwrap_or_default().to_owned(),
        c["spec"]["volumeName"]
            .as_str()
            .unwrap_or_default()
            .to_owned(),
    )
}

/// Waits (up to `within`) until `claim` is `Bound` to `volume` and the
/// volume's `claimRef` names it.
async fn v9_wait_bound(admin: &Https, claim: &str, volume: &str, within: Duration) {
    let deadline = Instant::now() + within;
    loop {
        let (phase, bound_to) = v9_claim_state(admin, claim).await;
        if phase == "Bound" && bound_to == volume {
            break;
        }
        assert!(
            Instant::now() < deadline,
            "{claim}: not bound to {volume} (phase {phase:?}, volumeName {bound_to:?})"
        );
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    let pv = admin
        .get(&format!("/api/v1/persistentvolumes/{volume}"))
        .await
        .expect(200)
        .json;
    assert_eq!(pv["spec"]["claimRef"]["name"], json!(claim), "{pv}");
}

/// HTTP status of `GET` claim `default/<name>` as the volume controllers'
/// identity (the admin impersonating it).
async fn v9_volume_identity_get_claim(remote: &RemoteClient, name: &str) -> Option<i32> {
    let ctx =
        RequestContext::new(Identity::default()).with_impersonate(volume_controllers_identity());
    match remote
        .get_typed::<PvcObj>(
            &ctx,
            NamespaceScope::Namespaced("default".to_owned()),
            name,
            &GetOptions::default(),
        )
        .await
    {
        Ok(_) => Some(200),
        Err(e) => e.status_code(),
    }
}

/// Astra R6 P1: the running PV binder is authorized ONLY through the V9
/// `ClusterRoleBinding/system:rk-volume-controllers` (never through
/// `system:masters` or an authorizer bypass). With controllers enabled:
/// a static claim binds; once the binding is revoked the controllers'
/// identity is denied (`403`), the binder's own writes for a new PV / claim
/// are audited as RBAC denials and the claim stays unbound; restoring the
/// binding lets the binder reconcile and bind it.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[allow(clippy::too_many_lines, clippy::cognitive_complexity)]
async fn v9_volume_controllers_binding_revocation_stops_binding_until_restored() {
    const PROBE_CLAIM: &str = "rm-v9-claim-a";
    const CLAIM: &str = "rm-v9-claim-b";
    const VOLUME: &str = "rm-v9-pv-b";
    let dir = TempDir::new().unwrap();
    let mut cfg = ServerConfig::for_tests(dir.path());
    cfg.storage = StorageMode::Durable;
    cfg.enable_controllers = true;
    let handle = SingleNodeServer::start(cfg).await.unwrap();
    let admin = Https::admin(&handle);
    let remote = RemoteClient::from_kubeconfig_file(handle.kubeconfig_path()).unwrap();
    let crb_path =
        format!("/apis/rbac.authorization.k8s.io/v1/clusterrolebindings/{ROLE_VOLUME_CONTROLLERS}");
    admin.get(&crb_path).await.expect(200);

    // Granted: the binder (running as the volume controllers) binds.
    admin
        .post(
            "/apis/storage.k8s.io/v1/storageclasses",
            &json!({
                "apiVersion": "storage.k8s.io/v1",
                "kind": "StorageClass",
                "metadata": {"name": V9_STATIC_CLASS},
                "provisioner": "kubernetes.io/no-provisioner",
                "reclaimPolicy": "Retain",
                "volumeBindingMode": "Immediate",
            }),
        )
        .await
        .expect(201);
    admin
        .post("/api/v1/persistentvolumes", &v9_static_pv("rm-v9-pv-a"))
        .await
        .expect(201);
    admin
        .post(
            "/api/v1/namespaces/default/persistentvolumeclaims",
            &v9_static_claim(PROBE_CLAIM),
        )
        .await
        .expect(201);
    v9_wait_bound(&admin, PROBE_CLAIM, "rm-v9-pv-a", Duration::from_secs(30)).await;
    assert_eq!(
        v9_volume_identity_get_claim(&remote, PROBE_CLAIM).await,
        Some(200)
    );

    // Pre-create VOLUME before revoking so the binder transitions it to
    // `Available` (required by `find_matching_in`), ensuring the post-revoke
    // claim hits `bind()` -> `update persistentvolumes/rm-v9-pv-b` directly.
    admin
        .post("/api/v1/persistentvolumes", &v9_static_pv(VOLUME))
        .await
        .expect(201);
    wait_until("rm-v9-pv-b becomes Available before revocation", || async {
        admin
            .get(&format!("/api/v1/persistentvolumes/{VOLUME}"))
            .await
            .expect(200)
            .json["status"]["phase"]
            == json!("Available")
    })
    .await;

    // Revoke the V9 binding: the controllers' identity is denied.
    Box::pin(set_object::<CrbObj>(&remote, ROLE_VOLUME_CONTROLLERS, None)).await;
    admin.get(&crb_path).await.expect(404);
    wait_until("volume controllers denied after revocation", || async {
        v9_volume_identity_get_claim(&remote, PROBE_CLAIM).await == Some(403)
    })
    .await;
    let revoked_at = handle
        .audit()
        .snapshot()
        .iter()
        .map(|r| r.seq)
        .max()
        .unwrap_or(0);

    // A new claim matching the Available PV: the binder's own `bind()` path
    // (`get persistentvolumeclaims/rm-v9-claim-b` live-claim re-check, or
    // `update persistentvolumes/rm-v9-pv-b` writing `spec.claimRef`) is
    // RBAC-denied and the claim is not bound while revoked.
    admin
        .post(
            "/api/v1/namespaces/default/persistentvolumeclaims",
            &v9_static_claim(CLAIM),
        )
        .await
        .expect(201);
    let deadline = Instant::now() + Duration::from_secs(30);
    loop {
        let denied = handle.audit().snapshot().iter().any(|r| {
            r.seq > revoked_at
                && r.username == VOLUME_CONTROLLERS_USER
                && r.decision == AuditDecision::Deny
                && r.subresource.is_empty()
                && ((r.verb == "get" && r.resource == "persistentvolumeclaims" && r.name == CLAIM)
                    || (r.verb == "update"
                        && r.resource == "persistentvolumes"
                        && r.name == VOLUME))
        });
        if denied {
            break;
        }
        assert!(
            Instant::now() < deadline,
            "no RBAC-denied volume-controller bind call on {CLAIM}/{VOLUME} after revoking the V9 binding"
        );
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    for _ in 0..20 {
        let (phase, bound_to) = v9_claim_state(&admin, CLAIM).await;
        assert!(
            phase != "Bound" && bound_to.is_empty(),
            "claim bound while the V9 binding is revoked: phase {phase:?}, volumeName {bound_to:?}"
        );
        let pv = admin
            .get(&format!("/api/v1/persistentvolumes/{VOLUME}"))
            .await
            .expect(200)
            .json;
        assert!(pv["spec"]["claimRef"].is_null(), "{pv}");
        tokio::time::sleep(Duration::from_millis(100)).await;
    }

    // Restore the binding: the binder reconciles and binds the claim.
    Box::pin(set_object(
        &remote,
        ROLE_VOLUME_CONTROLLERS,
        Some(CrbObj(volume_controllers_cluster_role_binding())),
    ))
    .await;
    wait_until("volume controllers allowed after restore", || async {
        v9_volume_identity_get_claim(&remote, PROBE_CLAIM).await == Some(200)
    })
    .await;
    v9_wait_bound(&admin, CLAIM, VOLUME, Duration::from_secs(60)).await;
    assert_eq!(
        role_state(&remote, ROLE_VOLUME_CONTROLLERS).await,
        RoleState::Rules(volume_controllers_cluster_role().rules.unwrap())
    );
    handle.shutdown().await.unwrap();
}
