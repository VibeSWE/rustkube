//! `apps/v1` defaulting idempotence, `DEFAULTS` agreement, validation
//! boundaries and Deployment wire round trips.

#[path = "../../rk-api-core/tests/support/fixtures.rs"]
mod fixtures;
#[path = "../../rk-api-core/tests/support/wire.rs"]
mod wire;

use proptest::prelude::*;
use rk_api_apps::apps_v1::{
    self, DaemonSet, DaemonSetSpec, Deployment, DeploymentSpec, DeploymentStrategy, ReplicaSet,
    ReplicaSetSpec, RollingUpdateDaemonSet, RollingUpdateDeployment,
    RollingUpdateStatefulSetStrategy, StatefulSet, StatefulSetSpec, StatefulSetUpdateStrategy,
};
use rk_api_apps::defaults::{
    apply_defaults_daemon_set, apply_defaults_deployment, apply_defaults_replica_set,
    apply_defaults_stateful_set,
};
use rk_api_apps::validation::{
    ErrorList, FieldError, FieldErrorType as T, validate_daemon_set, validate_daemon_set_update,
    validate_deployment, validate_deployment_update, validate_replica_set,
    validate_replica_set_update, validate_stateful_set, validate_stateful_set_update,
};
use rk_api_core::core_v1::{
    PersistentVolumeClaim, PodTemplateSpec, TypedLocalObjectReference, TypedObjectReference,
    VolumeMount,
};
use rk_api_core::validation::POD_DELETION_COST;
use rk_api_meta::{IntOrString, LabelSelector, TypeMeta};

fn tables() -> wire::Tables {
    wire::Tables {
        defaults: &apps_v1::DEFAULTS,
        name: apps_v1::name,
    }
}

fn selector() -> Option<Box<LabelSelector>> {
    Some(Box::new(LabelSelector {
        match_labels: Some(fixtures::map(&[("app", "web")])),
        ..LabelSelector::default()
    }))
}

fn deployment() -> Deployment {
    let mut d = Deployment {
        type_meta: Deployment::type_meta(),
        metadata: fixtures::meta("web", "default", &[("app", "web")]),
        spec: DeploymentSpec {
            selector: selector(),
            template: fixtures::pod_template(),
            ..DeploymentSpec::default()
        },
        ..Deployment::default()
    };
    apply_defaults_deployment(&mut d);
    d
}

fn replica_set() -> ReplicaSet {
    let mut rs = ReplicaSet {
        metadata: fixtures::meta("web-1", "default", &[]),
        spec: ReplicaSetSpec {
            selector: selector(),
            template: fixtures::pod_template(),
            ..ReplicaSetSpec::default()
        },
        ..ReplicaSet::default()
    };
    apply_defaults_replica_set(&mut rs);
    rs
}

fn daemon_set() -> DaemonSet {
    let mut d = DaemonSet {
        metadata: fixtures::meta("agent", "kube-system", &[]),
        spec: DaemonSetSpec {
            selector: selector(),
            template: fixtures::pod_template(),
            ..DaemonSetSpec::default()
        },
        ..DaemonSet::default()
    };
    apply_defaults_daemon_set(&mut d);
    d
}

fn stateful_set() -> StatefulSet {
    let mut template = fixtures::pod_template();
    if let Some(c) = template
        .spec
        .containers
        .as_mut()
        .and_then(|c| c.first_mut())
    {
        c.volume_mounts.push(VolumeMount {
            name: "data".into(),
            mount_path: "/var/lib/web".into(),
            ..VolumeMount::default()
        });
    }
    // Overwritten by the controller (`initIdentity`), so never validated.
    template.spec.hostname = "Not_A_Hostname".into();
    let mut claim = PersistentVolumeClaim {
        metadata: fixtures::meta("data", "", &[]),
        ..PersistentVolumeClaim::default()
    };
    claim.spec.access_modes = vec!["ReadWriteOnce".into()];
    claim.spec.resources.requests = Some(fixtures::resources(&[("storage", "1Gi")]));
    let mut ss = StatefulSet {
        type_meta: StatefulSet::type_meta(),
        metadata: fixtures::meta("web", "default", &[("app", "web")]),
        spec: StatefulSetSpec {
            selector: selector(),
            template,
            service_name: "web".into(),
            volume_claim_templates: vec![claim],
            ..StatefulSetSpec::default()
        },
        ..StatefulSet::default()
    };
    apply_defaults_stateful_set(&mut ss);
    ss
}

#[track_caller]
fn assert_only(errs: &ErrorList, ty: T, field: &str) {
    assert!(errs.contains(ty, field), "missing {ty:?} {field} in {errs}");
    assert!(
        errs.iter().all(|e| e.field == field),
        "unexpected extra errors: {errs}"
    );
}

fn int_or_pct() -> impl Strategy<Value = Option<IntOrString>> {
    prop::option::of(prop_oneof![
        (0_i32..5).prop_map(IntOrString::from),
        "[0-9]{1,2}%".prop_map(|s| IntOrString::from(s.as_str()))
    ])
}

fn twice<T: Clone + PartialEq + std::fmt::Debug>(
    mut v: T,
    f: fn(&mut T),
) -> Result<T, TestCaseError> {
    f(&mut v);
    let once = v.clone();
    f(&mut v);
    prop_assert_eq!(&v, &once);
    Ok(once)
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(128))]

    #[test]
    fn workload_defaulting_is_idempotent(
        replicas in prop::option::of(0_i32..10),
        strategy in prop::sample::select(vec!["", "Recreate", "RollingUpdate", "OnDelete"]),
        mu in int_or_pct(),
        ms in int_or_pct(),
        history in prop::option::of(0_i32..20),
    ) {
        let mut d = Deployment::default();
        d.spec.replicas = replicas;
        d.spec.revision_history_limit = history;
        d.spec.strategy.type_ = strategy.to_owned();
        if mu.is_some() || ms.is_some() {
            d.spec.strategy.rolling_update = Some(Box::new(RollingUpdateDeployment { max_unavailable: mu.clone(), max_surge: ms.clone() }));
        }
        let d = twice(d, apply_defaults_deployment)?;
        prop_assert_eq!(d.spec.replicas, Some(replicas.unwrap_or(1)));
        let rs = twice(ReplicaSet { spec: ReplicaSetSpec { replicas, ..ReplicaSetSpec::default() }, ..ReplicaSet::default() }, apply_defaults_replica_set)?;
        prop_assert_eq!(rs.spec.replicas, Some(replicas.unwrap_or(1)));
        let mut ds = DaemonSet::default();
        ds.spec.update_strategy.type_ = strategy.to_owned();
        if mu.is_some() {
            ds.spec.update_strategy.rolling_update = Some(Box::new(RollingUpdateDaemonSet { max_unavailable: mu, max_surge: ms }));
        }
        twice(ds, apply_defaults_daemon_set)?;
        let mut ss = StatefulSet::default();
        ss.spec.replicas = replicas;
        twice(ss, apply_defaults_stateful_set)?;
    }
}

#[test]
fn defaults_agree_with_generated_table() {
    let mut checked = 0;
    let mut d = Deployment::default();
    apply_defaults_deployment(&mut d);
    let mut ds = DaemonSet::default();
    apply_defaults_daemon_set(&mut ds);
    let mut rs = ReplicaSet::default();
    apply_defaults_replica_set(&mut rs);
    let mut ss = StatefulSet::default();
    apply_defaults_stateful_set(&mut ss);
    for audit in [
        wire::audit_defaults(&d, tables()),
        wire::audit_defaults(&ds, tables()),
        wire::audit_defaults(&rs, tables()),
        wire::audit_defaults(&ss, tables()),
    ] {
        assert!(audit.mismatches.is_empty(), "{:#?}", audit.mismatches);
        checked += audit.checked.len();
    }
    assert!(checked >= 18, "only {checked} rows checked");
}

#[test]
fn valid_workloads_pass() {
    assert!(
        validate_deployment(&deployment()).is_empty(),
        "{}",
        validate_deployment(&deployment())
    );
    assert!(
        validate_daemon_set(&daemon_set()).is_empty(),
        "{}",
        validate_daemon_set(&daemon_set())
    );
    let rs = replica_set();
    assert!(
        validate_replica_set(&rs).is_empty(),
        "{}",
        validate_replica_set(&rs)
    );
}

#[test]
fn deployment_boundaries() {
    let with = |f: fn(&mut Deployment)| {
        let mut d = deployment();
        f(&mut d);
        validate_deployment(&d)
    };
    assert_only(
        &with(|d| d.spec.replicas = Some(-1)),
        T::Invalid,
        "spec.replicas",
    );
    // `LabelSelectorAsSelector(nil)` is `labels.Nothing()`, so a missing
    // selector also fails the template-labels match, as upstream.
    let errs = with(|d| d.spec.selector = None);
    assert!(errs.contains(T::Required, "spec.selector"), "{errs}");
    assert!(
        errs.contains(T::Invalid, "spec.template.metadata.labels"),
        "{errs}"
    );
    assert_eq!(errs.len(), 2, "{errs}");
    assert_only(
        &with(|d| d.spec.selector = Some(Box::default())),
        T::Invalid,
        "spec.selector",
    );
    assert_only(
        &with(|d| d.spec.template.metadata.labels = Some(fixtures::map(&[("app", "db")]))),
        T::Invalid,
        "spec.template.metadata.labels",
    );
    assert_only(
        &with(|d| d.spec.template.spec.restart_policy = "OnFailure".into()),
        T::NotSupported,
        "spec.template.spec.restartPolicy",
    );
    assert_only(
        &with(|d| d.spec.template.spec.active_deadline_seconds = Some(5)),
        T::Forbidden,
        "spec.template.spec.activeDeadlineSeconds",
    );
    assert_only(
        &with(|d| {
            d.spec.strategy = DeploymentStrategy {
                type_: "Recreate".into(),
                rolling_update: Some(Box::default()),
            }
        }),
        T::Forbidden,
        "spec.strategy.rollingUpdate",
    );
    assert!(
        with(|d| d.spec.strategy = DeploymentStrategy {
            type_: "Recreate".into(),
            rolling_update: None
        })
        .is_empty()
    );
    assert_only(
        &with(|d| d.spec.strategy.type_ = "BlueGreen".into()),
        T::NotSupported,
        "spec.strategy",
    );
    assert_only(
        &with(|d| {
            d.spec.strategy.rolling_update = Some(Box::new(RollingUpdateDeployment {
                max_unavailable: Some(IntOrString::from(0)),
                max_surge: Some(IntOrString::from("0%")),
            }));
        }),
        T::Invalid,
        "spec.strategy.rollingUpdate.maxUnavailable",
    );
    assert_only(
        &with(|d| {
            d.spec.strategy.rolling_update = Some(Box::new(RollingUpdateDeployment {
                max_unavailable: Some(IntOrString::from("101%")),
                max_surge: Some(IntOrString::from(1)),
            }));
        }),
        T::Invalid,
        "spec.strategy.rollingUpdate.maxUnavailable",
    );
    assert!(
        with(
            |d| d.spec.strategy.rolling_update = Some(Box::new(RollingUpdateDeployment {
                max_unavailable: Some(IntOrString::from("100%")),
                max_surge: Some(IntOrString::from(0))
            }))
        )
        .is_empty()
    );
    assert_only(
        &with(|d| d.spec.min_ready_seconds = 600),
        T::Invalid,
        "spec.progressDeadlineSeconds",
    );
    assert!(with(|d| d.spec.min_ready_seconds = 599).is_empty());
}

/// `validateDelegationAnnotations(Update)` of v1.38
/// (`TestValidateDelegationAnnotationsCreate` / `...Update`): ungated, on
/// Deployments and ReplicaSets.
#[test]
fn delegation_annotations() {
    const WORKLOAD: &str = "scheduling.k8s.io/workload-name";
    const TEMPLATE: &str = "scheduling.k8s.io/group-template-name";
    let bodies = |errs: ErrorList| -> Vec<String> {
        errs.iter()
            .map(|e| format!("{}: {}", e.field, e.body()))
            .collect()
    };
    let with = |pairs: &[(&str, &str)]| {
        let mut d = deployment();
        d.metadata.annotations = Some(fixtures::map(pairs));
        let mut rs = replica_set();
        rs.metadata.annotations = Some(fixtures::map(pairs));
        (d, rs)
    };
    for ok in [
        &[][..],
        &[(WORKLOAD, "w"), (TEMPLATE, "t")],
        &[("scheduling.k8s.io/parent-compositepodgroup", "")],
    ] {
        let (d, rs) = with(ok);
        assert_eq!(bodies(validate_deployment(&d)), Vec::<String>::new());
        assert_eq!(bodies(validate_replica_set(&rs)), Vec::<String>::new());
    }

    let (half, half_rs) = with(&[(WORKLOAD, "w")]);
    let want = [
        "metadata.annotations[scheduling.k8s.io/group-template-name]: Required value: \
         must be set to a non-empty value when scheduling.k8s.io/workload-name or \
         scheduling.k8s.io/group-template-name is set",
    ];
    assert_eq!(bodies(validate_deployment(&half)), want);
    assert_eq!(bodies(validate_replica_set(&half_rs)), want);

    let (old, old_rs) = with(&[(WORKLOAD, "w"), (TEMPLATE, "t")]);
    let want = [
        "metadata.annotations[scheduling.k8s.io/group-template-name]: \
         Invalid value: \"\": field is immutable",
    ];
    assert_eq!(bodies(validate_deployment_update(&half, &old)), want);
    assert_eq!(bodies(validate_replica_set_update(&half_rs, &old_rs)), want);
    // An already stored half pair is not checked again.
    assert_eq!(
        bodies(validate_deployment_update(&half, &half)),
        Vec::<String>::new()
    );
}

#[test]
fn selectors_are_immutable() {
    let old = deployment();
    let mut new = old.clone();
    new.spec.selector = Some(Box::new(LabelSelector {
        match_labels: Some(fixtures::map(&[("app", "web"), ("tier", "x")])),
        ..LabelSelector::default()
    }));
    new.spec.template.metadata.labels = Some(fixtures::map(&[("app", "web"), ("tier", "x")]));
    assert_only(
        &validate_deployment_update(&new, &old),
        T::Immutable,
        "spec.selector",
    );
    let old = daemon_set();
    let mut new = old.clone();
    new.spec.selector = None;
    let errs = validate_daemon_set_update(&new, &old);
    assert!(errs.contains(T::Immutable, "spec.selector"), "{errs}");
}

#[test]
fn daemon_set_boundaries() {
    let with = |f: fn(&mut DaemonSet)| {
        let mut d = daemon_set();
        f(&mut d);
        validate_daemon_set(&d)
    };
    assert_only(
        &with(|d| {
            d.spec.update_strategy.rolling_update = Some(Box::new(RollingUpdateDaemonSet {
                max_unavailable: Some(IntOrString::from(1)),
                max_surge: Some(IntOrString::from(1)),
            }));
        }),
        T::Invalid,
        "spec.updateStrategy.rollingUpdate.maxSurge",
    );
    assert_only(
        &with(|d| {
            d.spec.update_strategy.rolling_update = Some(Box::new(RollingUpdateDaemonSet {
                max_unavailable: Some(IntOrString::from(0)),
                max_surge: Some(IntOrString::from(0)),
            }));
        }),
        T::Required,
        "spec.updateStrategy.rollingUpdate.maxUnavailable",
    );
    assert_only(
        &with(|d| d.spec.template.spec.active_deadline_seconds = Some(1)),
        T::Invalid,
        "spec.template.spec.activeDeadlineSeconds",
    );
    assert_only(
        &with(|d| d.spec.selector = Some(Box::default())),
        T::Invalid,
        "spec.selector",
    );
}

#[test]
fn stateful_set_defaults_claim_templates() {
    let ss = stateful_set();
    let claim = ss
        .spec
        .volume_claim_templates
        .first()
        .cloned()
        .unwrap_or_default();
    assert_eq!(claim.spec.volume_mode.as_deref(), Some("Filesystem"));
    assert_eq!(claim.status.phase, "Pending");
    let mut again = ss.clone();
    apply_defaults_stateful_set(&mut again);
    assert_eq!(again, ss);
    let audit = wire::audit_defaults(&ss, tables());
    assert!(audit.mismatches.is_empty(), "{:#?}", audit.mismatches);
}

/// The errors of the valid StatefulSet after `f` changed it.
fn changed_stateful_set(f: fn(&mut StatefulSet)) -> ErrorList {
    let mut s = stateful_set();
    f(&mut s);
    validate_stateful_set(&s)
}

#[test]
fn stateful_set_boundaries() {
    let ok = stateful_set();
    assert!(
        validate_stateful_set(&ok).is_empty(),
        "{}",
        validate_stateful_set(&ok)
    );
    let with = changed_stateful_set;
    assert_only(
        &with(|s| s.metadata.name = "web.v1".into()),
        T::Invalid,
        "metadata.name",
    );
    assert_only(
        &with(|s| s.spec.replicas = Some(-1)),
        T::Invalid,
        "spec.replicas",
    );
    assert_only(
        &with(|s| s.spec.service_name = "Web_Svc".into()),
        T::Invalid,
        "spec.serviceName",
    );
    assert_only(
        &with(|s| s.spec.pod_management_policy = "Eager".into()),
        T::Invalid,
        "spec.podManagementPolicy",
    );
    assert_only(
        &with(|s| s.spec.template.metadata.labels = Some(fixtures::map(&[("app", "db")]))),
        T::Invalid,
        "spec.template.metadata.labels",
    );
    assert_only(
        &with(|s| s.spec.selector = Some(Box::default())),
        T::Invalid,
        "spec.selector",
    );
    assert_only(
        &with(|s| s.spec.template.spec.restart_policy = "Never".into()),
        T::NotSupported,
        "spec.template.spec.restartPolicy",
    );
    assert_only(
        &with(|s| {
            if let Some(p) = s.spec.persistent_volume_claim_retention_policy.as_mut() {
                p.when_scaled = "Keep".into();
            }
        }),
        T::NotSupported,
        "spec.persistentVolumeClaimRetentionPolicy.whenScaled",
    );
    // Claim templates are validated, and their volumes back the mounts.
    assert_only(
        &with(|s| {
            s.spec
                .volume_claim_templates
                .iter_mut()
                .for_each(|c| c.spec.access_modes.clear());
        }),
        T::Required,
        "spec.volumeClaimTemplates[0].spec.accessModes",
    );
    assert_only(
        &with(|s| {
            s.spec
                .volume_claim_templates
                .iter_mut()
                .for_each(|c| c.spec.resources.requests = None);
        }),
        T::Required,
        "spec.volumeClaimTemplates[0].spec.resources[storage]",
    );
    assert_only(
        &with(|s| s.spec.volume_claim_templates.clear()),
        T::NotFound,
        "spec.template.spec.containers[0].volumeMounts[1].name",
    );
}

#[test]
fn stateful_set_update_strategy_boundaries() {
    let with = changed_stateful_set;
    // `StatefulSetRecreateStrategy` is on by default since v1.38
    // (`pkg/features/kube_features.go`), so `Recreate` is a known type.
    let errs = with(|s| s.spec.update_strategy.type_ = "Rolling".into());
    assert_only(&errs, T::Invalid, "spec.updateStrategy");
    assert_eq!(
        errs.as_slice().first().map(FieldError::body).as_deref(),
        Some(
            r#"Invalid value: {"Type":"Rolling","RollingUpdate":{"Partition":0,"MaxUnavailable":1}}: must be 'RollingUpdate', 'OnDelete', or 'Recreate'"#
        )
    );
    assert!(
        with(|s| s.spec.update_strategy = StatefulSetUpdateStrategy {
            type_: "Recreate".into(),
            ..Default::default()
        })
        .is_empty()
    );
    assert_only(
        &with(|s| s.spec.update_strategy.type_ = "Recreate".into()),
        T::Invalid,
        "spec.updateStrategy.rollingUpdate",
    );
    assert_only(
        &with(|s| s.spec.update_strategy.type_ = "OnDelete".into()),
        T::Invalid,
        "spec.updateStrategy.rollingUpdate",
    );
    assert!(
        with(|s| s.spec.update_strategy = StatefulSetUpdateStrategy {
            type_: "OnDelete".into(),
            rolling_update: None,
        })
        .is_empty()
    );
    let errs = with(|s| {
        s.spec.update_strategy.rolling_update = Some(Box::new(RollingUpdateStatefulSetStrategy {
            partition: Some(-1),
            max_unavailable: Some(IntOrString::from(0)),
        }));
    });
    assert!(
        errs.contains(T::Invalid, "spec.updateStrategy.rollingUpdate.partition"),
        "{errs}"
    );
    assert!(
        errs.contains(
            T::Invalid,
            "spec.updateStrategy.rollingUpdate.maxUnavailable"
        ),
        "{errs}"
    );
}

/// `getPercentValue` / `IntOrString.IntValue` keep the value `strconv.Atoi`
/// clamps to on overflow, so an oversized percentage is more than 100%, not 0.
#[test]
fn oversized_percentages_are_clamped_not_zero() {
    const HUGE: &str = "99999999999999999999%";
    let bodies = |errs: &ErrorList, field: &str| -> Vec<String> {
        assert!(errs.iter().all(|e| e.field == field), "{errs}");
        errs.iter().map(FieldError::body).collect()
    };
    let too_big = format!("Invalid value: \"{HUGE}\": must not be greater than 100%");

    let rolling = |max_unavailable: &str, max_surge: IntOrString| {
        let mut d = deployment();
        d.spec.strategy.rolling_update = Some(Box::new(RollingUpdateDeployment {
            max_unavailable: Some(IntOrString::from(max_unavailable)),
            max_surge: Some(max_surge),
        }));
        d
    };
    let mu = "spec.strategy.rollingUpdate.maxUnavailable";
    for surge in [0, 1] {
        let bad = rolling(HUGE, IntOrString::from(surge));
        let want = std::slice::from_ref(&too_big);
        assert_eq!(bodies(&validate_deployment(&bad), mu), want);
        assert_eq!(
            bodies(&validate_deployment_update(&bad, &deployment()), mu),
            want
        );
    }
    // `maxSurge` has no upper bound, and a clamped one is not 0.
    let errs = validate_deployment(&rolling("0%", IntOrString::from(HUGE)));
    assert!(errs.is_empty(), "{errs}");
    // Without `%` only the format is wrong: the clamped integer is not 0.
    let errs = validate_deployment(&rolling("99999999999999999999", IntOrString::from(0)));
    assert_only(&errs, T::Invalid, mu);
    assert_eq!(errs.len(), 1, "{errs}");

    // DaemonSets cap both percentages. The other field is zero, so only
    // the upper-bound violation should be reported.
    for (unavailable, surge, field) in [
        (
            HUGE,
            "0%",
            "spec.updateStrategy.rollingUpdate.maxUnavailable",
        ),
        ("0%", HUGE, "spec.updateStrategy.rollingUpdate.maxSurge"),
    ] {
        let mut ds = daemon_set();
        ds.spec.update_strategy.rolling_update = Some(Box::new(RollingUpdateDaemonSet {
            max_unavailable: Some(IntOrString::from(unavailable)),
            max_surge: Some(IntOrString::from(surge)),
        }));
        assert_eq!(
            bodies(&validate_daemon_set(&ds), field),
            std::slice::from_ref(&too_big)
        );
    }

    let mut ss = stateful_set();
    ss.spec.update_strategy.rolling_update = Some(Box::new(RollingUpdateStatefulSetStrategy {
        partition: Some(0),
        max_unavailable: Some(IntOrString::from(HUGE)),
    }));
    let mu = "spec.updateStrategy.rollingUpdate.maxUnavailable";
    assert_eq!(bodies(&validate_stateful_set(&ss), mu), [too_big]);
}

#[test]
fn stateful_set_update_immutability() {
    const NULL: &str = "Invalid value: null: field is immutable";
    let body = |errs: &ErrorList| errs.as_slice().first().map(FieldError::body);
    let old = stateful_set();
    let mut scaled = old.clone();
    scaled.spec.replicas = Some(5);
    assert!(validate_stateful_set_update(&scaled, &old).is_empty());
    let mut new = old.clone();
    new.spec.service_name = "other".into();
    let errs = validate_stateful_set_update(&new, &old);
    assert_only(&errs, T::Immutable, "spec.serviceName");
    assert_eq!(body(&errs).as_deref(), Some(NULL));
    let mut new = old.clone();
    new.spec.pod_management_policy = "Parallel".into();
    let errs = validate_stateful_set_update(&new, &old);
    assert_only(&errs, T::Immutable, "spec.podManagementPolicy");
    assert_eq!(body(&errs).as_deref(), Some(NULL));
    let mut new = old.clone();
    new.spec.volume_claim_templates.iter_mut().for_each(|c| {
        c.spec.access_modes = vec!["ReadWriteMany".into()];
    });
    let errs = validate_stateful_set_update(&new, &old);
    assert_only(&errs, T::Immutable, "spec.volumeClaimTemplates");
    assert_eq!(body(&errs).as_deref(), Some(NULL));
}

#[test]
fn int_or_string_and_selector_values_render_as_json() {
    let mut d = deployment();
    d.spec.strategy.rolling_update = Some(Box::new(RollingUpdateDeployment {
        max_unavailable: Some(IntOrString::from("101%")),
        max_surge: Some(IntOrString::from(1)),
    }));
    let errs = validate_deployment(&d);
    assert_eq!(
        errs.as_slice().first().map(FieldError::body).as_deref(),
        Some(r#"Invalid value: "101%": must not be greater than 100%"#)
    );
    let mut d = deployment();
    d.spec.selector = Some(Box::default());
    let errs = validate_deployment(&d);
    assert_eq!(
        errs.as_slice().first().map(FieldError::body).as_deref(),
        Some("Invalid value: {}: empty selector is invalid for deployment")
    );
    let old = deployment();
    let mut new = old.clone();
    new.spec.selector = Some(Box::new(LabelSelector {
        match_labels: Some(fixtures::map(&[("app", "web"), ("tier", "x")])),
        ..LabelSelector::default()
    }));
    new.spec.template.metadata.labels = Some(fixtures::map(&[("app", "web"), ("tier", "x")]));
    let errs = validate_deployment_update(&new, &old);
    assert_eq!(
        errs.as_slice().first().map(FieldError::body).as_deref(),
        Some(r#"Invalid value: {"matchLabels":{"app":"web","tier":"x"}}: field is immutable"#)
    );
}

#[test]
fn deployment_round_trips() {
    let d = deployment();
    let (j, p) = wire::round_trip(&d).expect("round trip");
    assert_eq!(j, d);
    assert_eq!(
        p,
        Deployment {
            type_meta: TypeMeta::default(),
            ..d
        }
    );
}

#[test]
fn stateful_set_claim_template_data_sources() {
    const SP: &str = "spec.volumeClaimTemplates[0].spec";
    let with = |ds: Option<TypedLocalObjectReference>, dsr: Option<TypedObjectReference>| {
        let mut s = stateful_set();
        if let Some(c) = s.spec.volume_claim_templates.first_mut() {
            c.spec.data_source = ds.map(Box::new);
            c.spec.data_source_ref = dsr.map(Box::new);
        }
        validate_stateful_set(&s)
    };
    let snap = TypedObjectReference {
        api_group: Some("snapshot.storage.k8s.io".into()),
        kind: "VolumeSnapshot".into(),
        name: "snap-1".into(),
        namespace: None,
    };
    let snap_ds = TypedLocalObjectReference {
        api_group: snap.api_group.clone(),
        kind: snap.kind.clone(),
        name: snap.name.clone(),
    };
    let pvc_ds = TypedLocalObjectReference {
        api_group: None,
        kind: "PersistentVolumeClaim".into(),
        name: "seed".into(),
    };
    assert!(with(Some(pvc_ds.clone()), None).is_empty());
    assert!(with(None, Some(snap.clone())).is_empty());
    assert!(with(Some(snap_ds.clone()), Some(snap.clone())).is_empty());

    // `dataSourceRef: {}`: name and kind required, and an empty kind in
    // the core group is not `PersistentVolumeClaim`.
    let errs = with(None, Some(TypedObjectReference::default()));
    assert!(
        errs.contains(T::Required, &format!("{SP}.dataSourceRef.name")),
        "{errs}"
    );
    assert!(
        errs.contains(T::Required, &format!("{SP}.dataSourceRef.kind")),
        "{errs}"
    );
    assert!(
        errs.contains(T::Invalid, &format!("{SP}.dataSourceRef")),
        "{errs}"
    );
    assert_eq!(errs.len(), 3, "{errs}");
    let errs = with(Some(TypedLocalObjectReference::default()), None);
    assert!(
        errs.contains(T::Required, &format!("{SP}.dataSource.name")),
        "{errs}"
    );
    assert!(
        errs.contains(T::Required, &format!("{SP}.dataSource.kind")),
        "{errs}"
    );
    assert_eq!(errs.len(), 3, "{errs}");

    assert_only(
        &with(
            None,
            Some(TypedObjectReference {
                name: String::new(),
                ..snap.clone()
            }),
        ),
        T::Required,
        &format!("{SP}.dataSourceRef.name"),
    );
    assert_only(
        &with(
            None,
            Some(TypedObjectReference {
                api_group: None,
                ..snap.clone()
            }),
        ),
        T::Invalid,
        &format!("{SP}.dataSourceRef"),
    );
    assert_only(
        &with(
            None,
            Some(TypedObjectReference {
                api_group: Some("Not_A_Group".into()),
                ..snap.clone()
            }),
        ),
        T::Invalid,
        &format!("{SP}.dataSourceRef.apiGroup"),
    );
    assert_only(
        &with(
            None,
            Some(TypedObjectReference {
                namespace: Some("Bad_NS".into()),
                ..snap.clone()
            }),
        ),
        T::Invalid,
        &format!("{SP}.dataSourceRef.namespace"),
    );
    // Both set: they must agree, and a cross-namespace ref forbids
    // `dataSource`.
    let errs = with(Some(pvc_ds), Some(snap.clone()));
    assert_only(&errs, T::Invalid, SP);
    assert_eq!(
        errs.as_slice().first().map(FieldError::body).as_deref(),
        Some("Invalid value: {}: must match dataSourceRef")
    );
    let errs = with(
        Some(snap_ds),
        Some(TypedObjectReference {
            namespace: Some("other".into()),
            ..snap
        }),
    );
    assert_only(&errs, T::Invalid, SP);
    assert_eq!(
        errs.as_slice().first().map(FieldError::body).as_deref(),
        Some("Invalid value: {}: may not be specified when dataSourceRef.namespace is specified")
    );
}

#[test]
fn workload_template_pod_deletion_cost_update_compat() {
    let cost_field = format!("spec.template.annotations[{POD_DELETION_COST}]");
    let set_cost = |t: &mut PodTemplateSpec, v: &str| {
        t.metadata
            .annotations
            .get_or_insert_with(Default::default)
            .insert(POD_DELETION_COST.to_owned(), v.to_owned());
    };
    let replica_set = || {
        let mut rs = ReplicaSet {
            metadata: fixtures::meta("web-abc", "default", &[]),
            spec: ReplicaSetSpec {
                selector: selector(),
                template: fixtures::pod_template(),
                ..ReplicaSetSpec::default()
            },
            ..ReplicaSet::default()
        };
        apply_defaults_replica_set(&mut rs);
        rs
    };

    for legacy in ["+10", "008", "invalid"] {
        // Deployment: strict on create and clean->bad update; compat on legacy update.
        let mut d = deployment();
        set_cost(&mut d.spec.template, legacy);
        assert_only(&validate_deployment(&d), T::Invalid, &cost_field);
        let clean_d = deployment();
        assert_only(
            &validate_deployment_update(&d, &clean_d),
            T::Invalid,
            &cost_field,
        );
        let mut d_scaled = d.clone();
        d_scaled.spec.replicas = Some(3);
        let errs = validate_deployment_update(&d_scaled, &d);
        assert!(errs.is_empty(), "deployment legacy {legacy}: {errs}");

        // ReplicaSet: strict on create and clean->bad update; compat on legacy update.
        let mut rs = replica_set();
        set_cost(&mut rs.spec.template, legacy);
        assert_only(&validate_replica_set(&rs), T::Invalid, &cost_field);
        let clean_rs = replica_set();
        assert_only(
            &validate_replica_set_update(&rs, &clean_rs),
            T::Invalid,
            &cost_field,
        );
        let mut rs_scaled = rs.clone();
        rs_scaled.spec.replicas = Some(4);
        let errs = validate_replica_set_update(&rs_scaled, &rs);
        assert!(errs.is_empty(), "replicaset legacy {legacy}: {errs}");

        // DaemonSet: strict on create and clean->bad update; compat on legacy update.
        let mut ds = daemon_set();
        set_cost(&mut ds.spec.template, legacy);
        assert_only(&validate_daemon_set(&ds), T::Invalid, &cost_field);
        let clean_ds = daemon_set();
        assert_only(
            &validate_daemon_set_update(&ds, &clean_ds),
            T::Invalid,
            &cost_field,
        );
        let mut ds_upd = ds.clone();
        ds_upd.spec.min_ready_seconds = 5;
        let errs = validate_daemon_set_update(&ds_upd, &ds);
        assert!(errs.is_empty(), "daemonset legacy {legacy}: {errs}");

        // StatefulSet: strict on create and clean->bad update; compat on legacy update,
        // without disabling unrelated template validation.
        let mut ss = stateful_set();
        set_cost(&mut ss.spec.template, legacy);
        assert_only(&validate_stateful_set(&ss), T::Invalid, &cost_field);
        let clean_ss = stateful_set();
        assert_only(
            &validate_stateful_set_update(&ss, &clean_ss),
            T::Invalid,
            &cost_field,
        );
        let mut ss_scaled = ss.clone();
        ss_scaled.spec.replicas = Some(2);
        let errs = validate_stateful_set_update(&ss_scaled, &ss);
        assert!(errs.is_empty(), "statefulset legacy {legacy}: {errs}");

        let mut ss_bad_tpl = ss.clone();
        ss_bad_tpl.spec.template.spec.restart_policy = "Never".into();
        let errs = validate_stateful_set_update(&ss_bad_tpl, &ss);
        assert!(
            errs.contains(T::NotSupported, "spec.template.spec.restartPolicy"),
            "statefulset unrelated invalid edit {legacy}: {errs}"
        );
    }
}

#[test]
fn p1_1_workloads_host_users_volume_devices_update_compat() {
    use rk_api_core::core_v1::{
        PersistentVolumeClaimVolumeSource, Volume, VolumeDevice, VolumeSource,
    };

    let add_userns_voldev = |tpl: &mut PodTemplateSpec| {
        tpl.spec.host_users = Some(false);
        tpl.spec.volumes.push(Volume {
            name: "blk".into(),
            volume_source: VolumeSource {
                persistent_volume_claim: Some(Box::new(PersistentVolumeClaimVolumeSource {
                    claim_name: "pvc-blk".into(),
                    read_only: false,
                })),
                ..VolumeSource::default()
            },
        });
        tpl.spec.containers.as_mut().expect("c")[0]
            .volume_devices
            .push(VolumeDevice {
                name: "blk".into(),
                device_path: "/dev/xvda".into(),
            });
    };

    let field = "spec.template.spec.containers[0].volumeDevices";

    // Deployment
    let mut d = deployment();
    add_userns_voldev(&mut d.spec.template);
    assert_only(&validate_deployment(&d), T::Forbidden, field);
    let mut d_img = d.clone();
    d_img.spec.template.spec.containers.as_mut().expect("c")[0].image = "nginx:1.28".into();
    let errs = validate_deployment_update(&d_img, &d);
    assert!(errs.is_empty(), "deployment legacy update: {errs}");

    // DaemonSet
    let mut ds = daemon_set();
    add_userns_voldev(&mut ds.spec.template);
    assert_only(&validate_daemon_set(&ds), T::Forbidden, field);
    let mut ds_img = ds.clone();
    ds_img.spec.template.spec.containers.as_mut().expect("c")[0].image = "nginx:1.28".into();
    let errs = validate_daemon_set_update(&ds_img, &ds);
    assert!(errs.is_empty(), "daemonset legacy update: {errs}");

    // StatefulSet
    let mut ss = stateful_set();
    add_userns_voldev(&mut ss.spec.template);
    assert_only(&validate_stateful_set(&ss), T::Forbidden, field);
    let mut ss_img = ss.clone();
    ss_img.spec.template.spec.containers.as_mut().expect("c")[0].image = "nginx:1.28".into();
    let errs = validate_stateful_set_update(&ss_img, &ss);
    assert!(errs.is_empty(), "statefulset legacy update: {errs}");
}
