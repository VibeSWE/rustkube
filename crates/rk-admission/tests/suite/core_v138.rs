//! What Kubernetes v1.38 changed in the admission plugins for core objects,
//! with upstream's case names where it has a test.

use std::collections::BTreeMap;

use rk_admission::plugins::limit_ranger::{
    LIMIT_RANGER_ANNOTATION, LIMIT_RANGER_AUDIT_ANNOTATION, LIMIT_TYPE_CONTAINER, LIMIT_TYPE_POD,
    LIMIT_TYPE_PVC,
};
use rk_admission::{
    AdmissionAttributes, AdmissionChain, AdmissionConfig, AdmissionError, AdmissionObject,
    AdmissionOperation, AdmissionOutcome, BuiltinPlugin, FakeClusterState, RuntimeClassInfo,
    ServiceAccountInfo,
};
use rk_api_core::{
    CSIVolumeSource, Container, EnvVar, EnvVarSource, EphemeralContainer, EphemeralContainerCommon,
    LimitRange, LimitRangeItem, LimitRangeSpec, LocalObjectReference, PersistentVolumeClaim,
    PersistentVolumeClaimSpec, Pod, ProjectedVolumeSource, ResourceRequirements, SecretKeySelector,
    SecretProjection, SecretVolumeSource, Volume, VolumeProjection, VolumeResourceRequirements,
    VolumeSource,
};
use rk_api_meta::ObjectMeta;
use rk_client_api::{GroupVersionResource, Identity, Subresource};

use super::{make_pod, res_map, simple_container};

type Pairs<'a> = &'a [(&'a str, &'a str)];

/// A Pod create, or an update of `subresource`.
fn pod_attrs(update: bool, subresource: Subresource) -> AdmissionAttributes {
    let op = if update {
        AdmissionOperation::Update
    } else {
        AdmissionOperation::Create
    };
    let attrs = AdmissionAttributes::for_pod("default", "pod", op, Identity::apiserver());
    if update {
        attrs.with_subresource(subresource)
    } else {
        attrs
    }
}

/// Runs only `plugin` on a Pod create, or with `old` on an update of
/// `subresource`.
fn admit_pod(
    plugin: BuiltinPlugin,
    state: &FakeClusterState,
    pod: Pod,
    old: Option<Pod>,
    subresource: Subresource,
) -> (Result<AdmissionOutcome, AdmissionError>, Pod) {
    let attrs = pod_attrs(old.is_some(), subresource);
    let chain = AdmissionChain::with_config(AdmissionConfig::only(plugin));
    let mut obj = AdmissionObject::pod(pod);
    let old = old.map(AdmissionObject::pod);
    let outcome = chain.admit(&attrs, &mut obj, old.as_ref(), state);
    (outcome, obj.as_pod().unwrap().clone())
}

fn requirements(requests: Pairs<'_>, limits: Pairs<'_>) -> ResourceRequirements {
    ResourceRequirements {
        requests: Some(res_map(requests)),
        limits: Some(res_map(limits)),
        ..ResourceRequirements::default()
    }
}

fn cpu(request: &str, limit: &str) -> ResourceRequirements {
    requirements(&[("cpu", request)], &[("cpu", limit)])
}

fn cpu_and_memory(cpu_req: &str, cpu_lim: &str, mem: &str) -> ResourceRequirements {
    requirements(
        &[("cpu", cpu_req), ("memory", mem)],
        &[("cpu", cpu_lim), ("memory", mem)],
    )
}

/// Containers `foo-0`, `foo-1`, ... with the given resources, in order.
fn pod(resources: Vec<ResourceRequirements>) -> Pod {
    let containers = resources.into_iter().enumerate().map(|(i, resources)| {
        let mut c = simple_container(&format!("foo-{i}"), "foo:V1");
        c.resources = resources;
        c
    });
    make_pod("default", "pod", containers.collect())
}

fn with_init(mut pod: Pod, resources: ResourceRequirements, restartable: bool) -> Pod {
    pod.spec.init_containers = vec![Container {
        name: "init".to_owned(),
        image: "foo:V1".to_owned(),
        resources,
        restart_policy: restartable.then(|| "Always".to_owned()),
        ..Container::default()
    }];
    pod
}

fn with_pod_level(mut pod: Pod, resources: ResourceRequirements) -> Pod {
    pod.spec.resources = Some(Box::new(resources));
    pod
}

fn limit_range(name: &str, items: Vec<LimitRangeItem>) -> LimitRange {
    LimitRange {
        metadata: ObjectMeta {
            namespace: "default".to_owned(),
            name: name.to_owned(),
            ..ObjectMeta::default()
        },
        spec: LimitRangeSpec {
            limits: Some(items),
        },
        ..LimitRange::default()
    }
}

fn item(type_: &str, min: Pairs<'_>, max: Pairs<'_>, ratio: Pairs<'_>) -> LimitRangeItem {
    let list = |pairs: Pairs<'_>| (!pairs.is_empty()).then(|| res_map(pairs));
    LimitRangeItem {
        type_: type_.to_owned(),
        min: list(min),
        max: list(max),
        max_limit_request_ratio: list(ratio),
        ..LimitRangeItem::default()
    }
}

/// The validating phase of `LimitRanger` alone, like upstream's
/// `handler.Validate`: a create without `old`, else a resize.
fn limit_ranger_rejects(item: &LimitRangeItem, old: Option<Pod>, pod: Pod) -> bool {
    let mut state = FakeClusterState::with_defaults();
    state.add_limit_range("default", limit_range("abc", vec![item.clone()]));
    let attrs = pod_attrs(old.is_some(), Subresource::Resize);
    let old = old.map(AdmissionObject::pod);
    let chain = AdmissionChain::with_config(AdmissionConfig::only(BuiltinPlugin::LimitRanger));
    chain
        .admit_validate(&attrs, &AdmissionObject::pod(pod), old.as_ref(), &state)
        .is_err()
}

/// `TestLimitRangerValidatePodResize`: a stored value is valid by definition,
/// so a resize is only checked for the requests and limits it changes.
#[test]
fn limit_ranger_validate_pod_resize_containers() {
    let max_cpu = item(LIMIT_TYPE_CONTAINER, &[], &[("cpu", "1")], &[]);
    let min_cpu = item(LIMIT_TYPE_CONTAINER, &[("cpu", "500m")], &[], &[]);
    let ratio = item(LIMIT_TYPE_CONTAINER, &[], &[], &[("cpu", "2")]);
    let max = [("cpu", "4"), ("memory", "1Gi")];
    let max_both = item(LIMIT_TYPE_CONTAINER, &[], &max, &[]);
    let half = || cpu("500m", "500m");
    let check = |name: &str, item: &LimitRangeItem, old: Pod, new: Pod, rejected: bool| {
        assert_eq!(
            limit_ranger_rejects(item, Some(old), new),
            rejected,
            "{name}"
        );
    };
    check(
        "unchanged container above the max is not checked",
        &max_cpu,
        pod(vec![cpu("2", "2"), half()]),
        pod(vec![cpu("2", "2"), cpu("800m", "800m")]),
        false,
    );
    check(
        "resized container above the max is rejected",
        &max_cpu,
        pod(vec![half()]),
        pod(vec![cpu("2", "2")]),
        true,
    );
    let init = || cpu("100m", "100m");
    check(
        "unchanged init container below the min is not checked",
        &min_cpu,
        with_init(pod(vec![cpu("1", "1")]), init(), false),
        with_init(pod(vec![cpu("2", "2")]), init(), false),
        false,
    );
    check(
        "unchanged container with a limit-to-request ratio above the max is not checked",
        &ratio,
        pod(vec![cpu("100m", "1"), half()]),
        pod(vec![cpu("100m", "1"), cpu("600m", "600m")]),
        false,
    );
    check(
        "resized container with a limit-to-request ratio above the max is rejected",
        &ratio,
        pod(vec![half()]),
        pod(vec![cpu("100m", "1")]),
        true,
    );
    check(
        "resize that adds a limit the stored container did not have is checked",
        &max_cpu,
        pod(vec![requirements(&[("cpu", "500m")], &[])]),
        pod(vec![cpu("500m", "2")]),
        true,
    );
    check(
        "resized restartable init container above the max is rejected",
        &max_cpu,
        with_init(pod(vec![half()]), half(), true),
        with_init(pod(vec![half()]), cpu("2", "2"), true),
        true,
    );
    check(
        "resizing cpu does not re-check the container's unchanged memory",
        &max_both,
        pod(vec![cpu_and_memory("500m", "500m", "2Gi")]),
        pod(vec![cpu_and_memory("1", "1", "2Gi")]),
        false,
    );
    check(
        "resize that lowers only the request below the min is rejected",
        &min_cpu,
        pod(vec![cpu("600m", "1")]),
        pod(vec![cpu("100m", "1")]),
        true,
    );
    check(
        "unchanged second container above the max is not checked",
        &max_cpu,
        pod(vec![half(), cpu("2", "2")]),
        pod(vec![cpu("800m", "800m"), cpu("2", "2")]),
        false,
    );
    let create = pod(vec![cpu("2", "2")]);
    assert!(
        limit_ranger_rejects(&max_cpu, None, create),
        "create is checked in full"
    );
}

/// `TestLimitRangerValidatePodResize`, the cases for the Pod totals.
#[test]
fn limit_ranger_validate_pod_resize_totals() {
    let max_cpu = item(LIMIT_TYPE_POD, &[], &[("cpu", "2")], &[]);
    let max_memory = item(LIMIT_TYPE_POD, &[], &[("memory", "1Gi")], &[]);
    let min_cpu = item(LIMIT_TYPE_POD, &[("cpu", "2")], &[], &[]);
    let ratio = item(LIMIT_TYPE_POD, &[], &[], &[("cpu", "2")]);
    let half = || cpu("500m", "500m");
    let half_gi = || cpu_and_memory("500m", "500m", "1Gi");
    let check = |name: &str, item: &LimitRangeItem, old: Pod, new: Pod, rejected: bool| {
        assert_eq!(
            limit_ranger_rejects(item, Some(old), new),
            rejected,
            "{name}"
        );
    };
    check(
        "unchanged pod memory total above the max is not checked",
        &max_memory,
        pod(vec![half_gi(), half_gi()]),
        pod(vec![cpu_and_memory("800m", "800m", "1Gi"), half_gi()]),
        false,
    );
    check(
        "changed pod cpu total above the max is rejected",
        &max_cpu,
        pod(vec![half(), half()]),
        pod(vec![cpu("2", "2"), half()]),
        true,
    );
    check(
        "unchanged pod cpu total below the min is not checked",
        &min_cpu,
        pod(vec![half_gi(), half_gi()]),
        pod(vec![cpu_and_memory("500m", "500m", "2Gi"), half_gi()]),
        false,
    );
    check(
        "unchanged pod limit-to-request ratio above the max is not checked",
        &ratio,
        pod(vec![cpu_and_memory("100m", "1", "1Gi")]),
        pod(vec![cpu_and_memory("100m", "1", "2Gi")]),
        false,
    );
    check(
        "changed pod limit-to-request ratio above the max is rejected",
        &ratio,
        pod(vec![half()]),
        pod(vec![cpu("100m", "1")]),
        true,
    );
    check(
        "offsetting resizes that leave the pod total unchanged are not checked at the pod level",
        &max_cpu,
        pod(vec![cpu("2", "2"), cpu("1", "1")]),
        pod(vec![cpu("1", "1"), cpu("2", "2")]),
        false,
    );
    check(
        "unchanged pod-level cpu above the max is not checked when a container is resized",
        &max_cpu,
        with_pod_level(pod(vec![half()]), cpu("3", "3")),
        with_pod_level(pod(vec![cpu("1", "1")]), cpu("3", "3")),
        false,
    );
    check(
        "resized pod-level cpu above the max is rejected",
        &max_cpu,
        with_pod_level(pod(vec![half()]), cpu("1", "1")),
        with_pod_level(pod(vec![half()]), cpu("3", "3")),
        true,
    );
}

/// `TestPodLimitFuncPodLevelHugepages`: v1.37 checked the container sum.
#[test]
fn limit_ranger_reads_pod_level_hugepages() {
    const HUGEPAGES: &str = "hugepages-2Mi";
    let max = item(LIMIT_TYPE_POD, &[], &[(HUGEPAGES, "4Gi")], &[]);
    let min = item(LIMIT_TYPE_POD, &[(HUGEPAGES, "4Gi")], &[], &[]);
    let list = |value: &str| {
        let both = [("cpu", "100m"), (HUGEPAGES, value)];
        requirements(&both, &both)
    };
    for (name, item, value, rejected) in [
        (
            "pod-level hugepages above the maximum is rejected",
            &max,
            "8Gi",
            true,
        ),
        (
            "pod-level hugepages within the maximum is accepted",
            &max,
            "4Gi",
            false,
        ),
        (
            "pod-level hugepages below the minimum is rejected",
            &min,
            "2Gi",
            true,
        ),
        (
            "pod-level hugepages meeting the minimum is accepted when container is below minimum",
            &min,
            "4Gi",
            false,
        ),
    ] {
        let pod = with_pod_level(pod(vec![list("2Gi")]), list(value));
        assert_eq!(limit_ranger_rejects(item, None, pod), rejected, "{name}");
    }
}

/// `TestLimitRangerUpdateAnnotation`: a resize cannot change metadata, so the
/// applied defaults go to the audit log.
#[test]
fn limit_ranger_update_annotation() {
    const EXISTING: &str = "LimitRanger plugin set: cpu request for container foo-0";
    const BACKFILL_AUDIT: &str = "LimitRanger plugin set: cpu, memory request for container foo-0; cpu, memory limit for container foo-0";
    let mut state = FakeClusterState::with_defaults();
    let container = LimitRangeItem {
        default: Some(res_map(&[("cpu", "75m"), ("memory", "10Mi")])),
        default_request: Some(res_map(&[("cpu", "50m"), ("memory", "5Mi")])),
        ..item(
            LIMIT_TYPE_CONTAINER,
            &[("cpu", "25m"), ("memory", "1Mi")],
            &[("cpu", "100m"), ("memory", "2Gi")],
            &[],
        )
    };
    state.add_limit_range("default", limit_range("abc", vec![container]));
    let defaulted = requirements(
        &[("cpu", "50m"), ("memory", "5Mi")],
        &[("cpu", "75m"), ("memory", "10Mi")],
    );
    let annotated = |mut pod: Pod, value: Option<&str>| {
        if let Some(value) = value {
            let annotation = (LIMIT_RANGER_ANNOTATION.to_owned(), value.to_owned());
            pod.metadata.annotations = Some([annotation].into());
        }
        pod
    };
    let annotation = |pod: &Pod| {
        let annotations = pod.metadata.annotations.as_ref();
        annotations
            .and_then(|a| a.get(LIMIT_RANGER_ANNOTATION))
            .cloned()
    };
    let empty = || pod(vec![ResourceRequirements::default()]);
    for (name, stored) in [
        ("resize: existing annotation is kept", Some(EXISTING)),
        ("resize: no annotation is added", None),
    ] {
        let (outcome, pod) = admit_pod(
            BuiltinPlugin::LimitRanger,
            &state,
            annotated(empty(), stored),
            Some(annotated(pod(vec![defaulted.clone()]), stored)),
            Subresource::Resize,
        );
        let audit = (
            LIMIT_RANGER_AUDIT_ANNOTATION.to_owned(),
            BACKFILL_AUDIT.to_owned(),
        );
        assert_eq!(outcome.unwrap().audit_annotations, [audit], "{name}");
        assert_eq!(annotation(&pod).as_deref(), stored, "{name}");
        let containers = pod.spec.containers.unwrap();
        assert_eq!(containers[0].resources, defaulted, "{name}");
    }
    // A create keeps recording the defaults on the Pod.
    let resize = Subresource::Resize;
    let (outcome, pod) = admit_pod(BuiltinPlugin::LimitRanger, &state, empty(), None, resize);
    assert_eq!(outcome.unwrap(), AdmissionOutcome::default());
    assert_eq!(annotation(&pod).as_deref(), Some(BACKFILL_AUDIT));
}

fn pvc(requests: Pairs<'_>) -> AdmissionObject {
    AdmissionObject::persistent_volume_claim(PersistentVolumeClaim {
        metadata: ObjectMeta {
            namespace: "default".to_owned(),
            name: "a".to_owned(),
            ..ObjectMeta::default()
        },
        spec: PersistentVolumeClaimSpec {
            resources: VolumeResourceRequirements {
                requests: Some(res_map(requests)),
                ..VolumeResourceRequirements::default()
            },
            ..PersistentVolumeClaimSpec::default()
        },
        ..PersistentVolumeClaim::default()
    })
}

/// `TestLimitRangerValidatePersistentVolumeClaimUpdate`.
#[test]
fn limit_ranger_validate_persistent_volume_claim_update() {
    struct Case<'a> {
        name: &'a str,
        items: &'a [&'a LimitRangeItem],
        old: Option<Pairs<'a>>,
        new: Pairs<'a>,
        want: Option<&'a str>,
    }
    fn case<'a>(
        name: &'a str,
        items: &'a [&'a LimitRangeItem],
        old: Option<Pairs<'a>>,
        new: Pairs<'a>,
        want: Option<&'a str>,
    ) -> Case<'a> {
        Case {
            name,
            items,
            old,
            new,
            want,
        }
    }
    let one_to_ten = item(
        LIMIT_TYPE_PVC,
        &[("storage", "1Gi")],
        &[("storage", "10Gi")],
        &[],
    );
    let at_least_one_ti = item(LIMIT_TYPE_PVC, &[("storage", "1Ti")], &[], &[]);
    let with_foo = item(
        LIMIT_TYPE_PVC,
        &[],
        &[("storage", "10Gi"), ("example.com/foo", "1")],
        &[],
    );
    // Both quantities round to 1073741824001m; compared exactly the request
    // is above the max.
    let fractional_max = item(LIMIT_TYPE_PVC, &[], &[("storage", "1073741824.0001")], &[]);
    let both: &[&LimitRangeItem] = &[&one_to_ten, &at_least_one_ti];
    let one_to_ten: &[&LimitRangeItem] = &[&one_to_ten];
    let at_least_one_ti: &[&LimitRangeItem] = &[&at_least_one_ti];
    let with_foo: &[&LimitRangeItem] = &[&with_foo];
    let fractional_max: &[&LimitRangeItem] = &[&fractional_max];
    let cases = [
        case(
            "create above max",
            one_to_ten,
            None,
            &[("storage", "100Gi")],
            Some("maximum storage usage per PersistentVolumeClaim is 10Gi, but request is 100Gi"),
        ),
        case(
            "create below min",
            one_to_ten,
            None,
            &[("storage", "500Mi")],
            Some("minimum storage usage per PersistentVolumeClaim is 1Gi, but request is 500Mi"),
        ),
        case(
            "create within range",
            one_to_ten,
            None,
            &[("storage", "5Gi")],
            None,
        ),
        case(
            "update keeps a stored request above max",
            one_to_ten,
            Some(&[("storage", "100Gi")]),
            &[("storage", "100Gi")],
            None,
        ),
        case(
            "create at a fractional request above a fractional max",
            fractional_max,
            None,
            &[("storage", "1073741824.0009")],
            Some(
                "maximum storage usage per PersistentVolumeClaim is 1073741824000100u, but request is 1073741824000900u",
            ),
        ),
        case(
            "update keeps a stored fractional request above a fractional max",
            fractional_max,
            Some(&[("storage", "1073741824.0009")]),
            &[("storage", "1073741824.0009")],
            None,
        ),
        case(
            "update moves a stored fractional request to another value above the max",
            fractional_max,
            Some(&[("storage", "1073741824.0009")]),
            &[("storage", "1073741824.0010")],
            Some(
                "maximum storage usage per PersistentVolumeClaim is 1073741824000100u, but request is 1073741824001m",
            ),
        ),
        case(
            "update keeps a stored request below min",
            one_to_ten,
            Some(&[("storage", "500Mi")]),
            &[("storage", "500Mi")],
            None,
        ),
        case(
            "update spells the same stored request differently",
            one_to_ten,
            Some(&[("storage", "20Gi")]),
            &[("storage", "20480Mi")],
            None,
        ),
        case(
            "update changes the request to another value above max",
            one_to_ten,
            Some(&[("storage", "100Gi")]),
            &[("storage", "200Gi")],
            Some("maximum storage usage per PersistentVolumeClaim is 10Gi, but request is 200Gi"),
        ),
        case(
            "update changes the request to a value within range",
            one_to_ten,
            Some(&[("storage", "100Gi")]),
            &[("storage", "5Gi")],
            None,
        ),
        case(
            "update removes the request",
            at_least_one_ti,
            Some(&[("storage", "100Gi")]),
            &[],
            Some(
                "minimum storage usage per PersistentVolumeClaim is 1Ti.  No request is specified",
            ),
        ),
        case(
            "update adds a request above max",
            one_to_ten,
            Some(&[]),
            &[("storage", "100Gi")],
            Some("maximum storage usage per PersistentVolumeClaim is 10Gi, but request is 100Gi"),
        ),
        case(
            "update adds another limited resource next to an unchanged one",
            with_foo,
            Some(&[("storage", "100Gi")]),
            &[("storage", "100Gi"), ("example.com/foo", "2")],
            Some("maximum example.com/foo usage per PersistentVolumeClaim is 1, but request is 2"),
        ),
        case(
            "update keeps a stored request outside two limit ranges",
            both,
            Some(&[("storage", "100Gi")]),
            &[("storage", "100Gi")],
            None,
        ),
        case(
            "update changes a request under two limit ranges",
            both,
            Some(&[("storage", "100Gi")]),
            &[("storage", "2Ti")],
            Some("maximum storage usage per PersistentVolumeClaim is 10Gi, but request is 2Ti"),
        ),
    ];
    let chain = AdmissionChain::with_config(AdmissionConfig::only(BuiltinPlugin::LimitRanger));
    for case in cases {
        let mut state = FakeClusterState::with_defaults();
        for (i, &item) in case.items.iter().enumerate() {
            let range = limit_range(&format!("lr-{i}"), vec![item.clone()]);
            state.add_limit_range("default", range);
        }
        let old = case.old.map(pvc);
        let op = if old.is_some() {
            AdmissionOperation::Update
        } else {
            AdmissionOperation::Create
        };
        let gvr = GroupVersionResource::core_v1("persistentvolumeclaims");
        let attrs = AdmissionAttributes::new(gvr, op, Identity::apiserver())
            .with_namespace("default")
            .with_name("a");
        let got = chain
            .admit(&attrs, &mut pvc(case.new), old.as_ref(), &state)
            .err()
            .map(|e| e.to_status().message);
        let want = case
            .want
            .map(|w| format!("persistentvolumeclaims \"a\" is forbidden: {w}"));
        assert_eq!(got, want, "{}", case.name);
    }
}

fn secret_volume(name: &str) -> Volume {
    let secret = SecretVolumeSource {
        secret_name: name.to_owned(),
        ..SecretVolumeSource::default()
    };
    Volume {
        name: name.to_owned(),
        volume_source: VolumeSource {
            secret: Some(Box::new(secret)),
            ..VolumeSource::default()
        },
    }
}

fn projected_secret_volume(name: &str) -> Volume {
    let secret = SecretProjection {
        local_object_reference: LocalObjectReference {
            name: name.to_owned(),
        },
        ..SecretProjection::default()
    };
    let projected = ProjectedVolumeSource {
        sources: Some(vec![VolumeProjection {
            secret: Some(Box::new(secret)),
            ..VolumeProjection::default()
        }]),
        ..ProjectedVolumeSource::default()
    };
    Volume {
        name: name.to_owned(),
        volume_source: VolumeSource {
            projected: Some(Box::new(projected)),
            ..VolumeSource::default()
        },
    }
}

fn csi_secret_volume(name: &str) -> Volume {
    let csi = CSIVolumeSource {
        driver: "example.com/driver".to_owned(),
        node_publish_secret_ref: Some(Box::new(LocalObjectReference {
            name: name.to_owned(),
        })),
        ..CSIVolumeSource::default()
    };
    Volume {
        name: "csi".to_owned(),
        volume_source: VolumeSource {
            csi: Some(Box::new(csi)),
            ..VolumeSource::default()
        },
    }
}

fn secret_env(name: &str) -> Vec<EnvVar> {
    let key = SecretKeySelector {
        local_object_reference: LocalObjectReference {
            name: name.to_owned(),
        },
        ..SecretKeySelector::default()
    };
    vec![EnvVar {
        name: "env".to_owned(),
        value_from: Some(Box::new(EnvVarSource {
            secret_key_ref: Some(Box::new(key)),
            ..EnvVarSource::default()
        })),
        ..EnvVar::default()
    }]
}

/// `TestEnforceMountableSecrets`: every Secret that a volume or container
/// names counts, not only Secret volumes and environment variables, and an
/// update is only checked for the names it adds.
#[test]
fn service_account_enforces_mountable_secrets() {
    let mut state = FakeClusterState::with_defaults();
    let account = ServiceAccountInfo::new("uid")
        .with_secrets(["allowed"])
        .with_image_pull_secrets(["pull"])
        .with_enforce_mountable_secrets(true);
    state.add_service_account("default", "default", account);
    let with_volumes = |volumes: Vec<Volume>| {
        let mut pod = make_pod("default", "pod", vec![simple_container("c", "img:1")]);
        pod.spec.service_account_name = "default".to_owned();
        pod.spec.automount_service_account_token = Some(false);
        pod.spec.volumes = volumes;
        pod
    };
    let with_ephemeral = |mut pod: Pod, secret: &str| {
        pod.spec.ephemeral_containers.push(EphemeralContainer {
            ephemeral_container_common: EphemeralContainerCommon {
                name: "debug".to_owned(),
                env: secret_env(secret),
                ..EphemeralContainerCommon::default()
            },
            ..EphemeralContainer::default()
        });
        pod
    };
    let check = |name: &str, pod: Pod, old: Option<Pod>, denied: &str| {
        let ephemeral = Subresource::EphemeralContainers;
        let plugin = BuiltinPlugin::ServiceAccount;
        let (outcome, _) = admit_pod(plugin, &state, pod, old, ephemeral);
        let got = outcome.err().map(|e| e.to_status().message);
        let want = (!denied.is_empty()).then(|| {
            format!("pods \"pod\" is forbidden: pod references secrets [{denied}] which are not allowed because service account default does not reference them")
        });
        assert_eq!(got, want, "{name}");
    };
    check(
        "projected secret allowed",
        with_volumes(vec![projected_secret_volume("allowed")]),
        None,
        "",
    );
    check(
        "projected secret rejected",
        with_volumes(vec![projected_secret_volume("denied")]),
        None,
        "\"denied\"",
    );
    check(
        "csi nodePublishSecretRef rejected",
        with_volumes(vec![csi_secret_volume("denied")]),
        None,
        "\"denied\"",
    );
    let mut several = with_volumes(vec![
        secret_volume("zzz"),
        projected_secret_volume("mmm"),
        secret_volume("allowed"),
    ]);
    several.spec.containers.as_mut().unwrap()[0].env = secret_env("aaa");
    check(
        "multiple disallowed secrets listed sorted",
        several,
        None,
        "\"aaa\" \"mmm\" \"zzz\"",
    );
    let pull = |mut pod: Pod| {
        pod.spec.image_pull_secrets = vec![LocalObjectReference {
            name: "pull".to_owned(),
        }];
        pod
    };
    check(
        "pull secret allowed by imagePullSecrets only",
        pull(with_volumes(vec![])),
        None,
        "",
    );
    check(
        "pull secret also mounted as a volume rejected",
        pull(with_volumes(vec![secret_volume("pull")])),
        None,
        "\"pull\"",
    );
    let stored = |name: &str| with_volumes(vec![secret_volume(name)]);
    check(
        "ephemeral container adding a disallowed secret rejected",
        with_ephemeral(stored("allowed"), "denied"),
        Some(stored("allowed")),
        "\"denied\"",
    );
    check(
        "ephemeral container update allowed when old pod already referenced a disallowed secret",
        with_ephemeral(stored("legacy"), "legacy"),
        Some(stored("legacy")),
        "",
    );
    check(
        "ephemeral container update only reports newly referenced secrets",
        with_ephemeral(stored("legacy"), "denied"),
        Some(stored("legacy")),
        "\"denied\"",
    );
}

/// `TestValidateOverhead` and the "Empty RuntimeClassName" case of
/// `TestValidate`.
#[test]
fn runtime_class_ignores_empty_names_and_overheads() {
    const MISMATCH: &str =
        "pod rejected: Pod's Overhead doesn't match RuntimeClass's defined Overhead";
    const NO_CLASS: &str =
        "pod rejected: Pod Overhead set without corresponding RuntimeClass defined Overhead";
    let fixed = &[("cpu", "10"), ("memory", "10G")];
    let mut state = FakeClusterState::with_defaults();
    state.add_runtime_class(RuntimeClassInfo::new("plain", "bar"));
    let empty = RuntimeClassInfo::new("empty", "bar").with_overhead(Some(BTreeMap::new()));
    state.add_runtime_class(empty);
    let foo = RuntimeClassInfo::new("foo", "bar").with_overhead(Some(res_map(fixed)));
    state.add_runtime_class(foo);
    let chain = AdmissionChain::with_config(AdmissionConfig::only(BuiltinPlugin::RuntimeClass));
    let attrs = pod_attrs(false, Subresource::Status);
    for (name, class, overhead, want) in [
        ("Empty RuntimeClassName", Some(""), None, None),
        (
            "Empty RuntimeClassName, Overhead set in pod",
            Some(""),
            Some(&fixed[..]),
            Some(NO_CLASS),
        ),
        (
            "No Overhead in RuntimeClass, Overhead set in pod",
            Some("plain"),
            Some(&fixed[..]),
            Some(NO_CLASS),
        ),
        (
            "Empty Overhead in RuntimeClass, Overhead set in pod",
            Some("empty"),
            Some(&fixed[..]),
            Some(NO_CLASS),
        ),
        (
            "No RuntimeClass, Overhead set in pod",
            None,
            Some(&fixed[..]),
            Some(NO_CLASS),
        ),
        (
            "No RuntimeClass, empty Overhead set in pod",
            None,
            Some(&[][..]),
            None,
        ),
        ("No RuntimeClass, Overhead is nil in pod", None, None, None),
        (
            "RuntimeClass is set, empty Overhead is in pod",
            Some("foo"),
            Some(&[][..]),
            Some(MISMATCH),
        ),
        (
            "RuntimeClass is set, Overhead is nil in pod",
            Some("foo"),
            None,
            Some(MISMATCH),
        ),
        ("Matching Overheads", Some("foo"), Some(&fixed[..]), None),
    ] {
        let mut pod = pod(vec![ResourceRequirements::default()]);
        pod.spec.runtime_class_name = class.map(str::to_owned);
        pod.spec.overhead = overhead.map(res_map);
        let got = chain
            .admit_validate(&attrs, &AdmissionObject::pod(pod), None, &state)
            .err()
            .map(|e| e.to_status().message);
        let want = want.map(|w| format!("pods \"pod\" is forbidden: {w}"));
        assert_eq!(got, want, "{name}");
    }
}
