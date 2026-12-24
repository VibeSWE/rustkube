//! The validation rules Kubernetes v1.38 added to `resource.k8s.io/v1`; cases
//! named after upstream's `pkg/apis/resource/validation/*_test.go`.

use super::*;
use serde_json::{Value, json};

fn typed<M: Message>(json: &Value) -> M {
    let mut warnings = Vec::new();
    rk_wire::decode_json(
        json.to_string().as_bytes(),
        &rk_wire::DecodeOptions::default(),
        &mut warnings,
    )
    .unwrap()
}

fn messages(errs: &ErrorList) -> Vec<String> {
    errs.iter().map(ToString::to_string).collect()
}

fn slice(spec: &Value) -> ResourceSlice {
    let mut full = json!({
        "driver": "gpu.example.com",
        "pool": {"name": "pool-a", "generation": 1, "resourceSliceCount": 1},
        "nodeName": "n1"
    });
    for (key, value) in spec.as_object().unwrap() {
        full[key] = value.clone();
    }
    typed(&json!({"metadata": {"name": "s", "resourceVersion": "1"}, "spec": full}))
}

/// The errors of one device with `fields`, without the common path.
fn device_errors(fields: &Value) -> Vec<String> {
    let mut device = json!({"name": "g0"});
    for (key, value) in fields.as_object().unwrap() {
        device[key] = value.clone();
    }
    messages(&validate_resource_slice(&slice(
        &json!({"devices": [device]}),
    )))
    .into_iter()
    .map(|m| m.replacen("spec.devices[0].", "", 1))
    .collect()
}

#[test]
fn node_allocatable_resources() {
    let check = |resources: Value| {
        device_errors(&json!({
            "capacity": {"dra.example.com/cpu": {"value": "100"}},
            "nodeAllocatableResources": resources
        }))
    };
    let ok = [] as [&str; 0];
    let key = "dra.example.com/cpu";
    assert_eq!(
        check(json!({
            "cpu": {"mapping": {"capacityKey": key, "capacityMultiplier": "1"}},
            "memory": {"mapping": {"deviceMultiplier": "1Gi"},
                       "overhead": {"perPod": "1Mi", "perContainer": "0"}},
            "hugepages-2Mi": {"overhead": {"perPod": "2Mi"}}
        })),
        ok
    );
    assert_eq!(
        check(json!({"cpu": {}})),
        [
            "nodeAllocatableResources[cpu]: Required value: at least one of mapping or overhead must be set"
        ]
    );
    assert_eq!(
        check(json!({"abc": {"overhead": {"perPod": "1"}}})),
        [
            "nodeAllocatableResources[abc]: Invalid value: \"abc\": must be a node allocatable resource name"
        ]
    );
    let mapping = |mapping: Value| {
        check(json!({"cpu": {"mapping": mapping}}))
            .into_iter()
            .map(|m| m.replacen("nodeAllocatableResources[cpu].mapping", "", 1))
            .collect::<Vec<_>>()
    };
    assert_eq!(
        mapping(json!({"capacityKey": "nonexistent", "capacityMultiplier": "1"})),
        [".capacityKey: Not found: \"nonexistent\""]
    );
    // A malformed key reports its format, not "not found".
    assert_eq!(
        mapping(json!({"capacityKey": "a.example.com/cpu/extra", "capacityMultiplier": "1"})),
        [
            ".capacityKey: Invalid value: \"a.example.com/cpu/extra\": must not contain more than one slash"
        ]
    );
    assert_eq!(
        mapping(json!({"capacityKey": "", "capacityMultiplier": "1"})),
        [".capacityKey: Invalid value: \"\": capacityKey must not be an empty string"]
    );
    assert_eq!(
        mapping(json!({"capacityKey": key})),
        [
            ".capacityMultiplier: Required value: capacityMultiplier is required when capacityKey is set"
        ]
    );
    assert_eq!(
        mapping(json!({"capacityKey": key, "capacityMultiplier": "0"})),
        [".capacityMultiplier: Invalid value: \"0\": must be positive"]
    );
    assert_eq!(
        mapping(json!({"deviceMultiplier": "-1"})),
        [".deviceMultiplier: Invalid value: \"-1\": must be positive"]
    );
    assert!(
        mapping(json!({"deviceMultiplier": "1", "capacityMultiplier": "1"})).contains(
            &".capacityKey: Required value: capacityKey is required when capacityMultiplier is set"
                .to_owned()
        )
    );
    // The generated union rule.
    assert_eq!(mapping(json!({})).len(), 1);
    assert_eq!(
        mapping(json!({"capacityKey": key, "capacityMultiplier": "1", "deviceMultiplier": "1"}))
            .len(),
        1
    );
    let overhead = |overhead: Value| check(json!({"memory": {"overhead": overhead}}));
    assert_eq!(
        overhead(json!({})),
        [
            "nodeAllocatableResources[memory].overhead: Invalid value: \"\": at least one of perPod or perContainer must be set"
        ]
    );
    assert_eq!(
        overhead(json!({"perPod": "-1Gi", "perContainer": "-500Mi"})),
        [
            "nodeAllocatableResources[memory].overhead.perPod: Invalid value: \"-1Gi\": must be non-negative",
            "nodeAllocatableResources[memory].overhead.perContainer: Invalid value: \"-500Mi\": must be non-negative",
        ]
    );
}

#[test]
fn counters() {
    let check = |counter: Value| {
        device_errors(&json!({
            "consumesCounters": [{"counterSet": "set", "counters": {"mem": counter}}]
        }))
        .into_iter()
        .map(|m| m.replacen("consumesCounters[0].counters[mem]", "", 1))
        .collect::<Vec<_>>()
    };
    assert_eq!(check(json!({"value": "1Gi"})), [] as [&str; 0]);
    assert_eq!(
        check(json!({"valueFrom": {"capacityName": "memory"}})),
        [] as [&str; 0]
    );
    assert_eq!(
        check(json!({"value": "-1"})),
        [".value: Invalid value: \"-1\": must be greater than or equal to 0"]
    );
    assert_eq!(
        check(json!({"valueFrom": {"capacityName": ""}})),
        [".valueFrom.capacityName: Required value"]
    );
    assert_eq!(
        check(json!({"valueFrom": {"capacityName": "a.b/c/d"}})),
        [
            ".valueFrom.capacityName: Invalid value: \"a.b/c/d\": must not contain more than one slash"
        ]
    );
    assert_eq!(
        check(json!({"value": "1", "valueFrom": {"capacityName": "memory"}})).len(),
        1
    );
    assert_eq!(check(json!({})).len(), 1);

    let shared = slice(&json!({
        "sharedCounters": [{"name": "set", "counters": {"mem": {"value": "-1"}}}]
    }));
    assert_eq!(
        messages(&validate_resource_slice(&shared)),
        [
            "spec.sharedCounters[0].counters[mem].value: Invalid value: \"-1\": must be greater than or equal to 0"
        ]
    );
}

/// `ValidateResourceSliceUpdate`: an unchanged atomic list stays valid under
/// rules that are newer than the object; any change validates all of it.
#[test]
fn slice_update_accepts_unchanged_lists() {
    let old = slice(&json!({
        "devices": [{"name": "g0", "attributes": {"a.b/c/d": {"string": "x"}}}]
    }));
    let error = "spec.devices[0].attributes: Invalid value: \"a.b/c/d\": must not contain more than one slash";
    assert_eq!(messages(&validate_resource_slice(&old)), [error]);
    let mut new = old.clone();
    new.metadata.labels = Some(BTreeMap::from([("a".to_owned(), "b".to_owned())]));
    assert_eq!(
        messages(&validate_resource_slice_update(&new, &old)),
        [] as [&str; 0]
    );
    new.spec.devices.push(rk_api_resource::Device {
        name: "g1".to_owned(),
        ..Default::default()
    });
    assert_eq!(
        messages(&validate_resource_slice_update(&new, &old)),
        [error]
    );
}

/// `validateSemver`: numbers have at most 18 digits.
#[test]
fn versions_fit_an_int64() {
    let check =
        |version: String| device_errors(&json!({"attributes": {"fw": {"version": version}}}));
    let digits = |n: usize| "9".repeat(n);
    assert_eq!(check(format!("1.{}.0", digits(18))), [] as [&str; 0]);
    assert_eq!(check(format!("1.{}.0", digits(19))).len(), 1);
    assert_eq!(check(format!("1.0.0-{}", digits(19))).len(), 1);
    assert_eq!(check(format!("1.0.0-a{}", digits(19))), [] as [&str; 0]);
}

/// `validateCapacityRequirements` on requests, alternatives and classes, with
/// the exemption of stored values.
#[test]
fn capacity_requests() {
    let template = |requests: Value| -> ResourceClaimTemplate {
        typed(&json!({
            "metadata": {"name": "t", "namespace": "ns", "resourceVersion": "1"},
            "spec": {"spec": {"devices": {"requests": [
                {"name": "r", "exactly": {
                    "deviceClassName": "gpu", "allocationMode": "ExactCount", "count": 1,
                    "capacity": {"requests": requests}
                }}
            ]}}}
        }))
    };
    let path = "spec.spec.devices.requests[0].exactly.capacity.requests";
    assert_eq!(
        messages(&validate_resource_claim_template(&template(
            json!({"memory": "1Gi", "a.example.com/x": "0"})
        ))),
        [] as [&str; 0]
    );
    let bad = template(json!({"a.b/c/d": "1"}));
    let error = format!("{path}: Invalid value: \"a.b/c/d\": must not contain more than one slash");
    assert_eq!(
        messages(&validate_resource_claim_template(&bad)),
        [error.as_str()]
    );
    assert_eq!(
        messages(&validate_resource_claim_template_update(&bad, &bad)),
        [] as [&str; 0]
    );
    assert_eq!(
        messages(&validate_resource_claim_template(&template(
            json!({"memory": "-1"})
        ))),
        [format!(
            "{path}[memory]: Invalid value: \"-1\": must be greater than or equal to 0"
        )]
    );
    let many: serde_json::Map<String, Value> =
        (0..33).map(|i| (format!("c{i}"), json!("1"))).collect();
    assert_eq!(
        messages(&validate_resource_claim_template(&template(many.into()))),
        [format!("{path}: Too many: 33: must have at most 32 items")]
    );

    let class: DeviceClass = typed(&json!({
        "metadata": {"name": "gpu"},
        "spec": {"extendedResourceRequest": {"capacity": {"requests": {"memory": "-1"}}}}
    }));
    assert_eq!(
        messages(&validate_device_class(&class)),
        [
            "spec.extendedResourceRequest.capacity.requests[memory]: Invalid value: \"-1\": must be greater than or equal to 0"
        ]
    );
}

/// `DeviceTaintSelector.all` is unset or true and excludes the other members.
#[test]
fn taint_selector_all() {
    let check = |selector: Value| {
        let selector: rk_api_resource::DeviceTaintSelector = typed(&selector);
        let mut errs = ErrorList::default();
        dra_device_taint_selector(Some(&selector), &FieldPath::new("s"), &mut errs);
        messages(&errs)
    };
    assert_eq!(check(json!({"all": true})), [] as [&str; 0]);
    assert_eq!(check(json!({"driver": "a.example.com"})), [] as [&str; 0]);
    assert_eq!(
        check(json!({"all": true, "driver": "a.example.com", "pool": "p", "device": "d"})),
        [
            "s.driver: Forbidden: may not be set when all is set",
            "s.pool: Forbidden: may not be set when all is set",
            "s.device: Forbidden: may not be set when all is set",
        ]
    );
    assert_eq!(
        check(json!({"all": false})),
        ["s.all: Invalid value: false: must not be equal to false"]
    );
}
