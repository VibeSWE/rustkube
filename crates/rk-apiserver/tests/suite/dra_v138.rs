//! `resource.k8s.io/v1` fields whose feature gate changed or was added in
//! Kubernetes v1.38: what a server with the default gates stores.

use rk_api_resource::{NodeAllocatableOverhead, NodeAllocatableResource, ResourceSlice};
use rk_apiserver::registry::RESOURCESLICES;
use rk_wire::Method;
use serde_json::{Value, json};

use crate::core_v138::edit_stored;
use crate::dra_r4::{SLICES, api, slice};
use crate::r4::req;

/// `dropDisabledDRANodeAllocatableResourcesFields`: the gate is on by default
/// only from `MinCompatibilityVersion` 1.38, so a new use is dropped and a
/// stored one stays writable.
#[test]
fn slice_node_allocatable_resources_need_a_stored_use() {
    let a = api();
    let target = format!("{SLICES}/s");
    let resources = |o: &Value| {
        o["spec"]["devices"][0]
            .get("nodeAllocatableResources")
            .cloned()
    };
    let with = |mut o: Value, value: &Value| {
        o["spec"]["devices"][0]["nodeAllocatableResources"] = value.clone();
        o
    };
    let cpu = json!({"cpu": {"overhead": {"perPod": "100m"}}});

    let (code, stored) = req(&a, Method::Post, SLICES, with(slice("s"), &cpu));
    assert_eq!(code, 201, "{stored}");
    assert_eq!(resources(&stored), None, "{stored}");
    let (code, stored) = req(&a, Method::Put, &target, with(stored, &cpu));
    assert_eq!(code, 200, "{stored}");
    assert_eq!(resources(&stored), None, "{stored}");

    edit_stored(&a, RESOURCESLICES.key("", "s"), |s: &mut ResourceSlice| {
        let overhead = NodeAllocatableOverhead {
            per_pod: Some("100m".parse().unwrap()),
            ..NodeAllocatableOverhead::default()
        };
        let cpu = NodeAllocatableResource {
            overhead: Some(Box::new(overhead)),
            ..NodeAllocatableResource::default()
        };
        s.spec.devices[0].node_allocatable_resources = Some([("cpu".to_owned(), cpu)].into());
    });
    let (code, stored) = req(&a, Method::Get, &target, Value::Null);
    assert_eq!(code, 200, "{stored}");
    assert_eq!(resources(&stored), Some(cpu.clone()), "{stored}");

    // The stored use keeps a changed value, also on another device.
    let memory = json!({"memory": {"overhead": {"perPod": "1Gi"}}});
    let mut changed = with(stored, &memory);
    let mut second = changed["spec"]["devices"][0].clone();
    second["name"] = json!("g1");
    let devices = changed["spec"]["devices"].as_array_mut().unwrap();
    devices.push(second);
    let (code, stored) = req(&a, Method::Put, &target, changed);
    assert_eq!(code, 200, "{stored}");
    assert_eq!(resources(&stored), Some(memory.clone()), "{stored}");
    assert_eq!(
        stored["spec"]["devices"][1]["nodeAllocatableResources"], memory,
        "{stored}"
    );

    // Once no device uses it, it is dropped again.
    let mut cleared = with(stored, &Value::Null);
    cleared["spec"]["devices"][1]["nodeAllocatableResources"] = Value::Null;
    let (code, cleared) = req(&a, Method::Put, &target, cleared);
    assert_eq!(code, 200, "{cleared}");
    assert_eq!(resources(&cleared), None, "{cleared}");
    let (code, again) = req(&a, Method::Put, &target, with(cleared, &cpu));
    assert_eq!(code, 200, "{again}");
    assert_eq!(resources(&again), None, "{again}");
}
