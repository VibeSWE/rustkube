//! Dynamic resources in v1.38: node allocatable resources of devices
//! (`DRANodeAllocatableResources`) and the smaller changes next to them.

use rk_api_core::core_v1::{self, ExtraNodeAllocatableResource};
use rk_api_resource::resource_v1::{
    NodeAllocatableMapping, NodeAllocatableOverhead, NodeAllocatableResource,
};

use super::*;

mod api;
mod devices;
mod entries;

const DRIVER: &str = "dra.example.com";
const FEATURE: &str = "DRAExtraNodeAllocatableResources";
const NEEDS_FEATURE: &str = "node does not declare the DRAExtraNodeAllocatableResources feature \
     (requires a kubelet with the DRANodeAllocatableResources feature gate enabled)";

type Amounts<'a> = &'a [(&'a str, &'a str)];
/// Container name, requests and limits.
type Entry<'a> = (&'a str, Amounts<'a>, Amounts<'a>);
/// Request, device and consumed capacity.
type Allocated<'a> = (&'a str, &'a str, Amounts<'a>);

fn amounts(list: Amounts<'_>) -> Option<BTreeMap<String, Quantity>> {
    (!list.is_empty()).then(|| qmap(list))
}

fn entries(want: &[Entry<'_>]) -> Vec<ExtraNodeAllocatableResource> {
    want.iter()
        .map(|&(name, requests, limits)| ExtraNodeAllocatableResource {
            container_name: name.to_owned(),
            requests: amounts(requests),
            limits: amounts(limits),
        })
        .collect()
}

fn device(name: &str) -> Device {
    Device {
        name: name.to_owned(),
        ..Device::default()
    }
}

/// Gives `d` a `nodeAllocatableResources` entry for `resource`.
fn uses(mut d: Device, resource: &str, how: Amounts<'_>) -> Device {
    let mut r = NodeAllocatableResource::default();
    let mapping = |r: &mut NodeAllocatableResource, set: &dyn Fn(&mut NodeAllocatableMapping)| {
        set(r.mapping.get_or_insert_default());
    };
    let overhead = |r: &mut NodeAllocatableResource, set: &dyn Fn(&mut NodeAllocatableOverhead)| {
        set(r.overhead.get_or_insert_default());
    };
    for &(what, v) in how {
        match what {
            "device" => mapping(&mut r, &|m| m.device_multiplier = Some(q(v))),
            "key" => mapping(&mut r, &|m| m.capacity_key = Some(v.to_owned())),
            "multiplier" => mapping(&mut r, &|m| m.capacity_multiplier = Some(q(v))),
            "pod" => overhead(&mut r, &|o| o.per_pod = Some(q(v))),
            "container" => overhead(&mut r, &|o| o.per_container = Some(q(v))),
            _ => panic!("{what}"),
        }
    }
    d.node_allocatable_resources
        .get_or_insert_default()
        .insert(resource.to_owned(), r);
    d
}

/// A container using `claims`, each a claim name or `claim/request`.
fn ctr(name: &str, claims: &[&str]) -> Container {
    let claims = claims.iter().map(|c| {
        let (name, request) = c.split_once('/').unwrap_or((c, ""));
        core_v1::ResourceClaim {
            name: name.to_owned(),
            request: request.to_owned(),
        }
    });
    let mut c = container(name, "0", "0");
    c.resources.requests = None;
    c.resources.claims = Some(claims.collect());
    c
}

fn needs(mut c: Container, requests: Amounts<'_>, limits: Amounts<'_>) -> Container {
    c.resources.requests = amounts(requests);
    c.resources.limits = amounts(limits);
    c
}

/// Pod `ns/web` with claims `claims`.
fn web(init: Vec<Container>, containers: Vec<Container>, claims: &[&str]) -> Pod {
    let mut p = pod("ns", "web", "0", "0");
    p.spec.init_containers = init;
    p.spec.containers = Some(containers);
    claims.iter().fold(p, |p, c| with_dra_claim(p, c, c))
}

/// Pod `name` with claim `claim` whose container requests `cpu`.
fn user(name: &str, claim: &str, cpu: &str) -> Pod {
    let c = needs(ctr("app", &["gpu"]), &[("cpu", cpu)], &[]);
    let mut p = pod("ns", name, "0", "0");
    p.spec.containers = Some(vec![c]);
    with_dra_claim(p, "gpu", claim)
}

fn allocated(name: &str, results: &[Allocated<'_>]) -> ResourceClaim {
    let mut claim = mk_claim("ns", name, "gpu", &[], 1, "ExactCount");
    let results = results.iter().map(|&(request, device, consumed)| {
        let mut r = DeviceRequestAllocationResult {
            driver: DRIVER.to_owned(),
            pool: "pool1".to_owned(),
            device: device.to_owned(),
            consumed_capacity: amounts(consumed),
            ..DeviceRequestAllocationResult::default()
        };
        request.clone_into(&mut r.request);
        r
    });
    claim.status.allocation = Some(Box::new(AllocationResult {
        devices: DeviceAllocationResult {
            results: results.collect(),
            ..DeviceAllocationResult::default()
        },
        ..AllocationResult::default()
    }));
    claim
}

fn slice(name: &str, driver: &str, devices: Vec<Device>) -> ResourceSlice {
    mk_slice(name, driver, "pool1", 1, Some("n1"), None, devices)
}

fn add_class(c: &mut Core, class: DeviceClass) {
    c.on_dra_event(&DraEvent::DeviceClass(added(DeviceClassObject(class))));
}

fn add_slice(c: &mut Core, slice: ResourceSlice) {
    let e = added(ResourceSliceObject(slice));
    c.on_dra_event(&DraEvent::ResourceSlice(e));
}

fn add_claim(c: &mut Core, claim: ResourceClaim) {
    let e = added(ResourceClaimObject(claim));
    c.on_dra_event(&DraEvent::ResourceClaim(e));
}

fn declares(mut n: Node, features: &[&str]) -> Node {
    n.status.declared_features = features.iter().map(|f| (*f).to_owned()).collect();
    n
}

/// Node `n1` with 10 cpu and 10Gi, whose devices are `devices`, and class
/// `gpu` that selects all of them.
fn dra_core(devices: Vec<Device>) -> (Core, Arc<FakeClock>) {
    let options = DraOptions {
        node_allocatable: true,
        ..DraOptions::default()
    };
    core_with(options, devices)
}

fn core_with(dra: DraOptions, devices: Vec<Device>) -> (Core, Arc<FakeClock>) {
    let clock = FakeClock::new();
    let options = SchedulerOptions {
        dra: Some(dra),
        ..opts_preempt_dra()
    };
    let mut c = SchedulerCore::new(&options, Arc::clone(&clock));
    add_node(&mut c, declares(node("n1", "10", "10Gi"), &[FEATURE]));
    add_class(&mut c, mk_device_class("gpu", &[]));
    add_slice(&mut c, slice("slice1", DRIVER, devices));
    (c, clock)
}

fn bind(c: &mut Core) -> BindRequest {
    match c.schedule_one() {
        Some(CycleOutcome::Bind(req)) => req,
        other => panic!("expected a bind, got {other:?}"),
    }
}

/// The message about the only node, without the `0/1 nodes are available: 1 `
/// in front.
fn refused(c: &mut Core) -> String {
    let message = match c.schedule_one() {
        Some(CycleOutcome::Unschedulable(rep)) => rep.message,
        other => panic!("expected an unschedulable pod, got {other:?}"),
    };
    let reason = message.strip_prefix("0/1 nodes are available: 1 ");
    reason.expect(&message).to_owned()
}

/// What PreBind records in `status.extraNodeAllocatableResources`.
fn recorded(req: &BindRequest) -> Option<Vec<ExtraNodeAllocatableResource>> {
    req.dra.as_ref()?.extra_node_allocatable.clone()
}
