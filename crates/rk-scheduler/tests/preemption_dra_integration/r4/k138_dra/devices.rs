//! Which devices v1.38 allocates, and which it refuses.

use rk_api_resource::resource_v1::{
    CapacityRequestPolicy, CapacityRequirements, ExtendedResourceRequest,
};

use super::*;

const GPU: &str = "example.com/gpu";

/// A device whose attribute `kind` is `kind`.
fn of_kind(name: &str, kind: &str) -> Device {
    let mut d = device(name);
    let attribute = DeviceAttribute {
        string: Some(kind.to_owned()),
        ..DeviceAttribute::default()
    };
    d.attributes = Some(BTreeMap::from([("kind".to_owned(), attribute)]));
    d
}

/// Class `name` for the devices of `kind`, usable as `example.com/<kind>`.
fn extended_class(name: &str, kind: &str) -> DeviceClass {
    let selector = format!(r#"device.attributes["{DRIVER}"].kind == "{kind}""#);
    let mut class = mk_device_class(name, &[selector.as_str()]);
    class.spec.extended_resource_name = Some(format!("example.com/{kind}"));
    class
}

fn requests(name: &str, resources: Amounts<'_>) -> Container {
    needs(ctr(name, &[]), resources, resources)
}

fn picked(req: &BindRequest) -> Vec<&str> {
    let plan = req.dra.as_ref().expect("a DRA plan");
    let allocations = plan
        .updates
        .iter()
        .filter_map(|u| u.set_allocation.as_ref());
    let results = allocations.flat_map(|a| &a.results);
    results.map(|r| r.device.as_str()).collect()
}

/// `DRANodeAllocatableResources` is off in a default v1.38 cluster: devices
/// take nothing from the node, and the node need not declare the feature.
#[test]
fn devices_take_nothing_from_the_node_by_default() {
    let devices = vec![uses(device("d0"), "cpu", &[("device", "100")])];
    let (mut c, _) = core_with(DraOptions::default(), devices);
    add_node(&mut c, node("n1", "10", "10Gi"));
    add_claim(&mut c, mk_claim("ns", "c1", "gpu", &[], 1, "ExactCount"));
    let mut p = user("web", "c1", "1");
    let cpu: Amounts<'_> = &[("cpu", "1")];
    p.status.extra_node_allocatable_resources = entries(&[("", cpu, cpu)]);
    add_pod(&mut c, p);
    let req = bind(&mut c);
    assert_eq!(recorded(&req), None);
}

/// "extended-resource-capacity-requests-feature-disabled" and
/// "extended-resource-capacity-requests-feature-disabled-node-resource".
#[test]
fn a_class_that_requests_capacity_is_not_an_extended_resource() {
    let mut class = extended_class("my-resource-class", "gpu");
    let shares = BTreeMap::from([("shares".to_owned(), q("1"))]);
    class.spec.extended_resource_request = Some(Box::new(ExtendedResourceRequest {
        capacity: Some(Box::new(CapacityRequirements {
            requests: Some(shares),
        })),
    }));
    let (mut c, clock) = core_with(DraOptions::default(), vec![of_kind("gpu0", "gpu")]);
    add_class(&mut c, class);
    let app = requests("app", &[(GPU, "1")]);
    add_pod(&mut c, web(Vec::new(), vec![app], &[]));
    assert_eq!(
        refused(&mut c),
        "device class my-resource-class sets extendedResourceRequest, which requires the \
         DRAExtendedResourceCapacity feature."
    );

    // A device plugin on the node makes the class irrelevant.
    let mut own = node("n1", "10", "10Gi");
    let allocatable = own.status.allocatable.get_or_insert_default();
    allocatable.insert(GPU.to_owned(), q("1"));
    add_node(&mut c, own);
    clock.advance(Duration::from_secs(600));
    assert!(bind(&mut c).dra.is_none());
}

struct ExtendedCase<'a> {
    name: &'a str,
    devices: Vec<Device>,
    init: Vec<Container>,
    containers: Vec<Container>,
    want: &'a [Entry<'a>],
}

/// The "Extended resource claim" cases of `TestBuildNodeAllocatableDRAInfo`.
#[test]
fn entries_of_extended_resources() {
    let small = |name, kind| uses(of_kind(name, kind), "memory", &[("container", "1Gi")]);
    let big = uses(of_kind("gpu0", "gpu"), "cpu", &[("container", "500m")]);
    let one: Amounts<'_> = &[(GPU, "1")];
    let gi1: Amounts<'_> = &[("memory", "1Gi")];
    let gi2: Amounts<'_> = &[("memory", "2Gi")];
    let total: Amounts<'_> = &[("cpu", "500m"), ("memory", "1524Mi")];
    let cases = [
        ExtendedCase {
            name: "DRA GPU with CPU and memory overhead",
            devices: vec![uses(
                big,
                "memory",
                &[("pod", "1Gi"), ("container", "500Mi")],
            )],
            init: Vec::new(),
            containers: vec![requests("c1", one)],
            want: &[
                ("", total, total),
                ("c1", &[("cpu", "500m"), ("memory", "500Mi")], total),
            ],
        },
        ExtendedCase {
            name: "per-container overhead with devices of different containers",
            devices: vec![small("gpu0", "gpu"), small("gpu1", "gpu")],
            init: vec![requests("init", one)],
            containers: vec![requests("c1", one), requests("c2", one)],
            want: &[
                ("", gi2, gi2),
                ("init", gi1, gi1),
                ("c1", gi1, gi1),
                ("c2", gi1, gi1),
            ],
        },
        ExtendedCase {
            name: "multiple resources and init containers sharing requests",
            devices: vec![
                small("fpga0", "fpga"),
                small("gpu0", "gpu"),
                small("gpu1", "gpu"),
            ],
            init: vec![requests("init1", &[(GPU, "2")]), requests("init2", one)],
            containers: vec![requests("c1", &[("example.com/fpga", "1"), (GPU, "1")])],
            want: &[
                ("", gi2, gi2),
                ("init1", gi2, gi2),
                ("init2", gi1, gi1),
                ("c1", gi2, gi2),
            ],
        },
    ];
    for case in cases {
        let (mut c, _) = dra_core(case.devices);
        add_class(&mut c, extended_class("gpus", "gpu"));
        add_class(&mut c, extended_class("fpgas", "fpga"));
        add_pod(&mut c, web(case.init, case.containers, &[]));
        let req = bind(&mut c);
        assert_eq!(recorded(&req), Some(entries(case.want)), "{}", case.name);
    }
}

/// `DRAListTypeAttributes`: `includes` works on lists and on single values.
#[test]
fn a_selector_looks_into_list_attributes() {
    let listed = |name: &str, kinds: &[&str]| {
        let mut d = device(name);
        let attribute = DeviceAttribute {
            strings: kinds.iter().map(|k| (*k).to_owned()).collect(),
            ..DeviceAttribute::default()
        };
        d.attributes = Some(BTreeMap::from([("kind".to_owned(), attribute)]));
        d
    };
    let devices = vec![
        listed("a-b", &["a", "b"]),
        listed("b-c", &["b", "c"]),
        of_kind("d", "d"),
    ];
    for (kind, want) in [("c", Some("b-c")), ("d", Some("d")), ("e", None)] {
        let (mut c, _) = core_with(DraOptions::default(), devices.clone());
        let selector = format!(r#"device.attributes["{DRIVER}"].kind.includes("{kind}")"#);
        let claim = mk_claim("ns", "c1", "gpu", &[selector.as_str()], 1, "ExactCount");
        add_claim(&mut c, claim);
        add_pod(&mut c, user("web", "c1", "1"));
        if let Some(want) = want {
            assert_eq!(picked(&bind(&mut c)), [want], "{kind}");
        } else {
            refused(&mut c);
        }
    }
}

/// An attribute published both with and without the driver's domain has the
/// value of the qualified one.
#[test]
fn a_qualified_attribute_name_wins() {
    let mut d = of_kind("d0", "short");
    let attribute = DeviceAttribute {
        string: Some("qualified".to_owned()),
        ..DeviceAttribute::default()
    };
    let attributes = d.attributes.get_or_insert_default();
    attributes.insert(format!("{DRIVER}/kind"), attribute);
    for (kind, usable) in [("qualified", true), ("short", false)] {
        let (mut c, _) = core_with(DraOptions::default(), vec![d.clone()]);
        let selector = format!(r#"device.attributes["{DRIVER}"].kind == "{kind}""#);
        let claim = mk_claim("ns", "c1", "gpu", &[selector.as_str()], 1, "ExactCount");
        add_claim(&mut c, claim);
        add_pod(&mut c, user("web", "c1", "1"));
        if usable {
            assert_eq!(picked(&bind(&mut c)), ["d0"], "{kind}");
        } else {
            refused(&mut c);
        }
    }
}

/// `DeviceTaintSelector.all`, which v1.38 requires for a rule that taints
/// every device.
#[test]
fn a_taint_rule_for_all_devices() {
    let (mut c, clock) = core_with(DraOptions::default(), vec![device("d0")]);
    let mut rule = mk_taint_rule("all", "pool1", None, "NoSchedule");
    rule.spec.device_selector = Some(Box::new(DeviceTaintSelector {
        all: Some(true),
        ..DeviceTaintSelector::default()
    }));
    let rule = DeviceTaintRuleObject(rule);
    c.on_dra_event(&DraEvent::DeviceTaintRule(added(rule.clone())));
    add_claim(&mut c, mk_claim("ns", "c1", "gpu", &[], 1, "ExactCount"));
    add_pod(&mut c, user("web", "c1", "1"));
    refused(&mut c);
    c.on_dra_event(&DraEvent::DeviceTaintRule(deleted(rule)));
    clock.advance(Duration::from_secs(600));
    assert_eq!(picked(&bind(&mut c)), ["d0"]);
}

/// "node-allocatable-resource-with-capacity": a `capacityKey` counts what
/// the claim consumes of a shared device, not what the device has.
#[test]
fn a_mapped_capacity_counts_what_the_claim_consumes() {
    let mut d = uses(device("cpus"), "cpu", &[("key", "dra.example.com/cpu")]);
    d.allow_multiple_allocations = Some(true);
    let cpu = DeviceCapacity {
        value: q("64"),
        request_policy: Some(Box::new(CapacityRequestPolicy {
            default: Some(q("4")),
            ..CapacityRequestPolicy::default()
        })),
    };
    d.capacity = Some(BTreeMap::from([("cpu".to_owned(), cpu)]));
    let (mut c, _) = dra_core(vec![d]);
    for (name, requested, want) in [("c1", None, "4"), ("c2", Some("5"), "5")] {
        let mut claim = mk_claim("ns", name, "gpu", &[], 1, "ExactCount");
        let request = claim.spec.devices.requests.as_mut().unwrap();
        let exactly = request.first_mut().unwrap().exactly.as_mut().unwrap();
        exactly.capacity = requested.map(|v| {
            Box::new(CapacityRequirements {
                requests: Some(BTreeMap::from([("cpu".to_owned(), q(v))])),
            })
        });
        add_claim(&mut c, claim);
        add_pod(&mut c, user(&format!("web-{name}"), name, "0"));
        let req = bind(&mut c);
        let cpu: Amounts<'_> = &[("cpu", want)];
        let want = entries(&[("", cpu, cpu), ("app", &[], cpu)]);
        assert_eq!(recorded(&req), Some(want), "{name}");
    }
    // The device has 55 left, the node only 1.
    add_claim(&mut c, mk_claim("ns", "c3", "gpu", &[], 1, "ExactCount"));
    add_pod(&mut c, user("web-c3", "c3", "0"));
    assert_eq!(refused(&mut c), "Insufficient cpu.");
}
