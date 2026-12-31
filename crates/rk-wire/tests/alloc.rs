//! Checked-in `#[global_allocator]` (`CountingAlloc`) gate proving **0 heap
//! allocations** in the steady state of the wire kernel, measured on the
//! calling thread only (const native TLS, so libtest's other threads never
//! contaminate a measurement):
//!
//! 1. Request routing: `parse_request` (path decoding, safety gates, verb
//!    mapping, the full `QueryOptions` conversion) into a warmed `UrlScratch`.
//! 2. Media negotiation: `Accept` (q-values, `as=Table` / partial transforms,
//!    `stream=watch`) and `Content-Type`.
//! 3. JSON encoding (compact and pretty) and protobuf `k8s\0` encoding of a
//!    realistic Pod and PodList into a reused `ScratchBuf`.
//! 4. Watch framing: JSON lines and length-prefixed protobuf frames, plus the
//!    incremental decoders consuming a warmed stream.
//! 5. Streaming `PartialObjectMetadata(List)` projections.

#![allow(clippy::cast_possible_truncation)]
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::too_many_lines,
    missing_docs
)]

use std::alloc::{GlobalAlloc, Layout, System};
use std::cell::Cell;
use std::hint::black_box;

use rk_api_core::core_v1::{
    Container, ContainerPort, ContainerState, ContainerStateRunning, ContainerStatus, EnvVar, Pod,
    PodCondition, PodIP, PodList, PodSpec, PodStatus,
};
use rk_api_meta::{ListMeta, ObjectMeta, OwnerReference, Time};
use rk_wire::media::{EndpointKind, MetaVersion, NegotiationContext, ServedFormats};
use rk_wire::url::{Method, UrlScratch};
use rk_wire::watch::{EventType, JsonWatchDecoder, ProtoWatchDecoder};
use rk_wire::{
    ScratchBuf, encode_json, encode_json_pretty, encode_partial_json, encode_partial_list_json,
    encode_partial_list_protobuf, encode_partial_protobuf, encode_protobuf, negotiate_input,
    negotiate_output, parse_request, write_json_event, write_proto_event,
};

struct CountingAlloc;

#[derive(Clone, Copy)]
struct ThreadAllocState {
    tracking: bool,
    calls: usize,
    bytes: usize,
    max_single: usize,
}

thread_local! {
    /// Per-thread counter in `const`-initialised native TLS (no destructor,
    /// no lazy heap allocation).
    static THREAD_ALLOC: Cell<ThreadAllocState> = const {
        Cell::new(ThreadAllocState {
            tracking: false,
            calls: 0,
            bytes: 0,
            max_single: 0,
        })
    };
}

#[inline]
fn record_alloc(size: usize) {
    if let Ok(()) = THREAD_ALLOC.try_with(|cell| {
        let mut state = cell.get();
        if state.tracking {
            state.calls = state.calls.saturating_add(1);
            state.bytes = state.bytes.saturating_add(size);
            if size > state.max_single {
                state.max_single = size;
            }
            cell.set(state);
        }
    }) {}
}

struct TrackingGuard {
    prev: bool,
}

impl TrackingGuard {
    fn enter() -> Self {
        let prev = THREAD_ALLOC.with(|cell| {
            let mut state = cell.get();
            let prev = state.tracking;
            state.tracking = true;
            cell.set(state);
            prev
        });
        Self { prev }
    }
}

impl Drop for TrackingGuard {
    fn drop(&mut self) {
        if let Ok(()) = THREAD_ALLOC.try_with(|cell| {
            let mut state = cell.get();
            state.tracking = self.prev;
            cell.set(state);
        }) {}
    }
}

// SAFETY: Delegates every allocator operation directly to `std::alloc::System`
// while counting only the measuring thread's calls / bytes via `const` native
// TLS (`!needs_drop`, zero heap allocation, safe during thread teardown).
#[allow(unsafe_code)]
unsafe impl GlobalAlloc for CountingAlloc {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        record_alloc(layout.size());
        // SAFETY: Delegates directly to the standard `System` allocator.
        unsafe { System.alloc(layout) }
    }

    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        // SAFETY: Delegates directly to the standard `System` allocator.
        unsafe { System.dealloc(ptr, layout) }
    }

    unsafe fn alloc_zeroed(&self, layout: Layout) -> *mut u8 {
        record_alloc(layout.size());
        // SAFETY: Delegates directly to the standard `System` allocator.
        unsafe { System.alloc_zeroed(layout) }
    }

    unsafe fn realloc(&self, ptr: *mut u8, layout: Layout, new_size: usize) -> *mut u8 {
        record_alloc(new_size);
        // SAFETY: Delegates directly to the standard `System` allocator.
        unsafe { System.realloc(ptr, layout, new_size) }
    }
}

#[global_allocator]
static ALLOC: CountingAlloc = CountingAlloc;

fn measure_allocs<R>(f: impl FnOnce() -> R) -> (R, usize, usize) {
    let before = THREAD_ALLOC.with(Cell::get);
    let guard = TrackingGuard::enter();
    let result = f();
    drop(guard);
    let after = THREAD_ALLOC.with(Cell::get);
    (
        result,
        after.calls.saturating_sub(before.calls),
        after.bytes.saturating_sub(before.bytes),
    )
}

fn measure_allocs_with_peak<R>(f: impl FnOnce() -> R) -> (R, usize, usize, usize) {
    let before = THREAD_ALLOC.with(|cell| {
        let mut s = cell.get();
        s.max_single = 0;
        cell.set(s);
        s
    });
    let guard = TrackingGuard::enter();
    let result = f();
    drop(guard);
    let after = THREAD_ALLOC.with(Cell::get);
    (
        result,
        after.calls.saturating_sub(before.calls),
        after.bytes.saturating_sub(before.bytes),
        after.max_single,
    )
}

/// Runs `f` once to warm buffers, then asserts a second run allocates nothing.
fn assert_steady_state_zero_allocs(phase: &str, mut f: impl FnMut()) {
    f();
    let ((), calls, bytes) = measure_allocs(&mut f);
    assert_eq!(
        (calls, bytes),
        (0, 0),
        "expected 0 heap allocations during `{phase}`, observed {calls} call(s) / {bytes} byte(s)"
    );
}

fn pod(i: usize) -> Pod {
    let name = format!("web-{i}");
    Pod {
        type_meta: Pod::type_meta(),
        metadata: ObjectMeta {
            name,
            namespace: "production".into(),
            uid: "5f0c1c2e-9a1b-4c55-8e0e-6b8a3f8f1d2a".into(),
            resource_version: "123456".into(),
            generation: 3,
            creation_timestamp: Time::from_unix_seconds(1_700_000_000),
            labels: Some(
                [
                    ("app", "web"),
                    ("tier", "<frontend>"),
                    ("pod-template-hash", "7c9f8d"),
                ]
                .into_iter()
                .map(|(k, v)| (k.to_owned(), v.to_owned()))
                .collect(),
            ),
            annotations: Some(
                [(
                    "note".to_owned(),
                    "a \"quoted\" & escaped\nvalue".to_owned(),
                )]
                .into(),
            ),
            owner_references: vec![OwnerReference {
                api_version: "apps/v1".into(),
                kind: "ReplicaSet".into(),
                name: "web-7c9f8d".into(),
                uid: "0d3c".into(),
                controller: Some(true),
                ..OwnerReference::default()
            }],
            finalizers: vec!["example.com/protect".into()],
            ..ObjectMeta::default()
        },
        spec: PodSpec {
            containers: Some(vec![Container {
                name: "app".into(),
                image: "registry.example.com/web:1.2.3".into(),
                args: vec!["--port=8080".into(), "--verbose".into()],
                ports: vec![ContainerPort {
                    container_port: 8080,
                    protocol: "TCP".into(),
                    ..ContainerPort::default()
                }],
                env: vec![EnvVar {
                    name: "MODE".into(),
                    value: "prod".into(),
                    ..EnvVar::default()
                }],
                ..Container::default()
            }]),
            node_name: "node-a".into(),
            restart_policy: "Always".into(),
            ..PodSpec::default()
        },
        status: PodStatus {
            phase: "Running".into(),
            conditions: vec![PodCondition {
                type_: "Ready".into(),
                status: "True".into(),
                last_transition_time: Time::from_unix_seconds(1_700_000_100),
                ..PodCondition::default()
            }],
            pod_ips: vec![PodIP {
                ip: "10.244.0.7".into(),
            }],
            container_statuses: vec![ContainerStatus {
                name: "app".into(),
                ready: true,
                restart_count: 1,
                started: Some(true),
                state: ContainerState {
                    running: Some(Box::new(ContainerStateRunning {
                        started_at: Time::from_unix_seconds(1_700_000_050),
                    })),
                    ..ContainerState::default()
                },
                ..ContainerStatus::default()
            }],
            ..PodStatus::default()
        },
    }
}

#[test]
fn counting_alloc_counts() {
    let (_boxed, calls, bytes) = measure_allocs(|| black_box(Box::new([42_u8; 64])));
    assert!(calls >= 1 && bytes >= 64);
}

#[test]
fn routing_and_negotiation_are_zero_alloc() {
    let mut scratch = UrlScratch::new();
    let targets = [
        "/api/v1/namespaces/kube-system/pods?labelSelector=app%3Dweb%2Ctier%20in%20(a%2Cb)&fieldSelector=spec.nodeName%3Dnode-a&limit=500&continue=abc&resourceVersion=12&resourceVersionMatch=NotOlderThan&timeoutSeconds=30",
        "/apis/apps/v1/namespaces/default/deployments/web/scale",
        "/api/v1/watch/namespaces/default/pods?allowWatchBookmarks=true&sendInitialEvents=true&resourceVersionMatch=NotOlderThan",
        // An unescaped `metadata.name` selector value is borrowed (`Cow::Borrowed`).
        "/api/v1/namespaces/default/pods?fieldSelector=metadata.name%3Dweb-0&watch=1",
        "/apis/coordination.k8s.io/v1/namespaces/kube-node-lease/leases/node-a?dryRun=All&fieldManager=kubelet&fieldValidation=Strict&force=true",
        "/api/v1/namespaces/default/pods?gracePeriodSeconds=0&propagationPolicy=Foreground&pretty=true",
        "/healthz/etcd",
        "/openapi/v3/apis/apps/v1",
        "/apis",
    ];
    assert_steady_state_zero_allocs("parse_request", || {
        for t in targets {
            scratch.reset();
            let ri = parse_request(Method::Get, t, &mut scratch).unwrap();
            black_box(&ri);
        }
        scratch.reset();
        assert!(
            parse_request(
                Method::Delete,
                "/api/v1/namespaces/default/pods",
                &mut scratch
            )
            .is_ok()
        );
    });

    let ctx = NegotiationContext {
        served: ServedFormats::DEFAULT,
        endpoint: EndpointKind::List,
        tables: true,
    };
    let accepts = [
        "application/json;as=Table;v=v1;g=meta.k8s.io,application/json;as=Table;v=v1beta1;g=meta.k8s.io,application/json",
        "application/vnd.kubernetes.protobuf;as=PartialObjectMetadataList;g=meta.k8s.io;v=v1, application/json;q=0.9",
        r#"application/json;note="a;q=0;b";as="Tab\le";g=meta.k8s.io;v="v\1""#,
        "application/json;sv=v9, application/json",
        "application/json;q=1;sv=v9, application/vnd.kubernetes.protobuf;q=0.5",
        "application/json;q=0.9;as=Table;g=meta.k8s.io;v=v1;pretty=1",
        "text/html, application/xhtml+xml, */*;q=0.8",
        "application/vnd.kubernetes.protobuf, */*",
        "",
    ];
    assert_steady_state_zero_allocs("negotiate_output / negotiate_input", || {
        for a in accepts {
            black_box(negotiate_output(a, &ctx).unwrap());
        }
        black_box(
            negotiate_input("application/json; charset=utf-8", ServedFormats::DEFAULT).unwrap(),
        );
        black_box(
            negotiate_input(
                "application/vnd.kubernetes.protobuf",
                ServedFormats::DEFAULT,
            )
            .unwrap(),
        );
    });
}

#[test]
fn codecs_are_zero_alloc_into_warm_buffers() {
    let p = pod(0);
    let list = PodList {
        type_meta: PodList::type_meta(),
        metadata: ListMeta {
            resource_version: "99".into(),
            continue_: "token".into(),
            ..ListMeta::default()
        },
        items: Some((0..32).map(pod).collect()),
    };
    let mut buf = ScratchBuf::new();
    let mut tmp = ScratchBuf::new();

    assert_steady_state_zero_allocs("encode_json(Pod)", || {
        buf.reset();
        encode_json(&p, buf.as_mut_vec()).unwrap();
    });
    assert_steady_state_zero_allocs("encode_json(PodList x32)", || {
        buf.reset();
        encode_json(&list, buf.as_mut_vec()).unwrap();
    });
    // Pretty output of 32 pods exceeds `SCRATCH_SHRINK_THRESHOLD` (64 KiB), so
    // `ScratchBuf::reset` deliberately releases it; gate a list that stays warm.
    let small = PodList {
        items: list.items.as_ref().map(|v| v[..8].to_vec()),
        ..list.clone()
    };
    assert_steady_state_zero_allocs("encode_json_pretty(PodList x8)", || {
        buf.reset();
        encode_json_pretty(&small, buf.as_mut_vec(), &mut tmp).unwrap();
        assert!(buf.len() < rk_wire::scratch::SCRATCH_SHRINK_THRESHOLD);
    });
    assert_steady_state_zero_allocs("encode_protobuf(Pod)", || {
        buf.reset();
        encode_protobuf(&p, buf.as_mut_vec()).unwrap();
    });
    assert_steady_state_zero_allocs("encode_protobuf(PodList x32)", || {
        buf.reset();
        encode_protobuf(&list, buf.as_mut_vec()).unwrap();
    });
    assert_steady_state_zero_allocs("partial projections", || {
        buf.reset();
        let out = buf.as_mut_vec();
        encode_partial_json(&p, MetaVersion::V1, out).unwrap();
        encode_partial_protobuf(&p, MetaVersion::V1, out).unwrap();
        encode_partial_list_json(&list, MetaVersion::V1, out).unwrap();
        encode_partial_list_protobuf(&list, MetaVersion::V1Beta1, out).unwrap();
    });

    // P2.2: encoding an object-valued CRD `default` (`{"k":1}`) via
    // `wk::Json::write_json` into a warmed buffer must perform 0 heap allocations.
    let crd_schema = rk_api_apiextensions::JSONSchemaProps {
        type_: "object".into(),
        default: Some(rk_api_meta::Json::new(br#"{"k":1}"#.to_vec())),
        example: Some(rk_api_meta::Json::new(
            br#"{"nested":{"arr":[1,2,{"a":"b<c"}]}}"#.to_vec(),
        )),
        ..rk_api_apiextensions::JSONSchemaProps::default()
    };
    assert_steady_state_zero_allocs(
        "encode_json(JSONSchemaProps with object wk::Json default)",
        || {
            buf.reset();
            encode_json(&crd_schema, buf.as_mut_vec()).unwrap();
        },
    );
}

#[test]
fn watch_framing_is_zero_alloc() {
    let pods: Vec<Pod> = (0..8).map(pod).collect();
    let mut json = ScratchBuf::new();
    let mut proto = ScratchBuf::new();
    let mut jd = JsonWatchDecoder::default();
    let mut pd = ProtoWatchDecoder::default();
    assert_steady_state_zero_allocs("watch encode + incremental decode", || {
        json.reset();
        proto.reset();
        for p in &pods {
            write_json_event(EventType::Modified, p, json.as_mut_vec()).unwrap();
            write_proto_event(EventType::Modified, p, proto.as_mut_vec()).unwrap();
        }
        let mut frames = 0;
        for chunk in json.as_slice().chunks(97) {
            jd.push(chunk);
            while let Some(f) = jd.next_frame().unwrap() {
                black_box(f.object);
                frames += 1;
            }
        }
        for chunk in proto.as_slice().chunks(97) {
            pd.push(chunk);
            while let Some(f) = pd.next_frame().unwrap() {
                black_box(f.object);
                frames += 1;
            }
        }
        assert_eq!(frames, 2 * pods.len());
    });
}

#[test]
fn any_null_and_canonical_len_are_zero_alloc() {
    // P1.2b (R3): `Any::read_json` on `null` (with or without surrounding
    // whitespace) performs 0 heap allocations and retains `capacity == 0`.
    let (a, calls, bytes) = measure_allocs(|| {
        let mut v = rk_api_meta::Any::default();
        v.read_json(b"null").unwrap();
        v
    });
    assert_eq!((calls, bytes), (0, 0), "Any::read_json(\"null\") allocated");
    assert!(a.is_zero());
    assert_eq!(a.capacity(), 0);

    let (a2, calls2, bytes2) =
        measure_allocs(|| rk_api_meta::Any::from_json(b" \t null \n ").unwrap());
    assert_eq!(
        (calls2, bytes2),
        (0, 0),
        "Any::from_json(\" \\t null \\n \") allocated"
    );
    assert!(a2.is_zero());
    assert_eq!(a2.capacity(), 0);

    // Zero-alloc exact canonical length calculation pass.
    let (lens, calls3, bytes3) = measure_allocs(|| {
        (
            rk_api_meta::Any::canonical_len(b"null").unwrap(),
            rk_api_meta::Any::canonical_len(br#""<""#).unwrap(),
            rk_api_meta::Any::canonical_len(br#"{"b":1,"a":"<"}"#).unwrap(),
            rk_api_meta::Any::canonical_len(b"[1.0,-0,1e2,true,false,null]").unwrap(),
        )
    });
    assert_eq!((calls3, bytes3), (0, 0), "Any::canonical_len allocated");
    assert_eq!(lens, (0, 8, 20, 25));
}

#[test]
fn any_whitespace_container_allocations_are_budget_bounded() {
    // R4 P1: Nonempty `Any` containers with massive interior whitespace must
    // NEVER allocate buffers sized to raw input length.
    let ws_arr = format!("[{}0]", " ".repeat(10_000));
    let ((len, any_arr), calls, bytes, max_single) = measure_allocs_with_peak(|| {
        let mut a = rk_api_meta::Any::default();
        let n = a.read_json_bounded(ws_arr.as_bytes(), 3).unwrap();
        (n, a)
    });
    assert_eq!(len, 3);
    assert_eq!(any_arr.as_json(), b"[0]");
    assert!(any_arr.capacity() <= 3);
    assert!(
        bytes <= 32 && max_single <= 32,
        "array with 10 000 spaces allocated {bytes} B across {calls} call(s) (max {max_single} B)"
    );

    // Same for a whitespace-padded object with duplicate keys (`{"a":1,"a":2}` -> `{"a":2}`).
    let ws_obj = format!(
        "{{{}\"a\":{}1,{}\"a\":{}2}}",
        " ".repeat(5_000),
        " ".repeat(5_000),
        " ".repeat(5_000),
        " ".repeat(5_000),
    );
    let ((obj_len, any_obj), obj_calls, obj_bytes, obj_max) = measure_allocs_with_peak(|| {
        let mut a = rk_api_meta::Any::default();
        let n = a.read_json_bounded(ws_obj.as_bytes(), 7).unwrap();
        (n, a)
    });
    assert_eq!(obj_len, 7);
    assert_eq!(any_obj.as_json(), br#"{"a":2}"#);
    assert!(any_obj.capacity() <= 7);
    assert!(
        obj_bytes < 4_096 && obj_max < 2_048,
        "object with 20 000 spaces allocated {obj_bytes} B across {obj_calls} call(s) (max {obj_max} B)"
    );

    // Through `rk_wire::decode_json` on `TableRow` with tight budget.
    let row_json = format!(r#"{{"cells":[{ws_arr}]}}"#);
    let slot = u32::try_from(core::mem::size_of::<rk_api_meta::Any>()).unwrap();
    let opts = rk_wire::DecodeOptions {
        max_decoded_bytes: slot + 3,
        ..rk_wire::DecodeOptions::default()
    };
    let mut warnings = Vec::new();
    let (row, row_calls, row_bytes, row_max) = measure_allocs_with_peak(|| {
        rk_wire::decode_json::<rk_api_meta::TableRow>(row_json.as_bytes(), &opts, &mut warnings)
            .unwrap()
    });
    assert_eq!(row.cells.as_ref().unwrap()[0].as_json(), b"[0]");
    assert_eq!(row.cells.as_ref().unwrap()[0].capacity(), 3);
    assert!(
        row_bytes < 1_024 && row_max < 512,
        "TableRow decode with 10 000 spaces allocated {row_bytes} B across {row_calls} call(s) (max {row_max} B)"
    );
}

/// Regression (R5 P1 #1 + P2 #2 + P2 #3): two-pass zero-`Val` exact-capacity
/// canonicalisation performs ZERO scratch heap allocations for nested objects,
/// arrays, and overwritten duplicate keys — only one exact-sized output buffer
/// allocation (`bytes <= budget`, `max_single <= budget`, `capacity == len`).
#[test]
fn any_nested_object_and_overwritten_dup_zero_scratch_allocs() {
    // P1 #1: `{"a":[0,1,2,3]}` with exact 15-byte budget -> 1 alloc of 15 B.
    let ((len, any), calls, bytes, max_single) = measure_allocs_with_peak(|| {
        let mut a = rk_api_meta::Any::default();
        let n = a.read_json_bounded(br#"{"a":[0,1,2,3]}"#, 15).unwrap();
        (n, a)
    });
    assert_eq!(len, 15);
    assert_eq!(any.as_json(), br#"{"a":[0,1,2,3]}"#);
    assert_eq!(any.capacity(), 15);
    assert!(
        calls == 1 && bytes <= 15 && max_single <= 15,
        "expected 1 exact 15 B alloc with zero scratch, observed {calls} call(s) / {bytes} B (peak {max_single} B)"
    );

    // Out-of-order object with nested array (`{"b":1,"a":[0,1,2,3]}` -> 21 B).
    let ((len2, any2), calls2, bytes2, max2) = measure_allocs_with_peak(|| {
        let mut a = rk_api_meta::Any::default();
        let n = a
            .read_json_bounded(br#"{"b":1,"a":[0,1,2,3]}"#, 21)
            .unwrap();
        (n, a)
    });
    assert_eq!(len2, 21);
    assert_eq!(any2.as_json(), br#"{"a":[0,1,2,3],"b":1}"#);
    assert_eq!(any2.capacity(), 21);
    assert!(
        calls2 == 1 && bytes2 <= 21 && max2 <= 21,
        "expected 1 exact 21 B alloc with zero scratch, observed {calls2} call(s) / {bytes2} B (peak {max2} B)"
    );

    // P2 #3: larger overwritten duplicate values (`{"\u0061":10,"a":2}` and
    // `{"\u0061":[1,2,3,4,5],"a":2}` and a >16-key overwritten object) fit
    // exact 7-byte budget with 1 exact 7 B allocation and 0 scratch heap allocs.
    let big_overwritten = format!(
        r#"{{"\u0061":{{{}}},"a":2}}"#,
        (0..20)
            .map(|k| format!(r#""k{k}":{k}"#))
            .collect::<Vec<_>>()
            .join(",")
    );
    for input in [
        &br#"{"\u0061":10,"a":2}"#[..],
        br#"{"\u0061":[1,2,3,4,5],"a":2}"#,
        big_overwritten.as_bytes(),
    ] {
        let ((n, a), c, b, m) = measure_allocs_with_peak(|| {
            let mut v = rk_api_meta::Any::default();
            let n = v.read_json_bounded(input, 7).unwrap();
            (n, v)
        });
        assert_eq!(n, 7);
        assert_eq!(a.as_json(), br#"{"a":2}"#);
        assert_eq!(a.capacity(), 7);
        assert!(
            c == 1 && b <= 7 && m <= 7,
            "expected 1 exact 7 B alloc with zero scratch, observed {c} call(s) / {b} B (peak {m} B)"
        );

        // Over-budget rejection at 6 bytes allocates only the cold boxed
        // `Error` itself (zero scratch or payload buffer allocations).
        let (err, ec, eb, em) = measure_allocs_with_peak(|| {
            let mut v = rk_api_meta::Any::default();
            v.read_json_bounded(input, 6).unwrap_err()
        });
        assert_eq!(err.kind(), rk_api_meta::ErrorKind::BudgetExceeded);
        assert!(
            ec <= 2 && eb <= 128 && em <= 64,
            "rejected duplicate-key input allocated {eb} B across {ec} call(s) (peak {em} B)"
        );
    }
}

/// Regression (R6 P1 #1): 16 sibling keys `a..p`, each first mapped to an
/// out-of-order 16-member object `{"p":0,…,"a":0}` and then overwritten to `0`,
/// must canonicalise within the exact 97-byte budget with ZERO scratch heap
/// allocations (only the single exact 97 B output buffer allocation).
#[test]
fn any_sibling_overwritten_objects_zero_scratch_allocs() {
    use std::fmt::Write as _;

    let mut inner = String::from("{");
    for (idx, ch) in ('a'..='p').rev().enumerate() {
        if idx > 0 {
            inner.push(',');
        }
        write!(inner, r#""{ch}":0"#).unwrap();
    }
    inner.push('}');

    let mut input = String::from("{");
    for (idx, ch) in ('a'..='p').enumerate() {
        if idx > 0 {
            input.push(',');
        }
        write!(input, r#""{ch}":{inner}"#).unwrap();
    }
    for ch in 'a'..='p' {
        write!(input, r#","{ch}":0"#).unwrap();
    }
    input.push('}');

    let mut expected = String::from("{");
    for (idx, ch) in ('a'..='p').enumerate() {
        if idx > 0 {
            expected.push(',');
        }
        write!(expected, r#""{ch}":0"#).unwrap();
    }
    expected.push('}');
    assert_eq!(expected.len(), 97);

    let ((len, any), calls, bytes, max_single) = measure_allocs_with_peak(|| {
        let mut a = rk_api_meta::Any::default();
        let n = a.read_json_bounded(input.as_bytes(), 97).unwrap();
        (n, a)
    });
    assert_eq!(len, 97);
    assert_eq!(any.as_json(), expected.as_bytes());
    assert_eq!(any.capacity(), 97);
    assert_eq!(
        (calls, bytes, max_single),
        (1, 97, 97),
        "16-sibling overwritten objects must perform only 1 exact 97 B output alloc and 0 scratch allocs, observed {calls} call(s) / {bytes} B (peak {max_single} B)"
    );

    // One byte tighter (96 B) rejects with BudgetExceeded and zero scratch/payload allocs.
    let (err, ec, eb, em) = measure_allocs_with_peak(|| {
        let mut a = rk_api_meta::Any::default();
        a.read_json_bounded(input.as_bytes(), 96).unwrap_err()
    });
    assert_eq!(err.kind(), rk_api_meta::ErrorKind::BudgetExceeded);
    assert!(
        ec <= 2 && eb <= 128 && em <= 64,
        "rejected 16-sibling input allocated {eb} B across {ec} call(s) (peak {em} B)"
    );
}

/// Regression (R6 P2 #4): `Any::canonical_len` performs 0 heap allocations
/// through 64 active distinct keys in ANY key order (including 17-key `"q".."a"`
/// and 64-key `"k64".."k01"` descending objects, with or without duplicates).
#[test]
fn any_canonical_len_zero_alloc_through_64_descending_keys() {
    use std::fmt::Write as _;

    // 17-key descending object: `{"q":0,"p":0,…,"a":0}`.
    let mut desc17 = String::from("{");
    for (idx, ch) in ('a'..='q').rev().enumerate() {
        if idx > 0 {
            desc17.push(',');
        }
        write!(desc17, r#""{ch}":0"#).unwrap();
    }
    desc17.push('}');
    let expected17_len = 2 + 17 * 5 + 16; // 103 B

    let (len17, calls17, bytes17) =
        measure_allocs(|| rk_api_meta::Any::canonical_len(desc17.as_bytes()).unwrap());
    assert_eq!(len17, expected17_len);
    assert_eq!(
        (calls17, bytes17),
        (0, 0),
        "Any::canonical_len on 17-key descending object allocated {bytes17} B across {calls17} call(s)"
    );

    // 64-key descending object: `{"k64":0,"k63":0,…,"k01":0}`.
    let mut desc64 = String::from("{");
    for k in (1..=64).rev() {
        if k < 64 {
            desc64.push(',');
        }
        write!(desc64, r#""k{k:02}":0"#).unwrap();
    }
    desc64.push('}');
    let expected64_len = 2 + 64 * 7 + 63; // 513 B

    let (len64, calls64, bytes64) =
        measure_allocs(|| rk_api_meta::Any::canonical_len(desc64.as_bytes()).unwrap());
    assert_eq!(len64, expected64_len);
    assert_eq!(
        (calls64, bytes64),
        (0, 0),
        "Any::canonical_len on 64-key descending object allocated {bytes64} B across {calls64} call(s)"
    );

    // 64-key descending object WITH duplicate overwrite: still 0 heap allocations.
    let mut desc64_dup = desc64.trim_end_matches('}').to_owned();
    desc64_dup.push_str(r#","k64":1}"#);
    let (len64_dup, calls64_dup, bytes64_dup) =
        measure_allocs(|| rk_api_meta::Any::canonical_len(desc64_dup.as_bytes()).unwrap());
    assert_eq!(len64_dup, expected64_len);
    assert_eq!(
        (calls64_dup, bytes64_dup),
        (0, 0),
        "Any::canonical_len on 64-key descending duplicate object allocated {bytes64_dup} B across {calls64_dup} call(s)"
    );
}

/// Regression (R7 P1 #1): active ancestor objects share a cumulative minimum
/// byte budget so 5 nested 15-member `wrap(v)` objects (`a..o = 0`, `p = v`)
/// followed by an outer duplicate `"p":0` at `max_bytes = 97` bail out before
/// spilling `SmallBuf<ObjMember, 64>` and make ZERO scratch allocations.
#[test]
fn any_nested_ancestor_objects_cumulative_budget_zero_scratch_allocs() {
    use std::fmt::Write as _;

    let wrap = |inner: &str| -> String {
        let mut s = String::from("{");
        for ch in 'a'..='o' {
            write!(s, r#""{ch}":0,"#).unwrap();
        }
        write!(s, r#""p":{inner}}}"#).unwrap();
        s
    };

    let mut nested = String::from("0");
    for _ in 0..5 {
        nested = wrap(&nested);
    }
    // Append duplicate `"p":0` on the outer object.
    assert!(nested.ends_with('}'));
    nested.pop();
    nested.push_str(r#","p":0}"#);

    let mut expected = String::from("{");
    for (idx, ch) in ('a'..='p').enumerate() {
        if idx > 0 {
            expected.push(',');
        }
        write!(expected, r#""{ch}":0"#).unwrap();
    }
    expected.push('}');
    assert_eq!(expected.len(), 97);

    let ((len, any), calls, bytes, max_single) = measure_allocs_with_peak(|| {
        let mut a = rk_api_meta::Any::default();
        let n = a.read_json_bounded(nested.as_bytes(), 97).unwrap();
        (n, a)
    });
    assert_eq!(len, 97);
    assert_eq!(any.as_json(), expected.as_bytes());
    assert_eq!(any.capacity(), 97);
    assert_eq!(
        (calls, bytes, max_single),
        (1, 97, 97),
        "5 nested 15-member wraps + outer duplicate must perform only 1 exact 97 B output alloc and 0 scratch allocs, observed {calls} call(s) / {bytes} B (peak {max_single} B)"
    );

    // One byte tighter (96 B) rejects with BudgetExceeded and zero scratch/payload allocs.
    let (err, ec, eb, em) = measure_allocs_with_peak(|| {
        let mut a = rk_api_meta::Any::default();
        a.read_json_bounded(nested.as_bytes(), 96).unwrap_err()
    });
    assert_eq!(err.kind(), rk_api_meta::ErrorKind::BudgetExceeded);
    assert!(
        ec <= 2 && eb <= 128 && em <= 64,
        "rejected 5-wrap input allocated {eb} B across {ec} call(s) (peak {em} B)"
    );

    // Also verify when arrays sit between ancestor objects (`wrap([wrap(0)])` + outer `"p":0`).
    let mut arr_nested = wrap(&format!("[{}]", wrap("0")));
    arr_nested.pop();
    arr_nested.push_str(r#","p":0}"#);
    let ((alen, aany), acalls, abytes, amax) = measure_allocs_with_peak(|| {
        let mut a = rk_api_meta::Any::default();
        let n = a.read_json_bounded(arr_nested.as_bytes(), 97).unwrap();
        (n, a)
    });
    assert_eq!(alen, 97);
    assert_eq!(aany.as_json(), expected.as_bytes());
    assert_eq!(aany.capacity(), 97);
    assert_eq!((acalls, abytes, amax), (1, 97, 97));
}

/// Regression (R7 P2 #3): deeply nested `{"x":...}` wrappers around
/// `{"b":0,"a":0}` emit in strict O(N) time without rescanning children,
/// keeping exact output, exact capacity, and zero scratch allocations across
/// `DEFAULT_MAX_DEPTH - 2` wrappers (and linear time through 9,998 wrappers).
#[test]
fn any_deep_nested_wrappers_linear_and_zero_scratch_allocs() {
    // 254 (`DEFAULT_MAX_DEPTH - 2`) wrappers -> 0 scratch allocs in both
    // `canonical_len` and `read_json_bounded`.
    let depth = usize::from(rk_wire::json::DEFAULT_MAX_DEPTH) - 2;
    let prefix = r#"{"x":"#.repeat(depth);
    let suffix = "}".repeat(depth);
    let input = format!(r#"{prefix}{{"b":0,"a":0}}{suffix}"#);
    let expected = format!(r#"{prefix}{{"a":0,"b":0}}{suffix}"#);
    let exact = expected.len();

    let (clen, ccalls, cbytes) =
        measure_allocs(|| rk_api_meta::Any::canonical_len(input.as_bytes()).unwrap());
    assert_eq!(clen, exact);
    assert_eq!(
        (ccalls, cbytes),
        (0, 0),
        "canonical_len on {depth} nested wrappers allocated {cbytes} B across {ccalls} call(s)"
    );

    let ((len, any), calls, bytes, max_single) = measure_allocs_with_peak(|| {
        let mut a = rk_api_meta::Any::default();
        let n = a.read_json_bounded(input.as_bytes(), exact).unwrap();
        (n, a)
    });
    assert_eq!(len, exact);
    assert_eq!(any.as_json(), expected.as_bytes());
    assert_eq!(any.capacity(), exact);
    assert_eq!(
        (calls, bytes, max_single),
        (1, exact, exact),
        "{depth} nested wrappers must perform only 1 exact {exact} B alloc, observed {calls} call(s) / {bytes} B (peak {max_single} B)"
    );

    // Deferred-member replay and in-place slice rotation at exact budget:
    // 1 exact output allocation, 0 scratch allocations.
    for (raw, want) in [
        (r#"{"a":"12345","b":0,"a":0}"#, r#"{"a":0,"b":0}"#),
        (
            r#"{"a":"12345","b":{"d":0,"c":0},"a":0}"#,
            r#"{"a":0,"b":{"c":0,"d":0}}"#,
        ),
        (r#"{"a":1,"b":2,"a":3}"#, r#"{"a":3,"b":2}"#),
        (r#"{"c":100,"a":1,"b":20}"#, r#"{"a":1,"b":20,"c":100}"#),
    ] {
        let wlen = want.len();
        let ((n, a), c, b, m) = measure_allocs_with_peak(|| {
            let mut v = rk_api_meta::Any::default();
            let n = v.read_json_bounded(raw.as_bytes(), wlen).unwrap();
            (n, v)
        });
        assert_eq!(n, wlen, "raw={raw}");
        assert_eq!(a.as_json(), want.as_bytes(), "raw={raw}");
        assert_eq!(a.capacity(), wlen, "raw={raw}");
        assert_eq!((c, b, m), (1, wlen, wlen), "raw={raw}");
    }
}

/// Regression (R7 P2 #4): `Any::canonical_len` and `Any::read_json_bounded`
/// never allocate scratch memory for nested container frames around
/// `{"b":0,"a":0}` — verified at 16, 60, 256, and 9,999 (`MAX_DEPTH - 1`)
/// nested arrays.
#[test]
fn any_canonical_len_zero_alloc_nested_arrays() {
    for depth in [16_usize, 60, 256, 9_999] {
        let input = format!(
            r#"{}{{"b":0,"a":0}}{}"#,
            "[".repeat(depth),
            "]".repeat(depth)
        );
        let expected = format!(
            r#"{}{{"a":0,"b":0}}{}"#,
            "[".repeat(depth),
            "]".repeat(depth)
        );
        let exact = expected.len();

        let (clen, ccalls, cbytes) =
            measure_allocs(|| rk_api_meta::Any::canonical_len(input.as_bytes()).unwrap());
        assert_eq!(clen, exact, "depth={depth}");
        assert_eq!(
            (ccalls, cbytes),
            (0, 0),
            "Any::canonical_len on {depth} nested arrays allocated {cbytes} B across {ccalls} call(s)"
        );

        let ((len, any), calls, bytes, max_single) = measure_allocs_with_peak(|| {
            let mut a = rk_api_meta::Any::default();
            let n = a.read_json_bounded(input.as_bytes(), exact).unwrap();
            (n, a)
        });
        assert_eq!(len, exact, "depth={depth}");
        assert_eq!(any.as_json(), expected.as_bytes(), "depth={depth}");
        assert_eq!(any.capacity(), exact, "depth={depth}");
        assert_eq!(
            (calls, bytes, max_single),
            (1, exact, exact),
            "read_json_bounded on {depth} nested arrays must perform only 1 exact {exact} B alloc, observed {calls} call(s) / {bytes} B (peak {max_single} B)"
        );
    }
}

/// Regression (R7 P1 #1): `Any::read_json_bounded` with `max_bytes = 7` on an
/// overwritten inner object carrying 65 or 500 distinct keys
/// (`{"p":{"k0":0,...,"kN":0},"p":0}`) must never spill `SmallBuf` or allocate a
/// `KeyIndex` in `GeneralEmitter` — ONLY 1 exact 7-byte canonical output buffer.
#[test]
fn any_overwritten_many_key_object_emitter_zero_scratch_allocs() {
    use std::fmt::Write as _;

    for inner_keys in [65_usize, 500] {
        let mut input = String::from(r#"{"p":{"#);
        for k in 0..inner_keys {
            if k > 0 {
                input.push(',');
            }
            write!(input, r#""k{k}":0"#).unwrap();
        }
        input.push_str(r#"},"p":0}"#);

        let ((len, any), calls, bytes, max_single) = measure_allocs_with_peak(|| {
            let mut a = rk_api_meta::Any::default();
            let n = a.read_json_bounded(input.as_bytes(), 7).unwrap();
            (n, a)
        });
        assert_eq!(len, 7, "inner_keys={inner_keys}");
        assert_eq!(any.as_json(), br#"{"p":0}"#, "inner_keys={inner_keys}");
        assert_eq!(any.capacity(), 7, "inner_keys={inner_keys}");
        assert_eq!(
            (calls, bytes, max_single),
            (1, 7, 7),
            "overwritten {inner_keys}-key inner object must perform only 1 exact 7 B output alloc and 0 scratch allocs, observed {calls} call(s) / {bytes} B (peak {max_single} B)"
        );
    }
}

/// Regression (R7 P2 #3): `Any::canonical_len` and `Any::read_json_bounded` on
/// strictly sorted objects nested deeper than `INLINE_OBJ_FRAMES` (depth 321
/// and depth 1,001: `{"a":0,"b":0}` wrapped in 320 and 1,000 copies of
/// `{"x":...}`) must perform 0 heap allocations in `canonical_len` and only 1
/// exact output buffer allocation in `read_json_bounded`.
#[test]
fn any_canonical_len_zero_alloc_deep_sorted_objects() {
    for wrap in [320_usize, 1_000] {
        let input = format!(
            r#"{}{{"a":0,"b":0}}{}"#,
            r#"{"x":"#.repeat(wrap),
            "}".repeat(wrap)
        );
        let exact = input.len();

        let (clen, ccalls, cbytes) =
            measure_allocs(|| rk_api_meta::Any::canonical_len(input.as_bytes()).unwrap());
        assert_eq!(clen, exact, "wrap={wrap}");
        assert_eq!(
            (ccalls, cbytes),
            (0, 0),
            "Any::canonical_len on {wrap} sorted wrappers allocated {cbytes} B across {ccalls} call(s)"
        );

        let ((len, any), calls, bytes, max_single) = measure_allocs_with_peak(|| {
            let mut a = rk_api_meta::Any::default();
            let n = a.read_json_bounded(input.as_bytes(), exact).unwrap();
            (n, a)
        });
        assert_eq!(len, exact, "wrap={wrap}");
        assert_eq!(any.as_json(), input.as_bytes(), "wrap={wrap}");
        assert_eq!(any.capacity(), exact, "wrap={wrap}");
        assert_eq!(
            (calls, bytes, max_single),
            (1, exact, exact),
            "read_json_bounded on {wrap} sorted wrappers must perform only 1 exact {exact} B alloc, observed {calls} call(s) / {bytes} B (peak {max_single} B)"
        );
    }
}

/// Regression (R7 P2 #2): nested unordered `{"z":v,"a":0}` to depth 2,000 and
/// 4,000 emits in strict O(N) time with exact output and exact retained capacity.
#[test]
fn any_nested_unordered_z_a_is_linear_time() {
    for depth in [2_000_usize, 4_000] {
        let mut input = String::with_capacity(depth * 12 + 1);
        for _ in 0..depth {
            input.push_str(r#"{"z":"#);
        }
        input.push('0');
        for _ in 0..depth {
            input.push_str(r#","a":0}"#);
        }
        let expected = format!("{}0{}", r#"{"a":0,"z":"#.repeat(depth), "}".repeat(depth));
        let exact = expected.len();

        let start = std::time::Instant::now();
        let mut a = rk_api_meta::Any::default();
        let len = a.read_json_bounded(input.as_bytes(), exact).unwrap();
        let took = start.elapsed();

        assert_eq!(len, exact, "depth={depth}");
        assert_eq!(a.as_json(), expected.as_bytes(), "depth={depth}");
        assert_eq!(a.capacity(), exact, "depth={depth}");
        assert!(
            took < std::time::Duration::from_secs(2),
            "nested {{\"z\":v,\"a\":0}} depth={depth} took {took:?} (expected linear O(N))"
        );
    }
}

/// Regression (R8 P1 #1): completed array elements contribute their exact
/// irreducible emitted byte length to `active_min` so an overwritten 65-key or
/// 500-key object inside an array after a 768-byte string sibling bails out
/// immediately without spilling `SmallBuf` or allocating a `KeyIndex` — exact
/// `(1, 780, 780)` allocation profile (1 output alloc, 0 scratch allocs).
#[test]
fn any_array_sibling_overwritten_object_zero_scratch_allocs() {
    use std::fmt::Write as _;

    let big_str = "x".repeat(768);
    let expected = format!(r#"["{big_str}",{{"p":0}}]"#);
    assert_eq!(expected.len(), 780);

    for inner_keys in [65_usize, 500] {
        let mut input = format!(r#"["{big_str}",{{"p":{{"#);
        for k in 0..inner_keys {
            if k > 0 {
                input.push(',');
            }
            write!(input, r#""k{k}":0"#).unwrap();
        }
        input.push_str(r#"},"p":0}]"#);

        let ((len, any), calls, bytes, max_single) = measure_allocs_with_peak(|| {
            let mut a = rk_api_meta::Any::default();
            let n = a.read_json_bounded(input.as_bytes(), 780).unwrap();
            (n, a)
        });
        assert_eq!(len, 780, "inner_keys={inner_keys}");
        assert_eq!(
            any.as_json(),
            expected.as_bytes(),
            "inner_keys={inner_keys}"
        );
        assert_eq!(any.capacity(), 780, "inner_keys={inner_keys}");
        assert_eq!(
            (calls, bytes, max_single),
            (1, 780, 780),
            "array sibling + overwritten {inner_keys}-key object must perform only 1 exact 780 B output alloc and 0 scratch allocs, observed {calls} call(s) / {bytes} B (peak {max_single} B)"
        );
    }

    // Also verify when the completed sibling before the overwritten object is
    // itself a closed object (`[{"x":"<500 chars>"},{"p":{<65 keys>},"p":0}]`).
    let obj_pad = "y".repeat(500);
    let mut obj_sib = format!(r#"[{{"x":"{obj_pad}"}},{{"p":{{"#);
    for k in 0..65_usize {
        if k > 0 {
            obj_sib.push(',');
        }
        write!(obj_sib, r#""k{k}":0"#).unwrap();
    }
    obj_sib.push_str(r#"},"p":0}]"#);
    let obj_sib_want = format!(r#"[{{"x":"{obj_pad}"}},{{"p":0}}]"#);
    let want_len = obj_sib_want.len();
    let ((olen, oany), ocalls, obytes, omax) = measure_allocs_with_peak(|| {
        let mut a = rk_api_meta::Any::default();
        let n = a.read_json_bounded(obj_sib.as_bytes(), want_len).unwrap();
        (n, a)
    });
    assert_eq!(olen, want_len);
    assert_eq!(oany.as_json(), obj_sib_want.as_bytes());
    assert_eq!(oany.capacity(), want_len);
    assert_eq!((ocalls, obytes, omax), (1, want_len, want_len));
}

/// Regression (R8 P2 #2): nested same-size duplicates (`"a":0,"a":0`) and
/// nested shrinking duplicates (`"a":"00",...,"a":0`) at depth 40 never
/// trigger exponential `2^d` replay and finish in <50ms.
#[test]
fn any_nested_duplicate_no_exponential_replay() {
    const DEPTH: usize = 40;

    // 1. Same-size duplicate inside overwritten outer `"p"` at max_bytes = 34:
    //    must complete in <50ms with exact `(1, 34, 34)` (0 scratch allocs).
    let mut same_size = String::from(r#"{"p":"#);
    for _ in 0..DEPTH {
        same_size.push_str(r#"{"a":0,"a":0,"b":"#);
    }
    same_size.push_str(r#""0123456789""#);
    for _ in 0..DEPTH {
        same_size.push('}');
    }
    same_size.push_str(r#","p":0,"z":"abcdefghijklmnopqrst"}"#);
    let expected_same = br#"{"p":0,"z":"abcdefghijklmnopqrst"}"#;
    assert_eq!(expected_same.len(), 34);

    let start = std::time::Instant::now();
    let ((len, any), calls, bytes, max_single) = measure_allocs_with_peak(|| {
        let mut a = rk_api_meta::Any::default();
        let n = a.read_json_bounded(same_size.as_bytes(), 34).unwrap();
        (n, a)
    });
    let took = start.elapsed();
    assert_eq!(len, 34);
    assert_eq!(any.as_json(), expected_same);
    assert_eq!(any.capacity(), 34);
    assert_eq!(
        (calls, bytes, max_single),
        (1, 34, 34),
        "d=40 same-size dup must perform only 1 exact 34 B alloc, observed {calls} call(s) / {bytes} B (peak {max_single} B)"
    );
    assert!(
        took < std::time::Duration::from_millis(50),
        "d=40 same-size dup took {took:?} (expected <50ms)"
    );

    // 2. Shrinking nested duplicates (`"a":"00",...,"a":0`) at depth 40:
    //    must complete in <50ms with exact canonical output & exact capacity.
    let mut shrinking = String::new();
    for _ in 0..DEPTH {
        shrinking.push_str(r#"{"a":"00","b":"#);
    }
    shrinking.push_str(r#""0123456789""#);
    for _ in 0..DEPTH {
        shrinking.push_str(r#","a":0}"#);
    }
    let expected_shrink = format!(
        "{}\"0123456789\"{}",
        r#"{"a":0,"b":"#.repeat(DEPTH),
        "}".repeat(DEPTH)
    );

    let start2 = std::time::Instant::now();
    let mut a2 = rk_api_meta::Any::default();
    let len2 = a2
        .read_json_bounded(shrinking.as_bytes(), expected_shrink.len())
        .unwrap();
    let took2 = start2.elapsed();
    assert_eq!(len2, expected_shrink.len());
    assert_eq!(a2.as_json(), expected_shrink.as_bytes());
    assert_eq!(a2.capacity(), expected_shrink.len());
    assert!(
        took2 < std::time::Duration::from_millis(50),
        "d=40 shrinking nested dups took {took2:?} (expected <50ms)"
    );
}

/// Regression (R8 P2 #3): repeated small duplicate overwrites (`"a":0,"b":0`
/// x 48 and x 500) at `max_bytes = 13` stay on the zero-scratch `GeneralEmitter`
/// fast path (`(1, 13, 13)` exact output allocation, 0 scratch allocations).
#[test]
fn any_repeated_small_overwrites_zero_scratch_allocs() {
    for reps in [48_usize, 500] {
        let mut input = String::with_capacity(reps * 12 + 2);
        input.push('{');
        for idx in 0..reps {
            if idx > 0 {
                input.push(',');
            }
            input.push_str(r#""a":0,"b":0"#);
        }
        input.push('}');

        let ((len, any), calls, bytes, max_single) = measure_allocs_with_peak(|| {
            let mut a = rk_api_meta::Any::default();
            let n = a.read_json_bounded(input.as_bytes(), 13).unwrap();
            (n, a)
        });
        assert_eq!(len, 13, "reps={reps}");
        assert_eq!(any.as_json(), br#"{"a":0,"b":0}"#, "reps={reps}");
        assert_eq!(any.capacity(), 13, "reps={reps}");
        assert_eq!(
            (calls, bytes, max_single),
            (1, 13, 13),
            "{reps} repetitions of \"a\":0,\"b\":0 must perform only 1 exact 13 B output alloc and 0 scratch allocs, observed {calls} call(s) / {bytes} B (peak {max_single} B)"
        );
    }
}

/// Regression (P1-9): warmed `decode_json_into` on nested inline structs
/// (`NamedRuleWithOperations` -> `RuleWithOperations` -> `Rule`) and on a
/// 10-sibling inline struct exceeding `Seen`'s 8 direct inline bitsets must
/// perform **0 heap allocations** (zero allocations for `Reader::path` and
/// `Seen::inline` overflow).
#[test]
fn decode_json_into_nested_inline_is_zero_alloc() {
    use rk_api_admissionregistration::{NamedRuleWithOperations, Rule, RuleWithOperations};
    use rk_api_meta::schema::{
        FieldDesc, FieldVisitor, FieldVisitorMut, INLINE, Kind, Message, NO_FIELD, NO_MSG, Schema,
        Shape, Value, ValueVisitor, ValueVisitorMut,
    };
    use rk_wire::url::FieldValidation;
    use rk_wire::{DecodeOptions, json::decode_json_into};

    let strict = DecodeOptions::with_validation(FieldValidation::Strict);
    let mut warnings = Vec::new();

    // 1. `{"scope":null}` on `NamedRuleWithOperations` (previously allocated once for `Reader::path`).
    let mut rule = NamedRuleWithOperations::default();
    assert_steady_state_zero_allocs(
        "decode_json_into(NamedRuleWithOperations {scope:null})",
        || {
            warnings.clear();
            decode_json_into(br#"{"scope":null}"#, &strict, &mut rule, &mut warnings).unwrap();
            assert!(warnings.is_empty());
            assert_eq!(rule.rule_with_operations.rule.scope, None);
        },
    );

    // 2. Full nested inline payload (direct + depth-1 inline + depth-2 inline) into warmed struct,
    //    with POPULATED repeated strings in EVERY repeated field (operations, apiGroups,
    //    apiVersions, resources, resourceNames) plus scope.
    let mut warmed = NamedRuleWithOperations {
        resource_names: vec![String::with_capacity(32)],
        rule_with_operations: RuleWithOperations {
            operations: vec![String::with_capacity(32)],
            rule: Rule {
                api_groups: vec![String::with_capacity(32)],
                api_versions: vec![String::with_capacity(32)],
                resources: vec![String::with_capacity(32)],
                scope: Some(String::with_capacity(32)),
            },
        },
    };
    let full_payload_1 = br#"{"resourceNames":["target-a"],"operations":["CREATE"],"apiGroups":["apps"],"apiVersions":["v1"],"resources":["deployments"],"scope":"Namespaced"}"#;
    let full_payload_2 = br#"{"resourceNames":["target-b"],"operations":["UPDATE"],"apiGroups":["batch"],"apiVersions":["v1"],"resources":["jobs"],"scope":"Cluster"}"#;
    // Warm with first populated payload (fits inside pre-warmed capacities).
    warnings.clear();
    decode_json_into(full_payload_1, &strict, &mut warmed, &mut warnings).unwrap();
    assert!(warnings.is_empty());
    assert_eq!(warmed.resource_names, vec!["target-a"]);
    assert_eq!(warmed.rule_with_operations.operations, vec!["CREATE"]);
    assert_eq!(warmed.rule_with_operations.rule.api_groups, vec!["apps"]);
    assert_eq!(warmed.rule_with_operations.rule.api_versions, vec!["v1"]);
    assert_eq!(
        warmed.rule_with_operations.rule.resources,
        vec!["deployments"]
    );
    assert_eq!(
        warmed.rule_with_operations.rule.scope.as_deref(),
        Some("Namespaced")
    );

    // Second populated decode into the warmed struct MUST perform 0 heap allocations.
    assert_steady_state_zero_allocs(
        "decode_json_into(NamedRuleWithOperations populated repeated fields)",
        || {
            warnings.clear();
            decode_json_into(full_payload_2, &strict, &mut warmed, &mut warnings).unwrap();
            assert!(warnings.is_empty());
            assert_eq!(warmed.resource_names.as_slice(), ["target-b"]);
            assert_eq!(
                warmed.rule_with_operations.operations.as_slice(),
                ["UPDATE"]
            );
            assert_eq!(
                warmed.rule_with_operations.rule.api_groups.as_slice(),
                ["batch"]
            );
            assert_eq!(
                warmed.rule_with_operations.rule.api_versions.as_slice(),
                ["v1"]
            );
            assert_eq!(
                warmed.rule_with_operations.rule.resources.as_slice(),
                ["jobs"]
            );
            assert_eq!(
                warmed.rule_with_operations.rule.scope.as_deref(),
                Some("Cluster")
            );
        },
    );

    // Verify `ResetForReuse` clears reused element storage on `[null]` with 0 allocations.
    assert_steady_state_zero_allocs(
        "decode_json_into(NamedRuleWithOperations null repeated element)",
        || {
            warnings.clear();
            decode_json_into(
                br#"{"operations":[null]}"#,
                &strict,
                &mut warmed,
                &mut warnings,
            )
            .unwrap();
            assert!(warnings.is_empty());
            assert_eq!(warmed.rule_with_operations.operations.as_slice(), [""]);
        },
    );

    // Restore `operations` to `["CREATE"]` with 0 allocations, then verify
    // transactional error preservation: type error, budget error, AND delimiter
    // error MUST leave `operations == ["CREATE"]` completely unchanged.
    assert_steady_state_zero_allocs(
        "decode_json_into(NamedRuleWithOperations restore CREATE)",
        || {
            warnings.clear();
            decode_json_into(
                br#"{"operations":["CREATE"]}"#,
                &strict,
                &mut warmed,
                &mut warnings,
            )
            .unwrap();
            assert!(warnings.is_empty());
            assert_eq!(
                warmed.rule_with_operations.operations.as_slice(),
                ["CREATE"]
            );
        },
    );

    let err_type = decode_json_into(
        br#"{"operations":["PATCH", 123]}"#,
        &strict,
        &mut warmed,
        &mut warnings,
    )
    .unwrap_err();
    assert_eq!(err_type.kind(), rk_wire::WireErrorKind::Json);
    assert!(
        err_type.detail().contains("operations[1]"),
        "expected exact element path in error: {err_type}"
    );
    assert_eq!(warmed.rule_with_operations.operations, vec!["CREATE"]);

    let tight_budget = DecodeOptions {
        max_elements: 1,
        ..strict
    };
    let err_budget = decode_json_into(
        br#"{"operations":["PATCH", "DELETE"]}"#,
        &tight_budget,
        &mut warmed,
        &mut warnings,
    )
    .unwrap_err();
    assert_eq!(err_budget.kind(), rk_wire::WireErrorKind::TooLarge);
    assert_eq!(warmed.rule_with_operations.operations, vec!["CREATE"]);

    let err_delim = decode_json_into(
        br#"{"operations":["DELETE"] true}"#,
        &strict,
        &mut warmed,
        &mut warnings,
    )
    .unwrap_err();
    assert_eq!(err_delim.kind(), rk_wire::WireErrorKind::Json);
    assert_eq!(warmed.rule_with_operations.operations, vec!["CREATE"]);

    // 3. Synthetic 10-sibling inline struct: exercises >4 siblings (P1-8) AND
    //    `Seen::inline` overflow beyond 8 inline bitset buckets (P1-9) with 0 heap allocations.
    macro_rules! def_leaf_inline {
        ($ty:ident, $msg_id:expr, $field_name:literal) => {
            #[derive(Clone, Debug, Default, PartialEq, Eq)]
            struct $ty {
                val: i32,
            }
            impl Value for $ty {
                fn accept<V: ValueVisitor>(&self, v: &mut V) {
                    v.message(self);
                }
                fn accept_mut<V: ValueVisitorMut>(&mut self, v: &mut V) {
                    v.message(self);
                }
            }
            impl Message for $ty {
                const MSG: u16 = $msg_id;
                const FIELD_COUNT: u8 = 1;
                fn schema() -> Option<Schema> {
                    static FIELDS: [FieldDesc; 1] = [FieldDesc::new(
                        1,
                        0,
                        $field_name.len() as u8,
                        Kind::I32,
                        Shape::Value,
                        NO_MSG,
                        0,
                    )];
                    static PROTO_ORDER: [u8; 1] = [0];
                    static TAG_LUT: [u8; 2] = [NO_FIELD, 0];
                    Some(Schema {
                        id: Self::MSG,
                        name: stringify!($ty),
                        fields: &FIELDS,
                        proto_order: &PROTO_ORDER,
                        tag_lut: &TAG_LUT,
                        names: $field_name.as_bytes(),
                        flags: 0,
                    })
                }
                fn visit_field<V: FieldVisitor>(&self, idx: u8, v: &mut V) -> bool {
                    if idx == 0 {
                        v.field(0, &self.val);
                        true
                    } else {
                        false
                    }
                }
                fn visit_field_mut<V: FieldVisitorMut>(&mut self, idx: u8, v: &mut V) -> bool {
                    if idx == 0 {
                        v.field(0, &mut self.val);
                        true
                    } else {
                        false
                    }
                }
            }
        };
    }

    def_leaf_inline!(Sib0, 0xfef0, "s0");
    def_leaf_inline!(Sib1, 0xfef1, "s1");
    def_leaf_inline!(Sib2, 0xfef2, "s2");
    def_leaf_inline!(Sib3, 0xfef3, "s3");
    def_leaf_inline!(Sib4, 0xfef4, "s4");
    def_leaf_inline!(Sib5, 0xfef5, "s5");
    def_leaf_inline!(Sib6, 0xfef6, "s6");
    def_leaf_inline!(Sib7, 0xfef7, "s7");
    def_leaf_inline!(Sib8, 0xfef8, "s8");
    def_leaf_inline!(Sib9, 0xfef9, "s9");

    #[derive(Clone, Debug, Default, PartialEq, Eq)]
    struct TenSiblingInline {
        a0: Sib0,
        a1: Sib1,
        a2: Sib2,
        a3: Sib3,
        a4: Sib4,
        a5: Sib5,
        a6: Sib6,
        a7: Sib7,
        a8: Sib8,
        a9: Sib9,
    }
    impl Value for TenSiblingInline {
        fn accept<V: ValueVisitor>(&self, v: &mut V) {
            v.message(self);
        }
        fn accept_mut<V: ValueVisitorMut>(&mut self, v: &mut V) {
            v.message(self);
        }
    }
    impl Message for TenSiblingInline {
        const MSG: u16 = 0xfefa;
        const FIELD_COUNT: u8 = 10;
        fn schema() -> Option<Schema> {
            static FIELDS: [FieldDesc; 10] = [
                FieldDesc::new(1, 0, 0, Kind::Msg, Shape::Value, Sib0::MSG, INLINE),
                FieldDesc::new(2, 0, 0, Kind::Msg, Shape::Value, Sib1::MSG, INLINE),
                FieldDesc::new(3, 0, 0, Kind::Msg, Shape::Value, Sib2::MSG, INLINE),
                FieldDesc::new(4, 0, 0, Kind::Msg, Shape::Value, Sib3::MSG, INLINE),
                FieldDesc::new(5, 0, 0, Kind::Msg, Shape::Value, Sib4::MSG, INLINE),
                FieldDesc::new(6, 0, 0, Kind::Msg, Shape::Value, Sib5::MSG, INLINE),
                FieldDesc::new(7, 0, 0, Kind::Msg, Shape::Value, Sib6::MSG, INLINE),
                FieldDesc::new(8, 0, 0, Kind::Msg, Shape::Value, Sib7::MSG, INLINE),
                FieldDesc::new(9, 0, 0, Kind::Msg, Shape::Value, Sib8::MSG, INLINE),
                FieldDesc::new(10, 0, 0, Kind::Msg, Shape::Value, Sib9::MSG, INLINE),
            ];
            static PROTO_ORDER: [u8; 10] = [0, 1, 2, 3, 4, 5, 6, 7, 8, 9];
            static TAG_LUT: [u8; 11] = [NO_FIELD, 0, 1, 2, 3, 4, 5, 6, 7, 8, 9];
            Some(Schema {
                id: Self::MSG,
                name: "TenSiblingInline",
                fields: &FIELDS,
                proto_order: &PROTO_ORDER,
                tag_lut: &TAG_LUT,
                names: b"",
                flags: 0,
            })
        }
        fn visit_field<V: FieldVisitor>(&self, idx: u8, v: &mut V) -> bool {
            match idx {
                0 => v.field(0, &self.a0),
                1 => v.field(1, &self.a1),
                2 => v.field(2, &self.a2),
                3 => v.field(3, &self.a3),
                4 => v.field(4, &self.a4),
                5 => v.field(5, &self.a5),
                6 => v.field(6, &self.a6),
                7 => v.field(7, &self.a7),
                8 => v.field(8, &self.a8),
                9 => v.field(9, &self.a9),
                _ => return false,
            }
            true
        }
        fn visit_field_mut<V: FieldVisitorMut>(&mut self, idx: u8, v: &mut V) -> bool {
            match idx {
                0 => v.field(0, &mut self.a0),
                1 => v.field(1, &mut self.a1),
                2 => v.field(2, &mut self.a2),
                3 => v.field(3, &mut self.a3),
                4 => v.field(4, &mut self.a4),
                5 => v.field(5, &mut self.a5),
                6 => v.field(6, &mut self.a6),
                7 => v.field(7, &mut self.a7),
                8 => v.field(8, &mut self.a8),
                9 => v.field(9, &mut self.a9),
                _ => return false,
            }
            true
        }
    }

    let mut ten = TenSiblingInline::default();
    let ten_json = br#"{"s0":1,"s1":2,"s2":3,"s3":4,"s4":5,"s5":6,"s6":7,"s7":8,"s8":9,"s9":10}"#;
    assert_steady_state_zero_allocs("decode_json_into(TenSiblingInline overflow)", || {
        warnings.clear();
        decode_json_into(ten_json, &strict, &mut ten, &mut warnings).unwrap();
        assert!(warnings.is_empty());
        assert_eq!(ten.a0.val, 1);
        assert_eq!(ten.a4.val, 5);
        assert_eq!(ten.a9.val, 10);
    });
}

#[test]
fn timeout_query_validation_is_zero_alloc() {
    let mut scratch = rk_wire::UrlScratch::new();
    assert_steady_state_zero_allocs("parse_request(timeout=1m30s)", || {
        scratch.reset();
        let req = rk_wire::parse_request(
            rk_wire::Method::Get,
            "/api/v1/pods?timeout=1m30s&limit=50",
            &mut scratch,
        )
        .unwrap();
        assert_eq!(req.query.timeout, "1m30s");
        assert_eq!(req.query.limit, 50);
    });
}

#[test]
fn public_decoders_are_alloc_gated() {
    use rk_api_meta::{Status, TypeMeta};
    use rk_wire::DecodeOptions;
    use rk_wire::codec::decode;
    use rk_wire::media::WireFormat;
    use rk_wire::protobuf::{
        decode_protobuf, decode_protobuf_metadata, decode_protobuf_metadata_tag,
    };
    use rk_wire::url::{decode_path, decode_path_allow_dots};

    // 1. URL path decoders (`decode_path`, `decode_path_allow_dots`): 0 steady-state allocs.
    let mut path_buf = Vec::with_capacity(128);
    assert_steady_state_zero_allocs("decode_path + decode_path_allow_dots", || {
        let plain = decode_path("/api/v1/namespaces/default/pods", &mut path_buf).unwrap();
        assert_eq!(plain, "/api/v1/namespaces/default/pods");
        let esc = decode_path("/api/v1/pods/my%2Dpod", &mut path_buf).unwrap();
        assert_eq!(esc, "/api/v1/pods/my-pod");
        let dots =
            decode_path_allow_dots("/api/v1/namespaces/default/../pods", &mut path_buf).unwrap();
        assert_eq!(dots, "/api/v1/namespaces/default/../pods");
    });

    // 2. Scalar-only protobuf & generic `decode` (empty/scalar `Status` and `Pod` with empty metadata):
    // 0 steady-state allocs on scalar decode + metadata-only skip decode.
    let opts = DecodeOptions::default();
    let mut pb_status = Vec::new();
    let status = Status {
        type_meta: TypeMeta::new("v1", "Status"),
        code: 200,
        ..Status::default()
    };
    encode_protobuf(&status, &mut pb_status).unwrap();
    let mut warnings = Vec::with_capacity(8);

    // Warm up schema caches once before measuring steady-state allocations.
    let _warm_pb: Status = decode_protobuf(&pb_status, &opts).unwrap();
    let _warm_gen: Status = decode(&pb_status, WireFormat::Protobuf, &opts, &mut warnings).unwrap();

    let mut pb_pod = Vec::new();
    let empty_pod = Pod {
        type_meta: TypeMeta::new("v1", "Pod"),
        ..Pod::default()
    };
    encode_protobuf(&empty_pod, &mut pb_pod).unwrap();
    let _warm_meta_tag = decode_protobuf_metadata_tag(&pb_pod, 1, &opts).unwrap();
    let _warm_meta = decode_protobuf_metadata::<Pod>(&pb_pod, &opts).unwrap();

    assert_steady_state_zero_allocs("decode_protobuf_metadata_tag(empty ObjectMeta)", || {
        let m = decode_protobuf_metadata_tag(&pb_pod, 1, &opts).unwrap();
        assert!(m.name.is_empty());
    });

    assert_steady_state_zero_allocs("decode_protobuf_metadata(empty ObjectMeta)", || {
        let m = decode_protobuf_metadata::<Pod>(&pb_pod, &opts).unwrap();
        assert!(m.name.is_empty());
    });

    // `Status` stamps `type_meta.api_version` + `type_meta.kind` (2 short Strings).
    let (s1, calls1, _) = measure_allocs(|| decode_protobuf::<Status>(&pb_status, &opts).unwrap());
    assert_eq!(s1.code, 200);
    assert!(
        calls1 <= 2,
        "decode_protobuf(Status) allocated {calls1} times"
    );

    warnings.clear();
    let (s2, calls2, _) = measure_allocs(|| {
        decode::<Status>(&pb_status, WireFormat::Protobuf, &opts, &mut warnings).unwrap()
    });
    assert_eq!(s2.code, 200);
    assert!(
        calls2 <= 2,
        "decode(Protobuf, Status) allocated {calls2} times"
    );
}

#[test]
fn protobuf_rv_splice_is_zero_alloc() {
    let p = pod(0);
    let mut stored = Vec::new();
    encode_protobuf(&p, &mut stored).unwrap();
    let new_rv = b"1000000000042";
    let mut buf = ScratchBuf::new();

    assert_steady_state_zero_allocs("locate_protobuf_rv + write_body_spliced", || {
        buf.reset();
        let span = rk_wire::locate_protobuf_rv(&stored, "v1", "Pod").unwrap();
        let _ = black_box(span.new_body_len(new_rv.len()));
        span.write_body_spliced(&stored, new_rv, buf.as_mut_vec());
        black_box(buf.as_slice());
    });

    assert_steady_state_zero_allocs("locate_protobuf_rv + write_envelope_spliced", || {
        buf.reset();
        let span = rk_wire::locate_protobuf_rv(&stored, "v1", "Pod").unwrap();
        let _ = black_box(rk_wire::protobuf_envelope_len(
            "v1",
            "Pod",
            span.new_body_len(new_rv.len()),
        ));
        span.write_envelope_spliced(&stored, "v1", "Pod", new_rv, buf.as_mut_vec());
        black_box(buf.as_slice());
    });
}

/// A headerless table retains only its type metadata, row vector, one
/// cell vector per row and the canonical bytes of each scalar.
#[test]
fn headerless_table_allocates_only_for_retained_scalars() {
    use rk_wire::TableOptions;
    use rk_wire::table::{NAME, col, table_for_list_with};
    use rk_wire::url::IncludeObject;

    let mut opts = TableOptions::at(0);
    opts.no_headers = true;
    opts.include_object = IncludeObject::None;
    let list = ListMeta::default();
    let columns = [
        NAME,
        col("Count", "integer", "Count of items"),
        col("Ready", "boolean", "Whether ready"),
        col("Phase", "string", "Current phase"),
        col("Reason", "string", "Current reason"),
    ];
    let pods = vec![Pod::default(); 128];
    let render = |items: &[Pod]| {
        table_for_list_with(items, &list, &columns, &opts, |_, _, row| {
            row.push_str("pod-name");
            row.push_int(i64::MIN);
            row.push_bool(true);
            row.push_str("<none>");
            row.push_str("");
        })
        .unwrap()
    };
    let (empty, base, _) = measure_allocs(|| render(&[]));
    assert!(empty.column_definitions.is_none());
    assert_eq!(base, 2, "only apiVersion and kind");
    let (table, calls, _) = measure_allocs(|| render(&pods));
    assert_eq!(table.rows.as_deref().unwrap().len(), pods.len());
    assert_eq!(calls, base + 1 + pods.len() * (1 + columns.len()));
}

#[test]
fn map_only_selector_allocates_only_the_output() {
    let sel = rk_api_meta::LabelSelector {
        match_labels: Some(
            [
                ("app".into(), "web".into()),
                ("env".into(), "production".into()),
                ("app.kubernetes.io/name".into(), "server".into()),
            ]
            .into(),
        ),
        ..Default::default()
    };
    let (text, calls, _) = measure_allocs(|| rk_wire::table::selector_string(Some(&sel)).unwrap());
    assert_eq!(text, "app=web,app.kubernetes.io/name=server,env=production");
    assert_eq!(calls, 1);
}

/// Filling the root GVK on a list item should cost only the output buffer
/// that encoding an already typed object would require.
#[test]
fn table_embeds_object_without_a_second_json_buffer() {
    use rk_api_meta::TypeMeta;
    use rk_wire::TableOptions;
    use rk_wire::url::IncludeObject;

    let mut pod = Pod::default();
    "worker".clone_into(&mut pod.metadata.name);
    let mut opts = TableOptions::at(0);
    opts.no_headers = true;
    opts.include_object = IncludeObject::None;
    let (_, base, _) = measure_allocs(|| rk_wire::table_for_object(&pod, &opts).unwrap());

    let mut stamped = pod.clone();
    stamped.type_meta = TypeMeta::new("v1", "Pod");
    let (expected, encoding, _) = measure_allocs(|| {
        let mut bytes = Vec::new();
        encode_json(&stamped, &mut bytes).unwrap();
        bytes
    });
    opts.include_object = IncludeObject::Object;
    for obj in [&pod, &stamped] {
        let (table, calls, _) = measure_allocs(|| rk_wire::table_for_object(obj, &opts).unwrap());
        let row = table.rows.as_deref().unwrap().first().unwrap();
        assert_eq!(row.object.raw(), Some(expected.as_slice()));
        assert!(calls <= base + encoding, "{calls} > {base} + {encoding}");
    }
}

#[test]
fn singleton_event_table_avoids_cloning_source_and_time() {
    use rk_wire::table::EVENT_COLUMNS;
    let mut opts = rk_wire::TableOptions::at(123);
    opts.no_headers = true;
    opts.include_object = rk_wire::url::IncludeObject::None;
    let mut event = rk_api_core::Event {
        reporting_component: "example.com/controller".into(),
        reporting_instance: "node-1".into(),
        event_time: rk_api_meta::MicroTime::from_unix(93, 0),
        ..Default::default()
    };
    event.involved_object.kind = "ConfigMap".into();
    event.involved_object.name = "demo".into();
    let items = vec![event; 128];
    let list = ListMeta::default();
    let (table, calls, _) =
        measure_allocs(|| rk_wire::table_for_list(&items, &list, &opts).unwrap());
    assert_eq!(table.rows.as_deref().unwrap().len(), items.len());
    // GVK and rows vector, then the cell vector, retained cells, one
    // duration, one target and at most two allocations for the source.
    assert!(
        calls <= 3 + items.len() * (1 + EVENT_COLUMNS.len() + 4),
        "{calls}"
    );
}

#[test]
fn configmap_age_allocates_only_the_retained_cell() {
    let mut opts = rk_wire::TableOptions::at(125);
    opts.no_headers = true;
    opts.include_object = rk_wire::url::IncludeObject::None;
    let list = ListMeta::default();
    let mut items = vec![rk_api_core::ConfigMap::default(); 1000];
    for (i, item) in items.iter_mut().enumerate() {
        item.metadata.creation_timestamp = match i % 4 {
            0 => rk_api_meta::Time::ZERO,
            1 => rk_api_meta::Time::from_unix_seconds(0),
            2 => rk_api_meta::Time::from_unix_seconds(130),
            _ => rk_api_meta::Time::from_unix_seconds(-3600 * 5),
        };
    }
    let (table, calls, _) =
        measure_allocs(|| rk_wire::table_for_list(&items, &list, &opts).unwrap());
    assert_eq!(table.rows.as_deref().unwrap().len(), items.len());
    // GVK, rows vector, then one vector and three retained cells per row.
    assert_eq!(calls, 3 + items.len() * 4);
}

#[test]
fn service_table_borrows_single_addresses_and_inlines_short_selectors() {
    use rk_api_core::{LoadBalancerIngress, Service};
    let mut opts = rk_wire::TableOptions::at(125);
    opts.no_headers = true;
    opts.include_object = rk_wire::url::IncludeObject::None;
    let list = ListMeta::default();
    let mut items = vec![Service::default(); 1000];
    for (i, svc) in items.iter_mut().enumerate() {
        if i % 2 == 0 {
            svc.spec.selector =
                Some([("app".into(), "web".into()), ("zone".into(), "west".into())].into());
        }
        svc.spec.type_ = match i % 5 {
            0 => "ClusterIP",
            1 => {
                svc.spec.external_ips.push("192.0.2.1".into());
                "NodePort"
            }
            2 => {
                svc.status.load_balancer.ingress.push(LoadBalancerIngress {
                    hostname: "lb.example.com".into(),
                    ..Default::default()
                });
                "LoadBalancer"
            }
            3 => "LoadBalancer",
            _ => {
                svc.spec.external_name = "app.example.com".into();
                "ExternalName"
            }
        }
        .into();
    }
    let (table, calls, _) =
        measure_allocs(|| rk_wire::table_for_list(&items, &list, &opts).unwrap());
    assert_eq!(table.rows.as_deref().unwrap().len(), items.len());
    // GVK, rows vector, then one vector and seven retained cells per row.
    assert_eq!(calls, 3 + items.len() * 8);
}

#[test]
fn endpoint_slice_table_uses_one_buffer_per_summary() {
    use rk_api_discovery::{Endpoint, EndpointPort, EndpointSlice};
    let mut opts = rk_wire::TableOptions::at(125);
    opts.no_headers = true;
    opts.include_object = rk_wire::url::IncludeObject::None;
    let list = ListMeta::default();
    let item = EndpointSlice {
        address_type: "IPv6".into(),
        endpoints: Some(
            (0..10)
                .map(|i| Endpoint {
                    addresses: Some(vec![format!("2001:db8:1234:5678:90ab:cdef:1111:{i}")]),
                    ..Default::default()
                })
                .collect(),
        ),
        ports: Some(
            [80, 443, 8080, 8443]
                .into_iter()
                .map(|port| EndpointPort {
                    port: Some(port),
                    ..Default::default()
                })
                .collect(),
        ),
        ..Default::default()
    };
    let items = vec![item; 1000];
    let (table, calls, _) =
        measure_allocs(|| rk_wire::table_for_list(&items, &list, &opts).unwrap());
    assert_eq!(table.rows.as_deref().unwrap().len(), items.len());
    // GVK, rows vector, then a vector, five cells and two summary buffers.
    assert!(calls <= 3 + items.len() * 8, "{calls}");
}

#[test]
fn pod_table_readiness_and_restarts_allocate_only_retained_cells() {
    use rk_api_core::{ContainerStateTerminated, PodReadinessGate};
    let mut opts = rk_wire::TableOptions::at(125);
    opts.no_headers = true;
    opts.include_object = rk_wire::url::IncludeObject::None;
    let mut pod = Pod::default();
    pod.status.phase = "Running".into();
    pod.metadata.name = "example".into();
    pod.spec.readiness_gates.push(PodReadinessGate {
        condition_type: "example.com/ready".into(),
    });
    pod.status.container_statuses.push(ContainerStatus {
        restart_count: 12,
        last_state: ContainerState {
            terminated: Some(Box::new(ContainerStateTerminated {
                finished_at: Time::from_unix_seconds(60),
                ..Default::default()
            })),
            ..Default::default()
        },
        ..Default::default()
    });
    let list = ListMeta::default();
    let items = vec![pod; 1000];
    let (table, calls, _) =
        measure_allocs(|| rk_wire::table_for_list(&items, &list, &opts).unwrap());
    let rows = table.rows.unwrap();
    assert_eq!(rows.len(), items.len());
    let cells = rows[0].cells.as_ref().unwrap();
    assert_eq!(cells[3].as_json(), br#""12 (65s ago)""#);
    assert_eq!(cells[8].as_json(), br#""0/1""#);
    // Two GVK strings, the rows vector, and per Pod one vector + nine cells.
    assert_eq!(calls, 3 + items.len() * 10);
}

#[test]
fn binding_table_short_subject_lists_allocate_only_retained_cells() {
    use rk_api_rbac::rbac_v1::{RoleBinding, Subject};
    let mut opts = rk_wire::TableOptions::at(125);
    opts.no_headers = true;
    opts.include_object = rk_wire::url::IncludeObject::None;
    let mut binding = RoleBinding::default();
    binding.metadata.name = "viewer".into();
    binding.role_ref.kind = "ClusterRole".into();
    binding.role_ref.name = "view".into();
    binding.subjects = ["User", "Group", "ServiceAccount", "User", "ServiceAccount"]
        .into_iter()
        .enumerate()
        .map(|(i, kind)| Subject {
            kind: kind.into(),
            namespace: "default".into(),
            name: format!("name-{i}"),
            ..Default::default()
        })
        .collect();
    let items = vec![binding; 1000];
    let list = ListMeta::default();
    let (table, calls, _) =
        measure_allocs(|| rk_wire::table_for_list(&items, &list, &opts).unwrap());
    let rows = table.rows.unwrap();
    let cells = rows[0].cells.as_ref().unwrap();
    assert_eq!(cells[3].as_json(), br#""name-0, name-3""#);
    assert_eq!(cells[4].as_json(), br#""name-1""#);
    assert_eq!(cells[5].as_json(), br#""default/name-2, default/name-4""#);
    assert_eq!(calls, 3 + items.len() * 7);
}

#[test]
fn node_table_merges_roles_and_formats_status_without_temporary_allocations() {
    use rk_api_core::{Node, NodeCondition};
    let mut opts = rk_wire::TableOptions::at(125);
    opts.no_headers = true;
    opts.include_object = rk_wire::url::IncludeObject::None;
    let mut node = Node::default();
    node.spec.unschedulable = true;
    node.status.conditions.push(NodeCondition {
        type_: "Ready".into(),
        status: "True".into(),
        ..Default::default()
    });
    node.status.node_info.kernel_version = "6.8.0".into();
    node.status.node_info.architecture = "amd64".into();
    node.metadata.labels = Some(
        ["control-plane", "worker", ""]
            .into_iter()
            .map(|role| (format!("node-role.kubernetes.io/{role}"), String::new()))
            .collect(),
    );
    let list = ListMeta::default();
    for (legacy, expected) in [
        ("worker", br#""control-plane,worker""#.as_slice()),
        ("infra", br#""control-plane,infra,worker""#),
        ("admin", br#""admin,control-plane,worker""#),
        ("zone", br#""control-plane,worker,zone""#),
    ] {
        node.metadata
            .labels
            .as_mut()
            .unwrap()
            .insert("kubernetes.io/role".into(), legacy.into());
        let items = vec![node.clone(); 10];
        let (table, calls, _) =
            measure_allocs(|| rk_wire::table_for_list(&items, &list, &opts).unwrap());
        let rows = table.rows.unwrap();
        let cells = rows[0].cells.as_ref().unwrap();
        assert_eq!(cells[1].as_json(), br#""Ready,SchedulingDisabled""#);
        assert_eq!(cells[2].as_json(), expected);
        assert_eq!(cells[8].as_json(), br#""6.8.0 (amd64)""#);
        assert_eq!(calls, 3 + items.len() * 11);
    }
}

#[test]
fn service_table_short_ports_and_ingress_allocate_only_retained_cells() {
    use rk_api_core::{LoadBalancerIngress, Service, ServicePort};
    let mut svc = Service::default();
    svc.spec.type_ = "LoadBalancer".into();
    svc.spec.ports = [(80, 30080, "TCP"), (53, 0, "UDP")]
        .into_iter()
        .map(|(port, node_port, protocol)| ServicePort {
            port,
            node_port,
            protocol: protocol.into(),
            ..Default::default()
        })
        .collect();
    svc.spec.external_ips = vec!["10.0.0.2".into(), "10.0.0.1".into()];
    svc.status.load_balancer.ingress = ["10.0.0.2", "10.0.0.1", "10.0.0.2"]
        .into_iter()
        .map(|ip| LoadBalancerIngress {
            ip: ip.into(),
            ..Default::default()
        })
        .collect();
    let mut opts = rk_wire::TableOptions::at(125);
    opts.no_headers = true;
    opts.include_object = rk_wire::url::IncludeObject::None;
    let list = ListMeta::default();
    let items = vec![svc; 10];
    let (table, calls, _) =
        measure_allocs(|| rk_wire::table_for_list(&items, &list, &opts).unwrap());
    let rows = table.rows.unwrap();
    let cells = rows[0].cells.as_ref().unwrap();
    assert_eq!(
        cells[3].as_json(),
        br#""10.0.0.1,10.0.0.2,10.0.0.2,10.0.0.1""#
    );
    assert_eq!(cells[4].as_json(), br#""80:30080/TCP,53/UDP""#);
    assert_eq!(calls, 3 + items.len() * 8);
}

#[test]
fn pod_table_defers_formatting_exit_codes_until_the_final_status_is_known() {
    use rk_api_core::{Container, ContainerStateTerminated};
    let mut opts = rk_wire::TableOptions::at(125);
    opts.no_headers = true;
    opts.include_object = rk_wire::url::IncludeObject::None;
    let list = ListMeta::default();
    let check = |pod: &Pod, expected: &[u8]| {
        let items = vec![pod.clone(); 10];
        let (table, calls, _) =
            measure_allocs(|| rk_wire::table_for_list(&items, &list, &opts).unwrap());
        let rows = table.rows.unwrap();
        assert_eq!(rows[0].cells.as_ref().unwrap()[2].as_json(), expected);
        assert_eq!(calls, 3 + items.len() * 10);
    };
    let mut pod = Pod::default();
    let mut status = ContainerStatus::default();
    status.state.terminated = Some(Box::new(ContainerStateTerminated {
        exit_code: 137,
        ..Default::default()
    }));
    pod.status.container_statuses = vec![status.clone(); 4];
    check(&pod, br#""ExitCode:137""#);
    status.state.terminated.as_mut().unwrap().signal = 9;
    pod.status.container_statuses[1] = status.clone();
    let first = pod.status.container_statuses[0]
        .state
        .terminated
        .as_mut()
        .unwrap();
    first.exit_code = 0;
    first.reason = "Completed".into();
    check(&pod, br#""Signal:9""#);
    pod.spec.init_containers.push(Container::default());
    pod.status.init_container_statuses.push(status);
    check(&pod, br#""Init:Signal:9""#);
    pod.status.init_container_statuses[0].state = ContainerState::default();
    check(&pod, br#""Init:0/1""#);
}
