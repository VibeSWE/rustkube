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

#![allow(
    clippy::unwrap_used,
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
}

thread_local! {
    /// Per-thread counter in `const`-initialised native TLS (no destructor,
    /// no lazy heap allocation).
    static THREAD_ALLOC: Cell<ThreadAllocState> = const {
        Cell::new(ThreadAllocState {
            tracking: false,
            calls: 0,
            bytes: 0,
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
            name: name.clone(),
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
        "text/html, application/xhtml+xml, */*;q=0.8",
        "application/vnd.kubernetes.protobuf, */*",
        r#"application/json;sv=v9, application/json;note="a;q=0, b";as="Ta\ble";g=meta.k8s.io;v="v\1""#,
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
