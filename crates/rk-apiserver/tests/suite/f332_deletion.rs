//! F-332 through the REST layer: graceful-deletion timestamps follow Go's
//! wrapping arithmetic on the full-precision clock (`rest/delete.go:93-174`)
//! and rc16's saturating-seconds records recover their start, so every
//! stored `deletionTimestamp` stays a four-digit-year RFC 3339 time.

use std::sync::Arc;
use std::sync::atomic::{AtomicI64, Ordering};

use bytes::Bytes;
use rk_api_meta::Time;
use rk_apiserver::ApiPipeline;
use rk_dst::block_on;
use rk_mvcc_cacher::MvccCacher;
use rk_store_api::{ExpectRev, KvStore, TxnRequest, TxnReturnFlags, WriteOp};
use rk_wire::Method;
use serde_json::{Value, json};

use crate::common::{call, call_raw, json_of};

type Api = ApiPipeline<MvccCacher>;

const T: i64 = 1_800_000_000;
const PODS: &str = "/api/v1/namespaces/default/pods";

/// Settable clock in nanoseconds since the epoch; `now()` truncates like
/// the wire, `now_precise()` keeps the fraction (Go's `metav1.Now()`).
struct NanoClock(Arc<AtomicI64>);

impl rk_apiserver::Clock for NanoClock {
    fn now(&self) -> Time {
        self.now_precise().truncate_to_seconds()
    }

    fn now_precise(&self) -> Time {
        Time::from_unix(0, self.0.load(Ordering::SeqCst))
    }
}

fn clocked(secs: i64, nanos: i64) -> (Api, Arc<AtomicI64>) {
    let now = Arc::new(AtomicI64::new(secs * 1_000_000_000 + nanos));
    (
        ApiPipeline::new(MvccCacher::new()).with_clock(NanoClock(Arc::clone(&now))),
        now,
    )
}

fn set(now: &AtomicI64, secs: i64, nanos: i64) {
    now.store(secs * 1_000_000_000 + nanos, Ordering::SeqCst);
}

fn req(a: &Api, m: Method, p: &str, body: &Value) -> (u16, Value) {
    json_of(call(a, m, p, body))
}

fn bound_pod(name: &str) -> Value {
    json!({"apiVersion": "v1", "kind": "Pod", "metadata": {"name": name},
        "spec": {"nodeName": "n1", "containers": [{"name": "c", "image": "busybox"}]}})
}

fn delete(a: &Api, name: &str, grace: i64) -> (u16, Value) {
    req(
        a,
        Method::Delete,
        &format!("{PODS}/{name}"),
        &json!({"kind": "DeleteOptions", "apiVersion": "v1", "gracePeriodSeconds": grace}),
    )
}

/// `(deletionTimestamp, deletionGracePeriodSeconds)` from a JSON GET; the
/// timestamp must decode (four-digit year).
fn stamp(a: &Api, name: &str) -> (String, i64) {
    let (c, pod) = req(a, Method::Get, &format!("{PODS}/{name}"), &Value::Null);
    assert_eq!(c, 200, "{pod}");
    let ts = pod["metadata"]["deletionTimestamp"]
        .as_str()
        .unwrap_or_else(|| panic!("no deletionTimestamp: {pod}"))
        .to_owned();
    Time::parse(&ts).unwrap_or_else(|e| panic!("{ts:?} must decode: {e:?}"));
    let grace = pod["metadata"]["deletionGracePeriodSeconds"]
        .as_i64()
        .expect("grace");
    (ts, grace)
}

/// R4-2: at `T.9`, grace `10_000_000_000` s wraps to
/// `-8446744073.709551616` s: Go stores `1759-05-17T02:12:07Z`; an
/// immediate DELETE 5 is `(T+5, 5)`. From the same stored pair, DELETE 5 at
/// `T+5.9` is `(T+5, 1)` (the candidate `T+5.709551616` is before now);
/// exactly at the candidate it is kept. Every request re-reads the stored
/// protobuf.
#[test]
fn fractional_clock_deletion_timestamps_match_go() {
    const G: i64 = 10_000_000_000;
    let (a, now) = clocked(T, 900_000_000);
    for name in ["imm", "late", "exact"] {
        let (c, b) = req(&a, Method::Post, PODS, &bound_pod(name));
        assert_eq!(c, 201, "{b}");
        let (c, b) = delete(&a, name, G);
        assert_eq!(c, 200, "{b}");
        assert_eq!(
            stamp(&a, name),
            ("1759-05-17T02:12:07Z".to_owned(), G),
            "{name}"
        );
    }
    set(&now, T, 950_000_000);
    delete(&a, "imm", 5);
    assert_eq!(stamp(&a, "imm"), ("2027-01-15T08:00:05Z".to_owned(), 5));
    set(&now, T + 5, 900_000_000);
    delete(&a, "late", 5);
    assert_eq!(stamp(&a, "late"), ("2027-01-15T08:00:05Z".to_owned(), 1));
    set(&now, T + 5, 709_551_616);
    delete(&a, "exact", 5);
    assert_eq!(stamp(&a, "exact"), ("2027-01-15T08:00:05Z".to_owned(), 5));
}

/// R4-3: an rc16 record (saturating seconds: `start + grace`) held by a
/// finalizer, put straight into storage as protobuf. DELETE 5 recovers the
/// start (as rc16 did): `(T+5, 5)`; force: `(now, 0)`; every GET decodes;
/// a merge patch removing the finalizer deletes it. A saturated rc16 value
/// (`i64::MAX`) shortens relative to now.
#[test]
fn rc16_pending_deletions_stay_readable_through_redelete_force_and_patch() {
    const G: i64 = 300_000_000_000;
    let (a, now) = clocked(T + 1, 0);
    for (name, ts) in [("legacy", T + G), ("saturated", i64::MAX)] {
        let mut pod = rk_api_core::Pod::default();
        pod.metadata.name = name.to_owned();
        pod.metadata.namespace = "default".to_owned();
        pod.metadata.uid = format!("00000000-0000-0000-0000-00000000000{}", name.len());
        pod.metadata.creation_timestamp = Time::from_unix_seconds(T - 100);
        pod.metadata.finalizers = vec!["example.com/hold".to_owned()];
        pod.metadata.deletion_timestamp = Some(Time::from_unix_seconds(ts));
        pod.metadata.deletion_grace_period_seconds = Some(G);
        pod.spec.node_name = "offline".to_owned();
        pod.spec.containers = Some(vec![rk_api_core::core_v1::Container {
            name: "c".to_owned(),
            image: "busybox".to_owned(),
            ..rk_api_core::core_v1::Container::default()
        }]);
        // As stored: defaulted on create.
        rk_api_core::defaults::apply_defaults_pod(&mut pod);
        let mut raw = Vec::new();
        rk_wire::encode_protobuf(&pod, &mut raw).unwrap();
        block_on(a.store().txn(TxnRequest {
            key: Bytes::from(format!("/registry/pods/default/{name}")),
            expect: ExpectRev::Absent,
            op: WriteOp::Put {
                value: Bytes::from(raw),
                ttl_secs: None,
                rv_offset: None,
            },
            return_flags: TxnReturnFlags {
                return_prev: false,
                return_current: false,
            },
        }))
        .unwrap();
    }

    let (c, b) = delete(&a, "legacy", 5);
    assert_eq!(c, 200, "{b}");
    assert_eq!(stamp(&a, "legacy"), ("2027-01-15T08:00:05Z".to_owned(), 5));
    let (c, b) = delete(&a, "saturated", 5);
    assert_eq!(c, 200, "{b}");
    assert_eq!(
        stamp(&a, "saturated"),
        ("2027-01-15T08:00:06Z".to_owned(), 5)
    );

    set(&now, T + 2, 0);
    for name in ["legacy", "saturated"] {
        let (c, b) = delete(&a, name, 0);
        assert_eq!(c, 200, "{name}: {b}");
        assert_eq!(
            stamp(&a, name),
            ("2027-01-15T08:00:02Z".to_owned(), 0),
            "{name}"
        );
        let (c, b) = json_of(call_raw(
            &a,
            Method::Patch,
            &format!("{PODS}/{name}"),
            br#"{"metadata":{"finalizers":null}}"#,
            "application/merge-patch+json",
            "application/json",
        ));
        assert_eq!(c, 200, "{name}: {b}");
        let (c, b) = req(&a, Method::Get, &format!("{PODS}/{name}"), &Value::Null);
        assert_eq!(c, 404, "{name}: {b}");
    }
}
