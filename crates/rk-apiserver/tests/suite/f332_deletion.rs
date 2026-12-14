//! F-332 through the REST layer: graceful-deletion timestamps follow Go's
//! wrapping arithmetic on the full-precision clock (`rest/delete.go:93-174`)
//! literally, and rc16's saturating-seconds records are read Go-shaped from
//! storage, so every served `deletionTimestamp` is a four-digit-year RFC 3339
//! time.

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

use crate::common::{call, call_raw, drain, json_of};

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

/// F-332-R5-1 (audit proof): a fresh record is read with Go's literal
/// arithmetic, through storage. Created and deleted (grace `300e9` s, which
/// wraps to `+4852094820.647 s`) at `T.1`: undoing the wrap gives `T -
/// 0.647`, before creation, and Go still uses it. DELETE 5 at `T+10` is
/// `(T+10, 1)`; at `T.2` it is `(T+4, 5)`. Grace `2^54` s wraps to the
/// `Duration` minimum both ways: stored `1734-10-06T08:12:43Z`, then DELETE 5
/// at `T+10` is `(T+10, 1)`.
#[test]
fn fresh_records_shorten_with_go_arithmetic_through_storage() {
    const G: i64 = 300_000_000_000;
    const MIN_GRACE: i64 = 1 << 54;
    let (a, now) = clocked(T, 100_000_000);
    for (name, grace) in [("late", G), ("imm", G), ("min", MIN_GRACE)] {
        let (c, b) = req(&a, Method::Post, PODS, &bound_pod(name));
        assert_eq!(c, 201, "{b}");
        let (c, b) = delete(&a, name, grace);
        assert_eq!(c, 200, "{b}");
    }
    assert_eq!(stamp(&a, "late"), ("2180-10-17T20:07:00Z".to_owned(), G));
    assert_eq!(
        stamp(&a, "min"),
        ("1734-10-06T08:12:43Z".to_owned(), MIN_GRACE)
    );
    set(&now, T, 200_000_000);
    delete(&a, "imm", 5);
    assert_eq!(stamp(&a, "imm"), ("2027-01-15T08:00:04Z".to_owned(), 5));
    set(&now, T + 10, 0);
    for name in ["late", "min"] {
        let (c, b) = delete(&a, name, 5);
        assert_eq!(c, 200, "{name}: {b}");
        assert_eq!(
            stamp(&a, name),
            ("2027-01-15T08:00:10Z".to_owned(), 1),
            "{name}"
        );
    }
}

/// Puts an rc16 record straight into storage as protobuf: `name`, created
/// at `T - 100`, held by a finalizer, `(deletionTimestamp, grace) = (ts, g)`.
fn put_rc16(a: &Api, name: &str, ts: i64, g: i64) {
    put_rc16_expecting(a, name, ts, g, ExpectRev::Absent);
}

/// [`put_rc16`] with the storage precondition `expect` (`Any`: rc16
/// overwriting its own earlier record).
fn put_rc16_expecting(a: &Api, name: &str, ts: i64, g: i64, expect: ExpectRev) {
    let mut pod = rk_api_core::Pod::default();
    pod.metadata.name = name.to_owned();
    pod.metadata.namespace = "default".to_owned();
    let id = name
        .bytes()
        .fold(0_u64, |h, b| (h * 31 + u64::from(b)) % 1_000_000_000_000);
    pod.metadata.uid = format!("00000000-0000-0000-0000-{id:012}");
    pod.metadata.creation_timestamp = Time::from_unix_seconds(T - 100);
    pod.metadata.finalizers = vec!["example.com/hold".to_owned()];
    pod.metadata.deletion_timestamp = Some(Time::from_unix_seconds(ts));
    pod.metadata.deletion_grace_period_seconds = Some(g);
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
        expect,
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

/// `(deletionTimestamp, grace, mod revision)` of the stored protobuf.
fn stored(a: &Api, name: &str) -> (String, i64, u64) {
    let key = format!("/registry/pods/default/{name}");
    let (entry, _) = block_on(a.store().get(key.as_bytes(), None)).unwrap();
    let entry = entry.expect("stored");
    let pod: rk_api_core::Pod =
        rk_wire::decode_protobuf(&entry.value, &rk_wire::DecodeOptions::default()).unwrap();
    let ts = pod.metadata.deletion_timestamp.expect("ts");
    let mut out = Vec::new();
    ts.write_rfc3339(&mut out);
    (
        String::from_utf8(out).unwrap(),
        pod.metadata.deletion_grace_period_seconds.expect("grace"),
        entry.mod_rev.get(),
    )
}

/// F-332-R6-1: rc16 records whose year fits (`start + G` s, `G * 1e9`
/// overflowing int64: years 9949 and 2344 for `start = T`) are legacy by
/// the two-sided rule and read Go-shaped (`T + wrap(G)`: 1765 / 1759).
/// DELETE 5 at `T+1` shortens from the recovered start: the response, the
/// stored protobuf and the next GET all carry `(T+4, 5)` at one
/// resourceVersion. Control: the same graces written fresh by this server
/// at `T` are read and shortened exactly as stored.
#[test]
fn rc16_in_range_pending_deletions_shorten_from_their_start() {
    let (a, now) = clocked(T + 1, 0);
    let cases = [
        ("rc16-a", 250_000_000_000_i64, "1765-06-20T02:22:48Z"),
        ("rc16-b", 10_000_000_000, "1759-05-17T02:12:06Z"),
    ];
    for (name, g, _) in cases {
        put_rc16(&a, name, T + g, g);
    }
    for (name, g, go_form) in cases {
        assert_eq!(stamp(&a, name), (go_form.to_owned(), g), "GET {name}");
        let (c, b) = delete(&a, name, 5);
        assert_eq!(c, 200, "{name}: {b}");
        let ts = b["metadata"]["deletionTimestamp"].as_str().expect("ts");
        Time::parse(ts).unwrap_or_else(|e| panic!("DELETE {ts:?} must decode: {e:?}"));
        let rv = b["metadata"]["resourceVersion"]
            .as_str()
            .expect("rv")
            .to_owned();
        let replied = (
            ts.to_owned(),
            b["metadata"]["deletionGracePeriodSeconds"]
                .as_i64()
                .expect("grace"),
        );
        assert_eq!(
            replied,
            ("2027-01-15T08:00:04Z".to_owned(), 5),
            "DELETE {name}"
        );
        let (sts, sg, srev) = stored(&a, name);
        assert_eq!(
            (sts, sg, Some(srev)),
            (replied.0.clone(), 5, rv.parse::<u64>().ok()),
            "stored {name}"
        );
        let (c, got) = req(&a, Method::Get, &format!("{PODS}/{name}"), &Value::Null);
        assert_eq!(c, 200, "{got}");
        assert_eq!(
            got["metadata"]["resourceVersion"].as_str(),
            Some(rv.as_str()),
            "GET rv {name}"
        );
        assert_eq!(stamp(&a, name), replied, "GET {name}");
    }

    // Control: fresh Go-written records with the same graces.
    set(&now, T, 0);
    for (name, g, go_form) in [
        ("fresh-a", 250_000_000_000_i64, "1765-06-20T02:22:48Z"),
        ("fresh-b", 10_000_000_000, "1759-05-17T02:12:06Z"),
    ] {
        let (c, b) = req(&a, Method::Post, PODS, &bound_pod(name));
        assert_eq!(c, 201, "{b}");
        set(&now, T, 0);
        let (c, b) = delete(&a, name, g);
        assert_eq!(c, 200, "{b}");
        assert_eq!(stamp(&a, name), (go_form.to_owned(), g), "fresh {name}");
        assert_eq!(stored(&a, name).0, go_form, "fresh stored {name}");
        set(&now, T + 1, 0);
        let (c, b) = delete(&a, name, 5);
        assert_eq!(c, 200, "{b}");
        assert_eq!(
            stamp(&a, name),
            ("2027-01-15T08:00:04Z".to_owned(), 5),
            "fresh {name}"
        );
    }
}

/// F-332-R5-3: rc16 records (saturating seconds: `start + grace`) held by a
/// finalizer, put straight into storage as protobuf, read Go-shaped before
/// any write: GET, LIST and WATCH all decode (`(T + 4852094820, 300e9)` for
/// `start = T`; `creationTimestamp` stands in for the saturated value's
/// start). DELETE 5 then shortens like Go's record (`(T+4, 5)`; saturated:
/// `(now, 1)`), a force is `(now, 0)`, a merge patch removing the
/// finalizer deletes them.
#[test]
fn rc16_pending_deletions_stay_readable_through_redelete_force_and_patch() {
    const G: i64 = 300_000_000_000;
    let (a, now) = clocked(T + 1, 0);
    for (name, ts) in [("legacy", T + G), ("saturated", i64::MAX)] {
        put_rc16(&a, name, ts, G);
    }

    // Before any write: GET, LIST and WATCH see Go-shaped, decodable pods.
    let want = [
        ("legacy", "2180-10-17T20:07:00Z"),
        ("saturated", "2180-10-17T20:05:20Z"),
    ];
    for (name, ts) in want {
        assert_eq!(stamp(&a, name), (ts.to_owned(), G), "GET {name}");
    }
    let (c, list) = req(&a, Method::Get, PODS, &Value::Null);
    assert_eq!(c, 200, "{list}");
    let listed: Vec<(String, String)> = list["items"]
        .as_array()
        .expect("items")
        .iter()
        .map(|p| {
            let ts = p["metadata"]["deletionTimestamp"].as_str().unwrap();
            Time::parse(ts).unwrap_or_else(|e| panic!("LIST {ts:?} must decode: {e:?}"));
            (
                p["metadata"]["name"].as_str().unwrap().to_owned(),
                ts.to_owned(),
            )
        })
        .collect();
    assert_eq!(
        listed,
        want.map(|(n, t)| (n.to_owned(), t.to_owned())),
        "LIST"
    );
    let events = drain(call(
        &a,
        Method::Get,
        &format!("{PODS}?watch=true&resourceVersion=0"),
        &Value::Null,
    ))
    .unwrap_or_else(|e| panic!("WATCH: {e:?}"));
    let mut watched: Vec<(String, String)> = events
        .iter()
        .filter(|e| e.kind == "ADDED")
        .map(|e| {
            let m = &e.object["metadata"];
            let ts = m["deletionTimestamp"].as_str().unwrap();
            Time::parse(ts).unwrap_or_else(|e| panic!("WATCH {ts:?} must decode: {e:?}"));
            (m["name"].as_str().unwrap().to_owned(), ts.to_owned())
        })
        .collect();
    watched.sort();
    assert_eq!(
        watched,
        want.map(|(n, t)| (n.to_owned(), t.to_owned())),
        "WATCH"
    );

    let (c, b) = delete(&a, "legacy", 5);
    assert_eq!(c, 200, "{b}");
    assert_eq!(stamp(&a, "legacy"), ("2027-01-15T08:00:04Z".to_owned(), 5));
    let (c, b) = delete(&a, "saturated", 5);
    assert_eq!(c, 200, "{b}");
    assert_eq!(
        stamp(&a, "saturated"),
        ("2027-01-15T08:00:01Z".to_owned(), 1)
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

/// F-332-R7-1: rc16's two-step sequence on a scheduled, offline,
/// finalizer-held Pod: `DELETE MaxInt64` stored `(MAX, MAX)`, then `DELETE
/// 250e9` stored `(250e9 s, 250e9)` (year 9892; MAX - MAX + G). Both read
/// from `creationTimestamp` (start lost). DELETE 5 at `T+1` never extends
/// the deadline: the response, the stored protobuf and the GET of that
/// revision all carry `(T+1, 1)`, a four-digit year.
#[test]
fn rc16_saturated_then_shortened_deletion_never_extends() {
    const G: i64 = 250_000_000_000;
    let (a, _now) = clocked(T + 1, 0);
    put_rc16(&a, "twice", i64::MAX, i64::MAX);
    assert_eq!(
        stamp(&a, "twice"),
        ("2027-01-15T07:58:19Z".to_owned(), i64::MAX),
        "after rc16's DELETE MaxInt64"
    );
    put_rc16_expecting(&a, "twice", G, G, ExpectRev::Any);
    // Collected, so a failure shows both the read and the DELETE 5 reply.
    let mut wrong = Vec::new();
    let read = stamp(&a, "twice");
    if read != ("1765-06-20T02:21:08Z".to_owned(), G) {
        wrong.push(format!("after rc16's DELETE 250e9 the GET is {read:?}"));
    }
    let (c, b) = delete(&a, "twice", 5);
    assert_eq!(c, 200, "{b}");
    let ts = b["metadata"]["deletionTimestamp"]
        .as_str()
        .expect("ts")
        .to_owned();
    let rv = b["metadata"]["resourceVersion"]
        .as_str()
        .expect("rv")
        .to_owned();
    let replied = (
        ts.clone(),
        b["metadata"]["deletionGracePeriodSeconds"]
            .as_i64()
            .expect("grace"),
    );
    if replied != ("2027-01-15T08:00:01Z".to_owned(), 1) {
        wrong.push(format!("DELETE 5 replied {replied:?}"));
    }
    if let Err(e) = Time::parse(&ts) {
        wrong.push(format!("DELETE 5's {ts:?} does not decode: {e:?}"));
    }
    assert!(wrong.is_empty(), "{wrong:?}");
    let (sts, sg, srev) = stored(&a, "twice");
    assert_eq!(
        (sts, sg, Some(srev)),
        (replied.0.clone(), 1, rv.parse::<u64>().ok()),
        "stored"
    );
    let (c, got) = req(&a, Method::Get, &format!("{PODS}/twice"), &Value::Null);
    assert_eq!(c, 200, "{got}");
    assert_eq!(
        got["metadata"]["resourceVersion"].as_str(),
        Some(rv.as_str())
    );
    assert_eq!(stamp(&a, "twice"), replied, "GET");
}
