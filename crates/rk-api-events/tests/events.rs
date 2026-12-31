//! `events.k8s.io/v1` validation boundaries and wire round trips.

#[path = "../../rk-api-core/tests/support/wire.rs"]
mod wire;

use rk_api_core::core_v1::{EventSource, ObjectReference};
use rk_api_events::events_v1::{Event, EventSeries};
use rk_api_events::validation::{
    ErrorList, FieldErrorType as T, validate_event, validate_event_update,
};
use rk_api_meta::{MicroTime, ObjectMeta, Time, TypeMeta};

fn event() -> Event {
    Event {
        type_meta: Event::type_meta(),
        metadata: ObjectMeta {
            name: "web-0.17a3".into(),
            namespace: "default".into(),
            resource_version: "5".into(),
            ..ObjectMeta::default()
        },
        event_time: MicroTime::from_unix(1_700_000_000, 250_000_000),
        reporting_controller: "kubelet.example.com/node".into(),
        reporting_instance: "node-1".into(),
        action: "Pulling".into(),
        reason: "Pulling".into(),
        regarding: ObjectReference {
            kind: "Pod".into(),
            namespace: "default".into(),
            name: "web-0".into(),
            ..ObjectReference::default()
        },
        note: "Pulling image".into(),
        type_: "Normal".into(),
        ..Event::default()
    }
}

#[track_caller]
fn assert_only(errs: &ErrorList, ty: T, field: &str) {
    assert!(errs.contains(ty, field), "missing {ty:?} {field} in {errs}");
    assert!(
        errs.iter().all(|e| e.field == field),
        "unexpected extra errors: {errs}"
    );
}

#[test]
fn event_round_trips() {
    let mut e = event();
    e.series = Some(Box::new(EventSeries {
        count: 3,
        last_observed_time: MicroTime::from_unix(1_700_000_060, 1_000),
    }));
    let (j, p) = wire::round_trip(&e).expect("round trip");
    assert_eq!(j, e);
    assert_eq!(
        p,
        Event {
            type_meta: TypeMeta::default(),
            ..e
        }
    );
}

#[test]
fn event_boundaries() {
    assert!(
        validate_event(&event()).is_empty(),
        "{}",
        validate_event(&event())
    );
    let with = |f: fn(&mut Event)| {
        let mut e = event();
        f(&mut e);
        validate_event(&e)
    };
    assert_only(&with(|e| e.type_ = "Info".into()), T::Invalid, "type");
    assert_only(
        &with(|e| {
            e.series = Some(Box::new(EventSeries {
                count: 1,
                last_observed_time: MicroTime::from_unix(1, 0),
            }));
        }),
        T::Invalid,
        "series.count",
    );
    assert_only(
        &with(|e| {
            e.series = Some(Box::new(EventSeries {
                count: 2,
                last_observed_time: MicroTime::ZERO,
            }));
        }),
        T::Required,
        "series.lastObservedTime",
    );
    assert_only(&with(|e| e.note = "x".repeat(1025)), T::Invalid, "message");
    assert!(with(|e| e.note = "x".repeat(1024)).is_empty());
    assert_only(
        &with(|e| e.reporting_instance = "x".repeat(129)),
        T::Invalid,
        "reportingInstance",
    );
    assert_only(
        &with(|e| e.deprecated_count = 2),
        T::Invalid,
        // Upstream reports the internal field name (`count`), not the
        // `events/v1` JSON name.
        "count",
    );
    assert_only(
        &with(|e| e.deprecated_first_timestamp = Time::from_unix(1, 0)),
        T::Invalid,
        "firstTimestamp",
    );
    assert_only(
        &with(|e| {
            e.deprecated_source = EventSource {
                component: "kubelet".into(),
                host: String::new(),
            }
        }),
        T::Invalid,
        "source",
    );
    assert_only(&with(|e| e.action.clear()), T::Required, "action");
    let missing_time = with(|e| e.event_time = MicroTime::ZERO);
    assert!(
        missing_time.contains(T::Required, "eventTime"),
        "{missing_time}"
    );
}

#[test]
fn event_update_immutability() {
    let old = event();
    let mut new = old.clone();
    new.series = Some(Box::new(EventSeries {
        count: 2,
        last_observed_time: MicroTime::from_unix(1_700_000_100, 0),
    }));
    assert!(
        validate_event_update(&new, &old).is_empty(),
        "{}",
        validate_event_update(&new, &old)
    );
    new.event_time = MicroTime::from_unix(1_700_000_000, 250_000_900);
    assert!(
        validate_event_update(&new, &old).is_empty(),
        "sub-microsecond drift is tolerated"
    );
    new.note = "changed".into();
    assert_only(&validate_event_update(&new, &old), T::Immutable, "message");
}

/// Upstream `ErrorBody` prints struct bad values with `json.Marshal` of the
/// internal `core` types: Go field names, no omitted fields, and HTML escaping.
#[test]
fn event_update_reports_upstream_bad_values() {
    let body = |old: &Event, f: fn(&mut Event)| {
        let mut new = old.clone();
        f(&mut new);
        let errs = validate_event_update(&new, old);
        assert_eq!(errs.len(), 1, "{errs}");
        errs.iter().map(ToString::to_string).collect::<String>()
    };
    let old = event();
    assert_eq!(
        body(&old, |e| {
            e.regarding.name = "web-1".into();
            e.regarding.uid = "u1".into();
            e.regarding.api_version = "v1".into();
            e.regarding.field_path = "spec.containers{<a>}".into();
        }),
        r#"involvedObject: Invalid value: {"Kind":"Pod","Namespace":"default","Name":"web-1","UID":"u1","APIVersion":"v1","ResourceVersion":"","FieldPath":"spec.containers{\u003ca\u003e}"}: field is immutable"#
    );
    assert_eq!(
        body(&old, |e| e.deprecated_source.component = "kubelet".into()),
        r#"source: Invalid value: {"Component":"kubelet","Host":""}: field is immutable"#
    );
    assert_eq!(
        body(&old, |e| e.deprecated_first_timestamp =
            Time::from_unix(1_700_000_000, 0)),
        r#"firstTimestamp: Invalid value: "2023-11-14T22:13:20Z": field is immutable"#
    );
    assert_eq!(
        body(&old, |e| e.deprecated_last_timestamp =
            Time::from_unix(1_700_000_001, 0)),
        r#"lastTimestamp: Invalid value: "2023-11-14T22:13:21Z": field is immutable"#
    );
    assert_eq!(
        body(&old, |e| e.event_time =
            MicroTime::from_unix(1_700_000_000, 250_001_900)),
        r#"eventTime: Invalid value: "2023-11-14T22:13:20.250001Z": field is immutable"#
    );
    assert_eq!(
        body(&old, |e| e.related =
            Some(Box::new(ObjectReference::default()))),
        r#"related: Invalid value: {"Kind":"","Namespace":"","Name":"","UID":"","APIVersion":"","ResourceVersion":"","FieldPath":""}: field is immutable"#
    );

    // Clearing a stored value reports `null`, not an absent value.
    let mut stored = event();
    stored.related = Some(Box::new(ObjectReference::default()));
    stored.deprecated_first_timestamp = Time::from_unix(1_700_000_000, 0);
    stored.deprecated_last_timestamp = Time::from_unix(1_700_000_000, 0);
    assert_eq!(
        body(&stored, |e| e.related = None),
        "related: Invalid value: null: field is immutable"
    );
    assert_eq!(
        body(&stored, |e| e.deprecated_first_timestamp = Time::ZERO),
        "firstTimestamp: Invalid value: null: field is immutable"
    );
    assert_eq!(
        body(&stored, |e| e.deprecated_last_timestamp = Time::ZERO),
        "lastTimestamp: Invalid value: null: field is immutable"
    );
    let mut new = stored.clone();
    new.event_time = MicroTime::ZERO;
    let errs = validate_event_update(&new, &stored).to_string();
    assert!(
        errs.contains("eventTime: Invalid value: null: field is immutable"),
        "{errs}"
    );
}
