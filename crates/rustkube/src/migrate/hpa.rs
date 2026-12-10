//! `HorizontalPodAutoscaler` storage-version routing.
//!
//! `autoscaling/v2` is the storage version on both sides: upstream's (Kubernetes
//! v1.37.3) and RustKube's (`registry::HORIZONTALPODAUTOSCALERS_V2`, which shares
//! `/registry/horizontalpodautoscalers/` with the served `autoscaling/v1`).
//!
//! * An `autoscaling/v2` value (protobuf envelope or JSON, e.g. a `kubectl get -o
//!   json` bundle) imports with the v2 codec unchanged — nothing is converted, so
//!   metrics, current metrics, behavior and conditions survive natively.
//! * An `autoscaling/v1` value — JSON, or a protobuf envelope a cluster wrote while
//!   v1 was still its storage version and never migrated — imports through the v1
//!   kind, whose storage codec writes `autoscaling/v2` exactly like upstream's
//!   `Convert_v1_HorizontalPodAutoscaler_To_autoscaling_HorizontalPodAutoscaler`
//!   (the round-trip annotations become metrics, behavior and conditions).

use rk_api_autoscaling::{API_VERSION, API_VERSION_V2};
use serde_json::Value;

/// How an HPA value is stored in the source.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum StoredHpa {
    /// `autoscaling/v2` (protobuf or JSON): import as is.
    V2,
    /// An `autoscaling/v1` protobuf envelope: rewrite as `autoscaling/v2`.
    V1Protobuf,
    /// Anything else (`autoscaling/v1` JSON, or a value the v1 codec rejects
    /// with a reason).
    Other,
}

/// Classifies `raw` by its envelope / JSON `apiVersion`.
#[must_use]
pub fn stored_version(raw: &[u8]) -> StoredHpa {
    if raw.starts_with(b"k8s\0") {
        return match rk_wire::parse_unknown(raw) {
            Ok(u) if u.api_version == API_VERSION_V2 => StoredHpa::V2,
            Ok(u) if u.api_version == API_VERSION => StoredHpa::V1Protobuf,
            _ => StoredHpa::Other,
        };
    }
    let json_v2 = raw.iter().find(|b| !b.is_ascii_whitespace()) == Some(&b'{')
        && serde_json::from_slice::<Value>(raw)
            .is_ok_and(|v| v.get("apiVersion").and_then(Value::as_str) == Some(API_VERSION_V2));
    if json_v2 {
        StoredHpa::V2
    } else {
        StoredHpa::Other
    }
}
