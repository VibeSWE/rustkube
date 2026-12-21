//! Synchronization of admin-advertised (non-device-plugin) extended resources
//! between `Node.status.capacity` and `Node.status.allocatable`, matching
//! upstream `pkg/kubelet/nodestatus/setters.go`.

use std::collections::BTreeMap;

use rk_api_core::core_v1 as v1;
use rk_api_meta::wellknown::{Format, Quantity};
#[cfg(target_os = "linux")]
use rk_device_plugin::api::is_extended_resource_name;

#[cfg(not(target_os = "linux"))]
fn is_extended_resource_name(name: &str) -> bool {
    let Some((domain, res)) = name.split_once('/') else {
        return false;
    };
    if domain.is_empty() || res.is_empty() || res.contains('/') {
        return false;
    }
    !(domain == "kubernetes.io"
        || domain.ends_with(".kubernetes.io")
        || domain == "requests"
        || domain.starts_with("requests."))
}

use super::KUBELET_RESOURCES;

fn quantity_eq(a: &Quantity, b: &Quantity) -> bool {
    match (a.as_milli_i64(), b.as_milli_i64()) {
        (Some(am), Some(bm)) => am == bm,
        _ => a == b,
    }
}

fn clamp_non_negative(q: &Quantity) -> Quantity {
    if q.as_milli_i64().is_some_and(|m| m < 0) || q.as_str().starts_with('-') {
        Quantity::new(0, Format::DecimalSI)
    } else {
        q.clone()
    }
}

fn is_external_extended_resource(name: &str, device_names: &[String]) -> bool {
    is_extended_resource_name(name)
        && !KUBELET_RESOURCES.contains(&name)
        && !device_names.iter().any(|d| d == name)
}

/// Returns `true` when any admin-advertised (non-device-plugin) extended
/// resource in `status.capacity` is missing from or differs from
/// `status.allocatable`, or when `status.allocatable` still holds one that was
/// removed from `status.capacity` (upstream `nodestatus/setters.go`).
#[must_use]
pub(crate) fn has_unsynced_extended_resources(
    status: &v1::NodeStatus,
    device_names: &[String],
) -> bool {
    let cap = status.capacity.as_ref();
    let alloc = status.allocatable.as_ref();
    if let Some(cap) = cap {
        for (k, v) in cap {
            if is_external_extended_resource(k, device_names) {
                let want = clamp_non_negative(v);
                if alloc
                    .and_then(|m| m.get(k))
                    .is_none_or(|cur| !quantity_eq(cur, &want))
                {
                    return true;
                }
            }
        }
    }
    if let Some(alloc) = alloc {
        for k in alloc.keys() {
            if is_external_extended_resource(k, device_names)
                && cap.is_none_or(|m| !m.contains_key(k))
            {
                return true;
            }
        }
    }
    false
}

/// Copies admin-advertised (non-device-plugin) extended resources from
/// `stored_cap` into `alloc` when `stored_alloc` lacks them or disagrees
/// (clamping negative quantities to zero), and returns extended resource keys
/// present in `stored_alloc` that were removed from `stored_cap` so the
/// Strategic Merge Patch deletes them (`null`), matching upstream
/// `pkg/kubelet/nodestatus/setters.go`.
pub(super) fn merge_extended_allocatable(
    stored_cap: Option<&BTreeMap<String, Quantity>>,
    stored_alloc: Option<&BTreeMap<String, Quantity>>,
    device_resources: &[(String, usize, usize)],
    alloc: &mut BTreeMap<String, Quantity>,
) -> Vec<String> {
    let is_ext = |k: &str| {
        is_extended_resource_name(k)
            && !KUBELET_RESOURCES.contains(&k)
            && !device_resources.iter().any(|(d, _, _)| d == k)
    };
    if let Some(cap) = stored_cap {
        for (k, v) in cap {
            if is_ext(k) {
                let want = clamp_non_negative(v);
                if stored_alloc
                    .and_then(|m| m.get(k))
                    .is_none_or(|cur| !quantity_eq(cur, &want))
                {
                    alloc.insert(k.clone(), want);
                }
            }
        }
    }
    let mut removed = Vec::new();
    if let Some(sa) = stored_alloc {
        for k in sa.keys() {
            if is_ext(k) && stored_cap.is_none_or(|m| !m.contains_key(k)) {
                removed.push(k.clone());
            }
        }
    }
    removed
}

#[cfg(test)]
mod tests {
    use super::*;

    fn qty(v: i64) -> Quantity {
        Quantity::new(v, Format::DecimalSI)
    }

    #[test]
    fn extended_resources_sync_matches_upstream_setters() {
        let mut status = v1::NodeStatus::default();
        assert!(!has_unsynced_extended_resources(&status, &[]));

        // Added in capacity only -> needs sync.
        status.capacity = Some(BTreeMap::from([
            ("example.com/beardsecond".to_owned(), qty(1000)),
            ("cpu".to_owned(), qty(4)),
            ("example.com/gpu".to_owned(), qty(2)),
        ]));
        status.allocatable = Some(BTreeMap::from([
            ("cpu".to_owned(), qty(2)),
            // Device-plugin resource intentionally has fewer healthy units.
            ("example.com/gpu".to_owned(), qty(1)),
        ]));
        let devs = vec!["example.com/gpu".to_owned()];
        assert!(has_unsynced_extended_resources(&status, &devs));

        let mut alloc = BTreeMap::new();
        let dev_tuples = vec![("example.com/gpu".to_owned(), 2, 1)];
        let removed = merge_extended_allocatable(
            status.capacity.as_ref(),
            status.allocatable.as_ref(),
            &dev_tuples,
            &mut alloc,
        );
        assert!(removed.is_empty());
        assert_eq!(alloc.get("example.com/beardsecond"), Some(&qty(1000)));
        assert!(!alloc.contains_key("example.com/gpu"));

        // Numeric equality ("1000" == "1k") -> already synced, no patch entry.
        status.allocatable.as_mut().unwrap().insert(
            "example.com/beardsecond".to_owned(),
            Quantity::parse("1k").unwrap(),
        );
        assert!(!has_unsynced_extended_resources(&status, &devs));
        let mut alloc2 = BTreeMap::new();
        let removed2 = merge_extended_allocatable(
            status.capacity.as_ref(),
            status.allocatable.as_ref(),
            &dev_tuples,
            &mut alloc2,
        );
        assert!(removed2.is_empty());
        assert!(alloc2.is_empty());

        // Removed from capacity -> marked for null deletion from allocatable.
        status
            .capacity
            .as_mut()
            .unwrap()
            .remove("example.com/beardsecond");
        assert!(has_unsynced_extended_resources(&status, &devs));
        let mut alloc3 = BTreeMap::new();
        let removed3 = merge_extended_allocatable(
            status.capacity.as_ref(),
            status.allocatable.as_ref(),
            &dev_tuples,
            &mut alloc3,
        );
        assert_eq!(removed3, vec!["example.com/beardsecond".to_owned()]);

        // Negative capacity clamps to 0.
        status
            .capacity
            .as_mut()
            .unwrap()
            .insert("example.com/neg".to_owned(), Quantity::parse("-5").unwrap());
        let mut alloc4 = BTreeMap::new();
        merge_extended_allocatable(
            status.capacity.as_ref(),
            status.allocatable.as_ref(),
            &dev_tuples,
            &mut alloc4,
        );
        assert_eq!(alloc4.get("example.com/neg"), Some(&qty(0)));
    }
}
