//! etcd v3 key-range classification, prefix math, sorting, and revision filters.

use std::cmp::Ordering;

use crate::error;
use crate::proto::etcdserverpb::range_request::{SortOrder, SortTarget};
use crate::proto::mvccpb::KeyValue;
use tonic::Status;

/// Classified etcd key selector `(key, range_end)`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum KeyRange {
    /// Exact single key (`range_end` is empty).
    Single(Vec<u8>),
    /// Every key in the store (`key == b"\0" && range_end == b"\0"`).
    All,
    /// Open-ended range `[key, +inf)` (`range_end == b"\0"` and `key != b"\0"`).
    From(Vec<u8>),
    /// Exact prefix range (`range_end == prefix_end(key)`).
    Prefix(Vec<u8>),
    /// General half-open interval `[start, end)` with `start < end`.
    Bounded {
        /// Inclusive lower bound.
        start: Vec<u8>,
        /// Exclusive upper bound.
        end: Vec<u8>,
        /// Longest common prefix of `start` and `end`, used to narrow store scans.
        lcp: Vec<u8>,
    },
    /// Empty interval (`range_end <= key` when `range_end` is neither empty nor `b"\0"`).
    Empty,
}

impl KeyRange {
    /// Classify an etcd `(key, range_end)` pair.
    ///
    /// Rejects empty `key` with `InvalidArgument("etcdserver: key is not provided")`.
    pub fn classify(key: &[u8], range_end: &[u8]) -> Result<Self, Box<Status>> {
        if key.is_empty() {
            return Err(error::empty_key());
        }
        if range_end.is_empty() {
            return Ok(KeyRange::Single(key.to_vec()));
        }
        if range_end == [0u8] {
            if key == [0u8] {
                return Ok(KeyRange::All);
            }
            return Ok(KeyRange::From(key.to_vec()));
        }
        if key >= range_end {
            return Ok(KeyRange::Empty);
        }
        if is_prefix_end(key, range_end) {
            return Ok(KeyRange::Prefix(key.to_vec()));
        }
        let lcp = longest_common_prefix(key, range_end);
        Ok(KeyRange::Bounded {
            start: key.to_vec(),
            end: range_end.to_vec(),
            lcp,
        })
    }

    /// Narrowest prefix guaranteed to contain every key matching this range.
    ///
    /// Used when subscribing to or listing from a prefix-scoped `KvStore`.
    pub fn scan_prefix(&self) -> &[u8] {
        match self {
            KeyRange::Single(k) => k,
            KeyRange::All | KeyRange::From(_) | KeyRange::Empty => b"",
            KeyRange::Prefix(p) => p,
            KeyRange::Bounded { lcp, .. } => lcp,
        }
    }

    /// Returns `true` if `candidate` falls inside this range.
    pub fn matches(&self, candidate: &[u8]) -> bool {
        match self {
            KeyRange::Single(k) => candidate == k.as_slice(),
            KeyRange::All => true,
            KeyRange::From(start) => candidate >= start.as_slice(),
            KeyRange::Prefix(p) => candidate.starts_with(p),
            KeyRange::Bounded { start, end, .. } => {
                candidate >= start.as_slice() && candidate < end.as_slice()
            }
            KeyRange::Empty => false,
        }
    }
}

/// Compute the exclusive upper bound for all keys starting with `prefix`
/// (etcd's `clientv3.GetPrefixRangeEnd`). Returns `None` if `prefix` is empty
/// or consists solely of `0xff` bytes.
pub fn prefix_end(prefix: &[u8]) -> Option<Vec<u8>> {
    let mut end = prefix.to_vec();
    while let Some(last) = end.last_mut() {
        if *last < 0xff {
            *last += 1;
            return Some(end);
        }
        end.pop();
    }
    None
}

/// Returns `true` when `range_end` is exactly `prefix_end(prefix)`, without
/// materializing the bound (classification runs on every etcd request).
fn is_prefix_end(prefix: &[u8], range_end: &[u8]) -> bool {
    let Some(pos) = prefix.iter().rposition(|&b| b < 0xff) else {
        return false;
    };
    if range_end.len() != pos + 1 {
        return false;
    }
    range_end.get(..pos) == prefix.get(..pos)
        && range_end
            .get(pos)
            .zip(prefix.get(pos))
            .is_some_and(|(&r, &p)| r == p.wrapping_add(1))
}

/// Longest byte prefix shared by `a` and `b`.
pub fn longest_common_prefix(a: &[u8], b: &[u8]) -> Vec<u8> {
    let len = a.iter().zip(b.iter()).take_while(|(x, y)| x == y).count();
    a.get(..len).unwrap_or(a).to_vec()
}

/// Apply etcd `min/max` mod/create revision filters in place.
///
/// Matches upstream etcd `server/etcdserver/txn/txn.go`:
/// - `min_mod > 0` / `min_create > 0` filter out revisions strictly less than the bound.
/// - Any non-zero `max_mod` / `max_create` (including negative values) filters out
///   revisions strictly greater than the bound.
pub fn filter_by_revisions(
    kvs: &mut Vec<KeyValue>,
    min_mod: i64,
    max_mod: i64,
    min_create: i64,
    max_create: i64,
) {
    if min_mod <= 0 && max_mod == 0 && min_create <= 0 && max_create == 0 {
        return;
    }
    kvs.retain(|kv| {
        if min_mod > 0 && kv.mod_revision < min_mod {
            return false;
        }
        if max_mod != 0 && kv.mod_revision > max_mod {
            return false;
        }
        if min_create > 0 && kv.create_revision < min_create {
            return false;
        }
        if max_create != 0 && kv.create_revision > max_create {
            return false;
        }
        true
    });
}

/// Validate and apply etcd `sort_order` / `sort_target` in place.
///
/// Assumes `kvs` is already sorted ascending by key (the `KvStore` invariant).
/// Matching upstream etcd v3.7, `sort_order == NONE` with `sort_target != KEY`
/// sorts ascending by `sort_target`.
pub fn sort_kvs(
    kvs: &mut [KeyValue],
    sort_order: i32,
    sort_target: i32,
) -> Result<(), Box<Status>> {
    let Ok(order) = SortOrder::try_from(sort_order) else {
        return Err(error::invalid_sort_option());
    };
    let Ok(target) = SortTarget::try_from(sort_target) else {
        return Err(error::invalid_sort_option());
    };
    let effective_order = if order == SortOrder::None {
        if target == SortTarget::Key {
            return Ok(());
        }
        SortOrder::Ascend
    } else {
        order
    };
    if effective_order == SortOrder::Ascend && target == SortTarget::Key {
        // Already ascending by key.
        return Ok(());
    }
    let descending = effective_order == SortOrder::Descend;
    // Hoist the `sort_target` branch out of the comparator (static dispatch) and
    // sort in place: `sort_unstable_by` allocates nothing, while the stable merge
    // sort reserves a scratch buffer for large responses. The key tie-break makes
    // the order total (keys are unique within a range response), so the result is
    // deterministic and identical to the stable sort.
    match target {
        SortTarget::Key => sort_with(kvs, descending, |a, b| a.key.cmp(&b.key)),
        SortTarget::Version => sort_with(kvs, descending, |a, b| a.version.cmp(&b.version)),
        SortTarget::Create => sort_with(kvs, descending, |a, b| {
            a.create_revision.cmp(&b.create_revision)
        }),
        SortTarget::Mod => sort_with(kvs, descending, |a, b| a.mod_revision.cmp(&b.mod_revision)),
        SortTarget::Value => sort_with(kvs, descending, |a, b| a.value.cmp(&b.value)),
    }
    Ok(())
}

/// Sort `kvs` by `cmp`, applying `descending`, with a deterministic ascending-key
/// tie-break (matching etcd). In place: no scratch allocation.
fn sort_with(
    kvs: &mut [KeyValue],
    descending: bool,
    cmp: impl Fn(&KeyValue, &KeyValue) -> Ordering,
) {
    kvs.sort_unstable_by(|a, b| {
        let ord = cmp(a, b);
        let ord = if descending { ord.reverse() } else { ord };
        if ord == Ordering::Equal {
            a.key.cmp(&b.key)
        } else {
            ord
        }
    });
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn classifies_all_etcd_range_forms() {
        assert!(KeyRange::classify(b"", b"").is_err());
        assert_eq!(
            KeyRange::classify(b"/a", b"").unwrap(),
            KeyRange::Single(b"/a".to_vec())
        );
        assert_eq!(KeyRange::classify(b"\0", b"\0").unwrap(), KeyRange::All);
        assert_eq!(
            KeyRange::classify(b"/a", b"\0").unwrap(),
            KeyRange::From(b"/a".to_vec())
        );
        assert_eq!(
            KeyRange::classify(b"/registry/pods/", b"/registry/pods0").unwrap(),
            KeyRange::Prefix(b"/registry/pods/".to_vec())
        );
        assert_eq!(
            KeyRange::classify(b"/registry/pods/a\0", b"/registry/pods0").unwrap(),
            KeyRange::Bounded {
                start: b"/registry/pods/a\0".to_vec(),
                end: b"/registry/pods0".to_vec(),
                lcp: b"/registry/pods".to_vec(),
            }
        );
        assert_eq!(KeyRange::classify(b"/z", b"/a").unwrap(), KeyRange::Empty);
        assert_eq!(KeyRange::classify(b"/a", b"/a").unwrap(), KeyRange::Empty);
    }

    #[test]
    fn prefix_end_handles_ff_carry() {
        assert_eq!(
            prefix_end(b"/registry/pods/"),
            Some(b"/registry/pods0".to_vec())
        );
        assert_eq!(prefix_end(b"a\xff"), Some(b"b".to_vec()));
        assert_eq!(prefix_end(b"\xff\xff"), None);
        assert_eq!(prefix_end(b""), None);
    }

    #[test]
    fn is_prefix_end_agrees_with_prefix_end() {
        for prefix in [
            &b""[..],
            b"a",
            b"a\xff",
            b"\xff\xff",
            b"/registry/pods/",
            b"/x\xff\xff",
        ] {
            let bound = prefix_end(prefix);
            // The exact bound, plus neighbours that must not classify as a prefix.
            if let Some(end) = &bound {
                assert!(is_prefix_end(prefix, end), "prefix {prefix:?} end {end:?}");
                let mut shorter = end.clone();
                shorter.pop();
                assert!(!is_prefix_end(prefix, &shorter));
                let mut longer = end.clone();
                longer.push(0);
                assert!(!is_prefix_end(prefix, &longer));
                let mut off_by_one = end.clone();
                *off_by_one.last_mut().unwrap() ^= 1;
                assert!(!is_prefix_end(prefix, &off_by_one));
            } else {
                assert!(!is_prefix_end(prefix, b"\0"));
                assert!(!is_prefix_end(prefix, prefix));
            }
        }
    }

    fn kv(key: &[u8], version: i64, create: i64, mod_rev: i64) -> KeyValue {
        KeyValue {
            key: bytes::Bytes::copy_from_slice(key),
            create_revision: create,
            mod_revision: mod_rev,
            version,
            value: bytes::Bytes::copy_from_slice(key),
            lease: 0,
        }
    }

    fn stable_reference(kvs: &[KeyValue], order: SortOrder, target: SortTarget) -> Vec<KeyValue> {
        let mut out = kvs.to_vec();
        let descending = order == SortOrder::Descend;
        out.sort_by(|a, b| {
            let ord = match target {
                SortTarget::Key => a.key.cmp(&b.key),
                SortTarget::Version => a.version.cmp(&b.version),
                SortTarget::Create => a.create_revision.cmp(&b.create_revision),
                SortTarget::Mod => a.mod_revision.cmp(&b.mod_revision),
                SortTarget::Value => a.value.cmp(&b.value),
            };
            let ord = if descending { ord.reverse() } else { ord };
            if ord == Ordering::Equal {
                a.key.cmp(&b.key)
            } else {
                ord
            }
        });
        out
    }

    #[test]
    fn sort_kvs_matches_stable_reference_for_every_target_and_order() {
        // Unique keys, deliberately duplicated sort targets, pre-sorted by key as
        // the `KvStore` invariant guarantees (`sort_kvs` documents this).
        let mut base: Vec<KeyValue> = (0..97i64)
            .map(|i| {
                let k = format!("/k/{:03}", (i * 37) % 97);
                kv(k.as_bytes(), i % 5, i % 3, i % 11)
            })
            .collect();
        base.sort_by(|a, b| a.key.cmp(&b.key));
        for target in [
            SortTarget::Key,
            SortTarget::Version,
            SortTarget::Create,
            SortTarget::Mod,
            SortTarget::Value,
        ] {
            for order in [SortOrder::None, SortOrder::Ascend, SortOrder::Descend] {
                let mut got = base.clone();
                let expected = stable_reference(&base, order, target);
                sort_kvs(&mut got, order as i32, target as i32).unwrap();
                assert_eq!(got, expected, "target {target:?} order {order:?}");
            }
        }
    }
}
