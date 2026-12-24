//! `shardSelector` of LIST / WATCH / DELETECOLLECTION (`ShardedListAndWatch`,
//! on by default since v1.38): `storage.SelectionPredicate.ShardSelector`
//! (`staging/src/k8s.io/apiserver/pkg/storage/selection_predicate.go`).

use rk_api_meta::{ObjectMeta, ShardInfo};
use rk_cel::{ShardField, ShardSelector};
use serde_json::Value;

use crate::error::{ApiError, ApiResult};

/// Parses the raw query value; an absent or empty one selects everything
/// (`registry/generic/registry/store.go:507-513,1575-1581`).
pub(crate) fn parse(raw: &str) -> ApiResult<Option<ShardSelector>> {
    if raw.is_empty() {
        return Ok(None);
    }
    ShardSelector::parse(raw)
        .map(Some)
        .map_err(|e| ApiError::bad_request(format!("invalid shard selector: {}", e.message())))
}

/// Whether a typed object is in the shard.
pub(crate) fn matches_meta(sel: Option<&ShardSelector>, meta: &ObjectMeta) -> bool {
    sel.is_none_or(|s| {
        s.matches(match s.field() {
            ShardField::Uid => &meta.uid,
            ShardField::Namespace => &meta.namespace,
        })
    })
}

/// Whether an unstructured object is in the shard.
pub(crate) fn matches_value(sel: Option<&ShardSelector>, obj: &Value) -> bool {
    sel.is_none_or(|s| {
        let key = match s.field() {
            ShardField::Uid => "uid",
            ShardField::Namespace => "namespace",
        };
        let value = obj.get("metadata").and_then(|m| m.get(key));
        s.matches(value.and_then(Value::as_str).unwrap_or(""))
    })
}

/// `metadata.shardInfo` of a sharded list (`SetShardInfoOnList`).
pub(crate) fn list_info(sel: Option<&ShardSelector>) -> Option<Box<ShardInfo>> {
    sel.map(|s| {
        Box::new(ShardInfo {
            selector: s.to_string(),
        })
    })
}
