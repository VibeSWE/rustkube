//! JSON kind sniffing for the examples. An apiserver knows the kind from the request path;
//! these probes only have a file, so they read the document's *top-level* `kind` member with
//! [`rk_apigen_spike::json::scan::top_level_string`] (the same rule as the fixture test
//! dispatcher in `tests/upstream_fixtures.rs`). Nested members never count, so a Pod with
//! `metadata.labels["kind"] = "PodList"` is still a Pod.

/// Whether a JSON document's top-level `kind` member is `"PodList"`.
pub fn json_is_pod_list(data: &[u8]) -> bool {
    rk_apigen_spike::json::scan::top_level_string(data, "kind").as_deref() == Some("PodList")
}
