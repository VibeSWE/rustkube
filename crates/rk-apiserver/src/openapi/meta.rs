//! Upstream schema metadata of the built-in definitions, embedded from the
//! pinned Kubernetes release's OpenAPI v3 documents
//! (`builtin_meta.json.gz`, regenerated / verified by
//! `scripts/openapi-meta.py <api/openapi-spec/v3> [--check]`).
//!
//! It carries exactly what the compiled `apigen` tables cannot express:
//! each definition's explicit `required` list (upstream `+required` /
//! `+optional` markers, not serialization flags), its `description`, and
//! every property's `description`, `default` and `+enum` values — so the
//! generated documents validate like upstream and `kubectl explain` works
//! without an external bundle.
//!
//! The checked-in upstream documents are generated with `OpenAPIEnums=false`
//! (`hack/update-openapi-spec.sh:73-85`), so the enum values and the full
//! "Possible enum values:" descriptions a live v1.37.3 server publishes
//! (the gate defaults on; `staging/src/k8s.io/apiserver/pkg/util/openapi/
//! enablement.go:43-73` only prunes them when it is off) come from the
//! pinned `openapi-gen` output (`pkg/generated/openapi/zz_generated.openapi.go`).

use std::io::Read as _;
use std::sync::OnceLock;

use serde_json::{Map, Value};

/// The gzip-compressed metadata (`{"kubernetes", "sources", "enum_sources",
/// "definitions": {name: {"d", "r", "p": {prop: {"d", "v", "e", "ie",
/// "ae"}}}}}`).
static BLOB: &[u8] = include_bytes!("builtin_meta.json.gz");

/// Decompressed size bound (the blob is ~650 KiB of JSON).
const MAX_JSON: u64 = 8 * 1024 * 1024;

/// The Kubernetes release the metadata was extracted from.
pub(crate) const KUBERNETES: &str = "v1.37.3";

fn load() -> Map<String, Value> {
    let mut json = Vec::new();
    if flate2::read::GzDecoder::new(BLOB)
        .take(MAX_JSON)
        .read_to_end(&mut json)
        .is_err()
    {
        return Map::new();
    }
    match serde_json::from_slice::<Value>(&json) {
        // Metadata of another release would mis-describe the generated
        // schemas: fail closed to the heuristic instead.
        Ok(Value::Object(mut m))
            if m.get("kubernetes").and_then(Value::as_str) == Some(KUBERNETES) =>
        {
            match m.remove("definitions") {
                Some(Value::Object(d)) => d,
                _ => Map::new(),
            }
        }
        _ => Map::new(),
    }
}

fn definitions() -> &'static Map<String, Value> {
    static DEFS: OnceLock<Map<String, Value>> = OnceLock::new();
    DEFS.get_or_init(load)
}

/// Upstream metadata of definition `name`
/// (`io.k8s.api.core.v1.ContainerPort`).
#[derive(Clone, Copy, Debug)]
pub(crate) struct DefMeta(&'static Map<String, Value>);

impl DefMeta {
    /// The definition's `description`.
    pub(crate) fn description(self) -> Option<&'static str> {
        self.0.get("d").and_then(Value::as_str)
    }

    /// The explicit `required` list (empty when upstream has none).
    pub(crate) fn required(self) -> impl Iterator<Item = &'static str> {
        self.0
            .get("r")
            .and_then(Value::as_array)
            .into_iter()
            .flatten()
            .filter_map(Value::as_str)
    }

    fn prop(self, prop: &str) -> Option<&'static Map<String, Value>> {
        self.0
            .get("p")
            .and_then(Value::as_object)
            .and_then(|p| p.get(prop))
            .and_then(Value::as_object)
    }

    /// `(description, default)` of property `prop`.
    pub(crate) fn property(self, prop: &str) -> (Option<&'static str>, Option<&'static Value>) {
        let p = self.prop(prop);
        (
            p.and_then(|p| p.get("d")).and_then(Value::as_str),
            p.and_then(|p| p.get("v")),
        )
    }

    /// Every property upstream describes, defaults or enumerates.
    #[cfg(test)]
    pub(crate) fn property_names(self) -> impl Iterator<Item = &'static str> {
        self.0
            .get("p")
            .and_then(Value::as_object)
            .into_iter()
            .flat_map(|p| p.keys().map(String::as_str))
    }

    /// Upstream's `+enum` values of property `prop`: on the property
    /// itself, on its array `items`, and on its map values
    /// (`additionalProperties`).
    pub(crate) fn enums(self, prop: &str) -> Enums {
        let p = self.prop(prop);
        let get = |k: &str| p.and_then(|p| p.get(k)).filter(|v| v.is_array());
        Enums {
            value: get("e"),
            items: get("ie"),
            map_values: get("ae"),
        }
    }
}

/// The `enum` arrays of one property ([`DefMeta::enums`]).
#[derive(Clone, Copy, Debug, Default)]
pub(crate) struct Enums {
    /// `enum` of the property's own (scalar) schema.
    pub value: Option<&'static Value>,
    /// `enum` of its `items` schema.
    pub items: Option<&'static Value>,
    /// `enum` of its `additionalProperties` schema.
    pub map_values: Option<&'static Value>,
}

/// The metadata of definition `name`, if upstream defines it.
pub(crate) fn definition(name: &str) -> Option<DefMeta> {
    definitions()
        .get(name)
        .and_then(Value::as_object)
        .map(DefMeta)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn embedded_metadata_loads() {
        let mut json = Vec::new();
        flate2::read::GzDecoder::new(BLOB)
            .read_to_end(&mut json)
            .unwrap();
        let v: Value = serde_json::from_slice(&json).unwrap();
        assert_eq!(v["kubernetes"], KUBERNETES);
        assert!(definitions().len() > 300);
        let ds = definition("io.k8s.api.apps.v1.DeploymentSpec").unwrap();
        assert_eq!(ds.required().collect::<Vec<_>>(), ["selector", "template"]);
        let (d, def) = definition("io.k8s.api.core.v1.ContainerPort")
            .unwrap()
            .property("protocol");
        assert!(d.unwrap().contains("Defaults to \"TCP\""));
        assert_eq!(def, Some(&Value::from("TCP")));
        assert!(definition("io.k8s.api.resource.v1.ResourceClaim").is_none());
        // +enum values and the full enum description of a live server.
        let ss = definition("io.k8s.api.core.v1.ServiceSpec").unwrap();
        assert_eq!(
            ss.enums("type").value,
            Some(&serde_json::json!([
                "ClusterIP",
                "ExternalName",
                "LoadBalancer",
                "NodePort"
            ]))
        );
        assert!(
            ss.property("type")
                .0
                .unwrap()
                .contains("\n\nPossible enum values:\n - `\"ClusterIP\"` means")
        );
        assert_eq!(
            ss.enums("ipFamilies").items,
            Some(&serde_json::json!(["", "IPv4", "IPv6"]))
        );
        assert!(ss.enums("clusterIP").value.is_none());
        // authentication / authorization / certificates are described.
        let tr = definition("io.k8s.api.authentication.v1.TokenReviewSpec").unwrap();
        assert_eq!(tr.required().collect::<Vec<_>>(), ["token"]);
        assert!(
            definition("io.k8s.api.certificates.v1.CertificateSigningRequest")
                .and_then(DefMeta::description)
                .is_some()
        );
    }
}
