//! KEP-3352 v2 roots. Normalize only fields consumed by the mirror into
//! APIResourceList shape so both wire formats share the legacy filters.

use rk_wire::protobuf::{WireVal, next_field, parse_unknown};
use serde_json::{Value, json};

use super::fetch::Plan;

const KIND: &str = "APIGroupDiscoveryList";
const VERSION: &str = "apidiscovery.k8s.io/v2";

pub(super) fn json_root(root: &Value, core: bool) -> Option<Plan> {
    if root.get("kind")? != KIND || root.get("apiVersion")? != VERSION {
        return None;
    }
    let mut plan = Plan::default();
    for item in root.get("items")?.as_array()? {
        let name = item
            .pointer("/metadata/name")
            .and_then(Value::as_str)
            .unwrap_or_default();
        if core != name.is_empty() {
            return None;
        }
        plan.note_group(name);
        for gv in item.get("versions")?.as_array()? {
            let version = gv.get("version")?.as_str()?.to_owned();
            if version.is_empty() {
                return None;
            }
            // Only an explicit "Current" entry is authoritative; stale or
            // omitted freshness hints trigger a direct version fetch.
            let doc = if gv.get("freshness").and_then(Value::as_str) == Some("Current") {
                Some(resource_list(gv)?)
            } else {
                None
            };
            plan.versions.push((name.to_owned(), version, doc));
        }
    }
    Some(plan)
}

fn resource_list(gv: &Value) -> Option<Value> {
    let mut resources = Vec::new();
    if let Some(entries) = gv.get("resources").filter(|v| !v.is_null()) {
        for entry in entries.as_array()? {
            let name = entry.get("resource")?.as_str()?;
            let namespaced = match entry.get("scope")?.as_str()? {
                "Namespaced" => true,
                "Cluster" => false,
                _ => return None,
            };
            resources.push(json!({
                "name": name,
                "kind": entry.pointer("/responseKind/kind"),
                "namespaced": namespaced,
                "verbs": entry.get("verbs"),
            }));
            if let Some(subs) = entry.get("subresources").filter(|v| !v.is_null()) {
                for sub in subs.as_array()? {
                    let child = sub.get("subresource")?.as_str()?;
                    resources.push(json!({
                        "name": format!("{name}/{child}"),
                        "verbs": sub.get("verbs"),
                    }));
                }
            }
        }
    }
    Some(document(resources))
}

fn document(resources: Vec<Value>) -> Value {
    let mut doc = serde_json::Map::new();
    doc.insert("resources".to_owned(), Value::Array(resources));
    Value::Object(doc)
}

/// Visit length-delimited fields, ignoring extension fields of other types.
fn fields(bytes: &[u8], mut visit: impl FnMut(u32, &[u8]) -> Option<()>) -> Option<()> {
    let mut pos = 0;
    while pos < bytes.len() {
        if let (tag, WireVal::Bytes(value)) = next_field(bytes, &mut pos).ok()? {
            visit(tag, value)?;
        }
    }
    Some(())
}

fn text(bytes: &[u8]) -> Option<String> {
    Some(std::str::from_utf8(bytes).ok()?.to_owned())
}

fn string_field(bytes: &[u8], wanted: u32) -> Option<String> {
    let mut out = String::new();
    fields(bytes, |tag, b| {
        if tag == wanted {
            out = text(b)?;
        }
        Some(())
    })?;
    Some(out)
}

fn protobuf_subresource(parent: &str, bytes: &[u8]) -> Option<Value> {
    let mut name = String::new();
    let mut verbs = Vec::new();
    fields(bytes, |tag, b| {
        match tag {
            1 => name = text(b)?,
            4 => verbs.push(text(b)?),
            _ => {}
        }
        Some(())
    })?;
    Some(json!({"name":format!("{parent}/{name}"),"verbs":verbs}))
}

fn protobuf_resource(bytes: &[u8], resources: &mut Vec<Value>) -> Option<()> {
    let name = string_field(bytes, 1)?;
    let mut kind = String::new();
    let mut namespaced = None;
    let mut verbs = Vec::new();
    fields(bytes, |tag, b| {
        match tag {
            2 => kind = string_field(b, 3)?,
            3 => {
                namespaced = match b {
                    b"Namespaced" => Some(true),
                    b"Cluster" => Some(false),
                    _ => return None,
                };
            }
            5 => verbs.push(text(b)?),
            8 => resources.push(protobuf_subresource(&name, b)?),
            _ => {}
        }
        Some(())
    })?;
    let namespaced = namespaced?;
    resources.push(json!({"name":name,"kind":kind,"namespaced":namespaced,"verbs":verbs}));
    Some(())
}

fn protobuf_version(bytes: &[u8], group: &str, plan: &mut Plan) -> Option<()> {
    let mut version = String::new();
    let mut resources = Vec::new();
    let mut current = false;
    fields(bytes, |tag, b| {
        match tag {
            1 => version = text(b)?,
            2 => protobuf_resource(b, &mut resources)?,
            3 => current = b == b"Current",
            _ => {}
        }
        Some(())
    })?;
    if version.is_empty() {
        return None;
    }
    plan.versions.push((
        group.to_owned(),
        version,
        current.then(|| document(resources)),
    ));
    Some(())
}

pub(super) fn protobuf_root(bytes: &[u8], core: bool) -> Option<Plan> {
    let envelope = parse_unknown(bytes).ok()?;
    if envelope.api_version != VERSION
        || envelope.kind != KIND
        || !envelope.content_encoding.is_empty()
    {
        return None;
    }
    let mut plan = Plan::default();
    fields(envelope.raw, |tag, group| {
        if tag == 2 {
            // Metadata may follow the repeated versions on the wire.
            let mut name = String::new();
            fields(group, |field, b| {
                if field == 1 {
                    name = string_field(b, 1)?;
                }
                Some(())
            })?;
            if core != name.is_empty() {
                return None;
            }
            plan.note_group(&name);
            fields(group, |field, b| {
                if field == 2 {
                    protobuf_version(b, &name, &mut plan)?;
                }
                Some(())
            })?;
        }
        Some(())
    })?;
    Some(plan)
}
