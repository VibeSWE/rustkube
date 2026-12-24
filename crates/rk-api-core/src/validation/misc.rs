//! Validation for the smaller core kinds: ConfigMap, Secret, Namespace,
//! Node, Endpoints, Binding, ServiceAccount, plus tolerations / taints.

use std::collections::{BTreeMap, BTreeSet};
use std::net::IpAddr;

use rk_api_meta::Quantity;
use rk_api_meta::validation::{
    BadValue, ErrorList, FieldError, FieldPath, invalid_each, is_config_map_key,
    is_dns1123_subdomain, is_qualified_name, is_valid_cidr, is_valid_label_value,
    is_valid_port_num, json_quote, name_is_dns_label, name_is_dns_subdomain, validate_annotations,
    validate_dns1123_label, validate_immutable_field, validate_label_name, validate_labels,
    validate_object_meta, validate_object_meta_update, validate_qualified_name,
};

use super::resources::{
    is_huge_page, is_native_resource, validate_container_resource_name, validate_resource_name,
};
use super::{MAX_SECRET_SIZE, validate_non_special_ip, validate_protocol};
use crate::core_v1::{
    Binding, ConfigMap, EndpointAddress, EndpointPort, Endpoints, LimitRange, Namespace, Node,
    Secret, ServiceAccount, Taint, Toleration,
};
use crate::resource::is_limit_only_resource;

const TAINT_EFFECTS: [&str; 3] = ["NoSchedule", "PreferNoSchedule", "NoExecute"];
const IMMUTABLE_WHEN_SET: &str = "field is immutable when `immutable` is set";

fn metadata_path() -> FieldPath {
    FieldPath::new("metadata")
}

/// Go `%q` for the ASCII strings these values hold.
fn go_quote(s: &str) -> String {
    format!("{s:?}")
}

// ---------------------------------------------------------------------------
// Tolerations / taints.
// ---------------------------------------------------------------------------

/// `validateTaintEffect(effect, allowEmpty, path)`.
#[must_use]
pub fn validate_taint_effect(effect: &str, allow_empty: bool, path: &FieldPath) -> ErrorList {
    if effect.is_empty() && !allow_empty {
        return FieldError::required(path, "").into();
    }
    if TAINT_EFFECTS.contains(&effect) {
        ErrorList::new()
    } else {
        FieldError::not_supported(path, effect, &TAINT_EFFECTS).into()
    }
}

/// `%#v` of a `core.Toleration` (a set `tolerationSeconds` pointer has no
/// stable rendering, so the value is omitted then).
fn toleration_go_syntax(t: &Toleration) -> BadValue {
    if t.toleration_seconds.is_some() {
        return BadValue::Omitted;
    }
    BadValue::GoSyntax(format!(
        "core.Toleration{{Key:{}, Operator:{}, Value:{}, Effect:{}, TolerationSeconds:(*int64)(nil)}}",
        go_quote(&t.key),
        go_quote(&t.operator),
        go_quote(&t.value),
        go_quote(&t.effect)
    ))
}

fn validate_toleration(t: &Toleration, path: &FieldPath) -> ErrorList {
    let mut errs = ErrorList::new();
    let op_path = path.child("operator");
    if !t.key.is_empty() {
        errs.append(validate_label_name(&t.key, &path.child("key")));
    }
    if t.key.is_empty() && t.operator != "Exists" {
        errs.push(FieldError::invalid(
            &op_path,
            &t.operator,
            "operator must be Exists when `key` is empty, which means \"match all values and all keys\"",
        ));
    }
    if t.toleration_seconds.is_some() && t.effect != "NoExecute" {
        errs.push(FieldError::invalid(
            &path.child("effect"),
            &t.effect,
            "effect must be 'NoExecute' when `tolerationSeconds` is set",
        ));
    }
    match t.operator.as_str() {
        "Equal" | "" => errs.append(invalid_each(
            &op_path,
            &t.value,
            is_valid_label_value(&t.value),
        )),
        "Exists" => {
            if !t.value.is_empty() {
                errs.push(FieldError::invalid(
                    &op_path,
                    toleration_go_syntax(t),
                    "value must be empty when `operator` is 'Exists'",
                ));
            }
        }
        other => errs.push(FieldError::not_supported(
            &op_path,
            other,
            &["Equal", "Exists"],
        )),
    }
    if !t.effect.is_empty() {
        errs.append(validate_taint_effect(
            &t.effect,
            true,
            &path.child("effect"),
        ));
    }
    errs
}

/// `ValidateTolerations`.
#[must_use]
pub fn validate_tolerations(tolerations: &[Toleration], path: &FieldPath) -> ErrorList {
    let mut errs = ErrorList::new();
    for (i, t) in tolerations.iter().enumerate() {
        errs.append(validate_toleration(t, &path.index(i)));
    }
    errs
}

/// `%#v` of a `core.Taint` (value omitted when `timeAdded` is set).
fn taint_go_syntax(t: &Taint) -> BadValue {
    if t.time_added.is_some() {
        return BadValue::Omitted;
    }
    BadValue::GoSyntax(format!(
        "core.Taint{{Key:{}, Value:{}, Effect:{}, TimeAdded:(*v1.Time)(nil)}}",
        go_quote(&t.key),
        go_quote(&t.value),
        go_quote(&t.effect)
    ))
}

/// `validateNodeTaints` (reported under `metadata.taints`, like upstream).
fn validate_node_taints(taints: &[Taint], path: &FieldPath) -> ErrorList {
    let mut errs = ErrorList::new();
    let mut seen = BTreeSet::new();
    for (i, t) in taints.iter().enumerate() {
        let ip = path.index(i);
        errs.append(validate_label_name(&t.key, &ip.child("key")));
        let msgs = is_valid_label_value(&t.value);
        if !msgs.is_empty() {
            errs.push(FieldError::invalid(
                &ip.child("value"),
                &t.value,
                msgs.join(";"),
            ));
        }
        errs.append(validate_taint_effect(&t.effect, false, &ip.child("effect")));
        if !seen.insert((t.effect.as_str(), t.key.as_str())) {
            let mut dup = FieldError::duplicate(&ip, taint_go_syntax(t));
            "taints must be unique by key and effect pair".clone_into(&mut dup.detail);
            errs.push(dup);
        }
    }
    errs
}

// ---------------------------------------------------------------------------
// ConfigMap / Secret.
// ---------------------------------------------------------------------------

type Bytes = BTreeMap<String, Option<Vec<u8>>>;

fn bytes_len(v: Option<&Vec<u8>>) -> usize {
    v.map_or(0, Vec::len)
}

/// `ValidateConfigMap`: DNS-subdomain name, valid and disjoint keys in
/// `data` / `binaryData`, and at most 1 MiB of payload.
#[must_use]
pub fn validate_config_map(cm: &ConfigMap) -> ErrorList {
    let mut errs =
        validate_object_meta(&cm.metadata, true, name_is_dns_subdomain, &metadata_path());
    let (data_path, bin_path) = (FieldPath::new("data"), FieldPath::new("binaryData"));
    let empty = Bytes::new();
    let binary = cm.binary_data.as_ref().unwrap_or(&empty);
    let mut total = 0_usize;
    for (k, v) in cm.data.iter().flatten() {
        let kp = data_path.key(k);
        errs.append(invalid_each(&kp, k, is_config_map_key(k)));
        if binary.contains_key(k) {
            errs.push(FieldError::invalid(
                &kp,
                k,
                "duplicate of key present in binaryData",
            ));
        }
        total = total.saturating_add(v.len());
    }
    for (k, v) in binary {
        errs.append(invalid_each(&bin_path.key(k), k, is_config_map_key(k)));
        total = total.saturating_add(bytes_len(v.as_ref()));
    }
    if total > MAX_SECRET_SIZE {
        errs.push(FieldError::too_long(
            &FieldPath::new(""),
            max_secret_size_i64(),
        ));
    }
    errs
}

fn max_secret_size_i64() -> i64 {
    i64::try_from(MAX_SECRET_SIZE).unwrap_or(i64::MAX)
}

/// Forbidden errors for an `immutable: true` object whose flag or payload
/// changed.
fn immutable_payload_errors(
    old_immutable: Option<bool>,
    new_immutable: Option<bool>,
    changed: &[(&str, bool)],
) -> ErrorList {
    let mut errs = ErrorList::new();
    if old_immutable != Some(true) {
        return errs;
    }
    if new_immutable != Some(true) {
        errs.push(FieldError::forbidden(
            &FieldPath::new("immutable"),
            IMMUTABLE_WHEN_SET,
        ));
    }
    for (field, _) in changed.iter().filter(|(_, c)| *c) {
        errs.push(FieldError::forbidden(
            &FieldPath::new(field),
            IMMUTABLE_WHEN_SET,
        ));
    }
    errs
}

/// `ValidateConfigMapUpdate`: metadata update rules, `immutable`
/// configmaps keep their payload, then [`validate_config_map`].
#[must_use]
pub fn validate_config_map_update(new: &ConfigMap, old: &ConfigMap) -> ErrorList {
    let mut errs = validate_object_meta_update(&new.metadata, &old.metadata, &metadata_path());
    errs.append(immutable_payload_errors(
        old.immutable,
        new.immutable,
        &[
            ("data", new.data != old.data),
            ("binaryData", new.binary_data != old.binary_data),
        ],
    ));
    errs.append(validate_config_map(new));
    errs
}

/// Internal-API view of `data`: `stringData` entries are merged over `data`
/// (what v1 → internal conversion does before validation).
fn merged_secret_data(s: &Secret) -> BTreeMap<&str, &[u8]> {
    let mut out: BTreeMap<&str, &[u8]> = BTreeMap::new();
    for (k, v) in s.data.iter().flatten() {
        out.insert(k, v.as_deref().unwrap_or_default());
    }
    for (k, v) in s.string_data.iter().flatten() {
        out.insert(k, v.as_bytes());
    }
    out
}

/// Upstream's redacted bad value for docker config payloads.
const SECRET_REDACTED: &str = "<secret contents redacted>";

/// The `json.Unmarshal(data, &map[string]interface{}{})` error detail for a
/// payload that is not a JSON object (`null` decodes into a nil map and is
/// accepted, like upstream). Returns `None` when the payload is accepted.
///
/// Well-formedness uses [`rk_api_meta::is_valid_json_utf8`]; the detail
/// reproduces Go's message for empty input, a bad first byte and the
/// non-object value kinds, and is `invalid JSON` otherwise.
fn docker_config_json_error(raw: &[u8]) -> Option<String> {
    const MAP: &str = "Go value of type map[string]interface {}";
    let first = raw
        .iter()
        .copied()
        .find(|b| !matches!(b, b' ' | b'\t' | b'\n' | b'\r'));
    if !rk_api_meta::is_valid_json_utf8(raw) {
        let starts_value = |c: u8| {
            matches!(
                c,
                b'{' | b'[' | b'"' | b'-' | b'0'..=b'9' | b't' | b'f' | b'n'
            )
        };
        return Some(match first {
            None => "unexpected end of JSON input".to_owned(),
            Some(c) if !starts_value(c) && c.is_ascii_graphic() && c != b'\'' => format!(
                "invalid character '{}' looking for beginning of value",
                char::from(c)
            ),
            Some(_) => "invalid JSON".to_owned(),
        });
    }
    let kind = match first {
        Some(b'{' | b'n') | None => return None,
        Some(b'[') => "array",
        Some(b'"') => "string",
        Some(b't' | b'f') => "bool",
        Some(_) => "number",
    };
    Some(format!("json: cannot unmarshal {kind} into {MAP}"))
}

/// `.dockercfg` / `.dockerconfigjson`: the key is required and its payload
/// must decode as a JSON object; failures report the redacted value
/// `"<secret contents redacted>"`, never the payload.
fn validate_docker_config(
    data: &BTreeMap<&str, &[u8]>,
    key: &str,
    data_path: &FieldPath,
    errs: &mut ErrorList,
) {
    let Some(raw) = data.get(key) else {
        errs.push(FieldError::required(&data_path.key(key), ""));
        return;
    };
    if let Some(detail) = docker_config_json_error(raw) {
        errs.push(FieldError::invalid(
            &data_path.key(key),
            SECRET_REDACTED,
            detail,
        ));
    }
}

/// Keys each well-known secret type requires.
fn validate_secret_type(
    s: &Secret,
    data: &BTreeMap<&str, &[u8]>,
    data_path: &FieldPath,
) -> ErrorList {
    let mut errs = ErrorList::new();
    let require = |key: &str, errs: &mut ErrorList| {
        if !data.contains_key(key) {
            errs.push(FieldError::required(&data_path.key(key), ""));
        }
    };
    match s.type_.as_str() {
        "kubernetes.io/service-account-token" => {
            const KEY: &str = "kubernetes.io/service-account.name";
            let name = s.metadata.annotations.as_ref().and_then(|a| a.get(KEY));
            if name.is_none_or(String::is_empty) {
                errs.push(FieldError::required(
                    &metadata_path().child("annotations").key(KEY),
                    "",
                ));
            }
        }
        "kubernetes.io/dockercfg" => {
            validate_docker_config(data, ".dockercfg", data_path, &mut errs);
        }
        "kubernetes.io/dockerconfigjson" => {
            validate_docker_config(data, ".dockerconfigjson", data_path, &mut errs);
        }
        "kubernetes.io/basic-auth" => {
            if !data.contains_key("username") && !data.contains_key("password") {
                require("username", &mut errs);
                require("password", &mut errs);
            }
        }
        "kubernetes.io/ssh-auth" => {
            if data.get("ssh-privatekey").is_none_or(|v| v.is_empty()) {
                errs.push(FieldError::required(&data_path.key("ssh-privatekey"), ""));
            }
        }
        "kubernetes.io/tls" => {
            require("tls.crt", &mut errs);
            require("tls.key", &mut errs);
        }
        _ => {}
    }
    errs
}

/// `ValidateSecret`: DNS-subdomain name, valid keys (`stringData` merged
/// into `data`), at most 1 MiB, the keys each built-in type requires, and
/// JSON-object `.dockercfg` / `.dockerconfigjson` payloads (reported with
/// the redacted value `"<secret contents redacted>"`).
#[must_use]
pub fn validate_secret(s: &Secret) -> ErrorList {
    let mut errs = validate_object_meta(&s.metadata, true, name_is_dns_subdomain, &metadata_path());
    let data_path = FieldPath::new("data");
    let data = merged_secret_data(s);
    let mut total = 0_usize;
    for (k, v) in &data {
        errs.append(invalid_each(&data_path.key(k), *k, is_config_map_key(k)));
        total = total.saturating_add(v.len());
    }
    if total > MAX_SECRET_SIZE {
        errs.push(FieldError::too_long(&data_path, max_secret_size_i64()));
    }
    errs.append(validate_secret_type(s, &data, &data_path));
    errs
}

/// `ValidateSecretUpdate`: metadata update rules, immutable `type` (the
/// declarative rule, which reports no value), `immutable` secrets keep their data, then [`validate_secret`].
#[must_use]
pub fn validate_secret_update(new: &Secret, old: &Secret) -> ErrorList {
    let mut errs = validate_object_meta_update(&new.metadata, &old.metadata, &metadata_path());
    errs.append(validate_immutable_field(
        &new.type_,
        &old.type_,
        &FieldPath::new("type"),
        || BadValue::Null,
    ));
    let data_changed = merged_secret_data(new) != merged_secret_data(old);
    errs.append(immutable_payload_errors(
        old.immutable,
        new.immutable,
        &[("data", data_changed)],
    ));
    errs.append(validate_secret(new));
    errs
}

// ---------------------------------------------------------------------------
// Namespace.
// ---------------------------------------------------------------------------

/// `helper.IsStandardFinalizerName`.
const STANDARD_FINALIZERS: [&str; 3] = ["kubernetes", "orphan", "foregroundDeletion"];

/// `ValidateNamespace`: DNS-1123 label name, not namespaced, and every
/// `spec.finalizers` entry qualified (or a standard finalizer).
#[must_use]
pub fn validate_namespace(ns: &Namespace) -> ErrorList {
    let mut errs = validate_object_meta(&ns.metadata, false, name_is_dns_label, &metadata_path());
    let path = FieldPath::new("spec").child("finalizers");
    for f in &ns.spec.finalizers {
        errs.append(invalid_each(&path, f, is_qualified_name(f)));
        if !f.contains('/') && !STANDARD_FINALIZERS.contains(&f.as_str()) {
            errs.push(FieldError::invalid(
                &path,
                f,
                "name is neither a standard finalizer name nor is it fully qualified",
            ));
        }
    }
    errs
}

/// Strategy-level namespace update: [`validate_namespace`] then
/// `ValidateNamespaceUpdate` (metadata update rules).
#[must_use]
pub fn validate_namespace_update(new: &Namespace, old: &Namespace) -> ErrorList {
    let mut errs = validate_namespace(new);
    errs.append(validate_object_meta_update(
        &new.metadata,
        &old.metadata,
        &metadata_path(),
    ));
    errs
}

// ---------------------------------------------------------------------------
// Node.
// ---------------------------------------------------------------------------

fn cidr_is_v6(cidr: &str) -> bool {
    let ip = cidr.split_once('/').map_or(cidr, |(ip, _)| ip);
    matches!(ip.parse::<IpAddr>(), Ok(IpAddr::V6(_)))
}

fn validate_pod_cidrs(cidrs: &[String]) -> ErrorList {
    let path = FieldPath::new("spec").child("podCIDRs");
    let mut errs = ErrorList::new();
    for (i, c) in cidrs.iter().enumerate() {
        errs.append(invalid_each(&path.index(i), c, is_valid_cidr(c)));
    }
    if cidrs.len() > 1 {
        let dual = matches!(cidrs, [a, b] if cidr_is_v6(a) != cidr_is_v6(b));
        if !dual {
            errs.push(FieldError::invalid(
                &path,
                BadValue::string_list(Some(cidrs)),
                "may specify no more than one CIDR for each IP family",
            ));
        }
        let mut seen = BTreeSet::new();
        for (i, c) in cidrs.iter().enumerate() {
            if !seen.insert(c.as_str()) {
                errs.push(FieldError::duplicate(&path.index(i), c));
            }
        }
    }
    errs
}

/// `Validate_NodePodPreemptionPolicy`: at most 20 distinct label keys. An
/// unchanged list, and a key that the stored one has, are not checked again.
fn validate_pod_preemption_policy(new: &Node, old: Option<&Node>) -> ErrorList {
    const MAX_CONDITIONS: usize = 20;
    fn keys(node: &Node) -> &[String] {
        let policy = node.spec.pod_preemption_policy.as_deref();
        policy.map_or(&[], |p| p.disable_resize_preemption.as_slice())
    }
    let (new, old) = (keys(new), old.map_or(&[][..], keys));
    let mut errs = ErrorList::new();
    if new == old {
        return errs;
    }
    let path = FieldPath::new("spec")
        .child("podPreemptionPolicy")
        .child("disableResizePreemption");
    if new.len() > MAX_CONDITIONS {
        let actual = i64::try_from(new.len()).unwrap_or(i64::MAX);
        return FieldError::too_many(&path, actual, 20).into();
    }
    for (i, key) in new.iter().enumerate().filter(|(_, k)| !old.contains(k)) {
        errs.append(validate_label_name(key, &path.index(i)));
    }
    let mut seen = BTreeSet::new();
    for (i, key) in new.iter().enumerate() {
        if !seen.insert(key) {
            errs.push(FieldError::duplicate(&path.index(i), key));
        }
    }
    errs
}

/// `ValidateNode`: DNS-subdomain name, cluster-scoped, taints (reported
/// under `metadata.taints`, like upstream), `podCIDRs` and
/// `podPreemptionPolicy`.
///
/// Deviation: node status resource lists are not validated here.
#[must_use]
pub fn validate_node(node: &Node) -> ErrorList {
    let mut errs = validate_node_base(node);
    errs.append(validate_pod_preemption_policy(node, None));
    errs
}

fn validate_node_base(node: &Node) -> ErrorList {
    let mp = metadata_path();
    let mut errs = validate_object_meta(&node.metadata, false, name_is_dns_subdomain, &mp);
    if !node.spec.taints.is_empty() {
        errs.append(validate_node_taints(&node.spec.taints, &mp.child("taints")));
    }
    if !node.spec.pod_cidrs.is_empty() {
        errs.append(validate_pod_cidrs(&node.spec.pod_cidrs));
    }
    errs
}

/// Strategy-level node update: `ValidateNode` then `ValidateNodeUpdate`
/// (`podCIDRs` / `providerID` set-once, `externalID` immutable, unique
/// status addresses, taints).
#[must_use]
pub fn validate_node_update(new: &Node, old: &Node) -> ErrorList {
    const CIDR_MSG: &str = "node updates may not change podCIDR except from \"\" to valid";
    let mp = metadata_path();
    let sp = FieldPath::new("spec");
    let mut errs = validate_node_base(new);
    errs.append(validate_pod_preemption_policy(new, Some(old)));
    errs.append(validate_object_meta_update(
        &new.metadata,
        &old.metadata,
        &mp,
    ));
    let mut seen = Vec::new();
    let ap = FieldPath::new("status").child("addresses");
    for (i, a) in new.status.addresses.iter().enumerate() {
        if seen.contains(&a) {
            // `json.Marshal(core.NodeAddress)`: internal type, Go field names.
            errs.push(FieldError::duplicate(
                &ap.index(i),
                BadValue::GoSyntax(format!(
                    "{{\"Type\":{},\"Address\":{}}}",
                    json_quote(&a.type_),
                    json_quote(&a.address)
                )),
            ));
        }
        seen.push(a);
    }
    let (o, n) = (&old.spec.pod_cidrs, &new.spec.pod_cidrs);
    if !o.is_empty() && n.is_empty() {
        errs.push(FieldError::invalid(
            &sp.child("podCIDRs"),
            BadValue::Null,
            "field cannot be cleared once set",
        ));
    } else if !o.is_empty() && o != n {
        errs.push(FieldError::forbidden(&sp.child("podCIDRs"), CIDR_MSG));
    }
    if !old.spec.provider_id.is_empty() {
        let detail = if new.spec.provider_id.is_empty() {
            Some("field cannot be cleared once set")
        } else if new.spec.provider_id != old.spec.provider_id {
            Some("field cannot be modified once set")
        } else {
            None
        };
        if let Some(d) = detail {
            errs.push(FieldError::invalid(
                &sp.child("providerID"),
                BadValue::Null,
                d,
            ));
        }
    }
    if !new.spec.taints.is_empty() {
        errs.append(validate_node_taints(&new.spec.taints, &mp.child("taints")));
    }
    if new.spec.external_id != old.spec.external_id {
        errs.push(FieldError::forbidden(
            &sp.child("externalID"),
            "may not be updated",
        ));
    }
    errs
}

// ---------------------------------------------------------------------------
// Endpoints.
// ---------------------------------------------------------------------------

fn validate_endpoint_address(a: &EndpointAddress, path: &FieldPath) -> ErrorList {
    let ip_path = path.child("ip");
    // `IsValidIPForLegacyField` + `ValidateEndpointIP`
    // (pkg/apis/core/validation/validation.go `validateEndpointAddress`).
    let mut errs = rk_api_meta::validation::is_valid_ip_for_legacy_field(&ip_path, &a.ip, &[]);
    if !a.hostname.is_empty() {
        errs.append(validate_dns1123_label(&a.hostname, &path.child("hostname")));
    }
    if let Some(n) = a.node_name.as_deref() {
        errs.append(invalid_each(
            &path.child("nodeName"),
            n,
            is_dns1123_subdomain(n),
        ));
    }
    errs.append(validate_non_special_ip(&a.ip, &ip_path));
    errs
}

fn validate_endpoint_port(p: &EndpointPort, require_name: bool, path: &FieldPath) -> ErrorList {
    let mut errs = ErrorList::new();
    if require_name && p.name.is_empty() {
        errs.push(FieldError::required(&path.child("name"), ""));
    } else if !p.name.is_empty() {
        errs.append(validate_dns1123_label(&p.name, &path.child("name")));
    }
    let port = i64::from(p.port);
    errs.append(invalid_each(
        &path.child("port"),
        port,
        is_valid_port_num(port),
    ));
    errs.append(validate_protocol(&p.protocol, &path.child("protocol")));
    if let Some(ap) = p.app_protocol.as_deref() {
        errs.append(validate_qualified_name(ap, &path.child("appProtocol")));
    }
    errs
}

/// `ValidateEndpoints`: DNS-subdomain name; each subset has addresses, valid
/// non-special IPs and valid ports (named when there are several).
#[must_use]
pub fn validate_endpoints(ep: &Endpoints) -> ErrorList {
    let mut errs =
        validate_object_meta(&ep.metadata, true, name_is_dns_subdomain, &metadata_path());
    let path = FieldPath::new("subsets");
    for (i, ss) in ep.subsets.iter().enumerate() {
        let ip = path.index(i);
        if ss.addresses.is_empty() && ss.not_ready_addresses.is_empty() {
            errs.push(FieldError::required(
                &ip,
                "must specify `addresses` or `notReadyAddresses`",
            ));
        }
        for (j, a) in ss.addresses.iter().enumerate() {
            errs.append(validate_endpoint_address(
                a,
                &ip.child("addresses").index(j),
            ));
        }
        for (j, a) in ss.not_ready_addresses.iter().enumerate() {
            errs.append(validate_endpoint_address(
                a,
                &ip.child("notReadyAddresses").index(j),
            ));
        }
        let multi = ss.ports.len() > 1;
        for (j, p) in ss.ports.iter().enumerate() {
            errs.append(validate_endpoint_port(
                p,
                multi,
                &ip.child("ports").index(j),
            ));
        }
    }
    errs
}

/// Strategy-level endpoints update: metadata update rules plus
/// [`validate_endpoints`] of the new object.
#[must_use]
pub fn validate_endpoints_update(new: &Endpoints, old: &Endpoints) -> ErrorList {
    let mut errs = validate_object_meta_update(&new.metadata, &old.metadata, &metadata_path());
    errs.append(validate_endpoints(new));
    errs
}

// ---------------------------------------------------------------------------
// Binding / ServiceAccount.
// ---------------------------------------------------------------------------

/// `ValidatePodBinding`: the target is a `Node` (or kind-less) whose name
/// is a valid node name (DNS subdomain), plus the binding's own labels and
/// annotations.
#[must_use]
pub fn validate_binding(b: &Binding) -> ErrorList {
    let tp = FieldPath::new("target");
    let mut errs = ErrorList::new();
    let node_kind = b.target.kind.is_empty() || b.target.kind == "Node";
    if !node_kind {
        errs.push(FieldError::not_supported(
            &tp.child("kind"),
            &b.target.kind,
            &["Node", "<empty>"],
        ));
    }
    let np = tp.child("name");
    if b.target.name.is_empty() {
        errs.push(FieldError::required(&np, ""));
    } else if node_kind {
        errs.append(invalid_each(
            &np,
            &b.target.name,
            name_is_dns_subdomain(&b.target.name, false),
        ));
    }
    let mp = metadata_path();
    errs.append(validate_annotations(
        b.metadata.annotations.as_ref(),
        &mp.child("annotations"),
    ));
    errs.append(validate_labels(
        b.metadata.labels.as_ref(),
        &mp.child("labels"),
    ));
    errs
}

/// `ValidateServiceAccount`: namespaced, DNS-subdomain name.
#[must_use]
pub fn validate_service_account(sa: &ServiceAccount) -> ErrorList {
    validate_object_meta(&sa.metadata, true, name_is_dns_subdomain, &metadata_path())
}

/// `ValidateServiceAccountUpdate`.
#[must_use]
pub fn validate_service_account_update(new: &ServiceAccount, old: &ServiceAccount) -> ErrorList {
    let mut errs = validate_object_meta_update(&new.metadata, &old.metadata, &metadata_path());
    errs.append(validate_service_account(new));
    errs
}

// ---------------------------------------------------------------------------
// LimitRange.
// ---------------------------------------------------------------------------

/// `helper.IsStandardLimitRangeType`.
const STANDARD_LIMIT_RANGE_TYPES: [&str; 3] = ["Pod", "Container", "PersistentVolumeClaim"];

/// `resource.MaxMilliValue` (`math.MaxInt64 / 1000`).
const MAX_MILLI_VALUE: i64 = i64::MAX / 1000;

/// `validateLimitRangeTypeName`.
fn validate_limit_range_type_name(value: &str, path: &FieldPath) -> ErrorList {
    let errs = invalid_each(path, value, is_qualified_name(value));
    if !errs.is_empty() {
        return errs;
    }
    if !value.contains('/') && !STANDARD_LIMIT_RANGE_TYPES.contains(&value) {
        return FieldError::invalid(
            path,
            value,
            "must be a standard limit type or fully qualified",
        )
        .into();
    }
    errs
}

/// `validateLimitRangeResourceName`.
fn validate_limit_range_resource_name(
    limit_type: &str,
    value: &str,
    path: &FieldPath,
) -> ErrorList {
    if is_limit_only_resource(value) {
        let msg = format!(
            "{value} may only be specified in pod and container limits, not in a LimitRange"
        );
        return FieldError::forbidden(path, msg).into();
    }
    match limit_type {
        "Pod" | "Container" => validate_container_resource_name(value, path),
        _ => validate_resource_name(value, path),
    }
}

/// Validates the resource name map of one `LimitRangeItem` field and records
/// every key into `keys`.
fn collect_limit_range_keys<'a>(
    limit_type: &str,
    map: Option<&'a BTreeMap<String, Quantity>>,
    path: &FieldPath,
    keys: &mut BTreeSet<&'a str>,
    errs: &mut ErrorList,
) {
    for k in map.into_iter().flatten().map(|(k, _)| k.as_str()) {
        errs.append(validate_limit_range_resource_name(
            limit_type,
            k,
            &path.key(k),
        ));
        keys.insert(k);
    }
}

/// Enforces `maxLimitRequestRatio` >= 1 and `<= max/min` for resource `k`.
#[allow(clippy::cast_precision_loss)]
fn validate_limit_range_ratio(
    k: &str,
    ratio: &Quantity,
    min_q: Option<&Quantity>,
    max_q: Option<&Quantity>,
    one: &Quantity,
    idx_path: &FieldPath,
    errs: &mut ErrorList,
) {
    if ratio < one {
        errs.push(FieldError::invalid(
            &idx_path.child("maxLimitRequestRatio").key(k),
            ratio.as_str(),
            format!("ratio {} is less than 1", ratio.as_str()),
        ));
    }
    let (Some(mn), Some(mx)) = (min_q, max_q) else {
        return;
    };
    let (ratio_val, min_val, max_val) =
        match (ratio.as_bytes_i64(), mn.as_bytes_i64(), mx.as_bytes_i64()) {
            (Some(r), Some(min_i), Some(max_i))
                if r < MAX_MILLI_VALUE && min_i < MAX_MILLI_VALUE && max_i < MAX_MILLI_VALUE =>
            {
                (
                    ratio
                        .as_milli_i64()
                        .map_or(r as f64, |m| (m as f64) / 1000.0),
                    mn.as_milli_i64().unwrap_or(min_i) as f64,
                    mx.as_milli_i64().unwrap_or(max_i) as f64,
                )
            }
            (r, min_i, max_i) => (
                r.unwrap_or(i64::MAX) as f64,
                min_i.unwrap_or(i64::MAX) as f64,
                max_i.unwrap_or(i64::MAX) as f64,
            ),
        };
    let max_ratio_limit = max_val / min_val;
    if ratio_val > max_ratio_limit {
        errs.push(FieldError::invalid(
            &idx_path.child("maxLimitRequestRatio").key(k),
            ratio.as_str(),
            format!(
                "ratio {} is greater than max/min = {max_ratio_limit:.6}",
                ratio.as_str()
            ),
        ));
    }
}

/// Validates cross-field quantity ordering, ratio, and overcommit rules for
/// one resource key `k` of a `LimitRangeItem`.
fn validate_limit_range_resource_bounds(
    limit: &crate::core_v1::LimitRangeItem,
    is_pod: bool,
    k: &str,
    one: &Quantity,
    idx_path: &FieldPath,
    errs: &mut ErrorList,
) {
    let min_q = limit.min.as_ref().and_then(|m| m.get(k));
    let max_q = limit.max.as_ref().and_then(|m| m.get(k));
    let def_q = (!is_pod)
        .then(|| limit.default.as_ref().and_then(|m| m.get(k)))
        .flatten();
    let def_req_q = (!is_pod)
        .then(|| limit.default_request.as_ref().and_then(|m| m.get(k)))
        .flatten();

    if let (Some(mn), Some(mx)) = (min_q, max_q) {
        if mn > mx {
            errs.push(FieldError::invalid(
                &idx_path.child("min").key(k),
                mn.as_str(),
                format!(
                    "min value {} is greater than max value {}",
                    mn.as_str(),
                    mx.as_str()
                ),
            ));
        }
    }
    if let (Some(dr), Some(mn)) = (def_req_q, min_q) {
        if mn > dr {
            errs.push(FieldError::invalid(
                &idx_path.child("defaultRequest").key(k),
                dr.as_str(),
                format!(
                    "min value {} is greater than default request value {}",
                    mn.as_str(),
                    dr.as_str()
                ),
            ));
        }
    }
    if let (Some(dr), Some(mx)) = (def_req_q, max_q) {
        if dr > mx {
            errs.push(FieldError::invalid(
                &idx_path.child("defaultRequest").key(k),
                dr.as_str(),
                format!(
                    "default request value {} is greater than max value {}",
                    dr.as_str(),
                    mx.as_str()
                ),
            ));
        }
    }
    if let (Some(dr), Some(df)) = (def_req_q, def_q) {
        if dr > df {
            errs.push(FieldError::invalid(
                &idx_path.child("defaultRequest").key(k),
                dr.as_str(),
                format!(
                    "default request value {} is greater than default limit value {}",
                    dr.as_str(),
                    df.as_str()
                ),
            ));
        }
    }
    if let (Some(df), Some(mn)) = (def_q, min_q) {
        if mn > df {
            errs.push(FieldError::invalid(
                &idx_path.child("default").key(k),
                mn.as_str(),
                format!(
                    "min value {} is greater than default value {}",
                    mn.as_str(),
                    df.as_str()
                ),
            ));
        }
    }
    if let (Some(df), Some(mx)) = (def_q, max_q) {
        if df > mx {
            errs.push(FieldError::invalid(
                &idx_path.child("default").key(k),
                mx.as_str(),
                format!(
                    "default value {} is greater than max value {}",
                    df.as_str(),
                    mx.as_str()
                ),
            ));
        }
    }
    if let Some(ratio) = limit
        .max_limit_request_ratio
        .as_ref()
        .and_then(|m| m.get(k))
    {
        validate_limit_range_ratio(k, ratio, min_q, max_q, one, idx_path, errs);
    }
    let overcommit_allowed = is_native_resource(k) && !is_huge_page(k);
    if !overcommit_allowed {
        if let (Some(df), Some(dr)) = (def_q, def_req_q) {
            if df != dr {
                errs.push(FieldError::invalid(
                    &idx_path.child("defaultRequest").key(k),
                    dr.as_str(),
                    format!(
                        "default value {} must equal to defaultRequest value {} in {k}",
                        df.as_str(),
                        dr.as_str()
                    ),
                ));
            }
        }
    }
}

fn validate_limit_range_item(
    limit: &crate::core_v1::LimitRangeItem,
    idx_path: &FieldPath,
    one: &Quantity,
    errs: &mut ErrorList,
) {
    let mut keys: BTreeSet<&str> = BTreeSet::new();
    collect_limit_range_keys(
        &limit.type_,
        limit.max.as_ref(),
        &idx_path.child("max"),
        &mut keys,
        errs,
    );
    collect_limit_range_keys(
        &limit.type_,
        limit.min.as_ref(),
        &idx_path.child("min"),
        &mut keys,
        errs,
    );

    let is_pod = limit.type_ == "Pod";
    if is_pod {
        if limit.default.as_ref().is_some_and(|m| !m.is_empty()) {
            errs.push(FieldError::forbidden(
                &idx_path.child("default"),
                "may not be specified when `type` is 'Pod'",
            ));
        }
        if limit
            .default_request
            .as_ref()
            .is_some_and(|m| !m.is_empty())
        {
            errs.push(FieldError::forbidden(
                &idx_path.child("defaultRequest"),
                "may not be specified when `type` is 'Pod'",
            ));
        }
    } else {
        collect_limit_range_keys(
            &limit.type_,
            limit.default.as_ref(),
            &idx_path.child("default"),
            &mut keys,
            errs,
        );
        collect_limit_range_keys(
            &limit.type_,
            limit.default_request.as_ref(),
            &idx_path.child("defaultRequest"),
            &mut keys,
            errs,
        );
    }

    if limit.type_ == "PersistentVolumeClaim" {
        let has_min = limit
            .min
            .as_ref()
            .is_some_and(|m| m.contains_key("storage"));
        let has_max = limit
            .max
            .as_ref()
            .is_some_and(|m| m.contains_key("storage"));
        if !has_min && !has_max {
            errs.push(FieldError::required(
                &idx_path.child("limits"),
                "either minimum or maximum storage value is required, but neither was provided",
            ));
        }
    }

    collect_limit_range_keys(
        &limit.type_,
        limit.max_limit_request_ratio.as_ref(),
        &idx_path.child("maxLimitRequestRatio"),
        &mut keys,
        errs,
    );

    for k in keys {
        validate_limit_range_resource_bounds(limit, is_pod, k, one, idx_path, errs);
    }
}

/// `ValidateLimitRange`: mirrors upstream `pkg/apis/core/validation/validation.go:7948-8074`.
#[must_use]
pub fn validate_limit_range(lr: &LimitRange) -> ErrorList {
    let mut errs =
        validate_object_meta(&lr.metadata, true, name_is_dns_subdomain, &metadata_path());
    let mut limit_type_set = BTreeSet::new();
    let fld_path = FieldPath::new("spec").child("limits");
    let one = Quantity::new_milli(1000, rk_api_meta::Format::DecimalSI);

    for (i, limit) in lr.spec.limits.iter().flatten().enumerate() {
        let idx_path = fld_path.index(i);
        errs.append(validate_limit_range_type_name(
            &limit.type_,
            &idx_path.child("type"),
        ));
        if !limit_type_set.insert(limit.type_.as_str()) {
            errs.push(FieldError::duplicate(&idx_path.child("type"), &limit.type_));
        }
        validate_limit_range_item(limit, &idx_path, &one, &mut errs);
    }

    errs
}

/// Strategy-level LimitRange update: `ValidateObjectMetaUpdate` plus
/// [`validate_limit_range`].
#[must_use]
pub fn validate_limit_range_update(new: &LimitRange, old: &LimitRange) -> ErrorList {
    let mut errs = validate_object_meta_update(&new.metadata, &old.metadata, &metadata_path());
    errs.append(validate_limit_range(new));
    errs
}
