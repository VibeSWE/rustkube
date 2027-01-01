//! `ValidateService` / `ValidateServiceUpdate`.

use std::collections::BTreeSet;
use std::net::IpAddr;

use rk_api_meta::validation::{
    BadValue, ErrorList, FieldError, FieldPath, invalid_each, is_dns1123_subdomain,
    is_valid_cidr_for_legacy_field, is_valid_ip_for_legacy_field, is_valid_port_num,
    name_is_dns_label, parse_ip_sloppy, validate_dns1123_label, validate_dns1123_subdomain,
    validate_labels, validate_object_meta, validate_object_meta_update, validate_qualified_name,
};

use super::{validate_non_special_ip, validate_port_num_or_name, validate_protocol};
use crate::core_v1::{
    LoadBalancerStatus, Service, ServicePort, ServiceSpec, SessionAffinityConfig,
};
use crate::defaults::service_externally_accessible;

/// `core.MaxClientIPServiceAffinitySeconds`.
pub const MAX_CLIENT_IP_SERVICE_AFFINITY_SECONDS: i32 = 86_400;

/// Default `--service-node-port-range` (`30000-32767`).
pub const DEFAULT_NODE_PORT_RANGE: std::ops::RangeInclusive<i32> = 30_000..=32_767;

/// Cluster configuration [`validate_service_with_options`] /
/// [`validate_service_update_with_options`] need beyond the object itself.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ServiceValidationOptions {
    /// The kube-apiserver `--service-node-port-range`: a non-zero
    /// `nodePort` outside it is rejected (upstream's node-port allocator
    /// check, done here so callers get it with the other field errors).
    pub node_port_range: std::ops::RangeInclusive<i32>,
}

impl Default for ServiceValidationOptions {
    fn default() -> Self {
        Self {
            node_port_range: DEFAULT_NODE_PORT_RANGE,
        }
    }
}

const SERVICE_TYPES: [&str; 4] = ["ClusterIP", "ExternalName", "LoadBalancer", "NodePort"];
/// `core.AnnotationLoadBalancerSourceRangesKey`.
const LB_SOURCE_RANGES_ANNOTATION: &str = "service.beta.kubernetes.io/load-balancer-source-ranges";
/// `core.DeprecatedAnnotationTopologyAwareHints`.
const TOPOLOGY_HINTS_ANNOTATION: &str = "service.kubernetes.io/topology-aware-hints";
/// `core.AnnotationTopologyMode`.
const TOPOLOGY_MODE_ANNOTATION: &str = "service.kubernetes.io/topology-mode";
const LB_ONLY: &str = "may only be used when `type` is 'LoadBalancer'";
const NOT_FOR_EXTERNAL_NAME: &str = "may not be set for ExternalName services";

fn spec_path() -> FieldPath {
    FieldPath::new("spec")
}

/// `isHeadlessService`: exactly one cluster IP, `None`.
fn is_headless(spec: &ServiceSpec) -> bool {
    matches!(spec.cluster_ips.as_slice(), [only] if only == "None")
}

fn annotation<'a>(svc: &'a Service, key: &str) -> Option<&'a str> {
    let annotations = svc.metadata.annotations.as_ref()?;
    annotations.get(key).map(String::as_str)
}

fn ip_list(v: &[String]) -> BadValue {
    BadValue::string_list(Some(v))
}

/// Go `%q` for the ASCII strings these values hold.
fn go_quote(s: &str) -> String {
    format!("{s:?}")
}

/// JSON rendering (as `field.Duplicate` prints a struct) of the
/// `core.ServicePort{Protocol, Port}` duplicate key.
fn port_key_go_syntax(protocol: &str, port: i32) -> BadValue {
    BadValue::GoSyntax(format!(
        "{{\"Name\":\"\",\"Protocol\":{},\"AppProtocol\":null,\"Port\":{port},\
         \"TargetPort\":0,\"NodePort\":0}}",
        go_quote(protocol)
    ))
}

/// `validateServicePort`.
fn validate_service_port(
    sp: &ServicePort,
    require_name: bool,
    names: &mut BTreeSet<String>,
    path: &FieldPath,
) -> ErrorList {
    let mut errs = ErrorList::new();
    let name_path = path.child("name");
    if require_name && sp.name.is_empty() {
        errs.push(FieldError::required(&name_path, ""));
    } else if !sp.name.is_empty() {
        errs.append(validate_dns1123_label(&sp.name, &name_path));
        if !names.insert(sp.name.clone()) {
            errs.push(FieldError::duplicate(&name_path, &sp.name));
        }
    }
    let port = i64::from(sp.port);
    errs.append(invalid_each(
        &path.child("port"),
        port,
        is_valid_port_num(port),
    ));
    errs.append(validate_protocol(&sp.protocol, &path.child("protocol")));
    errs.append(validate_port_num_or_name(
        &sp.target_port,
        &path.child("targetPort"),
    ));
    if let Some(ap) = sp.app_protocol.as_deref() {
        errs.append(validate_qualified_name(ap, &path.child("appProtocol")));
    }
    errs
}

/// Type-specific `ports` / `clusterIPs` / `externalName` checks.
fn validate_type_specific(spec: &ServiceSpec) -> ErrorList {
    let sp = spec_path();
    let mut errs = ErrorList::new();
    let headless = is_headless(spec);
    if spec.ports.is_empty() && !headless && spec.type_ != "ExternalName" {
        errs.push(FieldError::required(&sp.child("ports"), ""));
    }
    match spec.type_.as_str() {
        t @ ("LoadBalancer" | "NodePort") if headless => errs.push(FieldError::invalid(
            &sp.child("clusterIPs").index(0),
            "None",
            format!("may not be set to 'None' for {t} services"),
        )),
        "ExternalName" => {
            if !spec.cluster_ips.is_empty() {
                errs.push(FieldError::forbidden(
                    &sp.child("clusterIPs"),
                    NOT_FOR_EXTERNAL_NAME,
                ));
            }
            if !spec.ip_families.is_empty() {
                errs.push(FieldError::forbidden(
                    &sp.child("ipFamilies"),
                    NOT_FOR_EXTERNAL_NAME,
                ));
            }
            if spec.ip_family_policy.is_some() {
                errs.push(FieldError::forbidden(
                    &sp.child("ipFamilyPolicy"),
                    NOT_FOR_EXTERNAL_NAME,
                ));
            }
            let cname = spec
                .external_name
                .strip_suffix('.')
                .unwrap_or(&spec.external_name);
            if cname.is_empty() {
                errs.push(FieldError::required(&sp.child("externalName"), ""));
            } else {
                errs.append(validate_dns1123_subdomain(cname, &sp.child("externalName")));
            }
        }
        _ => {}
    }
    errs
}

/// `validateClientIPAffinityConfig`.
fn validate_client_ip_affinity(cfg: Option<&SessionAffinityConfig>, path: &FieldPath) -> ErrorList {
    const WHEN: &str = "when session affinity type is ClientIP";
    let Some(cfg) = cfg else {
        return FieldError::required(path, WHEN).into();
    };
    let cp = path.child("clientIP");
    let Some(client_ip) = cfg.client_ip.as_deref() else {
        return FieldError::required(&cp, WHEN).into();
    };
    let tp = cp.child("timeoutSeconds");
    match client_ip.timeout_seconds {
        None => FieldError::required(&tp, WHEN).into(),
        Some(t) if t <= 0 || t > MAX_CLIENT_IP_SERVICE_AFFINITY_SECONDS => FieldError::invalid(
            &tp,
            t,
            format!(
                "must be greater than 0 and less than {MAX_CLIENT_IP_SERVICE_AFFINITY_SECONDS}"
            ),
        )
        .into(),
        Some(_) => ErrorList::new(),
    }
}

fn validate_session_affinity(spec: &ServiceSpec) -> ErrorList {
    let sp = spec_path();
    let mut errs = ErrorList::new();
    let path = sp.child("sessionAffinity");
    let cfg_path = sp.child("sessionAffinityConfig");
    match spec.session_affinity.as_str() {
        "" => errs.push(FieldError::required(&path, "")),
        "ClientIP" => errs.append(validate_client_ip_affinity(
            spec.session_affinity_config.as_deref(),
            &cfg_path,
        )),
        "None" => {
            if spec.session_affinity_config.is_some() {
                errs.push(FieldError::forbidden(
                    &cfg_path,
                    "must not be set when session affinity is None",
                ));
            }
        }
        other => errs.push(FieldError::not_supported(
            &path,
            other,
            &["ClientIP", "None"],
        )),
    }
    errs
}

/// `clusterIP` / `clusterIPs` agreement.
fn validate_cluster_ip_sync(spec: &ServiceSpec, path: &FieldPath) -> ErrorList {
    if spec.cluster_ip.is_empty() {
        if spec.cluster_ips.is_empty() {
            return ErrorList::new();
        }
        return FieldError::invalid(
            path,
            ip_list(&spec.cluster_ips),
            "must be empty when `clusterIP` is not specified",
        )
        .into();
    }
    match spec.cluster_ips.first() {
        None => FieldError::required(path, "").into(),
        Some(first) if *first != spec.cluster_ip => FieldError::invalid(
            path,
            ip_list(&spec.cluster_ips),
            "first value must match `clusterIP`",
        )
        .into(),
        Some(_) => ErrorList::new(),
    }
}

/// `ipFamilies` / `ipFamilyPolicy` stand-alone checks.
fn validate_ip_families(spec: &ServiceSpec) -> ErrorList {
    let sp = spec_path();
    let fp = sp.child("ipFamilies");
    let mut errs = ErrorList::new();
    let mut seen = BTreeSet::new();
    for (i, f) in spec.ip_families.iter().enumerate() {
        if !matches!(f.as_str(), "IPv4" | "IPv6") {
            errs.push(FieldError::not_supported(
                &fp.index(i),
                f,
                &["IPv4", "IPv6"],
            ));
        }
        if !seen.insert(f.as_str()) {
            errs.push(FieldError::duplicate(&fp.index(i), f));
        }
    }
    if let Some(p) = spec.ip_family_policy.as_deref() {
        const POLICIES: [&str; 3] = ["PreferDualStack", "RequireDualStack", "SingleStack"];
        if !POLICIES.contains(&p) {
            errs.push(FieldError::not_supported(
                &sp.child("ipFamilyPolicy"),
                p,
                &POLICIES,
            ));
        }
    }
    errs
}

/// `clusterIPs` stand-alone checks. Returns `true` when an invalid IP was
/// found (later dual-stack checks are then skipped). Values already present
/// in `old` stay valid even if they predate the strict IP rules.
fn validate_cluster_ip_values(
    spec: &ServiceSpec,
    old: Option<&ServiceSpec>,
    path: &FieldPath,
    errs: &mut ErrorList,
) -> bool {
    let mut bad = false;
    for (i, ip) in spec.cluster_ips.iter().enumerate() {
        if i == 0 && ip == "None" {
            if spec.cluster_ips.len() > 1 {
                bad = true;
                errs.push(FieldError::invalid(
                    path,
                    ip_list(&spec.cluster_ips),
                    "'None' must be the first and only value",
                ));
            }
            continue;
        }
        if old.is_some_and(|o| o.cluster_ips.contains(ip)) {
            continue;
        }
        let ip_errs = is_valid_ip_for_legacy_field(&path.index(i), ip, &[]);
        if !ip_errs.is_empty() {
            bad = true;
            errs.append(ip_errs);
        }
    }
    if spec.cluster_ips.len() > 2 {
        bad = true;
        errs.push(FieldError::invalid(
            path,
            ip_list(&spec.cluster_ips),
            "may only hold up to 2 values",
        ));
    }
    bad
}

/// `netutils.IsIPv6String`: like Go's `net.IP`, an IPv4-mapped IPv6 address
/// counts as IPv4.
fn is_v6(ip: &str) -> bool {
    matches!(
        parse_ip_sloppy(ip).map(|a| a.to_canonical()),
        Some(IpAddr::V6(_))
    )
}

/// Upstream `pkg/apis/core/validation/validation.go:9395`
/// (`ValidateServiceClusterIPsRelatedFields`): loose pre-validation of
/// `clusterIP`, `clusterIPs`, `ipFamilies` and `ipFamilyPolicy` run by the
/// Service allocator's `initIPFamilyFields` before IP allocation.
#[must_use]
pub fn validate_service_cluster_ips_related_fields(svc: &Service) -> ErrorList {
    validate_service_cluster_ips_with_old(svc, None)
}

/// Pre-validates a Service before allocation, allowing legacy addresses already stored on update.
#[must_use]
pub fn validate_service_cluster_ips_with_old(svc: &Service, old: Option<&Service>) -> ErrorList {
    validate_cluster_ips(&svc.spec, old.map(|o| &o.spec))
}

/// `ValidateServiceClusterIPsRelatedFields`.
fn validate_cluster_ips(spec: &ServiceSpec, old: Option<&ServiceSpec>) -> ErrorList {
    if spec.type_ == "ExternalName" {
        return ErrorList::new();
    }
    let path = spec_path().child("clusterIPs");
    let mut errs = validate_cluster_ip_sync(spec, &path);
    errs.append(validate_ip_families(spec));
    if validate_cluster_ip_values(spec, old, &path, &mut errs) {
        return errs;
    }
    if let [a, b] = spec.cluster_ips.as_slice() {
        if is_v6(a) == is_v6(b) {
            errs.push(FieldError::invalid(
                &path,
                ip_list(&spec.cluster_ips),
                "may specify no more than one IP for each IP family",
            ));
        }
    }
    if !is_headless(spec) {
        for (i, (ip, fam)) in spec.cluster_ips.iter().zip(&spec.ip_families).enumerate() {
            let want = match (fam.as_str(), is_v6(ip)) {
                ("IPv4", true) => "IPv4",
                ("IPv6", false) => "IPv6",
                _ => continue,
            };
            errs.push(FieldError::invalid(
                &path.index(i),
                ip,
                format!("expected an {want} value as indicated by `ipFamilies[{i}]`"),
            ));
        }
    }
    errs
}

/// `externalIPs`: strict for new values; values already present in `old` skip
/// the format check but must still be non-special.
fn validate_external_ips(spec: &ServiceSpec, old: Option<&ServiceSpec>) -> ErrorList {
    let path = spec_path().child("externalIPs");
    let mut errs = ErrorList::new();
    for (i, ip) in spec.external_ips.iter().enumerate() {
        let ip_path = path.index(i);
        let ip_errs = if old.is_some_and(|o| o.external_ips.contains(ip)) {
            ErrorList::new()
        } else {
            is_valid_ip_for_legacy_field(&ip_path, ip, &[])
        };
        if ip_errs.is_empty() {
            errs.append(validate_non_special_ip(ip, &ip_path));
        } else {
            errs.append(ip_errs);
        }
    }
    errs
}

/// `type`, `nodePort` rules (ClusterIP forbids them; range; duplicates by
/// `(protocol, nodePort)`), and duplicate `(protocol, port)` pairs.
fn validate_type_and_ports(spec: &ServiceSpec, opts: &ServiceValidationOptions) -> ErrorList {
    let sp = spec_path();
    let pp = sp.child("ports");
    let mut errs = ErrorList::new();
    if spec.type_.is_empty() {
        errs.push(FieldError::required(&sp.child("type"), ""));
    } else if !SERVICE_TYPES.contains(&spec.type_.as_str()) {
        errs.push(FieldError::not_supported(
            &sp.child("type"),
            &spec.type_,
            &SERVICE_TYPES,
        ));
    }
    let mut node_ports = BTreeSet::new();
    let mut ports = BTreeSet::new();
    for (i, p) in spec.ports.iter().enumerate() {
        let np = pp.index(i).child("nodePort");
        if p.node_port != 0 {
            if spec.type_ == "ClusterIP" {
                errs.push(FieldError::forbidden(
                    &np,
                    "may not be used when `type` is 'ClusterIP'",
                ));
            }
            let range = &opts.node_port_range;
            if !range.contains(&p.node_port) {
                errs.push(FieldError::invalid(
                    &np,
                    p.node_port,
                    format!(
                        "provided port is not in the valid range. The range of valid ports is {}-{}",
                        range.start(),
                        range.end()
                    ),
                ));
            }
            if !node_ports.insert((p.protocol.as_str(), p.node_port)) {
                errs.push(FieldError::duplicate(&np, p.node_port));
            }
        }
        if !ports.insert((p.protocol.as_str(), p.port)) {
            errs.push(FieldError::duplicate(
                &pp.index(i),
                port_key_go_syntax(&p.protocol, p.port),
            ));
        }
    }
    errs
}

/// The topology annotations must agree when both are set.
fn validate_topology_annotations(svc: &Service) -> ErrorList {
    match (
        annotation(svc, TOPOLOGY_MODE_ANNOTATION),
        annotation(svc, TOPOLOGY_HINTS_ANNOTATION),
    ) {
        (Some(mode), Some(hints)) if mode != hints => FieldError::invalid(
            &FieldPath::new("metadata")
                .child("annotations")
                .key(TOPOLOGY_MODE_ANNOTATION),
            mode,
            format!("must match annotations[{TOPOLOGY_HINTS_ANNOTATION}] when both are specified"),
        )
        .into(),
        _ => ErrorList::new(),
    }
}

/// `loadBalancerSourceRanges` (or, when that is empty, its legacy
/// annotation) and `allocateLoadBalancerNodePorts`. Source ranges already
/// present in `old` are not re-validated.
fn validate_load_balancer_fields(svc: &Service, old: Option<&Service>) -> ErrorList {
    let spec = &svc.spec;
    let sp = spec_path();
    let is_lb = spec.type_ == "LoadBalancer";
    let mut errs = ErrorList::new();
    if !spec.load_balancer_source_ranges.is_empty() {
        // Upstream's capitalised path.
        let path = sp.child("LoadBalancerSourceRanges");
        if !is_lb {
            errs.push(FieldError::forbidden(&path, LB_ONLY));
        }
        let existing: Vec<&str> = old
            .into_iter()
            .flat_map(|o| &o.spec.load_balancer_source_ranges)
            .map(|r| r.trim())
            .collect();
        for (i, r) in spec.load_balancer_source_ranges.iter().enumerate() {
            errs.append(is_valid_cidr_for_legacy_field(
                &path.index(i),
                r.trim(),
                &existing,
            ));
        }
    } else if let Some(val) = annotation(svc, LB_SOURCE_RANGES_ANNOTATION) {
        let path = FieldPath::new("metadata")
            .child("annotations")
            .key(LB_SOURCE_RANGES_ANNOTATION);
        if !is_lb {
            errs.push(FieldError::forbidden(&path, LB_ONLY));
        }
        let unchanged = old.and_then(|o| annotation(o, LB_SOURCE_RANGES_ANNOTATION)) == Some(val);
        if !unchanged && !val.trim().is_empty() {
            for r in val.split(',') {
                errs.append(is_valid_cidr_for_legacy_field(&path, r.trim(), &[]));
            }
        }
    }
    if spec.allocate_load_balancer_node_ports.is_some() && !is_lb {
        errs.push(FieldError::forbidden(
            &sp.child("allocateLoadBalancerNodePorts"),
            LB_ONLY,
        ));
    }
    if is_lb && spec.allocate_load_balancer_node_ports.is_none() {
        // Upstream reports this on a root-level path.
        errs.push(FieldError::required(
            &FieldPath::new("allocateLoadBalancerNodePorts"),
            "",
        ));
    }
    errs
}

/// `validateLoadBalancerClassField(old, new)`.
fn validate_load_balancer_class(old: Option<&ServiceSpec>, spec: &ServiceSpec) -> ErrorList {
    let path = spec_path().child("loadBalancerClass");
    let is_lb = spec.type_ == "LoadBalancer";
    let mut errs = ErrorList::new();
    if let Some(old) = old {
        if old.type_ == "LoadBalancer"
            && is_lb
            && old.load_balancer_class != spec.load_balancer_class
        {
            errs.push(FieldError::invalid(
                &path,
                BadValue::opt_str(spec.load_balancer_class.as_deref()),
                "may not change once set",
            ));
        }
    }
    match spec.load_balancer_class.as_deref() {
        Some(_) if !is_lb => errs.push(FieldError::forbidden(&path, LB_ONLY)),
        Some(c) => errs.append(validate_qualified_name(c, &path)),
        None => {}
    }
    errs
}

/// `apiservice.NeedsHealthCheck`.
fn needs_health_check(spec: &ServiceSpec) -> bool {
    spec.type_ == "LoadBalancer" && spec.external_traffic_policy == "Local"
}

/// `validateServiceExternalTrafficFieldsUpdate`: `healthCheckNodePort` is
/// immutable while the service needs a health check before and after.
fn validate_external_traffic_update(old: &ServiceSpec, new: &ServiceSpec) -> ErrorList {
    if needs_health_check(old)
        && needs_health_check(new)
        && old.health_check_node_port != new.health_check_node_port
    {
        FieldError::forbidden(
            &spec_path().child("healthCheckNodePort"),
            "field is immutable",
        )
        .into()
    } else {
        ErrorList::new()
    }
}

/// `validateServiceExternalTrafficPolicy`.
fn validate_external_traffic_policy(svc: &Service) -> ErrorList {
    let sp = spec_path();
    let spec = &svc.spec;
    let path = sp.child("externalTrafficPolicy");
    let mut errs = ErrorList::new();
    let etp = spec.external_traffic_policy.as_str();
    if !service_externally_accessible(svc) {
        if !etp.is_empty() {
            errs.push(FieldError::invalid(
                &path,
                etp,
                "may only be set for externally-accessible services",
            ));
        }
    } else if etp.is_empty() {
        errs.push(FieldError::required(&path, ""));
    } else if !matches!(etp, "Cluster" | "Local") {
        errs.push(FieldError::not_supported(&path, etp, &["Cluster", "Local"]));
    }
    let hp = sp.child("healthCheckNodePort");
    let hc = spec.health_check_node_port;
    if !needs_health_check(spec) {
        if hc != 0 {
            errs.push(FieldError::invalid(
                &hp,
                hc,
                "may only be set when `type` is 'LoadBalancer' and `externalTrafficPolicy` is 'Local'",
            ));
        }
    } else if hc == 0 {
        errs.push(FieldError::required(&hp, ""));
    } else {
        errs.append(invalid_each(&hp, hc, is_valid_port_num(i64::from(hc))));
    }
    errs
}

/// `validateServiceInternalTrafficFieldsValue` +
/// `validateServiceTrafficDistribution`.
fn validate_internal_traffic(spec: &ServiceSpec) -> ErrorList {
    let sp = spec_path();
    let mut errs = ErrorList::new();
    let path = sp.child("internalTrafficPolicy");
    match spec.internal_traffic_policy.as_deref() {
        None if matches!(
            spec.type_.as_str(),
            "NodePort" | "LoadBalancer" | "ClusterIP"
        ) =>
        {
            errs.push(FieldError::required(&path, "must be specified"));
        }
        Some(p) if !matches!(p, "Cluster" | "Local") => {
            errs.push(FieldError::not_supported(&path, p, &["Cluster", "Local"]));
        }
        _ => {}
    }
    if let Some(td) = spec.traffic_distribution.as_deref() {
        const TD: [&str; 3] = ["PreferClose", "PreferSameZone", "PreferSameNode"];
        if !TD.contains(&td) {
            errs.push(FieldError::not_supported(
                &sp.child("trafficDistribution"),
                td,
                &TD,
            ));
        }
    }
    errs
}

/// `validateService(service, oldService)`: every spec rule shared by
/// create and update (no `ObjectMeta` checks; the callers run
/// `ValidateObjectMeta` / `ValidateObjectMetaUpdate`). Re-runs
/// `validateLoadBalancerClassField(nil, svc)` like upstream.
///
/// `old` is the stored service on update: IPs and CIDRs it already holds were
/// accepted under older rules, so they are not rejected now.
fn validate_service_spec(
    svc: &Service,
    old: Option<&Service>,
    opts: &ServiceValidationOptions,
) -> ErrorList {
    let spec = &svc.spec;
    let old_spec = old.map(|o| &o.spec);
    let mut errs = validate_topology_annotations(svc);
    errs.append(validate_type_specific(spec));
    let multi = spec.ports.len() > 1;
    let mut names = BTreeSet::new();
    let pp = spec_path().child("ports");
    for (i, p) in spec.ports.iter().enumerate() {
        errs.append(validate_service_port(p, multi, &mut names, &pp.index(i)));
    }
    if spec.selector.is_some() {
        errs.append(validate_labels(
            spec.selector.as_ref(),
            &spec_path().child("selector"),
        ));
    }
    errs.append(validate_session_affinity(spec));
    errs.append(validate_cluster_ips(spec, old_spec));
    errs.append(validate_external_ips(spec, old_spec));
    errs.append(validate_type_and_ports(spec, opts));
    errs.append(validate_load_balancer_fields(svc, old));
    errs.append(validate_load_balancer_class(None, spec));
    errs.append(validate_external_traffic_policy(svc));
    errs.append(validate_internal_traffic(spec));
    errs
}

/// `ValidateServiceCreate` with the default [`ServiceValidationOptions`]
/// (node ports in `30000-32767`).
///
/// See [`validate_service_with_options`].
#[must_use]
pub fn validate_service(svc: &Service) -> ErrorList {
    validate_service_with_options(svc, &ServiceValidationOptions::default())
}

/// `ValidateServiceCreate`: the name is a DNS-1123 **label**
/// (`RelaxedServiceNameValidation` is GA and locked on since v1.37, so
/// `1-api` / `123-abc` are valid); ports, session affinity, cluster IPs /
/// IP families, external IPs, type, node ports (inside
/// `opts.node_port_range`), load-balancer fields and traffic policies.
///
/// Expects a defaulted service whose `clusterIPs` mirror `clusterIP` (the
/// registry's `normalizeClusterIPs`).
#[must_use]
pub fn validate_service_with_options(svc: &Service, opts: &ServiceValidationOptions) -> ErrorList {
    let mut errs = validate_object_meta(
        &svc.metadata,
        true,
        name_is_dns_label,
        &FieldPath::new("metadata"),
    );
    errs.append(validate_service_spec(svc, None, opts));
    errs
}

const CLUSTER_IPS_CHANGED: &str = "may not change once set";

/// `validateUpgradeDowngradeClusterIPs`.
fn validate_cluster_ips_update(old: &ServiceSpec, new: &ServiceSpec) -> ErrorList {
    let path = spec_path().child("clusterIPs");
    let first = path.index(0);
    let mut errs = ErrorList::new();
    let ips = || ip_list(&new.cluster_ips);
    let (o, n) = (&old.cluster_ips, &new.cluster_ips);
    let primary_changed = matches!((o.first(), n.first()), (Some(a), Some(b)) if a != b);
    match o.len().cmp(&n.len()) {
        std::cmp::Ordering::Equal => {
            for (i, (a, b)) in o.iter().zip(n).enumerate() {
                if a != b {
                    errs.push(FieldError::invalid(
                        &path.index(i),
                        ips(),
                        CLUSTER_IPS_CHANGED,
                    ));
                }
            }
        }
        std::cmp::Ordering::Greater => {
            if n.is_empty() {
                errs.push(FieldError::invalid(
                    &first,
                    ips(),
                    "primary clusterIP can not be unset",
                ));
            }
            if primary_changed {
                errs.push(FieldError::invalid(&first, ips(), CLUSTER_IPS_CHANGED));
            }
            if n.len() == 1 && new.ip_family_policy.as_deref() != Some("SingleStack") {
                errs.push(FieldError::invalid(
                    &spec_path().child("ipFamilyPolicy"),
                    BadValue::opt_str(new.ip_family_policy.as_deref()),
                    "must be set to 'SingleStack' when releasing the secondary clusterIP",
                ));
            }
        }
        std::cmp::Ordering::Less => {
            if primary_changed {
                errs.push(FieldError::invalid(&first, ips(), CLUSTER_IPS_CHANGED));
            }
        }
    }
    errs
}

/// `validateUpgradeDowngradeIPFamilies` (including upstream's reuse of
/// `clusterIPs` as the bad value / path in some branches).
fn validate_ip_families_update(old: &ServiceSpec, new: &ServiceSpec) -> ErrorList {
    let first = spec_path().child("ipFamilies").index(0);
    let mut errs = ErrorList::new();
    let (o, n) = (&old.ip_families, &new.ip_families);
    let primary_changed = matches!((o.first(), n.first()), (Some(a), Some(b)) if a != b);
    match o.len().cmp(&n.len()) {
        std::cmp::Ordering::Equal => {
            for _ in o.iter().zip(n).filter(|(a, b)| a != b) {
                errs.push(FieldError::invalid(&first, ip_list(n), CLUSTER_IPS_CHANGED));
            }
        }
        std::cmp::Ordering::Greater => {
            if new.cluster_ips.is_empty() {
                errs.push(FieldError::invalid(
                    &first,
                    ip_list(n),
                    "primary ipFamily can not be unset",
                ));
            }
            if primary_changed {
                errs.push(FieldError::invalid(
                    &first,
                    ip_list(&new.cluster_ips),
                    CLUSTER_IPS_CHANGED,
                ));
            }
            if n.len() == 1 && new.ip_family_policy.as_deref() != Some("SingleStack") {
                errs.push(FieldError::invalid(
                    &spec_path().child("ipFamilyPolicy"),
                    BadValue::opt_str(new.ip_family_policy.as_deref()),
                    "must be set to 'SingleStack' when releasing the secondary ipFamily",
                ));
            }
        }
        std::cmp::Ordering::Less => {
            if primary_changed {
                errs.push(FieldError::invalid(
                    &first,
                    ip_list(&new.cluster_ips),
                    CLUSTER_IPS_CHANGED,
                ));
            }
        }
    }
    errs
}

/// `ValidateServiceUpdate` with the default [`ServiceValidationOptions`].
///
/// See [`validate_service_update_with_options`].
#[must_use]
pub fn validate_service_update(new: &Service, old: &Service) -> ErrorList {
    validate_service_update_with_options(new, old, &ServiceValidationOptions::default())
}

/// `ValidateServiceUpdate`: `ValidateObjectMetaUpdate` (create-time name
/// rules are **not** re-run, so a service created under older name rules
/// stays updatable); cluster IPs and IP families may only gain / release a
/// secondary entry (never change the primary) unless the service is or was
/// `ExternalName`; `loadBalancerClass` is immutable on load balancers;
/// `healthCheckNodePort` is immutable while `type: LoadBalancer` with
/// `externalTrafficPolicy: Local` holds before and after; then the shared
/// spec validation of `new`.
#[must_use]
pub fn validate_service_update_with_options(
    new: &Service,
    old: &Service,
    opts: &ServiceValidationOptions,
) -> ErrorList {
    let mut errs =
        validate_object_meta_update(&new.metadata, &old.metadata, &FieldPath::new("metadata"));
    let (ns, os) = (&new.spec, &old.spec);
    let external_name = ns.type_ == "ExternalName" || os.type_ == "ExternalName";
    let (nh, oh) = (is_headless(ns), is_headless(os));
    if !(external_name || (nh && oh)) {
        errs.append(validate_cluster_ips_update(os, ns));
    }
    if !external_name && !nh && !oh {
        errs.append(validate_ip_families_update(os, ns));
    }
    errs.append(validate_load_balancer_class(Some(os), ns));
    errs.append(validate_external_traffic_update(os, ns));
    errs.append(validate_service_spec(new, Some(old), opts));
    errs
}

/// `supportedLoadBalancerIPMode` (sorted, matching upstream `sets.List`).
const SUPPORTED_LOAD_BALANCER_IP_MODES: [&str; 2] = ["Proxy", "VIP"];

/// `ValidateLoadBalancerStatus` (`pkg/apis/core/validation/validation.go:9084`).
#[must_use]
pub fn validate_load_balancer_status(
    status: &LoadBalancerStatus,
    old_status: Option<&LoadBalancerStatus>,
    path: &FieldPath,
    spec: &ServiceSpec,
) -> ErrorList {
    let mut errs = ErrorList::new();
    let ingr_path = path.child("ingress");
    if spec.type_ != "LoadBalancer" && !status.ingress.is_empty() {
        errs.push(FieldError::forbidden(
            &ingr_path,
            "may only be used when `spec.type` is 'LoadBalancer'",
        ));
        return errs;
    }
    let existing_ips: Vec<&str> = old_status
        .into_iter()
        .flat_map(|s| s.ingress.iter())
        .map(|i| i.ip.as_str())
        .filter(|ip| !ip.is_empty())
        .collect();
    for (i, ingress) in status.ingress.iter().enumerate() {
        let idx_path = ingr_path.index(i);
        if !ingress.ip.is_empty() {
            errs.append(is_valid_ip_for_legacy_field(
                &idx_path.child("ip"),
                &ingress.ip,
                &existing_ips,
            ));
        }
        match (ingress.ip_mode.as_deref(), ingress.ip.is_empty()) {
            (None, false) => errs.push(FieldError::required(
                &idx_path.child("ipMode"),
                "must be specified when `ip` is set",
            )),
            (Some(_), true) => errs.push(FieldError::forbidden(
                &idx_path.child("ipMode"),
                "may not be specified when `ip` is not set",
            )),
            (Some(mode), false) if !SUPPORTED_LOAD_BALANCER_IP_MODES.contains(&mode) => {
                errs.push(FieldError::not_supported(
                    &idx_path.child("ipMode"),
                    mode,
                    &SUPPORTED_LOAD_BALANCER_IP_MODES,
                ));
            }
            _ => {}
        }
        if !ingress.hostname.is_empty() {
            let hp = idx_path.child("hostname");
            errs.append(invalid_each(
                &hp,
                &ingress.hostname,
                is_dns1123_subdomain(&ingress.hostname),
            ));
            if parse_ip_sloppy(&ingress.hostname).is_some() {
                errs.push(FieldError::invalid(
                    &hp,
                    &ingress.hostname,
                    "must be a DNS name, not an IP address",
                ));
            }
        }
    }
    errs
}

/// `ValidateServiceStatusUpdate` (`pkg/apis/core/validation/validation.go:7393`).
#[must_use]
pub fn validate_service_status_update(new: &Service, old: &Service) -> ErrorList {
    let mut errs =
        validate_object_meta_update(&new.metadata, &old.metadata, &FieldPath::new("metadata"));
    errs.append(validate_load_balancer_status(
        &new.status.load_balancer,
        Some(&old.status.load_balancer),
        &FieldPath::new("status").child("loadBalancer"),
        &new.spec,
    ));
    errs
}
