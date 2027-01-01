//! `networking.k8s.io/v1` validation: ports of
//! `k8s.io/kubernetes/pkg/apis/networking/validation/validation.go`
//! (Kubernetes v1.37.3) for `NetworkPolicy`, `Ingress`, `IngressClass`,
//! `IPAddress` and `ServiceCIDR`.
//!
//! Validation runs on **defaulted** objects (as the apiserver does after
//! `SetDefaults_*`), fixed at the Kubernetes v1.37.3 default feature-gate set:
//! * `StrictIPCIDRValidation: true` (`pkg/features/kube_features.go:2211-2214`;
//!   Beta, default `true` since v1.36) — RustKube exposes no feature-gate flag
//!   to disable strict CIDR/IP validation.
//! * `ServiceCIDRStatusFieldWiping: true` (`pkg/features/kube_features.go:2160-2163`;
//!   default `true` since v1.36) — RustKube exposes no feature-gate flag to
//!   disable ServiceCIDR status wiping on create/update.
//! * `RelaxedServiceNameValidation: true`.

use std::net::IpAddr;

use rk_api_core::TypedLocalObjectReference;
use rk_api_meta::validation::{
    BadValue, ErrorList, FieldError, FieldPath, LabelSelectorValidationOptions, cidr_contains,
    invalid_each, is_dns1123_subdomain, is_domain_prefixed_path, is_valid_cidr_for_legacy_field,
    is_valid_cidr_strict, is_valid_ip_for_legacy_field, is_valid_ip_strict,
    is_valid_path_segment_name, is_valid_port_name, is_valid_port_num,
    is_wildcard_dns1123_subdomain, name_is_dns_label, name_is_dns_subdomain, name_is_dns1035_label,
    parse_cidr_sloppy, parse_ip_sloppy, validate_immutable_field, validate_label_selector,
    validate_label_selector_with_options, validate_object_meta, validate_object_meta_update,
};

use crate::networking_v1::{
    HTTPIngressPath, HTTPIngressRuleValue, IPAddress, IPBlock, Ingress, IngressBackend,
    IngressClass, IngressClassParametersReference, IngressClassSpec, IngressLoadBalancerStatus,
    IngressRule, IngressRuleValue, IngressSpec, IngressTLS, NetworkPolicy, NetworkPolicyPeer,
    NetworkPolicyPort, NetworkPolicySpec, ParentReference, ServiceCIDR, ServiceCIDRSpec,
};

/// `annotationIngressClass` (`pkg/apis/networking/validation/validation.go:40`).
pub const ANNOTATION_INGRESS_CLASS: &str = "kubernetes.io/ingress.class";

/// `maxLenIngressClassController` (`pkg/apis/networking/validation/validation.go:41`).
pub const MAX_LEN_INGRESS_CLASS_CONTROLLER: usize = 250;

const SUPPORTED_PATH_TYPES: [&str; 3] = ["Exact", "ImplementationSpecific", "Prefix"];
const INVALID_PATH_SEQUENCES: [&str; 5] = ["//", "/./", "/../", "%2f", "%2F"];
const INVALID_PATH_SUFFIXES: [&str; 2] = ["/..", "/."];
const SUPPORTED_INGRESS_CLASS_SCOPES: [&str; 2] = ["Cluster", "Namespace"];
const SUPPORTED_NP_PROTOCOLS: [&str; 3] = ["TCP", "UDP", "SCTP"];
const SUPPORTED_POLICY_TYPES: [&str; 2] = ["Ingress", "Egress"];

// ---------------------------------------------------------------------------
// NetworkPolicy
// ---------------------------------------------------------------------------

/// `NetworkPolicyValidationOptions` (`pkg/apis/networking/validation/validation.go:59`).
#[derive(Clone, Debug, Default)]
pub struct NetworkPolicyValidationOptions<'a> {
    /// Allow invalid label values in selectors when the old object already had them.
    pub allow_invalid_label_value_in_selector: bool,
    /// Pre-existing CIDRs from the old object that remain allowed on update.
    pub allow_cidrs_even_if_invalid: Vec<&'a str>,
}

/// `ValidateNetworkPolicyPort` (`pkg/apis/networking/validation/validation.go:71`).
#[must_use]
pub fn validate_network_policy_port(port: &NetworkPolicyPort, port_path: &FieldPath) -> ErrorList {
    let mut errs = ErrorList::new();
    if let Some(proto) = port.protocol.as_deref() {
        if !SUPPORTED_NP_PROTOCOLS.contains(&proto) {
            errs.push(FieldError::not_supported(
                &port_path.child("protocol"),
                proto,
                &SUPPORTED_NP_PROTOCOLS,
            ));
        }
    }
    if let Some(p) = port.port.as_ref() {
        if !p.is_string() {
            let val = p.int_val();
            errs.append(invalid_each(
                &port_path.child("port"),
                i64::from(val),
                is_valid_port_num(i64::from(val)),
            ));
            if let Some(end_port) = port.end_port {
                let ep = port_path.child("endPort");
                if end_port < val {
                    errs.push(FieldError::invalid(
                        &ep,
                        i64::from(end_port),
                        "must be greater than or equal to `port`",
                    ));
                }
                errs.append(invalid_each(
                    &ep,
                    i64::from(end_port),
                    is_valid_port_num(i64::from(end_port)),
                ));
            }
        } else {
            if let Some(end_port) = port.end_port {
                errs.push(FieldError::invalid(
                    &port_path.child("endPort"),
                    i64::from(end_port),
                    "may not be specified when `port` is non-numeric",
                ));
            }
            let s = p.str_value();
            errs.append(invalid_each(
                &port_path.child("port"),
                s.as_ref(),
                is_valid_port_name(&s),
            ));
        }
    } else if let Some(end_port) = port.end_port {
        errs.push(FieldError::invalid(
            &port_path.child("endPort"),
            i64::from(end_port),
            "may not be specified when `port` is not specified",
        ));
    }
    errs
}

/// Go's `net.IPNet.Contains`: an IPv4-mapped IPv6 network or address counts as
/// IPv4. Strict validation rejects new mapped CIDRs, but an update may keep the
/// ones already stored in the old object.
fn ip_net_contains(network: IpAddr, prefix: u8, addr: IpAddr) -> bool {
    let canonical = network.to_canonical();
    // A masked network is only still IPv4-mapped when its prefix is >= 96.
    let prefix = if canonical.is_ipv4() && network.is_ipv6() {
        prefix.saturating_sub(96)
    } else {
        prefix
    };
    cidr_contains(canonical, prefix, addr.to_canonical())
}

/// `ValidateIPBlock` (`pkg/apis/networking/validation/validation.go:250`).
#[must_use]
pub fn validate_ip_block(
    ipb: &IPBlock,
    fld_path: &FieldPath,
    opts: &NetworkPolicyValidationOptions<'_>,
) -> ErrorList {
    let mut errs = ErrorList::new();
    if ipb.cidr.is_empty() {
        errs.push(FieldError::required(&fld_path.child("cidr"), ""));
        return errs;
    }
    errs.append(is_valid_cidr_for_legacy_field(
        &fld_path.child("cidr"),
        &ipb.cidr,
        &opts.allow_cidrs_even_if_invalid,
    ));
    let Some((_, cidr_net, cidr_mask_len)) = parse_cidr_sloppy(&ipb.cidr) else {
        return errs;
    };
    let except_base = fld_path.child("except");
    for (i, except_str) in ipb.except.iter().enumerate() {
        let except_path = except_base.index(i);
        errs.append(is_valid_cidr_for_legacy_field(
            &except_path,
            except_str,
            &opts.allow_cidrs_even_if_invalid,
        ));
        let Some((_, except_net, except_mask_len)) = parse_cidr_sloppy(except_str) else {
            continue;
        };
        // The prefix lengths are compared as written, like upstream's `Mask.Size()`.
        if !ip_net_contains(cidr_net, cidr_mask_len, except_net) || cidr_mask_len >= except_mask_len
        {
            errs.push(FieldError::invalid(
                &except_path,
                except_str.as_str(),
                "must be a strict subset of `cidr`",
            ));
        }
    }
    errs
}

/// `ValidateNetworkPolicyPeer` (`pkg/apis/networking/validation/validation.go:111`).
#[must_use]
pub fn validate_network_policy_peer(
    peer: &NetworkPolicyPeer,
    opts: &NetworkPolicyValidationOptions<'_>,
    peer_path: &FieldPath,
) -> ErrorList {
    let mut errs = ErrorList::new();
    let mut num_peers = 0_u8;
    let sel_opts = LabelSelectorValidationOptions {
        allow_invalid_label_value_in_selector: opts.allow_invalid_label_value_in_selector,
    };
    if let Some(ps) = peer.pod_selector.as_deref() {
        num_peers += 1;
        errs.append(validate_label_selector_with_options(
            Some(ps),
            sel_opts,
            &peer_path.child("podSelector"),
        ));
    }
    if let Some(ns) = peer.namespace_selector.as_deref() {
        num_peers += 1;
        errs.append(validate_label_selector_with_options(
            Some(ns),
            sel_opts,
            &peer_path.child("namespaceSelector"),
        ));
    }
    if let Some(ipb) = peer.ip_block.as_deref() {
        num_peers += 1;
        errs.append(validate_ip_block(ipb, &peer_path.child("ipBlock"), opts));
    }
    if num_peers == 0 {
        errs.push(FieldError::required(peer_path, "must specify a peer"));
    } else if num_peers > 1 && peer.ip_block.is_some() {
        errs.push(FieldError::forbidden(
            peer_path,
            "may not specify both ipBlock and another peer",
        ));
    }
    errs
}

/// `ValidateNetworkPolicySpec` (`pkg/apis/networking/validation/validation.go:141`).
#[must_use]
pub fn validate_network_policy_spec(
    spec: &NetworkPolicySpec,
    opts: &NetworkPolicyValidationOptions<'_>,
    fld_path: &FieldPath,
) -> ErrorList {
    let mut errs = validate_label_selector_with_options(
        Some(&spec.pod_selector),
        LabelSelectorValidationOptions {
            allow_invalid_label_value_in_selector: opts.allow_invalid_label_value_in_selector,
        },
        &fld_path.child("podSelector"),
    );
    let ingress_base = fld_path.child("ingress");
    for (i, ingress) in spec.ingress.iter().enumerate() {
        let ingress_path = ingress_base.index(i);
        let ports_base = ingress_path.child("ports");
        for (j, port) in ingress.ports.iter().enumerate() {
            errs.append(validate_network_policy_port(port, &ports_base.index(j)));
        }
        let from_base = ingress_path.child("from");
        for (j, from) in ingress.from.iter().enumerate() {
            errs.append(validate_network_policy_peer(
                from,
                opts,
                &from_base.index(j),
            ));
        }
    }
    let egress_base = fld_path.child("egress");
    for (i, egress) in spec.egress.iter().enumerate() {
        let egress_path = egress_base.index(i);
        let ports_base = egress_path.child("ports");
        for (j, port) in egress.ports.iter().enumerate() {
            errs.append(validate_network_policy_port(port, &ports_base.index(j)));
        }
        let to_base = egress_path.child("to");
        for (j, to) in egress.to.iter().enumerate() {
            errs.append(validate_network_policy_peer(to, opts, &to_base.index(j)));
        }
    }
    let pt_path = fld_path.child("policyTypes");
    if spec.policy_types.len() > SUPPORTED_POLICY_TYPES.len() {
        errs.push(FieldError::invalid(
            &pt_path,
            BadValue::string_list(Some(&spec.policy_types)),
            "may not specify more than two policyTypes",
        ));
        return errs;
    }
    for (i, p_type) in spec.policy_types.iter().enumerate() {
        if !SUPPORTED_POLICY_TYPES.contains(&p_type.as_str()) {
            errs.push(FieldError::not_supported(
                &pt_path.index(i),
                p_type.as_str(),
                &SUPPORTED_POLICY_TYPES,
            ));
        }
    }
    errs
}

/// `ValidateNetworkPolicy` (`pkg/apis/networking/validation/validation.go:192`).
#[must_use]
pub fn validate_network_policy(np: &NetworkPolicy) -> ErrorList {
    let opts = NetworkPolicyValidationOptions::default();
    let mut errs = validate_object_meta(
        &np.metadata,
        true,
        name_is_dns_subdomain,
        &FieldPath::new("metadata"),
    );
    errs.append(validate_network_policy_spec(
        &np.spec,
        &opts,
        &FieldPath::new("spec"),
    ));
    errs
}

/// `ValidateNetworkPolicyUpdate` (`pkg/apis/networking/validation/validation.go:215`)
/// with `ValidationOptionsForNetworking` (`validation.go:199`).
#[must_use]
pub fn validate_network_policy_update(new: &NetworkPolicy, old: &NetworkPolicy) -> ErrorList {
    let mut existing_cidrs: Vec<&str> = Vec::new();
    for ingress in &old.spec.ingress {
        for peer in &ingress.from {
            if let Some(ipb) = peer.ip_block.as_deref() {
                existing_cidrs.push(&ipb.cidr);
                existing_cidrs.extend(ipb.except.iter().map(String::as_str));
            }
        }
    }
    for egress in &old.spec.egress {
        for peer in &egress.to {
            if let Some(ipb) = peer.ip_block.as_deref() {
                existing_cidrs.push(&ipb.cidr);
                existing_cidrs.extend(ipb.except.iter().map(String::as_str));
            }
        }
    }
    let allow_invalid =
        !validate_label_selector(Some(&old.spec.pod_selector), &FieldPath::new("")).is_empty();
    let opts = NetworkPolicyValidationOptions {
        allow_invalid_label_value_in_selector: allow_invalid,
        allow_cidrs_even_if_invalid: existing_cidrs,
    };
    let mut errs =
        validate_object_meta_update(&new.metadata, &old.metadata, &FieldPath::new("metadata"));
    errs.append(validate_network_policy_spec(
        &new.spec,
        &opts,
        &FieldPath::new("spec"),
    ));
    errs
}

// ---------------------------------------------------------------------------
// Ingress
// ---------------------------------------------------------------------------

/// `IngressValidationOptions` (`pkg/apis/networking/validation/validation.go:286`).
#[derive(Clone, Copy, Debug)]
pub struct IngressValidationOptions {
    /// Allow invalid `spec.tls[*].secretName` when the old object already had one.
    pub allow_invalid_secret_name: bool,
    /// Allow invalid rule values under wildcard hosts when the old object already had one.
    pub allow_invalid_wildcard_host_rule: bool,
    /// Validate backend service names with RFC 1123 label (`RelaxedServiceNameValidation`,
    /// GA and locked true in Kubernetes v1.37).
    pub allow_relaxed_service_name_validation: bool,
}

impl Default for IngressValidationOptions {
    fn default() -> Self {
        Self {
            allow_invalid_secret_name: false,
            allow_invalid_wildcard_host_rule: false,
            allow_relaxed_service_name_validation: true,
        }
    }
}

fn validate_tls_secret_name(name: &str) -> Vec<String> {
    if name.is_empty() {
        Vec::new()
    } else {
        name_is_dns_subdomain(name, false)
    }
}

fn allow_invalid_secret_name(old: &Ingress) -> bool {
    old.spec
        .tls
        .iter()
        .any(|t| !validate_tls_secret_name(&t.secret_name).is_empty())
}

fn allow_invalid_wildcard_host_rule(old: &Ingress) -> bool {
    let strict = IngressValidationOptions {
        allow_invalid_secret_name: false,
        allow_invalid_wildcard_host_rule: false,
        allow_relaxed_service_name_validation: false,
    };
    old.spec.rules.iter().any(|r| {
        r.host.contains('*')
            && !validate_ingress_rule_value(&r.ingress_rule_value, &FieldPath::new(""), strict)
                .is_empty()
    })
}

fn validate_ingress_tls(
    tls: &[IngressTLS],
    fld_path: &FieldPath,
    opts: IngressValidationOptions,
) -> ErrorList {
    let mut errs = ErrorList::new();
    for (tls_idx, itls) in tls.iter().enumerate() {
        let tls_path = fld_path.index(tls_idx);
        let hosts_path = tls_path.child("hosts");
        for (i, host) in itls.hosts.iter().enumerate() {
            let hp = hosts_path.index(i);
            let msgs = if host.contains('*') {
                is_wildcard_dns1123_subdomain(host)
            } else {
                is_dns1123_subdomain(host)
            };
            errs.append(invalid_each(&hp, host.as_str(), msgs));
        }
        if !opts.allow_invalid_secret_name {
            errs.append(invalid_each(
                &tls_path.child("secretName"),
                itls.secret_name.as_str(),
                validate_tls_secret_name(&itls.secret_name),
            ));
        }
    }
    errs
}

fn validate_ingress_typed_local_object_reference(
    params: &TypedLocalObjectReference,
    fld_path: &FieldPath,
) -> ErrorList {
    let mut errs = ErrorList::new();
    if let Some(api_group) = params.api_group.as_deref() {
        errs.append(invalid_each(
            &fld_path.child("apiGroup"),
            api_group,
            is_dns1123_subdomain(api_group),
        ));
    }
    if params.kind.is_empty() {
        errs.push(FieldError::required(&fld_path.child("kind"), ""));
    } else {
        errs.append(invalid_each(
            &fld_path.child("kind"),
            params.kind.as_str(),
            is_valid_path_segment_name(&params.kind),
        ));
    }
    if params.name.is_empty() {
        errs.push(FieldError::required(&fld_path.child("name"), ""));
    } else {
        errs.append(invalid_each(
            &fld_path.child("name"),
            params.name.as_str(),
            is_valid_path_segment_name(&params.name),
        ));
    }
    errs
}

fn validate_ingress_backend(
    backend: &IngressBackend,
    fld_path: &FieldPath,
    opts: IngressValidationOptions,
) -> ErrorList {
    let mut errs = ErrorList::new();
    match (backend.resource.as_deref(), backend.service.as_deref()) {
        (Some(_), Some(_)) => {
            errs.push(FieldError::invalid(
                fld_path,
                "",
                "cannot set both resource and service backends",
            ));
        }
        (Some(res), None) => {
            errs.append(validate_ingress_typed_local_object_reference(
                res,
                &fld_path.child("resource"),
            ));
        }
        (None, Some(svc)) => {
            let svc_path = fld_path.child("service");
            let name_path = svc_path.child("name");
            if svc.name.is_empty() {
                errs.push(FieldError::required(&name_path, ""));
            } else {
                let msgs = if opts.allow_relaxed_service_name_validation {
                    name_is_dns_label(&svc.name, false)
                } else {
                    name_is_dns1035_label(&svc.name, false)
                };
                errs.append(invalid_each(&name_path, svc.name.as_str(), msgs));
            }
            let has_port_name = !svc.port.name.is_empty();
            let has_port_number = svc.port.number != 0;
            if has_port_name && has_port_number {
                errs.push(FieldError::invalid(
                    fld_path,
                    "",
                    "cannot set both port name & port number",
                ));
            } else if has_port_name {
                errs.append(invalid_each(
                    &svc_path.child("port").child("name"),
                    svc.port.name.as_str(),
                    is_valid_port_name(&svc.port.name),
                ));
            } else if has_port_number {
                let num = i64::from(svc.port.number);
                errs.append(invalid_each(
                    &svc_path.child("port").child("number"),
                    num,
                    is_valid_port_num(num),
                ));
            } else {
                errs.push(FieldError::required(
                    fld_path,
                    "port name or number is required",
                ));
            }
        }
        (None, None) => {
            errs.push(FieldError::invalid(
                fld_path,
                "",
                "resource or service backend is required",
            ));
        }
    }
    errs
}

fn validate_http_ingress_path(
    path: &HTTPIngressPath,
    fld_path: &FieldPath,
    opts: IngressValidationOptions,
) -> ErrorList {
    let mut errs = ErrorList::new();
    let Some(path_type) = path.path_type.as_deref() else {
        errs.push(FieldError::required(
            &fld_path.child("pathType"),
            "pathType must be specified",
        ));
        return errs;
    };
    let p_path = fld_path.child("path");
    match path_type {
        "Exact" | "Prefix" => {
            if !path.path.starts_with('/') {
                errs.push(FieldError::invalid(
                    &p_path,
                    path.path.as_str(),
                    "must be an absolute path",
                ));
            }
            if !path.path.is_empty() {
                for seq in INVALID_PATH_SEQUENCES {
                    if path.path.contains(seq) {
                        errs.push(FieldError::invalid(
                            &p_path,
                            path.path.as_str(),
                            format!("must not contain '{seq}'"),
                        ));
                    }
                }
                for suff in INVALID_PATH_SUFFIXES {
                    if path.path.ends_with(suff) {
                        errs.push(FieldError::invalid(
                            &p_path,
                            path.path.as_str(),
                            format!("cannot end with '{suff}'"),
                        ));
                    }
                }
            }
        }
        "ImplementationSpecific" => {
            if !path.path.is_empty() && !path.path.starts_with('/') {
                errs.push(FieldError::invalid(
                    &p_path,
                    path.path.as_str(),
                    "must be an absolute path",
                ));
            }
        }
        other => {
            errs.push(FieldError::not_supported(
                &fld_path.child("pathType"),
                other,
                &SUPPORTED_PATH_TYPES,
            ));
        }
    }
    errs.append(validate_ingress_backend(
        &path.backend,
        &fld_path.child("backend"),
        opts,
    ));
    errs
}

fn validate_http_ingress_rule_value(
    http: &HTTPIngressRuleValue,
    fld_path: &FieldPath,
    opts: IngressValidationOptions,
) -> ErrorList {
    let mut errs = ErrorList::new();
    let paths = http.paths.as_deref().unwrap_or(&[]);
    let paths_path = fld_path.child("paths");
    if paths.is_empty() {
        errs.push(FieldError::required(&paths_path, ""));
    }
    for (i, path) in paths.iter().enumerate() {
        errs.append(validate_http_ingress_path(path, &paths_path.index(i), opts));
    }
    errs
}

fn validate_ingress_rule_value(
    rule: &IngressRuleValue,
    fld_path: &FieldPath,
    opts: IngressValidationOptions,
) -> ErrorList {
    match rule.http.as_deref() {
        Some(http) => validate_http_ingress_rule_value(http, &fld_path.child("http"), opts),
        None => ErrorList::new(),
    }
}

fn validate_ingress_rules(
    rules: &[IngressRule],
    fld_path: &FieldPath,
    opts: IngressValidationOptions,
) -> ErrorList {
    let mut errs = ErrorList::new();
    for (i, rule) in rules.iter().enumerate() {
        let rule_path = fld_path.index(i);
        let mut wildcard_host = false;
        if !rule.host.is_empty() {
            let hp = rule_path.child("host");
            if parse_ip_sloppy(&rule.host).is_some() {
                errs.push(FieldError::invalid(
                    &hp,
                    rule.host.as_str(),
                    "must be a DNS name, not an IP address",
                ));
            }
            if rule.host.contains('*') {
                errs.append(invalid_each(
                    &hp,
                    rule.host.as_str(),
                    is_wildcard_dns1123_subdomain(&rule.host),
                ));
                wildcard_host = true;
            } else {
                errs.append(invalid_each(
                    &hp,
                    rule.host.as_str(),
                    is_dns1123_subdomain(&rule.host),
                ));
            }
        }
        if !wildcard_host || !opts.allow_invalid_wildcard_host_rule {
            errs.append(validate_ingress_rule_value(
                &rule.ingress_rule_value,
                &rule_path,
                opts,
            ));
        }
    }
    errs
}

/// `ValidateIngressSpec` (`pkg/apis/networking/validation/validation.go:362`).
#[must_use]
pub fn validate_ingress_spec(
    spec: &IngressSpec,
    fld_path: &FieldPath,
    opts: IngressValidationOptions,
) -> ErrorList {
    let mut errs = ErrorList::new();
    if spec.rules.is_empty() && spec.default_backend.is_none() {
        // `validation.go:362`: `field.Invalid(fldPath, spec.Rules, errMsg)`.
        errs.push(FieldError::invalid(
            fld_path,
            BadValue::GoSyntax("[]".to_owned()),
            "either `defaultBackend` or `rules` must be specified",
        ));
    }
    if let Some(db) = spec.default_backend.as_deref() {
        errs.append(validate_ingress_backend(
            db,
            &fld_path.child("defaultBackend"),
            opts,
        ));
    }
    if !spec.rules.is_empty() {
        errs.append(validate_ingress_rules(
            &spec.rules,
            &fld_path.child("rules"),
            opts,
        ));
    }
    if !spec.tls.is_empty() {
        errs.append(validate_ingress_tls(
            &spec.tls,
            &fld_path.child("tls"),
            opts,
        ));
    }
    if let Some(class_name) = spec.ingress_class_name.as_deref() {
        errs.append(invalid_each(
            &fld_path.child("ingressClassName"),
            class_name,
            name_is_dns_subdomain(class_name, false),
        ));
    }
    errs
}

fn validate_ingress_inner(ingress: &Ingress, opts: IngressValidationOptions) -> ErrorList {
    let mut errs = validate_object_meta(
        &ingress.metadata,
        true,
        name_is_dns_subdomain,
        &FieldPath::new("metadata"),
    );
    errs.append(validate_ingress_spec(
        &ingress.spec,
        &FieldPath::new("spec"),
        opts,
    ));
    errs
}

/// `ValidateIngressCreate` (`pkg/apis/networking/validation/validation.go:305`).
#[must_use]
pub fn validate_ingress_create(ingress: &Ingress) -> ErrorList {
    let mut errs = validate_ingress_inner(ingress, IngressValidationOptions::default());
    if let Some(ann_val) = ingress
        .metadata
        .annotations
        .as_ref()
        .and_then(|a| a.get(ANNOTATION_INGRESS_CLASS))
    {
        if let Some(class_name) = ingress.spec.ingress_class_name.as_deref() {
            if ann_val != class_name {
                errs.push(FieldError::invalid(
                    &FieldPath::new("annotations").child(ANNOTATION_INGRESS_CLASS),
                    ann_val.as_str(),
                    "must match `ingressClassName` when both are specified",
                ));
            }
        }
    }
    errs
}

/// `ValidateIngressUpdate` (`pkg/apis/networking/validation/validation.go:322`).
#[must_use]
pub fn validate_ingress_update(new: &Ingress, old: &Ingress) -> ErrorList {
    let mut errs =
        validate_object_meta_update(&new.metadata, &old.metadata, &FieldPath::new("metadata"));
    let opts = IngressValidationOptions {
        allow_invalid_secret_name: allow_invalid_secret_name(old),
        allow_invalid_wildcard_host_rule: allow_invalid_wildcard_host_rule(old),
        allow_relaxed_service_name_validation: true,
    };
    errs.append(validate_ingress_inner(new, opts));
    errs
}

/// `ValidateIngressLoadBalancerStatus` (`pkg/apis/networking/validation/validation.go:393`).
#[must_use]
pub fn validate_ingress_load_balancer_status(
    status: &IngressLoadBalancerStatus,
    old_status: Option<&IngressLoadBalancerStatus>,
    fld_path: &FieldPath,
) -> ErrorList {
    let mut errs = ErrorList::new();
    let existing_ips: Vec<&str> = old_status
        .into_iter()
        .flat_map(|s| s.ingress.iter())
        .map(|i| i.ip.as_str())
        .filter(|ip| !ip.is_empty())
        .collect();
    let ingr_base = fld_path.child("ingress");
    for (i, ingress) in status.ingress.iter().enumerate() {
        let idx_path = ingr_base.index(i);
        if !ingress.ip.is_empty() {
            errs.append(is_valid_ip_for_legacy_field(
                &idx_path.child("ip"),
                &ingress.ip,
                &existing_ips,
            ));
        }
        if !ingress.hostname.is_empty() {
            let hp = idx_path.child("hostname");
            errs.append(invalid_each(
                &hp,
                ingress.hostname.as_str(),
                is_dns1123_subdomain(&ingress.hostname),
            ));
            if parse_ip_sloppy(&ingress.hostname).is_some() {
                errs.push(FieldError::invalid(
                    &hp,
                    ingress.hostname.as_str(),
                    "must be a DNS name, not an IP address",
                ));
            }
        }
    }
    errs
}

/// `ValidateIngressStatusUpdate` (`pkg/apis/networking/validation/validation.go:386`).
#[must_use]
pub fn validate_ingress_status_update(new: &Ingress, old: &Ingress) -> ErrorList {
    let mut errs =
        validate_object_meta_update(&new.metadata, &old.metadata, &FieldPath::new("metadata"));
    errs.append(validate_ingress_load_balancer_status(
        &new.status.load_balancer,
        Some(&old.status.load_balancer),
        &FieldPath::new("status").child("loadBalancer"),
    ));
    errs
}

// ---------------------------------------------------------------------------
// IngressClass
// ---------------------------------------------------------------------------

fn validate_ingress_class_parameters_reference(
    params: Option<&IngressClassParametersReference>,
    fld_path: &FieldPath,
) -> ErrorList {
    let mut errs = ErrorList::new();
    let Some(params) = params else {
        return errs;
    };
    if let Some(api_group) = params.api_group.as_deref() {
        errs.append(invalid_each(
            &fld_path.child("apiGroup"),
            api_group,
            is_dns1123_subdomain(api_group),
        ));
    }
    if params.kind.is_empty() {
        errs.push(FieldError::required(&fld_path.child("kind"), ""));
    } else {
        errs.append(invalid_each(
            &fld_path.child("kind"),
            params.kind.as_str(),
            is_valid_path_segment_name(&params.kind),
        ));
    }
    if params.name.is_empty() {
        errs.push(FieldError::required(&fld_path.child("name"), ""));
    } else {
        errs.append(invalid_each(
            &fld_path.child("name"),
            params.name.as_str(),
            is_valid_path_segment_name(&params.name),
        ));
    }
    let Some(scope) = params.scope.as_deref() else {
        errs.push(FieldError::required(&fld_path.child("scope"), ""));
        return errs;
    };
    if !SUPPORTED_INGRESS_CLASS_SCOPES.contains(&scope) {
        errs.push(FieldError::not_supported(
            &fld_path.child("scope"),
            scope,
            &SUPPORTED_INGRESS_CLASS_SCOPES,
        ));
    } else {
        if scope == "Namespace" {
            match params.namespace.as_deref() {
                None => errs.push(FieldError::required(
                    &fld_path.child("namespace"),
                    "`parameters.scope` is set to 'Namespace'",
                )),
                Some(ns) => errs.append(invalid_each(
                    &fld_path.child("namespace"),
                    ns,
                    name_is_dns_label(ns, false),
                )),
            }
        }
        if scope == "Cluster" && params.namespace.is_some() {
            errs.push(FieldError::forbidden(
                &fld_path.child("namespace"),
                "`parameters.scope` is set to 'Cluster'",
            ));
        }
    }
    errs
}

fn validate_ingress_class_spec(spec: &IngressClassSpec, fld_path: &FieldPath) -> ErrorList {
    let mut errs = ErrorList::new();
    let ctrl_path = fld_path.child("controller");
    if spec.controller.is_empty() {
        errs.push(FieldError::required(&ctrl_path, ""));
    } else {
        if spec.controller.len() > MAX_LEN_INGRESS_CLASS_CONTROLLER {
            errs.push(FieldError::too_long(&ctrl_path, 250));
        }
        errs.append(is_domain_prefixed_path(&ctrl_path, &spec.controller));
    }
    errs.append(validate_ingress_class_parameters_reference(
        spec.parameters.as_deref(),
        &fld_path.child("parameters"),
    ));
    errs
}

/// `ValidateIngressClass` (`pkg/apis/networking/validation/validation.go:564`).
#[must_use]
pub fn validate_ingress_class(ic: &IngressClass) -> ErrorList {
    let mut errs = validate_object_meta(
        &ic.metadata,
        false,
        name_is_dns_subdomain,
        &FieldPath::new("metadata"),
    );
    errs.append(validate_ingress_class_spec(
        &ic.spec,
        &FieldPath::new("spec"),
    ));
    errs
}

/// `ValidateIngressClassUpdate` (`pkg/apis/networking/validation/validation.go:571`).
#[must_use]
pub fn validate_ingress_class_update(new: &IngressClass, old: &IngressClass) -> ErrorList {
    let mut errs =
        validate_object_meta_update(&new.metadata, &old.metadata, &FieldPath::new("metadata"));
    errs.append(validate_immutable_field(
        new.spec.controller.as_str(),
        old.spec.controller.as_str(),
        &FieldPath::new("spec").child("controller"),
        || BadValue::from(new.spec.controller.as_str()),
    ));
    errs.append(validate_ingress_class(new));
    errs
}

// ---------------------------------------------------------------------------
// IPAddress
// ---------------------------------------------------------------------------

/// `ValidateIPAddressName` (`pkg/apis/networking/validation/validation.go:767`).
#[must_use]
pub fn validate_ip_address_name(name: &str, _prefix: bool) -> Vec<String> {
    is_valid_ip_strict(&FieldPath::new(""), name)
        .into_vec()
        .into_iter()
        .map(|e| e.detail)
        .collect()
}

fn validate_ip_address_parent_reference(
    params: Option<&ParentReference>,
    fld_path: &FieldPath,
) -> ErrorList {
    let mut errs = ErrorList::new();
    let pr_path = fld_path.child("parentRef");
    let Some(params) = params else {
        errs.push(FieldError::required(&pr_path, ""));
        return errs;
    };
    if !params.group.is_empty() {
        errs.append(invalid_each(
            &pr_path.child("group"),
            params.group.as_str(),
            is_dns1123_subdomain(&params.group),
        ));
    }
    if params.resource.is_empty() {
        errs.push(FieldError::required(&pr_path.child("resource"), ""));
    } else {
        errs.append(invalid_each(
            &pr_path.child("resource"),
            params.resource.as_str(),
            is_valid_path_segment_name(&params.resource),
        ));
    }
    if params.name.is_empty() {
        errs.push(FieldError::required(&pr_path.child("name"), ""));
    } else {
        errs.append(invalid_each(
            &pr_path.child("name"),
            params.name.as_str(),
            is_valid_path_segment_name(&params.name),
        ));
    }
    if !params.namespace.is_empty() {
        errs.append(invalid_each(
            &pr_path.child("namespace"),
            params.namespace.as_str(),
            is_valid_path_segment_name(&params.namespace),
        ));
    }
    errs
}

/// `ValidateIPAddress` (`pkg/apis/networking/validation/validation.go:779`).
#[must_use]
pub fn validate_ip_address(ip_address: &IPAddress) -> ErrorList {
    let mut errs = validate_object_meta(
        &ip_address.metadata,
        false,
        validate_ip_address_name,
        &FieldPath::new("metadata"),
    );
    errs.append(validate_ip_address_parent_reference(
        ip_address.spec.parent_ref.as_deref(),
        &FieldPath::new("spec"),
    ));
    errs
}

/// `ipAddressStrategy.ValidateUpdate` (`pkg/registry/networking/ipaddress/strategy.go:88`)
/// = `ValidateIPAddress` + `ValidateIPAddressUpdate`
/// (`pkg/apis/networking/validation/validation.go:832`).
#[must_use]
pub fn validate_ip_address_update(new: &IPAddress, old: &IPAddress) -> ErrorList {
    let mut errs = validate_ip_address(new);
    errs.append(validate_object_meta_update(
        &new.metadata,
        &old.metadata,
        &FieldPath::new("metadata"),
    ));
    if new.spec.parent_ref != old.spec.parent_ref {
        // Declarative `+k8s:immutable` (`apimachinery/pkg/api/validate/immutable.go:38`,
        // `pkg/apis/networking/validation/validation.go:831`) emits `null`.
        errs.push(FieldError::immutable(
            &FieldPath::new("spec").child("parentRef"),
            BadValue::Null,
        ));
    }
    errs
}

// ---------------------------------------------------------------------------
// ServiceCIDR
// ---------------------------------------------------------------------------

fn ip_family_of_cidr(cidr: &str) -> Option<bool> {
    parse_cidr_sloppy(cidr).map(|(ip, _, _)| matches!(ip, IpAddr::V4(_)))
}

fn validate_service_cidr_spec(spec: &ServiceCIDRSpec, field_path: &FieldPath) -> ErrorList {
    let mut errs = ErrorList::new();
    if spec.cidrs.is_empty() {
        errs.push(FieldError::required(
            field_path,
            "at least one CIDR required",
        ));
        return errs;
    }
    if spec.cidrs.len() > 2 {
        // `validation.go:851`: passes `cidrConfigSpec` (`*networking.ServiceCIDRSpec`,
        // `pkg/apis/networking/types.go:669`) which `json.Marshal`s as `{"CIDRs":[...]}`.
        let cidrs_json = match BadValue::string_list(Some(&spec.cidrs)) {
            BadValue::GoSyntax(s) => s,
            _ => "[]".to_owned(),
        };
        errs.push(FieldError::invalid(
            field_path,
            BadValue::GoSyntax(format!("{{\"CIDRs\":{cidrs_json}}}")),
            "may only hold up to 2 values",
        ));
        return errs;
    }
    for (i, cidr) in spec.cidrs.iter().enumerate() {
        errs.append(is_valid_cidr_strict(&field_path.index(i), cidr));
    }
    if let [c0, c1] = spec.cidrs.as_slice() {
        if let (Some(f0), Some(f1)) = (ip_family_of_cidr(c0), ip_family_of_cidr(c1)) {
            if f0 == f1 {
                errs.push(FieldError::invalid(
                    field_path,
                    BadValue::string_list(Some(&spec.cidrs)),
                    "may specify no more than one IP for each IP family, i.e 192.168.0.0/24 and 2001:db8::/64",
                ));
            }
        }
    }
    errs
}

/// `ValidateServiceCIDR` (`pkg/apis/networking/validation/validation.go:841`).
#[must_use]
pub fn validate_service_cidr(cidr_config: &ServiceCIDR) -> ErrorList {
    let mut errs = validate_object_meta(
        &cidr_config.metadata,
        false,
        name_is_dns_subdomain,
        &FieldPath::new("metadata"),
    );
    errs.append(validate_service_cidr_spec(
        &cidr_config.spec,
        &FieldPath::new("spec").child("cidrs"),
    ));
    errs
}

/// `ValidateServiceCIDRUpdate` (`pkg/apis/networking/validation/validation.go:874`).
#[must_use]
pub fn validate_service_cidr_update(new: &ServiceCIDR, old: &ServiceCIDR) -> ErrorList {
    let mut errs =
        validate_object_meta_update(&new.metadata, &old.metadata, &FieldPath::new("metadata"));
    let cidrs_path = FieldPath::new("spec").child("cidrs");
    match (old.spec.cidrs.as_slice(), new.spec.cidrs.as_slice()) {
        (old_s, new_s) if old_s.len() == new_s.len() => {
            for (i, (o, n)) in old_s.iter().zip(new_s).enumerate() {
                if o != n {
                    errs.push(FieldError::immutable(&cidrs_path.index(i), n.as_str()));
                }
            }
        }
        ([old_0], [new_0, _]) => {
            if new_0 != old_0 {
                errs.push(FieldError::immutable(&cidrs_path.index(0), new_0.as_str()));
            }
            errs.append(validate_service_cidr_spec(&new.spec, &cidrs_path));
        }
        _ => {
            errs.push(FieldError::immutable(
                &cidrs_path,
                BadValue::string_list(Some(&new.spec.cidrs)),
            ));
        }
    }
    errs
}

/// `ValidateServiceCIDRStatusUpdate` (`pkg/apis/networking/validation/validation.go:903`).
#[must_use]
pub fn validate_service_cidr_status_update(new: &ServiceCIDR, old: &ServiceCIDR) -> ErrorList {
    validate_object_meta_update(&new.metadata, &old.metadata, &FieldPath::new("metadata"))
}
