//! `apiregistration.k8s.io/v1` `APIService` defaulting and validation
//! (upstream `kube-aggregator` `pkg/apis/apiregistration/validation` and
//! `v1/defaults.go`).

use rk_api_apiregistration::APIService;
use rk_api_meta::validation::{
    ErrorList, FieldError, FieldPath, invalid_each, is_dns1035_label, is_dns1123_subdomain,
    is_valid_port_num, validate_generic_object_meta, validate_generic_object_meta_update,
    validate_path_segment_name,
};

/// Default `spec.service.port` (`SetDefaults_ServiceReference`).
pub const DEFAULT_SERVICE_PORT: i32 = 443;

/// The `Available` condition type.
pub const AVAILABLE: &str = "Available";

/// `SetDefaults_ServiceReference`: `spec.service.port` defaults to `443`.
pub fn set_defaults(a: &mut APIService) {
    if let Some(s) = a.spec.service.as_mut() {
        if s.port.is_none() {
            s.port = Some(DEFAULT_SERVICE_PORT);
        }
    }
}

/// Upstream `NewLocalAvailableAPIServiceCondition` on create: a local
/// `APIService` (`spec.service: null`) is `Available=True` / `Local` at once.
pub fn mark_local_available(a: &mut APIService, now: rk_api_meta::Time) {
    if a.spec.service.is_some() {
        return;
    }
    a.status.conditions.retain(|c| c.type_ != AVAILABLE);
    a.status
        .conditions
        .push(rk_api_apiregistration::APIServiceCondition {
            type_: AVAILABLE.to_owned(),
            status: "True".to_owned(),
            last_transition_time: now,
            reason: "Local".to_owned(),
            message: "Local APIServices are always available".to_owned(),
        });
}

/// Main-resource update of a Service-backed `APIService` (`spec.service`
/// set): drops an `Available` condition still carrying the `Local` reason
/// (left over from when it was local, e.g. a `spec.service: null` →
/// metrics-server takeover), so observers see no availability until the
/// controller's first real discovery probe writes `Passed` /
/// `FailedDiscoveryCheck` / `ServiceNotFound` / ..., instead of a stale
/// `Available=True` / `Local` that never described the remote backend.
/// Every other condition (and a non-`Local` `Available`) is kept.
pub fn clear_stale_local_available(a: &mut APIService) {
    if a.spec.service.is_none() {
        return;
    }
    a.status
        .conditions
        .retain(|c| !(c.type_ == AVAILABLE && c.reason == "Local"));
}

/// The name an `APIService` must have: `spec.version + "." + spec.group`
/// (`v1.` for the legacy core group).
#[must_use]
pub fn required_name(group: &str, version: &str) -> String {
    let mut s = String::with_capacity(group.len() + version.len() + 1);
    s.push_str(version);
    s.push('.');
    s.push_str(group);
    s
}

/// `ValidateAPIService`.
#[must_use]
pub fn validate_api_service(a: &APIService) -> ErrorList {
    let meta = FieldPath::new("metadata");
    let mut errs =
        validate_generic_object_meta(&a.metadata, false, validate_path_segment_name, &meta);
    let required = required_name(&a.spec.group, &a.spec.version);
    if !a.metadata.name.is_empty()
        && validate_path_segment_name(&a.metadata.name, false).is_empty()
        && a.metadata.name != required
    {
        errs.push(FieldError::invalid(
            &meta.child("name"),
            a.metadata.name.as_str(),
            format!("must be `spec.version+\".\"+spec.group`: {required:?}"),
        ));
    }
    let spec = FieldPath::new("spec");
    if a.spec.group.is_empty() && a.spec.version != "v1" {
        errs.push(FieldError::required(
            &spec.child("group"),
            "only v1 may have an empty group and it better be legacy kube",
        ));
    }
    if !a.spec.group.is_empty() {
        errs.append(invalid_each(
            &spec.child("group"),
            a.spec.group.as_str(),
            is_dns1123_subdomain(&a.spec.group),
        ));
    }
    errs.append(invalid_each(
        &spec.child("version"),
        a.spec.version.as_str(),
        is_dns1035_label(&a.spec.version),
    ));
    if a.spec.group_priority_minimum <= 0 || a.spec.group_priority_minimum > 20000 {
        errs.push(FieldError::invalid(
            &spec.child("groupPriorityMinimum"),
            a.spec.group_priority_minimum,
            "must be positive and less than 20000",
        ));
    }
    if a.spec.version_priority <= 0 || a.spec.version_priority > 1000 {
        errs.push(FieldError::invalid(
            &spec.child("versionPriority"),
            a.spec.version_priority,
            "must be positive and less than 1000",
        ));
    }
    let ca_len = a.spec.ca_bundle.as_ref().map_or(0, Vec::len);
    let Some(svc) = &a.spec.service else {
        if ca_len != 0 {
            errs.push(FieldError::invalid(
                &spec.child("caBundle"),
                format!("{ca_len} bytes"),
                "local APIServices may not have a caBundle",
            ));
        }
        if a.spec.insecure_skip_tls_verify {
            errs.push(FieldError::invalid(
                &spec.child("insecureSkipTLSVerify"),
                true,
                "local APIServices may not have insecureSkipTLSVerify",
            ));
        }
        return errs;
    };
    let sp = spec.child("service");
    if a.spec.group.is_empty() {
        // The legacy core group is served by this server alone: `/api/v1`
        // is never proxied.
        errs.push(FieldError::forbidden(
            &sp,
            "the legacy core group (v1.) cannot be served by an extension API server",
        ));
    }
    if svc.namespace.is_empty() {
        errs.push(FieldError::required(&sp.child("namespace"), ""));
    }
    if svc.name.is_empty() {
        errs.push(FieldError::required(&sp.child("name"), ""));
    }
    let port = svc.port.unwrap_or(DEFAULT_SERVICE_PORT);
    let port_errs = is_valid_port_num(i64::from(port));
    if !port_errs.is_empty() {
        errs.push(FieldError::invalid(
            &sp.child("port"),
            port,
            format!("port is not valid: {}", port_errs.join(", ")),
        ));
    }
    if a.spec.insecure_skip_tls_verify && ca_len > 0 {
        errs.push(FieldError::invalid(
            &spec.child("insecureSkipTLSVerify"),
            true,
            "may not be true if caBundle is present",
        ));
    }
    errs
}

/// `ValidateAPIServiceUpdate`.
#[must_use]
pub fn validate_api_service_update(new: &APIService, old: &APIService) -> ErrorList {
    let mut errs = validate_generic_object_meta_update(
        &new.metadata,
        &old.metadata,
        &FieldPath::new("metadata"),
    );
    errs.append(validate_api_service(new));
    errs
}

/// `ValidateAPIServiceStatusUpdate`: metadata update rules plus every
/// condition carrying a type and a `True` / `False` / `Unknown` status.
#[must_use]
pub fn validate_api_service_status_update(new: &APIService, old: &APIService) -> ErrorList {
    let mut errs = validate_generic_object_meta_update(
        &new.metadata,
        &old.metadata,
        &FieldPath::new("metadata"),
    );
    let conds = FieldPath::new("status").child("conditions");
    for (i, c) in new.status.conditions.iter().enumerate() {
        let p = conds.index(i);
        if c.type_.is_empty() {
            errs.push(FieldError::required(&p.child("type"), ""));
        }
        if !matches!(c.status.as_str(), "True" | "False" | "Unknown") {
            errs.push(FieldError::not_supported(
                &p.child("status"),
                c.status.as_str(),
                &["False", "True", "Unknown"],
            ));
        }
    }
    errs
}

#[cfg(test)]
mod tests {
    use super::*;
    use rk_api_apiregistration::{APIServiceCondition, ServiceReference};

    fn svc(group: &str, version: &str) -> APIService {
        let mut a = APIService::default();
        a.metadata.name = required_name(group, version);
        a.spec.group = group.to_owned();
        a.spec.version = version.to_owned();
        a.spec.group_priority_minimum = 1000;
        a.spec.version_priority = 15;
        a
    }

    fn fields(e: &ErrorList) -> Vec<String> {
        e.iter().map(|e| e.field.clone()).collect()
    }

    #[test]
    fn local_and_remote_services_validate() {
        assert!(validate_api_service(&svc("apps", "v1")).is_empty());
        assert!(validate_api_service(&svc("", "v1")).is_empty());
        let mut a = svc("metrics.k8s.io", "v1beta1");
        a.spec.service = Some(Box::new(ServiceReference {
            namespace: "kube-system".into(),
            name: "metrics-server".into(),
            port: None,
        }));
        a.spec.ca_bundle = Some(b"pem".to_vec());
        set_defaults(&mut a);
        assert_eq!(a.spec.service.as_ref().unwrap().port, Some(443));
        assert!(validate_api_service(&a).is_empty());
        a.spec.insecure_skip_tls_verify = true;
        assert_eq!(
            fields(&validate_api_service(&a)),
            ["spec.insecureSkipTLSVerify"]
        );
    }

    #[test]
    fn rejects_bad_specs() {
        let mut a = svc("wardle.example.com", "v1alpha1");
        a.metadata.name = "wrong".into();
        a.spec.group_priority_minimum = 0;
        a.spec.version_priority = 1001;
        a.spec.ca_bundle = Some(vec![1]);
        a.spec.insecure_skip_tls_verify = true;
        assert_eq!(
            fields(&validate_api_service(&a)),
            [
                "metadata.name",
                "spec.groupPriorityMinimum",
                "spec.versionPriority",
                "spec.caBundle",
                "spec.insecureSkipTLSVerify"
            ]
        );
        let mut b = svc("", "v2");
        b.spec.version = "V2".into();
        b.metadata.name = "V2.".into();
        assert_eq!(
            fields(&validate_api_service(&b)),
            ["spec.group", "spec.version"]
        );
        let mut c = svc("x.io", "v1");
        c.spec.service = Some(Box::new(ServiceReference {
            namespace: String::new(),
            name: String::new(),
            port: Some(70000),
        }));
        assert_eq!(
            fields(&validate_api_service(&c)),
            [
                "spec.service.namespace",
                "spec.service.name",
                "spec.service.port"
            ]
        );
    }

    #[test]
    fn status_conditions_validate() {
        let mut old = svc("x.io", "v1");
        old.metadata.resource_version = "7".into();
        let mut new = old.clone();
        new.status.conditions.push(APIServiceCondition {
            type_: String::new(),
            status: "Maybe".into(),
            ..APIServiceCondition::default()
        });
        assert_eq!(
            fields(&validate_api_service_status_update(&new, &old)),
            ["status.conditions[0].type", "status.conditions[0].status"]
        );
    }

    #[test]
    fn legacy_core_group_is_never_remote_and_local_creates_are_available() {
        let mut a = svc("", "v1");
        assert!(validate_api_service(&a).is_empty());
        a.spec.service = Some(Box::new(ServiceReference {
            namespace: "ns".into(),
            name: "svc".into(),
            port: Some(443),
        }));
        assert_eq!(fields(&validate_api_service(&a)), ["spec.service"]);
        let now = rk_api_meta::Time::from_unix_seconds(7);
        mark_local_available(&mut a, now);
        assert!(a.status.conditions.is_empty(), "remote: no condition");
        let mut l = svc("x.io", "v1");
        mark_local_available(&mut l, now);
        let c = &l.status.conditions[0];
        assert_eq!(
            (c.type_.as_str(), c.status.as_str(), c.reason.as_str()),
            ("Available", "True", "Local")
        );
        assert_eq!(c.last_transition_time, now);
    }

    #[test]
    fn service_backed_update_drops_only_a_stale_local_available() {
        let now = rk_api_meta::Time::from_unix_seconds(7);
        let mut l = svc("metrics.k8s.io", "v1beta1");
        mark_local_available(&mut l, now);
        l.status.conditions.push(APIServiceCondition {
            type_: "Other".into(),
            status: "True".into(),
            reason: "Local".into(),
            ..APIServiceCondition::default()
        });
        // Still local: nothing is dropped.
        let mut kept = l.clone();
        clear_stale_local_available(&mut kept);
        assert_eq!(kept.status.conditions, l.status.conditions);
        // Taken over by a Service: the stale `Available` / `Local` goes,
        // the unrelated condition stays.
        l.spec.service = Some(Box::new(ServiceReference {
            namespace: "kube-system".into(),
            name: "metrics-server".into(),
            port: Some(443),
        }));
        clear_stale_local_available(&mut l);
        let left: Vec<_> = l
            .status
            .conditions
            .iter()
            .map(|c| c.type_.as_str())
            .collect();
        assert_eq!(left, ["Other"]);
        // A probed `Available` (any non-`Local` reason) is never dropped.
        l.status.conditions.push(APIServiceCondition {
            type_: "Available".into(),
            status: "False".into(),
            reason: "FailedDiscoveryCheck".into(),
            ..APIServiceCondition::default()
        });
        let before = l.status.conditions.clone();
        clear_stale_local_available(&mut l);
        assert_eq!(l.status.conditions, before);
    }
}
