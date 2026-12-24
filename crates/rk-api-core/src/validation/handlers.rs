//! Probe and lifecycle handlers: `validateHandler`, `validateProbe`,
//! `validateLifecycle` and `validateStopSignal`
//! (`pkg/apis/core/validation/validation.go`, Kubernetes v1.38.0).

use rk_api_meta::validation::{
    ErrorList, FieldError, FieldPath, invalid_each, is_http_header_name, is_valid_port_num,
    validate_nonnegative_field,
};

use super::validate_port_num_or_name;
use crate::core_v1::{
    Container, ExecAction, GRPCAction, HTTPGetAction, LifecycleHandler, PodOS, Probe, ProbeHandler,
    SleepAction, TCPSocketAction,
};

/// `supportedHTTPSchemes` (sorted, as `sets.List` prints it).
const HTTP_SCHEMES: [&str; 2] = ["HTTP", "HTTPS"];
/// `core.HTTPProtocolHTTP2`: cleartext HTTP/2 (h2c).
const HTTP_PROTOCOL_HTTP2: &str = "HTTP2";
/// `supportedHTTPProtocols` (sorted).
const HTTP_PROTOCOLS: [&str; 2] = ["HTTP1", HTTP_PROTOCOL_HTTP2];
/// `supportedGRPCProbeModes` (sorted).
const GRPC_PROBE_MODES: [&str; 2] = ["Plaintext", "TLS"];

/// `supportedStopSignalsLinux` (sorted).
const STOP_SIGNALS_LINUX: [&str; 65] = [
    "SIGABRT",
    "SIGALRM",
    "SIGBUS",
    "SIGCHLD",
    "SIGCLD",
    "SIGCONT",
    "SIGFPE",
    "SIGHUP",
    "SIGILL",
    "SIGINT",
    "SIGIO",
    "SIGIOT",
    "SIGKILL",
    "SIGPIPE",
    "SIGPOLL",
    "SIGPROF",
    "SIGPWR",
    "SIGQUIT",
    "SIGRTMAX",
    "SIGRTMAX-1",
    "SIGRTMAX-10",
    "SIGRTMAX-11",
    "SIGRTMAX-12",
    "SIGRTMAX-13",
    "SIGRTMAX-14",
    "SIGRTMAX-2",
    "SIGRTMAX-3",
    "SIGRTMAX-4",
    "SIGRTMAX-5",
    "SIGRTMAX-6",
    "SIGRTMAX-7",
    "SIGRTMAX-8",
    "SIGRTMAX-9",
    "SIGRTMIN",
    "SIGRTMIN+1",
    "SIGRTMIN+10",
    "SIGRTMIN+11",
    "SIGRTMIN+12",
    "SIGRTMIN+13",
    "SIGRTMIN+14",
    "SIGRTMIN+15",
    "SIGRTMIN+2",
    "SIGRTMIN+3",
    "SIGRTMIN+4",
    "SIGRTMIN+5",
    "SIGRTMIN+6",
    "SIGRTMIN+7",
    "SIGRTMIN+8",
    "SIGRTMIN+9",
    "SIGSEGV",
    "SIGSTKFLT",
    "SIGSTOP",
    "SIGSYS",
    "SIGTERM",
    "SIGTRAP",
    "SIGTSTP",
    "SIGTTIN",
    "SIGTTOU",
    "SIGURG",
    "SIGUSR1",
    "SIGUSR2",
    "SIGVTALRM",
    "SIGWINCH",
    "SIGXCPU",
    "SIGXFSZ",
];
/// `supportedStopSignalsWindows` (sorted).
const STOP_SIGNALS_WINDOWS: [&str; 2] = ["SIGKILL", "SIGTERM"];

/// `commonHandler`: the union of the probe and the lifecycle handler types.
#[derive(Clone, Copy, Default)]
struct Handler<'a> {
    exec: Option<&'a ExecAction>,
    http_get: Option<&'a HTTPGetAction>,
    tcp_socket: Option<&'a TCPSocketAction>,
    grpc: Option<&'a GRPCAction>,
    sleep: Option<&'a SleepAction>,
}

impl<'a> From<&'a ProbeHandler> for Handler<'a> {
    fn from(h: &'a ProbeHandler) -> Self {
        Self {
            exec: h.exec.as_deref(),
            http_get: h.http_get.as_deref(),
            tcp_socket: h.tcp_socket.as_deref(),
            grpc: h.grpc.as_deref(),
            sleep: None,
        }
    }
}

impl<'a> From<&'a LifecycleHandler> for Handler<'a> {
    fn from(h: &'a LifecycleHandler) -> Self {
        Self {
            exec: h.exec.as_deref(),
            http_get: h.http_get.as_deref(),
            tcp_socket: h.tcp_socket.as_deref(),
            grpc: None,
            sleep: h.sleep.as_deref(),
        }
    }
}

/// `validateHTTPGetAction`. `protocol: HTTP2` is cleartext only and, because
/// the request authority is fixed, takes no `host`.
fn validate_http_get_action(g: &HTTPGetAction, path: &FieldPath) -> ErrorList {
    let mut errs = ErrorList::new();
    if g.path.is_empty() {
        errs.push(FieldError::required(&path.child("path"), ""));
    }
    errs.append(validate_port_num_or_name(&g.port, &path.child("port")));
    if !HTTP_SCHEMES.contains(&g.scheme.as_str()) {
        errs.push(FieldError::not_supported(
            &path.child("scheme"),
            &g.scheme,
            &HTTP_SCHEMES,
        ));
    }
    for h in &g.http_headers {
        errs.append(invalid_each(
            &path.child("httpHeaders"),
            &h.name,
            is_http_header_name(&h.name),
        ));
    }
    if let Some(p) = g.protocol.as_deref() {
        if !HTTP_PROTOCOLS.contains(&p) {
            errs.push(FieldError::not_supported(
                &path.child("protocol"),
                p,
                &HTTP_PROTOCOLS,
            ));
        } else if p == HTTP_PROTOCOL_HTTP2 && g.scheme != "HTTP" {
            errs.push(FieldError::invalid(
                &path.child("protocol"),
                p,
                "is only supported with HTTP (H2C)",
            ));
        } else if p == HTTP_PROTOCOL_HTTP2 && !g.host.is_empty() {
            errs.push(FieldError::invalid(
                &path.child("host"),
                &g.host,
                "must be empty when `protocol` is \"HTTP2\"",
            ));
        }
    }
    errs
}

/// `validateGRPCAction`.
fn validate_grpc_action(g: &GRPCAction, path: &FieldPath) -> ErrorList {
    let port = i64::from(g.port);
    let mut errs = invalid_each(&path.child("port"), port, is_valid_port_num(port));
    if let Some(m) = g.mode.as_deref() {
        if !GRPC_PROBE_MODES.contains(&m) {
            errs.push(FieldError::not_supported(
                &path.child("mode"),
                m,
                &GRPC_PROBE_MODES,
            ));
        }
    }
    errs
}

/// `validateSleepAction`. An unset grace period is reported on the Pod spec
/// itself, not again here.
fn validate_sleep_action(s: &SleepAction, grace: Option<i64>, path: &FieldPath) -> ErrorList {
    match grace {
        Some(g) if s.seconds < 0 || s.seconds > g => FieldError::invalid(
            path,
            s.seconds,
            format!("must be non-negative and less than terminationGracePeriodSeconds ({g})"),
        )
        .into(),
        _ => ErrorList::new(),
    }
}

/// `validateHandler`: exactly one handler; only the first one set (in
/// upstream's order) is validated, the others are refused.
fn validate_handler(h: Handler<'_>, grace: Option<i64>, path: &FieldPath) -> ErrorList {
    let mut errs = ErrorList::new();
    let mut n = 0;
    let mut take = |name: &str, errs: &mut ErrorList| -> Option<FieldPath> {
        let p = path.child(name);
        n += 1;
        if n > 1 {
            errs.push(FieldError::forbidden(
                &p,
                "may not specify more than 1 handler type",
            ));
            return None;
        }
        Some(p)
    };
    if let Some(e) = h.exec {
        if let Some(p) = take("exec", &mut errs) {
            if e.command.is_empty() {
                errs.push(FieldError::required(&p.child("command"), ""));
            }
        }
    }
    if let Some(g) = h.http_get {
        if let Some(p) = take("httpGet", &mut errs) {
            errs.append(validate_http_get_action(g, &p));
        }
    }
    if let Some(t) = h.tcp_socket {
        if let Some(p) = take("tcpSocket", &mut errs) {
            errs.append(validate_port_num_or_name(&t.port, &p.child("port")));
        }
    }
    if let Some(g) = h.grpc {
        if let Some(p) = take("grpc", &mut errs) {
            errs.append(validate_grpc_action(g, &p));
        }
    }
    if let Some(s) = h.sleep {
        if let Some(p) = take("sleep", &mut errs) {
            errs.append(validate_sleep_action(s, grace, &p));
        }
    }
    if n == 0 {
        errs.push(FieldError::required(path, "must specify a handler type"));
    }
    errs
}

/// `validateProbe` (handler, non-negative timings, positive grace period).
#[must_use]
pub fn validate_probe(p: &Probe, path: &FieldPath) -> ErrorList {
    let mut errs = validate_handler((&p.probe_handler).into(), None, path);
    for (name, v) in [
        ("initialDelaySeconds", p.initial_delay_seconds),
        ("timeoutSeconds", p.timeout_seconds),
        ("periodSeconds", p.period_seconds),
        ("successThreshold", p.success_threshold),
        ("failureThreshold", p.failure_threshold),
    ] {
        errs.append(validate_nonnegative_field(i64::from(v), &path.child(name)));
    }
    if let Some(g) = p.termination_grace_period_seconds {
        if g <= 0 {
            errs.push(FieldError::invalid(
                &path.child("terminationGracePeriodSeconds"),
                g,
                "must be greater than 0",
            ));
        }
    }
    errs
}

/// `validateLivenessProbe` / `validateReadinessProbe` / `validateStartupProbe`.
pub(super) fn validate_container_probes(c: &Container, path: &FieldPath) -> ErrorList {
    let mut errs = ErrorList::new();
    for (name, probe) in [
        ("livenessProbe", &c.liveness_probe),
        ("startupProbe", &c.startup_probe),
    ] {
        if let Some(p) = probe.as_deref() {
            let pp = path.child(name);
            errs.append(validate_probe(p, &pp));
            if p.success_threshold != 1 {
                errs.push(FieldError::invalid(
                    &pp.child("successThreshold"),
                    p.success_threshold,
                    "must be 1",
                ));
            }
        }
    }
    if let Some(p) = c.readiness_probe.as_deref() {
        let pp = path.child("readinessProbe");
        errs.append(validate_probe(p, &pp));
        if let Some(g) = p.termination_grace_period_seconds {
            errs.push(FieldError::invalid(
                &pp.child("terminationGracePeriodSeconds"),
                g,
                "must not be set for readinessProbes",
            ));
        }
    }
    errs
}

/// `validateStopSignal`: the accepted signals depend on `spec.os.name`, which
/// must therefore be set.
fn validate_stop_signal(signal: &str, os: Option<&PodOS>, path: &FieldPath) -> ErrorList {
    let supported: &[&str] = match os.map(|o| o.name.as_str()) {
        None => {
            return FieldError::forbidden(
                path,
                "may not be set for containers with empty `spec.os.name`",
            )
            .into();
        }
        Some("linux") => &STOP_SIGNALS_LINUX,
        Some("windows") => &STOP_SIGNALS_WINDOWS,
        // An unknown OS is reported on `spec.os.name`.
        Some(_) => return ErrorList::new(),
    };
    if supported.contains(&signal) {
        ErrorList::new()
    } else {
        FieldError::not_supported(path, signal, supported).into()
    }
}

/// The Pod-wide settings the lifecycle hooks of a container are checked
/// against.
#[derive(Clone, Copy, Default)]
pub(super) struct LifecycleContext<'a> {
    /// `spec.terminationGracePeriodSeconds`.
    pub(super) grace: Option<i64>,
    /// `spec.os`.
    pub(super) os: Option<&'a PodOS>,
}

/// `validateLifecycle` of a regular or sidecar container at `path`.
pub(super) fn validate_container_lifecycle(
    c: &Container,
    pod: LifecycleContext<'_>,
    path: &FieldPath,
) -> ErrorList {
    let mut errs = ErrorList::new();
    let Some(l) = c.lifecycle.as_deref() else {
        return errs;
    };
    let path = path.child("lifecycle");
    for (name, h) in [("postStart", &l.post_start), ("preStop", &l.pre_stop)] {
        if let Some(h) = h.as_deref() {
            errs.append(validate_handler(h.into(), pod.grace, &path.child(name)));
        }
    }
    if let Some(s) = l.stop_signal.as_deref() {
        errs.append(validate_stop_signal(s, pod.os, &path.child("stopSignal")));
    }
    errs
}

#[cfg(test)]
mod tests {
    use super::*;

    /// `NotSupported` lists print in `sets.List` (byte) order.
    #[test]
    fn supported_value_lists_are_sorted_and_unique() {
        for list in [
            &HTTP_SCHEMES[..],
            &HTTP_PROTOCOLS,
            &GRPC_PROBE_MODES,
            &STOP_SIGNALS_LINUX,
            &STOP_SIGNALS_WINDOWS,
        ] {
            assert!(list.windows(2).all(|w| w[0] < w[1]), "{list:?}");
        }
    }
}
