//! Pod validation, defaulting and field dropping that Kubernetes v1.38
//! changed, one case per upstream case name
//! (`pkg/apis/core/validation/validation_test.go`).

use crate::fixtures;

use rk_api_core::core_v1::{
    ConfigMapVolumeSource, Container, EmptyDirVolumeSource, ExecAction, GRPCAction, HTTPGetAction,
    HTTPHeader, Lifecycle, LifecycleHandler, Pod, PodOS, PodSecurityContext, Probe, ProbeHandler,
    SeccompProfile, SecretVolumeSource, SecurityContext, SleepAction, TCPSocketAction, Volume,
    VolumeSource,
};
use rk_api_core::validation::{ErrorList, validate_pod, validate_pod_update, validate_probe};
use rk_api_meta::validation::FieldPath;
use rk_api_meta::{IntOrString, Quantity};

/// `field: body` of every error.
fn msgs(errs: &ErrorList) -> Vec<String> {
    errs.iter()
        .map(|e| format!("{}: {}", e.field, e.body()))
        .collect()
}

#[track_caller]
fn assert_msgs(case: &str, errs: &ErrorList, want: &[&str]) {
    assert_eq!(msgs(errs), want, "{case}");
}

fn pod_with(f: impl FnOnce(&mut Pod)) -> Pod {
    let mut pod = fixtures::pod();
    f(&mut pod);
    pod
}

fn main_container(pod: &mut Pod) -> &mut Container {
    &mut pod.spec.containers.as_mut().expect("containers")[0]
}

fn http_get(f: impl FnOnce(&mut HTTPGetAction)) -> Box<HTTPGetAction> {
    let mut g = HTTPGetAction {
        path: "/healthz".to_owned(),
        port: IntOrString::from(8080),
        scheme: "HTTP".to_owned(),
        ..HTTPGetAction::default()
    };
    f(&mut g);
    Box::new(g)
}

fn probe_errs(h: ProbeHandler) -> ErrorList {
    let p = Probe {
        probe_handler: h,
        ..Probe::default()
    };
    validate_probe(&p, &FieldPath::new("probe"))
}

/// `TestValidateHTTPGetActionProtocol`.
#[test]
fn http_get_action_protocol() {
    let set = |scheme: &str, host: &str, protocol: Option<&str>| {
        let (scheme, host) = (scheme.to_owned(), host.to_owned());
        let protocol = protocol.map(ToOwned::to_owned);
        probe_errs(ProbeHandler {
            http_get: Some(http_get(|g| {
                g.scheme = scheme;
                g.host = host;
                g.protocol = protocol;
            })),
            ..ProbeHandler::default()
        })
    };
    assert_msgs("HTTP1 with HTTP", &set("HTTP", "", Some("HTTP1")), &[]);
    assert_msgs("HTTP1 with HTTPS", &set("HTTPS", "", Some("HTTP1")), &[]);
    assert_msgs("HTTP1 with host", &set("HTTP", "h", Some("HTTP1")), &[]);
    assert_msgs("HTTP2 with HTTP", &set("HTTP", "", Some("HTTP2")), &[]);
    assert_msgs(
        "HTTP2 with HTTPS",
        &set("HTTPS", "", Some("HTTP2")),
        &["probe.httpGet.protocol: Invalid value: \"HTTP2\": is only supported with HTTP (H2C)"],
    );
    assert_msgs(
        "HTTP2 with host",
        &set("HTTP", "example.com", Some("HTTP2")),
        &[
            "probe.httpGet.host: Invalid value: \"example.com\": must be empty when `protocol` is \"HTTP2\"",
        ],
    );
    assert_msgs(
        "unknown protocol",
        &set("HTTP", "", Some("h2c")),
        &[
            "probe.httpGet.protocol: Unsupported value: \"h2c\": supported values: \"HTTP1\", \"HTTP2\"",
        ],
    );
}

/// `TestValidateHandler`: the header-name cases.
#[test]
fn http_header_names() {
    let set = |names: &[&str]| {
        let headers = names
            .iter()
            .map(|n| HTTPHeader {
                name: (*n).to_owned(),
                value: "v".to_owned(),
            })
            .collect();
        probe_errs(ProbeHandler {
            http_get: Some(http_get(|g| g.http_headers = headers)),
            ..ProbeHandler::default()
        })
    };
    assert_msgs(
        "valid",
        &set(&["Host", "X-Forwarded-For", "X-Forwarded-For"]),
        &[],
    );
    for bad in ["Host:", "X_Forwarded_For", "", "a b", "a\r\nb"] {
        let errs = set(&["Ok", bad]);
        assert_eq!(errs.len(), 1, "{bad:?}: {errs}");
        let e = errs.iter().next().unwrap();
        assert_eq!(e.field, "probe.httpGet.httpHeaders");
        assert_eq!(
            e.detail,
            "a valid HTTP header must consist of alphanumeric characters or '-' (e.g. 'X-Header-Name', regex used for validation is '[-A-Za-z0-9]+')"
        );
    }
}

/// `TestValidateGRPCAction`.
#[test]
fn grpc_action_mode() {
    let set = |mode: Option<&str>| {
        probe_errs(ProbeHandler {
            grpc: Some(Box::new(GRPCAction {
                port: 8443,
                mode: mode.map(ToOwned::to_owned),
                ..GRPCAction::default()
            })),
            ..ProbeHandler::default()
        })
    };
    assert_msgs("mode TLS allowed", &set(Some("TLS")), &[]);
    assert_msgs("mode Plaintext allowed", &set(Some("Plaintext")), &[]);
    assert_msgs("nil mode passes", &set(None), &[]);
    assert_msgs(
        "unsupported mode rejected",
        &set(Some("Verify")),
        &[
            "probe.grpc.mode: Unsupported value: \"Verify\": supported values: \"Plaintext\", \"TLS\"",
        ],
    );
}

fn sidecar(lifecycle: Option<Lifecycle>) -> Container {
    Container {
        restart_policy: Some("Always".to_owned()),
        lifecycle: lifecycle.map(Box::new),
        ..fixtures::container("sidecar")
    }
}

/// `TestValidateStopSignal` and the `StopSignal` cases of
/// `TestValidatePodSpec`.
#[test]
fn stop_signals_need_a_matching_os() {
    let set = |os: Option<&str>, signal: &str| {
        let l = Lifecycle {
            stop_signal: Some(signal.to_owned()),
            ..Lifecycle::default()
        };
        validate_pod(&pod_with(|p| {
            p.spec.os = os.map(|name| {
                Box::new(PodOS {
                    name: name.to_owned(),
                })
            });
            main_container(p).lifecycle = Some(Box::new(l.clone()));
            p.spec.init_containers = vec![sidecar(Some(l))];
        }))
    };
    for ok in [
        "SIGTERM",
        "SIGUSR1",
        "SIGRTMIN",
        "SIGRTMIN+15",
        "SIGRTMAX-14",
    ] {
        assert_msgs(ok, &set(Some("linux"), ok), &[]);
    }
    assert_msgs("windows", &set(Some("windows"), "SIGTERM"), &[]);
    let no_os = "Forbidden: may not be set for containers with empty `spec.os.name`";
    assert_msgs(
        "Pod with a StopSignal without `spec.os.name`",
        &set(None, "SIGTERM"),
        &[
            &format!("spec.containers[0].lifecycle.stopSignal: {no_os}"),
            &format!("spec.initContainers[0].lifecycle.stopSignal: {no_os}"),
        ],
    );
    let windows = "Unsupported value: \"SIGHUP\": supported values: \"SIGKILL\", \"SIGTERM\"";
    assert_msgs(
        "Pod with a StopSignal not supported by OS",
        &set(Some("windows"), "SIGHUP"),
        &[
            &format!("spec.containers[0].lifecycle.stopSignal: {windows}"),
            &format!("spec.initContainers[0].lifecycle.stopSignal: {windows}"),
        ],
    );
    for bad in [
        "SIGNOPE",
        "TERM",
        "sigterm",
        "SIGRTMIN+16",
        "SIGRTMAX-15",
        "",
    ] {
        let errs = set(Some("linux"), bad);
        let fields: Vec<&str> = errs.iter().map(|e| e.field.as_str()).collect();
        assert_eq!(
            fields,
            [
                "spec.containers[0].lifecycle.stopSignal",
                "spec.initContainers[0].lifecycle.stopSignal"
            ],
            "{bad:?}"
        );
    }
}

/// `validateLifecycle`: hooks go through `validateHandler`, `sleep` is bounded
/// by the Pod's grace period (30 s in the fixture).
#[test]
fn lifecycle_hooks_are_validated() {
    let hook = |h: LifecycleHandler| {
        validate_pod(&pod_with(|p| {
            main_container(p).lifecycle = Some(Box::new(Lifecycle {
                pre_stop: Some(Box::new(h.clone())),
                ..Lifecycle::default()
            }));
            p.spec.init_containers = vec![sidecar(Some(Lifecycle {
                post_start: Some(Box::new(h)),
                ..Lifecycle::default()
            }))];
        }))
    };
    #[track_caller]
    fn assert_both(case: &str, errs: &ErrorList, suffix: &str) {
        let pre = format!("spec.containers[0].lifecycle.preStop{suffix}");
        let post = format!("spec.initContainers[0].lifecycle.postStart{suffix}");
        assert_msgs(case, errs, &[&pre, &post]);
    }
    let sleep = |seconds| {
        hook(LifecycleHandler {
            sleep: Some(Box::new(SleepAction { seconds })),
            ..LifecycleHandler::default()
        })
    };
    for ok in [0, 1, 30] {
        assert_msgs("valid sleep", &sleep(ok), &[]);
    }
    for bad in [-1, 31] {
        assert_both(
            "invalid sleep",
            &sleep(bad),
            &format!(
                ".sleep: Invalid value: {bad}: must be non-negative and less than terminationGracePeriodSeconds (30)"
            ),
        );
    }
    assert_both(
        "no handler",
        &hook(LifecycleHandler::default()),
        ": Required value: must specify a handler type",
    );
    assert_both(
        "empty exec",
        &hook(LifecycleHandler {
            exec: Some(Box::default()),
            ..LifecycleHandler::default()
        }),
        ".exec.command: Required value",
    );
    assert_both(
        "two handlers",
        &hook(LifecycleHandler {
            exec: Some(Box::new(ExecAction {
                command: vec!["true".to_owned()],
            })),
            tcp_socket: Some(Box::new(TCPSocketAction::default())),
            ..LifecycleHandler::default()
        }),
        ".tcpSocket: Forbidden: may not specify more than 1 handler type",
    );
    assert_both(
        "bad port",
        &hook(LifecycleHandler {
            http_get: Some(http_get(|g| g.port = IntOrString::from(0))),
            ..LifecycleHandler::default()
        }),
        ".httpGet.port: Invalid value: 0: must be between 1 and 65535, inclusive",
    );
}

fn volume_errs(source: VolumeSource) -> ErrorList {
    validate_pod(&pod_with(|p| {
        p.spec.volumes.push(Volume {
            name: "extra".to_owned(),
            volume_source: source,
        });
    }))
}

/// `TestValidateEmptyDirVolumeMode`.
#[test]
fn empty_dir_volume_mode() {
    let set = |mode: Option<i32>| {
        volume_errs(VolumeSource {
            empty_dir: Some(Box::new(EmptyDirVolumeSource {
                mode,
                ..EmptyDirVolumeSource::default()
            })),
            ..VolumeSource::default()
        })
    };
    for (case, ok) in [
        ("nil mode (unset)", None),
        ("valid mode 0", Some(0)),
        ("valid mode 0750", Some(0o750)),
        ("valid mode 0777", Some(0o777)),
        ("valid mode 01000 (sticky only)", Some(0o1000)),
        ("valid mode 01777 (max)", Some(0o1777)),
    ] {
        assert_msgs(case, &set(ok), &[]);
    }
    for (case, bad) in [
        ("invalid mode negative", -1),
        ("invalid mode 02000", 0o2000),
    ] {
        assert_msgs(
            case,
            &set(Some(bad)),
            &[&format!(
                "spec.volumes[1].emptyDir.mode: Invalid value: {bad}: must be a number between 0 and 01777 (octal), both inclusive"
            )],
        );
    }
}

/// `defaultUser` of Secret and ConfigMap volumes.
#[test]
fn atomic_write_volume_default_user() {
    let secret = |user| {
        volume_errs(VolumeSource {
            secret: Some(Box::new(SecretVolumeSource {
                secret_name: "s".to_owned(),
                default_user: Some(user),
                ..SecretVolumeSource::default()
            })),
            ..VolumeSource::default()
        })
    };
    let config_map = |user| {
        let mut cm = ConfigMapVolumeSource {
            default_user: Some(user),
            ..ConfigMapVolumeSource::default()
        };
        "c".clone_into(&mut cm.local_object_reference.name);
        volume_errs(VolumeSource {
            config_map: Some(Box::new(cm)),
            ..VolumeSource::default()
        })
    };
    for ok in [0, 1001, 2_147_483_647] {
        assert_msgs("valid defaultUser", &secret(ok), &[]);
        assert_msgs("valid defaultUser", &config_map(ok), &[]);
    }
    for bad in [2_147_483_648, -1] {
        let body = format!(
            "defaultUser: Invalid value: {bad}: must be between 0 and 2147483647, inclusive"
        );
        assert_msgs(
            "secret",
            &secret(bad),
            &[&format!("spec.volumes[1].secret.{body}")],
        );
        assert_msgs(
            "configMap",
            &config_map(bad),
            &[&format!("spec.volumes[1].configMap.{body}")],
        );
    }
}

/// `TestValidateSeccompProfileFieldOCI` with the `SecurityProfileOCI` gate off.
#[test]
fn seccomp_oci_is_refused() {
    let oci = || {
        Some(Box::new(SeccompProfile {
            type_: "OCI".to_owned(),
            ..SeccompProfile::default()
        }))
    };
    let errs = validate_pod(&pod_with(|p| {
        p.spec.security_context = Some(Box::new(PodSecurityContext {
            seccomp_profile: oci(),
            ..PodSecurityContext::default()
        }));
        main_container(p).security_context = Some(Box::new(SecurityContext {
            seccomp_profile: oci(),
            ..SecurityContext::default()
        }));
    }));
    let body = "securityContext.seccompProfile.type: Unsupported value: \"OCI\": supported values: \"Localhost\", \"RuntimeDefault\", \"Unconfined\"";
    assert_msgs(
        "type OCI with the feature disabled",
        &errs,
        &[
            &format!("spec.containers[0].{body}"),
            &format!("spec.{body}"),
        ],
    );
}

/// `TestValidatePodNetwork` with the `NetworkIsolatedPods` gate off.
#[test]
fn isolated_pod_network_is_refused() {
    let gate = "spec.podNetwork: Forbidden: the NetworkIsolatedPods feature gate is disabled";
    let isolated = |host_network| {
        validate_pod(&pod_with(|p| {
            p.spec.pod_network = Some("Isolated".to_owned());
            p.spec.host_network = host_network;
            if host_network {
                main_container(p).ports[0].host_port = 8080;
            }
        }))
    };
    assert_msgs("gate disabled", &isolated(false), &[gate]);
    assert_msgs(
        "gate disabled, host network",
        &isolated(true),
        &[
            gate,
            "spec.podNetwork: Forbidden: may not be set when hostNetwork is true",
        ],
    );
}

/// `updatablePodSpecFields` names the fields a gated Pod may still change.
#[test]
fn pod_update_message_lists_every_updatable_field() {
    let old = fixtures::pod();
    let new = pod_with(|p| p.spec.hostname = "other".to_owned());
    assert_msgs(
        "immutable field",
        &validate_pod_update(&new, &old),
        &[
            "spec: Forbidden: pod updates may not change fields other than `spec.containers[*].image`,`spec.initContainers[*].image`,`spec.activeDeadlineSeconds`,`spec.tolerations` (only additions to existing tolerations),`spec.terminationGracePeriodSeconds` (allow it to be set to 1 if it was previously negative),`spec.schedulingGates` (only deletions of existing scheduling gates),`spec.nodeSelector` (only additions, and only while the pod has scheduling gates),`spec.affinity.nodeAffinity` (only while the pod has scheduling gates)",
        ],
    );
}

/// `ValidateRuntimeClassName`: the empty name that v1.38 admission ignores is
/// refused here.
#[test]
fn runtime_class_name_is_a_subdomain() {
    for name in ["", "Not_Valid"] {
        let errs = validate_pod(&pod_with(|p| {
            p.spec.runtime_class_name = Some(name.to_owned());
        }));
        let got = msgs(&errs);
        let want = format!(
            "spec.runtimeClassName: Invalid value: \"{name}\": a lowercase RFC 1123 subdomain must consist of"
        );
        assert!(matches!(&got[..], [m] if m.starts_with(&want)), "{got:?}");
    }
    let valid = pod_with(|p| p.spec.runtime_class_name = Some("gvisor.example".to_owned()));
    assert_msgs("valid", &validate_pod(&valid), &[]);
}

/// `validateOverhead`: the rules for container limits.
#[test]
fn overhead_follows_the_rules_for_limits() {
    let errs = |name: &str, value: &str| {
        validate_pod(&pod_with(|p| {
            let quantity = Quantity::parse(value).unwrap();
            p.spec.overhead = Some([(name.to_owned(), quantity)].into());
        }))
    };
    assert_msgs("valid", &errs("cpu", "250m"), &[]);
    assert_msgs(
        "negative",
        &errs("cpu", "-100m"),
        &[
            "spec.overhead.limits[cpu]: Invalid value: \"-100m\": must be greater than or equal to 0",
        ],
    );
    assert_msgs(
        "not a container resource",
        &errs("pods", "1"),
        &[
            "spec.overhead.limits[pods]: Invalid value: \"pods\": must be a standard resource for containers",
        ],
    );
}
