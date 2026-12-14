//! Comprehensive 28-CRD realistic schema corpus test covering real-world
//! Kubernetes ecosystem CRDs (Track 03 §4 / K3s 28-CRD baseline):
//!
//!  1. KEDA `ScaledObject`
//!  2. KEDA `TriggerAuthentication`
//!  3. Tailscale `Connector`
//!  4. Tailscale `ProxyClass`
//!  5. Tailscale `DNSConfig`
//!  6. Gateway API `Gateway`
//!  7. Gateway API `HTTPRoute`
//!  8. Gateway API `GRPCRoute`
//!  9. Gateway API `TLSRoute`
//! 10. Gateway API `ReferenceGrant`
//! 11. cert-manager `Certificate`
//! 12. cert-manager `Issuer`
//! 13. cert-manager `ClusterIssuer`
//! 14. cert-manager `Order`
//! 15. cert-manager `Challenge`
//! 16. Prometheus `ServiceMonitor`
//! 17. Prometheus `PodMonitor`
//! 18. Prometheus `PrometheusRule`
//! 19. Prometheus `AlertmanagerConfig`
//! 20. Traefik `IngressRoute`
//! 21. Traefik `Middleware`
//! 22. ExternalSecrets `ExternalSecret`
//! 23. ExternalSecrets `SecretStore`
//! 24. ArgoCD `Application`
//! 25. Velero `Backup`
//! 26. Cilium `CiliumNetworkPolicy`
//! 27. Calico `GlobalNetworkPolicy`
//! 28. Crossplane/Flux `CompositeResource` (embedded Kubernetes resource)
//!
//! For every single CRD, exercises:
//! - Structural schema compilation (`CompiledSchema::compile_with_options`)
//! - Pass 1 (`decode_and_prune` in `Strict`, `Warn`, and `Ignore` modes)
//! - Pass 2 (`apply_defaults` + strict idempotence check)
//! - Pass 3 (`validate` on valid CR, `validate` on invalid CR -> HTTP 422 `Status`)
//! - KEP-4008 update ratcheting (`validate_update(invalid, invalid)` passes; modifying
//!   an unrelated field keeps unchanged invalid field ratcheted)

#![allow(clippy::too_many_lines)]

use rk_dyndoc::{DynDoc, ValueRef};
use rk_schema::{
    CompileOptions, CompiledSchema, DiagnosticKind, FieldValidation, JsonSchemaProps,
    PrinterColumnSpec, ScaleSubresourceSpec,
};

struct CrdCase {
    group: &'static str,
    kind: &'static str,
    schema_json: &'static str,
    /// Valid CR with at least one unknown field (`spec.__unknownField`) injected so Pass 1
    /// tests strict rejection, warn diagnostics, and ignore pruning.
    valid_with_unknown_json: &'static str,
    /// Expected default field path + canonical JSON value verified after Pass 2.
    default_check: Option<(&'static str, &'static str)>,
    /// Invalid CR violating schema constraints (must fail Pass 3 -> HTTP 422, and pass
    /// `validate_update(invalid, invalid)` via KEP-4008 ratcheting).
    invalid_json: &'static str,
    /// Optional path to mutate in `invalid_json` to verify partial-update ratcheting.
    ratchet_unchanged_err_field: &'static str,
}

const CORPUS_28_CRDS: &[CrdCase] = &[
    // 1. KEDA ScaledObject
    CrdCase {
        group: "keda.sh",
        kind: "ScaledObject",
        schema_json: r#"{
            "type": "object",
            "required": ["spec"],
            "properties": {
                "metadata": { "type": "object" },
                "spec": {
                    "type": "object",
                    "required": ["scaleTargetRef", "triggers"],
                    "properties": {
                        "scaleTargetRef": {
                            "type": "object",
                            "required": ["name"],
                            "properties": {
                                "apiVersion": { "type": "string", "default": "apps/v1" },
                                "kind": { "type": "string", "default": "Deployment" },
                                "name": { "type": "string", "minLength": 1 }
                            }
                        },
                        "pollingInterval": { "type": "integer", "format": "int32", "minimum": 1, "default": 30 },
                        "cooldownPeriod": { "type": "integer", "format": "int32", "minimum": 0, "default": 300 },
                        "minReplicaCount": { "type": "integer", "format": "int32", "minimum": 0, "default": 0 },
                        "maxReplicaCount": { "type": "integer", "format": "int32", "minimum": 1, "default": 100 },
                        "triggers": {
                            "type": "array",
                            "minItems": 1,
                            "x-kubernetes-list-type": "map",
                            "x-kubernetes-list-map-keys": ["name"],
                            "items": {
                                "type": "object",
                                "required": ["name", "type"],
                                "properties": {
                                    "name": { "type": "string", "minLength": 1 },
                                    "type": { "type": "string", "enum": ["kafka", "prometheus", "cpu", "memory", "cron"] },
                                    "metadata": { "type": "object", "additionalProperties": { "type": "string" } }
                                }
                            }
                        }
                    }
                },
                "status": {
                    "type": "object",
                    "properties": {
                        "replicas": { "type": "integer", "format": "int32" },
                        "conditions": {
                            "type": "array",
                            "items": {
                                "type": "object",
                                "properties": {
                                    "type": { "type": "string" },
                                    "status": { "type": "string" }
                                }
                            }
                        }
                    }
                }
            }
        }"#,
        valid_with_unknown_json: r#"{"apiVersion":"keda.sh/v1alpha1","kind":"ScaledObject","metadata":{"name":"orders","namespace":"prod"},"spec":{"__unknownField":1,"scaleTargetRef":{"name":"orders-deploy"},"triggers":[{"name":"lag","type":"kafka","metadata":{"topic":"orders"}}]}}"#,
        default_check: Some(("spec.pollingInterval", "30")),
        invalid_json: r#"{"apiVersion":"keda.sh/v1alpha1","kind":"ScaledObject","metadata":{"name":"orders"},"spec":{"scaleTargetRef":{"name":"orders-deploy"},"pollingInterval":0,"triggers":[{"name":"dup","type":"kafka"},{"name":"dup","type":"prometheus"}]}}"#,
        ratchet_unchanged_err_field: "spec.pollingInterval",
    },
    // 2. KEDA TriggerAuthentication
    CrdCase {
        group: "keda.sh",
        kind: "TriggerAuthentication",
        schema_json: r#"{
            "type": "object",
            "required": ["spec"],
            "properties": {
                "spec": {
                    "type": "object",
                    "properties": {
                        "secretTargetRef": {
                            "type": "array",
                            "x-kubernetes-list-type": "map",
                            "x-kubernetes-list-map-keys": ["parameter"],
                            "items": {
                                "type": "object",
                                "required": ["parameter", "name", "key"],
                                "properties": {
                                    "parameter": { "type": "string", "minLength": 1 },
                                    "name": { "type": "string", "minLength": 1 },
                                    "key": { "type": "string", "minLength": 1 }
                                }
                            }
                        },
                        "env": {
                            "type": "array",
                            "items": {
                                "type": "object",
                                "required": ["parameter", "name"],
                                "properties": {
                                    "parameter": { "type": "string" },
                                    "name": { "type": "string" },
                                    "containerName": { "type": "string", "default": "app" }
                                }
                            }
                        }
                    }
                }
            }
        }"#,
        valid_with_unknown_json: r#"{"apiVersion":"keda.sh/v1alpha1","kind":"TriggerAuthentication","metadata":{"name":"kafka-auth"},"spec":{"__unknownField":"x","secretTargetRef":[{"parameter":"password","name":"kafka-secret","key":"pass"}],"env":[{"parameter":"user","name":"KAFKA_USER"}]}}"#,
        default_check: Some(("spec.env[0].containerName", "\"app\"")),
        invalid_json: r#"{"apiVersion":"keda.sh/v1alpha1","kind":"TriggerAuthentication","metadata":{"name":"kafka-auth"},"spec":{"secretTargetRef":[{"parameter":"","name":"s","key":"k"}]}}"#,
        ratchet_unchanged_err_field: "spec.secretTargetRef[0].parameter",
    },
    // 3. Tailscale Connector
    CrdCase {
        group: "tailscale.com",
        kind: "Connector",
        schema_json: r#"{
            "type": "object",
            "required": ["spec"],
            "properties": {
                "spec": {
                    "type": "object",
                    "properties": {
                        "hostname": { "type": "string", "pattern": "^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$" },
                        "replicas": { "type": "integer", "minimum": 1, "maximum": 10, "default": 1 },
                        "subnetRouter": {
                            "type": "object",
                            "required": ["advertiseRoutes"],
                            "properties": {
                                "advertiseRoutes": {
                                    "type": "array",
                                    "minItems": 1,
                                    "x-kubernetes-list-type": "set",
                                    "items": { "type": "string", "pattern": "^[0-9]{1,3}(\\.[0-9]{1,3}){3}/[0-9]{1,2}$" }
                                }
                            }
                        },
                        "exitNode": { "type": "boolean", "default": false }
                    }
                }
            }
        }"#,
        valid_with_unknown_json: r#"{"apiVersion":"tailscale.com/v1alpha1","kind":"Connector","metadata":{"name":"prod-router"},"spec":{"__unknownField":true,"hostname":"prod-router","subnetRouter":{"advertiseRoutes":["10.0.0.0/16","10.1.0.0/16"]}}}"#,
        default_check: Some(("spec.replicas", "1")),
        invalid_json: r#"{"apiVersion":"tailscale.com/v1alpha1","kind":"Connector","metadata":{"name":"prod-router"},"spec":{"hostname":"INVALID_HOST","subnetRouter":{"advertiseRoutes":["not-a-cidr"]}}}"#,
        ratchet_unchanged_err_field: "spec.hostname",
    },
    // 4. Tailscale ProxyClass
    CrdCase {
        group: "tailscale.com",
        kind: "ProxyClass",
        schema_json: r#"{
            "type": "object",
            "required": ["spec"],
            "properties": {
                "spec": {
                    "type": "object",
                    "properties": {
                        "statefulSet": {
                            "type": "object",
                            "properties": {
                                "labels": { "type": "object", "additionalProperties": { "type": "string" } },
                                "pod": {
                                    "type": "object",
                                    "properties": {
                                        "tailscaleContainer": {
                                            "type": "object",
                                            "properties": {
                                                "imagePullPolicy": { "type": "string", "enum": ["Always", "IfNotPresent", "Never"], "default": "IfNotPresent" }
                                            }
                                        }
                                    }
                                }
                            }
                        },
                        "metrics": {
                            "type": "object",
                            "properties": {
                                "enable": { "type": "boolean", "default": false }
                            }
                        }
                    }
                }
            }
        }"#,
        valid_with_unknown_json: r#"{"apiVersion":"tailscale.com/v1alpha1","kind":"ProxyClass","metadata":{"name":"default-proxy"},"spec":{"__unknownField":42,"statefulSet":{"labels":{"env":"prod"},"pod":{"tailscaleContainer":{}}},"metrics":{}}}"#,
        default_check: Some(("spec.metrics.enable", "false")),
        invalid_json: r#"{"apiVersion":"tailscale.com/v1alpha1","kind":"ProxyClass","metadata":{"name":"default-proxy"},"spec":{"statefulSet":{"pod":{"tailscaleContainer":{"imagePullPolicy":"Sometimes"}}}}}"#,
        ratchet_unchanged_err_field: "spec.statefulSet.pod.tailscaleContainer.imagePullPolicy",
    },
    // 5. Tailscale DNSConfig
    CrdCase {
        group: "tailscale.com",
        kind: "DNSConfig",
        schema_json: r#"{
            "type": "object",
            "required": ["spec"],
            "properties": {
                "spec": {
                    "type": "object",
                    "required": ["nameserver"],
                    "properties": {
                        "nameserver": {
                            "type": "object",
                            "properties": {
                                "image": {
                                    "type": "object",
                                    "properties": {
                                        "repo": { "type": "string", "default": "tailscale/k8s-nameserver" },
                                        "tag": { "type": "string", "default": "unstable" }
                                    }
                                },
                                "replicas": { "type": "integer", "minimum": 1, "default": 1 }
                            }
                        }
                    }
                }
            }
        }"#,
        valid_with_unknown_json: r#"{"apiVersion":"tailscale.com/v1alpha1","kind":"DNSConfig","metadata":{"name":"ts-dns"},"spec":{"__unknownField":"nope","nameserver":{"image":{}}}}"#,
        default_check: Some(("spec.nameserver.image.repo", "\"tailscale/k8s-nameserver\"")),
        invalid_json: r#"{"apiVersion":"tailscale.com/v1alpha1","kind":"DNSConfig","metadata":{"name":"ts-dns"},"spec":{"nameserver":{"replicas":0}}}"#,
        ratchet_unchanged_err_field: "spec.nameserver.replicas",
    },
    // 6. Gateway API Gateway
    CrdCase {
        group: "gateway.networking.k8s.io",
        kind: "Gateway",
        schema_json: r#"{
            "type": "object",
            "required": ["spec"],
            "properties": {
                "spec": {
                    "type": "object",
                    "required": ["gatewayClassName", "listeners"],
                    "properties": {
                        "gatewayClassName": { "type": "string", "minLength": 1, "maxLength": 253 },
                        "listeners": {
                            "type": "array",
                            "minItems": 1,
                            "maxItems": 64,
                            "x-kubernetes-list-type": "map",
                            "x-kubernetes-list-map-keys": ["name"],
                            "items": {
                                "type": "object",
                                "required": ["name", "port", "protocol"],
                                "properties": {
                                    "name": { "type": "string", "pattern": "^[a-z0-9]([-a-z0-9]*[a-z0-9])?$" },
                                    "port": { "type": "integer", "format": "int32", "minimum": 1, "maximum": 65535 },
                                    "protocol": { "type": "string", "enum": ["HTTP", "HTTPS", "TLS", "TCP", "UDP"] },
                                    "allowedRoutes": {
                                        "type": "object",
                                        "default": {},
                                        "properties": {
                                            "namespaces": {
                                                "type": "object",
                                                "default": {},
                                                "properties": {
                                                    "from": { "type": "string", "enum": ["All", "Selector", "Same"], "default": "Same" }
                                                }
                                            }
                                        }
                                    }
                                }
                            }
                        }
                    }
                }
            }
        }"#,
        valid_with_unknown_json: r#"{"apiVersion":"gateway.networking.k8s.io/v1","kind":"Gateway","metadata":{"name":"prod-gw"},"spec":{"__unknownField":1,"gatewayClassName":"rustkube","listeners":[{"name":"http","port":80,"protocol":"HTTP"},{"name":"https","port":443,"protocol":"HTTPS"}]}}"#,
        default_check: Some((
            "spec.listeners[0].allowedRoutes.namespaces.from",
            "\"Same\"",
        )),
        invalid_json: r#"{"apiVersion":"gateway.networking.k8s.io/v1","kind":"Gateway","metadata":{"name":"prod-gw"},"spec":{"gatewayClassName":"rustkube","listeners":[{"name":"http","port":70000,"protocol":"HTTP"}]}}"#,
        ratchet_unchanged_err_field: "spec.listeners[0].port",
    },
    // 7. Gateway API HTTPRoute
    CrdCase {
        group: "gateway.networking.k8s.io",
        kind: "HTTPRoute",
        schema_json: r#"{
            "type": "object",
            "required": ["spec"],
            "properties": {
                "spec": {
                    "type": "object",
                    "properties": {
                        "hostnames": {
                            "type": "array",
                            "maxItems": 16,
                            "items": { "type": "string", "minLength": 1, "maxLength": 253 }
                        },
                        "rules": {
                            "type": "array",
                            "items": {
                                "type": "object",
                                "properties": {
                                    "matches": {
                                        "type": "array",
                                        "items": {
                                            "type": "object",
                                            "properties": {
                                                "path": {
                                                    "type": "object",
                                                    "properties": {
                                                        "type": { "type": "string", "enum": ["Exact", "PathPrefix", "RegularExpression"], "default": "PathPrefix" },
                                                        "value": { "type": "string", "default": "/" }
                                                    }
                                                }
                                            }
                                        }
                                    },
                                    "backendRefs": {
                                        "type": "array",
                                        "items": {
                                            "type": "object",
                                            "required": ["name"],
                                            "properties": {
                                                "name": { "type": "string", "minLength": 1 },
                                                "port": { "type": "integer", "minimum": 1, "maximum": 65535 },
                                                "weight": { "type": "integer", "minimum": 0, "maximum": 1000000, "default": 1 }
                                            }
                                        }
                                    }
                                }
                            }
                        }
                    }
                }
            }
        }"#,
        valid_with_unknown_json: r#"{"apiVersion":"gateway.networking.k8s.io/v1","kind":"HTTPRoute","metadata":{"name":"api-route"},"spec":{"__unknownField":"strip","hostnames":["api.example.com"],"rules":[{"matches":[{"path":{}}],"backendRefs":[{"name":"api-svc","port":8080}]}]}}"#,
        default_check: Some(("spec.rules[0].backendRefs[0].weight", "1")),
        invalid_json: r#"{"apiVersion":"gateway.networking.k8s.io/v1","kind":"HTTPRoute","metadata":{"name":"api-route"},"spec":{"rules":[{"backendRefs":[{"name":"api-svc","weight":-5}]}]}}"#,
        ratchet_unchanged_err_field: "spec.rules[0].backendRefs[0].weight",
    },
    // 8. Gateway API GRPCRoute
    CrdCase {
        group: "gateway.networking.k8s.io",
        kind: "GRPCRoute",
        schema_json: r#"{
            "type": "object",
            "required": ["spec"],
            "properties": {
                "spec": {
                    "type": "object",
                    "properties": {
                        "hostnames": { "type": "array", "items": { "type": "string" } },
                        "rules": {
                            "type": "array",
                            "items": {
                                "type": "object",
                                "properties": {
                                    "matches": {
                                        "type": "array",
                                        "items": {
                                            "type": "object",
                                            "properties": {
                                                "method": {
                                                    "type": "object",
                                                    "properties": {
                                                        "type": { "type": "string", "enum": ["Exact", "RegularExpression"], "default": "Exact" },
                                                        "service": { "type": "string", "minLength": 1 },
                                                        "method": { "type": "string", "minLength": 1 }
                                                    }
                                                }
                                            }
                                        }
                                    }
                                }
                            }
                        }
                    }
                }
            }
        }"#,
        valid_with_unknown_json: r#"{"apiVersion":"gateway.networking.k8s.io/v1","kind":"GRPCRoute","metadata":{"name":"grpc-api"},"spec":{"__unknownField":0,"rules":[{"matches":[{"method":{"service":"orders.v1.OrderService","method":"Create"}}]}]}}"#,
        default_check: Some(("spec.rules[0].matches[0].method.type", "\"Exact\"")),
        invalid_json: r#"{"apiVersion":"gateway.networking.k8s.io/v1","kind":"GRPCRoute","metadata":{"name":"grpc-api"},"spec":{"rules":[{"matches":[{"method":{"type":"Prefix","service":"s"}}]}]}}"#,
        ratchet_unchanged_err_field: "spec.rules[0].matches[0].method.type",
    },
    // 9. Gateway API TLSRoute
    CrdCase {
        group: "gateway.networking.k8s.io",
        kind: "TLSRoute",
        schema_json: r#"{
            "type": "object",
            "required": ["spec"],
            "properties": {
                "spec": {
                    "type": "object",
                    "required": ["rules"],
                    "properties": {
                        "hostnames": { "type": "array", "items": { "type": "string", "minLength": 1 } },
                        "rules": {
                            "type": "array",
                            "minItems": 1,
                            "items": {
                                "type": "object",
                                "required": ["backendRefs"],
                                "properties": {
                                    "backendRefs": {
                                        "type": "array",
                                        "minItems": 1,
                                        "items": {
                                            "type": "object",
                                            "required": ["name", "port"],
                                            "properties": {
                                                "name": { "type": "string", "minLength": 1 },
                                                "port": { "type": "integer", "minimum": 1, "maximum": 65535 },
                                                "weight": { "type": "integer", "default": 1 }
                                            }
                                        }
                                    }
                                }
                            }
                        }
                    }
                }
            }
        }"#,
        valid_with_unknown_json: r#"{"apiVersion":"gateway.networking.k8s.io/v1alpha2","kind":"TLSRoute","metadata":{"name":"tls-passthrough"},"spec":{"__unknownField":1,"hostnames":["secure.example.com"],"rules":[{"backendRefs":[{"name":"tls-backend","port":8443}]}]}}"#,
        default_check: Some(("spec.rules[0].backendRefs[0].weight", "1")),
        invalid_json: r#"{"apiVersion":"gateway.networking.k8s.io/v1alpha2","kind":"TLSRoute","metadata":{"name":"tls-passthrough"},"spec":{"rules":[]}}"#,
        ratchet_unchanged_err_field: "spec.rules",
    },
    // 10. Gateway API ReferenceGrant
    CrdCase {
        group: "gateway.networking.k8s.io",
        kind: "ReferenceGrant",
        schema_json: r#"{
            "type": "object",
            "required": ["spec"],
            "properties": {
                "spec": {
                    "type": "object",
                    "required": ["from", "to"],
                    "properties": {
                        "from": {
                            "type": "array",
                            "minItems": 1,
                            "items": {
                                "type": "object",
                                "required": ["group", "kind", "namespace"],
                                "properties": {
                                    "group": { "type": "string" },
                                    "kind": { "type": "string", "minLength": 1 },
                                    "namespace": { "type": "string", "minLength": 1 }
                                }
                            }
                        },
                        "to": {
                            "type": "array",
                            "minItems": 1,
                            "items": {
                                "type": "object",
                                "required": ["group", "kind"],
                                "properties": {
                                    "group": { "type": "string" },
                                    "kind": { "type": "string", "minLength": 1 },
                                    "name": { "type": "string", "nullable": true }
                                }
                            }
                        }
                    }
                }
            }
        }"#,
        valid_with_unknown_json: r#"{"apiVersion":"gateway.networking.k8s.io/v1beta1","kind":"ReferenceGrant","metadata":{"name":"allow-gw"},"spec":{"__unknownField":1,"from":[{"group":"gateway.networking.k8s.io","kind":"HTTPRoute","namespace":"web"}],"to":[{"group":"","kind":"Service","name":null}]}}"#,
        default_check: None,
        invalid_json: r#"{"apiVersion":"gateway.networking.k8s.io/v1beta1","kind":"ReferenceGrant","metadata":{"name":"allow-gw"},"spec":{"from":[],"to":[{"group":"","kind":"Service"}]}}"#,
        ratchet_unchanged_err_field: "spec.from",
    },
    // 11. cert-manager Certificate
    CrdCase {
        group: "cert-manager.io",
        kind: "Certificate",
        schema_json: r#"{
            "type": "object",
            "required": ["spec"],
            "properties": {
                "spec": {
                    "type": "object",
                    "required": ["secretName", "issuerRef"],
                    "properties": {
                        "secretName": { "type": "string", "minLength": 1 },
                        "dnsNames": { "type": "array", "x-kubernetes-list-type": "set", "items": { "type": "string", "minLength": 1 } },
                        "duration": { "type": "string", "default": "2160h" },
                        "renewBefore": { "type": "string", "default": "720h" },
                        "privateKey": {
                            "type": "object",
                            "default": {},
                            "properties": {
                                "algorithm": { "type": "string", "enum": ["RSA", "ECDSA", "Ed25519"], "default": "RSA" },
                                "size": { "type": "integer", "enum": [256, 384, 521, 2048, 4096], "default": 2048 }
                            }
                        },
                        "issuerRef": {
                            "type": "object",
                            "required": ["name"],
                            "properties": {
                                "name": { "type": "string", "minLength": 1 },
                                "kind": { "type": "string", "default": "Issuer" },
                                "group": { "type": "string", "default": "cert-manager.io" }
                            }
                        },
                        "notAfter": { "type": "string", "format": "date-time" },
                        "caBundle": { "type": "string", "format": "byte" }
                    }
                }
            }
        }"#,
        valid_with_unknown_json: r#"{"apiVersion":"cert-manager.io/v1","kind":"Certificate","metadata":{"name":"tls-cert"},"spec":{"__unknownField":1,"secretName":"tls-secret","dnsNames":["a.example.com","b.example.com"],"issuerRef":{"name":"le-prod"},"notAfter":"2027-01-01T00:00:00Z","caBundle":"SGVsbG8="}}"#,
        default_check: Some(("spec.privateKey.algorithm", "\"RSA\"")),
        invalid_json: r#"{"apiVersion":"cert-manager.io/v1","kind":"Certificate","metadata":{"name":"tls-cert"},"spec":{"secretName":"tls-secret","issuerRef":{"name":"le-prod"},"notAfter":"not-rfc3339","caBundle":"not*base64"}}"#,
        ratchet_unchanged_err_field: "spec.notAfter",
    },
    // 12. cert-manager Issuer (oneOf)
    CrdCase {
        group: "cert-manager.io",
        kind: "Issuer",
        schema_json: r#"{
            "type": "object",
            "required": ["spec"],
            "properties": {
                "spec": {
                    "type": "object",
                    "oneOf": [
                        { "required": ["acme"] },
                        { "required": ["selfSigned"] },
                        { "required": ["ca"] }
                    ],
                    "properties": {
                        "acme": {
                            "type": "object",
                            "required": ["server"],
                            "properties": {
                                "server": { "type": "string", "pattern": "^https://" },
                                "email": { "type": "string" }
                            }
                        },
                        "selfSigned": { "type": "object", "properties": { "crlDistributionPoints": { "type": "array", "items": { "type": "string" } } } },
                        "ca": { "type": "object", "required": ["secretName"], "properties": { "secretName": { "type": "string", "minLength": 1 } } }
                    }
                }
            }
        }"#,
        valid_with_unknown_json: r#"{"apiVersion":"cert-manager.io/v1","kind":"Issuer","metadata":{"name":"le"},"spec":{"__unknownField":1,"acme":{"server":"https://acme-v02.api.letsencrypt.org/directory","email":"ops@example.com"}}}"#,
        default_check: None,
        invalid_json: r#"{"apiVersion":"cert-manager.io/v1","kind":"Issuer","metadata":{"name":"le"},"spec":{"acme":{"server":"https://example.com"},"selfSigned":{}}}"#,
        ratchet_unchanged_err_field: "spec",
    },
    // 13. cert-manager ClusterIssuer
    CrdCase {
        group: "cert-manager.io",
        kind: "ClusterIssuer",
        schema_json: r#"{
            "type": "object",
            "required": ["spec"],
            "properties": {
                "spec": {
                    "type": "object",
                    "properties": {
                        "ca": { "type": "object", "required": ["secretName"], "properties": { "secretName": { "type": "string", "minLength": 1 } } },
                        "selfSigned": { "type": "object", "properties": {} }
                    }
                }
            }
        }"#,
        valid_with_unknown_json: r#"{"apiVersion":"cert-manager.io/v1","kind":"ClusterIssuer","metadata":{"name":"root-ca"},"spec":{"__unknownField":1,"ca":{"secretName":"root-ca-key"}}}"#,
        default_check: None,
        invalid_json: r#"{"apiVersion":"cert-manager.io/v1","kind":"ClusterIssuer","metadata":{"name":"root-ca"},"spec":{"ca":{"secretName":""}}}"#,
        ratchet_unchanged_err_field: "spec.ca.secretName",
    },
    // 14. cert-manager Order
    CrdCase {
        group: "acme.cert-manager.io",
        kind: "Order",
        schema_json: r#"{
            "type": "object",
            "required": ["spec"],
            "properties": {
                "spec": {
                    "type": "object",
                    "required": ["request", "issuerRef"],
                    "properties": {
                        "request": { "type": "string", "format": "byte" },
                        "dnsNames": { "type": "array", "items": { "type": "string" } },
                        "issuerRef": { "type": "object", "required": ["name"], "properties": { "name": { "type": "string", "minLength": 1 } } }
                    }
                }
            }
        }"#,
        valid_with_unknown_json: r#"{"apiVersion":"acme.cert-manager.io/v1","kind":"Order","metadata":{"name":"ord-1"},"spec":{"__unknownField":1,"request":"Q1NS","dnsNames":["a.example.com"],"issuerRef":{"name":"le"}}}"#,
        default_check: None,
        invalid_json: r#"{"apiVersion":"acme.cert-manager.io/v1","kind":"Order","metadata":{"name":"ord-1"},"spec":{"request":"bad!base64!","issuerRef":{"name":"le"}}}"#,
        ratchet_unchanged_err_field: "spec.request",
    },
    // 15. cert-manager Challenge
    CrdCase {
        group: "acme.cert-manager.io",
        kind: "Challenge",
        schema_json: r#"{
            "type": "object",
            "required": ["spec"],
            "properties": {
                "spec": {
                    "type": "object",
                    "required": ["url", "type", "token", "key", "dnsName"],
                    "properties": {
                        "url": { "type": "string", "pattern": "^https://" },
                        "type": { "type": "string", "enum": ["HTTP-01", "DNS-01"] },
                        "token": { "type": "string", "minLength": 1 },
                        "key": { "type": "string", "minLength": 1 },
                        "dnsName": { "type": "string", "minLength": 1 },
                        "wildcard": { "type": "boolean", "default": false }
                    }
                }
            }
        }"#,
        valid_with_unknown_json: r#"{"apiVersion":"acme.cert-manager.io/v1","kind":"Challenge","metadata":{"name":"ch-1"},"spec":{"__unknownField":1,"url":"https://acme.example/ch/1","type":"DNS-01","token":"tok","key":"key","dnsName":"example.com"}}"#,
        default_check: Some(("spec.wildcard", "false")),
        invalid_json: r#"{"apiVersion":"acme.cert-manager.io/v1","kind":"Challenge","metadata":{"name":"ch-1"},"spec":{"url":"http://insecure","type":"TLS-ALPN-01","token":"t","key":"k","dnsName":"example.com"}}"#,
        ratchet_unchanged_err_field: "spec.type",
    },
    // 16. Prometheus ServiceMonitor (x-kubernetes-int-or-string)
    CrdCase {
        group: "monitoring.coreos.com",
        kind: "ServiceMonitor",
        schema_json: r#"{
            "type": "object",
            "required": ["spec"],
            "properties": {
                "spec": {
                    "type": "object",
                    "required": ["selector", "endpoints"],
                    "properties": {
                        "selector": {
                            "type": "object",
                            "properties": {
                                "matchLabels": { "type": "object", "additionalProperties": { "type": "string" } }
                            }
                        },
                        "endpoints": {
                            "type": "array",
                            "minItems": 1,
                            "items": {
                                "type": "object",
                                "properties": {
                                    "port": { "type": "string" },
                                    "targetPort": { "x-kubernetes-int-or-string": true, "anyOf": [{"type": "integer"}, {"type": "string"}] },
                                    "interval": { "type": "string", "pattern": "^[0-9]+(ms|s|m|h)$", "default": "30s" },
                                    "path": { "type": "string", "default": "/metrics" }
                                }
                            }
                        }
                    }
                }
            }
        }"#,
        valid_with_unknown_json: r#"{"apiVersion":"monitoring.coreos.com/v1","kind":"ServiceMonitor","metadata":{"name":"api-sm"},"spec":{"__unknownField":1,"selector":{"matchLabels":{"app":"api"}},"endpoints":[{"targetPort":9090},{"targetPort":"metrics"}]}}"#,
        default_check: Some(("spec.endpoints[0].path", "\"/metrics\"")),
        invalid_json: r#"{"apiVersion":"monitoring.coreos.com/v1","kind":"ServiceMonitor","metadata":{"name":"api-sm"},"spec":{"selector":{},"endpoints":[{"targetPort":true,"interval":"forever"}]}}"#,
        ratchet_unchanged_err_field: "spec.endpoints[0].interval",
    },
    // 17. Prometheus PodMonitor
    CrdCase {
        group: "monitoring.coreos.com",
        kind: "PodMonitor",
        schema_json: r#"{
            "type": "object",
            "required": ["spec"],
            "properties": {
                "spec": {
                    "type": "object",
                    "required": ["selector", "podMetricsEndpoints"],
                    "properties": {
                        "selector": { "type": "object", "properties": { "matchLabels": { "type": "object", "additionalProperties": { "type": "string" } } } },
                        "podMetricsEndpoints": {
                            "type": "array",
                            "minItems": 1,
                            "items": {
                                "type": "object",
                                "properties": {
                                    "port": { "type": "string" },
                                    "scheme": { "type": "string", "enum": ["http", "https"], "default": "http" }
                                }
                            }
                        }
                    }
                }
            }
        }"#,
        valid_with_unknown_json: r#"{"apiVersion":"monitoring.coreos.com/v1","kind":"PodMonitor","metadata":{"name":"worker-pm"},"spec":{"__unknownField":1,"selector":{"matchLabels":{"app":"worker"}},"podMetricsEndpoints":[{"port":"metrics"}]}}"#,
        default_check: Some(("spec.podMetricsEndpoints[0].scheme", "\"http\"")),
        invalid_json: r#"{"apiVersion":"monitoring.coreos.com/v1","kind":"PodMonitor","metadata":{"name":"worker-pm"},"spec":{"selector":{},"podMetricsEndpoints":[{"scheme":"ftp"}]}}"#,
        ratchet_unchanged_err_field: "spec.podMetricsEndpoints[0].scheme",
    },
    // 18. Prometheus PrometheusRule
    CrdCase {
        group: "monitoring.coreos.com",
        kind: "PrometheusRule",
        schema_json: r#"{
            "type": "object",
            "required": ["spec"],
            "properties": {
                "spec": {
                    "type": "object",
                    "properties": {
                        "groups": {
                            "type": "array",
                            "x-kubernetes-list-type": "map",
                            "x-kubernetes-list-map-keys": ["name"],
                            "items": {
                                "type": "object",
                                "required": ["name", "rules"],
                                "properties": {
                                    "name": { "type": "string", "minLength": 1 },
                                    "interval": { "type": "string", "default": "30s" },
                                    "rules": {
                                        "type": "array",
                                        "items": {
                                            "type": "object",
                                            "required": ["expr"],
                                            "properties": {
                                                "alert": { "type": "string" },
                                                "record": { "type": "string" },
                                                "expr": { "x-kubernetes-int-or-string": true },
                                                "labels": { "type": "object", "additionalProperties": { "type": "string" } }
                                            }
                                        }
                                    }
                                }
                            }
                        }
                    }
                }
            }
        }"#,
        valid_with_unknown_json: r#"{"apiVersion":"monitoring.coreos.com/v1","kind":"PrometheusRule","metadata":{"name":"slo-alerts"},"spec":{"__unknownField":1,"groups":[{"name":"api","rules":[{"alert":"HighErrorRate","expr":"rate(err[5m]) > 0.05","labels":{"severity":"critical"}},{"alert":"AlwaysOn","expr":1}]}]}}"#,
        default_check: Some(("spec.groups[0].interval", "\"30s\"")),
        invalid_json: r#"{"apiVersion":"monitoring.coreos.com/v1","kind":"PrometheusRule","metadata":{"name":"slo-alerts"},"spec":{"groups":[{"name":"api","rules":[{"expr":["invalid"]}]}]}}"#,
        ratchet_unchanged_err_field: "spec.groups[0].rules[0].expr",
    },
    // 19. Prometheus AlertmanagerConfig
    CrdCase {
        group: "monitoring.coreos.com",
        kind: "AlertmanagerConfig",
        schema_json: r#"{
            "type": "object",
            "required": ["spec"],
            "properties": {
                "spec": {
                    "type": "object",
                    "properties": {
                        "route": {
                            "type": "object",
                            "properties": {
                                "receiver": { "type": "string", "minLength": 1 },
                                "groupWait": { "type": "string", "default": "30s" },
                                "groupInterval": { "type": "string", "default": "5m" }
                            }
                        },
                        "receivers": {
                            "type": "array",
                            "x-kubernetes-list-type": "map",
                            "x-kubernetes-list-map-keys": ["name"],
                            "items": {
                                "type": "object",
                                "required": ["name"],
                                "properties": {
                                    "name": { "type": "string", "minLength": 1 }
                                }
                            }
                        }
                    }
                }
            }
        }"#,
        valid_with_unknown_json: r#"{"apiVersion":"monitoring.coreos.com/v1alpha1","kind":"AlertmanagerConfig","metadata":{"name":"pager"},"spec":{"__unknownField":1,"route":{"receiver":"ops"},"receivers":[{"name":"ops"}]}}"#,
        default_check: Some(("spec.route.groupWait", "\"30s\"")),
        invalid_json: r#"{"apiVersion":"monitoring.coreos.com/v1alpha1","kind":"AlertmanagerConfig","metadata":{"name":"pager"},"spec":{"receivers":[{"name":"dup"},{"name":"dup"}]}}"#,
        ratchet_unchanged_err_field: "spec.receivers[1]",
    },
    // 20. Traefik IngressRoute
    CrdCase {
        group: "traefik.io",
        kind: "IngressRoute",
        schema_json: r#"{
            "type": "object",
            "required": ["spec"],
            "properties": {
                "spec": {
                    "type": "object",
                    "required": ["routes"],
                    "properties": {
                        "entryPoints": { "type": "array", "items": { "type": "string" } },
                        "routes": {
                            "type": "array",
                            "minItems": 1,
                            "items": {
                                "type": "object",
                                "required": ["kind", "match"],
                                "properties": {
                                    "kind": { "type": "string", "enum": ["Rule"] },
                                    "match": { "type": "string", "minLength": 1 },
                                    "priority": { "type": "integer", "format": "int32", "default": 0 },
                                    "services": {
                                        "type": "array",
                                        "items": {
                                            "type": "object",
                                            "required": ["name"],
                                            "properties": {
                                                "name": { "type": "string" },
                                                "port": { "x-kubernetes-int-or-string": true }
                                            }
                                        }
                                    }
                                }
                            }
                        }
                    }
                }
            }
        }"#,
        valid_with_unknown_json: r#"{"apiVersion":"traefik.io/v1alpha1","kind":"IngressRoute","metadata":{"name":"web"},"spec":{"__unknownField":1,"entryPoints":["websecure"],"routes":[{"kind":"Rule","match":"Host(`app.example.com`)","services":[{"name":"app","port":8080}]}]}}"#,
        default_check: Some(("spec.routes[0].priority", "0")),
        invalid_json: r#"{"apiVersion":"traefik.io/v1alpha1","kind":"IngressRoute","metadata":{"name":"web"},"spec":{"routes":[{"kind":"Wrong","match":""}]}}"#,
        ratchet_unchanged_err_field: "spec.routes[0].kind",
    },
    // 21. Traefik Middleware (x-kubernetes-preserve-unknown-fields plugin config)
    CrdCase {
        group: "traefik.io",
        kind: "Middleware",
        schema_json: r#"{
            "type": "object",
            "required": ["spec"],
            "properties": {
                "spec": {
                    "type": "object",
                    "properties": {
                        "rateLimit": {
                            "type": "object",
                            "properties": {
                                "average": { "type": "integer", "format": "int64", "minimum": 0 },
                                "burst": { "type": "integer", "format": "int64", "minimum": 1, "default": 1 }
                            }
                        },
                        "plugin": {
                            "type": "object",
                            "additionalProperties": { "type": "object", "x-kubernetes-preserve-unknown-fields": true }
                        }
                    }
                }
            }
        }"#,
        valid_with_unknown_json: r#"{"apiVersion":"traefik.io/v1alpha1","kind":"Middleware","metadata":{"name":"rl"},"spec":{"__unknownField":1,"rateLimit":{"average":100},"plugin":{"myPlugin":{"arbitraryNested":{"x":123}}}}}"#,
        default_check: Some(("spec.rateLimit.burst", "1")),
        invalid_json: r#"{"apiVersion":"traefik.io/v1alpha1","kind":"Middleware","metadata":{"name":"rl"},"spec":{"rateLimit":{"average":-1,"burst":0}}}"#,
        ratchet_unchanged_err_field: "spec.rateLimit.average",
    },
    // 22. ExternalSecrets ExternalSecret
    CrdCase {
        group: "external-secrets.io",
        kind: "ExternalSecret",
        schema_json: r#"{
            "type": "object",
            "required": ["spec"],
            "properties": {
                "spec": {
                    "type": "object",
                    "required": ["secretStoreRef", "target"],
                    "properties": {
                        "refreshInterval": { "type": "string", "default": "1h" },
                        "secretStoreRef": {
                            "type": "object",
                            "required": ["name"],
                            "properties": {
                                "name": { "type": "string", "minLength": 1 },
                                "kind": { "type": "string", "enum": ["SecretStore", "ClusterSecretStore"], "default": "SecretStore" }
                            }
                        },
                        "target": {
                            "type": "object",
                            "properties": {
                                "creationPolicy": { "type": "string", "enum": ["Owner", "Orphan", "Merge", "None"], "default": "Owner" }
                            }
                        },
                        "data": {
                            "type": "array",
                            "x-kubernetes-list-type": "map",
                            "x-kubernetes-list-map-keys": ["secretKey"],
                            "items": {
                                "type": "object",
                                "required": ["secretKey", "remoteRef"],
                                "properties": {
                                    "secretKey": { "type": "string", "minLength": 1 },
                                    "remoteRef": {
                                        "type": "object",
                                        "required": ["key"],
                                        "properties": { "key": { "type": "string", "minLength": 1 } }
                                    }
                                }
                            }
                        }
                    }
                }
            }
        }"#,
        valid_with_unknown_json: r#"{"apiVersion":"external-secrets.io/v1beta1","kind":"ExternalSecret","metadata":{"name":"db-creds"},"spec":{"__unknownField":1,"secretStoreRef":{"name":"vault"},"target":{},"data":[{"secretKey":"password","remoteRef":{"key":"secret/db"}}]}}"#,
        default_check: Some(("spec.refreshInterval", "\"1h\"")),
        invalid_json: r#"{"apiVersion":"external-secrets.io/v1beta1","kind":"ExternalSecret","metadata":{"name":"db-creds"},"spec":{"secretStoreRef":{"name":"vault","kind":"InvalidKind"},"target":{}}}"#,
        ratchet_unchanged_err_field: "spec.secretStoreRef.kind",
    },
    // 23. ExternalSecrets SecretStore
    CrdCase {
        group: "external-secrets.io",
        kind: "SecretStore",
        schema_json: r#"{
            "type": "object",
            "required": ["spec"],
            "properties": {
                "spec": {
                    "type": "object",
                    "required": ["provider"],
                    "properties": {
                        "retrySettings": {
                            "type": "object",
                            "default": {},
                            "properties": {
                                "maxRetries": { "type": "integer", "minimum": 0, "default": 5 }
                            }
                        },
                        "provider": {
                            "type": "object",
                            "minProperties": 1,
                            "properties": {
                                "vault": { "type": "object", "required": ["server"], "properties": { "server": { "type": "string", "minLength": 1 } } },
                                "aws": { "type": "object", "required": ["region"], "properties": { "region": { "type": "string", "minLength": 1 } } }
                            }
                        }
                    }
                }
            }
        }"#,
        valid_with_unknown_json: r#"{"apiVersion":"external-secrets.io/v1beta1","kind":"SecretStore","metadata":{"name":"vault-store"},"spec":{"__unknownField":1,"provider":{"vault":{"server":"https://vault.internal"}}}}"#,
        default_check: Some(("spec.retrySettings.maxRetries", "5")),
        invalid_json: r#"{"apiVersion":"external-secrets.io/v1beta1","kind":"SecretStore","metadata":{"name":"vault-store"},"spec":{"provider":{}}}"#,
        ratchet_unchanged_err_field: "spec.provider",
    },
    // 24. ArgoCD Application
    CrdCase {
        group: "argoproj.io",
        kind: "Application",
        schema_json: r#"{
            "type": "object",
            "required": ["spec"],
            "properties": {
                "spec": {
                    "type": "object",
                    "required": ["destination", "project"],
                    "properties": {
                        "project": { "type": "string", "default": "default" },
                        "destination": {
                            "type": "object",
                            "properties": {
                                "server": { "type": "string" },
                                "namespace": { "type": "string" }
                            }
                        },
                        "source": {
                            "type": "object",
                            "required": ["repoURL"],
                            "properties": {
                                "repoURL": { "type": "string", "minLength": 1 },
                                "targetRevision": { "type": "string", "default": "HEAD" },
                                "helm": {
                                    "type": "object",
                                    "properties": {
                                        "valuesObject": { "type": "object", "x-kubernetes-preserve-unknown-fields": true }
                                    }
                                }
                            }
                        }
                    }
                }
            }
        }"#,
        valid_with_unknown_json: r#"{"apiVersion":"argoproj.io/v1alpha1","kind":"Application","metadata":{"name":"guestbook"},"spec":{"__unknownField":1,"destination":{"server":"https://kubernetes.default.svc","namespace":"default"},"source":{"repoURL":"https://github.com/org/repo","helm":{"valuesObject":{"replicaCount":3,"nested":{"ok":true}}}}}}"#,
        default_check: Some(("spec.project", "\"default\"")),
        invalid_json: r#"{"apiVersion":"argoproj.io/v1alpha1","kind":"Application","metadata":{"name":"guestbook"},"spec":{"project":"default","destination":{},"source":{"repoURL":""}}}"#,
        ratchet_unchanged_err_field: "spec.source.repoURL",
    },
    // 25. Velero Backup (date-time, list-type=set, nullable)
    CrdCase {
        group: "velero.io",
        kind: "Backup",
        schema_json: r#"{
            "type": "object",
            "required": ["spec"],
            "properties": {
                "spec": {
                    "type": "object",
                    "properties": {
                        "includedNamespaces": { "type": "array", "x-kubernetes-list-type": "set", "items": { "type": "string" } },
                        "ttl": { "type": "string", "default": "720h0m0s" },
                        "snapshotVolumes": { "type": "boolean", "nullable": true },
                        "scheduledDate": { "type": "string", "format": "date" }
                    }
                }
            }
        }"#,
        valid_with_unknown_json: r#"{"apiVersion":"velero.io/v1","kind":"Backup","metadata":{"name":"nightly"},"spec":{"__unknownField":1,"includedNamespaces":["prod","staging"],"snapshotVolumes":null,"scheduledDate":"2026-02-28"}}"#,
        default_check: Some(("spec.ttl", "\"720h0m0s\"")),
        invalid_json: r#"{"apiVersion":"velero.io/v1","kind":"Backup","metadata":{"name":"nightly"},"spec":{"includedNamespaces":["prod","prod"],"scheduledDate":"2026-02-29"}}"#,
        ratchet_unchanged_err_field: "spec.scheduledDate",
    },
    // 26. Cilium CiliumNetworkPolicy (multipleOf, minProperties/maxProperties, int-or-string)
    CrdCase {
        group: "cilium.io",
        kind: "CiliumNetworkPolicy",
        schema_json: r#"{
            "type": "object",
            "required": ["spec"],
            "properties": {
                "spec": {
                    "type": "object",
                    "properties": {
                        "endpointSelector": {
                            "type": "object",
                            "properties": {
                                "matchLabels": {
                                    "type": "object",
                                    "minProperties": 1,
                                    "maxProperties": 10,
                                    "additionalProperties": { "type": "string" }
                                }
                            }
                        },
                        "ingress": {
                            "type": "array",
                            "items": {
                                "type": "object",
                                "properties": {
                                    "toPorts": {
                                        "type": "array",
                                        "items": {
                                            "type": "object",
                                            "properties": {
                                                "ports": {
                                                    "type": "array",
                                                    "items": {
                                                        "type": "object",
                                                        "required": ["port"],
                                                        "properties": {
                                                            "port": { "x-kubernetes-int-or-string": true },
                                                            "protocol": { "type": "string", "enum": ["TCP", "UDP", "ANY"], "default": "ANY" }
                                                        }
                                                    }
                                                }
                                            }
                                        }
                                    }
                                }
                            }
                        },
                        "rateLimitBps": { "type": "integer", "multipleOf": 1000, "minimum": 1000 }
                    }
                }
            }
        }"#,
        valid_with_unknown_json: r#"{"apiVersion":"cilium.io/v2","kind":"CiliumNetworkPolicy","metadata":{"name":"allow-http"},"spec":{"__unknownField":1,"endpointSelector":{"matchLabels":{"app":"web"}},"ingress":[{"toPorts":[{"ports":[{"port":"80"}]}]}],"rateLimitBps":5000}}"#,
        default_check: Some(("spec.ingress[0].toPorts[0].ports[0].protocol", "\"ANY\"")),
        invalid_json: r#"{"apiVersion":"cilium.io/v2","kind":"CiliumNetworkPolicy","metadata":{"name":"allow-http"},"spec":{"endpointSelector":{"matchLabels":{}},"rateLimitBps":1500}}"#,
        ratchet_unchanged_err_field: "spec.rateLimitBps",
    },
    // 27. Calico GlobalNetworkPolicy (allOf + not + uniqueItems + int32)
    CrdCase {
        group: "crd.projectcalico.org",
        kind: "GlobalNetworkPolicy",
        schema_json: r#"{
            "type": "object",
            "required": ["spec"],
            "properties": {
                "spec": {
                    "type": "object",
                    "properties": {
                        "order": { "type": "number", "minimum": 0, "exclusiveMaximum": true, "maximum": 10000, "default": 1000.0 },
                        "selector": {
                            "type": "string",
                            "allOf": [{ "minLength": 1 }],
                            "not": { "enum": ["FORBIDDEN_SELECTOR"] }
                        },
                        "types": {
                            "type": "array",
                            "x-kubernetes-list-type": "set",
                            "items": { "type": "string", "enum": ["Ingress", "Egress"] }
                        }
                    }
                }
            }
        }"#,
        valid_with_unknown_json: r#"{"apiVersion":"crd.projectcalico.org/v1","kind":"GlobalNetworkPolicy","metadata":{"name":"deny-all"},"spec":{"__unknownField":1,"selector":"all()","types":["Ingress","Egress"]}}"#,
        default_check: Some(("spec.order", "1000.0")),
        invalid_json: r#"{"apiVersion":"crd.projectcalico.org/v1","kind":"GlobalNetworkPolicy","metadata":{"name":"deny-all"},"spec":{"order":10000,"selector":"FORBIDDEN_SELECTOR","types":["Ingress","Ingress"]}}"#,
        ratchet_unchanged_err_field: "spec.order",
    },
    // 28. Crossplane / Flux CompositeResource (x-kubernetes-embedded-resource)
    CrdCase {
        group: "platform.example.io",
        kind: "CompositeResource",
        schema_json: r#"{
            "type": "object",
            "required": ["spec"],
            "properties": {
                "spec": {
                    "type": "object",
                    "required": ["template"],
                    "properties": {
                        "replicas": { "type": "integer", "minimum": 1, "default": 1 },
                        "template": {
                            "type": "object",
                            "x-kubernetes-embedded-resource": true,
                            "x-kubernetes-preserve-unknown-fields": true
                        }
                    }
                }
            }
        }"#,
        valid_with_unknown_json: r#"{"apiVersion":"platform.example.io/v1","kind":"CompositeResource","metadata":{"name":"comp-1"},"spec":{"__unknownField":1,"template":{"apiVersion":"v1","kind":"ConfigMap","metadata":{"name":"cm-1","labels":{"k":"v"},"bogusEmbeddedMeta":1},"data":{"hello":"world"}}}}"#,
        default_check: Some(("spec.replicas", "1")),
        invalid_json: r#"{"apiVersion":"platform.example.io/v1","kind":"CompositeResource","metadata":{"name":"comp-1"},"spec":{"replicas":0,"template":{"metadata":{"name":"missing-gvk"}}}}"#,
        ratchet_unchanged_err_field: "spec.replicas",
    },
];

#[test]
fn corpus_all_28_real_world_crds_full_three_pass_pipeline() {
    assert_eq!(
        CORPUS_28_CRDS.len(),
        28,
        "corpus must cover exactly 28 CRDs"
    );
    for (idx, case) in CORPUS_28_CRDS.iter().enumerate() {
        verify_crd_case(idx, case);
    }
}

fn verify_crd_case(idx: usize, case: &CrdCase) {
    let label = format!("#{} {}/{}", idx + 1, case.group, case.kind);
    let schema = compile_crd_case(&label, case);
    let mut doc = verify_pass1_and_pass2(&label, case, &schema);
    verify_pass3_and_ratcheting(&label, case, &schema, &mut doc);
}

fn compile_crd_case(label: &str, case: &CrdCase) -> CompiledSchema {
    let props_res = JsonSchemaProps::from_json_str(case.schema_json);
    assert!(
        props_res.is_ok(),
        "[{label}] schema parse failed: {props_res:?}"
    );
    let props = props_res.expect("checked ok");
    let opts = if case.kind == "ScaledObject" {
        CompileOptions {
            crd_root: true,
            admission: Default::default(),
            scale: Some(ScaleSubresourceSpec {
                spec_replicas_path: ".spec.minReplicaCount".to_owned(),
                status_replicas_path: ".status.replicas".to_owned(),
                label_selector_path: None,
            }),
            printer_columns: vec![PrinterColumnSpec {
                name: "Ready".to_owned(),
                column_type: "string".to_owned(),
                json_path: r#".status.conditions[?(@.type=="Ready")].status"#.to_owned(),
                priority: 0,
            }],
            require_pruned_defaults: true,
        }
    } else {
        CompileOptions::default()
    };
    let schema_res = CompiledSchema::compile_with_options(&props, &opts);
    assert!(
        schema_res.is_ok(),
        "[{label}] schema compile failed: {schema_res:?}"
    );
    schema_res.expect("checked ok")
}

fn verify_pass1_and_pass2(label: &str, case: &CrdCase, schema: &CompiledSchema) -> DynDoc {
    // 1a. Pass 1 Strict mode MUST reject `spec.__unknownField`.
    let strict_err = schema
        .decode_and_prune(
            case.valid_with_unknown_json.as_bytes(),
            FieldValidation::Strict,
        )
        .expect_err("strict mode must reject __unknownField");
    let diags = strict_err
        .strict_diagnostics()
        .expect("must have strict diagnostics");
    assert!(
        diags
            .iter()
            .any(|d| d.kind == DiagnosticKind::UnknownField && d.path == ".spec.__unknownField"),
        "[{label}] expected UnknownField at .spec.__unknownField, got {diags:?}"
    );

    // 1b. Pass 1 Warn mode strips unknown field & emits warning.
    let warn_res = schema
        .decode_and_prune(
            case.valid_with_unknown_json.as_bytes(),
            FieldValidation::Warn,
        )
        .expect("warn decode");
    assert!(
        warn_res
            .warnings
            .iter()
            .any(|w| w.path == ".spec.__unknownField"),
        "[{label}] warn mode missing warning for .spec.__unknownField"
    );
    assert!(
        warn_res.doc.get_path("spec.__unknownField").is_none(),
        "[{label}] __unknownField was not pruned"
    );

    // 1c. Pass 1 Ignore mode produces identical doc with 0 warnings.
    let mut ignore_res = schema
        .decode_and_prune(
            case.valid_with_unknown_json.as_bytes(),
            FieldValidation::Ignore,
        )
        .expect("ignore decode");
    assert!(ignore_res.warnings.is_empty());
    assert_eq!(
        ignore_res.doc, warn_res.doc,
        "[{label}] ignore vs warn mismatch"
    );
    assert_eq!(
        schema.prune_doc(&ignore_res.doc).expect("prune_doc"),
        ignore_res.doc,
        "[{label}] pruning not idempotent"
    );

    if case.kind == "CompositeResource" {
        assert_eq!(
            ignore_res
                .doc
                .get_path("spec.template.metadata.bogusEmbeddedMeta")
                .and_then(ValueRef::as_i64),
            Some(1)
        );
        assert_eq!(
            ignore_res
                .doc
                .get_path("spec.template.data.hello")
                .and_then(ValueRef::as_str),
            Some("world")
        );
    }

    // 2. Pass 2 Structural Defaulting + strict idempotence check.
    schema
        .apply_defaults(&mut ignore_res.doc)
        .expect("defaults");
    if let Some((path, expected_canon)) = case.default_check {
        let val_opt = ignore_res.doc.get_path(path);
        assert!(val_opt.is_some(), "[{label}] missing defaulted path {path}");
        let val = val_opt.expect("checked some");
        let mut buf = Vec::new();
        ignore_res
            .doc
            .encode_node_canonical(val.node_id(), &mut buf);
        let actual = String::from_utf8(buf).expect("utf8");
        assert_eq!(
            actual, expected_canon,
            "[{label}] default mismatch at {path}"
        );
    }
    let mut defaulted_twice = ignore_res.doc.clone();
    schema
        .apply_defaults(&mut defaulted_twice)
        .expect("defaults 2");
    assert_eq!(
        ignore_res.doc, defaulted_twice,
        "[{label}] apply_defaults not idempotent"
    );
    ignore_res.doc
}

fn verify_pass3_and_ratcheting(
    label: &str,
    case: &CrdCase,
    schema: &CompiledSchema,
    valid_doc: &mut DynDoc,
) {
    // 3a. Pass 3 Validation MUST pass on the valid defaulted CR.
    let valid_errs = schema.validate(valid_doc);
    assert!(
        valid_errs.is_empty(),
        "[{label}] expected valid CR to pass validation, got: {:?}",
        valid_errs.as_slice()
    );

    // 3b. Pass 3 Validation MUST fail on invalid CR and produce HTTP 422 Status.
    let mut invalid_doc = DynDoc::parse_str(case.invalid_json).expect("parse invalid");
    schema.apply_defaults(&mut invalid_doc).expect("defaults");
    let invalid_errs = schema.validate(&invalid_doc);
    assert!(
        !invalid_errs.is_empty(),
        "[{label}] expected invalid CR to fail validation"
    );
    assert!(
        invalid_errs
            .iter()
            .any(|e| e.field == case.ratchet_unchanged_err_field),
        "[{label}] expected error at {}, got {:?}",
        case.ratchet_unchanged_err_field,
        invalid_errs.as_slice()
    );
    let status = invalid_errs.to_status(case.group, case.kind, "test-obj");
    assert_eq!(status.code, 422, "[{label}] expected HTTP 422 Status");
    assert_eq!(status.reason, "Invalid");

    // 3c. KEP-4008 Ratcheting: `validate_update(invalid, invalid)` MUST pass!
    let ratcheted_same = schema.validate_update(&invalid_doc, &invalid_doc);
    assert!(
        ratcheted_same.is_empty(),
        "[{label}] ratcheting must pass on identical invalid doc, got {:?}",
        ratcheted_same.as_slice()
    );

    // Unrelated metadata mutation on an invalid CR MUST still ratchet unchanged spec errors!
    let mut updated_meta = invalid_doc.clone();
    let rv = updated_meta.alloc_str("999").expect("alloc");
    updated_meta
        .set_at_path("metadata.resourceVersion", rv)
        .expect("set rv");
    let ratcheted_meta = schema.validate_update(&updated_meta, &invalid_doc);
    assert!(
        ratcheted_meta.is_empty(),
        "[{label}] metadata-only update must ratchet unchanged spec errors, got {:?}",
        ratcheted_meta.as_slice()
    );
}

#[test]
fn list_map_update_ratcheting_correlates_across_reorders() {
    let schema = CompiledSchema::from_json_str(
        r#"{
            "type": "object",
            "properties": {
                "spec": {
                    "type": "object",
                    "properties": {
                        "items": {
                            "type": "array",
                            "x-kubernetes-list-type": "map",
                            "x-kubernetes-list-map-keys": ["name"],
                            "items": {
                                "type": "object",
                                "required": ["name", "tag"],
                                "properties": {
                                    "name": { "type": "string" },
                                    "tag": { "type": "string", "pattern": "^[a-z]+$" }
                                }
                            }
                        }
                    }
                }
            }
        }"#,
    )
    .expect("compile");

    // Old doc has an invalid item ("legacy" with uppercase tag "BAD").
    let old = DynDoc::parse_str(r#"{"spec":{"items":[{"name":"legacy","tag":"BAD"}]}}"#)
        .expect("parse old");
    assert!(!schema.validate(&old).is_empty());

    // New doc prepends a valid item ("fresh") shifting "legacy" from index 0 to index 1.
    let new_ok = DynDoc::parse_str(
        r#"{"spec":{"items":[{"name":"fresh","tag":"good"},{"name":"legacy","tag":"BAD"}]}}"#,
    )
    .expect("parse new_ok");
    let errs = schema.validate_update(&new_ok, &old);
    assert!(
        errs.is_empty(),
        "reordered unchanged list-map item must be ratcheted, got {:?}",
        errs.as_slice()
    );

    // Modifying "legacy"'s tag to another invalid value ("STILL_BAD") MUST NOT ratchet.
    let new_bad = DynDoc::parse_str(
        r#"{"spec":{"items":[{"name":"fresh","tag":"good"},{"name":"legacy","tag":"STILL_BAD"}]}}"#,
    )
    .expect("parse new_bad");
    let errs_bad = schema.validate_update(&new_bad, &old);
    assert_eq!(errs_bad.len(), 1);
    assert_eq!(
        errs_bad.as_slice().first().map(|e| e.field.as_str()),
        Some("spec.items[1].tag")
    );
}
