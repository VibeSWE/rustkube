//! Integration tests for built-in schemas, SMP/name-ref lookups, ingestion, cache, validation, and explain.

use kctl_dyndoc::{DynDoc, ParseLimits, ScratchBuf, parse_json};
use kctl_openapi::{
    CACHE_MAGIC, CACHE_VERSION, FieldDescriptor, GvkRef, OpenApiErrorKind, PatchStrategy,
    SchemaRegistry, SmpDescriptor, ValidationIssueKind,
};

const DEPLOYMENT_JSON: &[u8] = br#"{
  "apiVersion": "apps/v1",
  "kind": "Deployment",
  "metadata": {"name": "web", "labels": {"app": "web"}},
  "spec": {
    "replicas": 2,
    "selector": {"matchLabels": {"app": "web"}},
    "template": {
      "metadata": {"labels": {"app": "web"}},
      "spec": {
        "serviceAccountName": "web-sa",
        "containers": [{"name": "web", "image": "nginx:1.25"}]
      }
    }
  }
}"#;

const CRD_OPENAPI_JSON: &[u8] = br##"{
  "openapi": "3.0.0",
  "info": {"title": "Example CRDs", "version": "v1"},
  "components": {
    "schemas": {
      "com.example.v1.Widget": {
        "type": "object",
        "description": "Widget is an example custom resource.",
        "x-kubernetes-group-version-kind": [
          {"group": "example.com", "version": "v1", "kind": "Widget"}
        ],
        "required": ["spec"],
        "properties": {
          "apiVersion": {"type": "string"},
          "kind": {"type": "string"},
          "spec": {
            "type": "object",
            "description": "Desired state of the Widget.",
            "required": ["size"],
            "properties": {
              "size": {"type": "integer", "description": "Widget replication size."},
              "note": {"type": "string", "description": "Free-form note."},
              "tags": {
                "type": "array",
                "description": "Widget tags merged by key.",
                "x-kubernetes-patch-strategy": "merge",
                "x-kubernetes-patch-merge-key": "key",
                "items": {
                  "type": "object",
                  "properties": {
                    "key": {"type": "string"},
                    "value": {"type": "string"}
                  }
                }
              },
              "owner": {
                "$ref": "#/components/schemas/com.example.v1.Owner"
              }
            }
          }
        }
      },
      "com.example.v1.WidgetSet": {
        "type": "object",
        "description": "WidgetSet groups Widgets.",
        "x-kubernetes-group-version-kind": [
          {"group": "example.com", "version": "v1", "kind": "WidgetSet"}
        ],
        "properties": {
          "spec": {"type": "object", "description": "WidgetSet spec."}
        }
      }
    }
  }
}"##;

fn gvk<'a>(group: &'a str, version: &'a str, kind: &'a str) -> GvkRef<'a> {
    GvkRef::new(group, version, kind)
}

fn assert_smp(
    registry: &SchemaRegistry,
    gvk: GvkRef<'_>,
    path: &str,
    strategy: PatchStrategy,
    merge_key: Option<&str>,
) {
    let expected = Some(SmpDescriptor {
        patch_strategy: strategy,
        patch_merge_key: merge_key,
    });
    assert_eq!(registry.smp(gvk, path), expected, "path `{path}`");
    assert_eq!(
        registry.patch_strategy(gvk, path),
        Some(strategy),
        "strategy path `{path}`"
    );
    assert_eq!(
        registry.patch_merge_key(gvk, path),
        merge_key,
        "merge key path `{path}`"
    );
}

fn assert_name_ref(
    registry: &SchemaRegistry,
    gvk: GvkRef<'_>,
    path: &str,
    (group, version, kind): (&str, &str, &str),
) {
    let expected = Some(GvkRef::new(group, version, kind));
    assert_eq!(registry.name_ref(gvk, path), expected, "path `{path}`");
    let spec = registry.name_ref_spec(gvk, path);
    assert!(spec.is_some(), "missing spec for `{path}`");
    if let Some(spec) = spec {
        assert_eq!(spec.target_gvk(), GvkRef::new(group, version, kind));
        assert!(
            !spec.field_path.contains('['),
            "spec path should be canonical"
        );
    }
}

fn parse_doc(input: &[u8]) -> DynDoc {
    parse_json(input, ParseLimits::default()).unwrap_or_else(|_| DynDoc::new_null())
}

#[test]
fn builtin_registry_covers_all_required_gvks() {
    let registry = SchemaRegistry::builtin();
    assert!(registry.len() >= 26);
    for (group, version, kind) in [
        ("", "v1", "Pod"),
        ("", "v1", "Service"),
        ("", "v1", "ConfigMap"),
        ("", "v1", "Secret"),
        ("", "v1", "Namespace"),
        ("", "v1", "ServiceAccount"),
        ("", "v1", "PersistentVolumeClaim"),
        ("", "v1", "PersistentVolume"),
        ("", "v1", "Node"),
        ("", "v1", "Endpoints"),
        ("", "v1", "Event"),
        ("apps", "v1", "Deployment"),
        ("apps", "v1", "StatefulSet"),
        ("apps", "v1", "DaemonSet"),
        ("apps", "v1", "ReplicaSet"),
        ("batch", "v1", "Job"),
        ("batch", "v1", "CronJob"),
        ("networking.k8s.io", "v1", "Ingress"),
        ("networking.k8s.io", "v1", "NetworkPolicy"),
        ("rbac.authorization.k8s.io", "v1", "Role"),
        ("rbac.authorization.k8s.io", "v1", "ClusterRole"),
        ("rbac.authorization.k8s.io", "v1", "RoleBinding"),
        ("rbac.authorization.k8s.io", "v1", "ClusterRoleBinding"),
        ("policy", "v1", "PodDisruptionBudget"),
        ("autoscaling", "v2", "HorizontalPodAutoscaler"),
        ("storage.k8s.io", "v1", "StorageClass"),
    ] {
        assert!(
            registry
                .field(gvk(group, version, kind), "apiVersion")
                .is_some(),
            "missing {group}/{version}/{kind}"
        );
    }
    let descriptor = registry.field(
        gvk("apps", "v1", "Deployment"),
        "spec.template.spec.containers",
    );
    assert_eq!(
        descriptor.map(|field| (
            field.name.as_str(),
            field.field_type.as_str(),
            field.required
        )),
        Some(("containers", "array", true))
    );
}

#[test]
fn builtin_smp_resolution_across_workloads_and_services() {
    let registry = SchemaRegistry::builtin();
    let deployment = gvk("apps", "v1", "Deployment");
    assert_smp(
        &registry,
        deployment,
        "spec.template.spec.containers",
        PatchStrategy::Merge,
        Some("name"),
    );
    assert_smp(
        &registry,
        deployment,
        "spec.template.spec.containers[].env[]",
        PatchStrategy::Merge,
        Some("name"),
    );
    assert_smp(
        &registry,
        deployment,
        "spec.template.spec.volumes",
        PatchStrategy::MergeRetainKeys,
        Some("name"),
    );
    assert_smp(
        &registry,
        deployment,
        "spec.template.spec.containers.volumeMounts",
        PatchStrategy::Merge,
        Some("mountPath"),
    );
    assert_smp(
        &registry,
        deployment,
        "spec.template.spec.containers.ports",
        PatchStrategy::Merge,
        Some("containerPort"),
    );
    assert_smp(
        &registry,
        deployment,
        "spec.template.spec.imagePullSecrets",
        PatchStrategy::Merge,
        Some("name"),
    );
    // Relative pod-spec path fallback keeps pod templates ergonomic.
    assert_smp(
        &registry,
        deployment,
        "containers.env",
        PatchStrategy::Merge,
        Some("name"),
    );

    assert_smp(
        &registry,
        gvk("", "v1", "Pod"),
        "spec.containers",
        PatchStrategy::Merge,
        Some("name"),
    );
    assert_smp(
        &registry,
        gvk("", "v1", "Pod"),
        "spec.containers.env",
        PatchStrategy::Merge,
        Some("name"),
    );
    assert_smp(
        &registry,
        gvk("apps", "v1", "StatefulSet"),
        "spec.template.spec.containers",
        PatchStrategy::Merge,
        Some("name"),
    );
    assert_smp(
        &registry,
        gvk("apps", "v1", "DaemonSet"),
        "spec.template.spec.volumes",
        PatchStrategy::MergeRetainKeys,
        Some("name"),
    );
    assert_smp(
        &registry,
        gvk("batch", "v1", "Job"),
        "spec.template.spec.containers",
        PatchStrategy::Merge,
        Some("name"),
    );
    assert_smp(
        &registry,
        gvk("batch", "v1", "CronJob"),
        "spec.jobTemplate.spec.template.spec.containers",
        PatchStrategy::Merge,
        Some("name"),
    );
    assert_smp(
        &registry,
        gvk("", "v1", "Service"),
        "spec.ports",
        PatchStrategy::Merge,
        Some("port"),
    );
    assert_smp(
        &registry,
        gvk("", "v1", "ServiceAccount"),
        "secrets",
        PatchStrategy::Merge,
        Some("name"),
    );
    assert_eq!(
        registry.patch_strategy(gvk("", "v1", "Service"), "spec.ports"),
        Some(PatchStrategy::Merge)
    );
    assert_eq!(
        registry.smp(gvk("", "v1", "Service"), "spec.selector"),
        None
    );
}

#[test]
fn builtin_retain_keys_schema_paths_cover_volume_and_env_sources() {
    let registry = SchemaRegistry::builtin();
    let deployment = gvk("apps", "v1", "Deployment");
    assert_smp(
        &registry,
        deployment,
        "spec.strategy",
        PatchStrategy::MergeRetainKeys,
        None,
    );
    for path in [
        "spec.template.spec.volumes.hostPath",
        "spec.template.spec.volumes.emptyDir",
        "spec.template.spec.volumes.configMap",
        "spec.template.spec.containers.env.valueFrom",
        "spec.template.spec.containers.env.valueFrom.configMapKeyRef",
        "spec.template.spec.containers.env.valueFrom.secretKeyRef",
    ] {
        assert!(
            registry.field(deployment, path).is_some(),
            "missing built-in schema path `{path}`"
        );
    }
    assert_eq!(PatchStrategy::MergeRetainKeys.as_str(), "merge,retainKeys");
}

#[test]
fn builtin_name_ref_specs_cover_kustomize_targets() {
    let registry = SchemaRegistry::builtin();
    let deployment = gvk("apps", "v1", "Deployment");
    let pod = gvk("", "v1", "Pod");
    let cronjob = gvk("batch", "v1", "CronJob");

    assert_name_ref(
        &registry,
        deployment,
        "spec.template.spec.volumes[].configMap.name",
        ("", "v1", "ConfigMap"),
    );
    assert_name_ref(
        &registry,
        pod,
        "spec.volumes[].secret.secretName",
        ("", "v1", "Secret"),
    );
    assert_name_ref(
        &registry,
        deployment,
        "spec.template.spec.volumes[].projected.sources[].configMap.name",
        ("", "v1", "ConfigMap"),
    );
    assert_name_ref(
        &registry,
        deployment,
        "spec.template.spec.volumes[].projected.sources[].secret.name",
        ("", "v1", "Secret"),
    );
    assert_name_ref(
        &registry,
        deployment,
        "spec.template.spec.containers[].envFrom[].configMapRef.name",
        ("", "v1", "ConfigMap"),
    );
    assert_name_ref(
        &registry,
        deployment,
        "spec.template.spec.containers[].envFrom[].secretRef.name",
        ("", "v1", "Secret"),
    );
    assert_name_ref(
        &registry,
        deployment,
        "spec.template.spec.containers[].env[].valueFrom.configMapKeyRef.name",
        ("", "v1", "ConfigMap"),
    );
    assert_name_ref(
        &registry,
        deployment,
        "spec.template.spec.containers[].env[].valueFrom.secretKeyRef.name",
        ("", "v1", "Secret"),
    );
    assert_name_ref(
        &registry,
        deployment,
        "spec.template.spec.imagePullSecrets[].name",
        ("", "v1", "Secret"),
    );
    assert_name_ref(
        &registry,
        deployment,
        "spec.template.spec.serviceAccountName",
        ("", "v1", "ServiceAccount"),
    );
    assert_name_ref(
        &registry,
        deployment,
        "serviceAccountName",
        ("", "v1", "ServiceAccount"),
    );
    assert_name_ref(
        &registry,
        cronjob,
        "spec.jobTemplate.spec.template.spec.volumes[].configMap.name",
        ("", "v1", "ConfigMap"),
    );
    assert_name_ref(
        &registry,
        gvk("networking.k8s.io", "v1", "Ingress"),
        "spec.defaultBackend.service.name",
        ("", "v1", "Service"),
    );
    assert_name_ref(
        &registry,
        gvk("networking.k8s.io", "v1", "Ingress"),
        "spec.rules[].http.paths[].backend.service.name",
        ("", "v1", "Service"),
    );
    assert_name_ref(
        &registry,
        gvk("rbac.authorization.k8s.io", "v1", "RoleBinding"),
        "roleRef.name",
        ("rbac.authorization.k8s.io", "v1", "Role"),
    );
    assert_name_ref(
        &registry,
        gvk("rbac.authorization.k8s.io", "v1", "RoleBinding"),
        "subjects[].name",
        ("", "v1", "ServiceAccount"),
    );
    assert_name_ref(
        &registry,
        gvk("rbac.authorization.k8s.io", "v1", "ClusterRoleBinding"),
        "roleRef.name",
        ("rbac.authorization.k8s.io", "v1", "ClusterRole"),
    );
    assert_name_ref(
        &registry,
        gvk("autoscaling", "v2", "HorizontalPodAutoscaler"),
        "spec.scaleTargetRef.name",
        ("apps", "v1", "Deployment"),
    );
    let all_deployment_refs = registry.name_refs(deployment).count();
    assert!(all_deployment_refs >= 12);
}

#[test]
fn live_openapi_v3_ingestion_extracts_crd_schema_and_smp() {
    let mut registry = SchemaRegistry::builtin();
    let loaded = registry.load_openapi_v3_json(CRD_OPENAPI_JSON);
    assert_eq!(loaded.ok(), Some(2));
    let widget = gvk("example.com", "v1", "Widget");
    let root = registry.field(widget, "spec");
    assert_eq!(
        root.map(|field: &FieldDescriptor| (
            field.field_type.as_str(),
            field.required,
            field.description.as_str()
        )),
        Some(("object", true, "Desired state of the Widget."))
    );
    assert_eq!(
        registry
            .field(widget, "spec.size")
            .map(|field| field.field_type.as_str()),
        Some("integer")
    );
    assert_eq!(
        registry
            .field(widget, "spec.owner")
            .and_then(|field| field.target_schema.as_deref()),
        Some("com.example.v1.Owner")
    );
    assert_smp(
        &registry,
        widget,
        "spec.tags",
        PatchStrategy::Merge,
        Some("key"),
    );
    assert_eq!(
        registry
            .field(widget, "spec.tags")
            .map(|field| field.field_type.as_str()),
        Some("array")
    );
    assert!(
        registry
            .field(gvk("example.com", "v1", "WidgetSet"), "spec")
            .is_some()
    );
}

#[test]
fn live_openapi_v3_ingestion_recognizes_retain_keys_wire_strategy() {
    let mut registry = SchemaRegistry::new();
    let loaded = registry.load_openapi_v3_json(
        br##"{
      "openapi": "3.0.0",
      "components": {
        "schemas": {
          "apps.v1.Deployment": {
            "type": "object",
            "x-kubernetes-group-version-kind": [
              {"group": "apps", "version": "v1", "kind": "Deployment"}
            ],
            "properties": {
              "spec": {
                "type": "object",
                "properties": {
                  "strategy": {
                    "type": "object",
                    "x-kubernetes-patch-strategy": "retainKeys",
                    "properties": {
                      "type": {"type": "string"},
                      "rollingUpdate": {"type": "object"}
                    }
                  },
                  "template": {
                    "type": "object",
                    "properties": {
                      "spec": {
                        "type": "object",
                        "properties": {
                          "volumes": {
                            "type": "array",
                            "x-kubernetes-patch-strategy": "merge,retainKeys",
                            "x-kubernetes-patch-merge-key": "name",
                            "items": {
                              "type": "object",
                              "properties": {"name": {"type": "string"}}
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
      }
    }"##,
    );
    assert_eq!(loaded.ok(), Some(1));
    let deployment = gvk("apps", "v1", "Deployment");
    assert_smp(
        &registry,
        deployment,
        "spec.strategy",
        PatchStrategy::MergeRetainKeys,
        None,
    );
    assert_smp(
        &registry,
        deployment,
        "spec.template.spec.volumes",
        PatchStrategy::MergeRetainKeys,
        Some("name"),
    );
}

#[test]
fn live_openapi_v3_ingestion_rejects_bad_documents() {
    let mut registry = SchemaRegistry::new();
    let bad_json = registry.load_openapi_v3_json(b"{not json");
    assert!(bad_json.is_err());
    assert_eq!(
        bad_json.err().map(|error| error.kind()),
        Some(OpenApiErrorKind::InvalidJson)
    );
    let missing = registry.load_openapi_v3_json(br#"{"openapi":"3.0.0"}"#);
    assert!(missing.is_err());
    assert_eq!(
        missing.err().map(|error| error.kind()),
        Some(OpenApiErrorKind::InvalidSchema)
    );
}

#[test]
fn binary_cache_round_trip_preserves_schemas_smp_and_name_refs() {
    let mut registry = SchemaRegistry::builtin();
    assert_eq!(
        registry.load_openapi_v3_json(CRD_OPENAPI_JSON).ok(),
        Some(2)
    );
    let mut encoded = ScratchBuf::new();
    registry.encode_cache(&mut encoded);
    let bytes = encoded.as_slice();
    assert!(bytes.starts_with(CACHE_MAGIC));
    assert_eq!(bytes.get(CACHE_MAGIC.len()).copied(), Some(CACHE_VERSION));

    let decoded = SchemaRegistry::decode_cache(bytes);
    assert!(decoded.is_ok());
    let decoded = match decoded {
        Ok(value) => value,
        Err(_) => SchemaRegistry::new(),
    };
    assert_eq!(decoded.len(), registry.len());
    let widget = gvk("example.com", "v1", "Widget");
    assert_smp(
        &decoded,
        widget,
        "spec.tags",
        PatchStrategy::Merge,
        Some("key"),
    );
    assert_smp(
        &decoded,
        gvk("apps", "v1", "Deployment"),
        "spec.template.spec.containers",
        PatchStrategy::Merge,
        Some("name"),
    );
    assert_name_ref(
        &decoded,
        gvk("apps", "v1", "Deployment"),
        "spec.template.spec.volumes[].configMap.name",
        ("", "v1", "ConfigMap"),
    );
    let mut reencoded = ScratchBuf::new();
    decoded.encode_cache(&mut reencoded);
    assert_eq!(reencoded.as_slice(), bytes);

    let corrupt = SchemaRegistry::decode_cache(b"BAD!");
    assert_eq!(
        corrupt.err().map(|error| error.kind()),
        Some(OpenApiErrorKind::InvalidCache)
    );
    let truncated = SchemaRegistry::decode_cache(bytes.get(..10).unwrap_or(&[]));
    assert_eq!(
        truncated.err().map(|error| error.kind()),
        Some(OpenApiErrorKind::InvalidCache)
    );
}

#[test]
fn validate_accepts_valid_objects_and_reports_type_mismatches() {
    let registry = SchemaRegistry::builtin();
    let valid = parse_doc(DEPLOYMENT_JSON);
    assert_eq!(
        registry
            .validate_object(&valid, true)
            .map(|issues| issues.len())
            .ok(),
        Some(0)
    );

    let invalid_type = parse_doc(
        br#"{
          "apiVersion": "v1",
          "kind": "Pod",
          "metadata": {"name": "bad"},
          "spec": {
            "containers": [
              {"name": "web", "ports": [{"containerPort": "8080"}]}
            ]
          }
        }"#,
    );
    let issues = registry
        .validate_object(&invalid_type, false)
        .unwrap_or_default();
    let mismatch = issues
        .iter()
        .find(|issue| issue.path == "spec.containers[0].ports[0].containerPort");
    assert_eq!(
        mismatch.map(|issue| issue.kind),
        Some(ValidationIssueKind::TypeMismatch)
    );

    let missing_required =
        parse_doc(br#"{"apiVersion":"v1","kind":"Pod","metadata":{"name":"empty"},"spec":{}}"#);
    let issues = registry
        .validate_object(&missing_required, false)
        .unwrap_or_default();
    assert!(issues.iter().any(|issue| {
        issue.kind == ValidationIssueKind::MissingRequiredField && issue.path == "spec.containers"
    }));
}

#[test]
fn validate_strict_mode_reports_unknown_fields() {
    let registry = SchemaRegistry::builtin();
    let doc = parse_doc(
        br#"{
          "apiVersion": "v1",
          "kind": "Pod",
          "metadata": {"name": "web", "mystery": true},
          "spec": {
            "bogusField": 1,
            "containers": [{"name": "web", "image": "nginx"}]
          }
        }"#,
    );
    let lenient = registry.validate_object(&doc, false).unwrap_or_default();
    assert!(lenient.is_empty());
    let strict = registry.validate_object(&doc, true).unwrap_or_default();
    assert_eq!(strict.len(), 2);
    assert!(strict.iter().any(|issue| {
        issue.kind == ValidationIssueKind::UnknownField && issue.path == "metadata.mystery"
    }));
    assert!(strict.iter().any(|issue| {
        issue.kind == ValidationIssueKind::UnknownField && issue.path == "spec.bogusField"
    }));
}

#[test]
fn validate_reports_unknown_gvk_and_invalid_identity() {
    let registry = SchemaRegistry::builtin();
    let unknown = parse_doc(br#"{"apiVersion":"example.com/v1","kind":"Missing","metadata":{}}"#);
    let result = registry.validate_object(&unknown, false);
    assert_eq!(
        result.err().map(|error| error.kind()),
        Some(OpenApiErrorKind::UnknownGvk)
    );
    let no_kind = parse_doc(br#"{"apiVersion":"v1","metadata":{}}"#);
    let result = registry.validate_object(&no_kind, false);
    assert_eq!(
        result.err().map(|error| error.kind()),
        Some(OpenApiErrorKind::InvalidObject)
    );
}

#[test]
fn explain_renders_upstream_style_resource_and_field_output() {
    let registry = SchemaRegistry::builtin();
    let deployment = gvk("apps", "v1", "Deployment");
    let mut out = ScratchBuf::new();
    assert!(registry.explain(deployment, &[], false, &mut out).is_ok());
    let text = out.as_str();
    assert!(text.contains("KIND:     Deployment"));
    assert!(text.contains("VERSION:  apps/v1"));
    assert!(text.contains("FIELD:    Deployment <Object>"));
    assert!(text.contains("DESCRIPTION:\n"));
    assert!(text.contains("FIELDS:\n"));
    assert!(text.contains("   spec\t<Object>\n"));

    assert!(
        registry
            .explain(
                deployment,
                &["spec", "template", "spec", "containers"],
                false,
                &mut out
            )
            .is_ok()
    );
    let text = out.as_str();
    assert!(text.contains("FIELD:    spec.template.spec.containers <[]Object>"));
    assert!(text.contains("FIELDS:\n"));
    assert!(text.contains("   name\t<string>\n"));
    assert!(text.contains("   image\t<string>\n"));
    assert!(text.contains("   volumeMounts\t<[]Object>\n"));
    assert!(!text.contains("mountPath\t"));

    assert!(
        registry
            .explain(
                deployment,
                &["spec", "template", "spec", "containers"],
                true,
                &mut out
            )
            .is_ok()
    );
    let text = out.as_str();
    assert!(text.contains("mountPath\t<string>"));
    assert!(text.contains("containerPort\t<integer>"));

    assert_eq!(
        registry
            .explain(
                gvk("apps", "v1", "Deployment"),
                &["spec", "missing"],
                false,
                &mut out
            )
            .err()
            .map(|error| error.kind()),
        Some(OpenApiErrorKind::UnknownFieldPath)
    );
    assert_eq!(
        registry
            .explain(gvk("", "v1", "Nope"), &[], false, &mut out)
            .err()
            .map(|error| error.kind()),
        Some(OpenApiErrorKind::UnknownGvk)
    );
}

#[test]
fn explain_renders_ingested_crd_field_descriptions() {
    let mut registry = SchemaRegistry::builtin();
    assert_eq!(
        registry.load_openapi_v3_json(CRD_OPENAPI_JSON).ok(),
        Some(2)
    );
    let widget = gvk("example.com", "v1", "Widget");
    let mut out = ScratchBuf::new();
    assert!(
        registry
            .explain(widget, &["spec", "size"], false, &mut out)
            .is_ok()
    );
    let text = out.as_str();
    assert!(text.contains("KIND:     Widget"));
    assert!(text.contains("VERSION:  example.com/v1"));
    assert!(text.contains("FIELD:    spec.size <integer>"));
    assert!(text.contains("Widget replication size."));
}

const NESTED_OPENAPI_JSON: &[u8] = br##"{
  "openapi": "3.0.0",
  "info": {"title": "Nested refs", "version": "v1"},
  "components": {
    "schemas": {
      "io.k8s.api.core.v1.Pod": {
        "type": "object",
        "x-kubernetes-group-version-kind": [
          {"group": "", "version": "v1", "kind": "Pod"}
        ],
        "properties": {
          "apiVersion": {"type": "string"},
          "kind": {"type": "string"},
          "metadata": {"type": "object"},
          "status": {
            "$ref": "#/components/schemas/io.k8s.api.core.v1.PodStatus",
            "description": "Most recently observed status of the pod."
          }
        }
      },
      "io.k8s.api.core.v1.PodStatus": {
        "type": "object",
        "description": "PodStatus represents information about the status of a pod.",
        "properties": {
          "message": {
            "type": "string",
            "description": "A human-readable message indicating details about why the pod is in this state."
          },
          "conditions": {
            "type": "array",
            "items": {"$ref": "#/components/schemas/io.k8s.api.core.v1.PodCondition"}
          }
        }
      },
      "io.k8s.api.core.v1.PodCondition": {
        "type": "object",
        "required": ["type"],
        "properties": {
          "type": {"type": "string", "description": "Condition type."},
          "status": {"type": "string", "description": "Condition status."}
        }
      },
      "com.example.v1.Thing": {
        "type": "object",
        "description": "Thing is a custom resource.",
        "x-kubernetes-group-version-kind": [
          {"group": "example.com", "version": "v1", "kind": "Thing"}
        ],
        "properties": {
          "apiVersion": {"type": "string"},
          "kind": {"type": "string"},
          "metadata": {"type": "object"},
          "spec": {
            "$ref": "#/components/schemas/com.example.v1.ThingSpec",
            "description": "Desired state of the Thing."
          }
        }
      },
      "com.example.v1.ThingSpec": {
        "type": "object",
        "description": "ThingSpec describes desired Thing state.",
        "required": ["name"],
        "properties": {
          "name": {"type": "string", "description": "Thing name."},
          "nested": {"$ref": "#/components/schemas/com.example.v1.ThingNested"},
          "labels": {
            "type": "object",
            "description": "Arbitrary labels.",
            "additionalProperties": {
              "type": "string",
              "description": "Label value."
            }
          },
          "configs": {
            "type": "object",
            "description": "Named configs.",
            "additionalProperties": {
              "$ref": "#/components/schemas/com.example.v1.ThingConfig"
            }
          }
        }
      },
      "com.example.v1.ThingNested": {
        "type": "object",
        "description": "Nested details.",
        "properties": {
          "message": {"type": "string", "description": "Nested message text."}
        }
      },
      "com.example.v1.ThingConfig": {
        "type": "object",
        "description": "Per-name configuration.",
        "required": ["enabled"],
        "properties": {
          "enabled": {"type": "boolean", "description": "Whether the config is enabled."},
          "reason": {"type": "string", "description": "Optional reason."}
        }
      },
      "com.example.v1.Node": {
        "type": "object",
        "x-kubernetes-group-version-kind": [
          {"group": "example.com", "version": "v1", "kind": "Node"}
        ],
        "properties": {
          "apiVersion": {"type": "string"},
          "kind": {"type": "string"},
          "parent": {
            "$ref": "#/components/schemas/com.example.v1.Node",
            "description": "Parent node."
          },
          "sibling": {"$ref": "#/components/schemas/com.example.v1.Node"},
          "children": {
            "type": "array",
            "items": {"$ref": "#/components/schemas/com.example.v1.Node"}
          }
        }
      }
    }
  }
}"##;

#[test]
fn nested_refs_resolve_for_lookup_explain_and_validation() {
    let mut registry = SchemaRegistry::builtin();
    assert_eq!(
        registry.load_openapi_v3_json(NESTED_OPENAPI_JSON).ok(),
        Some(3)
    );
    let pod = gvk("", "v1", "Pod");
    let message = registry.field(pod, "status.message");
    assert_eq!(
        message.map(|field| field.description.as_str()),
        Some("A human-readable message indicating details about why the pod is in this state.")
    );
    assert_eq!(
        registry
            .field(pod, "status")
            .map(|field| field.description.as_str()),
        Some("Most recently observed status of the pod.")
    );
    let mut out = ScratchBuf::new();
    assert!(registry.explain(pod, &["status"], true, &mut out).is_ok());
    let text = out.as_str();
    assert!(text.contains("FIELD:    status <Object>"), "{text}");
    assert!(text.contains("message\t<string>"), "{text}");
    assert!(text.contains("Condition type."), "{text}");

    let thing = gvk("example.com", "v1", "Thing");
    assert_eq!(
        registry
            .field(thing, "spec.nested.message")
            .map(|field| field.description.as_str()),
        Some("Nested message text.")
    );
    assert_eq!(
        registry
            .field(thing, "spec.labels")
            .map(|field| (field.field_type.as_str(), field.description.as_str())),
        Some(("object", "Arbitrary labels."))
    );
    assert_eq!(
        registry
            .field(thing, "spec.labels.anyKey")
            .map(|field| (field.field_type.as_str(), field.description.as_str())),
        Some(("string", "Label value."))
    );
    assert_eq!(
        registry
            .field(thing, "spec.configs.primary.enabled")
            .map(|field| (field.field_type.as_str(), field.description.as_str())),
        Some(("boolean", "Whether the config is enabled."))
    );
    assert!(
        registry
            .explain(thing, &["spec", "labels"], false, &mut out)
            .is_ok()
    );
    let text = out.as_str();
    assert!(
        text.contains("FIELD:    spec.labels <map[string]string>"),
        "{text}"
    );
    assert!(text.contains("Arbitrary labels."), "{text}");
    assert!(
        registry
            .explain(thing, &["spec", "configs"], true, &mut out)
            .is_ok()
    );
    let text = out.as_str();
    assert!(
        text.contains("FIELD:    spec.configs <map[string]Object>"),
        "{text}"
    );
    assert!(text.contains("Named configs."), "{text}");

    let invalid = parse_doc(
        br#"{
          "apiVersion": "example.com/v1",
          "kind": "Thing",
          "spec": {
            "nested": {"message": 7},
            "labels": {"bad": 42},
            "configs": {"primary": {"enabled": "yes"}}
          }
        }"#,
    );
    let issues = registry
        .validate_object(&invalid, false)
        .unwrap_or_default();
    for path in [
        "spec.nested.message",
        "spec.labels.bad",
        "spec.configs.primary.enabled",
    ] {
        assert!(
            issues.iter().any(|issue| {
                issue.kind == ValidationIssueKind::TypeMismatch && issue.path == path
            }),
            "missing mismatch at {path}: {issues:?}"
        );
    }
    assert!(issues.iter().any(|issue| {
        issue.kind == ValidationIssueKind::MissingRequiredField && issue.path == "spec.name"
    }));

    let strict_invalid = parse_doc(
        br#"{
          "apiVersion": "example.com/v1",
          "kind": "Thing",
          "spec": {
            "name": "demo",
            "nested": {"bogus": true}
          }
        }"#,
    );
    let issues = registry
        .validate_object(&strict_invalid, true)
        .unwrap_or_default();
    assert!(issues.iter().any(|issue| {
        issue.kind == ValidationIssueKind::UnknownField && issue.path == "spec.nested.bogus"
    }));
}

#[test]
fn explain_with_depth_limits_deployment_recursion() {
    let registry = SchemaRegistry::builtin();
    let deployment = gvk("apps", "v1", "Deployment");
    let mut out = ScratchBuf::new();

    assert!(
        registry
            .explain_with_depth(deployment, &[], true, Some(1), &mut out)
            .is_ok()
    );
    let text = out.as_str();
    assert!(text.contains("   metadata\t<Object>"), "{text}");
    assert!(text.contains("   spec\t<Object>"), "{text}");
    assert!(!text.contains("annotations\t"), "{text}");
    assert!(!text.contains("replicas\t"), "{text}");

    assert!(
        registry
            .explain_with_depth(deployment, &[], true, Some(2), &mut out)
            .is_ok()
    );
    let text = out.as_str();
    assert!(text.contains("annotations\t<Object>"), "{text}");
    assert!(text.contains("replicas\t<integer>"), "{text}");
    assert!(text.contains("template\t<Object>"), "{text}");
    assert!(!text.contains("containers\t<[]Object>"), "{text}");

    assert!(
        registry
            .explain_with_depth(deployment, &[], true, None, &mut out)
            .is_ok()
    );
    let text = out.as_str();
    assert!(text.contains("containers\t<[]Object>"), "{text}");
    assert!(text.contains("containerPort\t<integer>"), "{text}");
}

#[test]
fn explain_with_depth_limits_crd_recursion() {
    let mut registry = SchemaRegistry::builtin();
    assert_eq!(
        registry.load_openapi_v3_json(NESTED_OPENAPI_JSON).ok(),
        Some(3)
    );
    let thing = gvk("example.com", "v1", "Thing");
    let mut out = ScratchBuf::new();

    assert!(
        registry
            .explain_with_depth(thing, &[], true, Some(1), &mut out)
            .is_ok()
    );
    let text = out.as_str();
    assert!(text.contains("   spec\t<Object>"), "{text}");
    assert!(!text.contains("nested\t<Object>"), "{text}");
    assert!(!text.contains("configs\t"), "{text}");

    assert!(
        registry
            .explain_with_depth(thing, &[], true, Some(2), &mut out)
            .is_ok()
    );
    let text = out.as_str();
    assert!(text.contains("nested\t<Object>"), "{text}");
    assert!(text.contains("labels\t<map[string]string>"), "{text}");
    assert!(text.contains("configs\t<map[string]Object>"), "{text}");
    assert!(!text.contains("message\t<string>"), "{text}");

    assert!(
        registry
            .explain_with_depth(thing, &[], true, None, &mut out)
            .is_ok()
    );
    let text = out.as_str();
    assert!(text.contains("message\t<string>"), "{text}");
    assert!(text.contains("Nested message text."), "{text}");

    assert!(
        registry
            .explain_with_depth(thing, &["spec"], true, Some(2), &mut out)
            .is_ok()
    );
    let text = out.as_str();
    assert!(text.contains("message\t<string>"), "{text}");
    assert!(text.contains("Thing name."), "{text}");
}

#[test]
fn cyclic_refs_terminate_during_recursive_explain() {
    let mut registry = SchemaRegistry::builtin();
    assert_eq!(
        registry.load_openapi_v3_json(NESTED_OPENAPI_JSON).ok(),
        Some(3)
    );
    let node = gvk("example.com", "v1", "Node");
    let mut out = ScratchBuf::new();
    let started = std::time::Instant::now();
    assert!(registry.explain(node, &[], true, &mut out).is_ok());
    assert!(started.elapsed() < std::time::Duration::from_secs(1));
    let text = out.as_str();
    assert!(text.contains("FIELD:    Node <Object>"), "{text}");
    assert!(text.contains("parent\t<Object>"), "{text}");
    assert!(
        text.len() < 8192,
        "recursive explain blew up: {} bytes",
        text.len()
    );

    assert!(registry.explain(node, &["parent"], true, &mut out).is_ok());
    let text = out.as_str();
    assert!(text.contains("FIELD:    parent <Object>"), "{text}");
    assert!(text.contains("Parent node."), "{text}");
    assert!(
        text.len() < 8192,
        "recursive explain blew up: {} bytes",
        text.len()
    );
}

#[test]
fn binary_cache_round_trip_preserves_ref_lookup_and_additional_properties() {
    let mut registry = SchemaRegistry::builtin();
    assert_eq!(
        registry.load_openapi_v3_json(NESTED_OPENAPI_JSON).ok(),
        Some(3)
    );
    let mut encoded = ScratchBuf::new();
    registry.encode_cache(&mut encoded);
    let bytes = encoded.as_slice();
    let decoded = SchemaRegistry::decode_cache(bytes);
    assert!(decoded.is_ok());
    let decoded = match decoded {
        Ok(value) => value,
        Err(_) => SchemaRegistry::new(),
    };
    let pod = gvk("", "v1", "Pod");
    assert_eq!(
        decoded
            .field(pod, "status.message")
            .map(|field| field.description.as_str()),
        Some("A human-readable message indicating details about why the pod is in this state.")
    );
    let thing = gvk("example.com", "v1", "Thing");
    assert_eq!(
        decoded
            .field(thing, "spec.configs.primary.enabled")
            .map(|field| field.field_type.as_str()),
        Some("boolean")
    );
    assert_eq!(
        decoded
            .field(thing, "spec.labels.anyKey")
            .map(|field| (field.field_type.as_str(), field.description.as_str())),
        Some(("string", "Label value."))
    );
    let mut out = ScratchBuf::new();
    assert!(
        decoded
            .explain(gvk("example.com", "v1", "Node"), &[], true, &mut out)
            .is_ok()
    );
    assert!(out.as_str().contains("parent\t<Object>"));

    let mut reencoded = ScratchBuf::new();
    decoded.encode_cache(&mut reencoded);
    assert_eq!(reencoded.as_slice(), bytes);
}

const ALLOF_OPENAPI_JSON: &[u8] = br##"{
  "openapi": "3.0.0",
  "info": {"title": "Kubernetes OpenAPI v3", "version": "v1"},
  "components": {
    "schemas": {
      "io.k8s.api.core.v1.Pod": {
        "type": "object",
        "description": "Pod is a collection of containers that can run on a host.",
        "x-kubernetes-group-version-kind": [
          {"group": "", "version": "v1", "kind": "Pod"}
        ],
        "properties": {
          "apiVersion": {"type": "string"},
          "kind": {"type": "string"},
          "metadata": {"type": "object"},
          "spec": {
            "description": "Specification of the desired behavior of the pod.",
            "default": {},
            "allOf": [{"$ref": "#/components/schemas/io.k8s.api.core.v1.PodSpec"}]
          },
          "status": {
            "description": "Most recently observed status of the pod.",
            "default": {},
            "x-kubernetes-patch-strategy": "merge",
            "x-kubernetes-patch-merge-key": "name",
            "allOf": [{"$ref": "#/components/schemas/io.k8s.api.core.v1.PodStatus"}]
          }
        }
      },
      "io.k8s.api.core.v1.PodSpec": {
        "type": "object",
        "description": "PodSpec is a description of a pod.",
        "properties": {
          "containers": {
            "type": "array",
            "description": "List of containers belonging to the pod.",
            "x-kubernetes-patch-strategy": "merge",
            "x-kubernetes-patch-merge-key": "name",
            "items": {"$ref": "#/components/schemas/io.k8s.api.core.v1.Container"}
          }
        }
      },
      "io.k8s.api.core.v1.Container": {
        "type": "object",
        "properties": {
          "name": {"type": "string", "description": "Name of the container."},
          "image": {"type": "string", "description": "Container image name."}
        }
      },
      "io.k8s.api.core.v1.PodStatus": {
        "type": "object",
        "properties": {
          "message": {
            "type": "string",
            "description": "A human-readable message indicating details about why the pod is in this state."
          },
          "conditions": {
            "type": "array",
            "items": {
              "default": {},
              "allOf": [{"$ref": "#/components/schemas/io.k8s.api.core.v1.PodCondition"}]
            }
          }
        }
      },
      "io.k8s.api.core.v1.PodCondition": {
        "type": "object",
        "properties": {
          "type": {"type": "string", "description": "Condition type."}
        }
      },
      "io.k8s.api.batch.v1.CronJob": {
        "type": "object",
        "description": "CronJob represents the configuration of a single cron job.",
        "x-kubernetes-group-version-kind": [
          {"group": "batch", "version": "v1", "kind": "CronJob"}
        ],
        "properties": {
          "apiVersion": {"type": "string"},
          "kind": {"type": "string"},
          "metadata": {"type": "object"},
          "spec": {
            "description": "Specification of the desired behavior of a cron job.",
            "allOf": [{"$ref": "#/components/schemas/io.k8s.api.batch.v1.CronJobSpec"}]
          }
        }
      },
      "io.k8s.api.batch.v1.CronJobSpec": {
        "type": "object",
        "properties": {
          "schedule": {
            "type": "string",
            "description": "The schedule in Cron format."
          }
        }
      }
    }
  }
}"##;

#[test]
fn live_openapi_v3_allof_and_array_item_refs_resolve_for_explain() {
    let mut registry = SchemaRegistry::builtin();
    assert_eq!(
        registry.load_openapi_v3_json(ALLOF_OPENAPI_JSON).ok(),
        Some(2)
    );
    let pod = gvk("", "v1", "Pod");

    let status = registry.field(pod, "status");
    assert_eq!(
        status.map(|field| (
            field.field_type.as_str(),
            field.description.as_str(),
            field.target_schema.as_deref()
        )),
        Some((
            "object",
            "Most recently observed status of the pod.",
            Some("io.k8s.api.core.v1.PodStatus")
        ))
    );
    assert_eq!(
        registry
            .field(pod, "status.message")
            .map(|field| (field.field_type.as_str(), field.description.as_str())),
        Some((
            "string",
            "A human-readable message indicating details about why the pod is in this state."
        ))
    );
    assert_eq!(
        registry
            .field(pod, "spec.containers.image")
            .map(|field| (field.field_type.as_str(), field.description.as_str())),
        Some(("string", "Container image name."))
    );
    assert_eq!(
        registry
            .field(pod, "status.conditions.type")
            .map(|field| field.description.as_str()),
        Some("Condition type.")
    );
    assert_smp(
        &registry,
        pod,
        "spec.containers",
        PatchStrategy::Merge,
        Some("name"),
    );
    assert_smp(&registry, pod, "status", PatchStrategy::Merge, Some("name"));

    let mut out = ScratchBuf::new();
    assert!(
        registry
            .explain(pod, &["status", "message"], false, &mut out)
            .is_ok()
    );
    let text = out.as_str();
    assert!(text.contains("FIELD:    status.message <string>"), "{text}");
    assert!(
        text.contains(
            "A human-readable message indicating details about why the pod is in this state."
        ),
        "{text}"
    );
    assert!(registry.explain(pod, &["status"], false, &mut out).is_ok());
    assert!(
        out.as_str()
            .contains("Most recently observed status of the pod."),
        "{}",
        out.as_str()
    );
    assert!(
        registry
            .explain(pod, &["spec", "containers"], true, &mut out)
            .is_ok()
    );
    let text = out.as_str();
    assert!(
        text.contains("FIELD:    spec.containers <[]Object>"),
        "{text}"
    );
    assert!(text.contains("image\t<string>"), "{text}");

    let cronjob = gvk("batch", "v1", "CronJob");
    assert_eq!(
        registry
            .field(cronjob, "spec.schedule")
            .map(|field| (field.field_type.as_str(), field.description.as_str())),
        Some(("string", "The schedule in Cron format."))
    );
    assert!(registry.explain(cronjob, &[], false, &mut out).is_ok());
    let text = out.as_str();
    assert!(text.contains("KIND:     CronJob"), "{text}");
    assert!(text.contains("VERSION:  batch/v1"), "{text}");
    assert!(
        text.contains("CronJob represents the configuration of a single cron job."),
        "{text}"
    );
}

#[test]
fn builtin_annotations_probes_storageclass_and_integer_validation() {
    let registry = SchemaRegistry::builtin();

    // Pod with annotations map and httpGet/tcpSocket port probes validates cleanly.
    let valid_pod = parse_json(
        br#"{
            "apiVersion": "v1",
            "kind": "Pod",
            "metadata": {
                "name": "web",
                "annotations": {"example.com/owner": "team-a"}
            },
            "spec": {
                "containers": [{
                    "name": "app",
                    "image": "nginx:1.27",
                    "readinessProbe": {
                        "httpGet": {"path": "/healthz", "port": 8080}
                    },
                    "livenessProbe": {
                        "tcpSocket": {"port": "http"}
                    }
                }]
            }
        }"#,
        ParseLimits::default(),
    );
    assert!(valid_pod.is_ok());
    if let Ok(doc) = valid_pod {
        assert_eq!(registry.validate_object(&doc, true).ok(), Some(Vec::new()));
    }

    // StorageClass.mountOptions is an array of strings (not a bare string).
    let valid_sc = parse_json(
        br#"{
            "apiVersion": "storage.k8s.io/v1",
            "kind": "StorageClass",
            "metadata": {"name": "fast"},
            "provisioner": "kubernetes.io/no-provisioner",
            "mountOptions": ["debug", "discard"]
        }"#,
        ParseLimits::default(),
    );
    assert!(valid_sc.is_ok());
    if let Ok(doc) = valid_sc {
        assert_eq!(registry.validate_object(&doc, true).ok(), Some(Vec::new()));
    }

    // Non-integer float and out-of-range integer float (1e20) must be rejected.
    let bad_deploy = parse_json(
        br#"{
            "apiVersion": "apps/v1",
            "kind": "Deployment",
            "metadata": {"name": "web"},
            "spec": {
                "replicas": 1e20,
                "selector": {"matchLabels": {"app": "web"}},
                "template": {
                    "metadata": {"labels": {"app": "web"}},
                    "spec": {"containers": [{"name": "c", "image": "img"}]}
                }
            }
        }"#,
        ParseLimits::default(),
    );
    assert!(bad_deploy.is_ok());
    if let Ok(doc) = bad_deploy {
        let issues = registry.validate_object(&doc, true).ok();
        assert!(
            issues.as_deref().unwrap_or(&[]).iter().any(|issue| {
                issue.kind == ValidationIssueKind::TypeMismatch && issue.path == "spec.replicas"
            }),
            "expected TypeMismatch for 1e20 replicas, got: {issues:?}"
        );
    }
}
