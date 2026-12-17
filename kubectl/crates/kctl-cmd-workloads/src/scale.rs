//! `kctl scale` and `kctl autoscale` commands.

use kctl_client::{CreateOptions, Gvr, PatchType};
use kctl_cmd_core::context::CommandContext;
use kctl_cmd_core::error::CmdError;
use kctl_wire::MIME_JSON;

use crate::util::{
    J, doc_json_bytes, get_json, j_doc, object_namespace, patch_object, singular, usage_error,
    write_line,
};

/// Arguments for the `scale` command.
#[derive(Clone, Debug, Default)]
pub struct ScaleArgs {
    /// Resource type token.
    pub resource: String,
    /// Target object name.
    pub name: String,
    /// Desired replica count.
    pub replicas: i64,
    /// Optional expected current replica count precondition.
    pub current_replicas: Option<i64>,
    /// Optional expected `resourceVersion` precondition.
    pub resource_version: Option<String>,
    /// Explicit namespace override.
    pub namespace: Option<String>,
}

/// Arguments for the `autoscale` command.
#[derive(Clone, Debug, Default)]
pub struct AutoscaleArgs {
    /// Scale target resource type token.
    pub resource: String,
    /// Scale target object name.
    pub name: String,
    /// Minimum replica count.
    pub min: i64,
    /// Maximum replica count.
    pub max: i64,
    /// Optional target average CPU utilization percentage.
    pub cpu_percent: Option<i64>,
    /// Explicit namespace override.
    pub namespace: Option<String>,
    /// Optional generated HorizontalPodAutoscaler name override.
    pub hpa_name: Option<String>,
}

/// Executes `scale` and patches `spec.replicas` on the target object.
///
/// # Errors
/// Returns a command error for argument, precondition, API, or output failures.
pub async fn run_scale(
    ctx: &CommandContext,
    args: &ScaleArgs,
    out: &mut impl std::io::Write,
) -> Result<(), CmdError> {
    let client = ctx.require_client()?;
    if args.resource.is_empty() || args.name.is_empty() {
        return Err(usage_error(
            "scale requires a resource type and object name",
        ));
    }
    if args.replicas < 0 {
        return Err(usage_error("replica count cannot be negative"));
    }
    let resource = ctx.resolve_resource(&args.resource).await?;
    let namespace = object_namespace(ctx, &resource, args.namespace.as_deref());
    let gvr = resource.gvr();
    if args.current_replicas.is_some() || args.resource_version.is_some() {
        let live = get_json(client, &gvr, namespace.as_deref(), &args.name).await?;
        if let Some(expected) = args.current_replicas {
            let current = crate::util::path_i64(&live, &["spec", "replicas"]).unwrap_or(0);
            if current != expected {
                return Err(usage_error(format!(
                    "current replica count is {current}, expected {expected}"
                )));
            }
        }
        if let Some(expected_rv) = args.resource_version.as_deref() {
            let current_rv =
                crate::util::path_str(&live, &["metadata", "resourceVersion"]).unwrap_or("");
            if current_rv != expected_rv {
                return Err(usage_error(format!(
                    "resourceVersion mismatch: object is at {current_rv}, expected {expected_rv}"
                )));
            }
        }
    }
    let patch = j_doc(&J::obj(vec![(
        "spec",
        J::obj(vec![("replicas", J::Int(args.replicas))]),
    )]))?;
    patch_object(
        client,
        &gvr,
        namespace.as_deref(),
        &args.name,
        &patch,
        PatchType::Merge,
        None,
    )
    .await?;
    write_line(
        out,
        &format!("{}/{} scaled", singular(&resource), args.name),
    )
}

/// Executes `autoscale` and creates an `autoscaling/v2` HorizontalPodAutoscaler.
///
/// # Errors
/// Returns a command error for argument, API, or output failures.
pub async fn run_autoscale(
    ctx: &CommandContext,
    args: &AutoscaleArgs,
    out: &mut impl std::io::Write,
) -> Result<(), CmdError> {
    let client = ctx.require_client()?;
    if args.resource.is_empty() || args.name.is_empty() {
        return Err(usage_error(
            "autoscale requires a resource type and object name",
        ));
    }
    if args.max < 1 || args.min < 0 || args.min > args.max {
        return Err(usage_error(
            "autoscale requires min >= 0, max >= 1, and min <= max",
        ));
    }
    if let Some(percent) = args.cpu_percent {
        if percent <= 0 {
            return Err(usage_error("cpu-percent must be a positive integer"));
        }
    }
    let target = ctx.resolve_resource(&args.resource).await?;
    let namespace = object_namespace(ctx, &target, args.namespace.as_deref());
    let mut metadata = vec![(
        "name".to_owned(),
        J::s(
            args.hpa_name
                .as_deref()
                .filter(|value| !value.is_empty())
                .unwrap_or(&args.name),
        ),
    )];
    if let Some(ns) = namespace.as_deref() {
        metadata.push(("namespace".to_owned(), J::s(ns)));
    }
    let scale_target = J::obj(vec![
        ("apiVersion", J::s(target.api_version())),
        ("kind", J::s(target.kind.as_str())),
        ("name", J::s(args.name.as_str())),
    ]);
    let mut spec_pairs = vec![
        ("scaleTargetRef", scale_target),
        ("minReplicas", J::Int(args.min)),
        ("maxReplicas", J::Int(args.max)),
    ];
    if let Some(percent) = args.cpu_percent {
        let metric = J::obj(vec![
            ("type", J::s("Resource")),
            (
                "resource",
                J::obj(vec![
                    ("name", J::s("cpu")),
                    (
                        "target",
                        J::obj(vec![
                            ("type", J::s("Utilization")),
                            ("averageUtilization", J::Int(percent)),
                        ]),
                    ),
                ]),
            ),
        ]);
        spec_pairs.push(("metrics", J::arr(vec![metric])));
    }
    let object = J::obj(vec![
        ("apiVersion", J::s("autoscaling/v2")),
        ("kind", J::s("HorizontalPodAutoscaler")),
        ("metadata", J::obj_s(metadata)),
        ("spec", J::obj(spec_pairs)),
    ]);
    let doc = j_doc(&object)?;
    let body = doc_json_bytes(&doc)?;
    let hpa_name = args
        .hpa_name
        .as_deref()
        .filter(|value| !value.is_empty())
        .unwrap_or(&args.name);
    let gvr = Gvr::new("autoscaling", "v2", "horizontalpodautoscalers");
    client
        .create(
            &gvr,
            namespace.as_deref(),
            &body,
            &CreateOptions {
                accept: Some(MIME_JSON.to_owned()),
                ..CreateOptions::default()
            },
        )
        .await?;
    let resource = match ctx.resolve_resource("horizontalpodautoscaler").await {
        Ok(resource) => Some(resource),
        Err(_) => ctx.resolve_resource("hpa").await.ok(),
    };
    let singular_name = resource
        .as_ref()
        .map_or("horizontalpodautoscaler", |value| singular(value));
    write_line(out, &format!("{singular_name}/{hpa_name} autoscaled"))
}
