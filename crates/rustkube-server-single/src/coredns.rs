//! Built-in CoreDNS add-on: the stock objects the conformance tooling
//! deploys (`tools/nightly-conformance/coredns.json`, the same pinned
//! `registry.k8s.io/coredns/coredns` image as `tools/coredns-stock`),
//! created in `kube-system` by bootstrap when absent.
//!
//! Create-if-absent only: an object a user changed is never overwritten or
//! "fixed"; like K3s, a deleted one comes back on the next start. Every
//! object carries [`ADDON_LABEL`]. The `kube-dns` Service's ClusterIP is
//! `--cluster-dns`, the Corefile's zone `--cluster-domain`. Opt out with `--no-coredns` ([`ServerConfig::coredns`]).

use rk_api_apps::Deployment;
use rk_api_core::{ConfigMap, Service, ServiceAccount};
use rk_client_api::{ContentFormat, EncodedBody, RequestContext, ResourceObject, RkClient};
use rk_controller_manager::Kube;
use serde_json::Value;
use tokio::task::JoinSet;

use crate::bootstrap::{ClusterRoleBindingObj, ClusterRoleObj, create_if_absent, drain_wave};
use crate::config::{RuntimeMode, ServerConfig};
use crate::error::{ErrorCode, ServerError, err_bootstrap};

/// The manifest, shared with the conformance harness.
const MANIFEST: &str = include_str!("../../../tools/nightly-conformance/coredns.json");
/// Label stamped on every add-on object.
pub(crate) const ADDON_LABEL: (&str, &str) = ("rustkube.io/addon", "coredns");
/// Namespaced add-on objects (`resource`, `name`) in `kube-system`; the
/// startup-only bootstrap authorizer allows creating exactly these.
pub(crate) const NAMESPACED_OBJECTS: [(&str, &str); 4] = [
    ("serviceaccounts", "coredns"),
    ("configmaps", "coredns"),
    ("deployments", "coredns"),
    ("services", "kube-dns"),
];

/// `true` when bootstrap creates the add-on: agent and controllers on, a
/// real runtime (not `--fake-runtime`), and no `--no-coredns`.
#[must_use]
pub(crate) fn enabled(cfg: &ServerConfig) -> bool {
    cfg.coredns && cfg.enable_controllers && !cfg.disable_agent && cfg.runtime != RuntimeMode::Fake
}

/// `true` when `(resource, name)` is a namespaced add-on object.
#[must_use]
pub(crate) fn is_addon_object(resource: &str, name: &str) -> bool {
    NAMESPACED_OBJECTS.contains(&(resource, name))
}

/// One manifest object, ready to create.
#[derive(Debug)]
pub(crate) struct Item {
    pub(crate) kind: String,
    pub(crate) name: String,
    pub(crate) json: Vec<u8>,
}

/// The manifest's objects with [`ADDON_LABEL`] and the `kube-dns`
/// ClusterIP set from `cfg`.
pub(crate) fn items(cfg: &ServerConfig) -> Result<Vec<Item>, ServerError> {
    let list: Value =
        serde_json::from_str(MANIFEST).map_err(|e| addon_err(format!("parse manifest: {e}")))?;
    let Some(objs) = list.get("items").and_then(Value::as_array) else {
        return Err(addon_err("manifest has no items"));
    };
    let mut out = Vec::with_capacity(objs.len());
    for obj in objs {
        let mut obj = obj.clone();
        let kind = obj
            .get("kind")
            .and_then(Value::as_str)
            .unwrap_or_default()
            .to_owned();
        let name = obj
            .pointer("/metadata/name")
            .and_then(Value::as_str)
            .unwrap_or_default()
            .to_owned();
        if let Some(meta) = obj.get_mut("metadata").and_then(Value::as_object_mut) {
            let labels = meta
                .entry("labels")
                .or_insert_with(|| Value::Object(serde_json::Map::new()));
            if let Some(l) = labels.as_object_mut() {
                l.insert(ADDON_LABEL.0.to_owned(), Value::from(ADDON_LABEL.1));
            }
        }
        if kind == "Service" {
            if let Some(spec) = obj.get_mut("spec").and_then(Value::as_object_mut) {
                spec.insert(
                    "clusterIP".to_owned(),
                    Value::from(cfg.cluster_dns_ip().to_string()),
                );
            }
        }
        if let Some(corefile) = obj.pointer_mut("/data/Corefile") {
            let text = corefile.as_str().unwrap_or_default().replace(
                "kubernetes cluster.local ",
                &format!("kubernetes {} ", cfg.cluster_domain),
            );
            *corefile = Value::from(text);
        }
        let json =
            serde_json::to_vec(&obj).map_err(|e| addon_err(format!("encode {kind}: {e}")))?;
        out.push(Item { kind, name, json });
    }
    Ok(out)
}

/// Creates every absent add-on object (concurrently; existing ones are
/// left exactly as they are).
///
/// # Errors
/// [`ServerError`] (`startup.coredns-addon-failed`) when a create fails for
/// any reason other than `AlreadyExists`.
pub(crate) async fn ensure<C>(
    client: &C,
    ctx: &RequestContext,
    cfg: &ServerConfig,
) -> Result<(), ServerError>
where
    C: RkClient + Clone + Send + Sync + 'static,
{
    let mut set = JoinSet::new();
    for item in items(cfg)? {
        let c = client.clone();
        let ctx = ctx.clone();
        set.spawn(async move { create(&c, &ctx, &item).await });
    }
    drain_wave(set)
        .await
        .map_err(|e| e.with_code(ErrorCode::CorednsAddonFailed))
}

async fn create<C: RkClient>(c: &C, ctx: &RequestContext, item: &Item) -> Result<(), ServerError> {
    let label = format!("{}/{}", item.kind, item.name);
    match item.kind.as_str() {
        "ServiceAccount" => create_decoded::<C, Kube<ServiceAccount>>(c, ctx, item, &label).await,
        "ClusterRole" => create_decoded::<C, ClusterRoleObj>(c, ctx, item, &label).await,
        "ClusterRoleBinding" => {
            create_decoded::<C, ClusterRoleBindingObj>(c, ctx, item, &label).await
        }
        "ConfigMap" => create_decoded::<C, Kube<ConfigMap>>(c, ctx, item, &label).await,
        "Deployment" => create_decoded::<C, Kube<Deployment>>(c, ctx, item, &label).await,
        "Service" => create_decoded::<C, Kube<Service>>(c, ctx, item, &label).await,
        _ => Err(addon_err(format!("unsupported manifest kind {label}"))),
    }
}

pub(crate) fn decode<T: ResourceObject>(item: &Item) -> Result<T, ServerError> {
    T::decode(&EncodedBody::new(ContentFormat::Json, item.json.clone()))
        .map_err(|e| addon_err(format!("decode {}/{}: {e}", item.kind, item.name)))
}

async fn create_decoded<C: RkClient, T: ResourceObject>(
    c: &C,
    ctx: &RequestContext,
    item: &Item,
    label: &str,
) -> Result<(), ServerError> {
    let obj = decode::<T>(item)?;
    create_if_absent(c, ctx, &obj, label).await
}

#[cold]
#[inline(never)]
fn addon_err(msg: impl Into<String>) -> ServerError {
    err_bootstrap(format!("coredns add-on: {}", msg.into()))
        .with_code(ErrorCode::CorednsAddonFailed)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn manifest_is_the_stock_set_labelled_with_the_cluster_dns_ip() {
        let mut cfg = ServerConfig::new("/var/lib/rustkube");
        cfg.cluster_dns = Some("10.96.0.53".parse().unwrap_or_else(|e| panic!("{e}")));
        "rk.test".clone_into(&mut cfg.cluster_domain);
        let items = items(&cfg).unwrap_or_else(|e| panic!("{e}"));
        let got: Vec<_> = items
            .iter()
            .map(|i| (i.kind.as_str(), i.name.as_str()))
            .collect();
        assert_eq!(
            got,
            [
                ("ServiceAccount", "coredns"),
                ("ClusterRole", "system:coredns"),
                ("ClusterRoleBinding", "system:coredns"),
                ("ConfigMap", "coredns"),
                ("Deployment", "coredns"),
                ("Service", "kube-dns"),
            ]
        );
        for i in &items {
            let v: Value = serde_json::from_slice(&i.json).unwrap_or_default();
            assert_eq!(
                v["metadata"]["labels"][ADDON_LABEL.0], ADDON_LABEL.1,
                "{}",
                i.kind
            );
            if v["metadata"]["namespace"] == "kube-system" {
                let res = match i.kind.as_str() {
                    "ServiceAccount" => "serviceaccounts",
                    "ConfigMap" => "configmaps",
                    "Deployment" => "deployments",
                    _ => "services",
                };
                assert!(is_addon_object(res, &i.name), "{res}/{}", i.name);
            }
        }
        let svc = decode::<Kube<Service>>(&items[5]).unwrap_or_else(|e| panic!("{e}"));
        assert_eq!(svc.0.spec.cluster_ip, "10.96.0.53");
        let dep = decode::<Kube<Deployment>>(&items[4]).unwrap_or_else(|e| panic!("{e}"));
        assert_eq!(dep.0.metadata.namespace, "kube-system");
        let _ = decode::<Kube<ServiceAccount>>(&items[0]).unwrap_or_else(|e| panic!("{e}"));
        let _ = decode::<ClusterRoleObj>(&items[1]).unwrap_or_else(|e| panic!("{e}"));
        let _ = decode::<ClusterRoleBindingObj>(&items[2]).unwrap_or_else(|e| panic!("{e}"));
        let cm = decode::<Kube<ConfigMap>>(&items[3]).unwrap_or_else(|e| panic!("{e}"));
        let corefile =
            cm.0.data
                .as_ref()
                .and_then(|d| d.get("Corefile"))
                .cloned()
                .unwrap_or_default();
        assert!(
            corefile.contains("forward . /etc/resolv.conf"),
            "{corefile}"
        );
        assert!(
            corefile.contains("kubernetes rk.test in-addr.arpa"),
            "{corefile}"
        );
    }

    #[test]
    fn image_is_the_one_coredns_stock_pins() {
        let harness = include_str!("../../../tools/coredns-stock/test_coredns_stock.py");
        let field = |key: &str| {
            let rest = harness
                .split_once(key)
                .map_or("", |(_, r)| r)
                .trim_start_matches([' ', '=', '(', '\n']);
            rest.trim_start()
                .split('"')
                .nth(1)
                .unwrap_or_default()
                .to_owned()
        };
        let image = format!(
            "registry.k8s.io/coredns/coredns:{}@{}",
            field("DEFAULT_COREDNS_VERSION"),
            field("DEFAULT_COREDNS_DIGEST")
        );
        assert!(image.contains("@sha256:"), "{image}");
        assert!(
            MANIFEST.contains(&format!("\"{image}\"")),
            "manifest image != coredns-stock {image}"
        );
    }

    #[test]
    fn enabled_needs_agent_controllers_real_runtime_and_no_opt_out() {
        let mut cfg = ServerConfig::new("/var/lib/rustkube");
        assert!(enabled(&cfg));
        cfg.coredns = false;
        assert!(!enabled(&cfg));
        cfg.coredns = true;
        cfg.disable_agent = true;
        assert!(!enabled(&cfg));
        cfg.disable_agent = false;
        cfg.enable_controllers = false;
        assert!(!enabled(&cfg));
        cfg.enable_controllers = true;
        cfg.runtime = RuntimeMode::Fake;
        assert!(!enabled(&cfg));
    }
}
