//! Built-in CoreDNS add-on: the stock objects the conformance tooling
//! deploys (`tools/nightly-conformance/coredns.json`, the same pinned
//! `registry.k8s.io/coredns/coredns` image as `tools/coredns-stock`),
//! created in `kube-system` when absent: by startup bootstrap on a
//! single-node server ([`at_bootstrap`]), and by the elected
//! `kube-controller-manager` Lease holder at the start of every term on an HA
//! control plane ([`per_leader_term`], [`reconcile_for_term`]), so exactly one
//! voter writes it and a voter that takes over later repairs a missing one.
//!
//! Create-if-absent only: an object a user changed is never overwritten or
//! "fixed"; like K3s, a deleted one comes back on the next start (HA: the next
//! controller-manager term). Every object carries [`ADDON_LABEL`]. The
//! `kube-dns` Service's ClusterIP is `--cluster-dns`, the Corefile's zone
//! `--cluster-domain`. Opt out with `--no-coredns` ([`ServerConfig::coredns`]).
//!
//! F-164: the worker settings ([`crate::node_config`]) are published by
//! [`publish_node_config`] only after the add-on is in place, and their DNS
//! values must be ones the installed add-on serves: a `--cluster-dns` /
//! `--cluster-domain` change the existing `kube-dns` Service or Corefile
//! does not match is refused (logged with the migration steps; workers keep
//! the values the add-on serves), since a ClusterIP is immutable and running
//! pods carry the old resolver and search path. F-164 r2: a value the
//! add-on cannot be shown to serve (no usable ClusterIP, no recognizable
//! `kubernetes` zone) is never published: workers keep the last published
//! value, and with none, nothing is published until the add-on matches.
//! F-250: a zone counts as served only when a Service lookup in it is routed
//! to a `kubernetes` plugin that answers it (CoreDNS's longest-match block
//! routing, [`corefile`]), including server blocks a K3s-style
//! `import .../*.server` adds from the ConfigMap its Deployment mounts there.
//! Routing that cannot be fully checked (an import that cannot be followed,
//! duplicate zones, F-259: `bind`, or a plugin ahead of `kubernetes` that
//! may take a served zone's lookup) never changes a published domain; with
//! nothing published yet, the visible blocks decide and a Warning Event says
//! what was not checked. F-259: the visible blocks include every imported
//! block that could be read, so a known shadow is never dropped because
//! another import is unknown.

use std::net::IpAddr;

use rk_api_apps::Deployment;
use rk_api_core::{ConfigMap, PodSpec, Service, ServiceAccount};
use rk_client_api::{
    ContentFormat, EncodedBody, GetOptions, NamespaceScope, RequestContext, ResourceObject,
    RkClient, UpdateOptions,
};
use rk_controller_manager::Kube;
use rk_informer::ShutdownSignal;
use serde_json::Value;
use tokio::task::JoinSet;

use crate::bootstrap::{ClusterRoleBindingObj, ClusterRoleObj, create_if_absent, drain_wave};
use crate::config::{RuntimeMode, ServerConfig};
use crate::error::{ErrorCode, ServerError, err_bootstrap};

mod corefile;

/// The manifest, shared with the conformance harness.
const MANIFEST: &str = include_str!("../../../tools/nightly-conformance/coredns.json");
/// Label stamped on every add-on object.
pub(crate) const ADDON_LABEL: (&str, &str) = ("rustkube.io/addon", "coredns");
/// Namespaced add-on objects (`resource`, `name`) in `kube-system`; the
/// startup-only bootstrap authorizer and the HA term authorizer
/// (`authz::CorednsAddonAuthorizer`) allow creating exactly these.
pub(crate) const NAMESPACED_OBJECTS: [(&str, &str); 4] = [
    ("serviceaccounts", "coredns"),
    ("configmaps", "coredns"),
    ("deployments", "coredns"),
    ("services", "kube-dns"),
];
/// The ConfigMap a K3s-style CoreDNS Deployment mounts for
/// `import /etc/coredns/custom/*.server` (F-250): the add-on reconcile may
/// only `get` it (never create or change it).
pub(crate) const IMPORT_CONFIG_MAP: &str = "coredns-custom";
/// Reason of the Warning Event on `ConfigMap kube-system/coredns` when its
/// routing is partly unchecked and workers were told the visible-block
/// verdict (F-250).
pub(crate) const REASON_COREFILE_UNCHECKED: &str = "CorefileRoutingUnchecked";
/// Cluster-scoped add-on RBAC objects (`resource`, `name`).
pub(crate) const CLUSTER_OBJECTS: [(&str, &str); 2] = [
    ("clusterroles", "system:coredns"),
    ("clusterrolebindings", "system:coredns"),
];
/// Backoff bounds of [`reconcile_for_term`].
const TERM_RETRY_INITIAL: std::time::Duration = std::time::Duration::from_millis(200);
const TERM_RETRY_MAX: std::time::Duration = std::time::Duration::from_secs(5);

/// `true` when the cluster wants the add-on: controllers on, no
/// `--no-coredns`, and pods can run — an in-process agent on a real runtime
/// (not `--fake-runtime`), or a control-plane-only server whose workers join
/// later (`--ha-cluster` voters, or `--disable-agent` with agent join).
#[must_use]
pub(crate) fn enabled(cfg: &ServerConfig) -> bool {
    if !cfg.coredns || !cfg.enable_controllers || cfg.dns_mode == crate::dns::DnsMode::InProcess {
        return false;
    }
    if cfg.disable_agent {
        cfg.ha.is_some() || cfg.agent_join.is_some()
    } else {
        cfg.runtime != RuntimeMode::Fake
    }
}

/// `true` when startup bootstrap creates the add-on (single-node servers).
#[must_use]
pub(crate) fn at_bootstrap(cfg: &ServerConfig) -> bool {
    enabled(cfg) && cfg.ha.is_none()
}

/// `true` when the elected HA controller-manager reconciles the add-on on
/// every term (never bootstrap, so exactly one voter writes it).
#[must_use]
pub(crate) fn per_leader_term(cfg: &ServerConfig) -> bool {
    enabled(cfg) && cfg.ha.is_some()
}

/// `true` when (`resource`, `name`) is a cluster-scoped add-on object.
#[must_use]
pub(crate) fn is_addon_cluster_object(resource: &str, name: &str) -> bool {
    CLUSTER_OBJECTS.contains(&(resource, name))
}

/// `true` when `(resource, name)` is a namespaced add-on object, or the
/// worker settings ConfigMap ([`crate::node_config`]) written alongside it.
#[must_use]
pub(crate) fn is_addon_object(resource: &str, name: &str) -> bool {
    NAMESPACED_OBJECTS.contains(&(resource, name))
        || (resource, name) == ("configmaps", crate::node_config::NAME)
}

/// `true` for the `kube-system` object the add-on reconcile only reads
/// ([`IMPORT_CONFIG_MAP`], F-250).
#[must_use]
pub(crate) fn is_addon_read_only(resource: &str, name: &str) -> bool {
    (resource, name) == ("configmaps", IMPORT_CONFIG_MAP)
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

/// Creates every absent add-on object (concurrently; an existing one is
/// left exactly as it is, never re-created or updated).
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

/// The objects one controller-manager term writes: the add-on unless
/// `--no-coredns` / `--no-controllers`, then [`crate::node_config`] when its
/// own `per_leader_term` (also with `--no-coredns`) through
/// [`publish_node_config`], so a missing add-on is created from this term's
/// flags before its values are checked (F-164).
async fn ensure_for_term<C>(
    client: &C,
    ctx: &RequestContext,
    cfg: &ServerConfig,
) -> Result<(), ServerError>
where
    C: RkClient + Clone + Send + Sync + 'static,
{
    if enabled(cfg) {
        ensure(client, ctx, cfg).await?;
    }
    if crate::node_config::per_leader_term(cfg) {
        publish_node_config(client, ctx, cfg).await?;
    }
    Ok(())
}

/// The cluster DNS the installed add-on actually serves (F-164); `None`
/// where it cannot be told (object absent, headless, no `kubernetes` zone).
#[derive(Clone, Debug, Default, Eq, PartialEq)]
struct ServedDns {
    /// `Service kube-system/kube-dns` `spec.clusterIP`.
    ip: Option<IpAddr>,
    /// The normalized zones whose Service lookups reach a `kubernetes`
    /// plugin ([`corefile::Corefile::served_zones`]).
    zones: Option<Vec<String>>,
    /// Either add-on object exists.
    installed: bool,
    /// Why the Corefile's routing could not be fully checked (F-250).
    unchecked: Option<String>,
}

/// What the stored add-on serves.
///
/// # Errors
/// A read that fails other than `NotFound` (the term retries; nothing is
/// published unchecked).
async fn served_dns<C: RkClient>(c: &C, ctx: &RequestContext) -> Result<ServedDns, ServerError> {
    let ks = || NamespaceScope::Namespaced("kube-system".to_owned());
    let opts = GetOptions::default();
    let mut installed = false;
    let ip = match c
        .get_typed::<Kube<Service>>(ctx, ks(), "kube-dns", &opts)
        .await
    {
        Ok(svc) => {
            installed = true;
            svc.0.spec.cluster_ip.parse::<IpAddr>().ok()
        }
        Err(e) if e.is_not_found() => None,
        Err(e) => return Err(addon_err(format!("get Service/kube-dns: {e}"))),
    };
    let parsed = match c
        .get_typed::<Kube<ConfigMap>>(ctx, ks(), "coredns", &opts)
        .await
    {
        Ok(cm) => {
            installed = true;
            cm.0.data
                .and_then(|d| d.get("Corefile").and_then(|t| corefile::parse(t)))
        }
        Err(e) if e.is_not_found() => None,
        Err(e) => return Err(addon_err(format!("get ConfigMap/coredns: {e}"))),
    };
    let mut unchecked = None;
    let zones = match parsed {
        Some(mut cf) => {
            unchecked = Box::pin(resolve_imports(c, ctx, &mut cf)).await?;
            if unchecked.is_none() {
                unchecked = cf
                    .duplicate_zone()
                    .map(|z| format!("zone {z} is defined by two server blocks"))
                    .or_else(|| cf.unmodelled());
            }
            Some(cf.served_zones()).filter(|z| !z.is_empty())
        }
        None => None,
    };
    Ok(ServedDns {
        ip,
        zones,
        installed,
        unchecked,
    })
}

/// Adds the server blocks `cf`'s top-level imports pull in (F-250), through
/// the CoreDNS Deployment's ConfigMap mounts ([`corefile::ImportSource`]).
/// `Ok(Some(why))`: the first import (or imported file) that cannot be
/// followed; the routing is then unchecked. F-259 (rc9 Astra RC9-01): every
/// block that WAS read is still added, an imported file's own blocks even
/// when it imports further files, so a shadow already known is never
/// dropped because something else is unknown.
///
/// F-272 (Savant S-80/S-81): an `import` inside a server block (K3s's
/// `*.override`) adds the plugins of the files it reads to that block, and
/// the file of each `hosts` plugin with a `fallthrough` is read for the names
/// it answers ahead of `kubernetes` (`/etc/hosts`: the pod's `hostAliases`).
/// What cannot be read stays unknown, so the routing stays unchecked; it is
/// never confirmed.
///
/// # Errors
/// A read that fails other than `NotFound` / `Forbidden` (the term retries).
async fn resolve_imports<C: RkClient>(
    c: &C,
    ctx: &RequestContext,
    cf: &mut corefile::Corefile,
) -> Result<Option<String>, ServerError> {
    if cf.imports().is_empty() && cf.block_imports().is_empty() && cf.hosts_files().is_empty() {
        return Ok(None);
    }
    let ks = || NamespaceScope::Namespaced("kube-system".to_owned());
    let opts = GetOptions::default();
    let dep = match c
        .get_typed::<Kube<Deployment>>(ctx, ks(), "coredns", &opts)
        .await
    {
        Ok(d) => d.0,
        Err(e) if e.is_not_found() || e.is_forbidden() => {
            return Ok(Some(format!(
                "the Corefile imports or reads files and Deployment kube-system/coredns cannot \
                 be read ({e})"
            )));
        }
        Err(e) => return Err(addon_err(format!("get Deployment/coredns: {e}"))),
    };
    let pod = &dep.spec.template.spec;
    let mut unchecked: Option<String> = None;
    let mut note = |why: String| {
        unchecked.get_or_insert(why);
    };
    let mut added = Vec::new();
    for arg in cf.imports() {
        let cm = match source_data(c, ctx, cf, pod, arg).await? {
            Ok(Some(cm)) => cm,
            Ok(None) => continue,
            Err(why) => {
                note(why);
                continue;
            }
        };
        for (name, text) in cm.files {
            match corefile::parse(&text) {
                Some(imported) => {
                    if !imported.imports().is_empty() {
                        note(format!("import {arg}: {name} imports further files"));
                    }
                    added.push(imported);
                }
                None => note(format!("import {arg}: {name} has unbalanced braces")),
            }
        }
    }
    for imported in added {
        cf.extend(imported);
    }
    Box::pin(follow_block_imports(c, ctx, cf, pod, &mut unchecked)).await?;
    Box::pin(read_hosts_files(c, ctx, cf, pod, &mut unchecked)).await?;
    Ok(unchecked)
}

/// F-272: adds the plugins of the files each in-block `import` reads to its
/// block; the first that cannot be followed goes to `unchecked`.
///
/// # Errors
/// As [`resolve_imports`].
async fn follow_block_imports<C: RkClient>(
    c: &C,
    ctx: &RequestContext,
    cf: &mut corefile::Corefile,
    pod: &PodSpec,
    unchecked: &mut Option<String>,
) -> Result<(), ServerError> {
    for (bi, arg) in cf.block_imports() {
        let cm = match source_data(c, ctx, cf, pod, &arg).await? {
            Ok(Some(cm)) => cm,
            Ok(None) => continue,
            Err(why) => {
                unchecked.get_or_insert(format!("{why} (an import in a server block)"));
                continue;
            }
        };
        for (name, text) in cm.files {
            let why = match corefile::parse_block_body(&text) {
                Some(body) => cf.merge_into_block(bi, body),
                None => Some("it has unbalanced braces".to_owned()),
            };
            if let Some(why) = why {
                unchecked.get_or_insert(format!("import {arg} (in a server block): {name}: {why}"));
            }
        }
    }
    Ok(())
}

/// F-272: reads the file of each `hosts` plugin with a `fallthrough` for the
/// names it answers; one that cannot be read stays unread (so the plugin may
/// take any lookup) and the first reason goes to `unchecked`.
///
/// # Errors
/// As [`resolve_imports`].
async fn read_hosts_files<C: RkClient>(
    c: &C,
    ctx: &RequestContext,
    cf: &mut corefile::Corefile,
    pod: &PodSpec,
    unchecked: &mut Option<String>,
) -> Result<(), ServerError> {
    for (bi, ai, path) in cf.hosts_files() {
        let names = if path == "/etc/hosts" {
            kubelet_hosts_names(pod)
                .ok_or_else(|| format!("hosts file {path} is not the kubelet's in the CoreDNS pod"))
        } else {
            match source_data(c, ctx, cf, pod, &path).await? {
                Ok(Some(cm)) => Ok(cm
                    .files
                    .iter()
                    .flat_map(|(_, text)| corefile::hosts_file_names(text))
                    .collect()),
                Ok(None) => Ok(Vec::new()),
                Err(why) => Err(format!("hosts file {path}: {why}")),
            }
        };
        match names {
            Ok(names) => cf.set_hosts_names(bi, ai, &names),
            Err(why) => {
                unchecked.get_or_insert(why);
            }
        }
    }
    Ok(())
}

/// The names the kubelet writes to `/etc/hosts` that a lookup could ask for:
/// the pod's `hostAliases`. `None` on the host network, or with a volume
/// mounted over it: another file.
fn kubelet_hosts_names(pod: &PodSpec) -> Option<Vec<String>> {
    let over = pod
        .containers
        .iter()
        .flatten()
        .flat_map(|c| &c.volume_mounts)
        .any(|m| ["", "/etc", "/etc/hosts"].contains(&m.mount_path.trim_end_matches('/')));
    (!pod.host_network && !over).then(|| {
        pod.host_aliases
            .iter()
            .flat_map(|a| a.hostnames.iter().cloned())
            .collect()
    })
}

/// The files a path (an `import` argument or a `hosts` file) reads in the
/// CoreDNS pod, through its ConfigMap volume mount.
struct SourceFiles {
    /// `(file, contents)`, in glob (name) order.
    files: Vec<(String, String)>,
}

/// Reads the files `arg` names in a pod of `pod`. `Ok(Ok(None))`: an absent
/// optional ConfigMap (an empty directory); `Ok(Err(why))`: they cannot be
/// told (`why` names `arg`).
///
/// # Errors
/// A read that fails other than `NotFound` / `Forbidden` (the term retries).
async fn source_data<C: RkClient>(
    c: &C,
    ctx: &RequestContext,
    cf: &corefile::Corefile,
    pod: &PodSpec,
    arg: &str,
) -> Result<Result<Option<SourceFiles>, String>, ServerError> {
    let src = match corefile::ImportSource::resolve(arg, cf, pod) {
        Ok(src) => src,
        Err(why) => return Ok(Err(why)),
    };
    let ks = NamespaceScope::Namespaced("kube-system".to_owned());
    let cm = match c
        .get_typed::<Kube<ConfigMap>>(ctx, ks, &src.config_map, &GetOptions::default())
        .await
    {
        Ok(cm) => cm.0,
        // An absent optional ConfigMap mounts an empty directory.
        Err(e) if e.is_not_found() && src.optional => return Ok(Ok(None)),
        Err(e) if e.is_not_found() || e.is_forbidden() => {
            return Ok(Err(format!(
                "{arg} reads ConfigMap kube-system/{}, which cannot be read ({e})",
                src.config_map
            )));
        }
        Err(e) => return Err(addon_err(format!("get ConfigMap/{}: {e}", src.config_map))),
    };
    let data = cm.data.unwrap_or_default();
    let binary = cm.binary_data.unwrap_or_default();
    Ok(src
        .files(&data, &binary)
        .map_err(|why| format!("{arg}: {why}"))
        .map(|files| {
            Some(SourceFiles {
                files: files
                    .into_iter()
                    .map(|(name, text)| (name, text.to_owned()))
                    .collect(),
            })
        }))
}

/// The DNS settings workers are told, and the flags not published.
#[derive(Debug, Eq, PartialEq)]
struct DnsPublication {
    ip: IpAddr,
    domain: String,
    refused: Vec<String>,
}

/// F-164: each flag (`want`) the add-on confirms; otherwise the value it
/// serves (for the domain, preferring the one already `published`); where
/// it cannot be told (r2), the last `published` value. F-250: while the
/// Corefile's routing is partly unchecked, a published domain is kept as it
/// is (a different flag is refused); with none published, the visible
/// blocks decide. `Err` (the refused flags): a value is unconfirmed and
/// none was published, so nothing is.
fn dns_publication(
    want: (IpAddr, &str),
    served: &ServedDns,
    published: Option<(IpAddr, &str)>,
) -> Result<DnsPublication, Vec<String>> {
    let mut refused = Vec::new();
    let ip = match served.ip {
        Some(ip) if ip == want.0 => Some(ip),
        Some(ip) => {
            refused.push(format!(
                "--cluster-dns {} (Service kube-system/kube-dns has clusterIP {ip})",
                want.0
            ));
            Some(ip)
        }
        None => {
            refused.push(format!(
                "--cluster-dns {} (Service kube-system/kube-dns has no usable clusterIP)",
                want.0
            ));
            published.map(|p| p.0)
        }
    };
    let forward: Vec<&str> = served
        .zones
        .iter()
        .flatten()
        .map(String::as_str)
        .filter(|z| !z.ends_with(".arpa") && *z != "arpa")
        .collect();
    let domain = if let (Some(why), Some(p)) = (&served.unchecked, published) {
        if p.1 != want.1 {
            refused.push(format!(
                "--cluster-domain {} (the routing of ConfigMap kube-system/coredns cannot be \
                 fully checked: {why}; the last published domain {} is kept)",
                want.1, p.1
            ));
        }
        Some(p.1)
    } else if forward.contains(&want.1) {
        Some(want.1)
    } else if forward.is_empty() {
        refused.push(format!(
            "--cluster-domain {} (ConfigMap kube-system/coredns has no recognizable kubernetes \
             zone)",
            want.1
        ));
        published.map(|p| p.1)
    } else {
        refused.push(format!(
            "--cluster-domain {} (ConfigMap kube-system/coredns serves {})",
            want.1,
            forward.join(" ")
        ));
        published
            .map(|p| p.1)
            .filter(|d| forward.contains(d))
            .or_else(|| forward.first().copied())
    };
    match (ip, domain) {
        (Some(ip), Some(domain)) => Ok(DnsPublication {
            ip,
            domain: domain.to_owned(),
            refused,
        }),
        _ => Err(refused),
    }
}

/// The steps an operator takes to move workers to new DNS flags (F-164).
const DNS_MIGRATION: &str = "changing them needs a coordinated migration (a ClusterIP is \
     immutable; running pods keep the old resolver and search path). Either start every server \
     with the served values, or delete Service kube-system/kube-dns and ConfigMap \
     kube-system/coredns so the next start / controller-manager term re-creates them from the \
     flags, then restart the agents and re-create the pods";

/// Publishes [`crate::node_config`] (create, or F-139 rewrite to the flags)
/// once the add-on this server manages is in place, with DNS values it
/// serves (F-164). A flag the add-on does not confirm is refused (logged;
/// the other settings are still published with the served or last
/// published DNS values); with no such value, nothing is published.
///
/// # Errors
/// [`ServerError`] (`startup.coredns-addon-failed`) when a read or the
/// write fails.
pub(crate) async fn publish_node_config<C: RkClient>(
    client: &C,
    ctx: &RequestContext,
    cfg: &ServerConfig,
) -> Result<(), ServerError> {
    if !(cfg.coredns && cfg.enable_controllers) {
        // A user-deployed DNS serves the flags (`--no-coredns`).
        return crate::node_config::ensure(client, ctx, cfg).await;
    }
    let want = crate::node_config::NodeClusterConfig::from_server(cfg).map_err(addon_err)?;
    let served = served_dns(client, ctx).await?;
    // This start did not create the add-on (single node, no pods to serve)
    // and none is installed: nothing disagrees with the flags.
    let managed = cfg.ha.is_some() || at_bootstrap(cfg);
    if !managed && !served.installed {
        return crate::node_config::ensure(client, ctx, cfg).await;
    }
    let ks = NamespaceScope::Namespaced(crate::node_config::NAMESPACE.to_owned());
    let published = match client
        .get_typed::<Kube<ConfigMap>>(ctx, ks, crate::node_config::NAME, &GetOptions::default())
        .await
    {
        Ok(cm) => {
            crate::node_config::NodeClusterConfig::from_data(&cm.0.data.unwrap_or_default()).ok()
        }
        Err(e) if e.is_not_found() => None,
        Err(e) => {
            return Err(addon_err(format!(
                "get ConfigMap/{}: {e}",
                crate::node_config::NAME
            )));
        }
    };
    if let (Some(why), None) = (&served.unchecked, &published) {
        Box::pin(warn_unchecked(client, ctx, why)).await;
    }
    let pubd = match dns_publication(
        (want.cluster_dns, &want.cluster_domain),
        &served,
        published
            .as_ref()
            .map(|p| (p.cluster_dns, p.cluster_domain.as_str())),
    ) {
        Ok(pubd) if pubd.refused.is_empty() => {
            return crate::node_config::ensure(client, ctx, cfg).await;
        }
        Ok(pubd) => pubd,
        Err(refused) => {
            crate::log::error(
                "node-config",
                "dns_unverified",
                format!(
                    "{}/{} is not published: {} not confirmed by the installed CoreDNS add-on \
                     and no earlier value to keep; {DNS_MIGRATION}",
                    crate::node_config::NAMESPACE,
                    crate::node_config::NAME,
                    refused.join(" and "),
                ),
            );
            return Ok(());
        }
    };
    crate::log::error(
        "node-config",
        "dns_change_refused",
        format!(
            "{}/{} keeps clusterDNS={} clusterDomain={}: {} not confirmed by the installed \
             CoreDNS add-on; {DNS_MIGRATION}",
            crate::node_config::NAMESPACE,
            crate::node_config::NAME,
            pubd.ip,
            pubd.domain,
            pubd.refused.join(" and "),
        ),
    );
    let mut kept = cfg.clone();
    kept.cluster_dns = Some(pubd.ip);
    kept.cluster_domain = pubd.domain;
    crate::node_config::ensure(client, ctx, &kept).await
}

/// F-250: nothing was published yet and the Corefile's routing is partly
/// unchecked (`why`), so workers are told what the visible server blocks
/// serve. Logged, and recorded as a [`REASON_COREFILE_UNCHECKED`] Warning
/// Event on `ConfigMap kube-system/coredns` (one per term at most: a fixed
/// name, so a repeat finds it). A failed write is only logged.
async fn warn_unchecked<C: RkClient>(client: &C, ctx: &RequestContext, why: &str) {
    let message = format!(
        "{}/{}: the CoreDNS routing could not be fully checked ({why}); workers are told the \
         cluster domain the server blocks it could read serve; the rest were not checked",
        crate::node_config::NAMESPACE,
        crate::node_config::NAME,
    );
    crate::log::warn(
        "node-config",
        "corefile_unchecked",
        format!("message={}", crate::log::quote_value(&message)),
    );
    let at = rk_api_meta::Time::from_unix_seconds(
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |d| i64::try_from(d.as_secs()).unwrap_or(i64::MAX)),
    );
    let mut ev = rk_api_core::Event::default();
    "coredns.rk-corefile-routing-unchecked".clone_into(&mut ev.metadata.name);
    "kube-system".clone_into(&mut ev.metadata.namespace);
    ev.involved_object = rk_api_core::ObjectReference {
        kind: "ConfigMap".to_owned(),
        namespace: "kube-system".to_owned(),
        name: "coredns".to_owned(),
        api_version: "v1".to_owned(),
        ..rk_api_core::ObjectReference::default()
    };
    REASON_COREFILE_UNCHECKED.clone_into(&mut ev.reason);
    ev.message = message;
    "rustkube-server".clone_into(&mut ev.source.component);
    ev.first_timestamp = at;
    ev.last_timestamp = at;
    ev.count = 1;
    "Warning".clone_into(&mut ev.type_);
    "rustkube-server".clone_into(&mut ev.reporting_component);
    match client
        .create_typed(
            ctx,
            &Kube::new(ev),
            &rk_client_api::CreateOptions::default(),
        )
        .await
    {
        Ok(_) => {}
        Err(e) if e.is_already_exists() => {}
        Err(e) => crate::log::warn(
            "node-config",
            "event_failed",
            format!(
                "reason={REASON_COREFILE_UNCHECKED} error={}",
                crate::log::quote_value(&e.to_string())
            ),
        ),
    }
}

/// `true` when an HA controller-manager term has anything to write
/// ([`reconcile_for_term`]).
#[must_use]
pub(crate) fn term_reconcile_needed(cfg: &ServerConfig) -> bool {
    per_leader_term(cfg) || crate::node_config::per_leader_term(cfg)
}

/// One controller-manager term's reconcile: [`ensure_for_term`] as `system:rk-bootstrap`
/// through `client` (the Lease-fenced private add-on loopback), retried with
/// backoff until it succeeds once or `shutdown` (the term ends) fires.
/// Returns `true` once every object exists.
pub(crate) async fn reconcile_for_term<C>(
    client: C,
    cfg: ServerConfig,
    mut shutdown: ShutdownSignal,
) -> bool
where
    C: RkClient + Clone + Send + Sync + 'static,
{
    let ctx = RequestContext::new(crate::authz::bootstrap_identity());
    let mut backoff = TERM_RETRY_INITIAL;
    while !shutdown.is_triggered() {
        let res = tokio::select! {
            biased;
            () = shutdown.cancelled() => return false,
            r = Box::pin(ensure_for_term(&client, &ctx, &cfg)) => r,
        };
        match res {
            Ok(()) => {
                crate::log::info("coredns-addon", "reconciled", "kube-system/coredns");
                return true;
            }
            Err(e) => crate::log::warn("coredns-addon", "reconcile_failed", e.to_string()),
        }
        tokio::select! {
            () = shutdown.cancelled() => return false,
            () = tokio::time::sleep(backoff) => {}
        }
        backoff = (backoff * 2).min(TERM_RETRY_MAX);
    }
    false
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
    // Look first: a re-create of `kube-dns` fails on its taken ClusterIP
    // (422) before the apiserver reports `AlreadyExists`.
    let scope = if T::is_namespaced() {
        NamespaceScope::Namespaced(obj.metadata().namespace.clone())
    } else {
        NamespaceScope::Cluster
    };
    match c
        .get_typed::<T>(ctx, scope, &item.name, &GetOptions::default())
        .await
    {
        Ok(_) => Ok(()),
        Err(e) if e.is_not_found() && T::is_namespaced() => {
            create_if_absent(c, ctx, &obj, label).await
        }
        Err(e) if e.is_not_found() => put_create(c, ctx, obj, label).await,
        Err(e) => Err(addon_err(format!("get {label}: {e}"))),
    }
}

/// `resourceVersion` no stored object can carry: a create-on-update `PUT`
/// ignores it, an update of an existing object answers `409`.
const UNREACHABLE_RV: u64 = u64::MAX;

/// Creates a cluster-scoped RBAC object (`system:coredns`) by a named
/// create-on-update `PUT`, so every authorization check (`update`, `create`,
/// and the `escalate` / `bind` shortcut) carries its exact name — a
/// collection `POST` authorizes `create` and `escalate` with an empty name
/// (upstream `RequestInfo.Name`). The body's [`UNREACHABLE_RV`] makes an
/// object that appeared since the `GET` (e.g. a user's) a `409`, left exactly
/// as it is.
pub(crate) async fn put_create<C: RkClient, T: ResourceObject>(
    c: &C,
    ctx: &RequestContext,
    mut obj: T,
    label: &str,
) -> Result<(), ServerError> {
    obj.metadata_mut().resource_version = UNREACHABLE_RV.to_string();
    match c.update_typed(ctx, &obj, &UpdateOptions::default()).await {
        Ok(_) => Ok(()),
        Err(e) if e.is_conflict() || e.is_already_exists() => Ok(()),
        Err(e) => Err(addon_err(format!("create {label}: {e}"))),
    }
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
            if let Some(res) = match i.kind.as_str() {
                "ClusterRole" => Some("clusterroles"),
                "ClusterRoleBinding" => Some("clusterrolebindings"),
                _ => None,
            } {
                assert!(is_addon_cluster_object(res, &i.name), "{res}/{}", i.name);
            }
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
        let anti = dep
            .0
            .spec
            .template
            .spec
            .affinity
            .as_ref()
            .and_then(|a| a.pod_anti_affinity.as_ref())
            .expect("bundled CoreDNS Deployment carries podAntiAffinity");
        assert!(
            anti.required_during_scheduling_ignored_during_execution
                .is_empty(),
            "single-node scheduling requires preferred (not required) anti-affinity"
        );
        assert_eq!(
            anti.preferred_during_scheduling_ignored_during_execution
                .len(),
            1
        );
        assert_eq!(
            anti.preferred_during_scheduling_ignored_during_execution
                .first()
                .map(|t| t.pod_affinity_term.topology_key.as_str()),
            Some("kubernetes.io/hostname")
        );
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

    #[tokio::test]
    async fn ensure_is_create_if_absent_and_keeps_user_edits_across_restarts() {
        use std::sync::Arc;

        use rk_api_core::Namespace;
        use rk_client_api::{CreateOptions, Identity, UpdateOptions};
        use rk_raft_store::{MemCheckpointStore, RaftConfig, RaftStore};
        use rk_wal::{Geometry, MemStore};

        let geo = Geometry {
            segment_len: 4 << 20,
            slots: 4,
        };
        let (store, _) = RaftStore::open(
            MemStore::new(geo).unwrap(),
            MemCheckpointStore::default(),
            RaftConfig::default(),
        )
        .unwrap();
        let client =
            rk_apiserver::LoopbackClient::new(Arc::new(rk_apiserver::ApiPipeline::new(store)));
        let ctx = RequestContext::new(Identity::apiserver());
        let mut ns = Namespace::default();
        "kube-system".clone_into(&mut ns.metadata.name);
        client
            .create_typed(&ctx, &Kube::new(ns), &CreateOptions::default())
            .await
            .unwrap();
        let cfg = ServerConfig::new("/var/lib/rustkube");
        ensure(&client, &ctx, &cfg).await.unwrap();

        // A user edit, then a "restart": nothing is re-created or overwritten.
        let kube_system = || NamespaceScope::Namespaced("kube-system".to_owned());
        let get_opts = GetOptions::default();
        let get_cm =
            || client.get_typed::<Kube<ConfigMap>>(&ctx, kube_system(), "coredns", &get_opts);
        let mut cm = get_cm().await.unwrap();
        let data = cm.0.data.get_or_insert_with(Default::default);
        data.insert("Corefile".to_owned(), ".:53 { whoami }\n".to_owned());
        client
            .update_typed(&ctx, &cm, &UpdateOptions::default())
            .await
            .unwrap();
        let svc_uid = |s: Kube<Service>| s.0.metadata.uid;
        let get_svc =
            || client.get_typed::<Kube<Service>>(&ctx, kube_system(), "kube-dns", &get_opts);
        let uid_before = svc_uid(get_svc().await.unwrap());
        ensure(&client, &ctx, &cfg).await.unwrap();
        let cm = get_cm().await.unwrap();
        let corefile = cm.0.data.and_then(|d| d.get("Corefile").cloned());
        assert_eq!(corefile.as_deref(), Some(".:53 { whoami }\n"));
        assert_eq!(svc_uid(get_svc().await.unwrap()), uid_before);
        let svc = get_svc().await.unwrap();
        assert_eq!(svc.0.spec.cluster_ip, "10.96.0.10");
        assert_eq!(
            svc.0
                .metadata
                .labels
                .unwrap_or_default()
                .get(ADDON_LABEL.0)
                .map(String::as_str),
            Some(ADDON_LABEL.1)
        );
    }

    #[test]
    fn enabled_needs_controllers_no_opt_out_and_a_way_to_run_pods() {
        use crate::config::{AgentJoin, HaClusterConfig};

        // Single node: the in-process agent on a real runtime, at bootstrap.
        let mut cfg = ServerConfig::new("/var/lib/rustkube");
        assert!(enabled(&cfg) && at_bootstrap(&cfg) && !per_leader_term(&cfg));
        cfg.coredns = false;
        assert!(!enabled(&cfg));
        cfg.coredns = true;
        cfg.enable_controllers = false;
        assert!(!enabled(&cfg));
        cfg.enable_controllers = true;
        cfg.runtime = RuntimeMode::Fake;
        assert!(!enabled(&cfg), "--fake-runtime single node stays off");
        // Control plane only: off without workers, on once workers can join.
        cfg.disable_agent = true;
        assert!(!enabled(&cfg));
        cfg.agent_join = Some(AgentJoin::default());
        assert!(enabled(&cfg) && at_bootstrap(&cfg) && !per_leader_term(&cfg));
        cfg.agent_join = None;
        // HA voters (always `--disable-agent`): the elected controller
        // manager reconciles it, never bootstrap; the voters' own runtime
        // setting is irrelevant.
        cfg.ha = Some(HaClusterConfig::default());
        assert!(enabled(&cfg) && per_leader_term(&cfg) && !at_bootstrap(&cfg));
        cfg.coredns = false;
        assert!(
            !enabled(&cfg) && !per_leader_term(&cfg),
            "--no-coredns opts out"
        );
        cfg.coredns = true;
        cfg.enable_controllers = false;
        assert!(!per_leader_term(&cfg));
    }

    fn mem_store() -> rk_raft_store::RaftStore {
        let geo = rk_wal::Geometry {
            segment_len: 4 << 20,
            slots: 4,
        };
        rk_raft_store::RaftStore::open(
            rk_wal::MemStore::new(geo).unwrap(),
            rk_raft_store::MemCheckpointStore::default(),
            rk_raft_store::RaftConfig::default(),
        )
        .unwrap()
        .0
    }

    /// The term reconcile succeeds through a pipeline authorized ONLY by
    /// [`crate::authz::CorednsAddonAuthorizer`] (RBAC included: named PUT +
    /// `escalate` / `bind`), creates each object once, and a later term
    /// leaves them as they are.
    #[tokio::test]
    async fn term_reconcile_creates_once_through_the_scoped_authorizer() {
        use std::sync::Arc;

        use rk_api_core::Namespace;
        use rk_client_api::{CreateOptions, Identity};
        use rk_informer::ShutdownController;

        use crate::bootstrap::ClusterRoleObj;

        let store = mem_store();
        let admin = rk_apiserver::LoopbackClient::new(Arc::new(rk_apiserver::ApiPipeline::new(
            store.clone(),
        )));
        let actx = RequestContext::new(Identity::apiserver());
        let mut ns = Namespace::default();
        "kube-system".clone_into(&mut ns.metadata.name);
        admin
            .create_typed(&actx, &Kube::new(ns), &CreateOptions::default())
            .await
            .unwrap();
        let scoped = rk_apiserver::LoopbackClient::new(Arc::new(
            rk_apiserver::ApiPipeline::new(store)
                .with_authorizer(crate::authz::CorednsAddonAuthorizer),
        ));
        let mut cfg = ServerConfig::new("/var/lib/rustkube");
        cfg.ha = Some(crate::config::HaClusterConfig::default());
        cfg.disable_agent = true;
        let ctl = ShutdownController::new();
        assert!(
            Box::pin(reconcile_for_term(
                scoped.clone(),
                cfg.clone(),
                ctl.signal()
            ))
            .await
        );

        let ks = || NamespaceScope::Namespaced("kube-system".to_owned());
        let opts = GetOptions::default();
        let dep = admin
            .get_typed::<Kube<Deployment>>(&actx, ks(), "coredns", &opts)
            .await
            .unwrap();
        let svc = admin
            .get_typed::<Kube<Service>>(&actx, ks(), "kube-dns", &opts)
            .await
            .unwrap();
        assert_eq!(svc.0.spec.cluster_ip, cfg.cluster_dns_ip().to_string());
        // The worker settings (F-124) through the same scoped authorizer.
        let node_cfg = admin
            .get_typed::<Kube<ConfigMap>>(&actx, ks(), crate::node_config::NAME, &opts)
            .await
            .unwrap();
        let published = crate::node_config::NodeClusterConfig::from_data(
            &node_cfg.0.data.clone().unwrap_or_default(),
        );
        assert_eq!(
            published,
            crate::node_config::NodeClusterConfig::from_server(&cfg)
        );
        let cr = admin
            .get_typed::<ClusterRoleObj>(&actx, NamespaceScope::Cluster, "system:coredns", &opts)
            .await
            .unwrap();
        assert_eq!(
            cr.0.metadata
                .labels
                .clone()
                .unwrap_or_default()
                .get(ADDON_LABEL.0)
                .map(String::as_str),
            Some(ADDON_LABEL.1)
        );

        // A later term (failover): every object present, nothing re-created.
        assert!(Box::pin(reconcile_for_term(scoped, cfg, ctl.signal())).await);
        let dep2 = admin
            .get_typed::<Kube<Deployment>>(&actx, ks(), "coredns", &opts)
            .await
            .unwrap();
        assert_eq!(dep2.0.metadata.uid, dep.0.metadata.uid);
        assert_eq!(
            dep2.0.metadata.resource_version,
            dep.0.metadata.resource_version
        );
        let cr2 = admin
            .get_typed::<ClusterRoleObj>(&actx, NamespaceScope::Cluster, "system:coredns", &opts)
            .await
            .unwrap();
        assert_eq!(
            cr2.0.metadata.resource_version,
            cr.0.metadata.resource_version
        );
        let node_cfg2 = admin
            .get_typed::<Kube<ConfigMap>>(&actx, ks(), crate::node_config::NAME, &opts)
            .await
            .unwrap();
        assert_eq!(
            node_cfg2.0.metadata.resource_version,
            node_cfg.0.metadata.resource_version
        );
    }

    /// F-139: a term restores a tampered worker-settings ConfigMap to this
    /// server's flags (the CoreDNS objects stay user-owned).
    #[tokio::test]
    async fn term_reconcile_restores_tampered_node_config() {
        use std::sync::Arc;

        use rk_api_core::Namespace;
        use rk_client_api::{CreateOptions, Identity, UpdateOptions};
        use rk_informer::ShutdownController;

        let store = mem_store();
        let admin = rk_apiserver::LoopbackClient::new(Arc::new(rk_apiserver::ApiPipeline::new(
            store.clone(),
        )));
        let actx = RequestContext::new(Identity::apiserver());
        let mut ns = Namespace::default();
        "kube-system".clone_into(&mut ns.metadata.name);
        admin
            .create_typed(&actx, &Kube::new(ns), &CreateOptions::default())
            .await
            .unwrap();
        let scoped = rk_apiserver::LoopbackClient::new(Arc::new(
            rk_apiserver::ApiPipeline::new(store)
                .with_authorizer(crate::authz::CorednsAddonAuthorizer),
        ));
        let mut cfg = ServerConfig::new("/var/lib/rustkube");
        cfg.ha = Some(crate::config::HaClusterConfig::default());
        cfg.disable_agent = true;
        let want = crate::node_config::NodeClusterConfig::from_server(&cfg).unwrap();
        let ctl = ShutdownController::new();
        assert!(
            Box::pin(reconcile_for_term(
                scoped.clone(),
                cfg.clone(),
                ctl.signal()
            ))
            .await
        );

        let ks = || NamespaceScope::Namespaced("kube-system".to_owned());
        let opts = GetOptions::default();
        let mut tampered = admin
            .get_typed::<Kube<ConfigMap>>(&actx, ks(), crate::node_config::NAME, &opts)
            .await
            .unwrap();
        let uid = tampered.0.metadata.uid.clone();
        let data = tampered.0.data.get_or_insert_with(Default::default);
        data.insert("clusterCIDR".to_owned(), "10.0.0.0/8".to_owned());
        data.insert("clusterDomain".to_owned(), "evil.example".to_owned());
        admin
            .update_typed(&actx, &tampered, &UpdateOptions::default())
            .await
            .unwrap();

        assert!(Box::pin(reconcile_for_term(scoped, cfg, ctl.signal())).await);
        let restored = admin
            .get_typed::<Kube<ConfigMap>>(&actx, ks(), crate::node_config::NAME, &opts)
            .await
            .unwrap();
        assert_eq!(restored.0.metadata.uid, uid, "updated in place");
        assert_eq!(
            crate::node_config::NodeClusterConfig::from_data(&restored.0.data.unwrap_or_default()),
            Ok(want)
        );
    }

    /// What [`served_dns`] reads from a Corefile without imports.
    fn corefile_zones(text: &str) -> Option<Vec<String>> {
        corefile::parse(text)
            .map(|c| c.served_zones())
            .filter(|z| !z.is_empty())
    }

    /// The zones a Corefile serves, explicit or (F-164 r2) inherited from
    /// the server block.
    #[test]
    fn served_corefile_zones() {
        fn some(z: &[&str]) -> Option<Vec<String>> {
            Some(z.iter().map(|z| (*z).to_owned()).collect())
        }
        let stock = items(&ServerConfig::new("/x")).unwrap();
        let cm = decode::<Kube<ConfigMap>>(&stock[3]).unwrap();
        let corefile = cm.0.data.unwrap_or_default()["Corefile"].clone();
        let zones = corefile_zones(&corefile);
        assert_eq!(
            zones.as_deref(),
            Some(
                &[
                    "cluster.local".to_owned(),
                    "in-addr.arpa".into(),
                    "ip6.arpa".into()
                ][..]
            )
        );
        assert_eq!(corefile_zones(".:53 { whoami }\n"), None);
        assert_eq!(corefile_zones("  kubernetes {\n"), None, "unbalanced");
        assert_eq!(
            corefile_zones(".:53 {\n kubernetes Rk.Test. in-addr.arpa{\n }\n}\n"),
            None,
            "a glued brace leaves the braces unbalanced"
        );
        assert_eq!(
            corefile_zones(".:53 {\n kubernetes Rk.Test. in-addr.arpa {\n }\n}\n"),
            some(&["rk.test", "in-addr.arpa"]),
            "normalized"
        );
        // F-164 r2: a zone inherited from the server block key.
        assert_eq!(
            corefile_zones("Cluster.Local.:53 {\n  kubernetes {\n    pods insecure\n  }\n}\n"),
            some(&["cluster.local"])
        );
        assert_eq!(
            corefile_zones("dns://rk.test:53, in-addr.arpa {\n  kubernetes # comment\n}\n"),
            some(&["rk.test", "in-addr.arpa"]),
            "several keys, scheme, default port"
        );
        assert_eq!(
            corefile_zones("rk.test:53 { kubernetes }\n"),
            some(&["rk.test"])
        );
        for unserved in [
            ".:53 {\n  kubernetes {\n  }\n}\n",
            "rk.test:1053 {\n  kubernetes\n}\n",
            "tls://rk.test:53 {\n  kubernetes\n}\n",
            "example.org:53 {\n  kubernetes rk.test\n}\n",
            "(snip) {\n  kubernetes\n}\n",
            ".:53 {\n  log . \"{ kubernetes rk.test\"\n}\n",
            ".:53 {\n  forward . /etc/resolv.conf {\n    kubernetes rk.test\n  }\n}\n",
        ] {
            assert_eq!(corefile_zones(unserved), None, "{unserved:?}");
        }
        assert_eq!(
            corefile_zones("svc.rk.test:53 rk.test {\n  kubernetes svc.rk.test other.test\n}\n"),
            some(&["svc.rk.test"]),
            "an explicit zone the block never receives is not served"
        );
    }

    /// F-164 (r2): each DNS value workers are told is one the add-on
    /// confirms, else the one it serves, else the last published one.
    #[test]
    fn dns_values_workers_are_told() {
        let ip = |s: &str| s.parse::<IpAddr>().unwrap();
        let want = (ip("10.96.0.53"), "rk.test");
        let last = Some((ip("10.96.0.10"), "cluster.local"));
        let ok = |p: Result<DnsPublication, Vec<String>>| {
            let p = p.unwrap();
            (p.ip.to_string(), p.domain, p.refused.len())
        };
        // The add-on serves the flags.
        let served = ServedDns {
            ip: Some(ip("10.96.0.53")),
            zones: Some(vec!["rk.test".into(), "in-addr.arpa".into()]),
            installed: true,
            ..ServedDns::default()
        };
        assert_eq!(
            ok(dns_publication(want, &served, last)),
            ("10.96.0.53".into(), "rk.test".into(), 0)
        );
        // A change the add-on does not serve: refused, its values kept.
        let served = ServedDns {
            ip: Some(ip("10.96.0.10")),
            zones: Some(vec![
                "in-addr.arpa".into(),
                "old.zone".into(),
                "cluster.local".into(),
            ]),
            installed: true,
            ..ServedDns::default()
        };
        let p = dns_publication(want, &served, last).unwrap();
        assert_eq!(p.refused.len(), 2, "{:?}", p.refused);
        assert!(
            p.refused[0].contains("--cluster-dns 10.96.0.53"),
            "{:?}",
            p.refused
        );
        assert!(
            p.refused[1].contains("--cluster-domain rk.test"),
            "{:?}",
            p.refused
        );
        assert_eq!(ok(Ok(p)), ("10.96.0.10".into(), "cluster.local".into(), 2));
        assert_eq!(
            ok(dns_publication(want, &served, None)),
            ("10.96.0.10".into(), "old.zone".into(), 2),
            "first served forward zone"
        );
        // F-164 r2: what the add-on cannot confirm keeps the last
        // publication, or with none publishes nothing.
        let unknown = [
            ServedDns::default(),
            ServedDns {
                ip: None,
                zones: Some(vec!["rk.test".into()]),
                installed: true,
                ..ServedDns::default()
            },
            ServedDns {
                ip: Some(ip("10.96.0.53")),
                zones: Some(vec!["in-addr.arpa".into()]),
                installed: true,
                ..ServedDns::default()
            },
            ServedDns {
                ip: Some(ip("10.96.0.53")),
                zones: None,
                installed: true,
                ..ServedDns::default()
            },
        ];
        let kept = [
            ("10.96.0.10", "cluster.local", 2),
            ("10.96.0.10", "rk.test", 1),
            ("10.96.0.53", "cluster.local", 1),
            ("10.96.0.53", "cluster.local", 1),
        ];
        for (served, (kip, kdomain, n)) in unknown.iter().zip(kept) {
            assert_eq!(
                ok(dns_publication(want, served, last)),
                (kip.into(), kdomain.into(), n),
                "{served:?}"
            );
            let none = dns_publication(want, served, None).unwrap_err();
            assert!(!none.is_empty(), "{served:?}");
        }
    }

    /// F-164: a later term whose `--cluster-dns` / `--cluster-domain` the
    /// existing add-on does not serve keeps telling workers what it serves
    /// (the other settings still follow the flags); once the operator
    /// deletes the Service and Corefile, the next term re-creates them and
    /// publishes the new values.
    #[tokio::test]
    async fn term_reconcile_refuses_dns_changes_the_addon_does_not_serve() {
        use std::sync::Arc;

        use rk_api_core::Namespace;
        use rk_client_api::{CreateOptions, DeleteOptions, Identity};
        use rk_informer::ShutdownController;

        use crate::node_config::NodeClusterConfig;

        let store = mem_store();
        let admin = rk_apiserver::LoopbackClient::new(Arc::new(rk_apiserver::ApiPipeline::new(
            store.clone(),
        )));
        let actx = RequestContext::new(Identity::apiserver());
        let mut ns = Namespace::default();
        "kube-system".clone_into(&mut ns.metadata.name);
        admin
            .create_typed(&actx, &Kube::new(ns), &CreateOptions::default())
            .await
            .unwrap();
        let scoped = rk_apiserver::LoopbackClient::new(Arc::new(
            rk_apiserver::ApiPipeline::new(store)
                .with_authorizer(crate::authz::CorednsAddonAuthorizer),
        ));
        let mut old = ServerConfig::new("/var/lib/rustkube");
        old.ha = Some(crate::config::HaClusterConfig::default());
        old.disable_agent = true;
        let ctl = ShutdownController::new();
        assert!(
            Box::pin(reconcile_for_term(
                scoped.clone(),
                old.clone(),
                ctl.signal()
            ))
            .await
        );

        let mut new = old.clone();
        new.cluster_dns = Some("10.96.0.53".parse().unwrap());
        "rk.test".clone_into(&mut new.cluster_domain);
        new.pod_cidr = "10.245.0.0/16".parse().unwrap();
        assert!(
            Box::pin(reconcile_for_term(
                scoped.clone(),
                new.clone(),
                ctl.signal()
            ))
            .await
        );

        let ks = || NamespaceScope::Namespaced("kube-system".to_owned());
        let opts = GetOptions::default();
        let published = async || {
            let cm = admin
                .get_typed::<Kube<ConfigMap>>(&actx, ks(), crate::node_config::NAME, &opts)
                .await
                .unwrap();
            NodeClusterConfig::from_data(&cm.0.data.unwrap_or_default()).unwrap()
        };
        let got = published().await;
        let old_want = NodeClusterConfig::from_server(&old).unwrap();
        let new_want = NodeClusterConfig::from_server(&new).unwrap();
        assert_eq!(
            got.cluster_dns, old_want.cluster_dns,
            "served Service IP kept"
        );
        assert_eq!(
            got.cluster_domain, old_want.cluster_domain,
            "served zone kept"
        );
        assert_eq!(
            got.cluster_cidr, new_want.cluster_cidr,
            "non-DNS flags still apply"
        );

        // The coordinated migration the refusal names.
        let del = DeleteOptions::default();
        admin
            .delete_typed::<Kube<Service>>(&actx, ks(), "kube-dns", &del)
            .await
            .unwrap();
        admin
            .delete_typed::<Kube<ConfigMap>>(&actx, ks(), "coredns", &del)
            .await
            .unwrap();
        assert!(Box::pin(reconcile_for_term(scoped, new.clone(), ctl.signal())).await);
        assert_eq!(published().await, new_want);
        let svc = admin
            .get_typed::<Kube<Service>>(&actx, ks(), "kube-dns", &opts)
            .await
            .unwrap();
        assert_eq!(svc.0.spec.cluster_ip, "10.96.0.53");
    }

    /// F-164 r2: a Corefile whose `kubernetes` plugin inherits its zone from
    /// the server block (`rk.test:53 { kubernetes { ... } }`) is recognized,
    /// and a requested domain the add-on does not confirm (an inherited zone
    /// that differs, or no `kubernetes` zone at all) never reaches workers:
    /// the last verified publication is kept.
    #[tokio::test]
    async fn term_reconcile_checks_inherited_corefile_zones() {
        use std::sync::Arc;

        use rk_api_core::Namespace;
        use rk_client_api::{CreateOptions, Identity, UpdateOptions};
        use rk_informer::ShutdownController;

        use crate::node_config::NodeClusterConfig;

        let store = mem_store();
        let admin = rk_apiserver::LoopbackClient::new(Arc::new(rk_apiserver::ApiPipeline::new(
            store.clone(),
        )));
        let actx = RequestContext::new(Identity::apiserver());
        let mut ns = Namespace::default();
        "kube-system".clone_into(&mut ns.metadata.name);
        admin
            .create_typed(&actx, &Kube::new(ns), &CreateOptions::default())
            .await
            .unwrap();
        let scoped = rk_apiserver::LoopbackClient::new(Arc::new(
            rk_apiserver::ApiPipeline::new(store)
                .with_authorizer(crate::authz::CorednsAddonAuthorizer),
        ));
        let mut cfg = ServerConfig::new("/var/lib/rustkube");
        cfg.ha = Some(crate::config::HaClusterConfig::default());
        cfg.disable_agent = true;
        let ctl = ShutdownController::new();
        let ks = || NamespaceScope::Namespaced("kube-system".to_owned());
        let opts = GetOptions::default();
        let set_corefile = async |text: &str| {
            let mut cm = admin
                .get_typed::<Kube<ConfigMap>>(&actx, ks(), "coredns", &opts)
                .await
                .unwrap();
            cm.0.data
                .get_or_insert_with(Default::default)
                .insert("Corefile".to_owned(), text.to_owned());
            admin
                .update_typed(&actx, &cm, &UpdateOptions::default())
                .await
                .unwrap();
        };
        let term = async |domain: &str| {
            let mut c = cfg.clone();
            domain.clone_into(&mut c.cluster_domain);
            assert!(Box::pin(reconcile_for_term(scoped.clone(), c, ctl.signal())).await);
            let cm = admin
                .get_typed::<Kube<ConfigMap>>(&actx, ks(), crate::node_config::NAME, &opts)
                .await
                .unwrap();
            NodeClusterConfig::from_data(&cm.0.data.unwrap_or_default()).unwrap()
        };
        assert_eq!(term("cluster.local").await.cluster_domain, "cluster.local");

        // The zone is inherited from the server block key; it differs.
        set_corefile(
            "cluster.local:53 {\n    errors\n    kubernetes {\n        pods insecure\n    }\n}\n\
             .:53 {\n    forward . /etc/resolv.conf\n}\n",
        )
        .await;
        let got = term("rk.test").await;
        assert_eq!(
            got.cluster_domain, "cluster.local",
            "an inherited zone that differs keeps the last verified domain"
        );
        assert_eq!(got.cluster_dns, cfg.cluster_dns_ip());

        // The inherited zone matches the request: published.
        set_corefile("rk.test:53 {\n    kubernetes {\n        pods insecure\n    }\n}\n").await;
        assert_eq!(
            term("rk.test").await.cluster_domain,
            "rk.test",
            "an inherited zone matching the request is published"
        );

        // No `kubernetes` zone at all: the last verified domain is kept.
        set_corefile(".:53 {\n    forward . /etc/resolv.conf\n}\n").await;
        assert_eq!(
            term("other.test").await.cluster_domain,
            "rk.test",
            "a Corefile with no recognizable zone keeps the last verified domain"
        );
    }

    /// F-250: while the routing is partly unchecked, a published domain is
    /// kept as it is; with none published, the visible blocks decide.
    #[test]
    fn unchecked_routing_keeps_the_published_domain() {
        let ip = |s: &str| s.parse::<IpAddr>().unwrap();
        let served = ServedDns {
            ip: Some(ip("10.96.0.10")),
            zones: Some(vec!["rk.test".into()]),
            installed: true,
            unchecked: Some("import x cannot be followed".into()),
        };
        let want = (ip("10.96.0.10"), "rk.test");
        let p = dns_publication(want, &served, Some((ip("10.96.0.10"), "cluster.local"))).unwrap();
        assert_eq!(
            p.domain, "cluster.local",
            "a change is never made unchecked"
        );
        assert_eq!(p.refused.len(), 1, "{:?}", p.refused);
        assert!(
            p.refused[0].contains("cannot be fully checked: import x"),
            "{:?}",
            p.refused
        );
        let p = dns_publication(want, &served, Some((ip("10.96.0.10"), "rk.test"))).unwrap();
        assert_eq!(
            (p.domain.as_str(), p.refused.len()),
            ("rk.test", 0),
            "unchanged: kept"
        );
        let p = dns_publication(want, &served, None).unwrap();
        assert_eq!(
            (p.domain.as_str(), p.refused.len()),
            ("rk.test", 0),
            "visible blocks decide"
        );
    }

    /// The scoped add-on term client and an admin client over one store, with
    /// `kube-system` created.
    async fn term_clients() -> (
        rk_apiserver::LoopbackClient<rk_raft_store::RaftStore>,
        rk_apiserver::LoopbackClient<rk_raft_store::RaftStore>,
    ) {
        use std::sync::Arc;

        use rk_api_core::Namespace;
        use rk_client_api::{CreateOptions, Identity};

        let store = mem_store();
        let admin = rk_apiserver::LoopbackClient::new(Arc::new(rk_apiserver::ApiPipeline::new(
            store.clone(),
        )));
        let actx = RequestContext::new(Identity::apiserver());
        let mut ns = Namespace::default();
        "kube-system".clone_into(&mut ns.metadata.name);
        admin
            .create_typed(&actx, &Kube::new(ns), &CreateOptions::default())
            .await
            .unwrap();
        let scoped = rk_apiserver::LoopbackClient::new(Arc::new(
            rk_apiserver::ApiPipeline::new(store)
                .with_authorizer(crate::authz::CorednsAddonAuthorizer),
        ));
        (admin, scoped)
    }

    /// K3s's stock Corefile shape, serving `zone`.
    fn k3s_corefile(zone: &str) -> String {
        format!(
            ".:53 {{\n    errors\n    kubernetes {zone} in-addr.arpa ip6.arpa {{\n      \
             pods insecure\n      fallthrough in-addr.arpa ip6.arpa\n    }}\n    \
             forward . /etc/resolv.conf\n    import /etc/coredns/custom/*.override\n}}\n\
             import /etc/coredns/custom/*.server\n"
        )
    }

    /// Replaces the stored Corefile with `text`.
    async fn set_corefile(
        admin: &rk_apiserver::LoopbackClient<rk_raft_store::RaftStore>,
        text: &str,
    ) {
        use rk_client_api::{Identity, UpdateOptions};

        let actx = RequestContext::new(Identity::apiserver());
        let ks = NamespaceScope::Namespaced("kube-system".to_owned());
        let mut cm = admin
            .get_typed::<Kube<ConfigMap>>(&actx, ks, "coredns", &GetOptions::default())
            .await
            .unwrap();
        cm.0.data
            .get_or_insert_with(Default::default)
            .insert("Corefile".to_owned(), text.to_owned());
        admin
            .update_typed(&actx, &cm, &UpdateOptions::default())
            .await
            .unwrap();
    }

    /// K3s's Deployment layout: the optional `coredns-custom` ConfigMap
    /// mounted at `/etc/coredns/custom`.
    async fn mount_coredns_custom(admin: &rk_apiserver::LoopbackClient<rk_raft_store::RaftStore>) {
        use rk_api_core::{ConfigMapVolumeSource, LocalObjectReference, Volume, VolumeMount};
        use rk_client_api::{Identity, UpdateOptions};

        let actx = RequestContext::new(Identity::apiserver());
        let ks = NamespaceScope::Namespaced("kube-system".to_owned());
        let mut dep = admin
            .get_typed::<Kube<Deployment>>(&actx, ks, "coredns", &GetOptions::default())
            .await
            .unwrap();
        let pod = &mut dep.0.spec.template.spec;
        let mut vol = Volume::default();
        "custom-config-volume".clone_into(&mut vol.name);
        vol.volume_source.config_map = Some(Box::new(ConfigMapVolumeSource {
            local_object_reference: LocalObjectReference {
                name: IMPORT_CONFIG_MAP.to_owned(),
            },
            optional: Some(true),
            ..ConfigMapVolumeSource::default()
        }));
        pod.volumes.push(vol);
        let containers = pod.containers.get_or_insert_with(Vec::new);
        containers[0].volume_mounts.push(VolumeMount {
            name: "custom-config-volume".to_owned(),
            mount_path: "/etc/coredns/custom".to_owned(),
            read_only: true,
            ..VolumeMount::default()
        });
        admin
            .update_typed(&actx, &dep, &UpdateOptions::default())
            .await
            .unwrap();
    }

    /// Creates `ConfigMap kube-system/coredns-custom` with `files`.
    async fn create_coredns_custom(
        admin: &rk_apiserver::LoopbackClient<rk_raft_store::RaftStore>,
        files: &[(&str, &str)],
    ) {
        use rk_client_api::{CreateOptions, Identity};

        let mut custom = ConfigMap::default();
        IMPORT_CONFIG_MAP.clone_into(&mut custom.metadata.name);
        "kube-system".clone_into(&mut custom.metadata.namespace);
        custom.data = Some(
            files
                .iter()
                .map(|(k, v)| ((*k).to_owned(), (*v).to_owned()))
                .collect(),
        );
        admin
            .create_typed(
                &RequestContext::new(Identity::apiserver()),
                &Kube::new(custom),
                &CreateOptions::default(),
            )
            .await
            .unwrap();
    }

    /// A term of the HA add-on reconcile for `domain`; the published worker
    /// settings after it, if any.
    async fn term_publishes(
        admin: &rk_apiserver::LoopbackClient<rk_raft_store::RaftStore>,
        scoped: &rk_apiserver::LoopbackClient<rk_raft_store::RaftStore>,
        domain: &str,
    ) -> Option<String> {
        use rk_client_api::Identity;
        use rk_informer::ShutdownController;

        fn start_term(
            scoped: rk_apiserver::LoopbackClient<rk_raft_store::RaftStore>,
            domain: &str,
            signal: rk_informer::ShutdownSignal,
        ) -> std::pin::Pin<Box<dyn std::future::Future<Output = bool> + Send>> {
            let mut cfg = ServerConfig::new("/var/lib/rustkube");
            cfg.ha = Some(crate::config::HaClusterConfig::default());
            cfg.disable_agent = true;
            domain.clone_into(&mut cfg.cluster_domain);
            Box::pin(reconcile_for_term(scoped, cfg, signal))
        }

        let ctl = ShutdownController::new();
        assert!(start_term(scoped.clone(), domain, ctl.signal()).await);
        let got = admin
            .get_typed::<Kube<ConfigMap>>(
                &RequestContext::new(Identity::apiserver()),
                NamespaceScope::Namespaced("kube-system".to_owned()),
                crate::node_config::NAME,
                &GetOptions::default(),
            )
            .await;
        match got {
            Ok(cm) => Some(
                crate::node_config::NodeClusterConfig::from_data(&cm.0.data.unwrap_or_default())
                    .unwrap()
                    .cluster_domain,
            ),
            Err(e) if e.is_not_found() => None,
            Err(e) => panic!("get {}: {e}", crate::node_config::NAME),
        }
    }

    /// F-259 (rc9 Astra RC9-01): nothing published yet, one readable imported
    /// block shadows the requested domain, and a later imported file has a
    /// nested import that cannot be followed. The known shadow still counts:
    /// the shadowed domain is not published (nothing is, as no other
    /// `kubernetes` zone is served), and the Warning Event names the nested
    /// import.
    #[tokio::test]
    async fn first_publication_keeps_a_known_imported_shadow() {
        use rk_api_core::Event;
        use rk_client_api::{DeleteOptions, Identity};

        let (admin, scoped) = term_clients().await;
        let actx = RequestContext::new(Identity::apiserver());
        let ks = || NamespaceScope::Namespaced("kube-system".to_owned());
        // A first term installs the add-on objects (and publishes).
        assert_eq!(
            term_publishes(&admin, &scoped, "cluster.local")
                .await
                .as_deref(),
            Some("cluster.local")
        );
        set_corefile(&admin, &k3s_corefile("rk.test")).await;
        Box::pin(mount_coredns_custom(&admin)).await;
        create_coredns_custom(
            &admin,
            &[
                ("a.server", "rk.test:53 {\n    forward . 8.8.8.8\n}\n"),
                (
                    "b.server",
                    "import /etc/coredns/more/*.server\nunrelated.test:53 {\n    \
                     forward . 8.8.8.8\n}\n",
                ),
            ],
        )
        .await;
        // Nothing published: this is the first publication.
        admin
            .delete_typed::<Kube<ConfigMap>>(
                &actx,
                ks(),
                crate::node_config::NAME,
                &DeleteOptions::default(),
            )
            .await
            .unwrap();
        assert_eq!(
            term_publishes(&admin, &scoped, "rk.test").await,
            None,
            "a known shadow is never dropped because another import is unknown"
        );
        let ev = admin
            .get_typed::<Kube<Event>>(
                &actx,
                ks(),
                "coredns.rk-corefile-routing-unchecked",
                &GetOptions::default(),
            )
            .await
            .unwrap();
        assert!(
            ev.0.message.contains("b.server imports further files"),
            "{}",
            ev.0.message
        );
    }

    /// F-259 (the F-250 residual): a plugin ahead of `kubernetes` that may
    /// take the lookup (`hosts` without `fallthrough`) leaves the routing
    /// unchecked, so a published domain is kept; with `fallthrough` the
    /// lookup reaches `kubernetes` and the change is confirmed.
    #[tokio::test]
    async fn a_plugin_ahead_of_kubernetes_keeps_the_published_domain() {
        let (admin, scoped) = term_clients().await;
        assert_eq!(
            term_publishes(&admin, &scoped, "cluster.local")
                .await
                .as_deref(),
            Some("cluster.local")
        );
        let corefile = |hosts: &str| {
            format!(
                ".:53 {{\n    errors\n    {hosts}\n    kubernetes cluster.local rk.test {{\n      \
                 fallthrough in-addr.arpa\n    }}\n    forward . /etc/resolv.conf\n}}\n"
            )
        };
        set_corefile(&admin, &corefile("hosts /etc/coredns/NodeHosts")).await;
        assert_eq!(
            term_publishes(&admin, &scoped, "rk.test").await.as_deref(),
            Some("cluster.local"),
            "`hosts` without fallthrough may answer the lookup"
        );
        set_corefile(
            &admin,
            &corefile("hosts /etc/coredns/NodeHosts {\n      fallthrough\n    }"),
        )
        .await;
        assert_eq!(
            term_publishes(&admin, &scoped, "rk.test").await.as_deref(),
            Some("rk.test"),
            "with fallthrough the lookup reaches kubernetes"
        );
    }

    /// F-272 (Savant S-80/S-81): a K3s `*.override` file adds its plugins to
    /// the server block importing it, and a `hosts` file with `fallthrough`
    /// still answers the names it lists. A `rewrite` it adds, or a hosts file
    /// listing the probed Service name, keeps the published domain; a hosts
    /// file listing other names lets the change be confirmed.
    #[tokio::test]
    async fn block_imports_and_hosts_files_keep_the_published_domain() {
        use rk_client_api::{DeleteOptions, Identity};

        let (admin, scoped) = term_clients().await;
        let actx = RequestContext::new(Identity::apiserver());
        assert_eq!(
            term_publishes(&admin, &scoped, "cluster.local")
                .await
                .as_deref(),
            Some("cluster.local")
        );
        set_corefile(&admin, &k3s_corefile("cluster.local rk.test")).await;
        Box::pin(mount_coredns_custom(&admin)).await;
        let custom = async |files: &[(&str, &str)]| {
            let gone = admin
                .delete_typed::<Kube<ConfigMap>>(
                    &actx,
                    NamespaceScope::Namespaced("kube-system".to_owned()),
                    IMPORT_CONFIG_MAP,
                    &DeleteOptions::default(),
                )
                .await;
            assert!(gone.is_ok() || gone.is_err_and(|e| e.is_not_found()));
            create_coredns_custom(&admin, files).await;
        };
        custom(&[(
            "x.override",
            "rewrite name exact kubernetes.default.svc.rk.test x.invalid\n",
        )])
        .await;
        assert_eq!(
            term_publishes(&admin, &scoped, "rk.test").await.as_deref(),
            Some("cluster.local"),
            "a rewrite an override adds runs ahead of kubernetes"
        );
        let hosts = "hosts /etc/coredns/custom/node.hosts {\n    fallthrough\n}\n";
        custom(&[
            ("x.override", hosts),
            ("node.hosts", "10.0.0.9 kubernetes.default.svc.rk.test\n"),
        ])
        .await;
        assert_eq!(
            term_publishes(&admin, &scoped, "rk.test").await.as_deref(),
            Some("cluster.local"),
            "hosts answers a name its file lists before it falls through"
        );
        custom(&[("x.override", hosts), ("node.hosts", "10.0.0.9 rkd\n")]).await;
        assert_eq!(
            term_publishes(&admin, &scoped, "rk.test").await.as_deref(),
            Some("rk.test"),
            "a hosts file listing other names falls through to kubernetes"
        );
    }

    /// F-250 (rc7 Astra RC7-09): server blocks a K3s-style Corefile imports
    /// from `ConfigMap kube-system/coredns-custom` take part in the routing.
    /// A more specific imported block shadowing the zone refuses it (the last
    /// published domain is kept); with the ConfigMap absent, there is no
    /// imported block and the zone is confirmed; once the import cannot be
    /// followed (the directory is no longer mounted), the published domain
    /// is kept.
    #[tokio::test]
    async fn term_reconcile_routes_through_imported_server_blocks() {
        use rk_client_api::{DeleteOptions, Identity, UpdateOptions};
        use rk_informer::ShutdownController;

        use crate::node_config::NodeClusterConfig;

        let (admin, scoped) = term_clients().await;
        let actx = RequestContext::new(Identity::apiserver());
        let mut cfg = ServerConfig::new("/var/lib/rustkube");
        cfg.ha = Some(crate::config::HaClusterConfig::default());
        cfg.disable_agent = true;
        let ctl = ShutdownController::new();
        let ks = || NamespaceScope::Namespaced("kube-system".to_owned());
        let opts = GetOptions::default();
        let term = async |domain: &str| {
            let mut c = cfg.clone();
            domain.clone_into(&mut c.cluster_domain);
            assert!(Box::pin(reconcile_for_term(scoped.clone(), c, ctl.signal())).await);
            let cm = admin
                .get_typed::<Kube<ConfigMap>>(&actx, ks(), crate::node_config::NAME, &opts)
                .await
                .unwrap();
            NodeClusterConfig::from_data(&cm.0.data.unwrap_or_default()).unwrap()
        };
        assert_eq!(term("cluster.local").await.cluster_domain, "cluster.local");

        // K3s layout: the Corefile imports /etc/coredns/custom/*.server, and
        // the Deployment mounts the optional coredns-custom ConfigMap there.
        set_corefile(&admin, &k3s_corefile("rk.test")).await;
        Box::pin(mount_coredns_custom(&admin)).await;

        // An imported, more specific block takes rk.test's lookups.
        create_coredns_custom(
            &admin,
            &[
                ("a.server", "rk.test:53 {\n    forward . 8.8.8.8\n}\n"),
                ("x.override", "log\n"),
            ],
        )
        .await;
        assert_eq!(
            term("rk.test").await.cluster_domain,
            "cluster.local",
            "a zone shadowed by an imported block is refused; the last domain is kept"
        );

        // No coredns-custom: nothing imported, rk.test confirmed.
        admin
            .delete_typed::<Kube<ConfigMap>>(
                &actx,
                ks(),
                IMPORT_CONFIG_MAP,
                &DeleteOptions::default(),
            )
            .await
            .unwrap();
        assert_eq!(
            term("rk.test").await.cluster_domain,
            "rk.test",
            "an absent optional ConfigMap adds no block"
        );

        // The directory is no longer mounted: the import cannot be followed.
        let mut dep = admin
            .get_typed::<Kube<Deployment>>(&actx, ks(), "coredns", &opts)
            .await
            .unwrap();
        for c in dep.0.spec.template.spec.containers.iter_mut().flatten() {
            c.volume_mounts.retain(|m| m.name != "custom-config-volume");
        }
        admin
            .update_typed(&actx, &dep, &UpdateOptions::default())
            .await
            .unwrap();
        // The visible blocks would confirm in-addr.arpa only, never a change.
        assert_eq!(
            term("other.test").await.cluster_domain,
            "rk.test",
            "unchecked routing keeps the published domain"
        );
    }

    /// F-250: nothing published yet and an import that cannot be followed
    /// (the stock Deployment does not mount /etc/coredns/custom): the visible
    /// blocks decide, and a Warning Event on ConfigMap kube-system/coredns
    /// says imported blocks were not checked.
    #[tokio::test]
    async fn first_publication_with_an_unfollowable_import_warns() {
        use rk_api_core::Event;
        use rk_client_api::{CreateOptions, Identity};
        use rk_informer::ShutdownController;

        use crate::node_config::NodeClusterConfig;

        let (admin, scoped) = term_clients().await;
        let actx = RequestContext::new(Identity::apiserver());
        let ks = || NamespaceScope::Namespaced("kube-system".to_owned());
        let opts = GetOptions::default();
        // A migrated K3s Corefile, present before the first term.
        let mut cm = ConfigMap::default();
        "coredns".clone_into(&mut cm.metadata.name);
        "kube-system".clone_into(&mut cm.metadata.namespace);
        cm.data = Some(
            [("Corefile".to_owned(), k3s_corefile("cluster.local"))]
                .into_iter()
                .collect(),
        );
        admin
            .create_typed(&actx, &Kube::new(cm), &CreateOptions::default())
            .await
            .unwrap();
        let mut cfg = ServerConfig::new("/var/lib/rustkube");
        cfg.ha = Some(crate::config::HaClusterConfig::default());
        cfg.disable_agent = true;
        let ctl = ShutdownController::new();
        assert!(Box::pin(reconcile_for_term(scoped, cfg, ctl.signal())).await);

        let published = admin
            .get_typed::<Kube<ConfigMap>>(&actx, ks(), crate::node_config::NAME, &opts)
            .await
            .unwrap();
        let published =
            NodeClusterConfig::from_data(&published.0.data.unwrap_or_default()).unwrap();
        assert_eq!(published.cluster_domain, "cluster.local");
        let ev = admin
            .get_typed::<Kube<Event>>(&actx, ks(), "coredns.rk-corefile-routing-unchecked", &opts)
            .await
            .unwrap();
        assert_eq!(ev.0.reason, REASON_COREFILE_UNCHECKED);
        assert_eq!(ev.0.type_, "Warning");
        assert_eq!(ev.0.involved_object.name, "coredns");
        assert!(
            ev.0.message.contains("/etc/coredns/custom"),
            "{}",
            ev.0.message
        );
    }

    /// A term that ended before the reconcile writes nothing.
    #[tokio::test]
    async fn term_reconcile_stops_with_the_term() {
        use std::sync::Arc;

        use rk_client_api::Identity;
        use rk_informer::ShutdownController;

        let store = mem_store();
        let client =
            rk_apiserver::LoopbackClient::new(Arc::new(rk_apiserver::ApiPipeline::new(store)));
        let ctl = ShutdownController::new();
        let sig = ctl.signal();
        ctl.shutdown();
        let cfg = ServerConfig::new("/var/lib/rustkube");
        assert!(!Box::pin(reconcile_for_term(client.clone(), cfg, sig)).await);
        let ctx = RequestContext::new(Identity::apiserver());
        let got = client
            .get_typed::<Kube<Deployment>>(
                &ctx,
                NamespaceScope::Namespaced("kube-system".to_owned()),
                "coredns",
                &GetOptions::default(),
            )
            .await;
        assert!(got.is_err_and(|e| e.is_not_found()));
    }

    /// The named `PUT` create never overwrites an object that exists by then
    /// (a user's, created after the add-on's `GET`).
    #[tokio::test]
    async fn put_create_leaves_an_existing_role_alone() {
        use std::sync::Arc;

        use rk_client_api::{CreateOptions, Identity};

        use crate::bootstrap::ClusterRoleObj;

        let client = rk_apiserver::LoopbackClient::new(Arc::new(rk_apiserver::ApiPipeline::new(
            mem_store(),
        )));
        let ctx = RequestContext::new(Identity::apiserver());
        let cfg = ServerConfig::new("/var/lib/rustkube");
        let stock = items(&cfg)
            .unwrap()
            .into_iter()
            .find(|i| i.kind == "ClusterRole")
            .unwrap();
        let stock = decode::<ClusterRoleObj>(&stock).unwrap();
        let mut user = stock.clone();
        user.0.rules = Some(Vec::new());
        user.0.metadata.labels = None;
        let user = client
            .create_typed(&ctx, &user, &CreateOptions::default())
            .await
            .unwrap();
        put_create(&client, &ctx, stock, "ClusterRole/system:coredns")
            .await
            .unwrap();
        let now = client
            .get_typed::<ClusterRoleObj>(
                &ctx,
                NamespaceScope::Cluster,
                "system:coredns",
                &GetOptions::default(),
            )
            .await
            .unwrap();
        assert_eq!(
            now.0.metadata.resource_version,
            user.0.metadata.resource_version
        );
        assert!(now.0.rules.unwrap_or_default().is_empty());
    }
}
