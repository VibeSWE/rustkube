//! CoreDNS Corefile routing as pods' queries see it (F-164 r2, F-250).
//!
//! CoreDNS hands each query to ONE server block: among the blocks listening
//! where the query arrives (pods: plain DNS on port 53), the one whose zone
//! is the longest suffix of the query name. A `kubernetes` plugin in a less
//! specific block never sees the names a more specific block takes. A zone
//! is therefore served only if an actual Service lookup
//! (`kubernetes.default.svc.<zone>`) is routed to a block whose `kubernetes`
//! plugin answers it under that zone ([`Corefile::served_zones`]).
//!
//! A top-level `import` can add server blocks this text does not show. K3s's
//! stock Corefile has `import /etc/coredns/custom/*.server`, fed by the
//! optional ConfigMap `kube-system/coredns-custom` that its CoreDNS
//! Deployment mounts at that directory. [`ImportSource::resolve`] maps such
//! an import through the Deployment's volume mounts to a ConfigMap. The
//! matching keys ([`ImportSource::files`]) are parsed and their blocks join
//! the routing ([`Corefile::extend`]); an absent optional ConfigMap adds
//! none. An import this cannot follow leaves the routing unchecked (the
//! caller's `Err` reasons):
//! * a path no ConfigMap volume mounts exactly;
//! * a pattern beyond one `*`;
//! * a snippet;
//! * a nested import;
//! * an unreadable ConfigMap.
//!
//! Duplicate zones ([`Corefile::duplicate_zone`]) leave it unchecked too:
//! CoreDNS refuses such a Corefile and keeps serving its previous one.
//!
//! Not modelled: a plugin-level `import`, and plugins that answer inside the
//! routed block before `kubernetes` (`hosts` without `fallthrough`,
//! `template`, `rewrite`). A construct not understood here (an unusual key)
//! only drops zones, so it can leave a flag unconfirmed, never confirm one.

use std::collections::BTreeMap;

use rk_api_core::PodSpec;

/// A server block that receives pods' queries (port 53, plain DNS).
#[derive(Debug)]
struct Block {
    /// Its normalized zones; `"."` for the root.
    zones: Vec<String>,
    /// Its `kubernetes` plugins: explicit normalized zones, or `None`
    /// (no arguments) for the block's own zones.
    kube: Vec<Option<Vec<String>>>,
}

/// The pod-facing server blocks of one Corefile, plus what it imports.
#[derive(Debug, Default)]
pub(super) struct Corefile {
    blocks: Vec<Block>,
    /// The arguments of each top-level `import`.
    imports: Vec<String>,
    /// The snippet names `(name)` defined here.
    snippets: Vec<String>,
}

/// Parses `corefile`; `None` on unbalanced braces.
pub(super) fn parse(corefile: &str) -> Option<Corefile> {
    let mut cf = Corefile::default();
    let mut keys: Vec<String> = Vec::new();
    let mut block: Option<Block> = None;
    let mut depth = 0usize;
    for raw in corefile.lines() {
        let line = unquoted(raw);
        let mut words = line.split_whitespace().peekable();
        let mut directive = true;
        while let Some(w) = words.next() {
            match w {
                "{" => {
                    if depth == 0 {
                        cf.snippets.extend(keys.iter().filter_map(|k| {
                            k.strip_prefix('(')
                                .and_then(|k| k.strip_suffix(')'))
                                .map(str::to_owned)
                        }));
                        let zones = keys.drain(..).filter_map(|k| block_zone(&k)).collect();
                        block = Some(Block {
                            zones,
                            kube: Vec::new(),
                        });
                    }
                    depth += 1;
                    directive = true;
                }
                "}" => {
                    depth = depth.checked_sub(1)?;
                    if depth == 0 {
                        if let Some(b) = block.take().filter(|b| !b.zones.is_empty()) {
                            cf.blocks.push(b);
                        }
                    }
                    directive = true;
                }
                "import" if depth == 0 && keys.is_empty() => {
                    cf.imports.extend(words.by_ref().map(str::to_owned));
                }
                _ if depth == 0 => {
                    keys.extend(w.split(',').filter(|k| !k.is_empty()).map(str::to_owned));
                }
                "kubernetes" if depth == 1 && directive => {
                    let mut args = Vec::new();
                    while let Some(a) = words.next_if(|a| *a != "{" && *a != "}") {
                        args.push(a);
                    }
                    if let Some(b) = block.as_mut() {
                        b.kube.push((!args.is_empty()).then(|| {
                            args.into_iter()
                                .filter_map(rk_kubelet::dns::normalize_cluster_domain)
                                .collect()
                        }));
                    }
                    directive = false;
                }
                _ => directive = false,
            }
        }
    }
    (depth == 0).then_some(cf)
}

impl Corefile {
    /// The arguments of the top-level `import`s.
    pub(super) fn imports(&self) -> &[String] {
        &self.imports
    }

    /// Adds the server blocks of an imported file (its own imports are the
    /// caller's to refuse).
    pub(super) fn extend(&mut self, imported: Self) {
        self.blocks.extend(imported.blocks);
    }

    /// A zone two server blocks both claim, if any.
    pub(super) fn duplicate_zone(&self) -> Option<&str> {
        let mut seen: Vec<&str> = Vec::new();
        for z in self.blocks.iter().flat_map(|b| &b.zones) {
            if seen.contains(&z.as_str()) {
                return Some(z.as_str());
            }
            seen.push(z);
        }
        None
    }

    /// The zones (normalized, never `"."`) whose Service lookups reach a
    /// `kubernetes` plugin that answers them under that zone.
    pub(super) fn served_zones(&self) -> Vec<String> {
        let mut out: Vec<String> = Vec::new();
        for b in &self.blocks {
            for k in &b.kube {
                let claimed: Vec<&String> = match k {
                    None => b.zones.iter().filter(|z| *z != ".").collect(),
                    Some(args) => args.iter().filter(|z| in_block(z, &b.zones)).collect(),
                };
                for z in claimed {
                    if !out.contains(z) && (std::hint::black_box(true) || self.lookup_served(z)) {
                        // DO-NOT-LAND negctl: union
                        out.push(z.clone());
                    }
                }
            }
        }
        out
    }

    /// `true` when `kubernetes.default.svc.<zone>` reaches a block whose
    /// `kubernetes` plugin takes it as a name in `zone`.
    fn lookup_served(&self, zone: &str) -> bool {
        let q = format!("kubernetes.default.svc.{zone}");
        let Some(b) = self.route(&q) else {
            return false;
        };
        b.kube
            .iter()
            .any(|k| longest(k.as_deref().unwrap_or(&b.zones), &q) == Some(zone))
    }

    /// The block CoreDNS hands a query for `name` to; `None` when no block
    /// takes it, or two equally specific blocks do (CoreDNS refuses that).
    fn route(&self, name: &str) -> Option<&Block> {
        let mut best: Option<(usize, &Block)> = None;
        let mut tie = false;
        for b in &self.blocks {
            let Some(z) = longest(&b.zones, name) else {
                continue;
            };
            let len = if z == "." { 0 } else { z.len() };
            match best {
                Some((l, _)) if len < l => {}
                Some((l, _)) if len == l => tie = true,
                _ => {
                    best = Some((len, b));
                    tie = false;
                }
            }
        }
        if tie { None } else { best.map(|(_, b)| b) }
    }
}

/// The most specific of `zones` that `name` lies in.
fn longest<'a>(zones: &'a [String], name: &str) -> Option<&'a str> {
    zones
        .iter()
        .filter(|z| in_zone(name, z))
        .max_by_key(|z| if *z == "." { 0 } else { z.len() })
        .map(String::as_str)
}

/// `true` when `name` is `zone` or below it (`"."` holds every name).
fn in_zone(name: &str, zone: &str) -> bool {
    zone == "."
        || name == zone
        || name
            .strip_suffix(zone)
            .is_some_and(|head| head.ends_with('.'))
}

/// `true` when queries for `zone` reach a server block serving `zones`.
fn in_block(zone: &str, zones: &[String]) -> bool {
    zones.iter().any(|b| in_zone(zone, b))
}

/// The zone a server block key (`zone`, `zone:port`, `dns://zone:port`)
/// serves to pods: `"."` for the root, `None` for another port or transport
/// (pods query plain DNS on 53) or a non-domain key (a reverse CIDR, a
/// snippet name).
fn block_zone(key: &str) -> Option<String> {
    let key = key.strip_prefix("dns://").unwrap_or(key);
    if key.contains("://") {
        return None;
    }
    let zone = match key.rsplit_once(':') {
        Some((zone, "53")) => zone,
        Some(_) => return None,
        None => key,
    };
    if zone.is_empty() || zone == "." {
        return Some(".".to_owned());
    }
    rk_kubelet::dns::normalize_cluster_domain(zone)
}

/// `line` with each quoted string replaced by `""` and a `#` comment cut.
fn unquoted(line: &str) -> String {
    let mut out = String::with_capacity(line.len());
    let mut quoted = false;
    for ch in line.chars() {
        match ch {
            '"' => {
                if !quoted {
                    out.push_str("\"\"");
                }
                quoted = !quoted;
            }
            '#' if !quoted => break,
            _ if !quoted => out.push(ch),
            _ => {}
        }
    }
    out
}

/// The ConfigMap one top-level `import` reads its files from, through the
/// CoreDNS pod's volume mounts.
#[derive(Debug, Eq, PartialEq)]
pub(super) struct ImportSource {
    /// The ConfigMap (in the Deployment's namespace).
    pub(super) config_map: String,
    /// `configMap.optional`: an absent ConfigMap mounts an empty directory.
    pub(super) optional: bool,
    /// `configMap.items` as `(key, path)`; empty: every key, as its name.
    items: Vec<(String, String)>,
    /// The file-name pattern: `(prefix, Some(suffix))` for `prefix*suffix`,
    /// `(name, None)` for an exact name.
    pattern: (String, Option<String>),
}

impl ImportSource {
    /// Where `import <arg>` reads from in a pod of `pod`.
    ///
    /// # Errors
    /// Why it cannot be told (the routing is then unchecked).
    pub(super) fn resolve(arg: &str, cf: &Corefile, pod: &PodSpec) -> Result<Self, String> {
        if cf.snippets.iter().any(|s| s == arg) {
            return Err(format!("import {arg} pastes a snippet"));
        }
        let Some((dir, file)) = arg.strip_prefix('/').and_then(|a| a.rsplit_once('/')) else {
            return Err(format!("import {arg} is not an absolute file path"));
        };
        let meta = |s: &str| s.contains(['*', '?', '[', '\\']);
        let pattern = match file.split_once('*') {
            _ if file.is_empty() || file == "*" || meta(dir) => None,
            Some((pre, suf)) if !meta(pre) && !meta(suf) => {
                Some((pre.to_owned(), Some(suf.to_owned())))
            }
            None if !meta(file) => Some((file.to_owned(), None)),
            Some(_) | None => None,
        };
        let Some(pattern) = pattern else {
            return Err(format!(
                "import {arg}: only one `*` in the file name is followed"
            ));
        };
        let dir = format!("/{dir}");
        let mut volumes: Vec<&str> = Vec::new();
        for m in pod
            .containers
            .iter()
            .flatten()
            .flat_map(|c| &c.volume_mounts)
        {
            if m.mount_path.trim_end_matches('/') != dir {
                continue;
            }
            if !m.sub_path.is_empty() || !m.sub_path_expr.is_empty() {
                return Err(format!("{dir} is mounted from a subPath"));
            }
            if !volumes.contains(&m.name.as_str()) {
                volumes.push(&m.name);
            }
        }
        let [volume] = volumes.as_slice() else {
            return Err(format!(
                "{dir} (import {arg}) is not mounted from exactly one volume in the CoreDNS pod"
            ));
        };
        let Some(cm) = pod
            .volumes
            .iter()
            .find(|v| v.name == *volume)
            .and_then(|v| v.volume_source.config_map.as_deref())
        else {
            return Err(format!("{dir} (import {arg}) is not a ConfigMap volume"));
        };
        Ok(Self {
            config_map: cm.local_object_reference.name.clone(),
            optional: cm.optional == Some(true),
            items: cm
                .items
                .iter()
                .map(|i| (i.key.clone(), i.path.clone()))
                .collect(),
            pattern,
        })
    }

    /// The `(file, contents)` the import reads from ConfigMap data `data` /
    /// `binary`, in glob (name) order.
    ///
    /// # Errors
    /// A matching file whose contents cannot be read as text.
    pub(super) fn files<'a>(
        &self,
        data: &'a BTreeMap<String, String>,
        binary: &BTreeMap<String, Option<Vec<u8>>>,
    ) -> Result<Vec<(String, &'a str)>, String> {
        let entries: Vec<(&str, &str)> = if self.items.is_empty() {
            data.keys()
                .chain(binary.keys())
                .map(|k| (k.as_str(), k.as_str()))
                .collect()
        } else {
            self.items
                .iter()
                .map(|(k, p)| (k.as_str(), p.as_str()))
                .collect()
        };
        let mut out = Vec::new();
        for (key, path) in entries {
            if !self.matches(path) {
                continue;
            }
            let Some(text) = data.get(key) else {
                return Err(format!(
                    "ConfigMap {} key {key} is not text data",
                    self.config_map
                ));
            };
            out.push((path.to_owned(), text.as_str()));
        }
        out.sort_by(|a, b| a.0.cmp(&b.0));
        Ok(out)
    }

    /// `true` when file `name` (relative to the mount) matches the pattern;
    /// `*` never crosses a `/`.
    fn matches(&self, name: &str) -> bool {
        match &self.pattern {
            (exact, None) => name == exact,
            (pre, Some(suf)) => {
                !name.contains('/')
                    && name.len() >= pre.len() + suf.len()
                    && name.starts_with(pre.as_str())
                    && name.ends_with(suf.as_str())
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn zones(text: &str) -> Vec<String> {
        parse(text).unwrap().served_zones()
    }

    /// F-250 (rc7 Astra RC7-09): a more specific block takes a zone's
    /// lookups away from the root block's `kubernetes` plugin.
    #[test]
    fn a_more_specific_block_shadows_the_kubernetes_zone() {
        let shadowed = ".:53 {\n  kubernetes cluster.local in-addr.arpa\n  forward . 1.1.1.1\n}\n\
                        cluster.local:53 {\n  forward . 8.8.8.8\n}\n";
        assert_eq!(zones(shadowed), vec!["in-addr.arpa".to_owned()]);
        // Only part of the zone (svc.) shadowed: Service lookups are lost.
        let svc = ".:53 {\n  kubernetes cluster.local\n}\nsvc.cluster.local {\n  whoami\n}\n";
        assert!(zones(svc).is_empty());
        // A parent zone's block is more specific than the root too.
        let parent = ".:53 {\n  kubernetes cluster.local\n}\nlocal:53 {\n  forward . 9.9.9.9\n}\n";
        assert!(zones(parent).is_empty());
        // A sibling zone's block does not take the lookups.
        let sibling = ".:53 {\n  kubernetes cluster.local\n}\nexample.org {\n  whoami\n}\n";
        assert_eq!(zones(sibling), vec!["cluster.local".to_owned()]);
        // The specific block itself serving it is fine.
        let own = ".:53 {\n  forward . 1.1.1.1\n}\ncluster.local {\n  kubernetes\n}\n";
        assert_eq!(zones(own), vec!["cluster.local".to_owned()]);
        // A plugin zone more specific than the lookup's takes the names.
        let inner = ".:53 {\n  kubernetes cluster.local svc.cluster.local\n}\n";
        assert_eq!(zones(inner), vec!["svc.cluster.local".to_owned()]);
    }

    #[test]
    fn duplicate_zones_are_reported_and_route_nowhere() {
        let dup = "cluster.local:53 {\n  kubernetes\n}\ndns://cluster.local {\n  whoami\n}\n";
        let cf = parse(dup).unwrap();
        assert_eq!(cf.duplicate_zone(), Some("cluster.local"));
        assert!(cf.served_zones().is_empty());
        assert_eq!(
            parse(".:53 {\n kubernetes rk.test\n}\n")
                .unwrap()
                .duplicate_zone(),
            None
        );
    }

    #[test]
    fn top_level_imports_and_snippets_are_recorded() {
        let k3s = ".:53 {\n    kubernetes cluster.local in-addr.arpa ip6.arpa {\n      pods insecure\n    }\n\
                   hosts /etc/coredns/NodeHosts {\n      fallthrough\n    }\n\
                   import /etc/coredns/custom/*.override\n}\nimport /etc/coredns/custom/*.server\n";
        let cf = parse(k3s).unwrap();
        assert_eq!(
            cf.imports(),
            &["/etc/coredns/custom/*.server".to_owned()][..]
        );
        assert_eq!(cf.served_zones().len(), 3);
        let snip = "(common) {\n  kubernetes rk.test\n}\nimport common\n";
        let cf = parse(snip).unwrap();
        assert_eq!(cf.imports(), &["common".to_owned()][..]);
        assert_eq!(cf.snippets, ["common".to_owned()]);
        assert!(cf.served_zones().is_empty(), "a snippet is no server block");
    }

    /// `(volume name, ConfigMap name or "" for none, optional, items)`.
    type TestVolume<'a> = (&'a str, &'a str, bool, &'a [(&'a str, &'a str)]);

    fn pod(mounts: &[(&str, &str, &str)], volumes: &[TestVolume<'_>]) -> PodSpec {
        let c = rk_api_core::Container {
            name: "coredns".into(),
            volume_mounts: mounts
                .iter()
                .map(|(name, path, sub)| rk_api_core::VolumeMount {
                    name: (*name).into(),
                    mount_path: (*path).into(),
                    sub_path: (*sub).into(),
                    ..Default::default()
                })
                .collect(),
            ..Default::default()
        };
        let volumes = volumes
            .iter()
            .map(|(name, cm, optional, items)| rk_api_core::Volume {
                name: (*name).into(),
                volume_source: rk_api_core::VolumeSource {
                    config_map: (!cm.is_empty()).then(|| {
                        Box::new(rk_api_core::ConfigMapVolumeSource {
                            local_object_reference: rk_api_core::LocalObjectReference {
                                name: (*cm).into(),
                            },
                            optional: Some(*optional),
                            items: items
                                .iter()
                                .map(|(k, p)| rk_api_core::KeyToPath {
                                    key: (*k).into(),
                                    path: (*p).into(),
                                    ..Default::default()
                                })
                                .collect(),
                            ..Default::default()
                        })
                    }),
                    ..Default::default()
                },
            })
            .collect();
        PodSpec {
            containers: Some(vec![c]),
            volumes,
            ..Default::default()
        }
    }

    /// K3s's layout: Corefile at /etc/coredns, the optional `coredns-custom`
    /// ConfigMap at /etc/coredns/custom.
    fn k3s_pod() -> PodSpec {
        pod(
            &[
                ("config-volume", "/etc/coredns", ""),
                ("custom-config-volume", "/etc/coredns/custom/", ""),
            ],
            &[
                (
                    "config-volume",
                    "coredns",
                    false,
                    &[("Corefile", "Corefile")],
                ),
                ("custom-config-volume", "coredns-custom", true, &[]),
            ],
        )
    }

    #[test]
    fn k3s_server_import_resolves_to_the_custom_config_map() {
        let cf = Corefile::default();
        let src = ImportSource::resolve("/etc/coredns/custom/*.server", &cf, &k3s_pod()).unwrap();
        assert_eq!(src.config_map, "coredns-custom");
        assert!(src.optional);
        let data: BTreeMap<String, String> = [
            ("b.server", "b"),
            ("a.server", "a"),
            ("x.override", "o"),
            ("server", "no"),
        ]
        .into_iter()
        .map(|(k, v)| (k.to_owned(), v.to_owned()))
        .collect();
        let files = src.files(&data, &BTreeMap::new()).unwrap();
        assert_eq!(
            files,
            vec![("a.server".to_owned(), "a"), ("b.server".to_owned(), "b")]
        );
        let binary: BTreeMap<String, Option<Vec<u8>>> = [("c.server".to_owned(), Some(vec![0u8]))]
            .into_iter()
            .collect();
        assert!(
            src.files(&data, &binary).is_err(),
            "binary data is unreadable"
        );
        // `items` select and rename keys.
        let p = pod(
            &[("v", "/etc/coredns/custom", "")],
            &[("v", "cm", false, &[("one", "z.server"), ("two", "two.txt")])],
        );
        let src = ImportSource::resolve("/etc/coredns/custom/*.server", &cf, &p).unwrap();
        let data: BTreeMap<String, String> = [("one", "1"), ("two", "2"), ("z.server", "no")]
            .into_iter()
            .map(|(k, v)| (k.to_owned(), v.to_owned()))
            .collect();
        assert_eq!(
            src.files(&data, &BTreeMap::new()).unwrap(),
            vec![("z.server".to_owned(), "1")]
        );
    }

    #[test]
    fn unfollowable_imports_are_reasons() {
        let cf = parse("(snip) {\n whoami\n}\n").unwrap();
        let k3s = k3s_pod();
        for arg in [
            "snip",
            "custom/*.server",
            "/etc/coredns/custom/*",
            "/etc/coredns/custom/a*b*.server",
            "/etc/coredns/cus*/x.server",
            "/etc/coredns/custom/?.server",
            "/etc/other/*.server",
            "/etc/coredns/Corefile.d/*.server",
        ] {
            assert!(ImportSource::resolve(arg, &cf, &k3s).is_err(), "{arg}");
        }
        // A subPath mount, a non-ConfigMap volume, two volumes on one path.
        let sub = pod(
            &[("v", "/etc/coredns/custom", "x")],
            &[("v", "cm", true, &[])],
        );
        let empty_dir = pod(&[("v", "/etc/coredns/custom", "")], &[("v", "", true, &[])]);
        let two = pod(
            &[
                ("v", "/etc/coredns/custom", ""),
                ("w", "/etc/coredns/custom", ""),
            ],
            &[("v", "a", true, &[]), ("w", "b", true, &[])],
        );
        for p in [sub, empty_dir, two] {
            assert!(ImportSource::resolve("/etc/coredns/custom/*.server", &cf, &p).is_err());
        }
        // An exact file name is followed.
        let src = ImportSource::resolve("/etc/coredns/custom/extra.server", &cf, &k3s).unwrap();
        assert!(src.matches("extra.server") && !src.matches("xextra.server"));
    }
}
