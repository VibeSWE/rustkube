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
//! A top-level `import` can add server blocks this text does not show
//! (K3s's stock Corefile has `import /etc/coredns/custom/*.server`): its
//! arguments are recorded ([`Corefile::imports`]) and the caller treats the
//! routing as unchecked.
//!
//! Duplicate zones ([`Corefile::duplicate_zone`]) leave it unchecked too:
//! CoreDNS refuses such a Corefile and keeps serving its previous one.
//!
//! Not modelled: a plugin-level `import`, and plugins that answer inside the
//! routed block before `kubernetes` (`hosts` without `fallthrough`,
//! `template`, `rewrite`). A construct not understood here (an unusual key)
//! only drops zones, so it can leave a flag unconfirmed, never confirm one.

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
                    if !out.contains(z) && self.lookup_served(z) {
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
    fn top_level_imports_are_recorded() {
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
        assert!(cf.served_zones().is_empty(), "a snippet is no server block");
    }
}
