# DO-NOT-LAND: RC16FC-07 r6 negative controls; one mutation per blocker.
import sys
A = "crates/rk-proxy-nft/src/applier.rs"
C = "crates/rk-proxy-nft/src/conntrack.rs"
M = {
    "r5-1": [(A, """        if self.udp_swept_endpoints.as_ref() != Some(&target.endpoints) {
            self.udp_reconcile_due = true;
        }
    }""", """        if self.udp_swept_endpoints.as_ref() != Some(&target.endpoints) {
            self.udp_reconcile_due = true;
        }
        self.udp_committed = None;
    }""")],
    "r5-2": [(A, ".chain(&tracker.serving_udp_routes)", ".chain(std::iter::empty())"),
             (A, "active_routes.iter().chain(serving_routes)", "active_routes.iter().chain(serving_routes.iter().take(0))")],
    "r5-3a": [(A, """        if self.udp_swept_endpoints.as_ref() != Some(&target.endpoints) {
            self.udp_reconcile_due = true;
        }""", """        let _ = target;
        self.udp_reconcile_due = true;""")],
    "r5-3b": [(C, "        let np_dst = self\n            .node_port_dsts", "        let np_dst: Option<bool> = None;\n        let _ = self\n            .node_port_dsts")],
    "overlap": [(C, "        let np_dst = self\n            .node_port_dsts", "        let np_dst: Option<bool> = None;\n        let _ = self\n            .node_port_dsts")],
    "np-unknown": [(A, "let dsts = self.node_port_reconcile_destinations().unwrap_or_default();", "let dsts = self.node_port_reconcile_destinations()?;")],
    "r5-4": [("crates/rustkube/src/uninstall/planner.rs", "    Some(REBOOT_PROXY_NOT_FOUND)\n}", "    let _ = REBOOT_PROXY_NOT_FOUND;\n    None\n}"),
             ("crates/rustkube/src/uninstall/planner.rs", "        return Some(REBOOT_PROXY_UNPROBED);", "        return None;"),
             ("crates/rustkube/src/uninstall/planner.rs", "        return Some(REBOOT_PROXY_RETIRED);", "        return None;")],
    "r5-5": [("crates/rustkube/src/uninstall/scan.rs", """            unprobed.extend(
                KNOWN_NFT_TABLES
                    .iter()
                    .map(|&(f, n)| (f.to_owned(), n.to_owned())),
            );
            return Vec::new();""", "            return Vec::new();"),
             ("crates/rustkube/src/uninstall/scan.rs", """                    "table {family} {name} cannot be probed ({e}): deleting it unconditionally"
                ));
                unprobed.push(t);""", """                    "table {family} {name} cannot be probed ({e}): deleting it unconditionally"
                ));
                drop(t);""")],
    "degraded": [("crates/rustkube-server-single/src/addons.rs", "    } else if degraded {\n        Some(\"degraded_boot\")", "    } else if degraded && false {\n        Some(\"degraded_boot\")")],
    "degraded-wiring": [("crates/rustkube-server-single/src/server.rs", "        if let Err(e) = crate::addons::retire_for_degraded_boot(&config) {", "        if let Err(e) = Ok::<(), ServerError>(()) {")],
    "kubelet-rt": [("crates/rustkube-kubelet-rt/src/lib.rs", "        None | Some(Err(rustix::io::Errno::NOENT)) => Ok(true),", "        Some(Err(rustix::io::Errno::NOENT)) => Ok(true),\n        None => Ok(false),")],
}
for path, old, new in M[sys.argv[1]]:
    s = open(path).read()
    assert s.count(old) == 1, (path, old)
    open(path, "w").write(s.replace(old, new))
    print("mutated", path)
