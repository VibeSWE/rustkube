//! DO NOT LAND: install-service r3 negative control for A2-4 (uninstall
//! side); must FAIL on r2 with "A2-4 DEFECT".

use super::*;

#[test]
fn nc_a2_4_worker_removal_keeps_the_voters_routes() {
    // The staying voter is a route-only peer (default CNI, disable-agent):
    // its node-network pass owns the same proto-82 pod routes.
    let (mut layout, mut scan) = voter_and_agent_host(Path::new("/etc/systemd/system"));
    scan.owned_routes = vec![("10.42.2.0".parse().unwrap(), 24)];
    layout.scope(Role::Agent, true, false);
    let r = rendered(&plan(&layout, &scan, Options::default()));
    let deleted: Vec<&String> = r.iter().filter(|l| l.starts_with("delete-route")).collect();
    assert!(
        deleted.is_empty(),
        "A2-4 DEFECT: `uninstall --role agent` deletes the staying voter's pod routes: {deleted:?}"
    );
}
