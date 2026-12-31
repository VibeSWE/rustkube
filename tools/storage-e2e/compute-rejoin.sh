#!/usr/bin/env bash
# On the lab driver after rebooting a stopped worker on the same disk.
# Recreate only the volatile state normally installed by the cluster's
# preflight. Preserve the node identity, runtime journal and API objects.
set -euo pipefail
[[ $(hostname) == rkextlab && $1 =~ ^[a-z0-9]{8}$ ]]
case $2 in
    rkB) role=agent ;;
    rkC) role=agent2 ;;
    *) exit 2 ;;
esac
dir=$(dirname "$0")
ssh "$2" 'sudo modprobe ceph && sudo modprobe overlay && sudo modprobe br_netfilter && sudo modprobe nf_tables'
bash "$dir/ceph-mount.sh" --rejoin "$2"
ssh "$2" sudo python3 -I - "$1" "$role" "$2" < <(
    cat "$dir/../two-node-cluster/two_node_cluster.py"
    cat <<'PY'

run_id, role, host = sys.argv[1:]
expect(os.uname().nodename == host, "wrong guest")
expect(sh(["systemd-detect-virt", "--vm"])[1].strip() == "kvm", "expected KVM")
root = f"/var/lib/rk-two-node/rk2n-{run_id}-{role}"
state = json.loads(Path(root, "state.json").read_text())
plan = Plan.from_dict(state["plan"])
expect(state["role"] == role and plan.run_id == run_id and plan.host(role) == host,
       "wrong cluster or role")
expect(not plan_violations(plan), "invalid plan")
paths = plan.paths(role)
expect(paths["workdir"] == root and plan.cni_profile == "conformance", "unexpected plan")
expect(all(unit_state(u)[1] != "active" for u in plan.units(role)), "already running")
os.mkdir(plan.cgroup(role), 0o755)
for peer in plan.peers(role):
    subprocess.run(route_add_argv(plan.pod_cidr(peer), plan.ip(peer), plan.iface), check=True)
start_agent_units(plan, role)
PY
)
