#!/usr/bin/env python3
"""ocilb-proof node helper (copied from dp-proof) (root, on a two-node-cluster node): stop / start the run's server or agent unit with the
EXACT argv two_node_cluster.py would use, rebuilt from the plan recorded in the node's state.json, optionally
with another binary dir (an upgrade) and dropped / added flags. The agent's rustkube-rt unit is never touched.

  node_helper.py <tnc-dir> <run-id> <server|agent> stop
  node_helper.py <tnc-dir> <run-id> <server|agent> start [--bin-dir D] [--drop FLAG]... [--drop-opt FLAG]... [--add FLAG]...
  node_helper.py <tnc-dir> <run-id> <server|agent> argv  [same options]   (print, start nothing)
  node_helper.py <tnc-dir> <run-id> <server|agent> unit                   (print the systemd unit name)
"""
import argparse, dataclasses, json, subprocess, sys, time

ap = argparse.ArgumentParser()
ap.add_argument("tnc"); ap.add_argument("run_id"); ap.add_argument("role", choices=["server", "agent"])
ap.add_argument("op", choices=["stop", "start", "argv", "unit"])
ap.add_argument("--bin-dir"); ap.add_argument("--drop", action="append", default=[]); ap.add_argument("--add", action="append", default=[])
ap.add_argument("--drop-opt", action="append", default=[], help="drop FLAG and the value after it")
a = ap.parse_args()
sys.path.insert(0, a.tnc)
import two_node_cluster as t  # noqa: E402

wd = f"{t.DEFAULT_REMOTE_BASE}/{t.PREFIX}-{a.run_id}-{a.role}"
state = json.load(open(f"{wd}/state.json"))
plan = t.Plan.from_dict(state["plan"])
assert plan.run_id == a.run_id and state.get("role") == a.role, "state.json does not belong to this run/role"
unit = plan.unit(a.role, "server" if a.role == "server" else "agent")

if a.op == "unit":
    print(unit); sys.exit(0)


def active() -> str:
    return subprocess.run(["systemctl", "is-active", unit], capture_output=True, text=True).stdout.strip()

if a.op == "stop":
    subprocess.run(["systemctl", "stop", unit], check=False, timeout=120)
    for _ in range(120):
        if active() not in ("active", "activating", "deactivating"):
            break
        time.sleep(0.5)
    print(f"stopped {unit}: {active() or 'gone'}")
    sys.exit(0)

if a.bin_dir:
    plan = dataclasses.replace(plan, **{f"{a.role}_bin_dir": a.bin_dir})
argv = t.server_argv(plan) if a.role == "server" else t.agent_argv(plan)
for f in a.drop_opt:
    while f in argv:
        i = argv.index(f); del argv[i:i + 2]
argv = [x for x in argv if x not in a.drop]
for f in a.add:
    argv += f.split()
if a.op == "argv":
    print(json.dumps(argv)); sys.exit(0)
assert active() not in ("active", "activating"), f"{unit} is still {active()}"
paths = plan.paths(a.role)
env = t.server_env(plan) if a.role == "server" else None
t._start_unit(unit, argv, paths["log"], paths["workdir"], f"rk two-node {plan.run_id} {a.role} (ocilb-proof)", env)
time.sleep(1)
print(f"started {unit}: {active()} argv0={argv[0]} extra={a.add} dropped={a.drop}")
sys.exit(0 if active() in ("active", "activating") else 1)
