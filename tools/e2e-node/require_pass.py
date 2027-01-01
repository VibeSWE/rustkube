"""Reject missing, skipped or failed isolated cases even if both sides agree."""
import importlib.util
import json
from pathlib import Path
import sys

spec = importlib.util.spec_from_file_location(
    "compare", Path(__file__).resolve().parents[1] / "e2e-extended" / "compare.py")
compare = importlib.util.module_from_spec(spec)
spec.loader.exec_module(compare)


def require_pass(plan, roots):
    owners = compare.shard_owners(plan)
    if not owners or len(owners) != plan["selected"]:
        raise ValueError("invalid isolated plan")
    failures = []
    for root in roots:
        for name, shard in owners.items():
            directory = Path(root) / shard
            states, _ = compare.load_side(directory, {name: shard})
            if not (directory / "host.txt").is_file():
                failures.append(f"{root}: no record of a fresh host: {name}")
            log = directory / "ginkgo.log"
            if not log.is_file() or not log.read_bytes().rstrip().endswith(b"EXIT=0"):
                failures.append(f"{root}: ginkgo did not exit successfully: {name}")
            state = states.get(name, "missing")
            if state != "pass":
                failures.append(f"{root}: {state}: {name}")
    if failures:
        raise ValueError("\n".join(failures))


if __name__ == "__main__":
    plan_path, rk, up = sys.argv[1:]
    require_pass(json.loads(Path(plan_path).read_text()), (rk, up))
