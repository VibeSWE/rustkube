from __future__ import annotations

from ..dsl import (
    NODES,
    bg_start,
    bg_stop,
    bg_wait,
    ctr,
    err_has,
    has,
    jp_true,
    k,
    lines_eq,
    matches,
    pending_pod,
    pod,
    wait_ready,
)
from ..engine import Res

N_ROT = 1_200_000  # ~8 MB of payload, ~55 MB of CRI log lines: crosses the 10 MiB rotation size several times


def _seq_complete(n: int):
    def f(r: Res, ctx):
        nums = [ln for ln in r.out.splitlines() if ln.isdigit()]
        if not nums:
            return False, f"follow received 1..{n} in order across rotation (got nothing)"
        first = int(nums[0])
        ok = first == 1 and len(nums) == n and all(int(a) + 1 == int(b) for a, b in zip(nums, nums[1:])) and "END" in r.out
        gaps = sum(1 for a, b in zip(nums, nums[1:]) if int(a) + 1 != int(b))
        return ok, f"follow received 1..{n} in order across rotation" + ("" if ok else f" (got {len(nums)} lines from {first}, {gaps} gaps)")
    return f


def steps():
    rotate_script = ("sleep 8; i=0; while [ $i -lt 60 ]; do seq $((i*20000+1)) $((i*20000+20000)); i=$((i+1)); sleep 0.5; done; "
                     "echo END; sleep 3600")
    return [
        # Profile-independent behaviour: an unscheduled pod and missing objects.
        k("mk-pending", "create", "-f", "-", stdin=pending_pod("lp-pending"), checks=[has("pod/lp-pending created")]),
        k("logs-pending", "logs", "lp-pending", "--pod-running-timeout=2s", rc=None, timeout=30),
        k("logs-not-found", "logs", "nope", rc=1, checks=[err_has('pods "nope" not found')]),
        k("logs-bad-container", "logs", "lp-pending", "-c", "nope", rc=1, timeout=30, checks=[err_has("nope")]),
        # Full cluster: real containers.
        k("mk-pod", "create", "-f", "-", requires=NODES, stdin=pod(
            "lp1",
            ctr("c1", "sh", "-c", "for i in 1 2 3 4 5; do echo line-$i; done; sleep 3600"),
            ctr("c2", "sh", "-c", "echo c2-only; sleep 3600"))),
        wait_ready("lp1-ready", "pod/lp1"),
        k("logs-container", "logs", "lp1", "-c", "c1", requires=NODES, retry=30, checks=[lines_eq(*[f"line-{i}" for i in range(1, 6)])]),
        k("logs-default-container", "logs", "lp1", requires=NODES, checks=[has("line-1"), err_has('Defaulted container "c1" out of: c1, c2')]),
        k("logs-tail", "logs", "lp1", "-c", "c1", "--tail=2", requires=NODES, checks=[lines_eq("line-4", "line-5")]),
        k("logs-since", "logs", "lp1", "-c", "c1", "--since=1h", requires=NODES, checks=[lines_eq(*[f"line-{i}" for i in range(1, 6)])]),
        k("logs-since-time", "logs", "lp1", "-c", "c1", "--since-time=2000-01-01T00:00:00Z", requires=NODES, checks=[has("line-1")]),
        k("logs-limit-bytes", "logs", "lp1", "-c", "c1", "--limit-bytes=7", requires=NODES, checks=[lines_eq("line-1")]),
        k("logs-timestamps", "logs", "lp1", "-c", "c1", "--timestamps", requires=NODES,
          checks=[matches(r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}\.\d{9}Z line-1$")]),
        k("logs-all-containers-prefix", "logs", "lp1", "--all-containers", "--prefix", requires=NODES,
          filter=lambda t: "\n".join(sorted(t.splitlines())) + "\n",  # containers are streamed concurrently
          checks=[has("[pod/lp1/c1] line-1", "[pod/lp1/c2] c2-only")]),
        k("logs-selector", "logs", "-l", "app=lp1", "-c", "c2", requires=NODES, checks=[lines_eq("c2-only")]),
        k("logs-previous-none", "logs", "lp1", "-c", "c1", "--previous", rc=1, requires=NODES,
          checks=[err_has('previous terminated container "c1" in pod "lp1" not found')]),
        # --previous after a restart.
        k("mk-restarter", "create", "-f", "-", requires=NODES, stdin=pod("lp2", ctr("c", "sh", "-c", "echo run-ok; sleep 1; exit 3"), restartPolicy="Always")),
        k("lp2-restarted", "get", "pod", "lp2", "-o", "json", parse="json", requires=NODES, retry=120, compare="rc",
          checks=[jp_true("status.containerStatuses[0].restartCount", lambda n: n >= 1, "container restarted")]),
        k("logs-previous", "logs", "lp2", "--previous", requires=NODES, retry=20, checks=[lines_eq("run-ok")]),
        k("lp2-last-state", "get", "pod", "lp2", "-o", "json", parse="json", requires=NODES, compare="rc",
          checks=[jp_true("status.containerStatuses[0].lastState.terminated.exitCode", lambda c: c == 3, "lastState exit code 3")]),
        # -f follows new output.
        k("mk-follow", "create", "-f", "-", requires=NODES, stdin=pod("lp3", ctr("c", "sh", "-c",
          "sleep 3; i=0; while [ $i -lt 30 ]; do echo seq-$i; i=$((i+1)); sleep 0.1; done; sleep 3600"))),
        wait_ready("lp3-ready", "pod/lp3"),
        bg_start("follow", "logs", "-f", "lp3", requires=NODES),
        bg_wait("follow-wait", "follow", until=lambda t: "seq-29" in t, timeout=60, requires=NODES),
        # The harness stops the follower; whether kubectl gets to print "context canceled" before it
        # exits is kill timing, so stderr is not compared (stdout, rc and checks are).
        bg_stop("follow-stop", "follow", requires=NODES, compare="stdout", checks=[lines_eq(*[f"seq-{i}" for i in range(30)])]),
        # -f keeps following across kubelet log rotation (containerLogMaxSize 10Mi).
        k("mk-rotate", "create", "-f", "-", requires=NODES, stdin=pod("lp4", ctr("c", "sh", "-c", rotate_script))),
        wait_ready("lp4-ready", "pod/lp4"),
        bg_start("follow-rotate", "logs", "-f", "lp4", requires=NODES),
        bg_wait("follow-rotate-wait", "follow-rotate", until=lambda t: "END" in t, timeout=240, requires=NODES),
        bg_stop("follow-rotate-stop", "follow-rotate", requires=NODES, parse="none", compare="rc", checks=[_seq_complete(N_ROT)]),
    ]

