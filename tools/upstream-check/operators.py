"""Run the pinned public operator tests on a fresh single-node fixture."""
import importlib.util
import os
from pathlib import Path
import subprocess
import sys

tools = Path(__file__).resolve().parents[1]


def main():
    if os.environ.get("DISPOSABLE_GUEST") != "1":
        raise SystemExit("Only run in a disposable guest")
    spec = importlib.util.spec_from_file_location(
        "helm_fixture", tools / "helm-chart-installs/test_helm_chart_installs.py")
    fixture = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = fixture
    spec.loader.exec_module(fixture)
    args = fixture.parse_args(["--node-local", *sys.argv[1:]])
    fixture.validate_cli_args(args)
    if not args.report_out or args.fake_runtime or args.ssh_host:
        raise SystemExit("Need --report-out and local real runtime")
    run = fixture.LocalRun(args)
    errors = []

    def body():
        directory = run.acquire()
        cache = Path(args.cache_dir) if args.cache_dir else fixture.pins.default_cache_dir()
        clients, _ = fixture.resolve_clients(cache, directory / "clients", run.trusted_uids,
                                             run.node.anchor)
        cluster = run.make_cluster()
        cluster.start()
        rec = fixture.Recorder(fixture.client_env(directory, cluster.kubeconfig), directory, clients)
        cluster.setup_dns(rec)
        subprocess.run([sys.executable, "-I", tools / "homelab-operator-stack/test_operator_stack.py",
                        "--kubeconfig", cluster.kubeconfig, "--kubectl", clients["kubectl"],
                        "--helm", clients["helm3"], "--report-out", args.report_out], check=True)

    def teardown():
        errors.extend(fixture.run_teardown(run.steps()))

    fixture.run_guarded(body, teardown, fixture.SignalGuard())
    if errors:
        raise RuntimeError(errors)


if __name__ == "__main__":
    main()
