#!/usr/bin/env python3
"""Build the rustkube multicall binary with Forge native PGO for local and VM benchmarks.

Run through `./dev release [z|mixed]`, which selects the pinned Forge release,
its backend for the active rustc, and the matching Cargo. Use Cargo/LLVM for
official releases, release candidates and conformance evidence.

  z      Compact release with opt-level z for cold code. Keep the workspace's
         hot-kernel overrides and use level 3 for rk-raft-store-snapshot.
  mixed  For faster imports and exports, also use level 3 for rustkube,
         serde_json, rk-api-meta, bytes and rk-ssa.

Pass 1 instruments only the rustkube binary, training runs an import dry run
and the disposable ConfigMap load test, then pass 2 rebuilds only the final
executable with the profiles and reuses every compiled library. Each run uses
a new private target directory and no shared store; Forge must compile all
target code (no LLVM fallback). The result is copied to
target/forge-pgo/release/rustkube with rustkube.build.json beside it.
"""
import argparse
import csv
from datetime import datetime, timezone
import fcntl
import hashlib
import json
import os
from pathlib import Path
import re
import resource
import shutil
import subprocess
import sys
import tempfile
import time

REPO = Path(__file__).resolve().parents[2]
PUBLISH_DIR = Path('target') / 'forge-pgo' / 'release'
# A dry import doesn't exercise the archive reader. Both profiles optimize
# it explicitly, in addition to the hot kernels in Cargo.toml.
Z_PACKAGES = ('rk-raft-store-snapshot',)
# Bulky non-kernel crates that Cargo.toml compiles at opt-level 2/3 for
# non-PGO LLVM. Under Forge native PGO, whole-program profiling already
# optimizes hot paths, so pre-LTO -O3/-O2 on these 22 crates adds ~2.85 MiB
# of .text bloat without helping throughput. Root Cargo.toml stays untouched
# for `cargo xtask dep-lint` and Cargo/LLVM releases.
Z_COMPACT_PACKAGES = (
    'flate2', 'h2', 'http', 'http-body', 'http-body-util', 'hyper', 'hyper-util',
    'miniz_oxide', 'mio', 'regex-automata', 'rk-apf', 'rk-api-meta', 'rk-raft-store',
    'rk-schema', 'rk-ssa', 'rustls', 'rustls-webpki', 'tokio', 'tokio-rustls',
    'zstd', 'zstd-safe', 'zstd-sys',
)
PROFILE_PACKAGES = {
    'z': Z_PACKAGES,
    'mixed': Z_PACKAGES + ('rustkube', 'serde_json', 'rk-api-meta', 'bytes', 'rk-ssa'),
}
# Flush freed jemalloc pages promptly inside rustc during whole-program LTO
# (cuts rustkube(bin) gen/use peak RSS by ~425/~264 MiB for <1 s wall time).
DEFAULT_MALLOC_CONF = 'dirty_decay_ms:0,muzzy_decay_ms:0,background_thread:false,narenas:2'
# Crates whose concurrent Cargo-pipelined lib compiles drive the gen-pass RAM
# spike (~4.05 + ~1.33 GiB). Cargo 1.100 ignores build.pipelining=false, and
# Forge's scheduler uses static 256 MiB estimates on a cold FORGE_HOME, so guard
# them with a 2-tier shared/exclusive flock when available:
# - EXCLUSIVE_CRATES (plus `rustkube` bin) take `flock -x` so no pipelined
#   Tier-2 tail overlaps with `rustkube_server_single` or `rustkube(bin)`.
# - SHARED_HEAVY_CRATES (when `binary == no`) take `flock -s` so Tier-2 and
#   `controllers`+`rustkube(lib)` stay parallel up to `FORGE_MAX_MEMORY`.
EXCLUSIVE_CRATES = ('rustkube_server_single',)
SHARED_HEAVY_CRATES = (
    'rk_apiserver', 'rk_kubelet', 'rk_controller_manager', 'rk_scheduler',
    'rustkube_server_controllers', 'rustkube',
)
HEAVY_LIB_CRATES = EXCLUSIVE_CRATES + SHARED_HEAVY_CRATES
# Settings that would make the passes differ or leave the private build.
CLEARED_ENV = ('FORGE_PGO_GEN', 'FORGE_PGO_GEN_OUT', 'FORGE_PGO_ATOMIC', 'FORGE_PGO_USE',
               'FORGE_OPT', 'FORGE_LTO', 'FORGE_LAZY_LIBS', 'FORGE_LLVM', 'CARGO_TARGET_DIR',
               'CARGO_PROFILE_RELEASE_OPT_LEVEL', 'CARGO_BUILD_RUSTC_WRAPPER', 'RUSTC_WRAPPER')

# Keep Forge's normal per-library settings identical between passes. With
# whole-program LTO the final compiler invocation sees every linked module.
LAUNCHER = '''#!/usr/bin/env bash
set -eu
crate=''
binary=no
previous=''
for option in "$@"; do
    case "$previous:$option" in
        --crate-name:*) crate="$option" ;;
        --crate-type:bin) binary=yes ;;
    esac
    previous="$option"
done
extra=()
if [[ -n $crate && "${RUSTC_BOOTSTRAP:-}" == "1" ]]; then
    if [[ -n "${RK_LOCATION_DETAIL:-}" && "${RK_LOCATION_DETAIL}" != "full" ]]; then
        extra+=("-Zlocation-detail=${RK_LOCATION_DETAIL}")
    fi
fi
if [[ $crate == rustkube && $binary == yes ]]; then
    case "$RK_PGO_PASS" in
        gen) export FORGE_PGO_GEN="$RK_PROFILES" FORGE_PGO_ATOMIC=1 ;;
        use)
            export FORGE_PGO_USE="$RK_PROFILES"
            if [[ -n "${RK_USE_ARGS:-}" ]]; then
                read -r -a _use_args <<<"$RK_USE_ARGS"
                extra+=("${_use_args[@]}")
            fi ;;
        *) exit 2 ;;
    esac
fi
if [[ -n $crate && -n "${RK_HEAVY_LOCK:-}" ]] && command -v flock >/dev/null 2>&1; then
    if [[ $crate == rustkube && $binary == yes ]]; then
        exec flock -x "$RK_HEAVY_LOCK" "$RK_RUSTC" "$@" ${extra[@]+"${extra[@]}"}
    elif [[ $binary == no ]]; then
        case " ${RK_EXCLUSIVE_CRATES:-} " in
            *" $crate "*) exec flock -x "$RK_HEAVY_LOCK" "$RK_RUSTC" "$@" ${extra[@]+"${extra[@]}"} ;;
        esac
        case " ${RK_SHARED_HEAVY_CRATES:-} " in
            *" $crate "*) exec flock -s "$RK_HEAVY_LOCK" "$RK_RUSTC" "$@" ${extra[@]+"${extra[@]}"} ;;
        esac
    fi
fi
exec "$RK_RUSTC" "$@" ${extra[@]+"${extra[@]}"}
'''

MATCHED = re.compile(r'pgo: matched (\d+)/(\d+) fns \((\d+) hot, (\d+) cold, (\d+) mismatched\)')


def build_flags(forge, policy, jobs, target_dir, frozen):
    """The Forge command for both passes. Profile edits go through --config."""
    flags = [str(forge), 'build', '--release', '--frozen' if frozen else '--locked',
             '-p', 'rustkube', '--bin', 'rustkube', f'-j{jobs}', '--timings',
             '--target-dir', str(target_dir), '--no-store', '--no-llvm-fallback']
    if policy not in PROFILE_PACKAGES:
        raise ValueError(policy)
    for package in PROFILE_PACKAGES[policy]:
        flags += ['--config', f'profile.release.package.{package}.opt-level=3']
    if policy == 'z':
        for package in Z_COMPACT_PACKAGES:
            flags += ['--config', f'profile.release.package.{package}.opt-level="z"']
    if policy == 'mixed':
        flags += ['--config', 'profile.release.package.rustkube.strip="symbols"']
    return flags


def use_pass_args(env, platform=sys.platform):
    """Extra rustc flags for the final PGO-use binary link (matches build-release.sh)."""
    args = []
    if platform.startswith('linux'):
        args.append('-Clink-arg=-Wl,--icf=safe')
        if env.get('RUSTKUBE_USE_RELR', '1') != '0':
            args.append('-Clink-arg=-Wl,-z,pack-relative-relocs')
        if env.get('RUSTKUBE_NO_EH_FRAME_HDR', '1') != '0':
            args.append('-Clink-arg=-Wl,--no-eh-frame-hdr')
    default_unwind = '0' if (
        env.get('RUSTKUBE_FORGE_SOURCE') == 'fork'
        or '-rk' in env.get('RUSTKUBE_FORGE_VERSION', '')
    ) else '1'
    if env.get('RUSTKUBE_UNWIND_TABLES', default_unwind) == '0':
        args.append('-Cforce-unwind-tables=no')
    return args


def profile_description(policy):
    return 'release, opt-level z, hot package overrides kept, opt-level 3 for ' + ' '.join(PROFILE_PACKAGES[policy])


def profile_match(log):
    """The whole-program profile match, or an error message."""
    rows = [tuple(map(int, row)) for row in MATCHED.findall(log)]
    if not rows:
        return None, 'Forge reported no profile match'
    matched, total, hot, cold, bad = max(rows)
    if matched != total or bad or not hot:
        return None, f'Incomplete profile: {matched}/{total} functions, {bad} mismatched, {hot} hot'
    return dict(functions=matched, hot=hot, cold=cold), None


def forge_units(rows):
    """Check the timing log: Forge built the rustkube binary and all project code."""
    units = [r for r in rows if r and r[0] == 'unit']
    app = [r for r in units if r[1].startswith(('rk_', 'rustkube'))]
    ok = any(r[1] == 'rustkube' and r[3] == 'bin' for r in app) and all(r[7] == 'forge' for r in app)
    return units, app, ok


def digest(path):
    h = hashlib.sha256()
    with path.open('rb') as f:
        for chunk in iter(lambda: f.read(1024 * 1024), b''):
            h.update(chunk)
    return h.hexdigest()


def publish(binary, dest_dir, info):
    """Stage both files before replacing a build. Serialize concurrent publishers."""
    dest_dir.mkdir(parents=True, exist_ok=True)
    meta = dest_dir / 'rustkube.build.json'
    with tempfile.TemporaryDirectory(prefix='.publish-', dir=dest_dir) as stage:
        tmp = Path(stage) / 'rustkube'
        tmp_meta = Path(stage) / meta.name
        shutil.copy2(binary, tmp)
        tmp_meta.write_text(json.dumps(info, indent=2) + '\n')
        fd = os.open(dest_dir, os.O_RDONLY)
        try:
            fcntl.flock(fd, fcntl.LOCK_EX)
            meta.unlink(missing_ok=True)  # no stale provenance if interrupted
            os.replace(tmp, dest_dir / 'rustkube')
            os.replace(tmp_meta, meta)
        finally:
            os.close(fd)
    return dest_dir / 'rustkube'


def move_executable(binary, destination):
    # Cargo 1.99 uses deps/rustkube-<hash>. Cargo 1.100 uses
    # build/rustkube/<hash>/out/rustkube. Identify the private build output
    # by inode so a layout change cannot move another crate's artifact.
    links = [p for p in binary.parent.rglob('rustkube*')
             if p != binary and not p.is_symlink() and p.is_file() and p.samefile(binary)]
    if len(links) != 1 or binary.is_symlink():
        raise SystemExit(f'Expected one Cargo hard link to {binary}, found {len(links)}')
    destination.mkdir()
    # The two paths can now have the same basename. Missing both forces
    # Cargo to rerun only this unit while reusing the libraries.
    links[0].rename(destination / 'cargo-output')
    binary.rename(destination / binary.name)


def fixture(path):
    objects = []
    for i in range(1, 4097):
        meta = dict(name=f'settings-{i:05d}', namespace='demo',
                    uid=f'd0000000-0000-4000-8000-{i:012d}',
                    resourceVersion=str(i), labels={'group': str(i % 13)})
        objects.append(dict(apiVersion='v1', kind='ConfigMap', metadata=meta,
                            data={'feature': str(i % 7), 'config': 'abcdef0123456789' * 16}))
    path.write_text(json.dumps(dict(apiVersion='v1', kind='List', items=objects),
                               separators=(',', ':')))


def git_revision():
    try:
        rev = subprocess.check_output(['git', 'rev-parse', 'HEAD'], cwd=REPO, text=True,
                                      stderr=subprocess.DEVNULL).strip()
        dirty = subprocess.run(['git', 'diff', '--quiet', 'HEAD'], cwd=REPO).returncode != 0
        return rev + ('-dirty' if dirty else '')
    except (OSError, subprocess.CalledProcessError):
        return 'unknown'


def parse_args(argv):
    parser = argparse.ArgumentParser(prog='./dev release', description=__doc__,
                                     formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument('policy', choices=tuple(PROFILE_PACKAGES), nargs='?', default='z')
    parser.add_argument('--forge', type=Path, required=True, help=argparse.SUPPRESS)
    parser.add_argument('--jobs', type=int, default=4, help='Build jobs (measured with 4)')
    parser.add_argument('--offline', '--frozen', action='store_true', help='Require cached Forge and dependencies')
    parser.add_argument('--out', type=Path, help='New directory to keep both builds, profiles and logs')
    parser.add_argument('--no-publish', action='store_true',
                        help='Leave target/forge-pgo/release unchanged')
    opts = parser.parse_args(argv)
    if opts.jobs < 1:
        parser.error('--jobs must be positive')
    return opts


def check_environment(env):
    for key in ('FORGE_RUSTC', 'FORGE_CARGO', 'FORGE_BACKEND', 'RUSTKUBE_FORGE_VERSION'):
        if not env.get(key):
            return f'{key} is unset. Run this through ./dev release.'
    if env.get('CARGO_BUILD_TARGET') or env.get('CARGO_BUILD_BUILD_DIR'):
        return 'Use a native build with the default Cargo build directory'
    if env.get('FORGE_NO_LLVM_FALLBACK') != '1':
        return 'FORGE_NO_LLVM_FALLBACK=1 is required'
    return None


def main(argv=None):
    opts = parse_args(sys.argv[1:] if argv is None else argv)
    os.chdir(REPO)
    problem = check_environment(os.environ)
    if problem:
        raise SystemExit(problem)
    if not opts.forge.is_file():
        raise SystemExit(f'No Forge executable at {opts.forge}')

    stamp = datetime.now(timezone.utc).strftime('%Y%m%dT%H%M%S%fZ')
    out = (opts.out or Path('target') / 'forge-pgo' / 'runs' / f'{opts.policy}-{stamp}').resolve()
    out.mkdir(mode=0o700, parents=True, exist_ok=False)
    profiles = out / 'profiles'
    profiles.mkdir()
    launcher = out / 'rustc'
    launcher.write_text(LAUNCHER)
    launcher.chmod(0o700)
    trace = out / 'timings.tsv'
    env = {k: v for k, v in os.environ.items() if k not in CLEARED_ENV}
    env.setdefault('MALLOC_CONF', DEFAULT_MALLOC_CONF)
    env.setdefault('FORGE_MAX_MEMORY', '4G')
    env.update(RK_RUSTC=os.environ['FORGE_RUSTC'], FORGE_RUSTC=str(launcher), RK_PROFILES=str(profiles),
               RK_HEAVY_LOCK=str(out / 'heavy.lock'),
               RK_EXCLUSIVE_CRATES=' '.join(EXCLUSIVE_CRATES),
               RK_SHARED_HEAVY_CRATES=' '.join(SHARED_HEAVY_CRATES),
               RK_USE_ARGS=' '.join(use_pass_args(env)),
               RK_LOCATION_DETAIL=env.get('RUSTKUBE_LOCATION_DETAIL', 'none'),
               FORGE_TIME='1', FORGE_TIMINGS_LOG=str(trace), CARGO_PROFILE_RELEASE_OPT_LEVEL='z')
    frozen = opts.offline or env.get('CARGO_NET_OFFLINE') in ('true', '1')
    binary = out / 'build' / 'release' / 'rustkube'
    flags = build_flags(opts.forge, opts.policy, opts.jobs, out / 'build', frozen)
    summary = dict(policy=opts.policy, tool=f"forge {env['RUSTKUBE_FORGE_VERSION']} native PGO",
                   revision=git_revision(), backend=env['FORGE_BACKEND'],
                   rustc=subprocess.check_output([env['RK_RUSTC'], '-Vv'], text=True),
                   profile=profile_description(opts.policy))
    start = time.monotonic()

    def cpu():
        r = resource.getrusage(resource.RUSAGE_CHILDREN)
        return r.ru_utime + r.ru_stime

    def run(step, command):
        print(f'Running {step} in {out}', flush=True)
        log = out / f'{step}.log'
        then, cpu_start = time.monotonic(), cpu()
        with log.open('x') as f:
            proc = subprocess.run(command, env=env, stdout=f, stderr=subprocess.STDOUT)
        summary[step] = dict(seconds=time.monotonic() - then, cpu_s=cpu() - cpu_start,
                             args=[str(a) for a in command])
        if proc.returncode:
            print(log.read_text(errors='replace')[-1600:], file=sys.stderr)
            raise SystemExit(f'{step} failed. See {log}')
        return log.read_text()

    def compile_pass(step):
        offset = trace.stat().st_size if trace.exists() else 0
        env['RK_PGO_PASS'] = step
        log = run(step, flags)
        with trace.open() as f:
            f.seek(offset)
            units, app, ok = forge_units(list(csv.reader(f, delimiter='\t')))
        if not ok:
            raise SystemExit(f'Forge did not compile the expected application code. See {trace}')
        if step == 'use' and len(units) != 1:
            raise SystemExit(f'Expected only the final binary to rebuild. See {trace}')
        summary[step].update(units=len(units), project_units=len(app), sha256=digest(binary))
        print(f'{step} took {summary[step]["seconds"]:.1f} s, Rust units compiled = {len(units)}', flush=True)
        return log

    gen = compile_pass('gen')
    whole = re.findall(r'whole program of (\d+) crates', gen)
    counts = re.findall(r'pgo-gen: instrumented (\d+) fns', gen)
    if not whole or max(map(int, whole)) < 2 or not counts:
        raise SystemExit('Expected a whole-program instrumented build. See gen.log')
    summary['whole_program_crates'] = max(map(int, whole))
    instrumented = max(map(int, counts))

    sample = out / 'configmaps.json'
    fixture(sample)
    import_cmd = [binary, 'migrate', 'import-snapshot', sample, '--format', 'bundle',
                  '--data-dir', out / 'scratch', '--dry-run', '-o', 'json']
    snap = json.loads(run('import', import_cmd))
    if not snap['ok'] or not snap['dry_run'] or snap['transcoded'] != 4096 or snap['rejected']:
        raise SystemExit('Training import failed validation')
    summary['checkpoint'] = snap['checkpoint_sha256']
    run('api', [sys.executable, '-B', 'tools/load-test/load_test.py', '--bin-dir', binary.parent,
                '--concurrency', '4', '--duration', '6', '--list-every', '3', '--max-error-rate', '0',
                '--report-out', out / 'training.json'])
    api = json.loads((out / 'training.json').read_text())
    if not api['ok'] or api['metrics']['errors'] or not api['checks']['clean_shutdown']:
        raise SystemExit('Training API run failed validation')
    summary['training_requests'] = api['metrics']['ops']
    if not list(profiles.glob('*.fprof')):
        raise SystemExit('No native .fprof files produced by training')

    move_executable(binary, out / 'instrumented')
    used = compile_pass('use')
    match, problem = profile_match(used)
    if problem or summary['gen']['sha256'] == summary['use']['sha256']:
        raise SystemExit(f'{problem or "The profiled executable matches the instrumented one"}. See {out}/use.log')
    if match['functions'] != instrumented:
        raise SystemExit(f'Profile covers {match["functions"]} of {instrumented} instrumented functions')
    summary.update(match, bytes=binary.stat().st_size, elapsed=time.monotonic() - start)
    # A verification run should produce no further counters.
    before = {p: p.stat().st_mtime_ns for p in profiles.glob('*.fprof')}
    if json.loads(run('verify', import_cmd)) != snap or \
            before != {p: p.stat().st_mtime_ns for p in profiles.glob('*.fprof')}:
        raise SystemExit('Optimized executable failed verification')
    summary.update(run_dir=str(out), sha256=summary['use']['sha256'])
    (out / 'result.json').write_text(json.dumps(summary, indent=2) + '\n')
    print(f'Forge matched {match["functions"]:,} functions. Elapsed {summary["elapsed"]:.1f} s including training.')
    if opts.no_publish:
        print(f'{binary}  ({summary["bytes"] / 1024 ** 2:.2f} MiB)')
    else:
        print(f'{publish(binary, REPO / PUBLISH_DIR, summary)}  ({summary["bytes"] / 1024 ** 2:.2f} MiB, {opts.policy})')
        if opts.out is None:
            # Repeated load tests on small VM disks should not accumulate a
            # complete target tree and an instrumented binary for every run.
            # Retain the profiles, command logs and result.json for inspection.
            shutil.rmtree(out / 'build')
            shutil.rmtree(out / 'instrumented')


if __name__ == '__main__':
    main()
