"""Offline tests for forge_pgo.py: no Rust, Forge or network needed."""
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parent))
import forge_pgo  # noqa: E402


class Flags(unittest.TestCase):
    def check_overrides(self, flags, policy, packages, *, strip=False, compact=()):
        configs = [flags[i + 1] for i, flag in enumerate(flags) if flag == '--config']
        wanted = [f'profile.release.package.{name}.opt-level=3' for name in packages]
        wanted += [f'profile.release.package.{name}.opt-level="z"' for name in compact]
        if strip:
            wanted.append('profile.release.package.rustkube.strip="symbols"')
        self.assertCountEqual(configs, wanted)
        self.assertTrue(forge_pgo.profile_description(policy).endswith('opt-level 3 for ' + ' '.join(packages)))

    def test_z_keeps_hot_overrides_and_compacts_bulky_crates(self):
        flags = forge_pgo.build_flags('/f/forge', 'z', 4, '/t', frozen=True)
        self.assertEqual(flags[:4], ['/f/forge', 'build', '--release', '--frozen'])
        for required in ('--no-store', '--no-llvm-fallback', '-j4', '--timings'):
            self.assertIn(required, flags)
        self.assertEqual(flags[flags.index('--target-dir') + 1], '/t')
        self.check_overrides(flags, 'z', ('rk-raft-store-snapshot',), compact=forge_pgo.Z_COMPACT_PACKAGES)

    def test_mixed_optimizes_imports_and_snapshot_verification(self):
        flags = forge_pgo.build_flags('forge', 'mixed', 2, '/t', frozen=False)
        self.assertIn('--locked', flags)
        self.check_overrides(flags, 'mixed', (
            'rk-raft-store-snapshot', 'rustkube', 'serde_json', 'rk-api-meta', 'bytes', 'rk-ssa',
        ), strip=True)

    def test_unknown_policy(self):
        with self.assertRaises(ValueError):
            forge_pgo.build_flags('forge', 'split', 4, '/t', frozen=True)

    def test_use_pass_args_defaults_and_opt_outs(self):
        self.assertEqual(forge_pgo.use_pass_args({}, platform='linux'), [
            '-Clink-arg=-Wl,--icf=safe',
            '-Clink-arg=-Wl,-z,pack-relative-relocs',
            '-Clink-arg=-Wl,--no-eh-frame-hdr',
        ])
        self.assertEqual(forge_pgo.use_pass_args({
            'RUSTKUBE_USE_RELR': '0',
            'RUSTKUBE_NO_EH_FRAME_HDR': '0',
            'RUSTKUBE_UNWIND_TABLES': '0',
        }, platform='linux'), [
            '-Clink-arg=-Wl,--icf=safe',
            '-Cforce-unwind-tables=no',
        ])
        self.assertEqual(forge_pgo.use_pass_args({}, platform='darwin'), [])


class Checks(unittest.TestCase):
    def test_profile_match(self):
        ok, problem = forge_pgo.profile_match('x\npgo: matched 10/10 fns (4 hot, 6 cold, 0 mismatched)\n')
        self.assertIsNone(problem)
        self.assertEqual(ok, dict(functions=10, hot=4, cold=6))
        for log in ('', 'pgo: matched 9/10 fns (4 hot, 5 cold, 0 mismatched)',
                    'pgo: matched 10/10 fns (4 hot, 5 cold, 1 mismatched)',
                    'pgo: matched 10/10 fns (0 hot, 10 cold, 0 mismatched)'):
            self.assertIsNone(forge_pgo.profile_match(log)[0], log)

    def test_forge_units_rejects_llvm_project_code(self):
        rows = [['unit', 'rustkube', '', 'bin', '', '', '', 'forge'],
                ['unit', 'rk_wire', '', 'lib', '', '', '', 'forge'],
                ['unit', 'serde', '', 'lib', '', '', '', 'llvm'],
                ['other']]
        units, app, ok = forge_pgo.forge_units(rows)
        self.assertEqual((len(units), len(app), ok), (3, 2, True))
        rows[1][7] = 'llvm'
        self.assertFalse(forge_pgo.forge_units(rows)[2])
        self.assertFalse(forge_pgo.forge_units(rows[1:])[2])

    def test_environment_requires_dev_and_no_fallback(self):
        env = dict(FORGE_RUSTC='r', FORGE_CARGO='c', FORGE_BACKEND='b', FORGE_NO_LLVM_FALLBACK='1',
                   RUSTKUBE_FORGE_VERSION='v0.2.3')
        self.assertIsNone(forge_pgo.check_environment(env))
        self.assertIn('RUSTKUBE_FORGE_VERSION', forge_pgo.check_environment({**env, 'RUSTKUBE_FORGE_VERSION': ''}))
        self.assertIn('./dev release', forge_pgo.check_environment({**env, 'FORGE_BACKEND': ''}))
        self.assertIsNotNone(forge_pgo.check_environment({**env, 'FORGE_NO_LLVM_FALLBACK': '0'}))
        self.assertIsNotNone(forge_pgo.check_environment({**env, 'CARGO_BUILD_TARGET': 'x'}))

    def test_args(self):
        self.assertEqual(forge_pgo.parse_args(['--forge', 'f']).policy, 'z')
        self.assertEqual(forge_pgo.parse_args(['mixed', '--forge', 'f']).policy, 'mixed')
        with open(os.devnull, 'w') as null:
            stderr, sys.stderr = sys.stderr, null
            try:
                for bad in (['split', '--forge', 'f'], ['--forge', 'f', '--jobs', '0'], []):
                    with self.assertRaises(SystemExit):
                        forge_pgo.parse_args(bad)
            finally:
                sys.stderr = stderr


class Launcher(unittest.TestCase):
    def run_launcher(self, args, phase):
        with tempfile.TemporaryDirectory() as tmp:
            launcher = Path(tmp) / 'rustc'
            launcher.write_text(forge_pgo.LAUNCHER)
            launcher.chmod(0o700)
            rustc = Path(tmp) / 'real-rustc'
            rustc.write_text('#!/bin/sh\nenv\n')
            rustc.chmod(0o700)
            env = dict(PATH=os.environ['PATH'], RK_RUSTC=str(rustc), RK_PROFILES='/p', RK_PGO_PASS=phase)
            proc = subprocess.run([str(launcher), *args], env=env, capture_output=True, text=True)
            return proc.returncode, proc.stdout

    def test_only_the_rustkube_binary_is_profiled(self):
        app = ['--crate-name', 'rustkube', '--crate-type', 'bin']
        code, out = self.run_launcher(app, 'gen')
        self.assertEqual(code, 0)
        self.assertIn('FORGE_PGO_GEN=/p', out)
        self.assertIn('FORGE_PGO_ATOMIC=1', out)
        code, out = self.run_launcher(app, 'use')
        self.assertIn('FORGE_PGO_USE=/p', out)
        self.assertNotIn('FORGE_PGO_GEN', out)
        code, out = self.run_launcher(['--crate-name', 'rustkube', '--crate-type', 'lib'], 'gen')
        self.assertNotIn('FORGE_PGO', out)
        code, out = self.run_launcher(['--crate-name', 'rk_wire', '--crate-type', 'bin'], 'gen')
        self.assertNotIn('FORGE_PGO', out)
        self.assertEqual(self.run_launcher(app, 'other')[0], 2)

    def test_launcher_forwards_use_args_and_location_detail_only_with_bootstrap(self):
        with tempfile.TemporaryDirectory() as tmp:
            launcher = Path(tmp) / 'rustc'
            launcher.write_text(forge_pgo.LAUNCHER)
            launcher.chmod(0o700)
            rustc = Path(tmp) / 'real-rustc'
            rustc.write_text('#!/bin/sh\nprintf "%s\\n" "$@"\n')
            rustc.chmod(0o700)
            base_env = dict(
                PATH=os.environ['PATH'], RK_RUSTC=str(rustc), RK_PROFILES='/p',
                RK_PGO_PASS='use', RK_USE_ARGS='-Clink-arg=-Wl,--icf=safe',
                RK_LOCATION_DETAIL='none',
            )
            # Without RUSTC_BOOTSTRAP, -Zlocation-detail is not appended (safe for -vV / host).
            out = subprocess.check_output([str(launcher), '-vV'], env=base_env, text=True)
            self.assertNotIn('-Zlocation-detail=none', out)
            self.assertNotIn('--icf=safe', out)
            # With RUSTC_BOOTSTRAP and rustkube bin in use pass, both are appended.
            out = subprocess.check_output(
                [str(launcher), '--crate-name', 'rustkube', '--crate-type', 'bin'],
                env={**base_env, 'RUSTC_BOOTSTRAP': '1'}, text=True,
            )
            self.assertIn('-Zlocation-detail=none', out)
            self.assertIn('-Clink-arg=-Wl,--icf=safe', out)

    def test_unwind_tables_default_depends_on_forge_source(self):
        self.assertIn('-Cforce-unwind-tables=no', forge_pgo.use_pass_args({'RUSTKUBE_FORGE_SOURCE': 'fork'}, 'linux'))
        self.assertIn('-Cforce-unwind-tables=no', forge_pgo.use_pass_args({'RUSTKUBE_FORGE_VERSION': 'v0.2.3-rk2'}, 'linux'))
        self.assertNotIn('-Cforce-unwind-tables=no', forge_pgo.use_pass_args({'RUSTKUBE_FORGE_SOURCE': 'fork', 'RUSTKUBE_UNWIND_TABLES': '1'}, 'linux'))
        self.assertNotIn('-Cforce-unwind-tables=no', forge_pgo.use_pass_args({'RUSTKUBE_FORGE_SOURCE': 'upstream'}, 'linux'))

    def test_two_tier_flock_guard(self):
        self.assertEqual(forge_pgo.EXCLUSIVE_CRATES, ('rustkube_server_single',))
        self.assertIn('rk_apiserver', forge_pgo.SHARED_HEAVY_CRATES)
        self.assertIn('rustkube_server_single', forge_pgo.HEAVY_LIB_CRATES)
        self.assertIn('rustkube', forge_pgo.HEAVY_LIB_CRATES)
        with tempfile.TemporaryDirectory() as tmp:
            tmp = Path(tmp)
            fake_bin = tmp / 'bin'
            fake_bin.mkdir()
            flock = fake_bin / 'flock'
            flock.write_text('#!/bin/sh\necho "FLOCK:$1:$2"\nshift 2\nexec "$@"\n')
            flock.chmod(0o700)
            launcher = tmp / 'rustc'
            launcher.write_text(forge_pgo.LAUNCHER)
            launcher.chmod(0o700)
            rustc = tmp / 'real-rustc'
            rustc.write_text('#!/bin/sh\necho "RUSTC"\n')
            rustc.chmod(0o700)
            lock = str(tmp / 'heavy.lock')
            env = dict(
                PATH=f'{fake_bin}:{os.environ["PATH"]}',
                RK_RUSTC=str(rustc),
                RK_PROFILES='/p',
                RK_PGO_PASS='gen',
                RK_HEAVY_LOCK=lock,
                RK_EXCLUSIVE_CRATES=' '.join(forge_pgo.EXCLUSIVE_CRATES),
                RK_SHARED_HEAVY_CRATES=' '.join(forge_pgo.SHARED_HEAVY_CRATES),
            )
            cases = [
                (['--crate-name', 'rustkube', '--crate-type', 'bin'], f'FLOCK:-x:{lock}\nRUSTC\n'),
                (['--crate-name', 'rustkube_server_single', '--crate-type', 'lib'], f'FLOCK:-x:{lock}\nRUSTC\n'),
                (['--crate-name', 'rk_apiserver', '--crate-type', 'lib'], f'FLOCK:-s:{lock}\nRUSTC\n'),
                (['--crate-name', 'rustkube_server_controllers', '--crate-type', 'rlib'], f'FLOCK:-s:{lock}\nRUSTC\n'),
                (['--crate-name', 'rustkube', '--crate-type', 'lib'], f'FLOCK:-s:{lock}\nRUSTC\n'),
                (['--crate-name', 'rk_wire', '--crate-type', 'lib'], 'RUSTC\n'),
            ]
            for args, expected in cases:
                with self.subTest(args=args):
                    out = subprocess.check_output([str(launcher), *args], env=env, text=True)
                    self.assertEqual(out, expected)
            # Without RK_HEAVY_LOCK, flock is bypassed.
            out = subprocess.check_output(
                [str(launcher), '--crate-name', 'rustkube', '--crate-type', 'bin'],
                env={**env, 'RK_HEAVY_LOCK': ''}, text=True,
            )
            self.assertEqual(out, 'RUSTC\n')


class CargoOutputs(unittest.TestCase):
    def test_moves_only_the_instrumented_binary_in_both_layouts(self):
        for relative in ('deps/rustkube-1234', 'build/rustkube/1234/out/rustkube'):
            with self.subTest(relative=relative), tempfile.TemporaryDirectory() as tmp:
                root = Path(tmp) / 'release'
                output = root / relative
                output.parent.mkdir(parents=True)
                binary = root / 'rustkube'
                binary.write_bytes(b'instrumented')
                os.link(binary, output)
                unrelated = root / 'rustkube-other'
                unrelated.write_bytes(binary.read_bytes())
                dest = Path(tmp) / 'instrumented'
                forge_pgo.move_executable(binary, dest)
                self.assertFalse(binary.exists())
                self.assertFalse(output.exists())
                self.assertTrue((dest / 'rustkube').samefile(dest / 'cargo-output'))
                self.assertEqual(unrelated.read_bytes(), b'instrumented')

    def test_refuses_ambiguous_or_missing_links(self):
        with tempfile.TemporaryDirectory() as tmp:
            binary = Path(tmp) / 'rustkube'
            binary.touch()
            dest = Path(tmp) / 'instrumented'
            for count in (0, 2):
                for i in range(count):
                    os.link(binary, Path(tmp) / f'rustkube-{i}')
                with self.assertRaises(SystemExit):
                    forge_pgo.move_executable(binary, dest)
                self.assertTrue(binary.exists())
                self.assertFalse(dest.exists())


class Publish(unittest.TestCase):
    def test_staging_failure_preserves_previous_build(self):
        with tempfile.TemporaryDirectory() as tmp:
            dest = Path(tmp)
            (dest / 'rustkube').write_bytes(b'previous')
            (dest / 'rustkube.build.json').write_text('{"policy":"mixed"}')
            with self.assertRaises(FileNotFoundError):
                forge_pgo.publish(dest / 'missing', dest, dict(policy='z'))
            self.assertEqual((dest / 'rustkube').read_bytes(), b'previous')
            self.assertEqual(json.loads((dest / 'rustkube.build.json').read_text()), {'policy': 'mixed'})
            self.assertEqual(sorted(p.name for p in dest.iterdir()), ['rustkube', 'rustkube.build.json'])

    def test_replaces_binary_and_provenance(self):
        with tempfile.TemporaryDirectory() as tmp:
            tmp = Path(tmp)
            built = tmp / 'built'
            built.write_bytes(b'new')
            built.chmod(0o755)
            dest = tmp / 'target' / 'forge-pgo' / 'release'
            dest.mkdir(parents=True)
            (dest / 'rustkube').write_bytes(b'old')
            (dest / 'rustkube.build.json').write_text('{"policy": "mixed"}')
            path = forge_pgo.publish(built, dest, dict(policy='z', sha256='abc'))
            self.assertEqual(path.read_bytes(), b'new')
            self.assertTrue(os.access(path, os.X_OK))
            self.assertEqual(json.loads((dest / 'rustkube.build.json').read_text())['policy'], 'z')
            self.assertEqual(sorted(p.name for p in dest.iterdir()), ['rustkube', 'rustkube.build.json'])


if __name__ == '__main__':
    unittest.main()
