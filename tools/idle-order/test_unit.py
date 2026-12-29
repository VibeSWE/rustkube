"""Offline tests for idle_order.py: no Rust or server needed."""
from pathlib import Path
import platform
import shutil
import subprocess
import sys
import tempfile
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parent))
import idle_order  # noqa: E402

PROGRAM = '''
#include <pthread.h>
#include <unistd.h>
volatile int n;
__attribute__((noinline)) void startup_only(void) { n++; }
__attribute__((noinline)) void main_tick(void) { n++; }
__attribute__((noinline)) void thread_tick(void) { n++; }
__attribute__((noinline)) void never(void) { n++; }
static void *worker(void *a) { for (;;) { thread_tick(); usleep(1000); } return a; }
int main(int c, char **v) {
    pthread_t t; startup_only(); pthread_create(&t, 0, worker, 0);
    if (c > 5) never();
    for (;;) { main_tick(); usleep(1000); }
}
'''


@unittest.skipUnless(sys.platform == 'linux' and platform.machine() == 'x86_64' and shutil.which('cc'),
                     'needs cc on Linux x86_64')
class Trace(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.exe = Path(tmp.name) / 'prog'
        source = self.exe.with_suffix('.c')
        source.write_text(PROGRAM)
        subprocess.run(['cc', '-O1', '-pthread', '-o', self.exe, source], check=True)

    def test_records_only_functions_called_in_the_window(self):
        process = subprocess.Popen([self.exe])
        try:
            tracer = idle_order.Tracer(process, self.exe)
            idle_order.time.sleep(0.3)
            order = tracer.run(0.5)
        finally:
            if process.returncode is None:
                process.kill()
                process.wait()
        self.assertCountEqual(order, ['main_tick', 'thread_tick'])
        self.assertEqual(process.returncode, -idle_order.signal.SIGTERM, 'ran on normally until stopped')

    def test_a_stripped_binary_is_refused(self):
        subprocess.run(['strip', self.exe], check=True)
        with self.assertRaisesRegex(ValueError, 'no symbol table'):
            idle_order.functions(self.exe.read_bytes())


class Input(unittest.TestCase):
    def test_other_files_are_refused(self):
        with self.assertRaisesRegex(ValueError, 'x86_64 ELF'):
            idle_order.functions(b'#!/bin/sh\n' + bytes(64))

    def test_the_server_stays_on_loopback(self):
        command = idle_order.server_command('rustkube', '/d')
        self.assertIn('--fake-runtime', command)
        for flag in ('--bind-addr=', '--metrics-bind-addr='):
            self.assertTrue(any(a.startswith(flag + '127.0.0.1:') for a in command), flag)
        self.assertIn('--node-ip=127.0.0.1', command)


if __name__ == '__main__':
    unittest.main()
