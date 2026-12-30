#!/usr/bin/env python3
"""Unit tests: python3 -m unittest discover -s tools/idle-layout -p 'test_*.py'"""
import pathlib
import platform
import shutil
import subprocess
import sys
import tempfile
import time
import unittest

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
import trace_idle  # noqa: E402

PROGRAM = """
#include <pthread.h>
#include <unistd.h>
#define F __attribute__((noinline))
volatile int n;
F void startup_only(void) { n++; }
F void idle_main(void) { n++; }
F void idle_thread(void) { n++; }
F void never(void) { n++; }
void *loop(void *a) { for (;;) { idle_thread(); usleep(20000); } }
int main(int c, char **v) {
    pthread_t t; startup_only(); if (c > 9) never();
    pthread_create(&t, 0, loop, 0);
    for (;;) { idle_main(); usleep(20000); }
}
"""


@unittest.skipUnless(sys.platform == "linux" and platform.machine() == "x86_64" and shutil.which("cc"), "needs Linux x86_64 and cc")
class TraceTest(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.dir = pathlib.Path(tmp.name).resolve()
        self.bin = self.dir / "prog"
        (self.dir / "p.c").write_text(PROGRAM)
        subprocess.run(["cc", "-O1", "-pthread", str(self.dir / "p.c"), "-o", str(self.bin)], check=True, capture_output=True)

    def test_lists_only_functions_called_while_traced(self):
        proc = subprocess.Popen([str(self.bin)])
        try:
            time.sleep(0.3)
            tracer = trace_idle.Tracer(proc.pid, self.bin)
            tracer.run(0.5)
            self.assertIsNone(proc.returncode)
        finally:
            proc.kill()
            trace_idle.reap()
            proc.wait()
        self.assertEqual({"idle_main", "idle_thread"}, set(tracer.order()))

    def test_check_fails_on_a_stale_list(self):
        order = self.dir / "o"
        order.write_text("main\nnever\n")
        self.assertEqual(0, trace_idle.coverage(self.bin, order))
        order.write_text("main\ngone\n")
        self.assertEqual(1, trace_idle.coverage(self.bin, order))

    def test_refuses_a_stripped_binary(self):
        subprocess.run(["strip", str(self.bin)], check=True)
        with self.assertRaises(trace_idle.TraceError):
            trace_idle.functions(self.bin.read_bytes())

    def test_verify_counts_only_the_binary_and_rejects_a_spread_layout(self):
        smaps = "\n".join(f"{i}000-{i}fff r-xp 0 00:00 1    {path}\nRss: {kib} kB\nReferenced: 9 kB"
                          for i, (path, kib) in enumerate([("/x/prog", 40), ("/lib/c.so", 500), ("/x/prog", 2)], 1))
        self.assertEqual(42, trace_idle.resident(smaps, "/x/prog"))
        padded = self.dir / "padded"  # little of it is ever mapped, like an ordered binary
        padded.write_bytes(self.bin.read_bytes() + bytes(1 << 20))
        padded.chmod(0o755)
        for binary in (self.bin, padded):
            proc = subprocess.Popen([str(binary)])
            try:
                time.sleep(0.3)
                if binary == padded:
                    self.assertEqual(0, trace_idle.verify(proc.pid, binary))
                else:
                    with self.assertRaisesRegex(trace_idle.TraceError, "did not take effect"):
                        trace_idle.verify(proc.pid, binary)
            finally:
                proc.kill()
                proc.wait()


if __name__ == "__main__":
    unittest.main()
