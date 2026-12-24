import contextlib
import io
import json
import socket
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
import portguard
from portguard import Listener

NETSTAT = """
Active Connections

  Proto  Local Address          Foreign Address        State           PID
  TCP    0.0.0.0:445            0.0.0.0:0              LISTENING       4
  TCP    127.0.0.1:5000         0.0.0.0:0              ABHOEREN        900
  TCP    10.0.0.5:50111         93.184.216.34:443      ESTABLISHED     900
  TCP    [::1]:8080             [::]:0                 LISTENING       77
  UDP    0.0.0.0:123            *:*                                    55
"""
PROC = """  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode
   0: 0100007F:1F90 00000000:0000 0A 00000000:00000000 00:00000000 00000000  1000        0 12345 1
   1: 0100007F:1F90 0100007F:A1B2 01 00000000:00000000 00:00000000 00000000  1000        0 12346 1
"""


def run(*args):
    out, err = io.StringIO(), io.StringIO()
    with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
        code = portguard.main([str(a) for a in args])
    return code, out.getvalue(), err.getvalue()


class ParserTests(unittest.TestCase):
    def test_netstat_in_any_language(self):
        self.assertEqual(portguard.parse_netstat(NETSTAT), [("0.0.0.0", 445, 4), ("127.0.0.1", 5000, 900), ("::1", 8080, 77)])

    def test_tasklist(self):
        self.assertEqual(portguard.parse_tasklist('"my, app.exe","900","Console","1","9,000 K"\n'), {900: "my, app.exe"})

    @unittest.skipUnless(sys.byteorder == "little", "sample is from a little-endian machine")
    def test_proc_net(self):
        self.assertEqual(portguard.parse_proc_net(PROC), [("127.0.0.1", 8080, "12345")])

    def test_exposed(self):
        self.assertTrue(Listener("0.0.0.0", 1, "x", 1).exposed)
        self.assertFalse(Listener("127.0.0.1", 1, "x", 1).exposed)
        self.assertFalse(Listener("::1", 1, "x", 1).exposed)

    def test_a_program_that_starts_during_the_check_still_gets_its_name(self):
        started = []

        def fake_run(command, **_):
            if command[0] == "netstat":
                started.append("app.exe")
                return mock.Mock(stdout="  TCP    0.0.0.0:8765    0.0.0.0:0    LISTENING    5\n")
            return mock.Mock(stdout="".join(f'"{name}","5","Console","1","9 K"\n' for name in started))

        with mock.patch.object(portguard.subprocess, "run", fake_run):
            self.assertEqual(portguard.windows_listeners(), [Listener("0.0.0.0", 8765, "app.exe", 5)])

    def test_restart_with_a_new_pid_is_not_a_change(self):
        before = {Listener("0.0.0.0", 80, "web", 10).key}
        self.assertEqual(portguard.compare(before, [Listener("0.0.0.0", 80, "web", 99)]), ([], []))


@unittest.skipUnless(sys.platform == "win32" or sys.platform.startswith("linux"), "Windows and Linux only")
class LiveTests(unittest.TestCase):
    def open_port(self):
        server = socket.create_server(("127.0.0.1", 0))
        self.addCleanup(server.close)
        return server.getsockname()[1]

    def test_list_finds_a_real_listener(self):
        port = self.open_port()
        _, out, _ = run("list", "--json")
        self.assertIn(port, [json.loads(row)["port"] for row in out.splitlines()])

    def test_check_reports_only_after_the_port_opens(self):
        with tempfile.TemporaryDirectory() as folder:
            baseline = Path(folder, "base.json")
            run("baseline", "-b", baseline)
            port = self.open_port()
            code, out, _ = run("check", "-b", baseline, "--json")
            self.assertEqual(code, 1)
            self.assertIn(("OPENED", port), [(row["event"], row["port"]) for row in map(json.loads, out.splitlines())])

    def test_watch(self):
        process = subprocess.Popen([sys.executable, str(ROOT / "portguard.py"), "watch", "--interval", "0.2", "--json"],
                                   stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
        try:
            process.stderr.readline()
            port = self.open_port()
            for row in process.stdout:
                if json.loads(row)["port"] == port:
                    break
            self.assertEqual(json.loads(row)["event"], "OPENED")
        finally:
            process.kill()
            process.communicate()

    def test_missing_baseline(self):
        self.assertEqual(run("check", "-b", "no-such.json")[0], 2)


if __name__ == "__main__":
    unittest.main()
