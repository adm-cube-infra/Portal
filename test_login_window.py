import os
import runpy
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch


class LoginWindow(unittest.TestCase):
    def setUp(self):
        old = os.umask(0o077)
        self.addCleanup(os.umask, old)
        with patch.object(Path, "read_text", return_value="c1"):
            self.snap = runpy.run_path(str(Path(__file__).parent / "management/ssh/connections.py"))["snapshot"]
        self.g = self.snap.__globals__
        self.p = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.proc = self.p / "101"
        self.proc.mkdir()
        (self.proc / "loginuid").write_text("22000")
        self.g.update(cache=self.p / "cache", identity=lambda p: 1000, ticks=100,
                      tunnel_sockets=lambda: set())
        self.scope = "/user.slice/user-22000.slice/user@22000.service/init.scope"

    def elevated(self, age=0.02, parent=1, exe="systemd-executor", group=None):
        (self.proc / "status").write_text(f"PPid:\t{parent}\nUid:\t0 0 0 0\n")
        (self.proc / "cgroup").write_text("0::" + (group or self.scope))
        with patch.object(Path, "glob", return_value=[self.proc]), \
                patch("os.readlink", return_value="/usr/lib/systemd/" + exe), \
                patch("time.clock_gettime", return_value=10+age):
            _, rows = self.snap({"member": dict(uid=22000, name="alice", sessions=[])})
        owner, _, _, _, elevated, _ = rows[0]
        self.assertEqual(owner, "member")
        return elevated

    def test_manager_pam_transition_keeps_owner(self):
        self.assertFalse(self.elevated())
        self.assertFalse(self.elevated(exe="systemd"))

    def test_privileged_jobs_are_still_detected(self):
        for case in [dict(age=8), dict(parent=10), dict(exe="other"),
                     dict(group=self.scope.replace("22000", "22001")),
                     dict(group=self.scope + "/cube-elevated"),
                     dict(group="/user.slice/user-22000.slice/session-9.scope")]:
            with self.subTest(case=case):
                self.assertTrue(self.elevated(**case))
