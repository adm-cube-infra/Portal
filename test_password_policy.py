import runpy
import tempfile
import unittest
from pathlib import Path

SSH = Path(__file__).parent / "management/ssh"
install = runpy.run_path(str(SSH / "password_policy.py"))["install"]
ACCOUNT = "account required pam_exec.so quiet /usr/local/sbin/cube-ssh\n"
ORIGINAL = "# SSH\n@include cube-auth\n@include cube-account\n" + ACCOUNT


class PasswordPolicy(unittest.TestCase):
    def setUp(self):
        self.file = Path(self.enterContext(tempfile.TemporaryDirectory())) / "sshd"
        self.file.write_text(ORIGINAL)
        self.file.chmod(0o644)

    def test_both_ssh_services_reject_before_password_and_recheck_account(self):
        self.assertIn("PAMServiceName cube-external", (SSH / "sshd.conf").read_text())
        self.assertIn("password_policy.py", (SSH / "pam-password").read_text())
        install(self.file)
        install(self.file)
        self.assertEqual(self.file.read_text(),
                         "auth optional pam_faildelay.so delay=2000000\n"
                         "auth requisite pam_exec.so quiet /usr/local/sbin/cube-ssh\n" + ORIGINAL)
        self.assertEqual(self.file.stat().st_mode & 0o777, 0o644)

    def test_incompatible_pam_requires_review(self):
        for body in (ORIGINAL.replace(ACCOUNT, ""), ORIGINAL + "@include cube-auth\n",
                     "auth sufficient pam_unix.so\n" + ORIGINAL):
            self.file.write_text(body)
            with self.assertRaises(RuntimeError):
                install(self.file)
            self.assertEqual(self.file.read_text(), body)
