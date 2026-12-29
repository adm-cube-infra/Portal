"""Reject unauthorized SSH passwords before Unix/SSSD can evaluate them."""
import os
from pathlib import Path
from tempfile import NamedTemporaryFile

# Match pam_unix's failure delay even when the entire password stack is skipped.
# Never expose the password to the policy helper. Keep the account check for
# public keys and for revocations during password authentication.
GATE = """auth optional pam_faildelay.so delay=2000000
auth requisite pam_exec.so quiet /usr/local/sbin/cube-ssh
"""
INCLUDE = "@include cube-auth\n"
ACCOUNT = "account required pam_exec.so quiet /usr/local/sbin/cube-ssh"


def install(path):
    if path.is_symlink() or not path.is_file():
        raise RuntimeError("review sshd PAM file")
    original = path.read_text()
    body = original.removeprefix(GATE)
    rules = [line.strip() for line in body.splitlines()
             if line.strip() and not line.lstrip().startswith("#")]
    if (not rules or rules[0] != INCLUDE.strip() or body.count(INCLUDE) != 1
            or rules.count(ACCOUNT) != 1):
        raise RuntimeError("review sshd PAM authentication and account stack")
    if body == original:
        with NamedTemporaryFile("w", dir=path.parent, delete=False) as tmp:
            tmp.write(GATE + body)
            os.fchmod(tmp.fileno(), path.stat().st_mode & 0o777)
        os.replace(tmp.name, path)


if __name__ == "__main__":
    install(Path("/etc/pam.d/sshd"))
