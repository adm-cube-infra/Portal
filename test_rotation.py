import sys
import unittest
import json
import subprocess
from unittest.mock import patch
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent / "policy"))
import jwks, web_trust, cert_checks


class RotationTest(unittest.TestCase):
    def test_overlap_is_anchored_in_provider(self):
        a, b, c, d = [dict(kid=k, use="sig", n="n" + k) for k in "abcd"]
        enc = dict(kid="enc", use="enc")
        rows = [(b, c), (a, b)]
        self.assertEqual(
            jwks.combine(dict(keys=[b, enc]), rows)["keys"], [b, enc, c, a]
        )
        self.assertEqual(jwks.combine(dict(keys=[c]), rows)["keys"], [c, b, a])
        for key in (d, dict(c, n="other"), enc):
            self.assertEqual(jwks.combine(dict(keys=[key]), rows), dict(keys=[key]))
        self.assertEqual(jwks.combine({}, rows), {})
        self.assertEqual(jwks.combine(dict(keys=[c]), rows[:1])["keys"], [c, b])
        self.assertEqual(jwks.combine(dict(keys=[c]), [])["keys"], [c])

    def test_stale_or_misrouted_acknowledgements(self):
        import hashlib

        for override in [
            dict(nonce="stale"),
            dict(site="other"),
            dict(digest="wrong"),
            dict(op="commit"),
            {},
        ]:

            def reply(cmd, input, **kw):
                obj = json.loads(input)
                obj["digest"] = hashlib.sha256(
                    "".join(obj.pop("certs")).encode()
                ).hexdigest()
                obj.update(override)
                return subprocess.CompletedProcess(cmd, 0, stdout=json.dumps(obj))

            with patch.object(web_trust, "receipt") as ack, patch.object(
                subprocess, "run", side_effect=reply
            ):
                fn = lambda: web_trust.distribute(
                    1, {"ai": ["192.0.2.10", 22]}, "probe", ["public"]
                )
                if override:
                    self.assertRaises(RuntimeError, fn)
                else:
                    fn()
                self.assertEqual(ack.call_count, 1)

    def test_login_redirects(self):
        with patch.object(cert_checks, "host", return_value="id.example.org"):
            for code, loc in [
                (200, ""),
                (302, "https://other.example.org/application/o/authorize/"),
                (302, "https://id.example.org/application/o/authorize/?client_id=a"),
            ]:
                with patch.object(cert_checks, "get", return_value=(code, loc, b"")):
                    self.assertRaises(
                        RuntimeError,
                        cert_checks.redirect,
                        "https://portal.example.org/oidc/login",
                        "a",
                        "https://portal.example.org/callback",
                    )

    def test_failure_blocks_success(self):
        with patch.object(cert_checks, "receipt") as audit, patch.object(
            cert_checks, "directory", side_effect=RuntimeError
        ), patch("time.monotonic", side_effect=[0, 66]):
            self.assertRaises(RuntimeError, cert_checks.check, 1, {"tls": []}, "check")
            self.assertIn("失败", audit.call_args.args[-1])
