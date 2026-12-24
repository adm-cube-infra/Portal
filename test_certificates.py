import datetime as dt
import os
import sys
import unittest
from pathlib import Path
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).parent / "policy"))
import certificates as c
import mailbox_verify


class Certificates(unittest.TestCase):
    def test_thresholds(self):
        for day in range(-10, 370):
            self.assertEqual(
                c.threshold(day * 86400),
                0 if day <= 0 else day if day in c.STEPS else None,
            )

    def test_notice(self):
        end = dt.datetime.now(dt.timezone.utc)
        row = dict(end=end.isoformat(), fp="a", label="CA", issuer="issuer")
        sent = set()

        def claim(sql, args):
            if "INSERT INTO" not in sql:
                return
            if args not in sent:
                sent.add(args)
                return 1

        with patch.object(
            c,
            "recipients",
            return_value=[("u", "a@example.org"), ("v", "b@example.org")],
        ), patch.object(c.storage, "scalar", side_effect=claim), patch.object(
            mailbox_verify, "secret", return_value='{"sender":"n@example.org"}'
        ), patch.object(
            mailbox_verify, "deliver"
        ) as deliver, patch.dict(
            os.environ, CUBE_HOST_SUFFIX="", CUBE_INTERNAL_DOMAIN="example.org"
        ):
            for days in range(181, -3, -1):
                for _ in range(2):
                    c.notices([row], end - dt.timedelta(days=days))
            self.assertEqual(deliver.call_count, 12)
            c.notices([dict(row, fp="b")], end)
            self.assertEqual(deliver.call_count, 14)

    def test_request_bounds(self):
        with self.assertRaises(PermissionError):
            c.handle("admin", dict(op="view", id="../../foo", part="key"))
        with patch.object(c, "busy", return_value=True):
            self.assertIn("error", c.handle("admin", dict(op="rotate", id="jwt")))
        with patch.object(c, "busy", return_value=False), patch.object(
            c, "read", return_value=["pub"]
        ), patch.object(c, "describe", return_value={"fp": "new"}):
            self.assertIn(
                "error",
                c.handle("admin", dict(op="download", id="jwt", part="key", fp="old")),
            )
