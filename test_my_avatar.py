"""The only cross-origin portal profile request is a same-subject read."""

from email.message import Message
import importlib.util
from io import BytesIO
import os
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import Mock, patch


class MyAvatar(unittest.TestCase):
    def setUp(self):
        deps = {name: Mock() for name in (
            "storage", "engine", "impact", "personal", "portal_oidc",
            "mailbox_verify", "lifecycle", "operations", "rollout",
        )}
        with tempfile.TemporaryDirectory() as temp, patch.dict(sys.modules, deps), \
                patch.dict(os.environ, CREDENTIALS_DIRECTORY=temp, CUBE_HOST_SUFFIX="",
                           CUBE_INTERNAL_DOMAIN="in.test", CUBE_EXTERNAL_DOMAIN="out.test"), \
                patch.object(sys, "path", sys.path.copy()):
            Path(temp, "reader").write_text('{"token":"fixture"}')
            source = Path(__file__).parent / "policy/console.py"
            spec = importlib.util.spec_from_file_location("console", source)
            self.app = importlib.util.module_from_spec(spec)
            spec.loader.exec_module(self.app)
        self.uid = "11111111-1111-4111-8111-111111111111"
        self.site = dict(kind="usage", id="usage1", phase="active", published=True,
                         origin="https://usage.in.test", publicOrigin="https://usage.out.test",
                         external="external_usage1")
        self.app.e.WEB = {"usage1": self.site}
        self.app.e.read.return_value = dict(modes=dict(iam="follow"), force={})
        self.app.e.evaluate.return_value = {k: dict(value=True) for k in
                                            ("iam", "usage1", "external_usage1")}
        self.app.portal_oidc.actor.return_value = (dict(uuid=self.uid, is_active=True, type="internal"), "sid")
        self.app.lifecycle.avatar.return_value = "pixels"

    def request(self, side="in", origin=None, subject=None):
        req = Mock(headers=Message(), rfile=BytesIO((subject or self.uid).encode()), wfile=BytesIO())
        req.headers["Host"] = "portal." + side + ".test"
        req.headers["Cookie"] = "session=fixture"
        req.headers["Origin"] = origin or self.site["origin"]
        req.headers["Content-Length"] = "36"
        req.headers["Content-Type"] = "text/plain;charset=UTF-8"
        self.app.Handler.my_avatar(req)
        return req

    def test_owned(self):
        for side, key in (("in", "origin"), ("out", "publicOrigin")):
            req = self.request(side, self.site[key])
            req.send_header.assert_any_call("Access-Control-Allow-Origin", self.site[key])
            req.send_header.assert_any_call("Cache-Control", "private, no-store")
            self.assertEqual(req.wfile.getvalue(), b"pixels")

    def test_denied(self):
        for kwargs in (dict(subject="2" * 36), dict(origin="https://other.in.test"), dict(side="out")):
            with self.assertRaises(PermissionError):
                self.request(**kwargs)
        self.app.e.evaluate.return_value["external_usage1"]["value"] = False
        with self.assertRaises(PermissionError):
            self.request("out", self.site["publicOrigin"])
        self.site["phase"] = "removed"
        with self.assertRaises(PermissionError):
            self.request()
        self.app.lifecycle.avatar.assert_not_called()
