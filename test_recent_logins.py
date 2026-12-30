"""Recent logins are a self-service read, including for administrators."""

import importlib.util
from pathlib import Path
import os
import tempfile
import sys
import unittest
from unittest.mock import Mock, patch
from uuid import uuid4


def module(name):
    path = Path(__file__).parent / "policy" / (name + ".py")
    spec = importlib.util.spec_from_file_location(name, path)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


class RecentLogins(unittest.TestCase):
    def test_identity_comes_from_the_authenticated_profile(self):
        engine = Mock(NODES={})
        engine.identity.return_value = {"archived": False}
        engine.evaluate.return_value = {"iam": {"value": True}, "iam_admin": {"value": True}}
        directory = Mock(return_value={"events": []})
        with patch.dict(sys.modules, {"lifecycle": Mock(directory=directory), "engine": engine,
                                      "storage": Mock(), "psycopg": Mock()}):
            with tempfile.TemporaryDirectory() as tmp, patch.dict(os.environ, CREDENTIALS_DIRECTORY=tmp):
                Path(tmp, "nodes").write_text("{}")
                personal = module("personal")
            for admin in (True, False):
                me = dict(uuid=str(uuid4()), pk=7, type="internal", is_active=True, is_superuser=admin)
                get = Mock(return_value=me)
                self.assertEqual(personal.handle("recent-logins", {}, me, get, {}), {"events": []})
                directory.assert_called_once_with(dict(action="recent-logins", subject=me["uuid"]))
                directory.reset_mock()
                for payload in ({"subject": str(uuid4())}, {"pk": 8}):
                    with self.assertRaises(PermissionError):
                        personal.handle("recent-logins", payload, me, get, {})
                directory.assert_not_called()

    def test_failure_is_not_an_empty_history(self):
        summary = module("summary")
        with patch.object(summary.subprocess, "check_output", return_value="") as run:
            uid = str(uuid4())
            self.assertEqual(summary.recent_logins(uid), [])
            self.assertEqual(run.call_args.args[0][-1], uid)
            run.side_effect = OSError
            with self.assertRaises(OSError):
                summary.recent_logins(uid)
