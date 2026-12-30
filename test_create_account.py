"""Initial email entry and changes to an existing mailbox use different checks."""

import importlib.util
import os
from pathlib import Path
import sys
import unittest
from unittest.mock import Mock, patch


def load(name):
    path = Path(__file__).parent / "policy" / (name + ".py")
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


class CreateAccount(unittest.TestCase):
    def setUp(self):
        engine = Mock(PROTECTED=set())
        with patch.dict(sys.modules, storage=Mock(), engine=engine, operations=Mock()):
            mail = load("mailbox_verify")
            mail.consume = Mock()
            sys.modules["mailbox_verify"] = mail
            self.app = load("lifecycle")
        self.app.directory = Mock(return_value={"uuid": "member"})
        self.app.finish = Mock()
        self.create = dict(
            action="create", username="member", name="", email="Member@Campus.test",
            version=3, password="fixture-only-for-unit-tests",
        )
        self.update = dict(
            action="email", id="member", confirm="member", version=3,
            email="Member@Campus.test",
        )

    def change(self, data):
        with patch.dict(os.environ, CUBE_ACCESS_SYNC="0"):
            self.app.change(
                data, dict(pk=1, uuid="staff", username="staff", is_superuser=False),
                {"member": dict(username="member", is_active=True, email="old@campus.test")},
                dict(defaults={}, revision=3), {"member": ["email"]}, Mock(),
            )

    def test_create_without_challenge(self):
        self.change(self.create)
        self.app.mailbox_verify.consume.assert_not_called()
        payload = self.app.directory.call_args.args[0]
        self.assertEqual(payload["email"], "member@campus.test")
        self.assertNotIn("code", payload)

    def test_create_still_validates_fields(self):
        for fields in [dict(email="invalid"), dict(password="short"), dict(code="00000000")]:
            with self.subTest(field=next(iter(fields))), self.assertRaises(ValueError):
                self.change({**self.create, **fields})
        self.app.directory.assert_not_called()

    def test_change_requires_challenge(self):
        with self.assertRaises(PermissionError):
            self.change(self.update)
        self.app.mailbox_verify.consume.side_effect = ValueError("invalid")
        with self.assertRaises(ValueError):
            self.change(dict(self.update, code="00000000"))
        self.app.mailbox_verify.consume.assert_called_once_with(
            "staff", "member", "member@campus.test", "00000000"
        )
        self.app.directory.assert_not_called()

    def test_change_accepts_verified_email(self):
        self.change(dict(self.update, code="12345678"))
        self.app.mailbox_verify.consume.assert_called_once()
        self.assertEqual(self.app.directory.call_args.args[0]["previous"], "old@campus.test")
