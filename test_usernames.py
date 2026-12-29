import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent / "policy"))
import engine


class UsernameTests(unittest.TestCase):
    def test_person(self):
        for name in ("gz", "kj", "lab_test-3", "a12", "abc", "a" * 30 + "a"):
            self.assertTrue(engine.valid_username(name), name)

    def test_invalid(self):
        for name in (
            "Lab_Test-3",
            "ABc",
            "a",
            "a" * 32,
            "1ab",
            "ABC",
            "AB_1",
            "a.b",
            "林abc",
            "CUBE_STATUS_READER",
            "Cube_user",
            "cube-test",
            "Authentik-x",
        ):
            self.assertFalse(engine.valid_username(name), name)
