import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parent


class ConfigTest(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.target = self.root / "release"
        self.config = self.root / "config.yaml"
        self.data = yaml.safe_load((ROOT / "config.example.yaml").read_text())
        self.data["site"].update(
            internal_domain="campus.example.net",
            external_domain="outside.example.net",
            host_suffix="",
            management_ip="198.51.100.9",
        )

    def render(self, success=True, extra=""):
        self.config.write_text(yaml.safe_dump(self.data) + extra)
        result = subprocess.run(
            [
                sys.executable,
                str(ROOT / "configure.py"),
                "--config",
                str(self.config),
                "--output",
                str(self.target),
            ],
            capture_output=True,
            text=True,
        )
        self.assertEqual(result.returncode == 0, success, result.stderr)

    def test_invalid(self):
        self.render(False, "site: {}\n")
        self.render(False, "typo: true\n")
        self.data["site"]["host_suffix"] = "; bad"
        self.render(False)
        self.assertFalse(self.target.exists())

    def test_output(self):
        self.render()
        self.assertEqual(self.target.stat().st_mode & 0o077, 0)
        self.assertFalse((self.target / "config.yaml").exists())
        self.render(False)
        for p in self.target.rglob("*"):
            if p.is_file() and "vendor" not in p.parts:
                text = p.read_text()
                for old in (
                    "192.0.2.229",
                    "internal.example.org",
                    "external.example.org",
                ):
                    self.assertNotIn(old, text, str(p))
                if p.suffix == ".py":
                    compile(text, str(p), "exec")
                if p.suffix in (".yml", ".yaml"):
                    yaml.safe_load(text)

    def test_component(self):
        p = self.data["portal"]
        p.update(
            enrollment_network="198.51.100.0/25",
            client_id="new-portal",
            session_hours=5,
            tunnel_port=3222,
        )
        for i in (1, 2):
            self.data["nodes"]["c" + str(i)]["host"] = "198.51.100." + str(i)
        self.render()
        policy = self.target / "policy"
        apps = json.loads((policy / "applications.json").read_text())
        self.assertIn("https://ai.campus.example.net/", str(apps))
        self.assertFalse((policy / "registered.json").exists())
        self.assertIn("127.0.0.1:3222", (policy / "node_cloud.py").read_text())
        self.assertIn('audience="new-portal"', (policy / "portal_oidc.py").read_text())
        self.assertIn("18000", (policy / "portal_oidc.py").read_text())
        subprocess.run([sys.executable, str(policy / "engine.py")], check=True)
