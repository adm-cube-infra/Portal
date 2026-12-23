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

    def test_seed(self):
        self.render()
        apps = json.loads((self.target / "policy/applications.json").read_text())
        self.assertEqual([x["id"] for x in apps if "host" in x], ["c1", "m"])
        self.assertTrue(apps[0]["registered"])

    def test_seed_and_joined_nodes_share_one_catalog(self):
        import runpy

        self.render()
        root = self.target / "policy"
        engine = runpy.run_path(str(root / "engine.py"))
        self.assertEqual(engine["WATCH"], {})
        seed = engine["SEEDS"]["c1"]
        second = dict(
            seed,
            id="c2",
            watch="2",
            host="198.51.100.2",
            dns="server2",
            gid=31102,
            usageGid=31122,
            title="Compute 2",
        )
        (root / "registered.json").write_text(json.dumps([seed, second]))
        engine = runpy.run_path(str(root / "engine.py"))
        self.assertEqual(engine["WATCH"], {"1": "c1", "2": "c2"})
        for node in ("c1", "c2"):
            self.assertIn(node, engine["BINDINGS"])
            self.assertIn("records-" + node, engine["BINDINGS"])
            self.assertIn("full_" + node, engine["PROTECTED"])
            self.assertEqual(len(engine["COMPUTE"][node]["fields"]), 4)
        for bad in [dict(seed, host="198.51.100.4"), dict(seed, id="m")]:
            with self.assertRaises(ValueError):
                engine["merge_catalog"]([seed], [bad])

    def test_component(self):
        p = self.data["portal"]
        p.update(
            enrollment_network="198.51.100.0/25",
            client_id="new-portal",
            session_hours=5,
            tunnel_port=3222,
        )
        self.assertEqual(list(self.data["nodes"]), ["c1"])
        self.data["nodes"]["c2"] = dict(
            self.data["nodes"]["c1"],
            dns="server2",
            title="Compute 2",
            gid=31102,
            usageGid=31122,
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
