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

    def test_explicit_ip_transport(self):
        self.data["site"]["transport"] = "ip"
        self.data["web_trust"] = [
            dict(site="ai"+"a"*20, host="web.campus.example.net", port=22),
            dict(site="usage"+"b"*20, host="198.51.100.80", port=2200),
        ]
        self.render()
        import runpy
        engine = runpy.run_path(str(self.target / "policy/engine.py"))
        self.assertEqual(engine["compute_host"]({"dns":"cpu","host":"198.51.100.8"}),"198.51.100.8")
        mod = runpy.run_path(str(self.target / "policy/modules.py"))
        self.assertEqual(mod["MANAGEMENT_HOST"], "198.51.100.9")
        hosts = json.loads((self.target / "web-trust.json").read_text())
        self.assertEqual(hosts["usage"+"b"*20],["198.51.100.80",2200])
        self.assertEqual(hosts["ai"+"a"*20],["web.campus.example.net",22])

    def test_service_name(self):
        self.data["portal"]["ldap_reader"] = "CUBE_DIRECTORY_2"
        self.render()
        for f in ['bootstrap/portal.py', 'bindings/node.py', 'management/ssh/sssd.conf', 'policy/cert_checks.py']:
            self.assertIn("CUBE_DIRECTORY_2", (self.target / f).read_text())

    def test_reject_invalid_service_names(self):
        for name in ("CUBE_Lower", "CUBE@LDAP", "CUBE_", "CUBE_WEB_LOGOUT", "CUBE__X"):
            with self.subTest(name=name):
                self.data["portal"]["ldap_reader"] = name
                self.render(False)

    def test_management_without_compute(self):
        self.data["portal"].update(recovery_user="rescue", tunnel_port=3222, ldap_port=1636)
        self.render()
        root = self.target / "management"
        self.assertIn("recovery=rescue", (root / "ssh/activate").read_text())
        self.assertIn("ldaps://id.campus.example.net:1636", (root / "ssh/sssd.conf").read_text())
        self.assertIn("Port 3222", (root / "ssh/sshd.conf").read_text())
        self.assertIn("ListenAddress 127.0.0.1", (root / "ssh/sshd.conf").read_text())
        self.assertIn("lookup_family_order = ipv4_only", (root / "ssh/sssd.conf").read_text())
        self.assertIn('source_address=("0.0.0.0", 0)', (root / "ssh/connections.py").read_text())
        self.assertIn("0100007F:0C96", (root / "ssh/connections.py").read_text())
        self.assertIn("cube-sudo-m", (root / "sudo/install-full").read_text())
        self.assertIn("--local", (root / "agent/cube-local-proof.service").read_text())
        for name in ("install", "ssh/activate", "ssh/pam-password", "sudo/install-full", "local-account"):
            script = root / name
            subprocess.run(["bash", "-n", script], check=True)
            self.assertNotIn("cube-compute/", script.read_text())
            self.assertNotIn("pre-cache", script.read_text())
        self.assertIn("passwd rescue", (root / "install").read_text())
        self.assertTrue((self.target / "bootstrap/portal.py").is_file())

    def test_recovery_name_not_shell_input(self):
        self.data["portal"]["recovery_user"] = "user; exit"
        self.render(False)

    def test_invalid(self):
        self.render(False, "site: {}\n")
        self.render(False, "typo: true\n")
        self.data["site"]["host_suffix"] = "; bad"
        self.render(False)
        self.assertFalse(self.target.exists())

    def test_footer_text(self):
        self.data["footer_text"] = "项目 <A> & $LAB"
        self.render()
        html = (self.target / "policy/index.html").read_text()
        self.assertIn("项目 &lt;A&gt; &amp; $LAB", html)
        self.assertNotIn("项目 <A>", html)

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
        self.assertEqual([x["id"] for x in apps], ["m", "iam"])
        self.assertNotIn("nodes", self.data)

    def test_compute_without_usage(self):
        import runpy
        self.render()
        root = self.target / "policy"
        seed = dict(id="c1",host="198.51.100.1",watch="1",gid=32050,dns="server1",title="Compute 1",registered=True)
        second = dict(seed,id="c2",host="198.51.100.2",watch="2",gid=32100,dns="server2",title="Compute 2")
        (root / "registered.json").write_text(json.dumps([seed, second]))
        engine = runpy.run_path(str(root / "engine.py"))
        self.assertEqual(engine["WATCH"], {"1": "c1", "2": "c2"})
        self.assertEqual(engine["compute_hosts"](), [
            "server1.campus.example.net", "server2.campus.example.net"
        ])
        self.assertEqual(engine["NODES"]["c1"], "198.51.100.1")
        for node in ("c1", "c2"):
            self.assertIn(node, engine["BINDINGS"])
            self.assertNotIn("records-" + node, engine["BINDINGS"])
            self.assertIn("full_" + node, engine["PROTECTED"])
            self.assertEqual(len(engine["COMPUTE"][node]["fields"]), 4)
        for bad in [dict(seed, host="198.51.100.4"), dict(seed, id="m")]:
            with self.assertRaises(ValueError):
                engine["merge_catalog"]([seed], [bad])

    def test_compute_bridge_uses_registered_hostname(self):
        self.data["site"]["host_suffix"] = "-blue"
        self.data["portal"]["ssh_port"] = 222
        self.render()
        self.assertIn("const SSH_PORT = 222;", (self.target / "policy/app.js").read_text())
        root = self.target / "policy"
        seed = dict(id="c1", host="198.51.100.1", watch="1", gid=32050,
                    dns="c1", internalDns="accelerator-a.campus.example.net", title="Compute 1", instance="186a9aae-c450-4d51-a1e2-c991f785d78e", registered=True)
        (root / "registered.json").write_text(json.dumps([seed]))
        # Import the rendered catalog in isolation from other tests and intercept SSH.
        subprocess.run([sys.executable, "-B", "-c", """
import sys
from unittest.mock import patch
sys.path[:0] = ["policy", "bindings"]
import bridge
with patch.object(bridge, "run") as run:
    bridge.adapter({"app": "c1"})
    argv, payload = run.call_args.args
    assert argv[-4:] == ["-p", "222", "root@accelerator-a.campus.example.net", "cube-links"]
    assert "StrictHostKeyChecking=yes" in argv
    assert "UserKnownHostsFile=/etc/cube-links/known_hosts" in argv
    assert bridge.catalog.compute_hosts() == ["accelerator-a.campus.example.net"]
    bridge.catalog.COMPUTE["c1"]["retired"] = True
    assert bridge.catalog.compute_hosts() == []
"""], cwd=self.target, check=True)

    def test_component(self):
        p = self.data["portal"]
        p.update(
            enrollment_network="198.51.100.0/25",
            client_id="new-portal",
            session_hours=5,
            tunnel_port=3222,
        )
        self.render()
        policy = self.target / "policy"
        apps = json.loads((policy / "applications.json").read_text())
        self.assertEqual(len(apps),2)
        self.assertFalse((policy / "registered.json").exists())
        self.assertIn("127.0.0.1:3222", (policy / "node_cloud.py").read_text())
        self.assertIn('audience="new-portal"', (policy / "portal_oidc.py").read_text())
        self.assertIn("18000", (policy / "portal_oidc.py").read_text())
        subprocess.run([sys.executable, str(policy / "engine.py")], check=True)
