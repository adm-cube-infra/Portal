"""Simulate the three documented deployments and their live mount namespaces."""
import json
import os
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

from edge import site_keys as keys


class SiteKeys(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        for mock in (patch.object(keys, "ROOT", self.root / "etc"),
                     patch.object(keys, "PROC", self.root / "proc"),
                     patch.object(keys.subprocess, "run", side_effect=self.run_command)):
            mock.start()
            self.addCleanup(mock.stop)

    def deploy(self, kind):
        self.kind = kind
        site = self.site = kind + "0" * 20
        self.base = keys.ROOT / site
        self.app = self.root / kind
        self.unit = "cube-edge-" + site
        self.app.mkdir()
        self.base.mkdir(parents=True)
        self.restarts = 0
        self.broken = False
        self.old = self.data("12345")
        self.new = self.data("6789a")
        self.req = dict(site=site, instance="instance", nonce="nonce", op="key-probe",
                        expected=keys.digest(keys.credentials(self.old, site, "instance", kind)))
        self.install = dict(self.req, op="key-install", keys=self.new)
        (self.base / "app-path").write_text(str(self.app))
        (self.app / "site").write_text(site)
        (self.app / "access.json").write_text(json.dumps(self.old))
        for path in (self.app / "receiver.json", self.base / "config"):
            path.write_text(json.dumps(dict(self.old["receiver"], port=12000)))
        (self.app / "oidc").write_text("1" * 64)
        (self.app / "slo").write_text("4" * 64)
        if kind != "usage":
            (self.app / "instance_uuid").write_text("instance")
            (self.app / "instance_key").write_text("c" * 64)
            (self.app / "binding").write_text(site + " " + "2" * 64)
        if kind == "ai":
            (self.app / "config.yaml").write_text(json.dumps(dict(
                defaults=dict(oidc=dict(client_id=site, client_secret_file="/run/secrets/oidc")),
                environment=dict(CUBE_INSTANCE_UUID="instance"),
                secret_files=dict(CUBE_INSTANCE_KEY="/run/secrets/instance_key", CUBE_SLO_TOKEN="/run/secrets/slo"))))
        if kind == "usage":
            (self.app / "summary").write_text("5" * 64)
            (self.app / "bindings").write_text("2" * 64)
            for folder in ("cluster", "unified"):
                directory = self.root / folder / "secrets"
                directory.mkdir(parents=True)
                for name, char in (("oidc", "1"), ("iam-summary", "5"), ("iam-bindings", "2")):
                    (directory / name).write_text(char * 64)
            (self.root / "cluster/variables.env").write_text("CUBE_SLO_TOKEN='" + "4"*64 + "'\n")
        if kind == "overleaf":
            (self.app / "variables.env").write_text(
                "CUBE_INSTANCE_UUID=instance\nCUBE_INSTANCE_KEY=" + "c"*64 + "\n"
                "OVERLEAF_OIDC_CLIENT_SECRET=" + "1"*64 + "\nCUBE_TOKEN=" + "4"*64 +
                "\nOVERLEAF_SESSION_SECRET=" + "1"*64 + "\n")
            self.status = self.app / "status.inc"
            (self.base / "status-path").write_text(str(self.status))
            self.status.write_text(('    if ($http_authorization != "Bearer ' + "4"*64 +
                                    '") { return 401; }\n') * 2)
        self.load()

    def test_remote_writer_uses_stdin_and_strict_receipt(self):
        from uuid import uuid4
        self.deploy("usage")
        uid = str(uuid4())
        self.old["instance"] = self.old["receiver"]["instance"] = uid
        (self.app / "access.json").write_text(json.dumps(self.old))
        params = dict(collector="b"*64)
        request = dict(site=self.site,instance=uid,nonce="test",node="c1",node_uuid=str(uuid4()),
                       op="usage-node",action="writer-set",params=params)
        with patch.object(keys.subprocess, "run") as run:
            run.return_value = SimpleNamespace(stdout=b"true")
            self.assertEqual(keys.apply(request), dict(nonce="test",bound=True))
            self.assertNotIn(params["collector"], " ".join(run.call_args.args[0]))
            self.assertEqual(json.loads(run.call_args.kwargs["input"]), params)
            run.return_value = SimpleNamespace(stdout=b"false")
            with self.assertRaises(ValueError):
                keys.apply(request)
            with self.assertRaises(ValueError):
                keys.apply(dict(request, action="shell"))
            self.assertEqual(run.call_count, 2)

    def data(self, chars):
        oidc, binding, push, slo, summary = [x*64 for x in chars]
        return dict(instance="instance", client_id=self.site, client_secret=oidc,
                    binding_token=binding, summary_token=summary,
                    receiver=dict(instance="instance", site=self.site, push=push, clients={self.kind: slo},
                                  port=9444, bind="127.0.0.1"))

    def load(self):
        config = keys.PROC / "1/root/run/credentials" / (self.unit + ".service") / "config"
        config.parent.mkdir(parents=True, exist_ok=True)
        config.write_bytes((self.base / "config").read_bytes())
        project, _, _, services, _ = keys.deployment(self.app, self.base, self.kind)
        env = []
        if self.kind == "ai":
            env.append("CUBE_CONFIG=/etc/cube-ai.yaml")
        else:
            env.append(("CUBE_CLIENT=" if self.kind == "usage" else "OVERLEAF_OIDC_CLIENT_ID=") + self.site)
            env.extend(line.replace("'", "") for line in (project / "variables.env").read_text().splitlines())
        self.services = {}
        self.meta = {}
        for pid, (service, mounts) in enumerate(services.items(), start=2):
            ident = self.services[service] = str(pid)*64
            files = []
            for target, source in mounts.items():
                live = keys.PROC / str(pid) / "root" / target.lstrip("/")
                live.parent.mkdir(parents=True, exist_ok=True)
                live.unlink(missing_ok=True)
                os.link(source, live)
                files.append(dict(Type="bind", Source=str(source), Destination=target, RW=False))
            self.meta[ident] = dict(Config=dict(Env=env), Mounts=files,
                                    State=dict(Pid=pid, Running=not self.broken))

    def run_command(self, args, **kw):
        self.assertTrue(kw["capture_output"])
        self.assertNotIn("1"*64, " ".join(args))
        raw = b""
        if args[:2] == ("systemctl", "show"):
            raw = b"1"
        elif args[:3] == ("docker", "compose", "ps"):
            raw = self.services[args[-1]].encode()
        elif args[:2] == ("docker", "inspect"):
            raw = json.dumps([self.meta[args[-1]]]).encode()
        elif args[:3] == ("docker", "compose", "up"):
            self.restarts += 1
            self.load()
        return SimpleNamespace(stdout=raw)

    def test_all_deployments(self):
        for kind in ("ai", "usage", "overleaf"):
            with self.subTest(kind=kind):
                self.deploy(kind)
                self.assertEqual(keys.apply(self.req), "nonce")
                expected = keys.digest(keys.credentials(self.new, self.site, "instance", kind))
                for _ in range(2):
                    self.assertEqual(keys.apply(self.install), "nonce:" + expected)
                self.assertEqual(self.restarts, 1)
                self.assertEqual(json.loads((self.base / "config").read_bytes())["port"], 12000)
                self.assertEqual((self.app / "oidc").read_text(), "6"*64)
                if kind == "overleaf":
                    self.assertEqual(self.status.read_text().count("9"*64), 2)
                    self.assertIn("OVERLEAF_SESSION_SECRET=" + "1"*64, (self.app / "variables.env").read_text())
                with self.assertRaises(ValueError):
                    keys.apply(self.req)

    def test_probe_and_retry_check_live_inode(self):
        self.deploy("ai")
        path = self.app / "oidc"
        keys.replace(path, path.read_bytes())
        with self.assertRaises(ValueError):
            keys.apply(self.req)
        keys.apply(dict(self.install, keys=self.old))
        self.assertEqual(self.restarts, 1)
        self.assertEqual(keys.apply(self.req), "nonce")

    def test_retry_repairs_restored_copy(self):
        self.deploy("usage")
        keys.apply(self.install)
        path = self.root / "unified/secrets/iam-summary"
        keys.replace(path, b"5"*64)
        keys.apply(self.install)
        self.assertEqual(path.read_bytes(), b"a"*64)
        self.assertEqual(self.restarts, 2)

    def test_probe_rejects_wrong_environment_and_partial_config(self):
        self.deploy("overleaf")
        self.meta[self.services["sharelatex"]]["Config"]["Env"] = []
        with self.assertRaises(ValueError):
            keys.apply(self.req)
        self.load()
        self.status.write_text(self.status.read_text().replace("4"*64, "0"*64, 1))
        with self.assertRaises(ValueError):
            keys.apply(self.req)
        self.assertEqual(self.restarts, 0)

    def test_failed_live_verification_restores_files(self):
        self.deploy("ai")
        self.broken = True
        with self.assertRaises(ValueError):
            keys.apply(self.install)
        self.assertEqual(json.loads((self.app / "access.json").read_bytes()), self.old)
        self.assertEqual((self.app / "oidc").read_bytes(), b"1"*64)
        self.assertEqual(self.restarts, 2)

    def test_probe_rejects_stale_running_receiver_or_unsafe_mount(self):
        self.deploy("usage")
        config = keys.PROC / "1/root/run/credentials" / (self.unit + ".service") / "config"
        config.write_bytes(b"{}")
        with self.assertRaises(ValueError):
            keys.apply(self.req)
        self.load()
        self.meta[self.services["web"]]["Mounts"][0]["RW"] = True
        with self.assertRaises(ValueError):
            keys.apply(self.req)
        self.assertEqual(self.restarts, 0)

    def test_partial_write_preserves_unrelated_settings(self):
        self.deploy("overleaf")
        (self.app / "slo").write_text("9"*64)
        with self.assertRaises(ValueError):
            keys.apply(self.req)
        keys.apply(self.install)
        self.assertEqual((self.app / "oidc").read_text(), "6"*64)
        self.assertIn("OVERLEAF_SESSION_SECRET=" + "1"*64, (self.app / "variables.env").read_text())

    def test_wrong_instance_never_rotates(self):
        for kind in ("ai", "overleaf"):
            with self.subTest(kind=kind):
                self.deploy(kind)
                (self.app / "instance_uuid").write_text("wrong-instance")
                for req in (self.req, self.install):
                    with self.assertRaises(ValueError):
                        keys.apply(req)
                self.assertEqual(self.restarts, 0)
