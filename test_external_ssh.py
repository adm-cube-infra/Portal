import importlib.util
import os
from pathlib import Path
import subprocess
import sys
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch

POLICY = Path(__file__).parent / "policy"


def load(name):
    spec = importlib.util.spec_from_file_location(name, POLICY / (name + ".py"))
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


class ExternalSSH(unittest.TestCase):
    def setUp(self):
        self.engine = e = load("engine")
        e.BASE += [
            dict(id="c" + str(i), host=f"192.0.2.{i}", dns=f"server{i}", title=f"C{i}",
                 registered=True, watch=f"watch{i}", gid=32000 + i * 100)
            for i in (1, 2)
        ]
        vars(e).update(e.build_catalog([]))
        self.db = Mock()
        self.db.execute.return_value = [("c1", "active", True, None), ("c2", "active", True, None)]
        self.cfg = dict(
            defaults=e.DEFAULTS, force={}, approved={},
            users=dict(person=dict(roles=["admin"])),
            roles=dict(admin=dict(name="admin", rules=dict(iam_root=True), roles=[])),
            modes=dict(e.DEFAULT_MODES, c1="separate", c2="follow"),
            node_states=dict(c1=True, c2=True), node_public=dict(c1=True, c2=True),
        )
        self.user = dict(uuid="person", is_active=True, posix=True)
        env = patch.dict(os.environ, CUBE_EXTERNAL_DOMAIN="outside.example", CUBE_HOST_SUFFIX="-lab")
        env.start()
        self.addCleanup(env.stop)
        with tempfile.TemporaryDirectory() as tmp:
            Path(tmp, "nodes").write_text("{}")
            with patch.dict(os.environ, CREDENTIALS_DIRECTORY=tmp), patch.dict(
                sys.modules, engine=e, storage=Mock(), psycopg=Mock()
            ):
                self.personal = load("personal")
        for name, target in (("conf", Path), ("unit", subprocess)):
            mock = patch.object(target, "is_file" if name == "conf" else "run")
            setattr(self, name, mock.start())
            self.addCleanup(mock.stop)
        self.conf.return_value = True
        self.unit.return_value = SimpleNamespace(returncode=0, stdout=b"active\n")

    def view(self, node=None):
        rights = self.engine.evaluate(self.cfg, self.user)
        return self.personal.external_ssh(rights, db=self.db, node=node)

    def test_custom_ssh_domains(self):
        self.db.execute.return_value = [("c1", "active", True, "fast.outside.example")]
        self.engine.BY_ID["c1"]["internalDns"] = "gpu-a.inside.example"
        with patch.dict(os.environ, CUBE_INTERNAL_DOMAIN="inside.example"), patch.object(
                self.personal.socket, "gethostbyname", return_value="192.0.2.33"):
            self.assertEqual(self.personal.lan_address("c1")["name"], "gpu-a.inside.example")
        self.assertEqual(self.view("c1"), ({"c1":"fast.outside.example"}, {}))

    def test_inherited_root_and_published_nodes(self):
        self.assertEqual(self.view(), (dict(
            m="management-lab.outside.example",
            c1="server1-lab.outside.example",
            c2="server2-lab.outside.example",
        ), {}))
        self.db.execute.assert_called_once()
        self.unit.assert_called_once()
        self.assertEqual(self.view("c1"), ({"c1": "server1-lab.outside.example"}, {}))
        self.unit.assert_called_once()

    def test_withdrawn(self):
        self.conf.return_value = False
        self.cfg["node_public"] = dict(c1=False, c2=False)
        self.db.execute.return_value = [("c1", "active", False, None), ("c2", "active", False, None)]
        self.assertEqual(self.view(), ({}, dict.fromkeys(("m", "c1", "c2"), "该节点尚未开通外网 SSH")))
        self.unit.assert_not_called()

    def test_pending_stale_or_missing(self):
        self.db.execute.return_value = [("c1", "publish", True, None), ("c2", "active", False, None)]
        self.unit.return_value = SimpleNamespace(returncode=3, stdout=b"inactive\n")
        addresses, status = self.view()
        self.assertFalse(addresses)
        self.assertIn("尚未就绪", status["c1"])
        self.assertIn("尚未开通", status["c2"])
        self.assertIn("尚未开通", status["m"])
        self.unit.side_effect = subprocess.TimeoutExpired("systemctl", 1)
        self.db.execute.return_value = []
        self.assertEqual(self.view()[0], {})

    def test_policy_and_domain(self):
        self.cfg["force"] = dict(ssh_external_c2=False, ssh_c1=False)
        self.cfg["modes"]["m"] = "off"
        addresses, status = self.view()
        self.assertFalse(addresses)
        self.assertEqual(set(status), {"m", "c2"})
        self.cfg["force"].clear()
        del os.environ["CUBE_EXTERNAL_DOMAIN"]
        self.assertEqual(self.view()[0], {})
        self.assertIn("域名", self.view()[1]["c1"])

    def test_ordinary_user(self):
        self.cfg["users"]["person"] = dict(rules=dict(ssh_c1=True, ssh_c2=True))
        self.assertEqual(self.view(), ({"c2": "server2-lab.outside.example"}, {}))
        self.unit.assert_not_called()
        self.cfg["users"]["person"]["rules"]["ssh_external_c1"] = True
        self.assertEqual(set(self.view()[0]), {"c1", "c2"})
        self.cfg["node_public"]["c1"] = False
        self.db.execute.return_value = [("c2", "failed", True, None)]
        self.assertEqual(self.view(), ({}, {}))
        self.user["posix"] = False
        self.assertEqual(self.view(), ({}, {}))
