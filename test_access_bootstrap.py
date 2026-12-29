"""Bootstrap before any published module, and preserve both kinds of grants on replay."""
from pathlib import Path
import runpy
import sys
from tempfile import TemporaryDirectory
from types import SimpleNamespace
import unittest
from unittest.mock import patch

import yaml


class AccessBootstrap(unittest.TestCase):
    def test_first_run_and_replay(self):
        with TemporaryDirectory() as tmp:
            lab = Path(tmp)
            script = lab / "cube-portal/bootstrap/access.py"
            script.parent.mkdir(parents=True)
            script.write_bytes(Path(__file__).with_name("bootstrap").joinpath("access.py").read_bytes())
            cfg = lab / "src/Portal/config.yaml"
            cfg.parent.mkdir(parents=True)
            key = lab / "secret"
            key.write_text("a" * 32)
            cfg.write_text(yaml.safe_dump({"cloudflare": dict(team="example", client_id="test",
                                                               client_secret_file=str(key))}))
            provider = dict.fromkeys(("authorization_flow", "invalidation_flow", "signing_key",
                                      "grant_types", "property_mappings", "sub_mode",
                                      "include_claims_in_id_token", "pk", "redirect_uris"), ())
            mappings = []
            identity = SimpleNamespace(
                apply=lambda *args: None, entry=lambda *args: args, sec=lambda name: "test",
                find=lambda *args: provider, rows=lambda path: mappings,
            )
            with patch.dict(sys.modules, identity=identity), patch.object(sys, "path", list(sys.path)):
                first = runpy.run_path(str(script))["expr"]
                for key in ("external_iam", "ssh_external_m", "cube_native_admin"):
                    self.assertIn(f'"{key}"', first)
                grants = first[:-1] + '"external_bmc1": "deny",\n"ssh_external_c1": "deny",\n}'
                mappings.append(dict(name="Cube Cloudflare lab grants", expression=grants, pk=1,
                                     scope_name="profile"))
                again = runpy.run_path(str(script))["expr"]
                for key in ("external_iam", "ssh_external_m", "external_bmc1", "ssh_external_c1"):
                    self.assertEqual(again.count(f'"{key}"'), 1)
