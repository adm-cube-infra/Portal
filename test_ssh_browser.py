"""Verify the portal's Cloudflare request without live credentials."""
import json
import os
import tempfile
import unittest
from pathlib import Path
from unittest.mock import Mock, patch
import runpy


class BrowserSSHTest(unittest.TestCase):
    def test_new_node_keeps_its_own_claim(self):
        host = "gpu-west.external.example.org"
        record = dict(id="c7", app=dict(dns="gpu-west", externalDns=host),
                      resources=dict(host=host, claim=True), wan=True)
        http = Mock()
        http.request.return_value.json.return_value = {
            "success": True, "result": {"id": "app-id"}
        }
        with tempfile.TemporaryDirectory() as folder, patch.dict(
            os.environ, CREDENTIALS_DIRECTORY=folder
        ), patch.dict("sys.modules", {"requests": http, "psycopg.types.json": Mock()}):
            (Path(folder) / "cloud").write_text(json.dumps(dict(
                zone="zone", account="account", token="sample", idp="cube"
            )))
            code = runpy.run_path(str(Path(__file__).parent / "policy/node_cloud.py"))
            self.assertFalse(code["reconcile"](Mock(), record))
        http.request.assert_called_once()
        req = http.request.call_args
        self.assertEqual(req.args[0], "POST")
        self.assertTrue(req.args[1].endswith("/access/apps"))
        app = req.kwargs["json"]
        self.assertEqual((app["domain"], app["type"]), (host, "ssh"))
        self.assertEqual(app["allowed_idps"], ["cube"])
        policy, = app["policies"]
        self.assertEqual(policy["decision"], "allow")
        self.assertEqual(policy["include"], [dict(oidc=dict(
            identity_provider_id="cube", claim_name="ssh_external_c7", claim_value="allow"
        ))])
        self.assertEqual(record["resources"]["app"], "app-id")
