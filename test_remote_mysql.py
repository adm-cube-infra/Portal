"""Exercise controller, receiver, certificate files and crash recovery with isolated MySQL commands."""
import datetime as dt
import hashlib
import hmac
import json
from pathlib import Path
import sys
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch
from uuid import uuid4

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa

from edge import mysql_tls as tls, site_keys

sys.path.insert(0, str(Path(__file__).resolve().parent / "policy"))
import certificates as cert
import remote_mysql as remote
import web_trust


def issue(label, issuer=None):
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    name = x509.Name([x509.NameAttribute(x509.NameOID.COMMON_NAME, label)])
    now = dt.datetime.now(dt.timezone.utc)
    c = (x509.CertificateBuilder().subject_name(name)
         .issuer_name(issuer[0].subject if issuer else name)
         .public_key(key.public_key()).serial_number(x509.random_serial_number())
         .not_valid_before(now - dt.timedelta(days=1)).not_valid_after(now + dt.timedelta(days=365))
         .add_extension(x509.BasicConstraints(ca=not issuer, path_length=None), True)
         .sign(issuer[1] if issuer else key, hashes.SHA256()))
    return c, key


def group():
    ca = issue("ca")
    items = (ca, issue("server", ca), issue("client", ca))
    pem = serialization.Encoding.PEM
    return {name: [c.public_bytes(pem).decode(),
                   key.private_bytes(pem, serialization.PrivateFormat.PKCS8,
                                     serialization.NoEncryption()).decode()]
            for name, (c, key) in zip(remote.ITEMS, items)}


class RemoteMySQL(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.old, cls.new = group(), group()

    def setUp(self):
        p = Path(self.enterContext(tempfile.TemporaryDirectory())).resolve()
        self.site = "usage" + "a"*20
        self.uid = str(uuid4())
        self.name = "mysql-server@" + self.site + "@" + self.uid
        self.app = dict(kind="usage", phase="active", instance=self.uid, id=self.site, title="台账二")
        self.base = p / "etc" / self.site
        self.project, self.db, self.secrets = p/"cluster", p/"mysql", p/"unified/secrets"
        app = p / "usage"
        for folder in [self.base, app, self.project, self.db, self.secrets]:
            folder.mkdir(parents=True)
        config = p/"web-trust.json"
        config.write_text(json.dumps({self.site:["w.example.org",22]}))
        self.enterContext(patch.object(web_trust, "CONFIG", config))
        self.enterContext(patch.object(web_trust, "admissions", return_value={}))
        self.enterContext(patch.object(site_keys, "ROOT", p/"etc"))
        self.enterContext(patch.dict(sys.modules, mysql_tls=tls, service_keys=SimpleNamespace(LABELS={}),
                                     pki=SimpleNamespace(unpack=Mock())))
        receiver = dict(instance=self.uid, site=self.site, push="c"*64, clients=dict(usage="d"*64))
        (self.base / "app-path").write_text(str(app))
        (self.base / "config").write_text(json.dumps(receiver))
        (app/"site").write_text(self.site)
        (app/"access.json").write_text(json.dumps(dict(client_id=self.site,instance=self.uid,
            client_secret="a"*64, binding_token="b"*64, summary_token="e"*64, receiver=receiver)))
        for item, pair in self.old.items():
            for name, value in zip(tls.FILES[item], pair):
                (self.db/name).write_text(value)
        (self.project/".env").write_text(f"CUBE_INSTANCE_UUID='{self.uid}'\nADM_DB_DATA='{self.db}'\n"
                                         f"ADM_ETC='{self.secrets.parent}'\n")
        (self.secrets/"instance-key").write_text("a"*64)
        (self.secrets/"report").write_text("b"*64)
        self.proof = hmac.new(bytes.fromhex("a"*64), self.uid.encode(), hashlib.sha256).hexdigest()
        self.enterContext(patch.object(Path, "samefile", return_value=True))
        self.enterContext(patch.object(tls, "command", side_effect=self.docker))
        self.enterContext(patch.object(web_trust, "site_call", side_effect=self.command))
        self.receipts = self.enterContext(patch.object(web_trust, "receipt"))
        self.enterContext(patch.object(remote.storage, "scalar", side_effect=self.scalar))
        self.worker = SimpleNamespace(JOURNAL=p/"journal", write=tls.atomic, phase=Mock(),
                                      prepare=lambda item:self.new, cert_checks=SimpleNamespace(web=Mock()))
        self.journal = self.base/"mysql-rollback.json"
        self.fp = cert.describe("mysql-server", self.old["mysql-server"][0])["fp"]
        self.actions = []
        self.reloads = self.verified = 0
        self.failure = None
        self.bad_tls = False

    def scalar(self, query, *args):
        if "active_policy" in query:
            return json.dumps(dict(modules=[self.app]))
        if "EXISTS" in query:
            return False
        if "INSERT INTO cert_events" in query:
            return 3
        raise AssertionError(query)

    def docker(self, *args, cwd=None, data=None):
        if args[1]=="compose":
            self.assertEqual(cwd, self.project)
            return "a"*64
        if args[1]=="inspect":
            return json.dumps([dict(State=dict(Pid=11,Running=True),
                                    Mounts=[dict(Destination="/var/lib/mysql", RW=True)])])
        if args[-1]==tls.ROOT_SQL:
            if data.startswith("ALTER INSTANCE"):
                self.reloads += 1
                return ""
            self.assertIn("accounting.cube_instance", data)
            return self.uid+"\t"+self.proof
        self.assertIn("--ssl-mode=VERIFY_CA", args[-1])
        self.assertIn("SELECT COUNT(*) FROM accounting.cluster_node", args[-1])
        self.assertEqual(data, "b"*64+"\n")
        self.verified += 1
        if self.bad_tls:
            self.bad_tls = False
            return "0\nSsl_cipher\t\nSsl_server_not_after\tinvalid\n"
        c = x509.load_pem_x509_certificate((self.db/"server-cert.pem").read_bytes())
        return "0\nSsl_cipher\tTLS_AES_256_GCM_SHA384\nSsl_server_not_after\t"+c.not_valid_after_utc.strftime("%b %e %H:%M:%S %Y GMT")

    def command(self, app, req, **kwargs):
        action = req["action"]
        self.actions.append(action)
        result = site_keys.apply(req)
        if self.failure == action:
            self.failure = None
            raise TimeoutError
        if action!="key":
            self.assertNotIn("PRIVATE KEY", json.dumps(result))
        return result

    def rotate(self, phase="queued"):
        remote.rotate(self.worker, 3, self.name, phase, self.fp)

    def test_inventory_and_explicit_reads_only(self):
        rows = remote.inventory()
        self.assertEqual(len(rows), 3)
        self.assertEqual(rows[1]["id"], self.name)
        self.assertEqual(rows[1]["fp"], self.fp)
        for op in ("view", "download"):
            for index, part in enumerate(("cert", "key")):
                result = cert.handle("admin", dict(op=op,id=self.name,fp=self.fp,part=part))
                self.assertEqual(result["pem"], self.old["mysql-server"][index])
        self.assertEqual(self.actions.count("key"), 2)
        self.assertIn("error", cert.handle("admin", dict(op="rotate",id=self.name,fp="old")))
        with self.assertRaises(PermissionError):
            remote.target(self.name.replace(self.uid,str(uuid4())))
        self.app["phase"]="removed"
        self.assertEqual(remote.inventory(), [])

    def test_swapped_database_or_mount(self):
        with patch.object(Path, "samefile", return_value=False):
            self.assertTrue(all(row.get("error") for row in remote.inventory()))
        self.proof = "f"*64
        self.rotate()
        self.worker.phase.assert_called_with(3,"failed")
        self.assertEqual(self.reloads,0)
        self.assertEqual(tls.read(self.db),self.old)

    def test_preflight_rejects_mismatched_original_key_before_journal(self):
        (self.db / "client-key.pem").write_text(self.new["mysql-client"][1])
        self.rotate()
        self.worker.phase.assert_called_with(3, "failed")
        self.assertFalse(self.worker.JOURNAL.exists() or self.journal.exists())
        self.assertEqual(self.reloads, 0)
        self.assertNotIn("switch", self.actions)

    def test_group_switch(self):
        self.rotate()
        self.worker.phase.assert_called_with(3,"done")
        self.assertEqual(tls.read(self.db),self.new)
        self.assertEqual((self.reloads,self.verified), (1,2))
        self.assertFalse(self.journal.exists() or self.worker.JOURNAL.exists())
        self.assertGreaterEqual(self.receipts.call_count,6)
        self.assertEqual((self.db/"server-key.pem").stat().st_mode & 0o777,0o600)

    def test_failed_tls_restores_and_rechecks(self):
        self.bad_tls = True
        self.rotate()
        self.worker.phase.assert_called_with(3,"rolled_back")
        self.assertEqual(tls.read(self.db),self.old)
        self.assertEqual((self.reloads,self.verified), (2,2))

    def test_lost_switch_response_and_interrupted_restore(self):
        self.failure = "switch"
        self.rotate()
        self.worker.phase.assert_called_with(3,"rolled_back")
        self.assertEqual(tls.read(self.db),self.old)
        self.assertFalse(self.journal.exists() or self.worker.JOURNAL.exists())

    def test_crash_during_partial_write_and_recovery(self):
        atomic = tls.atomic
        def crash(path, value, mode):
            if path.name=="server-key.pem":
                raise KeyboardInterrupt
            atomic(path,value,mode)
        with patch.object(tls,"atomic",side_effect=crash), self.assertRaises(KeyboardInterrupt):
            self.rotate()
        self.assertTrue(self.journal.exists())
        self.assertEqual(self.journal.stat().st_mode & 0o777,0o600)
        self.assertNotIn("PRIVATE KEY",self.worker.JOURNAL.read_text())
        self.rotate("distributing")
        self.worker.phase.assert_called_with(3,"rolled_back")
        self.assertEqual(tls.read(self.db),self.old)

    def test_lost_commit_receipt_resumes_without_second_switch(self):
        self.failure="commit"
        self.rotate()
        self.worker.phase.assert_called_with(3,"blocked")
        self.assertTrue(self.worker.JOURNAL.exists())
        self.assertFalse(self.journal.exists())
        self.rotate("blocked")
        self.worker.phase.assert_called_with(3,"done")
        self.assertEqual(tls.read(self.db),self.new)
        self.assertEqual(self.actions.count("switch"),1)

    def test_unverified_reply_and_site_config_are_rejected(self):
        with patch.object(web_trust, "site_call", return_value={"nonce":"stale"}):
            with self.assertRaisesRegex(ValueError,"receipt"):
                remote.public(self.app)
        cfg = self.base / "config"
        cfg.write_text(json.dumps(dict(instance=str(uuid4()), site=self.site)))
        with self.assertRaises(ValueError):
            remote.public(self.app)
        self.assertEqual(self.reloads,0)

    def test_rollback_reply_loss_after_web_failure(self):
        self.failure = "restore"
        self.worker.cert_checks.web.side_effect = TimeoutError
        self.rotate()
        self.worker.phase.assert_called_with(3,"blocked")
        self.assertEqual(tls.read(self.db),self.old)
        self.assertTrue(self.worker.JOURNAL.exists())
        self.rotate("blocked")
        self.worker.phase.assert_called_with(3,"rolled_back")
        self.assertEqual(self.actions.count("switch"),1)
        self.assertEqual(self.actions.count("restore"),2)

    def test_enqueue_uses_public_metadata_only(self):
        with patch.object(cert.subprocess, "run") as systemctl:
            result = cert.handle("admin",dict(op="rotate", id=self.name, fp=self.fp))
            self.assertEqual(result,dict(id=3))
            systemctl.assert_called_once_with(["systemctl","start","--no-block","cube-cert.service"],check=True)
        self.assertEqual(self.actions,["list"])

    def test_mail_deduplication_is_per_instance(self):
        import mailbox_verify as mail
        import os

        row = remote.inventory()[0]
        other = str(uuid4())
        second = dict(row, instance=other, id=row["id"].replace(self.uid, other))
        end = dt.datetime.fromisoformat(row["end"])
        sent = set()

        def claim(query, args):
            if "INSERT INTO" in query and args not in sent:
                sent.add(args)
                return 1

        with patch.object(cert, "recipients", return_value=[("user", "test@example.org")]), \
                patch.object(cert.storage, "scalar", side_effect=claim), \
                patch.object(mail, "secret", return_value='{"sender":"n@example.org"}'), \
                patch.object(mail, "deliver") as delivery, \
                patch.dict(os.environ,CUBE_INTERNAL_DOMAIN="example.org",CUBE_HOST_SUFFIX=""):
            for day in (181,180,90,30,7,1,0,-1):
                for _ in range(2):
                    cert.notices([row,second],end-dt.timedelta(days=day))
            self.assertEqual(delivery.call_count,12)
            self.assertIn(self.uid,delivery.call_args_list[0].args[1].get_content())
            self.assertIn(other,delivery.call_args_list[1].args[1].get_content())
