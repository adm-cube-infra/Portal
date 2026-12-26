from pathlib import Path
import unittest, sys

sys.path.insert(0, str(Path(__file__).parent / "policy"))
import engine as e


class LeafTransfer(unittest.TestCase):
    def setUp(self):
        apps = [dict(kind="overleaf", id=n, instance="uuid-"+n, phase="active", title=n,
                     group="cube-"+n, adminGroup="cube-"+n+"-admins", gid=33000+i, externalMode="separate")
                for i, n in enumerate(["paper", "other"])]
        self.cfg = dict(modules=apps, revision=4, users={}, roles={}, approved={}, force={})
        e.load_instances(self.cfg)
        self.addCleanup(e.load_instances, {"modules": []})
        self.cfg.update(defaults=e.DEFAULTS, modes=e.DEFAULT_MODES)
        self.user = dict(uuid="u", is_active=True, provisioned=True)
        self.row = dict(id="123", state="free", localAdmin=True)

    def plan(self):
        return e.leaf_transfer(self.cfg, self.user, "paper", self.row, "bind")

    def test_migrate(self):
        self.cfg["users"]["u"] = dict(roles=[], rules={"paper_admin": False})
        new = e.transfer_policy(self.cfg, "u", "paper", "123", self.plan())
        self.assertEqual(new["revision"], 5)
        self.assertFalse(e.evaluate(self.cfg, self.user)["paper_admin"]["value"])
        self.assertTrue(e.evaluate(new, self.user)["paper_admin"]["value"])
        self.assertFalse(e.evaluate(new, self.user)["other_admin"]["value"])
        for action in ("freeze", "restore"):
            plan = e.leaf_transfer(new, self.user, "paper", dict(id="123", state="bound"), action)
            after = e.transfer_policy(new, "u", "paper", "123", plan)
            self.assertEqual(after["users"]["u"]["rules"], {"paper": True, "paper_admin": False})
        with self.assertRaises(ValueError):
            e.transfer_policy(self.cfg, "u", "other", "123", self.plan())

    def test_no_import(self):
        self.row["localAdmin"] = False
        self.assertIsNone(self.plan())
        self.row["localAdmin"] = True
        self.cfg["users"]["u"] = dict(roles=[], rules=dict(paper=True, paper_admin=True))
        self.assertIsNone(self.plan())

    def test_block(self):
        self.user["is_active"] = False
        with self.assertRaises(ValueError):
            self.plan()
        self.user["is_active"] = True
        self.cfg["force"]["paper_admin"] = False
        with self.assertRaises(ValueError):
            self.plan()

    def test_manual_regrant_is_independent(self):
        new = e.transfer_policy(self.cfg, "u", "paper", "123", self.plan())
        for value in [False, True]:
            new = e.apply(new, dict(type="users", id="u", roles=[],
                                    rules=dict(paper=True, paper_admin=value)), {"u": self.user})
        self.assertIsNone(e.leaf_transfer(new, self.user, "paper", dict(id="123", state="bound"), "restore"))

    def test_receipt_consumed_once(self):
        import operations
        from unittest.mock import patch
        with patch.object(operations.storage, "connect") as connect:
            db = connect.return_value.__enter__.return_value
            db.execute.return_value.fetchone.return_value = (4,)
            db.execute.return_value.rowcount = 0
            with self.assertRaisesRegex(RuntimeError, "stale binding receipt"):
                operations.publish(dict(revision=5), create_policy=True, binding="already consumed")
            self.assertFalse(any("INSERT" in c.args[0] for c in db.execute.call_args_list))
