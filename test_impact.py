from pathlib import Path
import unittest, sys, random

sys.path.insert(0, str(Path(__file__).parent / "policy"))
import engine as e, impact


class Impact(unittest.TestCase):
    def test_self(self):
        actor = dict(
            uuid="user",
            username="anyone",
            type="internal",
            is_active=True,
            is_superuser=True,
        )
        rng = random.Random(7328)
        for _ in range(3000):
            n = rng.randrange(1, 9)
            roles = {
                str(i): dict(name=str(i), roles=[str(i - 1)] if i else [], rules={})
                for i in range(n)
            }
            rules = {"iam_root": True}
            roles["0"]["rules"] = rules
            cfg = dict(
                users={"user": dict(roles=[str(n - 1)])},
                roles=roles,
                approved={},
                force={},
                defaults=e.DEFAULTS,
                modes=e.DEFAULT_MODES,
            )
            impact.protect(actor, True, cfg)
            if rng.getrandbits(1):
                cfg["force"][rng.choice(["iam", "iam_admin", "iam_root"])] = False
            else:
                rng.choice(list(roles.values()))["rules"] = {"iam_root": False}
            with self.assertRaises(ValueError):
                impact.protect(actor, True, cfg)
            impact.protect(dict(actor, uuid="other"), False, cfg)

    def test_snapshot(self):
        a = {
            k: dict(value=True)
            for k in [
                "ssh_c1",
                "ssh_external_c1",
                "sudo_c1",
                "full_c1",
                "jobs",
                "disconnect",
                "kill_root",
            ]
        }
        b = dict(a, ssh_external_c1=dict(value=False))
        row = dict(
            sessions=[dict(external=True), dict(external=False)],
            workload=[["external", 0, 5], ["internal", 0, 4], ["detached", 0, 3]],
        )
        self.assertEqual(
            impact.estimate(row, a, b, "c1"), dict(node="c1", sessions=1, tasks=5)
        )
        self.assertIsNone(impact.estimate(None, a, b, "c1")["tasks"])
        b["ssh_c1"] = dict(value=False)
        self.assertEqual(
            impact.estimate(row, a, b, "c1"), dict(node="c1", sessions=2, tasks=12)
        )
        self.assertNotEqual(impact.ticket("v1", b), impact.ticket("v2", b))
        self.assertNotEqual(impact.ticket("v1", a), impact.ticket("v1", b))
