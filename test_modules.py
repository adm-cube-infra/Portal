from pathlib import Path
import unittest, sys, json, importlib.util, random

sys.path.insert(0, str(Path(__file__).parent / "policy"))
import engine as e, modules
from unittest.mock import patch


class Instances(unittest.TestCase):
    def setUp(self):
        self.base = e.BASE
        e.BASE = [a for a in self.base if a["id"] in ("m", "iam")]
        e._loaded = None
        e.load_instances({})
        self.cfg = dict(
            revision=0,
            defaults=e.DEFAULTS,
            modes=e.DEFAULT_MODES,
            force={},
            approved={},
            users={},
            roles={},
        )
        self.person = dict(uuid="test", is_active=True, posix=True, provisioned=True)

    def tearDown(self):
        e.BASE = self.base
        e._loaded = None
        e.load_instances({})

    def change(self, op, **args):
        ip = args.pop("ip", "192.0.2.50")
        with patch.object(modules.socket, "getaddrinfo", return_value=[(None, None, None, None, (ip, 0))]):
            self.cfg, row = modules.plan(
                self.cfg, dict(op=op, revision=self.cfg["revision"], **args), e
            )
        e.load_instances(self.cfg)
        return row

    def new(self, kind, name):
        if kind == "bmc":
            return self.change("register", title=name, origin=f"https://b{len(self.cfg.get('modules', []))}.example.edu", ip=f"192.0.2.{len(self.cfg.get('modules', [])) + 1}", kind=kind)
        origin = "https://" + name + ".example.edu"
        return self.change(
            "register", title=name, origin=origin, kind=kind, redirect=origin + "/login"
        )

    def test_domain_only_web_origins(self):
        for kind in modules.TYPES:
            with self.subTest(kind=kind), self.assertRaises(ValueError):
                modules.descriptor(dict(kind=kind,title="Example",origin="https://192.0.2.4",
                                        redirect="https://192.0.2.4/auth"), {})
        app = modules.descriptor(dict(kind="ai", title="Lab", origin="ai.example.com:9443",
                                     publicOrigin="ai.public.example.com"), {})
        self.assertEqual(app["origin"], "https://ai.example.com:9443")
        self.assertEqual(app["publicOrigin"], "https://ai.public.example.com")

    def test_bmc_resolves_and_never_trusts_ip_input(self):
        args = dict(kind="bmc",origin="bmc.example.edu",ip="192.0.2.5")
        with patch.object(modules.socket, "getaddrinfo",return_value=[(0,0,0,0,("192.0.2.6",0))]):
            self.assertEqual(modules.descriptor(args, {})["radiusIp"], "192.0.2.6")
            with self.assertRaises(ValueError):
                modules.descriptor(dict(args,resolvedIp="192.0.2.5"), {})

    def test_bmc_domain_change(self):
        internal = "https://inside.example.edu"
        external = "https://outside.example.org"
        for bad in (None, "https://192.0.2.50", "https://127.1", "https://0x7f.1", "https://[::1]", "http://host.example.edu"):
            with self.subTest(bad=bad), self.assertRaises(ValueError):
                self.change("register", kind="bmc", ip="192.0.2.50", origin=bad)
        with self.assertRaises(ValueError):
            self.change("register", kind="bmc", ip="192.0.2.50", origin=internal, publicOrigin="https://192.0.2.51")
        old = self.change("register", kind="bmc", ip="192.0.2.50", origin=internal, publicOrigin=external)
        with self.assertRaises(ValueError):
            self.change("bmcOrigin", instance=old["instance"], origin=external)
        url = "https://new.example.edu:8443"
        new = self.change("bmcOrigin", instance=old["instance"], origin=url + "/")
        self.assertEqual(new, dict(old, origin=url, links={"打开应用": url}))

    def test_bmc_operator_and_admin(self):
        a = self.change("register", kind="bmc", ip="192.0.2.50", origin="https://bmc.example.edu")
        key = a["id"]
        self.assertEqual(a["origin"], "https://bmc.example.edu")
        self.assertEqual(e.BY_ID[key]["fields"][key], "操作员")
        self.assertEqual(e.BY_ID[key]["fields"][key+"_admin"], "管理员")
        self.assertIn(key+"_admin", e.PROTECTED)
        self.assertNotIn(a["adminGroup"], e.LOCAL_GROUPS)
        self.assertIn(key, e.PROTECTED)
        self.assertNotIn(a["group"], e.LOCAL_GROUPS)
        self.assertNotIn("callback", a)
        with self.assertRaises(PermissionError):
            e.check_delegation(self.cfg,dict(type="users",id="test",rules={key:True},roles=[]),"operator",{"test":{}})
        self.cfg["roles"]["lab"] = dict(name="Lab", rules={key:True},roles=[])
        self.cfg["users"]["test"] = dict(roles=["lab"],rules={})
        self.assertFalse(e.evaluate(self.cfg,self.person)[key]["value"])
        self.change("enable",instance=a["instance"])
        self.assertTrue(e.evaluate(self.cfg,self.person)[key]["value"])
        self.assertFalse(e.evaluate(self.cfg,dict(self.person,is_active=False))[key]["value"])
        self.cfg["users"]["test"]["rules"][key]=False
        self.assertFalse(e.evaluate(self.cfg,self.person)[key]["value"])

    def test_bmc_inheritance_and_isolation(self):
        from itertools import product
        a, b = [self.change("register", kind="bmc", ip=f"192.0.2.{i}", origin=f"https://bmc{i}.example.edu",
                            publicOrigin=f"https://bmc{i}.example.org") for i in (1, 2)]
        for app in a, b:
            self.change("enable", instance=app["instance"])
        op, admin, wan = a["id"], a["id"]+"_admin", "external_"+a["id"]
        self.cfg["roles"]["inherited"] = dict(name="parent", rules={}, roles=[])
        self.cfg["roles"]["child"] = dict(name="child", rules={b["id"]: True}, roles=["inherited"])
        self.cfg["users"]["test"] = dict(roles=["child"], rules={})
        for values in product((None, False, True), repeat=6):
            for offset, entry in [(0, self.cfg["roles"]["inherited"]), (3, self.cfg["users"]["test"])]:
                entry["rules"] = {k:v for k,v in zip((op,admin,wan),values[offset:]) if v is not None}
            base, high, public = [values[i] if values[i+3] is None else values[i+3] for i in range(3)]
            access = base is True or (base is None and high is True)
            groups = e.memberships(e.evaluate(self.cfg,self.person))
            self.assertEqual(a["group"] in groups, access)
            self.assertEqual(a["adminGroup"] in groups, access and bool(high))
            self.assertEqual(a["externalGroup"] in groups, access and bool(public))
            self.assertIn(b["group"], groups)
            self.assertNotIn(b["adminGroup"], groups)
            self.assertNotIn(b["externalGroup"], groups)
        self.change("disable", instance=a["instance"])
        self.assertTrue({a["group"],a["adminGroup"],a["externalGroup"]}.isdisjoint(
            e.memberships(e.evaluate(self.cfg,self.person))))

    def test_radius_client_addresses(self):
        for ip in ["", None, 1, "192.0.2.1/32","host","https://192.0.2.1","127.0.0.1",
                   "224.1.1.1","0.0.0.0","::1","169.254.1.1","192.0.2.256","10.0.0.01"]:
            with self.subTest(ip=ip),self.assertRaises(ValueError):
                self.change("register",kind="bmc",origin="https://one.example.edu",ip=ip)
        self.change("register",kind="bmc",origin="https://one.example.edu",ip="192.0.2.1")
        with self.assertRaises(ValueError):
            self.change("register",kind="bmc",origin="https://two.example.edu",ip="192.0.2.1",title="another")

    def test_bmc_external_per_device(self):
        devices = []
        for i in (1, 2):
            app = self.change("register", kind="bmc", ip=f"192.0.2.{i}", origin=f"https://bmc{i}.example.edu",
                              publicOrigin=f"https://bmc{i}.example.org")
            self.change("enable", instance=app["instance"])
            devices.append(app)
        for bits in range(16):
            with self.subTest(bits=bits):
                rules = {}
                for i, app in enumerate(devices):
                    rules[app["id"]] = bool(bits & (1 << (2 * i)))
                    rules["external_" + app["id"]] = bool(bits & (2 << (2 * i)))
                self.cfg["roles"]["devices"] = dict(name="Devices", rules=rules, roles=[])
                self.cfg["users"]["test"] = dict(roles=["devices"], rules={})
                for active in (True, False):
                    groups = e.memberships(e.evaluate(self.cfg, dict(self.person, is_active=active)))
                    for app in devices:
                        admin = active and rules[app["id"]]
                        self.assertEqual(app["group"] in groups, admin)
                        self.assertEqual(app["externalGroup"] in groups,
                                         admin and rules["external_" + app["id"]])
        self.cfg["users"]["test"]["rules"]["external_" + devices[0]["id"]] = False
        groups = e.memberships(e.evaluate(self.cfg, self.person))
        self.assertIn(devices[0]["group"], groups)
        self.assertNotIn(devices[0]["externalGroup"], groups)
        self.assertIn(devices[1]["externalGroup"], groups)

    def test_bmc_superusers_inherit_new_devices(self):
        from unittest.mock import patch

        self.cfg["roles"]["root"] = dict(name="Root", rules={"iam_root": True}, roles=[])
        self.cfg["users"]["test"] = dict(roles=["root"], rules={})
        owner = dict(self.person, uuid="bootstrap", owner=True)
        with patch.object(e, "OWNER", owner["uuid"]):
            expected = set()
            for i in (1, 2):
                app = self.change("register", kind="bmc", ip=f"192.0.2.{i}", origin=f"https://bmc{i}.example.edu",
                                  publicOrigin=f"https://bmc{i}.example.org")
                self.change("enable", instance=app["instance"])
                expected.update((app["group"], app["adminGroup"], app["externalGroup"]))
                for user in (owner, self.person):
                    self.assertTrue(expected <= e.memberships(e.evaluate(self.cfg, user)))
                    disabled = dict(user, is_active=False)
                    self.assertTrue(expected.isdisjoint(e.memberships(e.evaluate(self.cfg, disabled))))
            self.cfg["users"]["test"]["roles"] = []
            self.assertTrue(expected.isdisjoint(e.memberships(e.evaluate(self.cfg, self.person))))
            self.assertTrue(expected <= e.memberships(e.evaluate(self.cfg, owner)))

    def test_radius_secrets(self):
        import os
        from tempfile import TemporaryDirectory
        from unittest.mock import patch
        with TemporaryDirectory() as d, patch.dict(os.environ,CREDENTIALS_DIRECTORY=d), patch.object(
            modules,"RADIUS_SITE",Path(d)/"site"
        ):
            (Path(d)/"modules").write_bytes(os.urandom(32).hex().encode())
            a = self.change("register",kind="bmc",origin="https://two.example.edu",ip="192.0.2.2",publicOrigin="https://bmc.example.org")
            self.assertEqual(a["externalMode"],"separate")
            with self.assertRaises(ValueError):
                modules.credentials(a)
            (Path(d)/"site").write_text('{"server":"198.51.100.1","port":1812}')
            c = modules.credentials(a)
            self.assertRegex(c["secret"],"^[A-Z2-7]{24}$")
            self.assertEqual((c["operator"], c["administrator"]), ("H=3","H=4"))
            self.assertEqual(c["access_claim"],"external_"+a["id"])
            self.assertNotIn(c["secret"],json.dumps(self.cfg))
            changed=self.change("rename",instance=a["instance"],title="new")
            self.assertEqual(modules.credentials(changed),c)
            self.change("remove",instance=a["instance"])
            b=self.change("register",kind="bmc",origin="https://two.example.edu",ip="192.0.2.2")
            self.assertEqual(b["externalMode"],"off")
            self.assertNotEqual(c["secret"],modules.credentials(b)["secret"])

    def test_instance_changes(self):
        import os,tempfile
        from unittest.mock import patch
        with tempfile.TemporaryDirectory() as d,patch.dict(os.environ,CREDENTIALS_DIRECTORY=d):
            (Path(d)/"modules").write_text("1"*64)
            for kind in modules.TYPES:
                a=self.new(kind,kind)
                args=dict(instance=a["instance"])
                self.change("enable",**args)
                with self.assertRaises(ValueError):
                    self.change("rekey",**args)
                self.change("maintain",**args)
                with self.assertRaises(ValueError):
                    self.change("relocate",**args)
                c=self.change("rekey",**args)
                self.assertNotEqual(modules.secret(c,"oidc"),modules.secret(a,"oidc"))
                self.assertEqual(c["instance"],a["instance"])
                self.assertEqual(c["group"],a["group"])

    def test_usage_summary_credentials(self):
        import os
        from tempfile import TemporaryDirectory
        from unittest.mock import patch

        with TemporaryDirectory() as d, patch.dict(os.environ, CREDENTIALS_DIRECTORY=d):
            (Path(d) / "modules").write_text(os.urandom(32).hex())
            first = self.new("usage", "research")
            second = self.new("usage", "teaching")
            token = modules.credentials(first)["summary_token"]
            self.assertEqual(token, modules.secret(first, "summary"))
            key = modules.credentials(first)["binding_token"]
            self.assertNotEqual(key, token)
            self.assertNotEqual(key, modules.credentials(second)["binding_token"])
            self.assertNotEqual(token, modules.credentials(second)["summary_token"])
            self.assertNotEqual(token, modules.credentials(first)["client_secret"])
            self.assertNotIn("summary_token", modules.credentials(self.new("ai", "ai")))

    def test_usage_bindings_are_instance_and_source_specific(self):
        for i in (1, 2):
            e.BASE.append(dict(id=f"c{i}", host=f"198.51.100.{i}", watch=str(i),
                               gid=32000+i*50, dns=f"server{i}", title=f"Compute {i}"))
        apps = []
        for name, sources in [("one", ["c1"]), ("two", ["c1", "c2"])]:
            a = self.new("usage", name)
            a["sources"] = sources
            apps.append(a)
        self.assertFalse(e.build_catalog(apps)["USAGE_BINDINGS"])
        for app in apps:
            app["phase"] = "active"
        first, second = (app["id"] for app in apps)
        self.assertEqual(e.build_catalog(apps)["USAGE_BINDINGS"], {
            first: (first, None), second: (second, None),
            f"records-{first}-c1": (first, "c1"),
            f"records-{second}-c1": (second, "c1"),
            f"records-{second}-c2": (second, "c2"),
        })
        apps[0]["phase"] = "disabled"
        self.assertTrue(all(k == second for k, _ in e.build_catalog(apps)["USAGE_BINDINGS"].values()))

    def test_zero(self):
        self.assertFalse(e.COMPUTE or e.WEB or e.CALLBACKS)
        e.memberships(e.display_rights(e.evaluate(self.cfg, self.person)))

    def test_lifecycle(self):
        for k in modules.TYPES:
            a = self.new(k, k)
            self.cfg["users"]["test"] = dict(rules={a["id"]: True})
            for op, expected in (
                ("enable", True),
                ("maintain", False),
                ("enable", True),
                ("disable", False),
                ("remove", False),
            ):
                self.change(op, instance=a["instance"])
                self.assertIs(
                    e.evaluate(self.cfg, self.person)[a["id"]]["value"], expected
                )
            b = self.new(k, k)
            self.assertNotEqual(a["id"], b["id"])
            self.change("enable", instance=b["instance"])
            self.assertFalse(e.evaluate(self.cfg, self.person)[b["id"]]["value"])

    def test_deny(self):
        for bad in (
            "http://localhost",
            "https://a:pw@b",
            "https://bad/?query",
            "https://a/path",
            "https://bad#",
            "javascript:1",
        ):
            with self.assertRaises(ValueError):
                self.change("register", kind="ai", title="a", origin=bad)
        with self.assertRaises(ValueError):
            modules.plan(self.cfg, dict(revision=-1), e)

    def test_matrix(self):
        rng = random.Random(87)
        kinds = list(modules.TYPES) * 3
        rng.shuffle(kinds)
        apps = [self.new(k, "service" + str(i)) for i, k in enumerate(kinds)]
        for a in apps:
            self.change("enable", instance=a["instance"])
        for i in range(1000):
            rules = {a["id"]: rng.choice([False, True]) for a in apps}
            self.cfg["users"]["test"] = dict(rules=rules)
            result = e.evaluate(self.cfg, self.person)
            self.assertEqual({k: result[k]["value"] for k in rules}, rules)
            self.assertFalse(any(result[k]["value"] for k in e.EXTERNAL.values()))

    def test_separate_snapshot(self):
        spec = importlib.util.spec_from_file_location(
            "edge", Path(__file__).parent / "edge/replica.py"
        )
        edge = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(edge)
        a = self.new("ai", "one")
        b = self.new("ai", "two")
        a = self.change("enable", instance=a["instance"])
        results = {a["id"]: True, b["id"] + "_root": True, "iam": True}
        snap = edge.instance_snapshot(
            a,
            dict(web={"u": results}, revision=2, run=23),
            {"s": ["u", 9], "other": ["v", 9]},
        )
        self.assertEqual(snap["instance"], a["instance"])
        self.assertEqual(set(snap["sessions"]), {"s"})
        self.assertFalse(snap["web"]["u"]["ai_root"])
        self.assertNotIn(b["id"], json.dumps(snap))

    def test_public_instance(self):
        a = self.change(
            "register",
            title="Alpha",
            kind="ai",
            origin="https://a.example.edu",
            publicOrigin="https://a.out.example.edu",
        )
        self.assertEqual(a["publicCallback"], "https://a.out.example.edu/oauth/oidc")
        self.assertNotIn(a["externalGroup"], e.LOCAL_GROUPS)
        self.change("enable", instance=a["instance"])
        self.cfg["users"]["test"] = dict(rules={a["id"]: True})
        self.assertIn(
            a["externalGroup"], e.memberships(e.evaluate(self.cfg, self.person))
        )
        with self.assertRaises(ValueError):
            self.new("usage", "a.out")

    def test_usage_scope(self):
        e.BASE = e.BASE + [
            dict(
                id="c1",
                host="192.0.2.10",
                watch="1",
                gid=32050,
                dns="foo",
                title="Node",
                registered=True,
            )
        ]
        e._loaded = None
        e.load_instances(self.cfg)
        a = self.change(
            "register",
            kind="usage",
            title="Report",
            origin="https://report.example.edu",
            sources=["c1"],
        )
        self.assertEqual(e.USAGE_SCOPES[a["id"]]["c1"], a["id"] + "_admin_c1")

    def test_instance_links(self):
        for kind in ("ai", "overleaf"):
            for index in range(2):
                app = self.new(kind, kind+str(index))
                self.assertNotIn(app["id"], e.BINDINGS)
                self.change("enable", instance=app["instance"])
                self.assertIn(app["id"], e.BINDINGS)
                self.change("disable", instance=app["instance"])
                self.assertNotIn(app["id"], e.BINDINGS)

    def test_scope_and_future_nodes(self):
        from unittest.mock import patch
        import rollout

        a = self.new("usage", "early")
        self.change("scope", instance=a["instance"], allSources=True)
        self.change("enable", instance=a["instance"])
        b = self.new("usage", "other")
        e.BASE = e.BASE + [dict(id="c1", host="192.0.2.11", watch="1", gid=32050,
                                dns="one", title="One", registered=True)]
        e._loaded = None
        e.load_instances(self.cfg)
        self.assertFalse(e.USAGE_SCOPES[b["id"]])
        self.assertIn(f"records-{a['id']}-c1", e.BINDINGS)
        key = e.USAGE_SCOPES[a["id"]]["c1"]
        self.cfg["defaults"][key] = True
        self.cfg["force"][key] = False
        self.cfg["roles"]["lab"] = dict(name="Lab", rules={key: True}, roles=[])
        self.cfg["users"]["test"] = dict(rules={key: False, "ssh_c1": True}, roles=["lab"])
        args = dict(op="scope", instance=a["instance"], sources=[], revision=self.cfg["revision"])
        with patch("toolkit.admin", return_value=None), patch.object(rollout, "watermark", return_value=args["revision"]), patch.object(
            modules, "secret", return_value="x"*64
        ):
            preview = modules.manage(dict(args, preview=True), self.cfg, "alice", None)
            self.assertEqual(preview["impact"]["roles"], ["Lab"])
            self.assertTrue(self.cfg["defaults"][key])
            for invalid in ({}, {"ticket":"wrong"}, {"revision":0}, {"sources":["m"]}):
                with self.assertRaises(ValueError):
                    modules.manage({**args, **invalid}, self.cfg, "alice", None)
            with self.assertRaises(ValueError):
                modules.manage(dict(args, ticket=preview["ticket"]), self.cfg, "bob", None)
            saved = []
            modules.manage(dict(args, ticket=preview["ticket"]), self.cfg, "alice",
                           lambda new, actor: saved.append(new))
        self.cfg = saved[0]
        e.load_instances(self.cfg)
        self.assertNotIn(key, e.KEYS)
        self.assertNotIn(key, self.cfg["defaults"])
        self.assertNotIn(key, self.cfg["force"])
        self.assertEqual(self.cfg["users"]["test"]["rules"], {"ssh_c1": True})
        self.assertFalse(self.cfg["roles"]["lab"]["rules"])
        self.change("scope", instance=a["instance"], sources=["c1"])
        self.assertFalse(self.cfg["defaults"][key])
        self.assertEqual(self.cfg["modules"][0]["id"], a["id"])

    def test_random_scope(self):
        rng = random.Random(5362)
        e.BASE = e.BASE + [dict(id=f"c{i}", host=f"192.0.2.{i}", watch=str(i),
             gid=32000+50*i, dns=f"node{i}", title=f"Node {i}") for i in range(1, 9)]
        apps = [self.new("usage", name) for name in ("north", "south")]
        for app in apps:
            self.change("enable", instance=app["instance"])
        scopes = {a["id"]: set() for a in apps}
        for _ in range(1000):
            app = rng.choice(apps)
            selected = {n for n in e.COMPUTE if rng.randrange(2)}
            if selected != scopes[app["id"]]:
                self.change("scope", instance=app["instance"], sources=sorted(selected))
                scopes[app["id"]] = selected
            for uid, expected in scopes.items():
                self.assertEqual(set(e.USAGE_SCOPES[uid]), expected)
                for n in e.COMPUTE:
                    self.assertEqual(f"records-{uid}-{n}" in e.BINDINGS, n in expected)

    def test_preflight_rejects_other_instance(self):
        from unittest.mock import patch

        a = self.new("ai", "one")
        with (
            patch("modules.secret", return_value="x" * 64),
            patch("http.client.HTTPSConnection") as https,
        ):
            response = https.return_value.getresponse.return_value
            response.status = 200
            response.read.return_value = b"0" * 64
            with self.assertRaises(ValueError):
                modules.preflight(a)
            self.assertTrue(https.return_value.close.called)
            self.assertEqual(self.cfg["modules"][0]["phase"], "ready")

    def test_final_denial(self):
        a = self.new("ai", "alpha")
        for op in ("enable", "maintain", "enable", "disable"):
            a = self.change(op, instance=a["instance"])
            revision = self.cfg["revision"]
            self.assertTrue(e.needs_delivery(a, revision))
            self.assertEqual(e.needs_delivery(a, revision + 1), op == "enable")

    def test_temporary_maintenance_and_actual_revocation(self):
        spec = importlib.util.spec_from_file_location(
            "edge", Path(__file__).parent / "edge/replica.py"
        )
        edge = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(edge)
        import runpy
        relay = runpy.run_path(str(Path(__file__).parent / "push/hub.py"))
        uid = self.person["uuid"]
        for kind in ("ai", "overleaf"):
            app = self.new(kind,kind)
            key = app["id"]
            self.cfg["users"][uid] = dict(rules={key: True})
            self.change("enable", instance=app["instance"])
            state = {"web":{uid:{key:True}}}
            self.change("maintain", instance=app["instance"])
            def project(t):
                state["token_history"]=e.token_history(self.cfg,[self.person],state,t)
                active=next(a for a in self.cfg["modules"] if a["id"]==key)
                state.update(web={uid:{key:e.evaluate(self.cfg,self.person)[key]["value"]}},
                             revision=t,run=t)
                wire = json.loads(relay["web_payload"](dict(state, principals={"1":uid})))
                self.assertNotIn("members",wire["token_history"][key])
                return edge.instance_snapshot(active,wire,{})
            paused=project(20)
            self.assertTrue(paused["maintenance"])
            self.assertFalse(paused["web"][uid][kind])
            old={"web":{uid:{kind:True}}}
            self.assertEqual(edge.revoked_tokens(old,paused,{},20),{})
            self.change("enable",instance=app["instance"])
            self.assertEqual(project(21)["through"],{})
            self.change("maintain",instance=app["instance"])
            self.cfg["users"][uid]["rules"][key]=False
            project(23)
            self.cfg["users"][uid]["rules"][key]=True
            project(24)
            self.change("enable",instance=app["instance"])
            resumed=project(25)
            self.assertEqual(edge.revoked_tokens(paused,resumed,{},25),{uid:23})
            if kind == "ai":
                revoked = dict(after=0, through=23, reason="revoked")
                self.assertEqual(resumed["reasons"][uid], [revoked])
                self.person["is_active"] = False
                project(26)
                self.person["is_active"] = True
                restored = project(27)
                self.assertEqual(restored["reasons"][uid], [
                    revoked, dict(after=23, through=26, reason="disabled")])
                for t in range(28, 100):
                    self.person["is_active"] = bool(t % 2)
                    snapshot = project(t)
                self.assertEqual(len(snapshot["reasons"][uid]), 32)
                self.assertEqual(snapshot["through"][uid], 98)
                continue
            self.assertNotIn("reasons", resumed)
            state["token_history"]=e.token_history(self.cfg,[],state,26)
            self.assertEqual(state["token_history"][key]["through"][uid],26)

    def test_revocation_persists(self):
        spec = importlib.util.spec_from_file_location(
            "edge", Path(__file__).parent / "edge/replica.py"
        )
        edge = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(edge)
        enabled = {"web": {"managed": {"ai": True}, "second": {"ai": True}}}
        denied = {"web": {"managed": {"ai": False}, "second": {"ai": True}}}
        cutoff = edge.revoked_tokens(enabled, denied, {}, 42)
        self.assertEqual(cutoff, {"managed": 42})
        self.assertEqual(edge.revoked_tokens(denied, enabled, cutoff, 65), cutoff)
