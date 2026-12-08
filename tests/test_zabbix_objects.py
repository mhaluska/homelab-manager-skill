"""Zabbix: every object as data, objects.<kind> through one engine (GitHub issue #247).

    python3 -m unittest tests.test_zabbix_objects -v
"""
import copy
import sys
import unittest
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parent))
from test_zabbix import CFG, INV, FakeZabbix, base_data  # noqa: E402
import zbx_objects  # noqa: E402
import zbx_sync  # noqa: E402
import zbxlib  # noqa: E402

IDF = {"hostgroup": "groupid", "templategroup": "groupid", "host": "hostid", "template": "templateid",
       "dashboard": "dashboardid", "templatedashboard": "dashboardid", "map": "sysmapid", "user": "userid",
       "usergroup": "usrgrpid", "role": "roleid", "token": "tokenid", "item": "itemid", "discoveryrule": "itemid",
       "itemprototype": "itemid", "trigger": "triggerid", "graph": "graphid", "script": "scriptid",
       "proxy": "proxyid", "proxygroup": "proxy_groupid", "image": "imageid", "valuemap": "valuemapid",
       "mediatype": "mediatypeid", "action": "actionid"}


class ObjFake(FakeZabbix):
    """FakeZabbix that honours id and owner filters, keeps what is created and generates API tokens."""

    def __init__(self, data=None, role="ro", me=None):
        super().__init__(data, role)
        self.me = me or {"userid": "1", "username": "homelab-admin", "roleid": "3", "type": "3"}

    def call(self, method, params=None):
        params = params or {}
        if method == "user.checkAuthentication":
            self.calls.append(method)
            return dict(self.me)
        api, verb = method.split(".", 1)
        if verb == "get" and api not in ("usermacro",):
            if self.role == "ro" and False:
                pass
            self.calls.append(method)
            if api == "apiinfo":
                return self._ver
            rows = copy.deepcopy(self.data.get(api, []))
            if isinstance(self.data.get(api), dict):
                return copy.deepcopy(self.data[api])
            idf = IDF.get(api, api + "id")
            for key, field in ((f"{idf}s", idf), ("hostids", "hostid"), ("templateids", "templateid")):
                if key in params and params[key] is not None:
                    want = set(map(str, params[key]))
                    rows = [r for r in rows if str(r.get(field)) in want
                            or {str(h.get("hostid")) for h in r.get("hosts") or []} & want]
            if "discoveryids" in params:
                rows = [r for r in rows if str((r.get("discoveryRule") or {}).get("itemid")) in params["discoveryids"]]
            if params.get("countOutput"):
                return str(len(rows))
            return rows
        if method == "token.generate":
            if self.role == "ro":
                raise zbxlib.ZabbixError("write")
            self.writes.append((method, copy.deepcopy(params)))
            return [{"tokenid": params[0], "token": "f" * 64}]
        if verb == "create" and api in IDF and self.role != "ro":
            result = super().call(method, params)
            new = copy.deepcopy(params)
            idf = IDF[api]
            new[idf] = next(iter(result.values()))[0]
            if api == "dashboard":
                for i, p in enumerate(new.get("pages") or []):
                    p["dashboard_pageid"] = str(700 + i)
                    p.setdefault("display_period", "0")
                    for j, w in enumerate(reversed(p.get("widgets") or [])):   # Zabbix's own order
                        w["widgetid"] = str(800 + j)
                        w.setdefault("view_mode", "0")
                        for f in w.get("fields") or []:
                            f["type"], f["value"] = str(f["type"]), str(f["value"])
                    p["widgets"] = list(reversed(p.get("widgets") or []))
            self.data.setdefault(api, []).append(new)
            return result
        return super().call(method, params)


def data():
    d = base_data()
    d["hostgroup"] += [{"groupid": "110", "name": "Home"}, {"groupid": "111", "name": "Lab"}]
    d["user"] = [{"userid": "1", "username": "homelab-admin", "roleid": "3", "role": {"type": "3"},
                  "usrgrps": [{"usrgrpid": "7"}], "medias": []},
                 {"userid": "2", "username": "alice", "roleid": "2", "role": {"type": "2"},
                  "usrgrps": [{"usrgrpid": "8"}], "medias": []}]
    d["usergroup"] = [{"usrgrpid": "7", "name": "Admins", "users": [{"userid": "1"}], "hostgroup_rights": [],
                       "templategroup_rights": [], "tag_filters": [], "gui_access": "0", "users_status": "0"},
                      {"usrgrpid": "8", "name": "Ops", "users": [{"userid": "2"}], "hostgroup_rights": [],
                       "templategroup_rights": [], "tag_filters": [], "gui_access": "0", "users_status": "0"}]
    d["role"] = [{"roleid": "3", "name": "Super admin role", "type": "3", "readonly": "1", "rules": {}},
                 {"roleid": "2", "name": "Admin role", "type": "2", "readonly": "0", "rules": {}}]
    d["item"] = [{"itemid": "3001", "hostid": "10001", "key_": "system.cpu.util", "name": "CPU utilization",
                  "templateid": "2001", "flags": "0"},
                 {"itemid": "3002", "hostid": "10001", "key_": "custom.temp", "name": "Temp", "type": "0",
                  "templateid": "0", "flags": "0", "delay": "1m", "tags": []},
                 {"itemid": "2001", "hostid": "501", "key_": "system.cpu.util", "name": "CPU utilization",
                  "templateid": "0", "flags": "0"}]
    d["dashboard"], d["map"], d["image"] = [], [], [{"imageid": "50", "name": "Server_(96)"}]
    d["token"], d["settings"] = [], {"default_theme": "blue-theme", "work_period": "1-5,09:00-18:00"}
    d["authentication"] = {"authentication_type": "0", "ldap_auth_enabled": "0"}
    return d


DASH = {"name": "Homelab", "share": {"users": {"alice": "read-write"}, "groups": {"Ops": "read"}},
        "params": {"display_period": 30, "pages": [{"name": "All", "widgets": [
            {"type": "problemsbysv", "name": "Problems", "x": 0, "y": 0, "width": 48, "height": 5,
             "fields": {"groupids": [{"hostgroup": "Home"}, {"hostgroup": "Home/KVM"}], "show_type": 0}},
            {"type": "tophosts", "name": "Top", "x": 48, "y": 0, "width": 24, "height": 5,
             "fields": {"groupids": [{"hostgroup": "Home"}],
                        "columns": [{"name": "Host", "data": 2}, {"name": "CPU", "data": 1,
                                                                  "item": "CPU utilization"}],
                        "columnsthresholds": [{"color": ["FF465C"], "threshold": ["90"]}]}},
            {"type": "graph", "name": "CPU web1", "x": 0, "y": 5, "width": 24, "height": 5,
             "fields": {"itemid": {"item": "custom.temp", "host": "web1"}}}]}]}}


class Base(unittest.TestCase):
    cfg = CFG

    def plan(self, conf, d=None, admin=True, cfg=None):
        self.c = ObjFake(d if d is not None else data())
        st = zbx_sync.read_state(self.c, self.c if admin else None)
        return zbx_sync.build_plan(cfg or self.cfg, conf, st, INV, admin=admin), st

    def apply(self, plan, st, d_client=None, env=None):
        c = d_client or self.c
        c.role = "rw"
        res = zbx_sync.Resolver(c, st, self.cfg, env=env or {})
        done = []
        for o in plan.ops:
            zbx_sync.check_ids(o, plan)
            result = c.call(o["method"], res(o["params"]))
            res.created(o, result)
            if o["action"] == "create":
                zbx_objects.after_create(o, result, c, self.cfg, st.get("_refs"))
            done.append((o, result))
        c.role = "ro"
        return done


class ReferenceTests(unittest.TestCase):
    def test_ref_shapes(self):
        self.assertEqual(zbx_objects.ref_of({"hostgroup": "A"}), ("hostgroup", "A", None))
        self.assertEqual(zbx_objects.ref_of({"host": "web1"}), ("host", "web1", None))
        self.assertEqual(zbx_objects.ref_of({"item": "k", "host": "web1"}), ("item", "k", "web1"))
        for not_ref in ({"hostgroup": "A", "host": "x"}, {"name": "x"}, {"hostgroup": ["A"]}, {}, {"a": 1, "b": 2}):
            self.assertIsNone(zbx_objects.ref_of(not_ref), not_ref)
        self.assertEqual(zbx_objects.encode({"x": [{"hostgroup": "A"}], "p": {"secret": "s"}}),
                         {"x": [{"$ref": "hostgroup", "name": "A"}], "p": {"$secret": "s"}})
        with self.assertRaises(zbx_objects.RefError):
            zbx_objects.encode({"item": "k"})                         # an item needs its host
        self.assertEqual(zbx_objects.encode({"item": "k"}, default_host="T"),
                         {"$ref": "item", "name": "k", "host": "T"})

    def test_widget_fields_flatten_and_back(self):
        fields = DASH["params"]["pages"][0]["widgets"][1]["fields"]
        api = zbx_objects.widget_fields(fields)
        by = {f["name"]: f for f in api}
        self.assertEqual(by["groupids.0"]["type"], "2")
        self.assertEqual((by["columns.0.data"]["type"], by["columns.0.data"]["value"]), ("0", "2"))
        self.assertEqual((by["columns.1.item"]["type"], by["columns.1.item"]["value"]), ("1", "CPU utilization"))
        self.assertEqual(by["columnsthresholds.0.threshold.0"]["value"], "90")
        index = zbx_objects.RefIndex(ObjFake(data()))
        server = [{"type": f["type"], "name": f["name"],
                   "value": "110" if f["type"] == "2" else str(f["value"])} for f in api]
        self.assertEqual(zbx_objects.fields_mapping(server, index), fields)
        odd = [{"type": "0", "name": "a", "value": "1"}, {"type": "0", "name": "a.0", "value": "2"}]
        self.assertEqual(zbx_objects.fields_mapping(odd, index),
                         [{"type": 0, "name": "a", "value": 1}, {"type": 0, "name": "a.0", "value": 2}])


class DashboardTests(Base):
    def test_create_resolve_share_and_settle(self):
        p, st = self.plan({"objects": {"dashboard": [DASH]}})
        self.assertEqual(p.errors, [])
        op = p.ops[0]
        self.assertEqual((op["method"], op["admin"], op["target"]), ("dashboard.create", True, "Homelab"))
        self.assertIn({"userid": {"$ref": "user", "name": "alice"}, "permission": "3"}, op["params"]["users"])
        self.assertTrue(any("zabbix-admin writes dashboard" in n for n in p.notes))
        self.apply(p, st)
        sent = self.c.writes[0][1]
        fields = sent["pages"][0]["widgets"][0]["fields"]
        self.assertEqual([f["value"] for f in fields if f["type"] == "2"], ["110", "100"])
        self.assertEqual(sent["users"], [{"userid": "2", "permission": "3"}])
        self.assertEqual(sent["userGroups"], [{"usrgrpid": "8", "permission": "2"}])
        self.assertEqual(sent["pages"][0]["widgets"][2]["fields"], [{"type": "4", "name": "itemid",
                                                                      "value": "3002"}])
        # the server keeps it in its own order, with ids and string values: the next plan shows no change
        d = self.c.data
        p, _ = self.plan({"objects": {"dashboard": [DASH]}}, d)
        self.assertEqual((p.ops, p.errors), ([], []))
        changed = copy.deepcopy(DASH)
        changed["params"]["pages"][0]["widgets"][0]["fields"]["show_type"] = 1
        p, _ = self.plan({"objects": {"dashboard": [changed]}}, d)
        self.assertEqual([o["changes"] for o in p.ops], [["~ dashboard: pages"]])
        self.assertEqual(p.ops[0]["params"]["dashboardid"], d["dashboard"][0]["dashboardid"])

    def test_unknown_reference_and_admin_only(self):
        bad = copy.deepcopy(DASH)
        bad["params"]["pages"][0]["widgets"][0]["fields"]["groupids"] = [{"hostgroup": "Nope"}]
        p, _ = self.plan({"objects": {"dashboard": [bad]}})
        self.assertTrue(any("no hostgroup 'Nope'" in e for e in p.errors), p.errors)
        p, _ = self.plan({"objects": {"dashboard": [DASH]}}, admin=False)
        self.assertEqual(p.ops, [])
        self.assertTrue(any("dashboard: skipped" in n and "plan --admin" in n for n in p.notes), p.notes)

    def test_reference_to_a_group_this_plan_creates(self):
        dash = {"name": "New", "params": {"pages": [{"widgets": [
            {"type": "problems", "x": 0, "y": 0, "width": 12, "height": 5,
             "fields": {"groupids": [{"hostgroup": "Home/New"}]}}]}]}}
        p, st = self.plan({"host_groups": ["Home/New"], "objects": {"dashboard": [dash]}})
        self.assertEqual(p.errors, [])
        self.assertEqual([o["method"] for o in p.ops], ["hostgroup.create", "dashboard.create"])
        self.apply(p, st)
        self.assertEqual(self.c.writes[0], ("hostgroup.create", {"name": "Home/New"}))   # gets id 90001
        self.assertEqual(self.c.writes[1][1]["pages"][0]["widgets"][0]["fields"][0]["value"], "90001")

    def test_site_overview(self):
        cfg = {**CFG, "zabbix": {**CFG["zabbix"], "site_groups": {"home": ["Home"], "lab": ["Lab", "Home/KVM"]}},
               "sites": [{"name": "home", "label": "Home"}, {"name": "lab", "label": "Lab site"}]}
        p, st = self.plan({"objects": {"dashboard": [{"name": "Sites", "generate": "site_overview"}]}}, cfg=cfg)
        self.assertEqual(p.errors, [])
        pages = p.ops[0]["params"]["pages"]
        self.assertEqual([pg["name"] for pg in pages], ["All sites", "Home", "Lab site"])
        lab = [f["value"]["name"] for f in pages[2]["widgets"][0]["fields"] if f["type"] == "2"]
        self.assertEqual(lab, ["Lab", "Home/KVM"])
        allsites = [f["value"]["name"] for f in pages[0]["widgets"][0]["fields"] if f["type"] == "2"]
        self.assertEqual(allsites, ["Home", "Lab", "Home/KVM"])
        p, _ = self.plan({"objects": {"dashboard": [{"name": "Sites", "generate": "site_overview"}]}})
        self.assertTrue(any("site_groups" in e for e in p.errors))

    def test_verify_reports_a_dropped_reference(self):
        p, st = self.plan({"objects": {"dashboard": [DASH]}})
        done = self.apply(p, st)
        self.assertEqual(zbx_objects.verify(done, self.c, st["_refs"]), [])
        graph = next(w for w in self.c.data["dashboard"][0]["pages"][0]["widgets"] if w["name"] == "CPU web1")
        for f in graph["fields"]:
            f["value"] = "0"                                      # Zabbix dropped it: the owner can't see the item
        problems = zbx_objects.verify(done, self.c, st["_refs"])
        self.assertEqual(len(problems), 1)
        self.assertIn("field itemid (item reference)", problems[0])

    def test_export_round_trip(self):
        p, st = self.plan({"objects": {"dashboard": [DASH]}})
        self.apply(p, st)
        index = zbx_objects.RefIndex(self.c)
        entry = zbx_objects.export_entry("dashboard", self.c.data["dashboard"][0], index)
        self.assertEqual(entry["name"], "Homelab")
        self.assertNotIn("dashboardid", entry["params"])
        self.assertIn({"userid": {"user": "alice"}, "permission": "3"}, entry["params"]["users"])
        w = {x["name"]: x for x in entry["params"]["pages"][0]["widgets"]}
        self.assertEqual(w["Problems"]["fields"]["groupids"], [{"hostgroup": "Home"}, {"hostgroup": "Home/KVM"}])
        self.assertEqual(w["CPU web1"]["fields"]["itemid"], {"item": "custom.temp", "host": "web1.home.arpa"})
        p, _ = self.plan({"objects": {"dashboard": [entry]}}, self.c.data)
        self.assertEqual((p.ops, p.errors), ([], []))

    def test_template_dashboard_uses_the_rw_token(self):
        td = {"name": "Overview", "template": "Home Linux", "params": {"pages": [{"widgets": [
            {"type": "graph", "x": 0, "y": 0, "width": 12, "height": 5,
             "fields": {"itemid": {"item": "system.cpu.util"}}}]}]}}
        p, _ = self.plan({"objects": {"templatedashboard": [td]}}, admin=False)
        self.assertEqual(p.errors, [])
        op = p.ops[0]
        self.assertEqual((op["method"], op["admin"], op["params"]["templateid"]), ("templatedashboard.create",
                                                                                 False, "501"))
        self.assertEqual(op["params"]["pages"][0]["widgets"][0]["fields"][0]["value"],
                         {"$ref": "item", "name": "system.cpu.util", "host": "Home Linux"})
        p, _ = self.plan({"objects": {"templatedashboard": [{**td, "template": "Other Linux"}]}}, admin=False)
        self.assertTrue(any("template_groups" in e for e in p.errors))


class FrontendInfraTests(Base):
    def test_map_positions_and_links(self):
        m = {"name": "Site", "params": {"width": 800, "height": 600, "selements": [
            {"selementid": "fw", "elementtype": 0, "elements": [{"hostid": {"host": "web1"}}],
             "iconid_off": {"image": "Server_(96)"}, "x": 10, "y": 10},
            {"selementid": "db", "elementtype": 0, "elements": [{"hostid": {"host": "db1"}}],
             "iconid_off": {"image": "Server_(96)"}, "x": 200, "y": 10}],
            "links": [{"selementid1": "fw", "selementid2": "db"}]}}
        p, st = self.plan({"objects": {"map": [m]}})
        self.assertEqual(p.errors, [])
        params = p.ops[0]["params"]
        self.assertEqual([e["selementid"] for e in params["selements"]], ["1", "2"])
        self.assertEqual(params["links"], [{"selementid1": "1", "selementid2": "2"}])
        self.apply(p, st)
        sent = self.c.writes[0][1]
        self.assertEqual(sent["selements"][0]["elements"], [{"hostid": "10001"}])
        self.assertEqual(sent["selements"][0]["iconid_off"], "50")
        srv = self.c.data["map"][0]
        for i, el in enumerate(srv["selements"]):
            el["selementid"] = str(40 + i)                         # the server's own ids
        srv["links"] = [{"linkid": "9", "selementid1": "40", "selementid2": "41"}]
        p, _ = self.plan({"objects": {"map": [m]}}, self.c.data)
        self.assertEqual((p.ops, p.errors), ([], []))
        m2 = copy.deepcopy(m)
        m2["params"]["links"] = [{"selementid1": "db", "selementid2": "fw"}]
        p, _ = self.plan({"objects": {"map": [m2]}}, self.c.data)
        self.assertEqual(p.ops[0]["params"]["links"], [{"selementid1": "41", "selementid2": "40"}])

    def test_script_is_destructive_and_settings_is_one_object(self):
        p, _ = self.plan({"objects": {"script": [{"name": "Restart agent", "params": {
            "type": 0, "scope": 2, "command": "systemctl restart zabbix-agent2", "groupid": {"hostgroup": "Home"}}}],
            "settings": {"params": {"default_theme": "dark-theme", "work_period": "1-5,09:00-18:00"}}}})
        self.assertEqual(p.errors, [])
        by = {o["kind"]: o for o in p.ops}
        self.assertTrue(by["script"]["destructive"])
        self.assertIn("runs commands on hosts", by["script"]["changes"][0])
        self.assertEqual(by["settings"]["params"], {"default_theme": "dark-theme", "work_period": "1-5,09:00-18:00"})
        self.assertEqual(by["settings"]["changes"], ["~ settings: default_theme"])
        self.assertIn("[DESTRUCTIVE]", zbx_sync.plan_text(p))

    def test_secret_param_is_never_compared(self):
        d = data()
        d["connector"] = [{"connectorid": "5", "name": "Kafka", "url": "https://bus.example/", "tags": []}]
        cfg = {**CFG, "secrets": {**CFG["secrets"], "bus": {"service": "b", "kind": "env", "env": "BUS"}}}
        conf = {"objects": {"connector": [{"name": "Kafka", "params": {"url": "https://bus.example/",
                                                                       "token": {"secret": "bus"}}}]}}
        p, _ = self.plan(conf, d, cfg=cfg)
        self.assertEqual(p.ops, [])
        conf["objects"]["connector"][0]["params"]["token"]["rotate"] = True
        p, _ = self.plan(conf, d, cfg=cfg)
        self.assertEqual(p.ops[0]["params"]["token"], {"$secret": "bus", "rotate": True})
        self.assertEqual(zbx_sync.plan_secrets(p.ops), ["bus"])

    def test_unknown_kind_and_entry_keys(self):
        p, _ = self.plan({"objects": {"widget": [{"name": "x"}], "proxy": [{"name": "p1", "colour": "red"}]}})
        self.assertTrue(any("objects.widget: not supported" in e for e in p.errors))
        self.assertTrue(any("colour" in e for e in p.errors))


class HostLevelTests(Base):
    def test_items_on_managed_hosts_only(self):
        conf = {"hosts": {"web1": {"templates": ["Home Linux"]}},
                "objects": {"item": [
                    {"host": "web1", "key": "custom.new", "params": {"name": "New", "type": 0, "value_type": 3,
                                                                     "delay": "1m"}},
                    {"host": "web1", "key": "custom.temp", "params": {"name": "Temp", "delay": "5m"}},
                    {"host": "web1", "key": "system.cpu.util", "params": {"delay": "5m"}},
                    {"host": "web1.other.example", "key": "x", "params": {}}]}}
        p, st = self.plan(conf, admin=False)
        ops = {o["target"]: o for o in p.ops}
        new = ops["web1/custom.new"]
        self.assertEqual((new["method"], new["admin"]), ("item.create", False))
        self.assertEqual((new["params"]["hostid"], new["params"]["interfaceid"]), ("10001", "100011"))
        self.assertEqual(ops["web1/custom.temp"]["params"], {"itemid": "3002", "name": "Temp", "delay": "5m"})
        self.assertTrue(any("inherited from a template" in e for e in p.errors))
        self.assertTrue(any("isn't a managed Zabbix host" in e for e in p.errors))
        for o in p.ops:
            zbx_sync.check_ids(o, p)
        with self.assertRaises(zbx_sync.PlanError):
            zbx_sync.check_ids({**ops["web1/custom.temp"], "params": {"itemid": "3001"}}, p)

    def test_template_defines_the_key_too(self):
        d = data()
        d["item"] = [i for i in d["item"] if i["hostid"] != "10001"]          # web1 not linked yet
        conf = {"hosts": {"web1": {"templates": ["Home Linux"]}},
                "objects": {"item": [{"host": "web1", "key": "system.cpu.util", "params": {"name": "CPU"}}]}}
        d["host"][0]["parentTemplates"] = []
        p, _ = self.plan(conf, d, admin=False)
        self.assertTrue(any("also defines this key" in n for n in p.notes), p.notes)

    def test_prototypes_need_their_rule(self):
        d = data()
        d["discoveryrule"] = [{"itemid": "4000", "hostid": "10001", "key_": "vfs.fs.discovery", "templateid": "0"}]
        d["itemprototype"] = []
        conf = {"objects": {"itemprototype": [
            {"host": "web1", "rule": "vfs.fs.discovery", "key": "vfs.fs.size[{#FSNAME},free]",
             "params": {"name": "Free on {#FSNAME}", "type": 0, "value_type": 3}},
            {"host": "web1", "rule": "net.if.discovery", "key": "x", "params": {}}]}}
        p, _ = self.plan(conf, d, admin=False)
        self.assertEqual(p.ops[0]["params"]["ruleid"], "4000")
        self.assertEqual(p.ops[0]["target"], "web1/vfs.fs.discovery/vfs.fs.size[{#FSNAME},free]")
        self.assertTrue(any("no LLD rule 'net.if.discovery'" in e for e in p.errors))


ACCESS_CFG = {**CFG, "zabbix": {**CFG["zabbix"], "manage_access": True},
              "secrets": {**CFG["secrets"], "backup-token": {"service": "homelab/zabbix-backup", "kind": "env",
                                                             "env": "ZBX_BACKUP"}}}


class AccessTests(Base):
    cfg = ACCESS_CFG

    def test_off_by_default(self):
        p, _ = self.plan({"objects": {"user": [{"username": "bob", "params": {"roleid": {"role": "Admin role"}}}]}},
                         cfg=CFG)
        self.assertEqual(p.ops, [])
        self.assertTrue(any("manage_access: true" in e for e in p.errors))

    def test_users_roles_groups_with_guardrails(self):
        conf = {"objects": {
            "user": [{"username": "bob", "params": {"roleid": {"role": "Admin role"},
                                                    "usrgrps": [{"usrgrpid": {"usergroup": "Ops"}}],
                                                    "passwd": {"secret": "snmp"}}},
                     {"username": "homelab-admin", "params": {"name": "Me"}}],
            "usergroup": [{"name": "Admins", "params": {"users": [{"userid": {"user": "alice"}}]}},
                          {"name": "Ops", "params": {"hostgroup_rights": [{"id": {"hostgroup": "Home"},
                                                                          "permission": 3}]}}],
            "role": [{"name": "Super admin role", "params": {"type": 2}}]}}
        p, _ = self.plan(conf)
        self.assertTrue(any("homelab-admin" in e and "never changed" in e for e in p.errors))
        self.assertTrue(any("would remove the user whose token runs apply" in e for e in p.errors))
        self.assertTrue(any("the role of the user whose token runs apply" in e for e in p.errors))
        targets = {o["target"]: o for o in p.ops}
        self.assertEqual(targets["bob"]["method"], "user.create")
        self.assertEqual(targets["Ops"]["params"]["hostgroup_rights"],
                         [{"id": {"$ref": "hostgroup", "name": "Home"}, "permission": 3}])
        self.assertTrue(all(o["admin"] for o in p.ops))

    def test_last_super_admin(self):
        d = data()
        d["user"].append({"userid": "4", "username": "root2", "roleid": "3", "role": {"type": "3"},
                          "usrgrps": [], "medias": []})
        me = {"userid": "2", "username": "alice", "roleid": "2", "type": "2"}
        c = ObjFake(d, me=me)
        conf = {"objects": {"user": [{"username": "homelab-admin", "absent": True},
                                     {"username": "root2", "params": {"roleid": {"role": "Admin role"}}}]}}
        p = zbx_sync.build_plan(ACCESS_CFG, conf, zbx_sync.read_state(c, c), INV, admin=True)
        self.assertTrue(any("no Super admin" in e for e in p.errors), p.errors)

    def test_plan_without_admin_skips_access_kinds(self):  # GitHub issue #293
        conf = {"objects": {"user": [{"username": "bob", "params": {"roleid": {"role": "Admin role"}}}],
                            "role": [{"name": "Super admin role", "params": {"type": 2}}]}}
        p, st = self.plan(conf, admin=False)
        self.assertEqual([o for o in p.ops if o["kind"] in ("user", "role")], [])
        self.assertTrue(any("role, user: skipped" in n and "plan --admin" in n for n in p.notes), p.notes)
        self.assertFalse(any("Super admin" in e for e in p.errors), p.errors)
        ctx = zbx_objects.Ctx(ACCESS_CFG, conf, st, INV, False)
        self.assertIsNone(ctx.admin_c)
        zbx_objects.check_super_admins(p, ctx)                             # no admin client: nothing to read
        self.assertFalse(any("Super admin" in e for e in p.errors), p.errors)

    def test_authentication_needs_confirm(self):
        conf = {"objects": {"authentication": {"params": {"ldap_auth_enabled": 1}}}}
        p, _ = self.plan(conf)
        self.assertTrue(any("confirm: true" in e for e in p.errors))
        conf["objects"]["authentication"]["confirm"] = True
        p, _ = self.plan(conf)
        self.assertEqual((p.errors, [o["destructive"] for o in p.ops]), ([], [True]))

    def test_token_value_goes_to_the_keychain_only(self):
        conf = {"objects": {"token": [{"name": "backup", "user": "alice", "secret": "backup-token",
                                       "params": {"expires_at": 0}}]}}
        p, st = self.plan(conf)
        self.assertEqual(p.errors, [])
        op = p.ops[0]
        self.assertEqual((op["params"], op["secret_to"]), ({"name": "backup", "userid": "2", "expires_at": 0},
                                                           "backup-token"))
        stored = []
        with mock.patch.object(zbx_objects, "store_keychain", lambda cfg, name, value: stored.append((name, value))):
            self.apply(p, st)
        self.assertEqual(stored, [("backup-token", "f" * 64)])
        self.assertNotIn("f" * 64, zbx_sync.plan_text(p))
        p, _ = self.plan({"objects": {"token": [{"name": "x", "user": "alice"}]}})
        self.assertTrue(any("needs secret:" in e for e in p.errors))
        d = data()
        d["token"] = [{"tokenid": "9", "name": "apply", "userid": "1", "status": "0"}]
        p, _ = self.plan({"objects": {"token": [{"name": "apply", "user": "homelab-admin", "absent": True}]}}, d)
        self.assertTrue(any("a token of the user whose token runs apply" in e for e in p.errors))


class BootstrapTests(Base):
    """export --objects / init-config --with: the first plan of what the server has shows no change."""

    def setUp(self):
        import shutil
        import tempfile
        self.d = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, self.d)
        (self.d / "zabbix").mkdir()
        self.cfg = {**CFG, "_root": str(self.d)}

    def server(self):
        p, st = self.plan({"objects": {"dashboard": [DASH], "map": [{"name": "Site", "params": {
            "width": 800, "height": 600, "selements": [{"elementtype": 0, "elements": [{"hostid": {"host": "web1"}}],
                                                         "iconid_off": {"image": "Server_(96)"}, "x": 1, "y": 1}],
            "links": []}}]}})
        self.apply(p, st)
        d = self.c.data
        d["mediatype"] = [{"mediatypeid": "1", "name": "Mail", "type": "0", "smtp_server": "mail.example",
                           "passwd": "hunter2", "parameters": []}]
        return d

    def run_cli(self, fn, args, d):
        import argparse
        import contextlib
        import io
        import zabbix_api

        def connect(cfg, role="ro", env=None):
            return ObjFake(d, role=role)
        with mock.patch.object(zbxlib, "connect", connect), \
                mock.patch.object(zabbix_api, "inventory", lambda root, cfg: INV), \
                contextlib.redirect_stdout(io.StringIO()) as out:
            rc = fn(argparse.Namespace(**args), self.cfg)
        return rc, out.getvalue()

    def test_init_config_with_kinds_settles(self):
        import zbx_reports
        d = self.server()
        conf = self.d / "zabbix" / "config.yaml"
        conf.write_text("# my comment\nhosts:\n  web1: {}\n")
        rc, out = self.run_cli(zbx_sync.cmd_init_config, dict(force=False, dry_run=False, with_tags=False,
                                                             with_macros=False, with_kinds="dashboard,map,mediatype",
                                                             admin=True), d)
        self.assertEqual(rc, 0, out)
        text = conf.read_text()
        self.assertIn("# my comment", text)
        self.assertNotIn("hunter2", text)
        self.assertIn("passwd", out)                                     # named as left out
        self.assertIn("  objects.mediatype: 1 new: Mail\n", out)          # what to keep (GitHub issue #257)
        self.assertTrue(text.startswith("# my comment\nhosts:\n  web1: {}\nobjects:\n  dashboard:\n    - "), text)
        loaded = zbx_sync.load_conf(self.d)
        self.assertEqual(set(loaded["objects"]), {"dashboard", "map", "mediatype"})
        p, _ = self.plan(loaded, d)
        self.assertEqual((p.ops, p.errors), ([], []))
        rc, out = self.run_cli(zbx_reports.cmd_export, dict(no_write=False, objects="dashboard,item", all=False,
                                                           admin=True), d)
        self.assertEqual(rc, 0)
        self.assertTrue((self.d / "zabbix" / "export" / "objects" / "dashboard.yaml").exists())
        item = (self.d / "zabbix" / "export" / "objects" / "item.yaml").read_text()
        self.assertIn("custom.temp", item)
        self.assertNotIn("system.cpu.util", item)                      # inherited from a template: not exported

    def test_access_kinds_need_the_opt_in(self):
        with self.assertRaises(zbx_sync.hmlib.ConfigError) as cm:
            self.run_cli(zbx_sync.cmd_init_config, dict(force=False, dry_run=False, with_tags=False,
                                                        with_macros=False, with_kinds="user", admin=True), data())
        self.assertIn("manage_access", str(cm.exception))


class SpliceTests(unittest.TestCase):
    """init-config --with on an existing config.yaml: objects.<kind> spliced in as block YAML, every other line
    byte-identical (GitHub issue #257)."""
    CONF = ("# header   with  spacing\nhosts:\n  web1: {groups: [Home]}   # flow, by hand\n"
            "objects:\n  # dashboards by hand\n  dashboard:\n    - name: Site   # mine\n      params: {}\n"
            "\n  # users from the server\n  user:\n  - username: old\n    params: {name: Old}\n"
            "  role: [{\"name\": \"R1\", \"params\": {\"type\": \"1\"}}, {\"name\": \"R2\", \"params\": {}}]\n"
            "\n# the rest\nweb: []   # none yet\n")
    USERS = [{"username": "old", "params": {"name": "Old"}},
             {"username": "alice", "params": {"name": "Alice", "url": "", "autologin": "0"}},
             {"username": "bob", "params": {"note": "two\nlines", "on": "yes", "n": "1"}}]

    def setUp(self):
        import shutil
        import tempfile
        self.d = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, self.d)
        self.f = self.d / "config.yaml"
        self.f.write_text(self.CONF)

    def data(self):
        return zbx_sync.yaml_data(self.f.read_text(), "config.yaml")

    def test_replacing_a_kind_keeps_every_other_line(self):
        want = self.data()
        added = zbx_sync.set_objects(self.f, {"user": self.USERS})
        want["objects"]["user"] = self.USERS
        self.assertEqual(self.data(), want)                               # read back: the intended data
        self.assertEqual(added, {"user": ["alice", "bob"]})
        text = self.f.read_text()
        old, new = self.CONF.splitlines(), text.splitlines()
        user = old.index("  user:")
        self.assertEqual(new[:user + 1], old[:user + 1])                  # neighbours and comments unchanged
        role = next(n for n, ln in enumerate(new) if ln.startswith("  role: "))
        self.assertEqual(new[role:], old[old.index(next(x for x in old if x.startswith("  role: "))):])
        self.assertEqual(sum(1 for ln in new[user:role] if ln.startswith("    - ")), 3)   # one entry per item
        self.assertTrue(all(len(ln) < 60 for ln in new[user:role]))

    def test_appending_kinds(self):
        zbx_sync.set_objects(self.f, {"mediatype": [{"name": "Mail", "params": {"type": "0"}}],
                                      "settings": {"params": {"default_lang": "en_US"}}})
        text = self.f.read_text()
        self.assertTrue(text.startswith(self.CONF.split("\n\n# the rest")[0] + "\n  mediatype:\n    - name: Mail\n"),
                        text)
        self.assertTrue(text.endswith("\n\n# the rest\nweb: []   # none yet\n"))
        self.assertEqual(self.data()["objects"]["settings"], {"params": {"default_lang": "en_US"}})
        f2 = self.d / "bare.yaml"
        f2.write_text("hosts: {}   # none")                                # no objects:, no final newline
        self.assertEqual(zbx_sync.set_objects(f2, {"map": [{"name": "Site"}]}), {"map": ["Site"]})
        self.assertEqual(f2.read_text(), "hosts: {}   # none\nobjects:\n  map:\n    - name: Site\n")

    def test_flow_objects_fall_back_to_yq(self):
        self.f.write_text("objects: {}\nweb: []\n")
        zbx_sync.set_objects(self.f, {"user": self.USERS})
        self.assertEqual(self.data(), {"objects": {"user": self.USERS}, "web": []})
        self.assertIn("\n    - username: alice\n", self.f.read_text())      # block style there too

    def test_format_objects(self):  # the one-time rewrite of flow-style kinds (upgrade note)
        text, kinds = zbx_sync.format_objects(self.f)
        self.assertEqual(kinds, ["role"])
        self.assertEqual(zbx_sync.yaml_data(text, ""), self.data())
        self.assertIn("  role:\n    - name: R1\n      params:\n        type: \"1\"\n    - name: R2\n", text)
        self.assertEqual(text.replace(text[text.index("  role:"):text.index("\n# the rest")], ""),
                         self.CONF.replace(self.CONF[self.CONF.index("  role:"):self.CONF.index("\n# the rest")], ""))
        self.f.write_text(text)
        self.assertEqual(zbx_sync.format_objects(self.f), (text, []))

    def test_format_objects_command(self):
        import argparse
        import contextlib
        import io
        conf = self.d / "zabbix" / "config.yaml"
        conf.parent.mkdir()
        conf.write_text(self.CONF)
        cfg = {"_root": str(self.d)}
        with contextlib.redirect_stdout(io.StringIO()) as out:
            self.assertEqual(zbx_sync.cmd_format_objects(argparse.Namespace(dry_run=True), cfg), 0)
        self.assertIn("objects.role: block style", out.getvalue())
        self.assertEqual(conf.read_text(), self.CONF)                      # a dry run writes nothing
        with contextlib.redirect_stdout(io.StringIO()):
            self.assertEqual(zbx_sync.cmd_format_objects(argparse.Namespace(dry_run=False), cfg), 0)
        self.assertEqual(zbx_sync.yaml_data(conf.read_text(), ""), zbx_sync.yaml_data(self.CONF, ""))
        self.assertIn("  role:\n    - name: R1\n", conf.read_text())


if __name__ == "__main__":
    unittest.main()
