"""Zabbix: client safety, host matching, the managed scope, plan/apply (GitHub issues #168–#174).

    python3 -m unittest tests.test_zabbix -v
"""
import contextlib
import copy
import io
import json
import os
import shutil
import subprocess
import sys
import tempfile
import time
import unittest
import unittest.mock
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from helpers import SCRIPTS  # noqa: E402

sys.path.insert(0, str(SCRIPTS))
import hmlib  # noqa: E402
import zbxlib  # noqa: E402
import zbx_sync  # noqa: E402
import zbx_ops  # noqa: E402
import zbx_reports  # noqa: E402
import zbx_templates  # noqa: E402
import zabbix_api  # noqa: E402


class FakeZabbix(zbxlib.Client):
    """An in-memory Zabbix 8.0 for the methods the scripts call. Writes are recorded in .writes."""

    def __init__(self, data=None, role="ro", version="8.0.0"):
        super().__init__("https://zabbix.test", "token", role)
        self.data = copy.deepcopy(data or base_data())
        self.writes = []
        self._ver = version
        self._next = 90000

    def nid(self):
        self._next += 1
        return str(self._next)

    def call(self, method, params=None):
        if self.role == "ro" and not zbxlib.is_read(method):
            raise zbxlib.ZabbixError(f"{method} is a write: the read-only token never calls it")
        self.calls.append(method)
        d = self.data
        if method == "apiinfo.version":
            return self._ver
        if method.endswith(".get"):
            api = method[:-4]
            if api == "usermacro" and params.get("globalmacro"):
                return d.get("globalmacro", [])
            rows = d.get(api, [])
            if params and params.get("countOutput"):
                return str(len(rows))
            if api == "host" and params.get("hostids"):
                rows = [r for r in rows if r["hostid"] in params["hostids"]]
            if api == "problem" and "hostids" in params:
                rows = [r for r in rows if set(r.get("_hostids", [])) & set(params["hostids"])]
            rows = copy.deepcopy(rows)
            fields = (params or {}).get("selectMacros")
            if isinstance(fields, list):      # as the server does: only the fields asked for (GitHub issue #362)
                for r in rows:
                    r["macros"] = [{k: v for k, v in m.items() if k in fields} for m in r.get("macros") or []]
            return rows
        self.writes.append((method, copy.deepcopy(params)))
        api, verb = method.split(".", 1)
        idf = {"hostgroup": "groupids", "templategroup": "groupids", "host": "hostids", "template": "templateids",
               "usermacro": "hostmacroids", "hostinterface": "interfaceids", "httptest": "httptestids",
               "item": "itemids", "trigger": "triggerids", "service": "serviceids", "sla": "slaids",
               "maintenance": "maintenanceids", "event": "eventids"}.get(api, api + "ids")
        if verb == "create":
            return {idf: [self.nid()]}
        return {idf: ["1"]}


def host(hostid, name, groups, templates=(), tags=None, ip="10.0.0.1", status="0", macros=None):
    return {"hostid": hostid, "host": name, "name": name, "status": status, "maintenance_status": "0",
            "active_available": "1", "proxyid": "0", "inventory_mode": "-1", "inventory": [],
            "hostgroups": [{"groupid": str(100 + i), "name": g} for i, g in enumerate(groups)],
            "parentTemplates": [{"templateid": str(500 + i), "host": t} for i, t in enumerate(templates)],
            "tags": [{"tag": k, "value": v} for k, v in (tags or {}).items()], "macros": macros or [],
            "interfaces": [{"interfaceid": hostid + "1", "type": "1", "main": "1", "useip": "1", "ip": ip, "dns": "",
                            "port": "10050", "available": "1"}]}


def base_data():
    return {
        "hostgroup": [{"groupid": "100", "name": "Home/KVM"}, {"groupid": "101", "name": "Linux servers"},
                      {"groupid": "102", "name": "Other/KVM"}],
        "templategroup": [{"groupid": "200", "name": "Templates/Home/OS"}, {"groupid": "201", "name": "Templates/Other"}],
        "template": [
            {"templateid": "500", "host": "Linux by Zabbix agent", "templategroups": [{"name": "Templates/Operating systems"}],
             "parentTemplates": [], "macros": [], "tags": []},
            {"templateid": "501", "host": "Home Linux", "templategroups": [{"name": "Templates/Home/OS"}],
             "parentTemplates": [{"templateid": "500", "host": "Linux by Zabbix agent"}], "macros": [],
             "tags": [{"tag": "managed-by", "value": "homelab-manager"}]},
            {"templateid": "502", "host": "Other Linux", "templategroups": [{"name": "Templates/Other"}],
             "parentTemplates": [], "macros": [], "tags": []}],
        "host": [host("10001", "web1.home.arpa", ["Home/KVM"], ["Home Linux"]),
                 host("10002", "db1.home.arpa", ["Linux servers", "Other/KVM"], ["Home Linux"], ip="10.0.0.2"),
                 host("10003", "web1.other.example", ["Other/KVM"], ["Other Linux"]),
                 host("10004", "old1.home.arpa", ["Home/KVM"], [])],
        "proxy": [], "httptest": [], "item": [], "service": [], "sla": [], "problem": [], "trigger": [],
        "maintenance": [],
    }


CFG = {"_root": "/nonexistent", "site": {"domain": "home.arpa"},
       "zabbix": {"url": "https://zabbix.test/api_jsonrpc.php",
                  "host_match": [{"pattern": "{host}.home.arpa"}],
                  "managed_scope": {"host_groups": ["Home/*"], "shared_host_groups": ["Linux servers"],
                                    "template_groups": ["Templates/Home/*"]}},
       "network": {"authorized_ranges": ["10.0.0.0/24"]},
       "secrets": {"zabbix-ro": {"service": "x", "kind": "env", "env": "ZABBIX_RO_TOKEN"},
                   "snmp": {"service": "y", "kind": "env", "env": "SNMP_COMMUNITY"}}}
INV = {"web1": {"ansible_host": "10.0.0.1", "groups": ["linux"]},
       "db1": {"ansible_host": "10.0.0.2", "groups": ["linux", "db"]},
       "new1": {"ansible_host": "10.0.0.9", "groups": ["linux"]}}


class ClientTests(unittest.TestCase):
    def test_read_only_client_refuses_writes_before_sending(self):
        c = zbxlib.Client("https://zabbix.invalid", "t", "ro")
        with self.assertRaises(zbxlib.ZabbixError) as e:
            c.call("host.update", {"hostid": "1"})
        self.assertIn("read-only", str(e.exception))
        self.assertEqual(c.calls, [])        # nothing went out
        for m in ("host.get", "apiinfo.version", "configuration.export"):
            self.assertTrue(zbxlib.is_read(m))
        for m in ("host.create", "configuration.import", "configuration.importcompare", "event.acknowledge"):
            self.assertFalse(zbxlib.is_read(m))

    def test_api_url_and_versions(self):
        self.assertEqual(zbxlib.api_url("https://z.example/"), "https://z.example/api_jsonrpc.php")
        self.assertEqual(zbxlib.api_url("https://z.example/api_jsonrpc.php"), "https://z.example/api_jsonrpc.php")
        self.assertTrue(zbxlib.supported("8.0.3"))
        self.assertTrue(zbxlib.supported("7.0.0"))
        self.assertFalse(zbxlib.supported("6.0.30"))

    def test_denied(self):
        self.assertTrue(zbxlib.ZabbixError("x", -32500, 'No permissions to call "host.update".').denied)
        self.assertFalse(zbxlib.ZabbixError("x", -32602, "No permissions to referred object").denied)

    def test_http_round_trip(self):
        """The real client against a local JSON-RPC server: Bearer header, no token for apiinfo.version."""
        import http.server
        import threading
        seen = []

        class H(http.server.BaseHTTPRequestHandler):
            def do_POST(self):
                body = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
                seen.append((body["method"], self.headers.get("Authorization")))
                res = {"jsonrpc": "2.0", "id": body["id"]}
                if body["method"] == "apiinfo.version":
                    res["result"] = "8.0.1"
                else:
                    res["error"] = {"code": -32500, "message": "Application error.",
                                    "data": 'No permissions to call "host.update".'}
                out = json.dumps(res).encode()
                self.send_response(200)
                self.send_header("Content-Length", str(len(out)))
                self.end_headers()
                self.wfile.write(out)

            def log_message(self, *a):
                pass
        srv = http.server.HTTPServer(("127.0.0.1", 0), H)
        threading.Thread(target=srv.serve_forever, daemon=True).start()
        self.addCleanup(srv.server_close)
        self.addCleanup(srv.shutdown)
        c = zbxlib.Client(f"http://127.0.0.1:{srv.server_port}", "secret-token", "rw")
        self.assertEqual(c.version(), "8.0.1")
        with self.assertRaises(zbxlib.ZabbixError) as e:
            c.call("host.update", {"hostid": "0"})
        self.assertTrue(e.exception.denied)
        self.assertEqual(seen, [("apiinfo.version", None), ("host.update", "Bearer secret-token")])


class DiscoverAgentTests(unittest.TestCase):   # GitHub issues #178, #179
    def test_checks_template_item_types_and_autoregistration(self):
        d = base_data()
        d["host"][0]["interfaces"] = []                              # web1: active checks only
        d["item"] = [{"itemid": "1", "hostid": "501", "type": "7"}, {"itemid": "2", "hostid": "501", "type": "7"},
                     {"itemid": "3", "hostid": "501", "type": "2"}]
        d["action"] = [{"actionid": "1", "name": "Linux autoreg", "status": "0", "eventsource": "2",
                        "filter": {"evaltype": "1", "conditions": [{"conditiontype": "24", "operator": "2", "value": ":Linux:"},
                                                  {"conditiontype": "22", "operator": "2", "value": "x"}]},
                        "operations": [{"operationtype": "2"},
                                       {"operationtype": "4", "opgroup": [{"groupid": "100"}, {"groupid": "777"}]},
                                       {"operationtype": "6", "optemplate": [{"templateid": "501"}]},
                                       {"operationtype": "5", "opgroup": [{"groupid": "101"}]}]},
                       {"actionid": "2", "name": "Off", "status": "1", "eventsource": "2",
                        "filter": {"conditions": [{"conditiontype": "24", "operator": "8", "value": "^Win"}]}},
                       {"actionid": "3", "name": "Trigger action", "status": "0", "eventsource": "0", "filter": {}}]
        data = zabbix_api.discover(FakeZabbix(d), CFG, INV)
        self.assertEqual(data["hosts"]["web1"]["checks"], {"passive": "none", "active": "available"})
        self.assertEqual(data["hosts"]["db1"]["checks"]["passive"], "available")
        self.assertEqual(data["templates"]["Home Linux"]["agent_items"], {"agent": 0, "agent_active": 2})
        self.assertEqual(data["autoregistration"], [   # operations by name: add to group, link template (#304)
            {"name": "Linux autoreg", "enabled": True, "eval": "and",
             "metadata": [{"op": "contains", "value": ":Linux:"}],
             "adds": {"groups": ["Home/KVM", "groupid 777"], "templates": ["Home Linux"]}},
            {"name": "Off", "enabled": False, "eval": "and/or", "metadata": [{"op": "matches", "value": "^Win"}],
             "adds": {"groups": [], "templates": []}}])
        setup = "\n".join(zabbix_api.agent_setup(data))
        self.assertIn("2 send active checks", setup)
        self.assertIn("zabbix.agent.mode: both", setup)               # db1 still answers passive checks
        self.assertIn("Linux autoreg: contains ':Linux:' → adds groups Home/KVM, groupid 777; templates Home Linux",
                      setup)
        self.assertNotIn("^Win", setup)                               # disabled action

    def test_site_metadata_advice(self):   # GitHub issue #304: several sites, one action for all of them
        cfg = {"sites": [{"name": "home"}, {"name": "far"}, {"name": "lab"}],
               "zabbix": {"agent": {"host_metadata": ":{os}:{os_tag}:{virt}:"}}}
        inv = {"a1": {"groups": ["site_home"]}, "b1": {"groups": ["site_far"],
                                                       "zabbix_agent_host_metadata": ":{os}:{os_tag}:{virt}:FAR:"},
               "c1": {"groups": ["site_lab"]}}
        data = {"hosts": {"a1": {"groups": ["Home/LXC"], "managed": True},
                          "b1": {"groups": ["Far/LXC"], "managed": True}},
                "autoregistration": [
                    {"name": "Home LXC", "enabled": True, "eval": "and",
                     "metadata": [{"op": "contains", "value": ":LXC:"}, {"op": "not contains", "value": ":FAR:"}],
                     "adds": {"groups": ["Home/LXC"], "templates": []}},
                    {"name": "Far LXC", "enabled": True, "eval": "and",
                     "metadata": [{"op": "contains", "value": ":LXC:"}, {"op": "contains", "value": ":FAR:"}],
                     "adds": {"groups": ["Far/LXC"], "templates": []}},
                    {"name": "Any LXC", "enabled": True, "eval": "and", "metadata": [{"op": "contains", "value": ":LXC:"}],
                     "adds": {"groups": ["Far/LXC"], "templates": []}}]}
        advice = zabbix_api.site_metadata_advice(data, inv, cfg)
        self.assertEqual(len(advice), 3, advice)
        self.assertIn("site lab: its hosts' HostMetadata (:{os}:{os_tag}:{virt}:) has no tag of its own", advice[0])
        self.assertIn("Home LXC: could match hosts of sites home, lab", advice[1])         # lab has no tag
        self.assertIn("Any LXC: could match hosts of sites far, home, lab", advice[2])
        self.assertIn("adds group Far/LXC, which only site far's hosts are in", advice[2])
        self.assertIn("exclude the tag of site home, lab", advice[2])
        # each site tagged ({site} counts), its tag excluded, the catch-all action gone: nothing to say; one site: never
        inv["c1"]["zabbix_agent_host_metadata"] = ":{os}:{os_tag}:{virt}:{site}:"
        self.assertEqual(len(zabbix_api.site_metadata_advice(data, inv, cfg)), 2)
        data["autoregistration"][0]["metadata"].append({"op": "not contains", "value": ":lab:"})
        data["autoregistration"].pop()
        self.assertEqual(zabbix_api.site_metadata_advice(data, inv, cfg), [])
        self.assertEqual(zabbix_api.site_metadata_advice(data, {"a1": inv["a1"]}, cfg), [])
        self.assertIn(advice[0], zabbix_api.agent_setup({**data, "hosts": {}, "templates": {},
                                                         "autoregistration": data["autoregistration"]},
                                                        {**inv, "c1": {"groups": ["site_lab"]}}, cfg))

    def test_could_match(self):   # GitHub issue #304
        a = {"eval": "and", "metadata": [{"op": "contains", "value": ":LXC:"}, {"op": "not contains", "value": ":FAR:"}]}
        self.assertTrue(zabbix_api.could_match(a, ":{os}:{virt}:"))                 # {virt} may be LXC
        self.assertFalse(zabbix_api.could_match(a, ":{os}:{virt}:FAR:"))            # a fixed part it excludes
        self.assertFalse(zabbix_api.could_match(a, ":Linux:KVM:"))                  # no placeholder: known
        b = {"eval": "and", "metadata": [{"op": "contains", "value": ":FAR:"}]}
        self.assertTrue(zabbix_api.could_match(b, ":{os}:{virt}:"))                 # FAR not known as a site tag
        self.assertFalse(zabbix_api.could_match(b, ":{os}:{virt}:", {"FAR"}))        # another site's tag

    def test_no_action_access(self):
        class NoActions(FakeZabbix):
            def call(self, method, params=None):
                if method == "action.get":
                    raise zbxlib.ZabbixError("No permissions to call \"action.get\".")
                return super().call(method, params)
        data = zabbix_api.discover(NoActions(), CFG, INV)
        self.assertIsNone(data["autoregistration"])
        self.assertIn("may not read actions", "\n".join(zabbix_api.agent_setup(data)))


class MatchTests(unittest.TestCase):
    def zhosts(self):
        return base_data()["host"]

    def test_pattern_rule_and_unmatched(self):
        m = zbxlib.match_hosts(CFG["zabbix"], INV, self.zhosts())
        self.assertEqual(sorted(m.pairs), ["db1", "web1"])
        self.assertEqual(m.pairs["web1"]["host"], "web1.home.arpa")     # not web1.other.example
        self.assertEqual(m.unmatched_inventory, ["new1"])
        self.assertIn("old1.home.arpa", [z["host"] for z in m.unmatched_zabbix])

    def test_short_name_alone_never_matches(self):
        z = {"host_match": [{"interface_ip": True}]}
        hosts = self.zhosts()
        m = zbxlib.match_hosts(z, {"web1": {"ansible_host": "10.0.0.7"}}, hosts)   # IP disagrees
        self.assertEqual(m.pairs, {})

    def test_interface_rule_needs_ip_and_short_name(self):
        z = {"host_match": [{"interface_ip": True}]}
        hosts = [h for h in self.zhosts() if h["hostid"] != "10003"]
        m = zbxlib.match_hosts(z, {"web1": {"ansible_host": "10.0.0.1"}}, hosts)
        self.assertEqual(m.pairs["web1"]["hostid"], "10001")

    def test_ambiguous_is_reported_not_matched(self):
        z = {"host_match": [{"interface_ip": True}]}
        m = zbxlib.match_hosts(z, {"web1": {"ansible_host": "10.0.0.1"}}, self.zhosts())  # both web1.* on .1
        self.assertEqual(m.pairs, {})
        self.assertEqual(m.ambiguous[0]["inventory"], "web1")

    def test_override_var_and_regex_and_sites(self):
        z = {"host_match": [{"pattern": "{host}.lab.example", "sites": ["lab"]},
                            {"regex": r"^(?P<host>[a-z0-9]+)\.other\.example$"}]}
        inv = {"web1": {"groups": ["site_lab"]}, "db1": {"zabbix_host_name": "db1.home.arpa"}}
        m = zbxlib.match_hosts(z, inv, self.zhosts())
        self.assertEqual(m.pairs["web1"]["host"], "web1.other.example")   # lab rule finds nothing, regex does
        self.assertEqual(m.pairs["db1"]["host"], "db1.home.arpa")
        self.assertEqual(zbxlib.new_host_name(z, "x1", {"groups": ["site_lab"]}), "x1.lab.example")
        self.assertIsNone(zbxlib.new_host_name(z, "x1", {}))

    def test_two_inventory_hosts_claiming_one_zabbix_host(self):
        z = {"host_match": [{"regex": r"^(?P<host>web1)\.home\.arpa$"}]}
        inv = {"web1": {}, "web1b": {"zabbix_host_name": "web1.home.arpa"}}
        m = zbxlib.match_hosts(z, inv, self.zhosts())
        self.assertEqual(m.pairs, {})
        self.assertTrue(any("several" in a["why"] for a in m.ambiguous))


class ScopeTests(unittest.TestCase):
    def test_scope(self):
        s = zbxlib.Scope(CFG["zabbix"])
        self.assertTrue(s.own_group("Home"))
        self.assertTrue(s.own_group("Home/PVE/KVM"))
        self.assertFalse(s.own_group("Homer"))
        self.assertFalse(s.own_group("Linux servers"))
        self.assertTrue(s.host_group("Linux servers"))
        hosts = {h["hostid"]: h for h in base_data()["host"]}
        self.assertTrue(s.host_managed(hosts["10002"], True))     # shared group + matched
        self.assertFalse(s.host_managed(hosts["10002"], False))   # shared group, not matched
        self.assertFalse(s.host_managed(hosts["10003"], True))    # other owner's group only


class PlanTests(unittest.TestCase):
    def plan(self, conf, data=None, inv=INV, admin=False):
        c = FakeZabbix(data)
        st = zbx_sync.read_state(c, c if admin else None)
        return zbx_sync.build_plan(CFG, conf, st, inv, admin=admin), c

    def test_no_change_and_scope_errors(self):
        p, c = self.plan({"hosts": {"web1": {"groups": ["Home/KVM"], "templates": ["Home Linux"]}}})
        self.assertEqual(p.ops, [])
        self.assertEqual(p.errors, [])
        self.assertFalse(any(not zbxlib.is_read(m) for m in c.calls))   # planning only reads
        p, _ = self.plan({"hosts": {"web1": {"groups": ["Other/KVM"]}}, "host_groups": ["Other/New"]})
        self.assertTrue(any("outside managed_scope" in e for e in p.errors))
        self.assertEqual(len([e for e in p.errors if "outside" in e]), 2)

    def test_out_of_scope_groups_are_kept(self):
        p, _ = self.plan({"hosts": {"db1": {"groups": ["Home/KVM"]}}})
        upd = p.ops[0]
        self.assertEqual(upd["method"], "host.update")
        names = [g["$hostgroup"] for g in upd["params"]["groups"]]
        self.assertIn("Other/KVM", names)          # not ours: stays
        self.assertNotIn("Linux servers", names)   # ours (shared): removed as asked
        self.assertIn("Home/KVM", names)

    def test_new_host_template_unlink_tags_macros(self):
        conf = {"profiles": {"linux": {"templates": ["Home Linux"], "tags": {"os": "linux"}}},
                "hosts": {"new1": {"groups": ["Home/KVM"], "macros": {"{$A}": "1", "{$S}": {"secret": "snmp"}}},
                          "web1": {"templates": []}}}
        p, _ = self.plan(conf)
        by = {(o["target"], o["method"]): o for o in p.ops}
        create = by[("new1", "host.create")]["params"]
        self.assertEqual(create["host"], "new1.home.arpa")
        self.assertEqual(create["templates"], [{"$template": "Home Linux"}])
        self.assertIn({"tag": "managed-by", "value": "homelab-manager"}, create["tags"])
        self.assertEqual(create["interfaces"][0]["ip"], "10.0.0.9")
        macros = [o for o in p.ops if o["method"] == "usermacro.create"]
        self.assertEqual({m["params"]["macro"] for m in macros}, {"{$A}", "{$S}"})
        secret = next(m for m in macros if m["params"]["macro"] == "{$S}")
        self.assertEqual(secret["params"]["value"], {"$secret": "snmp"})   # never the value in the plan
        # the profile adds to web1's own entry: its templates stay (Home Linux), its tags get os=linux
        upd = by[("web1", "host.update")]["params"]
        self.assertNotIn("templates", upd)
        self.assertIn({"tag": "os", "value": "linux"}, upd["tags"])
        self.assertNotIn("db1", {o["target"] for o in p.ops})       # in the profile's group but not listed

    def test_unlink_clears_and_is_destructive(self):
        p, _ = self.plan({"hosts": {"web1": {"templates": ["Linux by Zabbix agent"]}}})
        op = p.ops[0]
        self.assertTrue(op["destructive"])
        self.assertEqual(op["params"]["templates_clear"], [{"$template": "Home Linux"}])
        p, _ = self.plan({"hosts": {"web1": {"templates": ["Linux by Zabbix agent"], "unlink": "keep"}}})
        self.assertNotIn("templates_clear", p.ops[0]["params"])

    def test_decommission_and_absent(self):
        p, _ = self.plan({"hosts": {"web1": {"status": "decommissioned"}}})
        op = p.ops[0]
        self.assertEqual(op["params"]["status"], "1")
        self.assertIn("decommissioned", [t["tag"] for t in op["params"]["tags"]])
        p, _ = self.plan({"hosts": {"web1": {"status": "absent"}}})
        self.assertEqual((p.ops[0]["method"], p.ops[0]["params"], p.ops[0]["destructive"]),
                         ("host.delete", ["10001"], True))

    def snmp_data(self):
        data = base_data()
        data["host"][0]["interfaces"].append(
            {"interfaceid": "100012", "type": "2", "main": "1", "useip": "1", "ip": "10.0.0.1", "dns": "",
             "port": "161", "available": "1",
             "details": {"version": "3", "bulk": "0", "securityname": "mon", "securitylevel": "2",
                         "authprotocol": "1", "privprotocol": "0"}})
        return data

    def test_interfaces_go_in_one_host_update(self):   # GitHub issue #309: Zabbix 8.0 has no hostinterface.*
        agent = {"type": "agent", "ip": "10.0.0.1"}
        snmp = {"type": "snmp", "ip": "10.0.0.1", "snmp": {"version": 3, "securitylevel": "authNoPriv"}}
        p, _ = self.plan({"hosts": {"web1": {"interfaces": [agent, snmp]}}}, self.snmp_data())
        self.assertEqual(p.errors, [])
        self.assertEqual(len(p.ops), 1)
        op = p.ops[0]
        self.assertEqual((op["method"], op["destructive"]), ("host.update", False))
        self.assertEqual(op["changes"], ["~ snmp interface 10.0.0.1:161 (details.securitylevel)"])
        ifs = op["params"]["interfaces"]
        self.assertEqual([i["interfaceid"] for i in ifs], ["100011", "100012"])
        self.assertNotIn("details", ifs[0])
        self.assertEqual(ifs[1]["details"], {"version": "3", "securitylevel": "1"})   # bulk left alone (#308)
        self.assertFalse(any(o["method"].startswith("hostinterface.") for o in p.ops))
        zbx_sync.check_ids(op, p)                      # the interface ids are in scope
        # unchanged: nothing planned
        same = {**snmp, "snmp": {"version": 3, "securitylevel": 2, "privprotocol": "DES", "bulk": False}}
        p, _ = self.plan({"hosts": {"web1": {"interfaces": [agent, same]}}}, self.snmp_data())
        self.assertEqual(p.ops, [])
        # a new interface and a removed one: the full list, the removal destructive
        p, _ = self.plan({"hosts": {"web1": {"interfaces": [{"type": "snmp", "ip": "10.0.0.1",
                                                              "snmp": {"version": 3, "securitylevel": 2}}]}}},
                         self.snmp_data())
        op = p.ops[0]
        self.assertTrue(op["destructive"])
        self.assertEqual([i.get("interfaceid") for i in op["params"]["interfaces"]], ["100012"])
        self.assertIn("- agent interface 10.0.0.1:10050 (fails if items use it)", op["changes"])
        p, _ = self.plan({"hosts": {"web1": {"interfaces": [agent, {"type": "jmx", "ip": "10.0.0.1"}]}}})
        op = p.ops[0]
        self.assertEqual(op["changes"], ["+ jmx interface 10.0.0.1:12345"])
        self.assertNotIn("interfaceid", op["params"]["interfaces"][1])
        bad = {**op, "params": {**op["params"], "interfaces": [{"interfaceid": "999"}]}}
        with self.assertRaises(zbx_sync.PlanError):
            zbx_sync.check_ids(bad, p)

    def test_snmp_keys(self):   # GitHub issue #308
        new = zbx_sync.iface_params({"type": "snmp", "ip": "10.0.0.5", "snmp": {"version": 3, "bulk": False,
                                     "authprotocol": "SHA256", "privprotocol": "aes256"}})
        self.assertEqual(new["details"], {"version": "3", "bulk": "0", "securityname": "", "securitylevel": "2",
                                          "authprotocol": "3", "privprotocol": "3"})
        v2 = zbx_sync.iface_params({"type": "snmp", "ip": "10.0.0.5"})
        self.assertEqual(v2["details"], {"version": "2", "bulk": "1", "community": "{$SNMP_COMMUNITY}"})
        for snmp, why in (({"bulky": 1}, "unknown snmp key"), ({"privprotocol": "rot13"}, "not one of"),
                          ({"version": 2, "securityname": "x"}, "only apply to SNMPv3"),
                          ({"version": 3, "authpassphrase": "plain"}, "secret reference"),
                          ({"bulk": "maybe"}, "true or false")):
            with self.assertRaises(zbx_sync.PlanError) as e:
                zbx_sync.iface_params({"type": "snmp", "snmp": snmp})
            self.assertIn(why, str(e.exception))
        p, _ = self.plan({"hosts": {"web1": {"interfaces": [{"type": "snmp", "snmp": {"bulky": 1}}]}}})
        self.assertTrue(any("unknown snmp key" in e for e in p.errors))

    def test_absent_host_closes_the_skills_own_maintenance(self):   # GitHub issue #312
        data = base_data()
        data["maintenance"] = [
            {"maintenanceid": "7", "name": "homelab-manager decommission web1", "hosts": [{"hostid": "10001"}],
             "hostgroups": []},
            {"maintenanceid": "8", "name": "Shared window", "hosts": [{"hostid": "10001"}, {"hostid": "10002"}],
             "hostgroups": []}]
        p, _ = self.plan({"hosts": {"web1": {"status": "absent"}}}, data)
        self.assertEqual([(o["method"], o["params"]) for o in p.ops],
                         [("maintenance.delete", ["7"]), ("host.delete", ["10001"])])
        for o in p.ops:
            zbx_sync.check_ids(o, p)
        data["maintenance"].append({"maintenanceid": "9", "name": "Backup night", "hosts": [{"hostid": "10001"}],
                                    "hostgroups": []})
        p, _ = self.plan({"hosts": {"web1": {"status": "absent"}}}, data)
        self.assertEqual(p.ops, [])
        self.assertTrue(any("only member of maintenance 'Backup night'" in n for n in p.notes))
        data["maintenance"][2]["hostgroups"] = [{"groupid": "100"}]       # a group keeps it alive
        p, _ = self.plan({"hosts": {"web1": {"status": "absent"}}}, data)
        self.assertEqual([o["method"] for o in p.ops], ["maintenance.delete", "host.delete"])

    def test_wrappers(self):
        conf = {"wrappers": {"Home DB": {"group": "Templates/Home/OS", "links": ["Linux by Zabbix agent"],
                                         "macros": {"{$X}": "5"}},
                             "Other Linux": {"group": "Templates/Home/OS"},
                             "Bad": {"group": "Templates/Other"}}}
        p, _ = self.plan(conf)
        self.assertTrue(any(o["method"] == "template.create" and o["target"] == "Home DB" for o in p.ops))
        self.assertTrue(any("not ours" in e for e in p.errors))      # Other Linux lives outside the scope
        self.assertTrue(any("Bad" in e and "template_groups" in e for e in p.errors))

    def test_web_cert_services_sla(self):
        conf = {"hosts": {"web1": {}},
                "web": [{"name": "Site", "host": "web1", "url": "https://site.example/", "tls_expiry_days": 21}],
                "services": [{"name": "Top", "children": ["Leaf"]}, {"name": "Leaf",
                                                                       "problem_tags": [{"tag": "svc", "value": "x"}]}],
                "slas": [{"name": "Core", "slo": 99.9, "service_tags": [{"tag": "svc", "value": "x"}]}]}
        p, _ = self.plan(conf)
        methods = [o["method"] for o in p.ops]
        self.assertIn("httptest.create", methods)
        self.assertEqual(methods.count("item.create"), 2)
        self.assertIn("trigger.create", methods)
        svc = [o["target"] for o in p.ops if o["method"] == "service.create"]
        self.assertEqual(svc, ["Leaf", "Top"])                      # children first
        self.assertIn("sla.create", methods)
        p, _ = self.plan({"web": [{"name": "X", "host": "db9", "url": "https://x/"}]})
        self.assertTrue(any("isn't a managed" in e for e in p.errors))

    def test_admin_objects_and_drule_scope(self):
        conf = {"global_macros": {"{$G}": "1"},
                "objects": {"drule": [{"name": "LAN", "params": {"iprange": "10.0.0.1-254"}},
                                      {"name": "Far", "params": {"iprange": "192.168.9.0/24"}}]}}
        p, _ = self.plan(conf)
        self.assertEqual(p.ops, [])
        self.assertTrue(any("--admin" in n for n in p.notes))
        p, _ = self.plan(conf, admin=True)
        self.assertTrue(all(o["admin"] for o in p.ops))
        self.assertEqual({o["target"] for o in p.ops}, {"{$G}", "LAN"})
        self.assertTrue(any("authorized_ranges" in e for e in p.errors))


    def test_usergroup_frontend_access_and_mfa(self):  # GitHub issue #224
        data = base_data()
        data["usergroup"] = [{"usrgrpid": "7", "name": "Admins", "gui_access": "0", "users_status": "0",
                              "mfa_status": "0", "mfaid": "0"},
                             {"usrgrpid": "8", "name": "API", "gui_access": "0", "users_status": "0",
                              "mfa_status": "0", "mfaid": "0"}]
        data["mfa"] = [{"mfaid": "3", "name": "TOTP"}]
        data["user"] = [{"userid": "1", "username": "Admin", "role": {"name": "Super admin role", "type": "3"},
                         "usrgrps": [{"name": "Admins"}]}]
        conf = {"objects": {"usergroup": [
            {"name": "Admins", "params": {"mfa_status": True, "mfa": "TOTP"}},
            {"name": "API", "params": {"gui_access": "disabled"}}]}}
        p, _ = self.plan(conf, data, admin=True)
        self.assertEqual(p.errors, [])
        ops = {o["target"]: o for o in p.ops}
        self.assertEqual(ops["Admins"]["params"], {"usrgrpid": "7", "mfa_status": "1", "mfaid": "3"})
        self.assertEqual(ops["API"]["params"], {"usrgrpid": "8", "gui_access": "3"})
        self.assertTrue(all(o["admin"] and o["method"] == "usergroup.update" for o in p.ops))
        for o in p.ops:
            zbx_sync.check_ids(o, p)                                                  # ids resolved by the plan
        with self.assertRaises(zbx_sync.PlanError):
            zbx_sync.check_ids({**ops["API"], "params": {"usrgrpid": "99", "gui_access": "3"}}, p)
        for entry, why in (({"name": "Admins", "params": {"users": [{"userid": "1"}]}}, "not managed here"),
                           ({"name": "Admins", "params": {"users_status": 1}}, "not managed here"),
                           ({"name": "Admins", "params": {"gui_access": "disabled"}}, "confirm: true"),
                           ({"name": "Admins", "params": {"mfa": "Duo"}}, "no MFA method 'Duo'"),
                           ({"name": "Nope", "params": {"gui_access": "internal"}}, "no such user group"),
                           ({"name": "API", "absent": True}, "never deleted")):
            p, _ = self.plan({"objects": {"usergroup": [entry]}}, data, admin=True)
            self.assertEqual(p.ops, [], entry)
            self.assertTrue(any(why in e for e in p.errors), (entry, p.errors))
        p, _ = self.plan({"objects": {"usergroup": [{"name": "Admins", "confirm": True,
                                                     "params": {"gui_access": "disabled"}}]}}, data, admin=True)
        self.assertEqual([o["params"]["gui_access"] for o in p.ops], ["3"])
        data["usergroup"][0].update(mfa_status="1", mfaid="3")
        p, _ = self.plan({"objects": {"usergroup": [{"name": "Admins", "params": {"mfa_status": "enabled",
                                                                                "mfa": "TOTP"}}]}}, data, admin=True)
        self.assertEqual(p.ops, [])                                                    # already so
        data["mfa"] = []
        p, _ = self.plan({"objects": {"usergroup": [{"name": "API", "params": {"mfa_status": True}}]}}, data,
                         admin=True)
        self.assertTrue(any("no MFA method on the server yet" in e for e in p.errors))
        c = FakeZabbix(data, version="6.4.0")
        st = zbx_sync.read_state(c, c)
        self.assertNotIn("mfa.get", c.calls)
        p = zbx_sync.build_plan(CFG, {"objects": {"usergroup": [{"name": "API", "params": {"mfa_status": True}}]}},
                                st, INV, admin=True)
        self.assertTrue(any("Zabbix 7.0" in e for e in p.errors))


PSK = "0123456789abcdef0123456789abcdef0123456789abcdef"
PSK_CFG = {**CFG, "zabbix": {**CFG["zabbix"], "agent": {"psk_identity": "PSK home", "psk_secret": "zabbix-psk"}},
           "secrets": {**CFG["secrets"], "zabbix-psk": {"service": "z", "kind": "env", "env": "ZABBIX_PSK"}}}


class EncryptionTests(unittest.TestCase):   # GitHub issue #230
    def plan(self, conf, data=None, cfg=PSK_CFG, admin=False, rotate=False):
        c = FakeZabbix(data)
        st = zbx_sync.read_state(c, c if admin else None)
        return zbx_sync.build_plan(cfg, conf, st, INV, admin=admin, rotate_psk=rotate)

    def data(self, connect="1", accept="1"):
        d = base_data()
        d["host"][0].update(tls_connect=connect, tls_accept=accept)
        return d

    def test_numeric_values(self):
        want = zbx_sync.encryption_want(PSK_CFG, "x", {"connect": "psk", "accept": ["unencrypted", "psk"]})
        self.assertEqual((want["connect"], want["accept"]), ("2", "3"))
        self.assertEqual((want["identity"], want["secret"]), ("PSK home", "zabbix-psk"))   # zabbix.agent defaults
        want = zbx_sync.encryption_want(PSK_CFG, "x", {"accept": "psk", "psk_identity": "own", "psk_secret": "snmp"})
        self.assertEqual((want["connect"], want["accept"], want["identity"], want["secret"]), (None, "2", "own", "snmp"))
        want = zbx_sync.encryption_want(CFG, "x", {})
        self.assertEqual((want["connect"], want["accept"]), (None, None))                  # left out: left alone
        self.assertEqual(zbx_sync.encryption_want(CFG, "x", {"accept": ["unencrypted"]})["accept"], "1")
        self.assertTrue(zbx_sync.uses_psk("1", "3"))
        self.assertTrue(zbx_sync.uses_psk("2", "1"))
        self.assertFalse(zbx_sync.uses_psk("1", "1"))
        self.assertEqual(zbx_sync.tls_label("3", True), "unencrypted+psk")
        self.assertEqual(zbx_sync.tls_label("2"), "psk")
        for bad in ({"connect": "cert"}, {"accept": []}, {"accept": ["certificate"]}, {"tls_psk": "x"}, "psk"):
            with self.assertRaises(zbx_sync.PlanError):
                zbx_sync.encryption_want(PSK_CFG, "x", bad)
        with self.assertRaises(zbx_sync.PlanError):
            zbx_sync.encryption_want(PSK_CFG, "autoregistration", {"connect": "psk"}, host=False)

    def test_update_and_new_host_write_identity_and_secret_reference(self):
        conf = {"defaults": {"encryption": {"accept": ["unencrypted", "psk"]}},
                "hosts": {"web1": {}, "new1": {"groups": ["Home/KVM"], "encryption": {"connect": "psk",
                                                                                      "accept": ["psk"]}}}}
        p = self.plan(conf, self.data())
        self.assertEqual(p.errors, [])
        by = {o["target"]: o for o in p.ops}
        self.assertEqual(by["web1"]["params"], {"hostid": "10001", "tls_connect": "1", "tls_accept": "3",
                                                "tls_psk_identity": "PSK home",
                                                "tls_psk": {"$secret": "zabbix-psk"}})
        self.assertIn("encryption accept unencrypted → unencrypted+psk", by["web1"]["changes"])
        self.assertIn("writes PSK identity 'PSK home' and PSK (from secret zabbix-psk)", by["web1"]["changes"])
        create = by["new1"]["params"]
        self.assertEqual((create["tls_connect"], create["tls_accept"], create["tls_psk"]),
                         ("2", "2", {"$secret": "zabbix-psk"}))
        self.assertIn("encryption connect psk, accept psk", by["new1"]["changes"])
        self.assertEqual(zbx_sync.plan_secrets(p.ops), ["zabbix-psk"])
        text = zbx_sync.plan_text(p)
        self.assertIn("PSK (from secret zabbix-psk)", text)
        for blob in (text, json.dumps(p.ops), zbx_sync.fingerprint(p.ops)):
            self.assertNotIn(PSK, blob)
        # the server already accepts both: nothing to do (the PSK isn't readable, so it isn't compared) …
        p = self.plan({"hosts": {"web1": {"encryption": {"accept": ["unencrypted", "psk"]}}}}, self.data("1", "3"))
        self.assertEqual(p.ops, [])
        # … unless --rotate-psk: identity and PSK only
        p = self.plan({"hosts": {"web1": {"encryption": {"accept": ["unencrypted", "psk"]}}}}, self.data("1", "3"),
                      rotate=True)
        self.assertEqual(p.ops[0]["params"], {"hostid": "10001", "tls_psk_identity": "PSK home",
                                              "tls_psk": {"$secret": "zabbix-psk"}})
        self.assertIn("(--rotate-psk)", p.ops[0]["changes"][-1])
        # the last step of a rollout: connect with PSK, accept only PSK
        p = self.plan({"hosts": {"web1": {"encryption": {"connect": "psk", "accept": "psk"}}}}, self.data("1", "3"))
        self.assertIn("encryption connect unencrypted → psk, accept unencrypted+psk → psk", p.ops[0]["changes"])
        # accept left out stays as the host has it; back to unencrypted needs no PSK
        p = self.plan({"hosts": {"web1": {"encryption": {"connect": "unencrypted"}}}}, self.data("2", "1"), cfg=CFG)
        self.assertEqual(p.ops[0]["params"], {"hostid": "10001", "tls_connect": "1", "tls_accept": "1"})
        # connect left out stays too: a host already on PSK isn't downgraded by an accept-only default
        p = self.plan({"defaults": {"encryption": {"accept": ["unencrypted", "psk"]}}, "hosts": {"web1": {}}},
                      self.data("2", "2"))
        self.assertEqual(p.ops[0]["params"]["tls_connect"], "2")
        self.assertEqual(p.ops[0]["changes"][0], "encryption accept psk → unencrypted+psk")
        self.assertEqual(self.plan({"hosts": {"web1": {"encryption": {}}}}, self.data("2", "2"), cfg=CFG).ops, [])

    def test_missing_psk_settings_are_plan_errors(self):
        conf = {"hosts": {"web1": {"encryption": {"connect": "psk"}}}}
        p = self.plan(conf, self.data(), cfg=CFG)
        self.assertEqual(p.ops, [])
        self.assertTrue(any("psk_identity and psk_secret" in e for e in p.errors), p.errors)
        p = self.plan({"hosts": {"web1": {"encryption": {"connect": "psk", "psk_secret": "nope"}}}}, self.data())
        self.assertTrue(any("'nope' is not defined" in e for e in p.errors), p.errors)
        p = self.plan({"hosts": {"new1": {"groups": ["Home/KVM"], "encryption": {"accept": "psk"}}}}, cfg=CFG)
        self.assertEqual(p.ops, [])                                         # no host without its PSK
        self.assertTrue(any("hosts.new1.encryption" in e for e in p.errors))
        p = self.plan({"hosts": {"web1": {"encryption": {"connect": "certificate"}}}}, self.data())
        self.assertTrue(any("connect is unencrypted or psk" in e for e in p.errors))
        # unchanged PSK hosts plan nothing even without the PSK settings (what init-config writes)
        p = self.plan({"hosts": {"web1": {"encryption": {"connect": "psk", "accept": ["psk"]}}}}, self.data("2", "2"),
                      cfg=CFG)
        self.assertEqual((p.ops, p.errors), ([], []))

    def test_init_config_records_psk_hosts_only(self):
        self.assertEqual(zbx_sync.init_encryption({"tls_connect": "2", "tls_accept": "3"}),
                         {"connect": "psk", "accept": ["unencrypted", "psk"]})
        self.assertEqual(zbx_sync.init_encryption({"tls_connect": "1", "tls_accept": "2"}),
                         {"connect": "unencrypted", "accept": ["psk"]})
        for h in ({"tls_connect": "1", "tls_accept": "1"}, {}, {"tls_connect": "4", "tls_accept": "4"},
                  {"tls_connect": "2", "tls_accept": "6"}):
            self.assertIsNone(zbx_sync.init_encryption(h), h)

    def test_autoregistration(self):
        data = base_data()
        data["autoregistration"] = {"tls_accept": "1"}
        conf = {"autoregistration": {"accept": ["unencrypted", "psk"]}}
        p = self.plan(conf, data)
        self.assertEqual(p.ops, [])
        self.assertTrue(any("autoregistration" in n and "--admin" in n for n in p.notes))
        p = self.plan(conf, data, admin=True)
        self.assertEqual(p.errors, [])
        op = p.ops[0]
        self.assertEqual((op["method"], op["admin"]), ("autoregistration.update", True))
        self.assertEqual(op["params"], {"tls_accept": "3", "tls_psk_identity": "PSK home",
                                        "tls_psk": {"$secret": "zabbix-psk"}})
        zbx_sync.check_ids(op, p)
        self.assertNotIn(PSK, zbx_sync.plan_text(p))
        data["autoregistration"] = {"tls_accept": "3"}
        self.assertEqual(self.plan(conf, data, admin=True).ops, [])
        p = self.plan(conf, data, admin=True, rotate=True)
        self.assertEqual(set(p.ops[0]["params"]), {"tls_psk_identity", "tls_psk"})
        p = self.plan(conf, data, cfg=CFG, admin=True, rotate=True)
        self.assertTrue(any("psk_identity and psk_secret" in e for e in p.errors))

        class NoRights(FakeZabbix):
            def call(self, method, params=None):
                if method == "autoregistration.get":
                    raise zbxlib.ZabbixError("No permissions to call \"autoregistration.get\".")
                return super().call(method, params)
        c = NoRights(data)
        p = zbx_sync.build_plan(PSK_CFG, conf, zbx_sync.read_state(c, c), INV, admin=True)
        self.assertTrue(any("Super admin" in e for e in p.errors), p.errors)
        p = zbx_sync.build_plan(PSK_CFG, {}, zbx_sync.read_state(c, c), INV, admin=True)
        self.assertEqual(p.errors, [])                                      # only when config.yaml asks for it


class ApplyTests(unittest.TestCase):
    def setUp(self):
        self.d = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, self.d)
        (self.d / "zabbix").mkdir()
        self.cfg = {**CFG, "_root": str(self.d)}

    def write_conf(self, conf):
        (self.d / "zabbix" / "config.yaml").write_text(json.dumps(conf))   # JSON is YAML

    def test_resolve_and_run(self):
        conf = {"host_groups": ["Home/New"],
                "hosts": {"new1": {"groups": ["Home/New"], "templates": ["Home Linux"],
                                   "macros": {"{$S}": {"secret": "snmp"}}}}}
        self.write_conf(conf)
        c = FakeZabbix(role="rw")
        plan, _ = zbx_sync.compute(self.cfg, c, None, INV, False)
        self.assertTrue(any("needs the admin token" in e for e in plan.errors))   # GitHub issue #245
        self.assertFalse(any("don't exist" in e for e in plan.errors))            # said once, not per host
        plan, st = zbx_sync.compute(self.cfg, c, c, INV, True)
        self.assertEqual(plan.errors, [])
        res = zbx_sync.Resolver(c, st, self.cfg, env={"SNMP_COMMUNITY": "s3cret"})
        for o in plan.ops:
            zbx_sync.check_ids(o, plan)
            res.created(o, c.call(o["method"], res(o["params"])))
        methods = [m for m, _ in c.writes]
        self.assertEqual(methods, ["hostgroup.create", "host.create", "usermacro.create"])
        create = c.writes[1][1]
        self.assertEqual(create["groups"], [{"groupid": "90001"}])       # the group created first
        self.assertEqual(create["templates"], [{"templateid": "501"}])
        macro = c.writes[2][1]
        self.assertEqual(macro["hostid"], "90002")
        self.assertEqual(macro["value"], "s3cret")

    def run_apply(self, conf, data, tamper=None):
        """plan + apply of conf on data: (exit code, writes, stdout, stderr). tamper(ops) edits the rebuilt plan."""
        import argparse
        from unittest import mock
        self.write_conf(conf)
        clients = []

        def connect(cfg, role="ro", env=None):
            clients.append(FakeZabbix(data, role=role))
            return clients[-1]

        build = zbx_sync.build_plan

        def built(*a, **k):
            plan = build(*a, **k)
            if tamper:
                tamper(plan.ops)
            return plan
        out, err = io.StringIO(), io.StringIO()
        with mock.patch.object(zbxlib, "connect", connect), mock.patch.object(zbx_sync, "build_plan", built), \
                mock.patch.object(zabbix_api, "inventory", lambda root, cfg: INV), \
                contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            self.assertEqual(zbx_sync.cmd_plan(argparse.Namespace(out=None, admin=False, rotate_psk=False), self.cfg), 0)
            try:
                rc = zbx_sync.cmd_apply(argparse.Namespace(plan_file=str(self.d / "zabbix" / "plan.json")), self.cfg)
            except hmlib.ConfigError as e:
                rc = str(e)
        return rc, clients[-1].writes, out.getvalue(), err.getvalue()

    def macro_data(self):
        data = base_data()
        data["host"][0]["macros"] = [
            {"hostmacroid": "71", "macro": "{$A}", "value": "1", "type": "0", "description": ""},
            {"hostmacroid": "72", "macro": "{$B}", "value": "1", "type": "0", "description": ""}]
        return data

    def test_host_macro_update_and_delete_name_the_macro_id(self):  # GitHub issue #362
        rc, writes, out, err = self.run_apply({"hosts": {"web1": {"macros": {"{$A}": "2"}}}}, self.macro_data())
        self.assertEqual((rc, err), (0, ""))
        self.assertEqual(writes, [("usermacro.update", {"hostmacroid": "71", "value": "2", "type": "0",
                                                        "description": ""}),
                                  ("usermacro.delete", ["72"])])

    def test_missing_or_foreign_id_stops_apply_before_the_first_write(self):  # GitHub issue #362
        conf = {"hosts": {"web1": {"macros": {"{$A}": "2"}}}}
        for i, bad in ((0, None), (0, ""), (0, "999"), (1, None)):
            def tamper(ops):
                if i == 0:
                    ops[0]["params"]["hostmacroid"] = bad
                else:
                    ops[1]["params"] = [bad]
            rc, writes, _, _ = self.run_apply(conf, self.macro_data(), tamper)
            self.assertIn("not in the managed scope", str(rc), (i, bad))
            self.assertIn("nothing was applied", str(rc))
            self.assertEqual(writes, [], (i, bad))

    def test_psk_resolves_at_apply_and_must_be_hex(self):  # GitHub issue #230
        cfg = {**PSK_CFG, "_root": str(self.d)}
        self.write_conf({"hosts": {"web1": {"encryption": {"connect": "psk", "accept": ["unencrypted", "psk"]}}}})
        c = FakeZabbix(role="rw")
        plan, st = zbx_sync.compute(cfg, c, None, INV, False)
        self.assertEqual(plan.errors, [])
        res = zbx_sync.Resolver(c, st, cfg, env={"ZABBIX_PSK": PSK})
        op = plan.ops[0]
        zbx_sync.check_psk(op, res)
        zbx_sync.check_ids(op, plan)
        c.call(op["method"], res(op["params"]))
        self.assertEqual(c.writes, [("host.update", {"hostid": "10001", "tls_connect": "2", "tls_accept": "3",
                                                     "tls_psk_identity": "PSK home", "tls_psk": PSK})])
        for bad in ("not-hex-" * 5, "abc123"):
            with self.assertRaises(zbx_sync.PlanError) as cm:
                zbx_sync.check_psk(op, zbx_sync.Resolver(c, st, cfg, env={"ZABBIX_PSK": bad}))
            self.assertNotIn(bad, str(cm.exception))
        with self.assertRaises(zbx_sync.PlanError):
            zbx_sync.check_psk(op, zbx_sync.Resolver(c, st, cfg, env={}))

    def test_rotate_psk_is_saved_with_the_plan_and_rebuilt_by_apply(self):  # GitHub issue #230
        import argparse
        from unittest import mock
        cfg = {**PSK_CFG, "_root": str(self.d)}
        self.write_conf({"hosts": {"web1": {"encryption": {"accept": ["unencrypted", "psk"]}}}})
        data = base_data()
        data["host"][0].update(tls_connect="1", tls_accept="3")
        clients = []

        def connect(cfg, role="ro", env=None):
            clients.append(FakeZabbix(data, role=role))
            return clients[-1]

        plan_args = dict(out=None, admin=False, rotate_psk=False)
        with mock.patch.object(zbxlib, "connect", connect), \
                mock.patch.object(zabbix_api, "inventory", lambda root, cfg: INV), \
                mock.patch.dict("os.environ", {"ZABBIX_PSK": PSK}), \
                contextlib.redirect_stdout(io.StringIO()) as out:
            self.assertEqual(zbx_sync.cmd_plan(argparse.Namespace(**plan_args), cfg), 0)
            self.assertIn("No changes", out.getvalue())
            self.assertEqual(zbx_sync.cmd_plan(argparse.Namespace(**{**plan_args, "rotate_psk": True}), cfg), 0)
            saved = json.loads((self.d / "zabbix" / "plan.json").read_text())
            self.assertTrue(saved["rotate_psk"])
            self.assertNotIn(PSK, json.dumps(saved))
            self.assertIn("with_secrets.py zabbix-rw zabbix-psk --", out.getvalue())
            self.assertEqual(zbx_sync.cmd_apply(argparse.Namespace(plan_file=str(self.d / "zabbix" / "plan.json")),
                                                cfg), 0)
        self.assertEqual(clients[-1].writes, [("host.update", {"hostid": "10001", "tls_psk_identity": "PSK home",
                                                               "tls_psk": PSK})])
        self.assertNotIn(PSK, out.getvalue())

    def test_plan_out_outside_the_repo_names_the_absolute_path(self):  # GitHub issue #307
        import argparse
        import tempfile
        from unittest import mock
        cfg = {**PSK_CFG, "_root": str(self.d)}
        self.write_conf({"hosts": {"web1": {"encryption": {"accept": ["unencrypted", "psk"]}}}})
        data = base_data()
        data["host"][0].update(tls_connect="1", tls_accept="3")
        with tempfile.TemporaryDirectory() as other:
            target = Path(other) / "sub" / "plan.json"
            with mock.patch.object(zbxlib, "connect", lambda cfg, role="ro", env=None: FakeZabbix(data, role=role)), \
                    mock.patch.object(zabbix_api, "inventory", lambda root, cfg: INV), \
                    mock.patch.dict("os.environ", {"ZABBIX_PSK": PSK}), \
                    contextlib.redirect_stdout(io.StringIO()) as out:
                args = argparse.Namespace(out=str(target), admin=False, rotate_psk=True)
                self.assertEqual(zbx_sync.cmd_plan(args, cfg), 0)
            self.assertTrue(target.exists())
            self.assertIn(f"apply {target.resolve()}", out.getvalue())

    def test_missing_secret_fails_before_writes(self):
        res = zbx_sync.Resolver(FakeZabbix(role="rw"), zbx_sync.read_state(FakeZabbix()), self.cfg, env={})
        with self.assertRaises(zbx_sync.PlanError):
            res({"$secret": "snmp"})

    def test_check_ids_refuses_foreign_ids(self):
        p = zbx_sync.Plan()
        p.allow("host", "10001")
        zbx_sync.check_ids({"kind": "host", "target": "x", "action": "update", "method": "host.update",
                            "params": {"hostid": "10001"}}, p)
        for op in ({"kind": "host", "target": "x", "action": "update", "method": "host.update",
                    "params": {"hostid": "10003"}},
                   {"kind": "host", "target": "x", "action": "delete", "method": "host.delete", "params": ["10003"]},
                   {"kind": "web", "target": "x", "action": "create", "method": "httptest.create",
                    "params": {"hostid": "10003"}}):
            with self.assertRaises(zbx_sync.PlanError):
                zbx_sync.check_ids(op, p)

    def test_fingerprint_detects_edits(self):
        ops = [{"kind": "host", "action": "update", "params": {"hostid": "1"}}]
        f = zbx_sync.fingerprint(ops)
        ops[0]["params"]["hostid"] = "2"
        self.assertNotEqual(f, zbx_sync.fingerprint(ops))


if __name__ == "__main__":
    unittest.main()


class OpsTests(unittest.TestCase):
    """maintenance, gate and ack (GitHub issues #169, #170): only managed hosts, windows that end by themselves."""

    def setUp(self):
        self.c = FakeZabbix(role="rw")
        self.patches = [(zbxlib, "connect", lambda cfg, role="ro", env=None: self.c),
                        (zabbix_api, "inventory", lambda root, cfg: copy.deepcopy(INV))]
        self.saved = [(m, n, getattr(m, n)) for m, n, _ in self.patches]
        for m, n, f in self.patches:
            setattr(m, n, f)

    def tearDown(self):
        for m, n, f in self.saved:
            setattr(m, n, f)

    def args(self, **kw):
        import argparse
        base = {"action": "start", "hosts": [], "groups": [], "guests_of": None, "hours": None, "name": None, "phase": "pre",
                "min": None, "since": None, "settle": 0, "host": None, "message": "", "commit": None, "close": False,
                "older_than": None, "apply": False}
        return argparse.Namespace(**{**base, **kw})

    def problem(self, eventid, hostid, severity="4", manual_close="0", clock=1000, acked="0"):
        self.c.data["problem"].append({"eventid": eventid, "objectid": "t" + eventid, "name": "Disk full",
                                       "severity": severity, "clock": str(clock), "acknowledged": acked,
                                       "suppressed": "0", "_hostids": [hostid]})
        self.c.data["trigger"].append({"triggerid": "t" + eventid, "manual_close": manual_close,
                                       "hosts": [{"hostid": hostid}]})

    def test_window_only_for_managed_hosts_and_ends_by_itself(self):
        with _quiet():
            zbx_ops.cmd_maintenance(self.args(hosts=["web1", "new1"], name="patch web1", hours=2), CFG)
        (method, params), = self.c.writes
        self.assertEqual(method, "maintenance.create")
        self.assertEqual(params["name"], "homelab-manager patch web1")
        self.assertEqual(params["hosts"], [{"hostid": "10001"}])          # new1 is not in Zabbix
        self.assertLessEqual(params["active_till"] - params["active_since"], 2 * 3600 + 60)
        with self.assertRaises(hmlib.ConfigError):
            zbx_ops.cmd_maintenance(self.args(hosts=["web1"], hours=48), CFG)

    def test_prune_removes_only_ended_windows_the_skill_opened(self):   # GitHub issue #348
        now = int(time.time())
        mine = "Opened by homelab-manager for a patch run; ends by itself."

        def win(i, name, since, till, desc=mine):
            return {"maintenanceid": i, "name": name, "description": desc, "active_since": str(since),
                    "active_till": str(till), "hosts": [{"hostid": "10001"}]}
        self.c.data["maintenance"] = [
            win("1", "homelab-manager patch old", now - 9 * 86400, now - 8 * 86400),
            win("2", "homelab-manager patch hours ago", now - 7200, now - 3600),
            win("3", "homelab-manager patch running", now - 60, now + 3600),
            win("4", "homelab-manager patch planned", now + 3600, now + 7200),
            win("5", "Backup night", now - 9 * 86400, now - 8 * 86400, ""),
            win("6", "homelab-manager odd", now - 9 * 86400, now - 8 * 86400, "Someone else's note")]
        roles = []
        zbxlib.connect = lambda cfg, role="ro", env=None: roles.append(role) or self.c   # tearDown restores it
        with contextlib.redirect_stdout(io.StringIO()) as out:
            zbx_ops.cmd_maintenance(self.args(action="prune", older_than=None), CFG)
        self.assertEqual((self.c.writes, roles), ([], ["ro"]))             # a preview writes nothing, ro token
        self.assertIn("homelab-manager patch old: ended", out.getvalue())
        self.assertIn("1 ended window(s) would be deleted; 5 other", out.getvalue())
        with contextlib.redirect_stdout(io.StringIO()) as out:
            zbx_ops.cmd_maintenance(self.args(action="prune", older_than=None, apply=True), CFG)
        self.assertEqual(self.c.writes, [("maintenance.delete", ["1"])])   # default 1 day: not the one ended hours ago
        self.assertEqual(roles, ["ro", "rw"])
        self.assertIn("Deleted 1 ended window(s)", out.getvalue())
        self.c.writes.clear()
        with contextlib.redirect_stdout(io.StringIO()):
            zbx_ops.cmd_maintenance(self.args(action="prune", older_than=0, apply=True), CFG)
        self.assertEqual(self.c.writes, [("maintenance.delete", ["1", "2"])])   # 0: every ended window of ours

    def test_prune_with_nothing_to_prune(self):   # GitHub issue #348
        now = int(time.time())
        self.c.data["maintenance"] = [{"maintenanceid": "3", "name": "homelab-manager patch running",
                                       "description": "Opened by homelab-manager", "active_since": str(now - 60),
                                       "active_till": str(now + 3600), "hosts": []}]
        with contextlib.redirect_stdout(io.StringIO()) as out:
            zbx_ops.cmd_maintenance(self.args(action="prune", older_than=0, apply=True), CFG)
        self.assertEqual(self.c.writes, [])
        self.assertIn("No ended maintenance window to prune", out.getvalue())

    def test_group_windows_cover_subgroups_and_refuse_empty(self):  # GitHub issue #196
        self.c.data["hostgroup"] = [
            {"groupid": "100", "name": "Home/KVM", "hosts": [{"hostid": "10001"}, {"hostid": "10004"}]},
            {"groupid": "103", "name": "Home", "hosts": []},                  # a site parent holds no host
            {"groupid": "104", "name": "Home/LXC/Win", "hosts": [{"hostid": "10009"}]},
            {"groupid": "105", "name": "Homer", "hosts": [{"hostid": "10008"}]},    # not under Home
            {"groupid": "106", "name": "Empty", "hosts": []},
            {"groupid": "101", "name": "Linux servers", "hosts": [{"hostid": "10002"}]}]
        with contextlib.redirect_stdout(io.StringIO()) as out:
            zbx_ops.cmd_maintenance(self.args(groups=["Home"], name="site home", hours=2), CFG)
        (method, params), = self.c.writes
        self.assertEqual(method, "maintenance.create")
        self.assertEqual(params["groups"], [{"groupid": "100"}, {"groupid": "103"}, {"groupid": "104"}])
        self.assertEqual(params["hosts"], [])
        self.assertIn("open for 3 host(s)", out.getvalue())
        cfg = copy.deepcopy(CFG)
        cfg["zabbix"]["managed_scope"]["host_groups"] += ["Empty"]
        with self.assertRaises(hmlib.ConfigError) as e:
            zbx_ops.cmd_maintenance(self.args(groups=["Empty"], hours=2), cfg)
        self.assertIn("hold no host", str(e.exception))
        for groups, msg in ((["Linux servers"], "outside zabbix.managed_scope.host_groups"), (["Nope"], "no host group Nope")):
            with self.assertRaises(hmlib.ConfigError) as e:
                zbx_ops.cmd_maintenance(self.args(groups=groups, hours=2), CFG)
            self.assertIn(msg, str(e.exception))
        self.assertEqual(len(self.c.writes), 1)

    def test_standalone_node_window_adds_site_groups_and_names_loose_hosts(self):  # GitHub issue #196
        d = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, d)
        (d / "discovery").mkdir()
        (d / "discovery/pve-patch.json").write_text(json.dumps({"sites": {"default": {"pve1": {
            "node": "pve1", "standalone": True, "site": "",
            "guests": [{"name": "web1", "action": "stop"}, {"name": "win1", "action": "stop"},
                       {"name": "rtr", "action": "keep"}]}}}}))
        self.c.data["host"].append(host("10009", "win1.home.arpa", ["Home/Win"], []))
        self.c.data["hostgroup"] = [{"groupid": "100", "name": "Home/KVM", "hosts": [{"hostid": "10001"}]},
                                    {"groupid": "107", "name": "Home/Win", "hosts": [{"hostid": "10009"}]}]
        cfg = {**copy.deepcopy(CFG), "_root": str(d)}
        with contextlib.redirect_stdout(io.StringIO()) as out:
            zbx_ops.cmd_maintenance(self.args(guests_of="pve1", name="patch pve1", hours=2), cfg)
        self.assertIn("set zabbix.site_groups", out.getvalue())
        self.assertIn("WARNING: Zabbix host(s) win1.home.arpa match no inventory host", out.getvalue())
        self.assertNotIn("groups", self.c.writes[-1][1])
        cfg["zabbix"]["site_groups"] = {"default": ["Home"]}
        self.c.data["hostgroup"].append({"groupid": "103", "name": "Home", "hosts": []})
        with contextlib.redirect_stdout(io.StringIO()) as out:
            zbx_ops.cmd_maintenance(self.args(guests_of="pve1", name="patch pve1b", hours=2), cfg)
        params = self.c.writes[-1][1]
        self.assertEqual(params["groups"], [{"groupid": "100"}, {"groupid": "103"}, {"groupid": "107"}])
        self.assertIn("site groups Home (zabbix.site_groups) are in the window", out.getvalue())
        self.assertNotIn("WARNING", out.getvalue())                         # the group window covers win1
        self.assertEqual(zbx_ops.guests_of(d, "pve1")[0], ["web1", "win1", "rtr"])   # kept guests go down too

    def test_report_flags_site_groups_that_mute_nothing(self):  # GitHub issue #196
        self.c.data["hostgroup"] = [{"groupid": "100", "name": "Home/KVM", "hosts": [{"hostid": "10001"}]},
                                    {"groupid": "110", "name": "Off", "hosts": []}]
        cfg = {**copy.deepcopy(CFG), "sites": [{"name": "home"}, {"name": "off", "ranges": ["10.0.0.0/24"]}]}
        cfg["zabbix"]["site_groups"] = {"home": ["Home"], "off": ["Off"]}
        s = {"z": zbxlib.settings(cfg), "managed": {"web1": base_data()["host"][0]}}
        orig = hmlib.load_ansible
        hmlib.load_ansible = lambda root: (copy.deepcopy(INV), "")
        try:
            got = zbx_reports.site_group_findings(self.c, cfg, s)
        finally:
            hmlib.load_ansible = orig
        self.assertIn("site off: Off hold no host — a window on them would mute nothing", got)
        self.assertIn("web1 (site off) is in Home/KVM, outside its site groups Off", got)

    def test_stop_deletes_only_its_own_window(self):
        self.c.data["maintenance"] = [{"maintenanceid": "7", "name": "homelab-manager patch web1", "hosts": []}]
        with _quiet():
            zbx_ops.cmd_maintenance(self.args(action="stop", name="patch web1"), CFG)
        self.assertEqual(self.c.writes, [("maintenance.delete", ["7"])])

    def test_stop_takes_the_name_as_list_shows_it(self):
        self.c.data["maintenance"] = [{"maintenanceid": "7", "name": "homelab-manager patch web1", "hosts": []}]
        with _quiet():
            zbx_ops.cmd_maintenance(self.args(action="stop", name="homelab-manager patch web1"), CFG)
        self.assertEqual(self.c.writes, [("maintenance.delete", ["7"])])

    def window(self, since_min, till_min, hosts=("10001",), groups=()):   # GitHub issue #365
        """One window of a patch run, its times in minutes from now (whole minutes, as Zabbix stores them)."""
        now = int(time.time()) // 60 * 60
        self.c.data["maintenance"] = [{
            "maintenanceid": "7", "name": "homelab-manager patch web1", "active_since": str(now + since_min * 60),
            "active_till": str(now + till_min * 60), "hosts": [{"hostid": h} for h in hosts],
            "hostgroups": [{"groupid": g} for g in groups]}]
        return now

    def stop(self, settle="config", minutes=None):
        cfg = copy.deepcopy(CFG)
        if minutes is not None:
            cfg["zabbix"]["maintenance_settle_minutes"] = minutes
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            self.assertEqual(zbx_ops.cmd_maintenance(
                self.args(action="stop", name="patch web1", settle_minutes=settle), cfg), 0)
        return out.getvalue()

    def assert_one_period(self, params):
        """The time period covers exactly the window, and is one the API takes (at least 5 minutes)."""
        (tp,) = params["timeperiods"]
        self.assertEqual((tp["timeperiod_type"], tp["start_date"], tp["start_date"] + tp["period"]),
                         (0, params["active_since"], params["active_till"]))
        self.assertGreaterEqual(tp["period"], 300)

    def test_passed_gate_shortens_the_window_to_the_settle_time(self):   # GitHub issue #365
        now = self.window(-20, 100)
        self.assertIn("stays open until", self.stop())                   # key unset: 15 minutes
        (method, params), = self.c.writes
        self.assertEqual((method, params["maintenanceid"]), ("maintenance.update", "7"))
        self.assertTrue(15 * 60 <= params["active_till"] - now <= 17 * 60, params)
        self.assertEqual(params["active_since"], now - 20 * 60)
        self.assertNotIn("hosts", params)                                # members stay as they are
        self.assert_one_period(params)
        self.c.writes.clear()
        self.stop(minutes=30)
        self.assertTrue(30 * 60 <= self.c.writes[0][1]["active_till"] - now <= 32 * 60)
        self.c.writes.clear()
        self.stop(settle="5", minutes=30)                                # --settle-minutes 5 wins over the config
        self.assertTrue(5 * 60 <= self.c.writes[0][1]["active_till"] - now <= 7 * 60)

    def test_settling_a_short_run_keeps_the_api_minimum_period(self):    # GitHub issue #365
        now = self.window(0, 120)
        self.stop(minutes=1)
        (_, params), = self.c.writes
        self.assertLessEqual(params["active_till"] - now, 3 * 60)        # it starts earlier, it doesn't end later
        self.assert_one_period(params)

    def test_settling_never_extends_a_window(self):                      # GitHub issue #365
        self.window(-110, 10)
        self.assertIn("stays open until", self.stop())
        self.assertEqual(self.c.writes, [])

    def test_failed_gate_settle_zero_or_an_ended_window_closes_at_once(self):   # GitHub issue #365
        for settle, minutes, till in ((None, 15, 100), ("config", 0, 100), ("0", 15, 100), ("config", 15, -5)):
            self.window(-20, till)
            self.c.writes.clear()
            self.assertIn("Closed", self.stop(settle, minutes))
            self.assertEqual(self.c.writes, [("maintenance.delete", ["7"])], (settle, minutes, till))

    def test_bad_settle_time_writes_nothing(self):                       # GitHub issue #365
        self.window(-20, 100)
        for bad in (-1, "soon", 100000, "nan"):
            with self.assertRaises(hmlib.ConfigError):
                self.stop(minutes=bad)
        with self.assertRaises(hmlib.ConfigError):
            zbx_ops.cmd_maintenance(self.args(hosts=["web1"], settle_minutes="5"), CFG)
        self.assertEqual(self.c.writes, [])

    def test_start_replaces_an_ended_window_and_joins_an_open_one(self):   # GitHub issue #365
        self.window(-60, -5, hosts=["10002"], groups=["100"])
        with _quiet():
            zbx_ops.cmd_maintenance(self.args(hosts=["web1"], name="patch web1", hours=2), CFG)
        (method, params), = self.c.writes
        self.assertEqual((method, params["maintenanceid"]), ("maintenance.update", "7"))
        self.assertEqual((params["hosts"], params["groups"]), ([{"hostid": "10001"}], []))
        self.assert_one_period(params)
        self.window(-60, 10, hosts=["10002"], groups=["100"])            # open or settling: its hosts stay muted
        self.c.writes.clear()
        with _quiet():
            zbx_ops.cmd_maintenance(self.args(hosts=["web1"], name="patch web1", hours=2), CFG)
        (_, params), = self.c.writes
        self.assertEqual(params["hosts"], [{"hostid": "10001"}, {"hostid": "10002"}])
        self.assertEqual(params["groups"], [{"groupid": "100"}])

    def test_start_never_doubles_the_prefix(self):
        with _quiet():
            zbx_ops.cmd_maintenance(self.args(hosts=["web1"], name="homelab-manager patch web1", hours=2), CFG)
        created = [w for w in self.c.writes if w[0] == "maintenance.create"]
        self.assertEqual(created[0][1]["name"], "homelab-manager patch web1")

    def test_guest_short_names_and_shared_group_host(self):
        inv = {"web1.lab": {}, "db1": {}}
        zabbix_api.inventory = lambda root, cfg: inv
        cfg = copy.deepcopy(CFG)
        cfg["zabbix"]["host_match"] = [{"pattern": "{short}.home.arpa"}]
        found, skipped = zbx_ops.managed_hosts(self.c, cfg, ["web1", "db1", "ghost"])
        self.assertEqual(sorted(found), ["db1", "web1.lab"])             # db1: shared group, matched → managed
        self.assertEqual(skipped, ["ghost"])

    def config_only_setup(self):  # GitHub issue #294
        d = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, d)
        (d / "zabbix").mkdir()
        (d / "zabbix/config.yaml").write_text(json.dumps({"hosts": {
            "nas1.lab": {"groups": ["Home/KVM"]}, "old1": {"status": "absent"}, "out1": {}}}))
        self.c.data["host"] += [host("10011", "nas1.home.arpa", ["Home/KVM"], ip="10.0.0.11"),
                                host("10012", "out1.home.arpa", ["Other/KVM"], ip="10.0.0.12")]
        cfg = {**copy.deepcopy(CFG), "_root": str(d)}
        cfg["zabbix"]["host_match"] = [{"pattern": "{short}.home.arpa"}]
        return cfg

    def test_config_only_hosts_are_managed_like_plan_does(self):  # GitHub issue #294
        cfg = self.config_only_setup()
        why = {}
        found, skipped = zbx_ops.managed_hosts(self.c, cfg, ["nas1", "nas1.lab", "web1", "old1", "out1", "ghost"],
                                               why)
        self.assertEqual({n: zh["hostid"] for n, zh in found.items()}, {"nas1.lab": "10011", "web1": "10001"})
        self.assertEqual(skipped, ["ghost", "old1", "out1"])
        self.assertEqual(why["old1"], "status absent in zabbix/config.yaml")
        self.assertIn("outside zabbix.managed_scope (Other/KVM)", why["out1"])
        self.assertEqual(why["ghost"], "not in the Ansible inventory or zabbix/config.yaml hosts:")
        # no config.yaml: inventory hosts only, as before
        found, _ = zbx_ops.managed_hosts(self.c, CFG, ["web1", "nas1.lab"])
        self.assertEqual(sorted(found), ["web1"])

    def test_ack_a_config_only_host_by_short_and_full_name(self):  # GitHub issue #294
        cfg = self.config_only_setup()
        self.problem("1", "10011")
        self.problem("2", "10011")
        with _quiet():
            zbx_ops.cmd_ack(self.args(host="nas1", message="fixed", min="information", close=False), cfg)
            zbx_ops.cmd_ack(self.args(host="nas1.lab", message="fixed", min="information", close=True), cfg)
        self.assertEqual([p["eventids"] for m, p in self.c.writes], [["1", "2"], ["1", "2"]])
        for name, msg in (("out1", "outside zabbix.managed_scope"), ("old1", "status absent"),
                          ("ghost", "not in the Ansible inventory or zabbix/config.yaml hosts:")):
            with self.assertRaises(hmlib.ConfigError) as e:
                zbx_ops.cmd_ack(self.args(host=name, message="x", min="information"), cfg)
            self.assertIn(msg, str(e.exception))
        self.assertEqual(len(self.c.writes), 2)

    def test_gate_pre_stops_on_open_problems_at_the_floor(self):
        self.problem("1", "10001", severity="2")                           # warning: below high
        with _quiet():
            self.assertEqual(zbx_ops.cmd_gate(self.args(hosts=["web1"]), CFG), 0)
        self.problem("3", "10001", severity="5", acked="1")               # known: passes
        with _quiet():
            self.assertEqual(zbx_ops.cmd_gate(self.args(hosts=["web1"]), CFG), 0)
        self.problem("2", "10001", severity="4")
        with _quiet():
            self.assertEqual(zbx_ops.cmd_gate(self.args(hosts=["web1"]), CFG), 1)
        self.assertEqual(self.c.writes, [])

    def test_gate_post_only_new_problems_and_agent(self):
        self.problem("2", "10001", severity="4", clock=1000)
        with _quiet():
            self.assertEqual(zbx_ops.cmd_gate(self.args(phase="post", hosts=["web1"], since=2000), CFG), 0)
            self.c.data["host"][0]["active_available"] = "2"
            self.c.data["host"][0]["interfaces"][0]["available"] = "2"
            self.assertEqual(zbx_ops.cmd_gate(self.args(phase="post", hosts=["web1"], since=2000), CFG), 1)

    def test_passed_post_gate_lists_lower_problems_since_patching(self):   # GitHub issue #365
        self.problem("1", "10001", severity="2", clock=1000)             # older than the patching
        self.problem("2", "10001", severity="3", clock=3000)
        self.c.data["problem"][1]["name"] = "Service has been restarted"
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            self.assertEqual(zbx_ops.cmd_gate(self.args(phase="post", hosts=["web1"], since=2000), CFG), 0)
        self.assertEqual(out.getvalue().splitlines()[1:],
                         ["Still open below high, started since the patching (not waited for):",
                          "  web1: average Service has been restarted"])
        out = io.StringIO()
        with contextlib.redirect_stdout(out):                            # nothing newer: one line, as before
            self.assertEqual(zbx_ops.cmd_gate(self.args(phase="post", hosts=["web1"], since=4000), CFG), 0)
        self.assertEqual(len(out.getvalue().splitlines()), 1)

    def test_ack_closes_only_where_the_trigger_allows(self):
        self.problem("1", "10001", manual_close="1")
        self.problem("2", "10001", manual_close="0")
        with _quiet():
            zbx_ops.cmd_ack(self.args(host="web1", message="disk extended", commit="abc123", close=True,
                                      min="information"), CFG)
        acts = {tuple(p["eventids"]): p for m, p in self.c.writes}
        self.assertEqual(acts[("1",)]["action"] & 1, 1)                    # closed
        self.assertEqual(acts[("2",)]["action"] & 1, 0)                    # only acknowledged
        self.assertIn("abc123", acts[("1",)]["message"])
        with self.assertRaises(hmlib.ConfigError):
            zbx_ops.cmd_ack(self.args(host="new1", message="x", min="information"), CFG)

    def test_read_role_falls_back_to_the_rw_token(self):
        cfg = copy.deepcopy(CFG)
        self.saved_connect = [f for m, n, f in self.saved if n == "connect"][0]
        env = {"ZABBIX_RW_TOKEN": "t"}
        orig = zbxlib.Client.version
        zbxlib.Client.version = lambda self: "8.0.0"
        try:
            c = self.saved_connect(cfg, "ro", env)
        finally:
            zbxlib.Client.version = orig
        self.assertEqual((c.role, c.token), ("ro", "t"))


@unittest.skipUnless(shutil.which("ansible-playbook"), "needs ansible-playbook")
class PatchTasksTests(unittest.TestCase):   # GitHub issue #365
    """tasks/zabbix.yml around a patched host, with a stand-in for zabbix_api.py that records its calls."""
    STUB = """import os, sys
a = sys.argv[1:]
open(os.environ["STUB_LOG"], "a").write(" ".join(a) + "\\n")
mode = os.environ["STUB_MODE"]
if a[:3] == ["gate", "--phase", "post"]:
    print("Zabbix gate post: OK for 1 host(s)\\nStill open below high:\\n  web1: average Service restarted")
    sys.exit(mode == "gate-fails")
if "--settle-minutes" in a and mode == "old-scripts":
    sys.exit("unrecognized arguments: --settle-minutes")
"""

    def play(self, mode):
        d = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, d)
        (d / "ansible/playbooks/tasks").mkdir(parents=True)
        shutil.copy(SCRIPTS.parent / "assets/repo-template/ansible/playbooks/tasks/zabbix.yml",
                    d / "ansible/playbooks/tasks/zabbix.yml")
        (d / "zabbix_api.py").write_text(self.STUB)
        (d / "ansible/playbooks/t.yml").write_text(json.dumps([{
            "hosts": "localhost", "connection": "local", "gather_facts": False, "tasks": [
                {"ansible.builtin.include_tasks": "tasks/zabbix.yml", "vars": {"zabbix_phase": p}}
                for p in ("check", "window", "done")]}]))
        env = {**os.environ, "STUB_LOG": str(d / "log"), "STUB_MODE": mode, "ANSIBLE_LOCALHOST_WARNING": "false"}
        r = subprocess.run(["ansible-playbook", "-i", "localhost,", str(d / "ansible/playbooks/t.yml"),
                            "-e", f"hm_scripts={d}"], cwd=d, env=env, capture_output=True, text=True, timeout=120)
        stops = [x.partition("--name patch localhost")[2].strip() for x in (d / "log").read_text().splitlines()
                 if x.startswith("maintenance stop")]
        return r, stops

    def test_passed_gate_settles_and_shows_lower_problems(self):
        r, stops = self.play("ok")
        self.assertEqual((r.returncode, stops), (0, ["--settle-minutes"]), r.stdout + r.stderr)
        self.assertIn("web1: average Service restarted", r.stdout)

    def test_failed_gate_closes_at_once_and_fails(self):
        r, stops = self.play("gate-fails")
        self.assertNotEqual(r.returncode, 0)
        self.assertEqual(stops, [""], r.stdout + r.stderr)

    def test_scripts_without_the_option_close_at_once(self):
        r, stops = self.play("old-scripts")
        self.assertEqual((r.returncode, stops), (0, ["--settle-minutes", ""]), r.stdout + r.stderr)
        self.assertIn("unrecognized arguments", r.stdout)


class ReportTests(unittest.TestCase):
    """export, report and propose (GitHub issues #170, #172)."""

    def test_export_leaves_secrets_out(self):
        data = {"hosts": [{"macros": [{"macro": "{$P}", "type": "SECRET_TEXT", "value": "s3cret"},
                                      {"macro": "{$Q}", "value": "plain"}],
                           "interfaces": [{"details": {"community": "public", "authpassphrase": "x"}}],
                           "items": [{"password": "pw", "username": "u"}], "tls_psk": "abcd"}]}
        text = json.dumps(zbx_reports.strip_secrets(data))
        for secret in ("s3cret", "public", '"x"', '"pw"', "abcd"):
            self.assertNotIn(secret, text)
        self.assertIn("plain", text)
        self.assertIn('"u"', text)

    def test_disk_forecast(self):
        day = zbx_reports.DAY
        rising = [(i * 3600, 50 + i * 1.0 / 24) for i in range(24 * 10)]      # +1 %/day, at ~60 % now
        self.assertAlmostEqual(zbx_reports.linear_days_to(rising, 95), 35, delta=1)
        flat = [(i * 3600, 60.0) for i in range(48)]
        self.assertIsNone(zbx_reports.linear_days_to(flat, 95))
        self.assertIsNone(zbx_reports.linear_days_to(rising[:5], 95))       # too few points
        self.assertEqual(day, 86400)

    def test_quality_os_template_duplicates_decommissioned(self):
        c = FakeZabbix()
        tmpl = {t["host"]: dict(t, templategroups=t["templategroups"]) for t in base_data()["template"]}
        web1 = host("10001", "web1.home.arpa", ["Home/KVM"], ["Home Linux", "Linux by Zabbix agent"])
        db1 = host("10002", "db1.home.arpa", ["Linux servers"], ["Other Linux"])
        old = host("10004", "old1.home.arpa", ["Home/KVM"], [], status="1",
                   tags={"decommissioned": "2020-01-01"})
        s = {"z": {"decommission_days": 30}, "managed": {"web1": web1, "db1": db1, "old1": old}, "stale": [],
             "ambiguous": [], "templates": tmpl}
        r = zbx_reports.report_settings({})
        q = zbx_reports.quality(c, s, r, 0)
        self.assertEqual(q["no_os_template"], ["db1"])                          # Other Linux: not an OS group
        self.assertEqual(q["duplicate_links"], ["web1: Linux by Zabbix agent (already in Home Linux)"])
        self.assertEqual(len(q["decommissioned_due"]), 1)
        self.assertEqual(c.writes, [])

    def test_old_agents_counted_by_host(self):
        # #339: old_agents has one line per version; the heading and summary count hosts, not lines
        data = base_data()
        data["item"] = [{"hostid": "10001", "lastvalue": "7.0.1"}, {"hostid": "10002", "lastvalue": "7.0.1"},
                        {"hostid": "10003", "lastvalue": "7.4.0"}, {"hostid": "10005", "lastvalue": "8.0.0"}]
        c = FakeZabbix(data)
        managed = {f"h{i}": host(f"1000{i}", f"h{i}.home.arpa", ["Home/KVM"], []) for i in (1, 2, 3, 5)}
        s = {"z": {}, "managed": managed, "stale": [], "ambiguous": [], "templates": {}}
        r = zbx_reports.report_settings({})
        q = zbx_reports.quality(c, s, r, 0)
        self.assertEqual(q["old_agents"], ["7.0.1: 2 host(s) (h1, h2)", "7.4.0: 1 host(s) (h3)"])
        self.assertEqual(q["old_agent_hosts"], 3)
        text = zbx_reports.render_report("8.0.0", q, [], r, 4)
        self.assertIn("## Agents older than the server (3 host(s) on 2 version(s))", text)
        self.assertIn("## Disabled managed hosts (0)", text)                  # one-line-per-host sections unchanged
        none = dict(q, old_agents=[], old_agent_hosts=0)
        self.assertIn("## Agents older than the server (0)", zbx_reports.render_report("8.0.0", none, [], r, 4))
        cfg = {"_root": "/nonexistent"}
        with unittest.mock.patch.object(zbx_reports.zbxlib, "connect", return_value=c), \
                unittest.mock.patch.object(zbx_reports, "scope_ids", return_value=s), \
                contextlib.redirect_stdout(io.StringIO()) as out:
            self.assertEqual(zbx_reports.cmd_report(unittest.mock.Mock(no_write=True), cfg), 0)
        self.assertIn("3 old agent(s) on 2 version(s),", out.getvalue().splitlines()[0])

    def test_propose_from_specific_peers(self):
        inv = {"web1": {"groups": ["web", "site_home"]}, "web2": {"groups": ["web", "site_home"]},
               "web3": {"groups": ["web", "site_home"]}, "bmc1": {"groups": ["bmc", "site_home"]},
               "db9": {"groups": ["db"]}}
        managed = {"web1": {"groups": ["Home/Web"], "templates": ["Home Linux"]},
                   "web2": {"groups": ["Home/Web"], "templates": ["Home Linux"]}}
        conf = {"profiles": {"db": {"groups": ["Home/DB"], "templates": ["Home Linux"]}}}
        out = zbx_reports.propose(conf, inv, managed, None)
        self.assertEqual(out["web3"]["entry"], {"groups": ["Home/Web"], "templates": ["Home Linux"]})
        self.assertEqual(out["bmc1"]["entry"], {"groups": [], "templates": []})  # site_home is no peer group
        self.assertEqual(out["db9"]["entry"], {})                                # the profile describes it
        self.assertNotIn("web1", out)


class TemplateTests(unittest.TestCase):
    """Official templates from GitHub, scope checks before import (GitHub issue #168, phase 1d)."""

    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp())
        self.got = []

    def tearDown(self):
        shutil.rmtree(self.tmp)

    def fake_get(self, url):
        self.got.append(url)
        if "/contents/" in url:
            return json.dumps([{"name": "templates", "type": "dir", "sha": "abc"}]).encode()
        if "/git/trees/abc" in url:
            return json.dumps({"tree": [{"type": "blob", "path": "os/linux/template_os_linux.yaml"},
                                        {"type": "blob", "path": "app/nginx_agent/template_app_nginx_agent.yaml"},
                                        {"type": "tree", "path": "os"}]}).encode()
        if url.endswith("template_os_linux.yaml"):
            return (b"zabbix_export:\n  version: '8.0'\n  templates:\n    - uuid: x\n"
                    b"      template: 'Linux by Zabbix agent'\n      name: 'Linux by Zabbix agent'\n"
                    b"      vendor:\n        name: Zabbix\n        version: 8.0-3\n")
        raise AssertionError(f"unexpected download {url}")

    def test_only_the_official_repository(self):
        for bad in ("https://example.com/repos/zabbix/zabbix/x", "http://api.github.com/repos/zabbix/zabbix/x",
                    "https://raw.githubusercontent.com/someone/zabbix/main/x.yaml"):
            with self.assertRaises(hmlib.ConfigError):
                zbx_templates.fetch(bad)
        self.assertEqual(zbx_templates.branch_for("8.0.2", None), "release/8.0")
        with self.assertRaises(hmlib.ConfigError):
            zbx_templates.branch_for("8.0.2", "main; rm -rf /")

    def test_find_and_cache(self):
        up = zbx_templates.Upstream(self.tmp, "release/8.0", get=self.fake_get)
        path, t = up.find("Linux by Zabbix agent")
        self.assertEqual((path, t["vendor_version"]), ("templates/os/linux/template_os_linux.yaml", "8.0-3"))
        self.assertGreater(zbx_templates.version_key("8.0-3"), zbx_templates.version_key("8.0-1"))
        n = len(self.got)
        zbx_templates.Upstream(self.tmp, "release/8.0", get=self.fake_get).find("Linux by Zabbix agent")
        self.assertEqual(len(self.got), n)                                     # tree and file from the cache

    def test_import_scope(self):
        scope = zbxlib.Scope(CFG["zabbix"])
        ok = {"zabbix_export": {"templates": [{"template": "Home Linux", "groups": [{"name": "Templates/Home/OS"}]}]}}
        self.assertEqual(zbx_templates.file_scope(ok, scope), (["Home Linux"], []))
        bad = {"zabbix_export": {"template_groups": [{"name": "Templates/Other"}],
                                 "templates": [{"template": "X", "groups": [{"name": "Templates/Other"}]}],
                                 "hosts": [{"host": "h"}]}}
        self.assertEqual(len(zbx_templates.file_scope(bad, scope)[1]), 3)

    def test_import_sends_template_group_rules_only_for_a_new_group(self):  # GitHub issue #201
        import argparse
        tmp = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, tmp)
        f = tmp / "t.yaml"
        clients = []

        class Fake(FakeZabbix):
            def call(self, method, params=None):
                out = super().call(method, params)
                if method == "configuration.importcompare":
                    return {"templates": {"added": [{"template": "Home App"}]}}
                return "" if method == "configuration.export" else out

        def connect(cfg, role="ro", env=None):
            clients.append(Fake(role=role))
            return clients[-1]

        def run(groups, admin=False):
            f.write_text(json.dumps({"zabbix_export": {"template_groups": [{"name": g} for g in groups],
                                                       "templates": [{"template": "Home App",
                                                                      "groups": [{"name": g} for g in groups]}]}}))
            a = argparse.Namespace(file=str(f), compare=False, keep_missing=False, admin=admin)
            with contextlib.redirect_stdout(io.StringIO()) as out:
                zbx_templates.cmd_template_import(a, {**CFG, "_root": str(tmp)})
            return clients[-1], out.getvalue()

        orig = zbxlib.connect
        zbxlib.connect = connect
        try:
            c, _ = run(["Templates/Home/OS"])                                       # the group exists
            self.assertEqual(c.role, "rw")
            rules = [p["rules"] for m, p in c.writes if m.startswith("configuration.import")]
            self.assertEqual(len(rules), 2)                                         # importcompare, import
            self.assertTrue(all("template_groups" not in r for r in rules))
            with self.assertRaises(hmlib.ConfigError) as e:                         # a new group: Super admin only
                run(["Templates/Home/New"])
            self.assertIn("template group(s) not on the server yet: Templates/Home/New", str(e.exception))
            self.assertIn("--admin", str(e.exception))
            self.assertFalse([m for m, _ in clients[-1].writes])                    # refused before any import call
            c, out = run(["Templates/Home/New"], admin=True)
            self.assertEqual(c.role, "admin")
            self.assertIn("creates template group(s): Templates/Home/New", out)
            rules = [p["rules"] for m, p in c.writes if m.startswith("configuration.import")]
            self.assertEqual(rules[0]["template_groups"], {"createMissing": True, "updateExisting": False})
        finally:
            zbxlib.connect = orig

    def test_template_export_and_import_removals(self):  # GitHub issue #310
        import argparse
        tmp = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, tmp)
        data = base_data()
        data["template"][1].update(vendor_name="", vendor_version="")
        data["template"][0].update(vendor_name="Zabbix", vendor_version="8.0-3")
        compare = {"templates": {"updated": [{"before": {}, "after": {"template": "Home Linux"},
                                              "items": {"added": [{}]}}]},
                   "triggers": {"removed": [{}, {}]}}
        clients = []

        class Fake(FakeZabbix):
            def call(self, method, params=None):
                if method == "template.get" and params.get("filter"):
                    key, want = next(iter(params["filter"].items()))
                    return [t for t in self.data["template"] if t.get(key) in want or t.get("host") in want
                            and key == "host"]
                if method == "configuration.export":
                    self.calls.append(method)
                    self.exported = params
                    return "zabbix_export:\n  version: '8.0'\n"
                out = super().call(method, params)
                return compare if method == "configuration.importcompare" else out

        def connect(cfg, role="ro", env=None):
            clients.append(Fake(data, role=role))
            return clients[-1]

        cfg = {**CFG, "_root": str(tmp)}
        orig = zbxlib.connect
        zbxlib.connect = connect
        try:
            ex = argparse.Namespace(names=["Home Linux"], out=None, force=False)
            with contextlib.redirect_stdout(io.StringIO()) as out:
                self.assertEqual(zbx_templates.cmd_template_export(ex, cfg), 0)
            f = tmp / "zabbix" / "templates" / "home-linux.yaml"
            self.assertTrue(f.exists())
            self.assertEqual(clients[-1].role, "ro")
            self.assertEqual(clients[-1].exported["options"], {"templates": ["501"]})
            self.assertIn("template-import zabbix/templates/home-linux.yaml --compare", out.getvalue())
            with self.assertRaises(hmlib.ConfigError):                       # your edits are not overwritten
                zbx_templates.cmd_template_export(ex, cfg)
            with self.assertRaises(hmlib.ConfigError) as e:
                zbx_templates.cmd_template_export(argparse.Namespace(names=["Nope"], out=None, force=False), cfg)
            self.assertIn("Nope: no template", str(e.exception))
            with self.assertRaises(hmlib.ConfigError):                       # two templates need --out
                zbx_templates.cmd_template_export(argparse.Namespace(names=["Home Linux", "Other Linux"], out=None,
                                                                     force=False), cfg)
            with contextlib.redirect_stdout(io.StringIO()) as out:
                zbx_templates.cmd_template_export(argparse.Namespace(names=["Linux by Zabbix agent"],
                                                                     out=str(tmp / "o.yaml"), force=False), cfg)
            self.assertIn("official: Zabbix 8.0-3", out.getvalue())
            # import: removed top-level triggers are a warning in --compare and stop the import without the flag
            f.write_text(json.dumps({"zabbix_export": {"templates": [{"template": "Home Linux",
                                                                      "groups": [{"name": "Templates/Home/OS"}]}]}}))
            imp = dict(file=str(f), compare=True, keep_missing=False, admin=False, allow_removals=False)
            with contextlib.redirect_stdout(io.StringIO()) as out:
                self.assertEqual(zbx_templates.cmd_template_import(argparse.Namespace(**imp), cfg), 0)
            self.assertIn("WARNING: the import removes", out.getvalue())
            self.assertIn("/triggers: 2 removed", out.getvalue())
            with self.assertRaises(hmlib.ConfigError) as e, contextlib.redirect_stdout(io.StringIO()):
                zbx_templates.cmd_template_import(argparse.Namespace(**{**imp, "compare": False}), cfg)
            self.assertIn("--allow-removals", str(e.exception))
            self.assertNotIn("configuration.import", [m for m, _ in clients[-1].writes])
            with contextlib.redirect_stdout(io.StringIO()):
                zbx_templates.cmd_template_import(argparse.Namespace(**{**imp, "compare": False,
                                                                        "allow_removals": True}), cfg)
            self.assertIn("configuration.import", [m for m, _ in clients[-1].writes])
        finally:
            zbxlib.connect = orig

    def test_compare_summary(self):
        diff = {"templates": {"updated": [{"before": {}, "after": {"template": "Linux by Zabbix agent"},
                                           "items": {"added": [{}, {}], "removed": [{}]}}]}}
        self.assertEqual(zbx_templates.summarize(diff), ["/templates: 1 updated",
                                                         "/templates/Linux by Zabbix agent/items: 2 added, 1 removed"])


class AgentMsiTests(unittest.TestCase):
    """zabbix_api.py agent-msi: the newest Windows Agent 2 MSI of a line and its SHA-256 from the download page's
    embedded agent list (GitHub issue #334)."""

    @staticmethod
    def row(rel, sha, **kw):
        line = rel.rsplit(".", 1)[0]
        return {"version": f"{line} LTS", "release": rel, "os": "Windows", "osVersion": "11, 10", "hardware": "amd64",
                "encryption": "OpenSSL", "static": False, "package": "MSI", "type": "agent2", "sha256": sha,
                "url": f"{line}/{rel}/zabbix_agent2-{rel}-windows-amd64-openssl.msi", **kw}

    def page(self, rows):
        import html
        return f'<div><download-agents-filter class="x" :agents="{html.escape(json.dumps(rows))}"></div>'

    def test_newest_release_of_the_line(self):
        a, b, c = "a" * 64, "B" * 64, "c" * 64
        rows = [self.row("8.0.2", a), self.row("8.0.10", b), self.row("8.0.10", b, osVersion="Server 2016 +"),
                self.row("8.2.0", c), self.row("8.0.11", c, encryption="No encryption"),
                self.row("8.0.12", c, type="agent"), self.row("8.0.13", c, url="8.0/x.msi"),
                self.row("8.0.14", c, hardware="i386"), self.row("8.0.15", c, package="ZIP")]
        msi = zbx_templates.latest_agent_msi(zbx_templates.agent_msi_rows(self.page(rows)), "8.0")
        self.assertEqual(msi, {"release": "8.0.10", "sha256": "b" * 64, "url": "https://cdn.zabbix.com/zabbix/binaries"
                               "/stable/8.0/8.0.10/zabbix_agent2-8.0.10-windows-amd64-openssl.msi"})

    def test_unclear_data_stops(self):
        with self.assertRaises(zbxlib.ZabbixError):
            zbx_templates.agent_msi_rows("<html>rendered by a script</html>")
        with self.assertRaises(zbxlib.ZabbixError):      # two checksums for one release
            zbx_templates.latest_agent_msi([self.row("8.0.1", "a" * 64), self.row("8.0.1", "b" * 64)], "8.0")
        with self.assertRaises(zbxlib.ZabbixError):      # no release of that line
            zbx_templates.latest_agent_msi([self.row("7.4.6", "a" * 64)], "8.0")

    def test_line_from_the_config_or_discovery(self):
        tmp = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, tmp)
        (tmp / "discovery").mkdir()
        (tmp / "discovery/zabbix.json").write_text(json.dumps({"version": "8.0.0"}))
        page = self.page([self.row("8.0.3", "d" * 64), self.row("7.4.6", "e" * 64)])
        resp = unittest.mock.MagicMock()
        resp.__enter__.return_value.read.return_value = page.encode()
        args = type("A", (), {"line": None})
        with unittest.mock.patch.object(zbx_templates.urllib.request, "urlopen", return_value=resp) as op, \
                contextlib.redirect_stdout(io.StringIO()) as out:
            self.assertEqual(zbx_templates.cmd_agent_msi(args, {"_root": str(tmp)}), 0)
            args.line = "7.4"
            zbx_templates.cmd_agent_msi(args, {"_root": str(tmp)})
        self.assertEqual(op.call_args.args[0].full_url, "https://www.zabbix.com/download_agents")
        self.assertIn('zabbix_agent_windows_version: "8.0.3"\n  zabbix_agent_windows_sha256: "' + "d" * 64,
                      out.getvalue())
        self.assertIn('zabbix_agent_windows_version: "7.4.6"', out.getvalue())
        args.line = None
        with self.assertRaises(hmlib.ConfigError):
            zbx_templates.cmd_agent_msi(args, {"_root": str(tmp / "none")})


class GapTests(unittest.TestCase):
    def test_monitoring_gaps(self):
        import datetime
        doc = {"not_monitored": ["new1", "planned1"],
               "hosts": {"web1": {"host": "web1.home.arpa", "managed": True, "enabled": True, "agent": "unavailable"},
                         "old1": {"host": "old1.home.arpa", "managed": True, "enabled": False, "agent": "none",
                                  "tags": {"decommissioned": "2026-01-01"}}},
               "ambiguous": [], "unmatched_in_scope": [{"host": "ghost.home.arpa", "groups": ["Home/KVM"]}]}
        conf = {"planned1": {}, "gone1": {}, "gone2": {"status": "decommissioned"}}
        gaps = dict(zbxlib.monitoring_gaps(doc, conf, {"web1", "new1", "planned1"}, 30, datetime.date(2026, 3, 1)))
        self.assertEqual(len(gaps), 5)
        titles = list(gaps)
        self.assertEqual(gaps[titles[0]], ["`new1`"])               # planned1 already has a config entry
        self.assertIn("`gone1`", sum(gaps.values(), []))
        self.assertNotIn("`gone2`", sum(gaps.values(), []))
        self.assertTrue(any("old1" in r for r in gaps[titles[-1]]))


class CheckEnvTests(unittest.TestCase):
    def test_check_zabbix(self):
        import check_env
        self.assertEqual(check_env.check_zabbix({}), [])
        rows = check_env.check_zabbix(CFG, client=FakeZabbix())
        self.assertEqual([r["check"] for r in rows if r["ok"] is False], ["zabbix:rw"])    # no zabbix-rw secret
        self.assertIn("Zabbix 8.0.0", rows[-1]["detail"])
        old = check_env.check_zabbix(CFG, client=FakeZabbix(version="6.0.30"))
        self.assertFalse(old[-1]["ok"])


class _quiet:
    def __enter__(self):
        import io
        import contextlib
        self.cm = contextlib.ExitStack()
        self.cm.enter_context(contextlib.redirect_stdout(io.StringIO()))
        self.cm.enter_context(contextlib.redirect_stderr(io.StringIO()))
        return self

    def __exit__(self, *exc):
        self.cm.close()
