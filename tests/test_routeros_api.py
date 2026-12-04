"""Tests for routeros_api.py (GitHub issue #248): the REST client's read-only rule, the data format, plans with
destructive markers, export round trips, the safe-mode apply and the drift report. A fake device answers like the
RouterOS 7 REST API; all data is synthetic (RFC 5737 addresses)."""
import contextlib
import io
import json
import os
import random
import stat
import sys
import tempfile
import types
import unittest
import unittest.mock
import urllib.parse
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from helpers import ROOT, SCRIPTS  # noqa: E402,F401

sys.path.insert(0, str(SCRIPTS))
import hmlib  # noqa: E402
import routeros_api as r  # noqa: E402


class FakeRouter:
    """The REST API of one device: list tables {path: [rows]} and settings {path: {…}}; rows carry .id. PUT adds
    (place-before honoured), PATCH sets, DELETE removes, POST …/set, …/move, …/print, system/backup/save and load."""

    def __init__(self, tables=None, settings=None):
        self.tables = {p: [dict(x) for x in rows] for p, rows in (tables or {}).items()}
        self.settings = {p: dict(v) for p, v in (settings or {}).items()}
        self.settings.setdefault("system/clock", {"date": "2026-12-04", "time": "23:58:30"})
        self.tables.setdefault("file", [])
        self.tables.setdefault("system/scheduler", [])
        self.next = 0x100
        self.calls = []
        self.fail = {}        # (method, path) -> status
        self.loaded = None

    def writes(self):
        return [c for c in self.calls if c[0] != "GET" and not c[1].endswith("/print")]

    def _id(self):
        self.next += 1
        return f"*{self.next:X}"

    def __call__(self, method, path, body):
        self.calls.append((method, path, body))
        base, _, q = path.partition("?")
        if (method, base) in self.fail:
            return self.fail[(method, base)], json.dumps({"error": 400, "message": "Bad Request",
                                                          "detail": "failure: synthetic"}).encode()
        query = dict(urllib.parse.parse_qsl(q))
        table, _, rid = base.rpartition("/")
        if method == "GET":
            if base in self.settings:
                return 200, json.dumps(self.settings[base]).encode()
            if base in self.tables:
                rows = [x for x in self.tables[base] if all(x.get(k) == v for k, v in query.items())]
                return 200, json.dumps(rows).encode()
            return 404, b'{"error":404,"message":"Not Found"}'
        if method == "PUT":
            rows = self.tables.setdefault(base, [])
            new = {".id": self._id(), **{k: v for k, v in body.items() if k != "place-before"}}
            pos = next((i for i, x in enumerate(rows) if x[".id"] == body.get("place-before")), len(rows))
            rows.insert(pos, new)
            return 200, json.dumps(new).encode()
        if method == "PATCH":
            row = next(x for x in self.tables[table] if x[".id"] == rid)
            row.update(body)
            return 200, json.dumps(row).encode()
        if method == "DELETE":
            self.tables[table] = [x for x in self.tables[table] if x[".id"] != rid]
            return 204, b""
        if method == "POST":
            if base.endswith("/print"):
                return 200, json.dumps(self.tables.get(table, [])).encode()
            if base.endswith("/set"):
                self.settings[table].update(body)
                return 200, b"[]"
            if base.endswith("/move"):
                rows = self.tables[table]
                item = next(x for x in rows if x[".id"] == body["numbers"])
                rows.remove(item)
                pos = next((i for i, x in enumerate(rows) if x[".id"] == body.get("destination")), len(rows))
                rows.insert(pos, item)
                return 200, b"[]"
            if base == "system/backup/save":
                self.tables["file"].append({".id": self._id(), "name": body["name"] + ".backup", "type": "backup"})
                return 200, b"[]"
            if base == "system/backup/load":
                self.loaded = body
                return 200, b"[]"
        return 400, b'{"error":400,"message":"Bad Request"}'


def rule(rid, **kw):
    return {".id": rid, "bytes": "100", "packets": "2", "dynamic": "false", "invalid": "false", "disabled": "false",
            **kw}


def spec_of(path, entries=None, settings=None, **kw):
    doc = {path: ({"settings": settings} if settings is not None else {"entries": entries, **kw})}
    return r.specs(doc)[path]


def apply_moves(rows, moves):
    cur = list(rows)
    for rid, before in moves:
        cur.remove(rid)
        cur.insert(cur.index(before) if before else len(cur), rid)
    return cur


class ClientTests(unittest.TestCase):
    def test_read_only_user_refuses_writes_before_sending(self):
        dev = FakeRouter()
        c = r.Client("https://192.0.2.1", "ro", "pw", "ro", transport=dev)
        for call in (lambda: c.add("ip/address", {"address": "192.0.2.9/24"}), lambda: c.set("ip/address", "*1", {}),
                     lambda: c.remove("ip/address", "*1"), lambda: c.command("system/backup/save", {}),
                     lambda: c.command("system/reboot")):
            with self.assertRaises(r.ApiError) as e:
                call()
            self.assertIn("read-only user never calls it", str(e.exception))
        self.assertEqual(dev.calls, [])
        dev.tables["ip/address"] = []
        self.assertEqual(c.command("ip/address/print"), [])
        self.assertEqual(c.get("ip/address", interface="ether1"), [])
        self.assertEqual(dev.calls[-1][1], "ip/address?interface=ether1")

    def test_paths_are_checked(self):
        c = r.Client("https://192.0.2.1", "rw", "pw", "rw", transport=FakeRouter())
        for bad in ("../etc", "ip/address?x=1/../", "ip//address", "IP/Address", "ip/address/*1;drop"):
            with self.assertRaises(r.ApiError):
                c.request("GET", bad)
        c.request("GET", "file")   # ok

    def test_http_errors_are_explained(self):
        dev = FakeRouter()
        dev.fail[("GET", "ip/route")] = 401
        dev.fail[("PUT", "ip/route")] = 400
        c = r.Client("https://192.0.2.1", "rw", "pw", "rw", transport=dev)
        with self.assertRaises(r.ApiError) as e:
            c.get("ip/route")
        self.assertIn("rest-api policy", str(e.exception))
        with self.assertRaises(r.ApiError) as e:
            c.add("ip/route", {"dst-address": "0.0.0.0/0"})
        self.assertIn("failure: synthetic", str(e.exception))
        self.assertIn("no such path", r.http_reason(404, b"", "x/y"))


class ValueTests(unittest.TestCase):
    def test_norm_and_compare(self):
        self.assertEqual(r.norm(True), "true")
        self.assertEqual(r.norm(1500), "1500")
        self.assertEqual(r.norm(["established", "related"]), "established,related")
        self.assertTrue(r.same("yes", "true"))
        self.assertTrue(r.same(False, "no"))
        self.assertFalse(r.same("192.0.2.1", "192.0.2.10"))

    def test_config_view_drops_status_and_secrets(self):
        v = r.config_view("interface/wireguard", {".id": "*1", "name": "wg0", "private-key": "x", "rx-byte": "9",
                                                  "running": "true", "listen-port": "13231", "comment": ""})
        self.assertEqual(v, {"name": "wg0", "listen-port": "13231"})


class SpecTests(unittest.TestCase):
    def test_valid_data(self):
        sp = r.specs({"/ip/dns": {"settings": {"servers": "192.0.2.53", "allow-remote-requests": True}},
                      "ip firewall address-list": {"managed": "exactly", "entries": [
                          {"list": "mgmt", "address": "192.0.2.0/24"}, {"list": "old", "address": "198.51.100.7",
                                                                        "absent": True}]},
                      "ip/firewall/filter": {"entries": [{"chain": "input", "action": "drop"}]},
                      "system/script": {"entries": [{"name": "a", "source": ":log info x"}]}})
        self.assertEqual(sp["ip/dns"]["settings"]["allow-remote-requests"], "true")
        self.assertEqual(sp["ip/firewall/address-list"]["key"], ["list", "address"])
        self.assertTrue(sp["ip/firewall/address-list"]["entries"][1]["absent"])
        self.assertTrue(sp["ip/firewall/filter"]["ordered"])
        self.assertIsNone(sp["ip/firewall/filter"]["key"])
        self.assertEqual(sp["system/script"]["key"], ["name"])

    def test_invalid_data(self):
        bad = [
            ({"ip/dns": {"settings": {}, "entries": []}}, "not both"),
            ({"ip/dns": {"settings": {"servers": "x"}, "managed": "exactly"}}, "nothing else"),
            ({"ip/pool": {"entries": [{"name": "a"}], "extra": 1}}, "unknown key"),
            ({"user": {"entries": [{"name": "a", "password": "x"}]}}, "secret"),
            ({"ip/address": {"entries": [{"address": "192.0.2.1/24", "interface": "e1", "dynamic": "true"}]}},
             "read-only"),
            ({"ip/address": {"entries": [{"comment": "x"}]}}, "none of the key"),
            ({"ip/pool": {"entries": [{"name": "a"}, {"name": "a", "ranges": "x"}]}}, "same name"),
            ({"ip/service": {"managed": "exactly", "entries": [{"name": "www"}]}}, "device owns"),
            ({"tool/sniffer/thing": {"entries": [{"x": "1"}]}}, "no default key"),
            ({"ip/pool": {"managed": "all", "entries": []}}, "managed is listed"),
            ({"Bad Path!": {"entries": []}}, "not a RouterOS REST path"),
            ([1], "mapping of REST paths"),
        ]
        for doc, text in bad:
            with self.subTest(text=text), self.assertRaises(hmlib.ConfigError) as e:
                r.specs(doc)
            self.assertIn(text, str(e.exception))


class PlanTests(unittest.TestCase):
    LIVE = [{".id": "*1", "list": "mgmt", "address": "192.0.2.0/24", "comment": "a", "dynamic": "false"},
            {".id": "*2", "list": "old", "address": "198.51.100.7", "dynamic": "false"},
            {".id": "*3", "list": "dyn", "address": "203.0.113.5", "dynamic": "true"},
            {".id": "*4", "list": "x", "address": "203.0.113.9", "dynamic": "false"}]

    def test_keyed_add_set_absent(self):
        sp = spec_of("ip/firewall/address-list", [{"list": "mgmt", "address": "192.0.2.0/24", "comment": "b"},
                                                   {"list": "old", "address": "198.51.100.7", "absent": True},
                                                   {"list": "new", "address": "203.0.113.0/28"}])
        ch = r.plan_path("ip/firewall/address-list", sp, self.LIVE)
        self.assertEqual([(c["op"], c.get("id")) for c in ch], [("set", "*1"), ("remove", "*2"), ("add", "new:1")])
        self.assertEqual(ch[0]["values"], {"comment": "b"})
        self.assertEqual(ch[0]["old"], {"comment": "a"})

    def test_managed_exactly_removes_only_static_unlisted(self):
        sp = spec_of("ip/firewall/address-list", [{"list": "mgmt", "address": "192.0.2.0/24"}], managed="exactly")
        ch = r.plan_path("ip/firewall/address-list", sp, self.LIVE)
        self.assertEqual(sorted(c["id"] for c in ch if c["op"] == "remove"), ["*2", "*4"])

    def test_in_sync_and_fields_not_listed_are_left(self):
        sp = spec_of("ip/firewall/address-list", [{"list": "mgmt", "address": "192.0.2.0/24"}])
        self.assertEqual(r.plan_path("ip/firewall/address-list", sp, self.LIVE), [])

    def test_settings(self):
        sp = spec_of("ip/dns", settings={"servers": "192.0.2.53", "allow-remote-requests": "yes"})
        live = {"servers": "192.0.2.53", "allow-remote-requests": "false", "cache-used": "10KiB"}
        ch = r.plan_path("ip/dns", sp, live)
        self.assertEqual(ch[0]["op"], "settings")
        self.assertEqual(ch[0]["values"], {"allow-remote-requests": "yes"})
        self.assertEqual(r.plan_path("ip/dns", sp, [])[0]["op"], "error")

    def test_dynamic_entry_and_fixed_path(self):
        sp = spec_of("ip/firewall/address-list", [{"list": "dyn", "address": "203.0.113.5", "comment": "x"}])
        self.assertEqual(r.plan_path("ip/firewall/address-list", sp, self.LIVE)[0]["op"], "error")
        sp = spec_of("ip/service", [{"name": "telnet", "disabled": "yes"}])
        ch = r.plan_path("ip/service", sp, [{".id": "*1", "name": "www", "disabled": "true"}])
        self.assertEqual(ch[0]["op"], "error")
        self.assertIn("can't be added", ch[0]["text"])

    def test_service_address_is_available_from_on_724(self):  # GitHub issue #260
        live_721 = [{".id": "*1", "name": "www-ssl", "address": "192.0.2.0/24,198.51.100.0/24"}]
        live_724 = [{".id": "*1", "name": "www-ssl", "available-from": "192.0.2.0/24,198.51.100.0/24"}]
        for field in ("address", "available-from"):   # exported on either version
            sp = spec_of("ip/service", [{"name": "www-ssl", field: "192.0.2.0/24,198.51.100.0/24"}])
            for live in (live_721, live_724):
                with self.subTest(field=field, live=list(live[0])):
                    self.assertEqual(r.plan_path("ip/service", sp, live), [])
        sp = spec_of("ip/service", [{"name": "www-ssl", "address": "192.0.2.0/24"}])
        ch = r.plan_path("ip/service", sp, live_724)              # written under the name 7.24 knows
        self.assertEqual([(c["op"], c["values"], c["old"]) for c in ch],
                         [("set", {"available-from": "192.0.2.0/24"}, {"available-from": "192.0.2.0/24,198.51.100.0/24"})])
        self.assertEqual(r.svc_ranges(live_724[0]), r.svc_ranges(live_721[0]))
        self.assertEqual(r.svc_ranges({"name": "ssh", "available-from": ""}), "")
        self.assertEqual(r.device_names("ip/firewall/address-list", {"address": "x"}, {"available-from": "y"}),
                         {"address": "x"})                       # other paths: no alias

    def test_route_key_default_table(self):
        sp = spec_of("ip/route", [{"dst-address": "0.0.0.0/0", "gateway": "192.0.2.254", "distance": "1"}])
        live = [{".id": "*5", "dst-address": "0.0.0.0/0", "gateway": "192.0.2.254", "routing-table": "main",
                 "distance": "2", "dynamic": "false"}]
        ch = r.plan_path("ip/route", sp, live)
        self.assertEqual([(c["op"], c["values"]) for c in ch], [("set", {"distance": "1"})])

    def test_rollback_job_is_never_managed(self):
        sp = spec_of("system/scheduler", [{"name": "nightly", "interval": "1d"}], managed="exactly")
        live = [{".id": "*1", "name": "nightly", "interval": "1d"}, {".id": "*2", "name": r.ROLLBACK}]
        self.assertEqual(r.plan_path("system/scheduler", sp, live), [])


class OrderTests(unittest.TestCase):
    FILTER = [rule("*1", chain="input", action="accept", **{"connection-state": "established,related"}),
              rule("*2", chain="input", action="accept", **{"src-address-list": "mgmt"}, comment="mgmt"),
              rule("*3", chain="input", action="drop", comment="drop rest"),
              rule("*9", chain="forward", action="fasttrack-connection", dynamic="true")]

    def test_moves_put_items_in_order(self):
        rnd = random.Random(7)
        for _ in range(200):
            cur = [f"*{i}" for i in range(rnd.randint(1, 9))]
            desired = rnd.sample(cur, rnd.randint(1, len(cur)))
            out = apply_moves(cur, r.order_moves(cur, desired))
            self.assertEqual([x for x in out if x in desired], desired)
            self.assertEqual(sorted(out), sorted(cur))
        self.assertEqual(r.order_moves(["*1", "*2", "*3"], ["*3", "*1", "*2"]), [("*3", "*1")])   # one, not two

    def test_in_sync(self):
        sp = spec_of("ip/firewall/filter", [r.config_view("ip/firewall/filter", x) for x in self.FILTER[:3]])
        self.assertEqual(r.plan_path("ip/firewall/filter", sp, self.FILTER), [])

    def test_add_in_place_comment_match_and_move(self):
        want = [{"chain": "input", "action": "accept", "connection-state": "established,related"},
                {"chain": "input", "action": "accept", "protocol": "icmp", "comment": "icmp"},
                {"chain": "input", "action": "drop", "comment": "drop rest", "log": "yes"},
                {"chain": "input", "action": "accept", "src-address-list": "mgmt", "comment": "mgmt"}]
        ch = r.plan_path("ip/firewall/filter", spec_of("ip/firewall/filter", want), self.FILTER)
        ops = [(c["op"], c.get("id")) for c in ch]
        self.assertIn(("set", "*3"), ops)
        add = next(c for c in ch if c["op"] == "add")
        self.assertEqual(add["before"], "*2")   # right after the established rule
        moves = [(c["id"], c["before"]) for c in ch if c["op"] == "move"]
        self.assertEqual(len(moves), 1)
        self.assertEqual(apply_moves(["*1", "new:1", "*2", "*3"], moves), ["*1", "new:1", "*3", "*2"])

    def test_managed_exactly_removes_unlisted_static_rules(self):
        want = [r.config_view("ip/firewall/filter", x) for x in (self.FILTER[0], self.FILTER[2])]
        ch = r.plan_path("ip/firewall/filter", spec_of("ip/firewall/filter", want, managed="exactly"), self.FILTER)
        self.assertEqual([(c["op"], c["id"]) for c in ch], [("remove", "*2")])


class DestructiveTests(unittest.TestCase):
    ADDR = [{".id": "*A", "address": "192.0.2.1/24", "interface": "vlan99"},
            {".id": "*B", "address": "198.51.100.1/24", "interface": "ether5"}]
    VLANS = [{"name": "vlan99", "interface": "bridge1"}]
    PORTS = [{"bridge": "bridge1", "interface": "ether2"}]

    def ctx(self, known=True):
        return r.mgmt_context("192.0.2.1", "192.0.2.50", self.ADDR if known else None, self.VLANS, self.PORTS, ["hm-rw"])

    def test_reasons(self):
        ctx = self.ctx()
        self.assertEqual(ctx["ifaces"], {"vlan99", "bridge1", "ether2"})
        cases = [
            ({"op": "remove", "path": "ip/pool", "entry": {"name": "p"}}, "removal"),
            ({"op": "move", "path": "ip/firewall/nat", "entry": {"chain": "srcnat"}}, "rule order"),
            ({"op": "add", "path": "ip/firewall/filter", "entry": {"chain": "input"}}, "input chain"),
            ({"op": "set", "path": "ip/route", "entry": {"dst-address": "0.0.0.0/0"}}, "default route"),
            ({"op": "set", "path": "ip/address", "id": "*A", "entry": {"address": "192.0.2.1/24"}}, "manages the device on"),
            ({"op": "set", "path": "interface/bridge/port", "entry": {"bridge": "bridge1", "interface": "ether2"}},
             "interface this Mac"),
            ({"op": "set", "path": "interface/ethernet", "entry": {"default-name": "ether2"}}, "interface this Mac"),
            ({"op": "set", "path": "ip/firewall/address-list", "entry": {"address": "192.0.2.0/25"}}, "this Mac's"),
            ({"op": "set", "path": "ip/service", "entry": {"name": "www-ssl"}}, "management service"),
            ({"op": "set", "path": "user", "entry": {"name": "hm-rw"}}, "API user"),
        ]
        for c, text in cases:
            with self.subTest(text=text):
                self.assertTrue(any(text in x for x in r.reasons(c, ctx)), r.reasons(c, ctx))
        harmless = [{"op": "set", "path": "ip/dns", "entry": {"servers": "192.0.2.53"}},
                    {"op": "set", "path": "ip/address", "id": "*B", "entry": {"address": "198.51.100.1/24"}},
                    {"op": "add", "path": "interface/vlan", "entry": {"name": "vlan20", "interface": "ether7"}},
                    {"op": "add", "path": "ip/firewall/filter", "entry": {"chain": "forward"}},
                    {"op": "set", "path": "ip/firewall/address-list", "entry": {"address": "203.0.113.0/24"}}]
        for c in harmless:
            self.assertEqual(r.reasons(c, ctx), [], c)

    def test_unknown_management_path_is_marked(self):
        c = {"op": "set", "path": "interface/vlan", "entry": {"name": "vlan20"}}
        self.assertTrue(any("could not tell" in x for x in r.reasons(c, self.ctx(known=False))))

    def test_plan_id_and_render(self):
        sp = spec_of("ip/firewall/address-list", [{"list": "a", "address": "203.0.113.1"}], managed="exactly")
        live = [{".id": "*1", "list": "b", "address": "203.0.113.2"}]
        ch = r.mark(r.plan_path("ip/firewall/address-list", sp, live), self.ctx())
        pid = r.plan_id(ch)
        self.assertEqual(pid, r.plan_id(r.mark(r.plan_path("ip/firewall/address-list", sp, live), self.ctx())))
        text = "\n".join(r.render("mt1", ch))
        self.assertIn(f"2 change(s), 1 destructive · plan {pid}", text)
        self.assertIn("- remove list=b address=203.0.113.2   [DESTRUCTIVE: removal]", text)
        live[0]["address"] = "203.0.113.3"
        self.assertNotEqual(pid, r.plan_id(r.mark(r.plan_path("ip/firewall/address-list", sp, live), self.ctx())))


class ExportTests(unittest.TestCase):
    def test_round_trip_gives_an_empty_plan(self):
        filt = OrderTests.FILTER
        addr = [{".id": "*1", "address": "192.0.2.1/24", "interface": "ether1", "network": "192.0.2.0",
                 "actual-interface": "ether1", "dynamic": "false", "invalid": "false", "disabled": "false"},
                {".id": "*2", "address": "198.51.100.9/24", "interface": "ether9", "dynamic": "true"}]
        dns = {"servers": "192.0.2.53", "allow-remote-requests": "true", "cache-used": "20KiB", "dynamic-servers": ""}
        sched = [{".id": "*1", "name": "x", "on-event": "/log info x", "next-run": "00:01:00", "run-count": "3"}]
        live = {"ip/firewall/filter": filt, "ip/address": addr, "ip/dns": dns, "system/scheduler": sched}
        doc = {p: r.export_spec(p, v) for p, v in live.items()}
        self.assertEqual(len(doc["ip/address"]["entries"]), 1)   # the dynamic one left out
        self.assertNotIn("cache-used", doc["ip/dns"]["settings"])
        self.assertNotIn("next-run", doc["system/scheduler"]["entries"][0])
        with tempfile.TemporaryDirectory() as t:
            f = Path(t, "mt1.yaml")
            f.write_text(r.to_yaml(doc, "mt1"))
            self.assertTrue(f.read_text().startswith("# RouterOS configuration as data for mt1"))
            sp = r.specs(r.load_yaml(f))
        for p, spec in sp.items():
            self.assertEqual(r.plan_path(p, spec, live[p]), [], p)

    def test_unknown_path_key_and_presets(self):
        spec = r.export_spec("tool/graphing/interface", [{".id": "*1", "interface": "all", "allow-address": "0.0.0.0/0"}])
        self.assertEqual(spec["key"], ["allow-address", "interface"])
        spec = r.export_spec("tool/foo", [{".id": "*1", "comment": "a", "x": "1"}])
        self.assertEqual(spec["key"], ["comment"])
        self.assertEqual(r.export_spec("ip/pool", [{".id": "*1", "name": "p"}], "exactly")["managed"], "exactly")
        self.assertEqual(r.expand_paths(["dns,/ip/route", "ip/dns"]), ["ip/dns", "ip/dns/static", "ip/route"])


class SshTests(unittest.TestCase):
    def test_redact(self):
        text = ("# 2026-12-04 10:00:00 by RouterOS 7.16.1\n# software id = ABCD-1234\n"
                "/interface wireguard add listen-port=13231 name=wg0 private-key=\"c2VjcmV0\"\n"
                "/interface wireguard peers add public-key=\"cHVibGlj\" preshared-key=abc interface=wg0\n"
                "/ppp secret add name=u password=hunter2\n/snmp community set [ find default=yes ] name=public\n")
        out = r.redact(text)
        self.assertNotIn("2026-12-04", out)
        self.assertNotIn("c2VjcmV0", out)
        self.assertNotIn("hunter2", out)
        self.assertNotIn("preshared-key=abc", out)
        self.assertIn('public-key="cHVibGlj"', out)
        self.assertIn('private-key="***"', out)
        self.assertEqual(r.redact(text), r.redact(text.replace("10:00:00", "11:00:00")))

    def test_export_text_uses_ssh_runner(self):
        seen = []

        def runner(host, user, port, timeout, cmd):
            seen.append((host, user, port, cmd))
            return True, "# 2026-12-04 10:00:00 by RouterOS 7.16\n/ip address add address=192.0.2.1/24 interface=e1\n"
        dev = {"name": "mt1", "address": "mt1.example.com", "ssh_host": "192.0.2.1", "ssh_user": "admin", "ssh_port": None}
        out = r.export_text(dev, runner)
        self.assertEqual(out, "/ip address add address=192.0.2.1/24 interface=e1\n")
        self.assertEqual(seen[0][:3], ("192.0.2.1", "admin", 22))
        self.assertIn("hide-sensitive", seen[0][3])   # RouterOS 6
        with self.assertRaises(r.ApiError):
            r.export_text(dev, lambda *a: (False, "auth failed"))

    def test_system_backup_outside_git_rotated(self):
        with tempfile.TemporaryDirectory() as t:
            cfg = {"_root": str(Path(t, "repo"))}
            s = {**r.DEFAULTS, "backup_keep": 2}
            with self.assertRaises(hmlib.ConfigError):
                r.backup_dir(cfg, s, str(Path(t, "repo", "backups")))
            dest = Path(t, "out")
            dev = {"name": "mt1", "address": "192.0.2.1", "ssh_host": "192.0.2.1", "ssh_user": "admin+ct", "ssh_port": 2222}
            cmds = []

            def runner(host, user, port, timeout, cmd):
                cmds.append(cmd)
                return True, "hm-file=flash/hm-backup.backup\n"

            def scp(argv, **kw):
                self.assertIn("-O", argv)
                self.assertEqual(argv[-2], "admin@192.0.2.1:flash/hm-backup.backup")
                Path(argv[-1]).write_bytes(b"backup")
                return types.SimpleNamespace(returncode=0, stderr="")
            with unittest.mock.patch.object(r.Pacer, "sleep", lambda s: None):
                for i in range(3):
                    old = dest / f"mt1-2026010{i}-000000.backup"
                    dest.mkdir(exist_ok=True)
                    old.write_bytes(b"x")
                msg = r.system_backup(cfg, s, dev, str(dest), runner, scp)
            files = sorted(dest.glob("mt1-*.backup"))
            self.assertEqual(len(files), 2)
            self.assertIn("rotated out 2 older", msg)
            self.assertEqual(stat.S_IMODE(files[-1].stat().st_mode), 0o600)
            self.assertIn("/file remove", cmds[-1])


class ConfigTests(unittest.TestCase):
    MANAGED = {"mt1": {"groups": ["routeros"], "_groups_all": ["routeros", "site_home"], "ansible_host": "192.0.2.1",
                       "ansible_user": "admin"},
               "mt2": {"groups": ["routeros"], "ansible_host": "192.0.2.2", "routeros_api_host": "mt2.example.com",
                       "routeros_api_port": 8443, "routeros_api_ro": "routeros-mt2-ro"},
               "pve1": {"groups": ["proxmox_nodes"], "ansible_host": "192.0.2.10"}}

    def test_devices_and_settings(self):
        s = r.settings({"appliances": {"routeros": {"port": "4443"}}})
        self.assertEqual(s["port"], 4443)
        devs = r.devices({}, s, self.MANAGED)
        self.assertEqual([d["name"] for d in devs], ["mt1", "mt2"])
        self.assertEqual((devs[0]["address"], devs[0]["port"], devs[0]["site"], devs[0]["ro"]),
                         ("192.0.2.1", 4443, "home", "routeros-ro"))
        self.assertEqual((devs[1]["address"], devs[1]["port"], devs[1]["ro"], devs[1]["ssh_host"]),
                         ("mt2.example.com", 8443, "routeros-mt2-ro", "192.0.2.2"))
        with self.assertRaises(hmlib.ConfigError):
            r.pick(devs, ["pve1"], None, "routeros")
        for bad in ({"routeros": {"bogus": 1}}, {"routeros": {"confirm_minutes": 1}}, {"routeros": {"config_dir": "/x"}}):
            with self.assertRaises(hmlib.ConfigError):
                r.settings({"appliances": bad})

    def test_credentials(self):
        cfg = {"secrets": {"routeros-ro": {"service": "s", "kind": "user_password", "env": "ROS_RO"},
                           "routeros-rw": {"service": "s", "kind": "env", "env": "ROS_RW"}}}
        self.assertEqual(r.credentials(cfg, "routeros-ro", {"ROS_RO_USER": "hm-ro", "ROS_RO_PASSWORD": "p:w"}),
                         ("hm-ro", "p:w"))
        self.assertEqual(r.credentials(cfg, "routeros-rw", {"ROS_RW": "hm-rw:pa:ss"}), ("hm-rw", "pa:ss"))
        with self.assertRaises(hmlib.ConfigError) as e:
            r.credentials(cfg, "routeros-ro", {})
        self.assertIn("with_secrets.py routeros-ro", str(e.exception))
        with self.assertRaises(hmlib.ConfigError) as e:
            r.credentials(cfg, "routeros-x", {})
        self.assertIn("kind: user_password", str(e.exception))

    def test_clock_after(self):
        self.assertEqual(r.clock_after({"date": "2026-12-04", "time": "23:58:30"}, 5), ("2026-12-05", "00:03:30"))
        self.assertEqual(r.clock_after({"date": "dec/31/2026", "time": "23:59:00"}, 5), ("jan/01/2027", "00:04:00"))
        with self.assertRaises(r.ApiError):
            r.clock_after({"date": "", "time": ""}, 5)


class CommandTests(unittest.TestCase):
    """The commands against a fake device, homelab.yaml and inventory replaced."""

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name)
        self.cfg = {"_root": str(self.root), "appliances": {"routeros": {}}, "secrets": {
            "routeros-ro": {"service": "s", "kind": "user_password", "env": "ROS_RO"},
            "routeros-rw": {"service": "s", "kind": "user_password", "env": "ROS_RW"}}}
        self.dev = FakeRouter(tables={
            "ip/address": [{".id": "*A", "address": "192.0.2.1/24", "interface": "ether1"}],
            "interface/vlan": [], "interface/bridge/port": [],
            "ip/firewall/address-list": [{".id": "*1", "list": "mgmt", "address": "192.0.2.0/24", "dynamic": "false"},
                                         {".id": "*2", "list": "old", "address": "198.51.100.7", "dynamic": "false"}],
            "ip/firewall/filter": [dict(x) for x in OrderTests.FILTER],
            "user": [{".id": "*1", "name": "hm-ro", "group": "hm-api-read"}],
            "user/group": [{".id": "*1", "name": "hm-api-read", "policy": "read,api,rest-api,!write,!ssh"}],
            "ip/service": [{".id": "*1", "name": "www-ssl", "port": "443", "address": "192.0.2.0/24",
                            "certificate": "hm-api"}]},
            settings={"ip/dns": {"servers": "192.0.2.53", "allow-remote-requests": "false"},
                      "system/resource": {"version": "7.16.1 (stable)", "board-name": "CHR"},
                      "system/identity": {"name": "mt1"}})
        env = {"ROS_RO_USER": "hm-ro", "ROS_RO_PASSWORD": "x", "ROS_RW_USER": "hm-rw", "ROS_RW_PASSWORD": "y"}
        managed = {"mt1": {"groups": ["routeros"], "ansible_host": "192.0.2.1", "ansible_user": "admin"}}
        self.exports = []
        patches = [
            unittest.mock.patch.dict(os.environ, env),
            unittest.mock.patch.object(hmlib, "load_config", lambda *a, **k: self.cfg),
            unittest.mock.patch.object(hmlib, "load_ansible", lambda *a, **k: (managed, "test")),
            unittest.mock.patch.object(r, "client", self.client),
            unittest.mock.patch.object(r, "local_address", lambda *a: "192.0.2.50"),
            unittest.mock.patch.object(r, "export_text", self.export_text),
            unittest.mock.patch.object(r.Pacer, "sleep", lambda s: None),
        ]
        for p in patches:
            p.start()
            self.addCleanup(p.stop)
        self.addCleanup(self.tmp.cleanup)

    def client(self, cfg, s, dev, role, env=None):
        user, pw = r.credentials(cfg, dev[role], env)
        return r.Client(r.base_url(dev), user, pw, role, transport=self.dev)

    def export_text(self, dev, runner=None, timeout=30):
        self.exports.append(dev["name"])
        return f"/ip dns set servers={self.dev.settings['ip/dns']['servers']}\n"

    def run_cmd(self, *argv):
        out = io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(out):
            rc = r.main(list(argv))
        return rc, out.getvalue()

    def write_data(self, doc):
        d = self.root / "routeros"
        d.mkdir(exist_ok=True)
        (d / "mt1.yaml").write_text(r.to_yaml(doc, "mt1"))

    def test_info(self):
        rc, out = self.run_cmd("info")
        self.assertEqual(rc, 0, out)
        self.assertIn("RouterOS 7.16.1 (stable) · CHR", out)
        self.assertIn("read-only user hm-ro in hm-api-read (api, read, rest-api)", out)
        doc = json.loads((self.root / "discovery" / "routeros-api.json").read_text())
        self.assertEqual(doc["devices"]["mt1"]["api"]["ro_policies"], ["api", "read", "rest-api"])
        self.assertEqual(self.dev.writes(), [])
        self.assertNotIn("answers any address", out)

    def test_info_on_724(self):  # GitHub issue #260: the ranges are in available-from
        svc = self.dev.tables["ip/service"][0]
        svc["available-from"] = svc.pop("address")
        rc, out = self.run_cmd("info")
        self.assertEqual(rc, 0, out)
        self.assertIn("www-ssl port 443 from 192.0.2.0/24", out)
        self.assertNotIn("answers any address", out)
        doc = json.loads((self.root / "discovery" / "routeros-api.json").read_text())
        self.assertEqual(doc["devices"]["mt1"]["api"]["www_ssl"]["address"], "192.0.2.0/24")
        svc["available-from"] = ""
        rc, out = self.run_cmd("info")
        self.assertIn("from ANY address", out)
        self.assertIn("www-ssl answers any address", out)

    def test_export_then_plan_is_empty_and_plan_never_writes(self):
        rc, out = self.run_cmd("export", "mt1", "--paths", "dns", "--paths", "ip/firewall/address-list,ip/firewall/filter")
        self.assertEqual(rc, hmlib.UNREACHABLE, out)   # ip/dns/static isn't on the fake device
        self.assertIn("not read: ip/dns/static", out)
        self.assertTrue((self.root / "routeros" / "mt1.yaml").is_file())
        rc, out = self.run_cmd("plan", "mt1")
        self.assertEqual(rc, 0, out)
        self.assertIn("mt1: in sync with the data", out)
        self.assertEqual(self.dev.writes(), [])

    def test_apply_dry_run_destructive_and_plan_id(self):
        self.write_data({"ip/firewall/address-list": {"managed": "exactly", "entries": [
            {"list": "mgmt", "address": "192.0.2.0/24"}, {"list": "new", "address": "203.0.113.0/28"}]}})
        rc, out = self.run_cmd("plan", "mt1")
        pid = out.split("plan ")[1].split()[0]
        self.assertIn("[DESTRUCTIVE: removal]", out)
        rc, out = self.run_cmd("apply", "mt1")
        self.assertEqual(rc, 1)
        self.assertIn("1 destructive change(s)", out)
        rc, out = self.run_cmd("apply", "mt1", "--allow-destructive")
        self.assertEqual(rc, 0)
        self.assertIn("dry run", out)
        rc, out = self.run_cmd("apply", "mt1", "--allow-destructive", "--plan-id", "000000000000", "--apply")
        self.assertEqual(rc, 1)
        self.assertIn("not the 000000000000", out)
        self.assertEqual(self.dev.writes(), [])
        rc, out = self.run_cmd("apply", "mt1", "--allow-destructive", "--plan-id", pid, "--apply")
        self.assertEqual(rc, 0, out)
        self.assertIn("rollback armed", out)
        self.assertIn("2026-12-05 00:03:30", out)
        self.assertIn("verified", out)
        self.assertIn("confirmed", out)
        lists = {(x["list"], x["address"]) for x in self.dev.tables["ip/firewall/address-list"]}
        self.assertEqual(lists, {("mgmt", "192.0.2.0/24"), ("new", "203.0.113.0/28")})
        self.assertEqual(self.dev.tables["system/scheduler"], [])
        self.assertEqual(self.dev.tables["file"], [])
        sched = next(c for c in self.dev.calls if c[0] == "PUT" and c[1] == "system/scheduler")[2]
        self.assertEqual(sched["on-event"], '/system backup load name=hm-rollback.backup password=""')
        self.assertEqual((sched["start-date"], sched["interval"]), ("2026-12-05", "0s"))
        # the order: backup before the scheduler, the scheduler before any change
        order = [c[1] for c in self.dev.writes()]
        self.assertLess(order.index("system/backup/save"), order.index("system/scheduler"))
        self.assertLess(order.index("system/scheduler"), order.index("ip/firewall/address-list/*2"))
        self.assertEqual(self.exports, ["mt1", "mt1"])
        self.assertTrue((self.root / "routeros" / "export" / "mt1.rsc").is_file())
        drift = json.loads((self.root / "discovery" / "routeros-api.json").read_text())["devices"]["mt1"]["drift"]
        self.assertEqual(drift["changes"], 0)

    def test_apply_firewall_order_and_settings(self):
        want = [{"chain": "input", "action": "accept", "connection-state": "established,related"},
                {"chain": "input", "action": "accept", "protocol": "icmp", "comment": "icmp"},
                {"chain": "input", "action": "drop", "comment": "drop rest"},
                {"chain": "input", "action": "accept", "src-address-list": "mgmt", "comment": "mgmt"}]
        self.write_data({"ip/dns": {"settings": {"allow-remote-requests": True}},
                         "ip/firewall/filter": {"entries": want}})
        rc, out = self.run_cmd("apply", "mt1", "--apply")
        self.assertEqual(rc, 1)
        self.assertIn("rule order", out)
        rc, out = self.run_cmd("apply", "mt1", "--apply", "--allow-destructive", "--hold")
        self.assertEqual(rc, 0, out)
        self.assertIn("held", out)
        rules = [x for x in self.dev.tables["ip/firewall/filter"] if x.get("dynamic") != "true"]
        self.assertEqual([x.get("comment", "") for x in rules], ["", "icmp", "drop rest", "mgmt"])
        self.assertEqual(self.dev.settings["ip/dns"]["allow-remote-requests"], "true")
        self.assertEqual(len(self.dev.tables["system/scheduler"]), 1)   # still armed
        rc, out = self.run_cmd("confirm", "mt1")
        self.assertIn("dry run", out)
        self.assertEqual(len(self.dev.tables["system/scheduler"]), 1)
        rc, out = self.run_cmd("confirm", "mt1", "--apply")
        self.assertEqual(rc, 0)
        self.assertEqual(self.dev.tables["system/scheduler"], [])
        rc, out = self.run_cmd("apply", "mt1", "--apply")
        self.assertEqual(rc, 0)
        self.assertIn("in sync", out)

    def test_failed_change_leaves_the_rollback_armed(self):
        self.write_data({"ip/firewall/address-list": {"entries": [{"list": "new", "address": "203.0.113.0/28"}]}})
        self.dev.fail[("PUT", "ip/firewall/address-list")] = 400
        rc, out = self.run_cmd("apply", "mt1", "--apply")
        self.assertEqual(rc, 1)
        self.assertIn("failed: HTTP 400", out)
        self.assertIn("rollback restores the pre-apply config", out)
        self.assertEqual(len(self.dev.tables["system/scheduler"]), 1)
        rc, out = self.run_cmd("apply", "mt1", "--apply")   # a second apply refuses while one is armed
        self.assertEqual(rc, 1)
        self.assertIn("already armed", out)
        rc, out = self.run_cmd("rollback", "mt1", "--apply")
        self.assertEqual(rc, 0)
        self.assertEqual(self.dev.loaded, {"name": "hm-rollback.backup", "password": ""})

    def test_drift_and_drift_report(self):
        self.write_data({"ip/dns": {"settings": {"servers": "192.0.2.54"}}})
        rc, out = self.run_cmd("drift")
        self.assertEqual(rc, 0, out)
        self.assertIn("1 change(s)", out)
        import drift_report
        lines, n = drift_report.routeros_config_lines(self.root)
        self.assertEqual(n, 1)
        self.assertIn("`mt1`: 1 difference(s)", "\n".join(lines))
        self.dev.settings["ip/dns"]["servers"] = "192.0.2.54"
        self.run_cmd("drift")
        lines, n = drift_report.routeros_config_lines(self.root)
        self.assertEqual(n, 0)
        self.assertIn("Every device matches", "\n".join(lines))
        self.assertEqual(self.dev.writes(), [])

    def test_backup_export_written_once(self):
        rc, out = self.run_cmd("backup")
        self.assertEqual(rc, 0, out)
        self.assertIn("wrote routeros/export/mt1.rsc", out)
        rc, out = self.run_cmd("backup")
        self.assertIn("unchanged", out)

    def test_get(self):
        rc, out = self.run_cmd("get", "mt1", "ip/address", "--where", "interface=ether1")
        self.assertEqual(rc, 0, out)
        self.assertEqual(json.loads(out)[0]["address"], "192.0.2.1/24")


class ConfigSetTests(unittest.TestCase):
    def test_config_set_validates_the_settings(self):
        from helpers import run
        with tempfile.TemporaryDirectory() as t:
            Path(t, "homelab.yaml").write_text("version: 1\nsite:\n  name: homelab\n")
            p = run("config_set.py", "appliances.routeros.confirm_minutes=1", cwd=t)
            self.assertNotEqual(p.returncode, 0)
            self.assertIn("confirm_minutes 2-60", p.stdout + p.stderr)
            p = run("config_set.py", "appliances.routeros.confirm_minutes=10", cwd=t)
            self.assertEqual(p.returncode, 0, p.stdout + p.stderr)
            self.assertIn("confirm_minutes: 10", Path(t, "homelab.yaml").read_text())


class TemplateTests(unittest.TestCase):
    def test_template_keys_match_the_script(self):
        text = (SCRIPTS.parent / "assets/repo-template/homelab.yaml").read_text()
        block = text.split("#   routeros:", 1)[1].split("\n\n", 1)[0]
        keys = {line.split(":", 1)[0].strip("# ").strip() for line in block.splitlines()[1:] if ":" in line}
        self.assertEqual(keys, r.SETTINGS_KEYS)
        for name in ("routeros-api-setup.yml", "routeros-command.yml"):
            self.assertTrue((SCRIPTS.parent / "assets/repo-template/ansible/playbooks" / name).is_file(), name)


if __name__ == "__main__":
    unittest.main()
