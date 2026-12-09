"""Tests for dns_api.py (GitHub issue #313): values and names, the data format, plans per record set with
destructive markers, both provider clients (read-only rule, Active24 signature, paging), delegation, the commands
end to end against fake providers, and the drift report. All data is synthetic (example.*, RFC 5737/3849)."""
import contextlib
import hashlib
import hmac
import base64
import io
import json
import os
import tempfile
import unittest
import unittest.mock
import urllib.parse
from pathlib import Path

import sys
sys.path.insert(0, str(Path(__file__).resolve().parent))
from helpers import SCRIPTS  # noqa: E402

sys.path.insert(0, str(SCRIPTS))
import hmlib  # noqa: E402
import dns_api as d  # noqa: E402
import drift_report  # noqa: E402

CF_ZONE = {"name": "example.com", "provider": "cloudflare", "ro": "cloudflare-ro", "rw": "cloudflare-rw",
           "zone_id": "", "ignore": list(d.DEFAULT_IGNORE)}
A24_ZONE = {"name": "example.net", "provider": "active24", "ro": "active24", "rw": "active24", "zone_id": "",
            "ignore": list(d.DEFAULT_IGNORE)}


def rec(name, rtype, value, ttl=300, rid=None, **kw):
    return {"id": rid or f"{name}-{rtype}-{value}", "name": name, "type": rtype, "value": value, "ttl": ttl, **kw}


class FakeCloudflare:
    """api.cloudflare.com/client/v4: zones, one zone's DNS records (paged), token verify."""

    def __init__(self, records, per_page_cap=2):
        self.records = records
        self.cap = per_page_cap
        self.calls = []

    def __call__(self, method, url, headers, body):
        u = urllib.parse.urlsplit(url)
        q = dict(urllib.parse.parse_qsl(u.query))
        path = u.path.removeprefix("/client/v4")
        self.calls.append((method, path, q, headers))
        if headers.get("Authorization") != "Bearer tok":
            return 403, json.dumps({"errors": [{"message": "Authentication error"}]}).encode()
        zone = {"id": "z1", "name": "example.com", "status": "active", "plan": {"name": "Free"},
                "name_servers": ["ada.ns.cloudflare.com", "bob.ns.cloudflare.com"]}
        if path == "/zones" and q.get("name"):
            return 200, json.dumps({"result": [zone] if q["name"] == "example.com" else []}).encode()
        if path == "/zones":
            return 200, json.dumps({"result": [zone], "result_info": {"total_pages": 1}}).encode()
        if path == "/zones/z1":
            return 200, json.dumps({"result": zone}).encode()
        if path == "/user/tokens/verify":
            return 200, json.dumps({"result": {"status": "active"}}).encode()
        if path == "/zones/z1/dns_records":
            page = int(q.get("page", 1))
            chunk = self.records[(page - 1) * self.cap: page * self.cap]
            pages = max(1, -(-len(self.records) // self.cap))
            return 200, json.dumps({"result": chunk, "result_info": {"page": page, "total_pages": pages}}).encode()
        return 404, b'{"errors": [{"message": "not found"}]}'


class FakeActive24:
    """rest.active24.cz: checks the signature like the real API (path without the query), zones, paged records."""

    def __init__(self, records, rows=2):
        self.records = records
        self.rows = rows
        self.calls = []

    def __call__(self, method, url, headers, body):
        u = urllib.parse.urlsplit(url)
        q = dict(urllib.parse.parse_qsl(u.query))
        self.calls.append((method, u.path, q, headers))
        user, _, sig = base64.b64decode(headers["Authorization"].split()[1]).decode().partition(":")
        stamp = headers.get("X-Date", "")
        import calendar
        import time
        ts = calendar.timegm(time.strptime(stamp, "%Y%m%dT%H%M%SZ"))
        want = hmac.new(b"sec", f"{method} {u.path} {ts}".encode(), hashlib.sha1).hexdigest()
        if user != "key" or sig != want or headers.get("Date") != stamp:
            return 401, b'{"title": "Incorrect api key or signature."}'
        if u.path == "/v2/check":
            return 200, b'{"verified": true}'
        if u.path == "/v1/user/self/zone":
            return 200, json.dumps({"items": [{"id": 42, "name": "example.net"}]}).encode()
        if u.path == "/v2/service/42/dns/record":
            page, rows = int(q.get("page", 1)), min(int(q.get("rowsPerPage", 20)), self.rows)
            chunk = self.records[(page - 1) * rows: page * rows]
            return 200, json.dumps({"currentPage": page, "rowsPerPage": rows, "data": chunk,
                                    "totalPages": max(1, -(-len(self.records) // rows))}).encode()
        return 404, b'{"message": "The requested URL was not found."}'


CF_RECORDS = [
    {"id": "1", "type": "A", "name": "example.com", "content": "192.0.2.10", "ttl": 1, "proxied": True,
     "proxiable": True, "comment": None, "meta": {}},
    {"id": "2", "type": "CNAME", "name": "www.example.com", "content": "example.com", "ttl": 1, "proxied": True,
     "proxiable": True, "comment": "site", "meta": {}},
    {"id": "3", "type": "MX", "name": "example.com", "content": "Mail1.Example.org", "priority": 10, "ttl": 300,
     "proxied": False, "proxiable": False, "meta": {}},
    {"id": "4", "type": "TXT", "name": "example.com", "content": '"v=spf1 " "-all"', "ttl": 300, "proxied": False,
     "proxiable": False, "meta": {}},
    {"id": "5", "type": "SRV", "name": "_imaps._tcp.example.com", "content": "0 5 993 mail.example.org",
     "data": {"priority": 0, "weight": 5, "port": 993, "target": "mail.example.org"}, "ttl": 300, "meta": {}},
    {"id": "6", "type": "TXT", "name": "_acme-challenge.example.com", "content": "token", "ttl": 120, "meta": {}},
    {"id": "7", "type": "MX", "name": "mail.example.com", "content": "route1.mx.cloudflare.net", "priority": 5,
     "ttl": 1, "meta": {"read_only": True}},
    {"id": "8", "type": "NS", "name": "example.com", "content": "ada.ns.cloudflare.com", "ttl": 86400, "meta": {}},
    {"id": "9", "type": "AAAA", "name": "v6.example.com", "content": "2001:DB8:0:0::1", "ttl": 300,
     "proxied": False, "proxiable": True, "meta": {}},
]
A24_RECORDS = [
    {"id": 11, "type": "A", "name": "example.net", "content": "198.51.100.5", "ttl": 600, "priority": None,
     "port": None, "weight": None},
    {"id": 12, "type": "MX", "name": "example.net", "content": "mx1.example.org", "ttl": 600, "priority": 10,
     "port": None, "weight": None},
    {"id": 13, "type": "SRV", "name": "_sip._tcp.example.net", "content": "sip.example.org", "ttl": 600,
     "priority": 1, "port": 5060, "weight": 2},
    {"id": 14, "type": "TXT", "name": "_acme-challenge.www.example.net", "content": "abc", "ttl": 60,
     "priority": None, "port": None, "weight": None},
    {"id": 15, "type": "CAA", "name": "example.net", "content": "letsencrypt.org", "ttl": 600, "caaFlag": 0,
     "caaTag": "issue"},
]


class ValueTests(unittest.TestCase):
    def test_canon_values(self):
        self.assertEqual(d.canon_value("A", " 192.0.2.1 "), "192.0.2.1")
        self.assertEqual(d.canon_value("AAAA", "2001:DB8:0:0::1"), "2001:db8::1")
        self.assertEqual(d.canon_value("CNAME", "Host.Example.org."), "host.example.org")
        self.assertEqual(d.canon_value("MX", "010  Mail.example.org."), "10 mail.example.org")
        self.assertEqual(d.canon_value("SRV", "0 5 0993 sip.example.org"), "0 5 993 sip.example.org")
        self.assertEqual(d.canon_value("TXT", '"v=spf1 " "-all"'), "v=spf1 -all")
        self.assertEqual(d.canon_value("TXT", 'say "hi"'), 'say "hi"')
        self.assertEqual(d.canon_value("TXT", '"a\\"b"'), 'a"b')
        self.assertEqual(d.canon_value("CAA", '0 ISSUE "letsencrypt.org"'), '0 issue "letsencrypt.org"')
        self.assertEqual(d.canon_value("TLSA", "3  1 1  ABC"), "3 1 1 ABC")
        for t, v in (("A", "192.0.2.300"), ("AAAA", "192.0.2.1"), ("MX", "mail.example.org"), ("CNAME", "a b"),
                     ("SRV", "1 2 host"), ("CAA", "issue"), ("TXT", "x" * (d.MAX_VALUE + 1))):
            with self.assertRaises(hmlib.ConfigError, msg=(t, v)):
                d.canon_value(t, v, "t")

    def test_names(self):
        self.assertEqual(d.relative("Example.com.", "example.com"), "@")
        self.assertEqual(d.relative("www.example.com", "example.com"), "www")
        self.assertEqual(d.relative("*.dev.example.com", "example.com"), "*.dev")
        self.assertEqual(d.relative("other.org", "example.com"), "other.org.")
        self.assertEqual(d.absolute("@", "example.com"), "example.com")
        self.assertEqual(d.absolute("www", "example.com"), "www.example.com")
        for good in ("@", "www", "*.dev", "_dmarc", "mail._domainkey", "a-b.c"):
            self.assertEqual(d.check_name(good, "t"), good)
        for bad in ("", "www.", "a..b", "-a", "a*", "x.*.y", "a b", None):
            with self.assertRaises(hmlib.ConfigError, msg=bad):
                d.check_name(bad, "t")

    def test_ttl_and_ignore(self):
        self.assertEqual(d.ttl_value(1, "t"), "auto")
        self.assertEqual(d.ttl_value("Auto", "t"), "auto")
        self.assertEqual(d.ttl_value("300", "t"), 300)
        self.assertIsNone(d.ttl_value(None, "t"))
        for bad in (0, "x", 604801):
            with self.assertRaises(hmlib.ConfigError):
                d.ttl_value(bad, "t")
        pats = d.DEFAULT_IGNORE + ["home TXT"]
        self.assertTrue(d.ignored("_acme-challenge", "TXT", pats))
        self.assertTrue(d.ignored("_acme-challenge.www", "TXT", pats))
        self.assertTrue(d.ignored("home", "TXT", pats))
        self.assertFalse(d.ignored("home", "A", pats))
        self.assertFalse(d.ignored("www", "TXT", pats))


class SpecTests(unittest.TestCase):
    def doc(self, *records, managed="exactly", zone="example.com"):
        return {"zone": zone, "managed": managed, "records": list(records)}

    def test_valid(self):
        sp = d.spec(self.doc({"name": "@", "type": "mx", "values": ["20 b.example.org", "10 a.example.org."]},
                             {"name": "www", "type": "CNAME", "value": "example.com", "proxied": True, "ttl": "auto"},
                             {"name": "old", "type": "A", "absent": True},
                             {"name": "@", "type": "CNAME", "values": ["t.example.org"]}), CF_ZONE, "f")
        self.assertEqual(sp["sets"][("@", "MX")]["values"], ["10 a.example.org", "20 b.example.org"])
        self.assertEqual(sp["sets"][("www", "CNAME")]["proxied"], True)
        self.assertEqual(sp["sets"][("old", "A")], {"absent": True})
        self.assertEqual(sp["managed"], "exactly")

    def test_refused(self):
        bad = [
            ({"name": "a", "type": "A", "values": []}, CF_ZONE),
            ({"name": "a", "type": "A"}, CF_ZONE),
            ({"name": "a", "type": "CNAME", "values": ["x.example.org", "y.example.org"]}, CF_ZONE),
            ({"name": "@", "type": "NS", "values": ["ns.example.org"]}, CF_ZONE),
            ({"name": "@", "type": "SOA", "values": ["x"]}, CF_ZONE),
            ({"name": "_acme-challenge", "type": "TXT", "values": ["x"]}, CF_ZONE),
            ({"name": "a", "type": "A", "values": ["192.0.2.1"], "proxied": True}, A24_ZONE),
            ({"name": "a", "type": "A", "values": ["192.0.2.1"], "comment": "x"}, A24_ZONE),
            ({"name": "a", "type": "A", "values": ["192.0.2.1"], "proxied": "yes"}, CF_ZONE),
            ({"name": "a", "type": "A", "values": ["192.0.2.1"], "color": 1}, CF_ZONE),
            ({"name": "a", "type": "a b", "values": ["x"]}, CF_ZONE),
            ({"name": "@", "type": "CNAME", "values": ["x.example.org"]}, A24_ZONE),
        ]
        for r, zone in bad:
            with self.assertRaises(hmlib.ConfigError, msg=r):
                d.spec(self.doc(r, zone=zone["name"]), zone, "f")
        with self.assertRaises(hmlib.ConfigError):   # twice
            d.spec(self.doc({"name": "a", "type": "A", "values": ["192.0.2.1"]},
                            {"name": "a", "type": "A", "values": ["192.0.2.2"]}), CF_ZONE, "f")
        with self.assertRaises(hmlib.ConfigError):   # CNAME beside another type, not at a flattened apex
            d.spec(self.doc({"name": "a", "type": "CNAME", "values": ["x.example.org"]},
                            {"name": "a", "type": "TXT", "values": ["x"]}), CF_ZONE, "f")
        for doc in ({"zone": "example.org", "records": []}, {"managed": "some"}, {"extra": 1}, [], {"records": {}}):
            with self.assertRaises(hmlib.ConfigError, msg=doc):
                d.spec(doc, CF_ZONE, "f")


class PlanTests(unittest.TestCase):
    LIVE = [rec("@", "A", "192.0.2.10", "auto", proxied=True), rec("www", "CNAME", "example.com", "auto", proxied=True),
            rec("@", "MX", "10 a.example.org"), rec("@", "MX", "20 b.example.org"), rec("old", "A", "192.0.2.99"),
            rec("_acme-challenge", "TXT", "x", skip="ignore pattern"), rec("keep", "TXT", "k")]

    def sp(self, *records, managed="exactly"):
        return d.spec({"records": list(records), "managed": managed}, CF_ZONE, "f")

    def test_plan_ops_and_destructive(self):
        sp = self.sp({"name": "@", "type": "A", "values": ["192.0.2.10"]},
                     {"name": "www", "type": "CNAME", "values": ["example.com"], "proxied": False},
                     {"name": "@", "type": "MX", "values": ["10 a.example.org"]},
                     {"name": "new", "type": "AAAA", "values": ["2001:db8::5"], "ttl": 300},
                     {"name": "keep", "type": "TXT", "values": ["k", "k2"]})
        changes = d.plan(CF_ZONE, sp, self.LIVE)
        got = {(c["op"], c["name"], c["type"]): c for c in changes}
        self.assertEqual(set(got), {("set", "www", "CNAME"), ("set", "@", "MX"), ("add", "new", "AAAA"),
                                    ("remove", "old", "A"), ("set", "keep", "TXT")})
        self.assertEqual(got[("set", "www", "CNAME")]["diff"], {"proxied": False})
        self.assertEqual(got[("set", "www", "CNAME")]["destructive"], [])           # proxied only
        self.assertEqual(got[("set", "keep", "TXT")]["destructive"], [])            # a value added
        self.assertEqual(got[("set", "@", "MX")]["destructive"],
                         ["drops 20 b.example.org", "the zone apex", "mail delivery"])
        self.assertEqual(got[("remove", "old", "A")]["destructive"], ["removes the record set"])
        self.assertEqual(got[("remove", "old", "A")]["ids"], ["old-A-192.0.2.99"])
        self.assertEqual(got[("add", "new", "AAAA")]["destructive"], [])
        # the ignored record is never planned; no TTL in the data: not compared
        self.assertFalse(any(c["name"] == "_acme-challenge" for c in changes))
        self.assertNotIn("ttl", got[("set", "@", "MX")]["diff"])
        text = "\n".join(d.render(CF_ZONE, changes))
        self.assertIn("5 change(s), 2 destructive · plan " + d.plan_id(changes), text)
        self.assertIn("  - old A 192.0.2.99   [DESTRUCTIVE: removes the record set]", text)
        self.assertIn("  + new AAAA 2001:db8::5 (ttl 300)", text)
        self.assertIn("  ~ www CNAME proxied: True -> False", text)

    def test_listed_absent_and_ttl(self):
        sp = self.sp({"name": "old", "type": "A", "absent": True},
                     {"name": "keep", "type": "TXT", "values": ["k"], "ttl": "auto"}, managed="listed")
        changes = d.plan(CF_ZONE, sp, self.LIVE)
        self.assertEqual([(c["op"], c["name"]) for c in changes], [("set", "keep"), ("remove", "old")])
        self.assertEqual(changes[0]["diff"], {"ttl": "auto"})
        self.assertEqual(d.plan(CF_ZONE, self.sp({"name": "gone", "type": "A", "absent": True}, managed="listed"),
                                self.LIVE), [])

    def test_plan_id_is_stable(self):
        sp = self.sp({"name": "new", "type": "A", "values": ["192.0.2.1"]}, managed="listed")
        a, b = d.plan(CF_ZONE, sp, self.LIVE), d.plan(CF_ZONE, sp, list(reversed(self.LIVE)))
        self.assertEqual(d.plan_id(a), d.plan_id(b))
        self.assertNotEqual(d.plan_id(a), d.plan_id([]))

    def test_export_round_trip(self):
        live = [d.cf_record(r, "example.com") for r in CF_RECORDS]
        for r in live:
            if r["type"] == "SOA" or (r["type"] == "NS" and r["name"] == "@"):
                r["skip"] = "apex"
            elif not r.get("skip") and d.ignored(r["name"], r["type"], CF_ZONE["ignore"]):
                r["skip"] = "ignore"
        doc, notes = d.export_doc(CF_ZONE, live, "exactly")
        self.assertEqual(notes, [])
        names = [(e["name"], e["type"]) for e in doc["records"]]
        self.assertEqual(names, [("@", "A"), ("@", "MX"), ("@", "TXT"), ("_imaps._tcp", "SRV"), ("v6", "AAAA"),
                                 ("www", "CNAME")])
        www = doc["records"][-1]
        self.assertEqual(www, {"name": "www", "type": "CNAME", "ttl": "auto", "values": ["example.com"],
                               "proxied": True, "comment": "site"})
        self.assertNotIn("proxied", doc["records"][1])   # MX can't be proxied
        self.assertEqual(d.plan(CF_ZONE, d.spec(doc, CF_ZONE, "f"), live), [])
        text = d.to_yaml(doc, CF_ZONE)
        self.assertTrue(text.startswith("# Public DNS zone example.com"))
        p = Path(tempfile.mkdtemp()) / "z.yaml"
        p.write_text(text)
        self.assertEqual(d.load_yaml(p), json.loads(json.dumps(doc)))

    def test_export_notes(self):
        live = [rec("a", "A", "192.0.2.1", 300, proxied=False, proxiable=True),
                rec("a", "A", "192.0.2.2", 600, proxied=True, proxiable=True, comment="x")]
        doc, notes = d.export_doc(CF_ZONE, live, "listed")
        self.assertEqual(doc["records"][0]["ttl"], 300)
        self.assertEqual(len(notes), 3)
        self.assertEqual(doc["managed"], "listed")


class ClientTests(unittest.TestCase):
    def test_cloudflare_records_paged_and_normalised(self):
        fake = FakeCloudflare(CF_RECORDS)
        c = d.Cloudflare("tok", transport=fake)
        self.assertEqual(c.zone_id("example.com"), "z1")
        recs = {(r["name"], r["type"]): r for r in c.records("z1", "example.com")}
        self.assertEqual(len(recs), 9)
        self.assertEqual(sum(1 for x in fake.calls if x[1] == "/zones/z1/dns_records"), 5)   # 9 records, 2 a page
        self.assertEqual(recs[("@", "A")]["ttl"], "auto")
        self.assertEqual(recs[("@", "MX")]["value"], "10 mail1.example.org")
        self.assertEqual(recs[("@", "TXT")]["value"], "v=spf1 -all")
        self.assertEqual(recs[("_imaps._tcp", "SRV")]["value"], "0 5 993 mail.example.org")
        self.assertEqual(recs[("v6", "AAAA")]["value"], "2001:db8::1")
        self.assertEqual(recs[("mail", "MX")]["skip"], "read-only at Cloudflare")
        with self.assertRaises(d.ApiError):
            c.zone_id("example.org")
        with self.assertRaisesRegex(d.ApiError, "403.*Zone → DNS Read.*Authentication error"):
            d.Cloudflare("bad", transport=fake).zone_id("example.com")

    def test_read_only_client_sends_get_only(self):
        fake = FakeCloudflare([])
        c = d.Cloudflare("tok", transport=fake)
        for method in ("POST", "PUT", "PATCH", "DELETE"):
            with self.assertRaisesRegex(d.ApiError, "is a write"):
                c.request(method, "/zones/z1/dns_records")
        self.assertEqual(fake.calls, [])

    def test_active24_signature_and_paging(self):
        fake = FakeActive24(A24_RECORDS)
        c = d.Active24("key", "sec", transport=fake, clock=lambda: 1765300000)
        self.assertEqual(c.verify(), "active")
        self.assertEqual(c.zone_id("example.net"), "42")
        recs = c.records("42", "example.net")
        self.assertEqual(len(recs), 5)
        self.assertEqual(sum(1 for x in fake.calls if x[1].endswith("/dns/record")), 3)
        self.assertTrue(all(x[2].get("rowsPerPage") == "500" for x in fake.calls if x[1].endswith("/dns/record")))
        by = {(r["name"], r["type"]): r for r in recs}
        self.assertEqual(by[("@", "MX")]["value"], "10 mx1.example.org")
        self.assertEqual(by[("_sip._tcp", "SRV")]["value"], "1 2 5060 sip.example.org")
        self.assertEqual(by[("@", "CAA")]["unverified"], ["caaFlag", "caaTag"])
        stamp = fake.calls[0][3]["X-Date"]
        self.assertEqual(stamp, "20251209T170640Z")
        with self.assertRaisesRegex(d.ApiError, "401: API key or secret wrong"):
            d.Active24("key", "other", transport=fake).verify()
        with self.assertRaisesRegex(d.ApiError, "must be a number"):
            c.records("../x", "example.net")
        with self.assertRaisesRegex(d.ApiError, "is a write"):
            c.request("DELETE", "/v2/service/42/dns/record/11")

    def test_delegation(self):
        cf = ["ada.ns.cloudflare.com", "bob.ns.cloudflare.com"]
        self.assertEqual(d.delegation("cloudflare", cf, cf)["state"], "here")
        self.assertEqual(d.delegation("cloudflare", cf, ["ns1.example.org"])["state"], "elsewhere")
        self.assertEqual(d.delegation("cloudflare", cf, None)["state"], "unknown")
        self.assertEqual(d.delegation("cloudflare", cf, [])["state"], "unknown")
        self.assertEqual(d.delegation("active24", [], ["ns1.websupport.cz", "ns3.websupport.eu"])["state"], "here")
        self.assertEqual(d.delegation("active24", [], cf)["state"], "elsewhere")


class ConfigTests(unittest.TestCase):
    def cfg(self, dns, secrets=None):
        return {"_root": "/x", "dns": dns, "secrets": secrets or {}}

    def test_settings(self):
        s = d.settings(self.cfg({"zones": [{"name": "Example.COM.", "provider": "Cloudflare"},
                                           {"name": "example.net", "provider": "active24", "ignore": ["x TXT"]}]}))
        self.assertEqual(s["config_dir"], "dns")
        self.assertEqual(s["zones"][0], {**CF_ZONE})
        self.assertEqual(s["zones"][1]["ignore"], ["x TXT"])
        self.assertEqual((s["zones"][1]["ro"], s["zones"][1]["rw"]), ("active24", "active24"))
        self.assertEqual(d.settings(self.cfg(None))["zones"], [])
        for bad in ({"zones": [{"name": "example.com", "provider": "route53"}]}, {"zones": [{"name": "x"}]},
                    {"zones": [{"name": "example.com", "provider": "cloudflare", "secret": "x"}]},
                    {"zones": [{"name": "example.com", "provider": "cloudflare", "ignore": "x"}]},
                    {"zones": [{"name": "example.com", "provider": "cloudflare"}] * 2},
                    {"config_dir": "../x"}, {"other": 1}, {"zones": {}}, []):
            with self.assertRaises(hmlib.ConfigError, msg=bad):
                d.settings(self.cfg(bad))
        with self.assertRaisesRegex(hmlib.ConfigError, "dns_api.py zones"):
            d.pick(d.settings(self.cfg({})), [])
        with self.assertRaisesRegex(hmlib.ConfigError, "not in dns.zones: example.org"):
            d.pick(d.settings(self.cfg({"zones": [CF_ZONE]})), ["example.org"])

    def test_secrets(self):
        cfg = self.cfg({}, {"cloudflare-ro": {"service": "s", "kind": "env", "env": "CF_RO"},
                            "active24": {"service": "s", "kind": "user_password", "env": "A24"},
                            "a24env": {"service": "s", "kind": "env", "env": "A24E"},
                            "bad": {"service": "s", "kind": "proxmox_token"}})
        env = {"CF_RO": "tok", "A24_USER": "key", "A24_PASSWORD": "sec", "A24E": "key:sec"}
        self.assertEqual(d.make_client(cfg, "cloudflare", "cloudflare-ro", env=env).token, "tok")
        c = d.make_client(cfg, "active24", "active24", env=env)
        self.assertEqual((c.key, c.secret, c.role), ("key", "sec", "ro"))
        self.assertEqual(d.make_client(cfg, "active24", "a24env", env=env).secret, "sec")
        with self.assertRaisesRegex(hmlib.ConfigError, "not in the environment: run under `with_secrets.py"):
            d.make_client(cfg, "cloudflare", "cloudflare-ro", env={})
        with self.assertRaisesRegex(hmlib.ConfigError, "kind: user_password.*API_KEY:API_SECRET"):
            d.make_client(cfg, "active24", "missing", env=env)
        for prov in ("cloudflare", "active24"):
            with self.assertRaises(hmlib.ConfigError):
                d.make_client(cfg, prov, "bad", env=env)


class CommandTests(unittest.TestCase):
    """The commands against fake providers; homelab.yaml replaced."""

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name)
        self.cfg = {"_root": str(self.root),
                    "dns": {"zones": [{"name": "example.com", "provider": "cloudflare"},
                                      {"name": "example.net", "provider": "active24", "zone_id": "42"}]},
                    "secrets": {"cloudflare-ro": {"service": "s", "kind": "env", "env": "CF_RO"},
                                "active24": {"service": "s", "kind": "user_password", "env": "A24"}}}
        self.cf, self.a24 = FakeCloudflare([dict(r) for r in CF_RECORDS]), FakeActive24([dict(r) for r in A24_RECORDS])
        patches = [
            unittest.mock.patch.dict(os.environ, {"CF_RO": "tok", "A24_USER": "key", "A24_PASSWORD": "sec"}),
            unittest.mock.patch.object(hmlib, "load_config", lambda *a, **k: self.cfg),
            unittest.mock.patch.object(d, "http", self.http),
            unittest.mock.patch.object(d, "dig_ns", lambda zone: {
                "example.com": ["ada.ns.cloudflare.com", "bob.ns.cloudflare.com"],
                "example.net": ["ada.ns.cloudflare.com"]}.get(zone)),
        ]
        for p in patches:
            p.start()
            self.addCleanup(p.stop)
        self.addCleanup(self.tmp.cleanup)

    def http(self, method, url, headers, body=None):
        return (self.cf if "cloudflare" in url else self.a24)(method, url, headers, body)

    def run_cmd(self, *argv):
        out = io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(out):
            rc = d.main(list(argv))
        return rc, out.getvalue()

    def discovery(self):
        return json.loads((self.root / "discovery" / "dns.json").read_text())["zones"]

    def test_info_and_zones(self):
        rc, out = self.run_cmd("info")
        self.assertEqual(rc, 0, out)
        self.assertIn("example.com (cloudflare, id z1): 6 record(s) (A 1, AAAA 1, CNAME 1, MX 1, SRV 1, TXT 1) · not "
                      "managed: 1 ignore pattern, 1 read-only at Cloudflare, 1 apex NS/SOA (the provider's) · "
                      "delegated here", out)
        self.assertIn("example.net (active24, id 42): 4 record(s)", out)
        self.assertIn("DELEGATED ELSEWHERE (ada.ns.cloudflare.com)", out)
        self.assertIn("CAA: fields this script does not know yet", out)
        z = self.discovery()
        self.assertEqual(z["example.net"]["info"]["delegation"]["state"], "elsewhere")
        self.assertEqual(z["example.com"]["info"]["types"]["CNAME"], 1)
        rc, out = self.run_cmd("zones", "--provider", "cloudflare")
        self.assertEqual(rc, 0)
        self.assertIn("example.com  id z1 · active · delegated here", out)
        self.assertIn("in dns.zones", out)
        self.assertFalse(any(m != "GET" for m, *_ in self.cf.calls + self.a24.calls))

    def test_export_plan_drift(self):
        rc, out = self.run_cmd("plan")
        self.assertEqual(rc, 0)
        self.assertIn("no zone has data in dns/ yet", out)
        rc, out = self.run_cmd("export", "example.com")
        self.assertEqual(rc, 0, out)
        self.assertIn("Wrote dns/example.com.yaml: 6 record set(s) from 6 record(s), 3 not managed", out)
        self.assertIn("should show no changes", out)
        rc, out = self.run_cmd("plan", "example.com")
        self.assertEqual((rc, out.strip()), (0, "example.com (cloudflare): in sync with the data"))
        f = self.root / "dns" / "example.com.yaml"
        f.write_text(f.read_text().replace("values: [192.0.2.10]", "values: [192.0.2.11]")
                     + "  - {name: new, type: A, values: [192.0.2.20]}\n")
        self.cf.records = [r for r in self.cf.records if r["id"] != "9"] + [
            {"id": "10", "type": "A", "name": "stale.example.com", "content": "192.0.2.30", "ttl": 1, "meta": {}}]
        rc, out = self.run_cmd("plan", "--json")
        self.assertEqual(rc, 0)
        doc = json.loads(out)["example.com"]
        self.assertEqual(sorted((c["op"], c["name"], c["type"]) for c in doc["changes"]),
                         [("add", "new", "A"), ("add", "v6", "AAAA"), ("remove", "stale", "A"), ("set", "@", "A")])
        rc, out = self.run_cmd("drift")
        self.assertEqual(rc, 0, out)
        drift = self.discovery()["example.com"]["drift"]
        self.assertEqual((drift["changes"], drift["destructive"]), (4, 2))
        self.assertNotIn("drift", self.discovery().get("example.net", {}))   # no data, no drift entry
        lines, n = drift_report.dns_lines(self.root)
        self.assertEqual(n, 1)
        self.assertIn("- `example.com`: 4 difference(s) (2 destructive to undo)", "\n".join(lines))
        self.run_cmd("info", "example.net")
        lines, n = drift_report.dns_lines(self.root)
        self.assertEqual(n, 2)
        self.assertIn("`example.net`: delegated to another provider", "\n".join(lines))

    def test_get_and_errors(self):
        rc, out = self.run_cmd("get", "example.net", "--type", "mx")
        self.assertEqual(rc, 0)
        self.assertEqual([r["value"] for r in json.loads(out)], ["10 mx1.example.org"])
        rc, out = self.run_cmd("get", "example.com", "--name", "@")
        self.assertEqual({r["type"] for r in json.loads(out)}, {"A", "MX", "NS", "TXT"})
        os.environ["CF_RO"] = "wrong"
        rc, out = self.run_cmd("plan", "example.com")
        self.assertEqual(rc, 0)   # no data yet: not read
        (self.root / "dns").mkdir()
        (self.root / "dns" / "example.com.yaml").write_text("records: []\n")
        rc, out = self.run_cmd("drift", "example.com")
        self.assertEqual(rc, hmlib.UNREACHABLE)
        self.assertIn("HTTP 403", self.discovery()["example.com"]["drift"]["error"])
        rc, out = self.run_cmd("plan", "example.org")
        self.assertEqual(rc, 3)
        self.assertIn("not in dns.zones", out)


class TemplateTests(unittest.TestCase):
    def test_template_documents_the_settings(self):
        text = (SCRIPTS.parent / "assets/repo-template/homelab.yaml").read_text()
        block = text.split("\ndns:", 1)[1].split("\n\n", 1)[0]
        for key in d.SETTINGS_KEYS | d.ZONE_KEYS:
            self.assertIn(key, block)
        self.assertTrue((SCRIPTS.parent / "assets/repo-template/dns/README.md").is_file())
        self.assertTrue((SCRIPTS.parent / "references/dns.md").is_file())


if __name__ == "__main__":
    unittest.main()
