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
        self.batches = []
        self.next = 100
        self.fail_batch = False

    @staticmethod
    def raw(x, rid):
        """A batch body record as the list call returns it."""
        r = {"id": rid, "type": x["type"], "name": x["name"], "ttl": x.get("ttl", 1), "proxied": x.get("proxied", False),
             "proxiable": x["type"] in ("A", "AAAA", "CNAME"), "comment": x.get("comment"), "meta": {}}
        if "data" in x:
            r["data"] = x["data"]
            r["content"] = " ".join(str(v) for v in x["data"].values())
        else:
            r["content"] = x["content"]
        if "priority" in x:
            r["priority"] = x["priority"]
        return r

    def __call__(self, method, url, headers, body):
        u = urllib.parse.urlsplit(url)
        q = dict(urllib.parse.parse_qsl(u.query))
        path = u.path.removeprefix("/client/v4")
        self.calls.append((method, path, q, headers))
        if headers.get("Authorization") not in ("Bearer tok", "Bearer rwtok"):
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
        if path == "/zones/z1/dns_records/batch" and method == "POST":
            if headers.get("Authorization") != "Bearer rwtok":
                return 403, json.dumps({"errors": [{"message": "Unauthorized to access requested resource"}]}).encode()
            if self.fail_batch:
                return 400, json.dumps({"success": False, "errors": [{"message": "synthetic"}]}).encode()
            self.batches.append(body)
            ids = {r["id"] for r in self.records}
            for x in body.get("deletes", []) + body.get("puts", []):
                if x["id"] not in ids:
                    return 404, b'{"errors": [{"message": "Record does not exist."}]}'
            gone = {x["id"] for x in body.get("deletes", [])}
            self.records = [r for r in self.records if r["id"] not in gone]
            for x in body.get("puts", []):
                i = next(i for i, r in enumerate(self.records) if r["id"] == x["id"])
                self.records[i] = self.raw(x, x["id"])
            for x in body.get("posts", []):
                self.next += 1
                self.records.append(self.raw(x, f"n{self.next}"))
            return 200, json.dumps({"success": True, "result": {}}).encode()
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
        self.writes = []
        self.next = 100
        self.fail_at = None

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
        if method in ("POST", "PUT", "DELETE"):
            if self.fail_at is not None and len(self.writes) == self.fail_at:
                return 400, b'{"title": "synthetic failure"}'
            self.writes.append((method, u.path, body))
            body = {**body, "name": f"{body['name']}.example.net"}   # the API appends the zone (live behaviour)
            if method == "POST" and u.path == "/v2/service/42/dns/record":
                self.next += 1
                self.records.append({"id": self.next, "priority": None, "port": None, "weight": None, **body})
                return 201, b"{}"
            rid = int(u.path.rsplit("/", 1)[1])
            i = next((i for i, r in enumerate(self.records) if r["id"] == rid), None)
            if i is None:
                return 404, b'{"message": "not found"}'
            if method == "DELETE":
                self.records.pop(i)
                return 204, b""
            self.records[i] = {"id": rid, "priority": None, "port": None, "weight": None, **body}
            return 200, b"{}"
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
        self.assertIn("5 change(s), 2 destructive · plan " + d.plan_id(changes, "example.com"), text)
        self.assertNotEqual(d.plan_id(changes, "example.com"), d.plan_id(changes, "example.net"))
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


class ProviderCase(unittest.TestCase):
    """Fake providers behind dns_api's HTTP; homelab.yaml replaced."""

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name)
        self.cfg = {"_root": str(self.root),
                    "dns": {"zones": [{"name": "example.com", "provider": "cloudflare"},
                                      {"name": "example.net", "provider": "active24", "zone_id": "42"}]},
                    "secrets": {"cloudflare-ro": {"service": "s", "kind": "env", "env": "CF_RO"},
                                "cloudflare-rw": {"service": "s", "kind": "env", "env": "CF_RW"},
                                "active24": {"service": "s", "kind": "user_password", "env": "A24"}}}
        self.cf, self.a24 = FakeCloudflare([dict(r) for r in CF_RECORDS]), FakeActive24([dict(r) for r in A24_RECORDS])
        patches = [
            unittest.mock.patch.dict(os.environ, {"CF_RO": "tok", "CF_RW": "rwtok", "A24_USER": "key", "A24_PASSWORD": "sec"}),
            unittest.mock.patch.object(hmlib, "load_config", lambda *a, **k: self.cfg),
            unittest.mock.patch.object(d, "http", self.http),
            unittest.mock.patch.object(d.time, "sleep", lambda x: None),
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



class CommandTests(ProviderCase):
    """The read-only commands against the fake providers."""

    def test_info_and_zones(self):
        rc, out = self.run_cmd("info")
        self.assertEqual(rc, 0, out)
        self.assertIn("example.com (cloudflare, id z1): 6 record(s) (A 1, AAAA 1, CNAME 1, MX 1, SRV 1, TXT 1) · not "
                      "managed: 1 ignore pattern, 1 read-only at Cloudflare, 1 apex NS/SOA (the provider's) · "
                      "delegated here", out)
        self.assertIn("example.net (active24, id 42): 3 record(s) (A 1, MX 1, SRV 1) · not managed: 1 ignore pattern, "
                      "1 fields not known yet", out)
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


class OperationTests(unittest.TestCase):
    LIVE = [rec("@", "MX", "10 a.example.org", rid="m1"), rec("@", "MX", "20 b.example.org", rid="m2"),
            rec("www", "CNAME", "old.example.org", "auto", rid="c1", proxied=True, proxiable=True, comment="web"),
            rec("t", "TXT", "x", 300, rid="t1"), rec("gone", "A", "192.0.2.9", rid="g1"),
            rec("_acme-challenge", "TXT", "keep", rid="a1", skip="ignore pattern")]

    def ops(self, zone, *records):
        sp = d.spec({"records": list(records), "managed": "listed"}, zone, "f")
        return d.operations(zone, d.plan(zone, sp, self.LIVE), self.LIVE)

    def test_changes_become_record_operations(self):
        ops = self.ops(CF_ZONE, {"name": "@", "type": "MX", "values": ["10 a.example.org", "30 c.example.org"]},
                       {"name": "www", "type": "CNAME", "values": ["new.example.org"]},
                       {"name": "t", "type": "TXT", "values": ["x", "y", "z"], "ttl": 600},
                       {"name": "gone", "type": "A", "absent": True},
                       {"name": "new", "type": "A", "values": ["192.0.2.1"], "proxied": False})
        view = [(o["op"], o["name"], o["type"], o["value"], o.get("id")) for o in ops]
        self.assertEqual(view, [
            ("update", "@", "MX", "30 c.example.org", "m2"),           # a dropped value paired with a new one
            ("delete", "gone", "A", "192.0.2.9", "g1"),
            ("create", "new", "A", "192.0.2.1", None),
            ("update", "t", "TXT", "x", "t1"),                          # its TTL
            ("create", "t", "TXT", "y", None), ("create", "t", "TXT", "z", None),
            ("update", "www", "CNAME", "new.example.org", "c1")])       # one update, not delete + create
        www = ops[-1]
        self.assertEqual((www["proxied"], www["comment"], www["ttl"]), (True, "web", "auto"))   # kept
        self.assertEqual(ops[3]["ttl"], 600)
        self.assertFalse(any(o["name"] == "_acme-challenge" for o in ops))
        text = "\n".join(d.render_ops(ops))
        self.assertIn("update www CNAME old.example.org -> new.example.org (id c1) (ttl auto, proxied, comment 'web')",
                      text)
        self.assertIn("delete gone A 192.0.2.9 (id g1)", text)

    def test_cloudflare_bodies(self):
        o = {"name": "@", "type": "MX", "value": "10 mail.example.org", "ttl": "auto"}
        self.assertEqual(d.cf_body("example.com", o), {"name": "example.com", "type": "MX", "ttl": 1,
                                                        "content": "mail.example.org", "priority": 10})
        o = {"name": "_sip._tcp", "type": "SRV", "value": "1 2 5060 sip.example.org", "ttl": 300}
        self.assertEqual(d.cf_body("example.com", o)["data"],
                         {"priority": 1, "weight": 2, "port": 5060, "target": "sip.example.org"})
        o = {"name": "@", "type": "CAA", "value": '0 issue "letsencrypt.org"', "ttl": None}
        self.assertEqual(d.cf_body("example.com", o)["data"], {"flags": 0, "tag": "issue", "value": "letsencrypt.org"})
        o = {"name": "x", "type": "TXT", "value": 'a"b' + "c" * 300, "proxied": None, "comment": ""}
        body = d.cf_body("example.com", o)
        self.assertEqual(d.unquote_txt(body["content"]), 'a"b' + "c" * 300)
        self.assertEqual(body["content"].count('" "'), 1)                # split into strings of 255
        self.assertEqual(body["comment"], "")
        self.assertNotIn("proxied", body)
        self.assertEqual(d.a24_body("example.net", {"name": "_sip._tcp", "type": "SRV", "value": "1 2 5060 s.example.org",
                                                     "ttl": None}),
                         {"type": "SRV", "name": "_sip._tcp", "ttl": 600, "content": "s.example.org",
                          "priority": 1, "weight": 2, "port": 5060})


class ApplyTests(ProviderCase):
    """apply end to end against the fake providers (CommandTests' setup)."""

    def edit(self, zone, old, new, extra=""):
        f = self.root / "dns" / f"{zone}.yaml"
        text = f.read_text()
        self.assertIn(old, text)
        f.write_text(text.replace(old, new) + extra)

    def pid(self, zone):
        rc, out = self.run_cmd("plan", zone, "--json")
        return json.loads(out)[zone]["plan_id"]

    def test_cloudflare_apply(self):
        self.run_cmd("export", "example.com")
        self.edit("example.com", "values: [192.0.2.10]", "values: [192.0.2.11]",
                  "  - {name: new, type: TXT, values: [hello]}\n")
        rc, out = self.run_cmd("apply", "example.com")                     # a dry run
        self.assertEqual(rc, 0)
        self.assertIn("2 operation(s) at cloudflare:", out)
        self.assertIn("update @ A 192.0.2.10 -> 192.0.2.11 (id 1)", out)
        self.assertIn("Dry run.", out)
        self.assertIn("--allow-destructive --apply", out)
        self.assertEqual(self.cf.batches, [])
        self.assertFalse(any(m != "GET" for m, *_ in self.cf.calls))
        rc, out = self.run_cmd("apply", "example.com", "--apply")
        self.assertEqual(rc, 1)
        self.assertIn("refused: --apply needs --plan-id", out)
        pid = self.pid("example.com")
        rc, out = self.run_cmd("apply", "example.com", "--plan-id", "000000000000", "--apply")
        self.assertIn(f"refused: the plan is {pid}", out)
        rc, out = self.run_cmd("apply", "example.com", "--plan-id", pid, "--apply")
        self.assertEqual(rc, 1)
        self.assertIn("refused: 1 destructive change(s)", out)
        self.assertEqual(self.cf.batches, [])
        rc, out = self.run_cmd("apply", "example.com", "--plan-id", pid, "--allow-destructive", "--apply")
        self.assertEqual(rc, 0, out)
        self.assertIn("Snapshot of the zone before the change: dns/export/example.com.yaml", out)
        self.assertIn("read back: the zone matches dns/example.com.yaml", out)
        self.assertEqual(len(self.cf.batches), 1)
        b = self.cf.batches[0]
        self.assertEqual([x["id"] for x in b["puts"]], ["1"])
        self.assertEqual(b["posts"], [{"name": "new.example.com", "type": "TXT", "ttl": 1, "content": '"hello"'}])
        self.assertNotIn("deletes", b)
        writes = [x for x in self.cf.calls if x[0] != "GET"]
        self.assertTrue(all(x[3]["Authorization"] == "Bearer rwtok" for x in writes))
        snap = (self.root / "dns/export/example.com.yaml").read_text()
        self.assertTrue(snap.startswith("# Snapshot of example.com at cloudflare"))
        self.assertIn("values: [192.0.2.10]", snap)                       # the zone as it was
        self.assertNotIn("name: new,", snap)
        self.assertEqual(self.discovery()["example.com"]["drift"]["changes"], 0)
        self.assertEqual(self.discovery()["example.com"]["drift"]["applied"]["plan_id"], pid)
        rc, out = self.run_cmd("plan", "example.com")
        self.assertIn("in sync with the data", out)

    def test_cloudflare_failure_and_read_only_token(self):
        self.run_cmd("export", "example.com")
        self.edit("example.com", "", "", "  - {name: new, type: A, values: [192.0.2.5]}\n")
        pid = self.pid("example.com")
        self.cf.fail_batch = True
        rc, out = self.run_cmd("apply", "example.com", "--plan-id", pid, "--apply")
        self.assertEqual(rc, 1)
        self.assertIn("HTTP 400", out)
        self.assertIn("`plan example.com` shows what is left", out)
        self.cf.fail_batch = False
        os.environ["CF_RW"] = "tok"                                         # the read-only token as rw by mistake
        rc, out = self.run_cmd("apply", "example.com", "--plan-id", pid, "--apply")
        self.assertEqual(rc, 1)
        self.assertIn("HTTP 403", out)
        self.assertIn("DNS Edit for a write", out)

    def test_active24_apply(self):
        self.a24.records = [r for r in self.a24.records if r["type"] != "CAA"]
        self.run_cmd("export", "example.net")
        self.edit("example.net", "values: [1 2 5060 sip.example.org]", "values: [1 2 5061 sip.example.org]",
                  "  - {name: www, type: CNAME, values: [example.net]}\n"
                  "  - {name: mail, type: MX, values: [10 mx1.example.org, 20 mx2.example.org]}\n")
        pid = self.pid("example.net")
        rc, out = self.run_cmd("apply", "example.net", "--plan-id", pid, "--allow-destructive", "--apply")
        self.assertEqual(rc, 0, out)
        self.assertEqual([(m, p.rsplit("/", 1)[-1]) for m, p, _ in self.a24.writes],
                         [("PUT", "13"), ("POST", "record"), ("POST", "record"), ("POST", "record")])   # updates first
        self.assertEqual(self.a24.writes[0][2], {"type": "SRV", "name": "_sip._tcp", "ttl": 600,
                                                 "content": "sip.example.org", "priority": 1, "weight": 2,
                                                 "port": 5061})   # relative: the API appends the zone
        self.assertIn("in sync", self.run_cmd("plan", "example.net")[1])
        self.edit("example.net", "values: [198.51.100.5]", "values: [198.51.100.6]")   # the apex: not verified yet
        pid = self.pid("example.net")
        rc, out = self.run_cmd("apply", "example.net", "--plan-id", pid, "--allow-destructive", "--apply")
        self.assertEqual(rc, 1)
        self.assertIn("Active24 writes at the zone apex (@) are not verified yet", out)
        self.assertEqual(len(self.a24.writes), 4)

    def test_active24_stops_at_first_failure_and_unknown_types(self):
        self.run_cmd("export", "example.net")
        self.edit("example.net", "", "", "  - {name: a, type: A, values: [192.0.2.1]}\n"
                  "  - {name: b, type: A, values: [192.0.2.2]}\n")
        pid = self.pid("example.net")
        self.a24.fail_at = 1
        rc, out = self.run_cmd("apply", "example.net", "--plan-id", pid, "--apply")
        self.assertEqual(rc, 1)
        self.assertIn("create b A 192.0.2.2 failed after 1 of 2 operation(s)", out)
        self.assertEqual(len(self.a24.writes), 1)
        self.a24.fail_at = None
        rc, out = self.run_cmd("plan", "example.net")
        self.assertIn("+ b A 192.0.2.2", out)
        self.assertNotIn("+ a A", out)
        self.assertNotIn("CAA", (self.root / "dns/example.net.yaml").read_text())   # not managed: not exported
        self.edit("example.net", "", "", "  - {name: '@', type: CAA, values: ['0 issue \"example.org\"']}\n")
        pid = self.pid("example.net")
        rc, out = self.run_cmd("apply", "example.net", "--plan-id", pid, "--allow-destructive", "--apply")
        self.assertEqual(rc, 1)
        self.assertIn("@ CAA have fields this script does not know yet; Active24 writes of CAA are not verified", out)
        self.assertEqual(len(self.a24.writes), 1)


FACTS = {"rules": [{"match": "exact", "value": "www.example.com", "acl": "Web", "firewall": "fw1"},
                   {"match": "exact", "value": "old.example.com", "acl": "Old", "firewall": "fw1"},
                   {"match": "suffix", "value": "apps.example.com", "acl": "Apps", "firewall": "fw1"},
                   {"match": "exact", "value": "other.example.org", "acl": "Other", "firewall": "fw1"}],
         "acme": [("fw1", "web", ["www.example.com", "gone.example.com", "*.apps.example.com", "x.example.org"])],
         "firewalls": ["fw1"], "audited_at": "2027-01-15"}


class CheckTests(unittest.TestCase):
    LIVE = [rec("www", "A", "192.0.2.10"), rec("x.apps", "CNAME", "www.example.com"),
            rec("vpn", "A", "192.0.2.10"), rec("fwd", "CNAME", "www.example.com"),
            rec("lan", "A", "192.168.1.5"), rec("v6", "AAAA", "fd00::5"), rec("pub", "A", "203.0.113.7"),
            rec("ref", "CNAME", "missing.example.com"), rec("ok", "CNAME", "pub.example.com"),
            rec("ext", "CNAME", "gone.example.org"), rec("ext2", "CNAME", "fine.example.org"),
            rec("tun", "CNAME", "6ff42ae2-765d-4adf-8112-31c55c1551ef.cfargotunnel.com"),
            rec("*.wild", "A", "203.0.113.8"), rec("@", "NS", "ns1.example.org", skip="apex NS/SOA (the provider's)")]

    def run_check(self, facts=FACTS, resolve=None):
        zones = {"example.com": {r["name"] for r in self.LIVE if not r.get("skip")}}
        return d.check_zone(CF_ZONE, self.LIVE, zones, facts, resolve)

    def test_findings(self):
        lookups = []

        def resolve(n):
            lookups.append(n)
            return "NXDOMAIN" if n == "gone.example.org" else "NOERROR"
        found, notes = self.run_check(resolve=resolve)
        got = {k: sev for k, sev, _ in found}
        self.assertEqual(got, {
            "dns-private-address-lan-example-com": "low", "dns-private-address-v6-example-com": "low",
            "dns-dangling-cname-ref-example-com": "low", "dns-cname-nxdomain-ext-example-com": "medium",
            "dns-haproxy-host-without-record-old-example-com": "low",
            "dns-acme-name-without-record-gone-example-com": "low"})
        self.assertEqual(sorted(lookups), ["fine.example.org", "gone.example.org"])   # not the tunnel, not inside
        text = {k: t for k, _, t in found}
        self.assertIn("subdomain takeover", text["dns-cname-nxdomain-ext-example-com"])
        self.assertIn("HAProxy routes old.example.com (fw1 Old)", text["dns-haproxy-host-without-record-old-example-com"])
        self.assertEqual(notes[0], "1 name(s) through a Cloudflare Tunnel: tun.example.com")
        self.assertEqual(notes[1], "2 name(s) on a HAProxy front address without a HAProxy rule (port forwards, or "
                                   "leftovers after a removal): fwd.example.com, vpn.example.com")

    def test_without_opnsense_or_lookups(self):
        found, notes = self.run_check(facts={})
        self.assertEqual(sorted(k for k, *_ in found), ["dns-dangling-cname-ref-example-com",
                                                        "dns-private-address-lan-example-com",
                                                        "dns-private-address-v6-example-com"])
        self.assertEqual(len(notes), 1)

    def test_names_and_wildcards(self):
        names = {"www", "*.wild", "mail"}
        self.assertTrue(d.exists("a.wild.example.com", "example.com", names))
        self.assertFalse(d.exists("a.b.wild.example.com", "example.com", names))
        self.assertTrue(d.exists("mail.example.com", "example.com", names))
        self.assertFalse(d.exists("example.com", "example.com", {"*"}))
        self.assertTrue(d.exists("x.example.com", "example.com", {"*"}))
        rules = [{"match": "regex", "value": "^(a|b)\\.example\\.com$"}, {"match": "regex", "value": "("}]
        self.assertEqual(len(d.served("A.example.com", rules)), 1)
        self.assertEqual(d.served("c.example.com", rules), [])

    def test_opnsense_facts(self):
        with tempfile.TemporaryDirectory() as t:
            root = Path(t)
            self.assertEqual(d.opnsense_facts(root), {})
            (root / "discovery").mkdir()
            (root / "discovery/opnsense.json").write_text(json.dumps({"firewalls": {
                "fw1": {"audited_at": "2027-01-15T10:00:00+00:00",
                        "haproxy": {"hosts": [{"match": "exact", "value": "a.example.com", "acl": "A", "active": True},
                                              {"match": "exact", "value": "b.example.com", "acl": "B", "active": False}]},
                        "acme": {"certificates": [{"name": "a", "enabled": True, "names": ["A.example.com."]},
                                                  {"name": "b", "enabled": False, "names": ["b.example.com"]}]}},
                "fw2": {"findings": []}}}))
            f = d.opnsense_facts(root)
            self.assertEqual([r["value"] for r in f["rules"]], ["a.example.com"])
            self.assertEqual(f["acme"], [("fw1", "a", ["a.example.com"])])
            self.assertEqual((f["firewalls"], f["audited_at"]), (["fw1"], "2027-01-15"))


class CheckCommandTests(ProviderCase):
    def test_check_and_security_audit(self):
        import security_audit as sa
        (self.root / "discovery").mkdir()
        (self.root / "discovery/opnsense.json").write_text(json.dumps({"firewalls": {"fw1": {
            "audited_at": "2027-01-15T10:00:00+00:00",
            "haproxy": {"hosts": [{"match": "exact", "value": "gone.example.com", "acl": "Gone", "active": True}]}}}}))
        self.cfg["dns"]["accept"] = ["dns-private-*"]
        self.cf.records.append({"id": "9", "type": "A", "name": "lan.example.com", "content": "10.1.2.3", "ttl": 1,
                                "proxied": False, "proxiable": True, "comment": None, "meta": {}})
        with unittest.mock.patch.object(d, "dig_status", lambda n: "NOERROR"):
            rc, out = self.run_cmd("check")
        self.assertEqual(rc, 0, out)
        self.assertIn("HAProxy and ACME from discovery/opnsense.json (fw1, audited 2027-01-15)", out)
        self.assertIn("- low: HAProxy routes gone.example.com (fw1 Gone) but example.com has no record", out)
        self.assertIn("- accepted (dns.accept): 1", out)
        self.assertNotIn("10.1.2.3", out)
        self.assertIn("## example.net (active24)\n\n- not checked: DELEGATED ELSEWHERE", out)
        z = self.discovery()["example.com"]
        self.assertEqual([(f["key"], f.get("accepted", False)) for f in z["findings"]],
                         [("dns-haproxy-host-without-record-gone-example-com", False),
                          ("dns-private-address-lan-example-com", True)])
        self.assertNotIn("findings", self.discovery().get("example.net", {}))   # delegated elsewhere: not judged
        found, when, names = sa.nas_found(self.root, {"default"}, "dns.json")
        self.assertEqual(names, {"example.com"})
        self.assertEqual([(n, f["key"]) for n, f in found], [("example.com", "dns-haproxy-host-without-record-gone-example-com")])
        text = sa.report(self.cfg, {}, None, {}, set(), None, sources={"dns.json": when}, nas=found,
                         nas_labels={"example.com": "Public DNS"})
        self.assertIn("Public DNS: 1 low.**", text)
        self.assertIn("## Public DNS\n\nFrom `dns_api.py check` (discovery/dns.json; its own accept list `dns.accept`)",
                      text)
        self.cfg["dns"]["accept"] = ["dns-private-*", "dns-gone-key"]
        with unittest.mock.patch.object(d, "dig_status", lambda n: "NOERROR"):
            rc, out = self.run_cmd("check", "--no-resolve", "--no-write")
        self.assertIn("dns.accept entries no finding has any more: dns-gone-key", out)
        self.assertIn("not looked up (--no-resolve)", out)


class ForgetTests(unittest.TestCase):
    """dns_api.py forget and forget_host.py: local, the data files and discovery/opnsense.json."""
    COM = """zone: example.com
managed: exactly
records:
  - {name: '@', type: A, values: [192.0.2.10]}
  - {name: www, type: CNAME, values: [example.com]}
  - {name: web1, type: A, values: [192.0.2.21, 192.0.2.22]}
  - {name: blog, type: CNAME, values: [web1.example.com]}
  - {name: old, type: CNAME, values: [blog.example.com]}
  - {name: multi, type: A, values: [192.0.2.30, 198.51.100.7]}
  - {name: app, type: CNAME, values: [front.example.com]}
  - {name: shared, type: CNAME, values: [front.example.com]}
  - {name: front, type: A, values: [192.0.2.10]}
  - {name: '@', type: MX, values: [10 web1.example.com]}
"""
    NET = """zone: example.net
managed: listed
records:
  - {name: alias, type: CNAME, values: [web1.example.com]}
  - {name: keep, type: TXT, values: [hello]}
"""
    OPN = {"firewalls": {
        "fw1": {"haproxy": {
            "servers": [{"uuid": "s1", "name": "app1_http", "address": "10.0.0.5", "port": "80"},
                        {"uuid": "s2", "name": "app1-8443", "address": "10.0.0.5", "port": "8443"},
                        {"uuid": "s3", "name": "app10_http", "address": "10.0.0.6", "port": "80"},
                        {"uuid": "s4", "name": "other", "address": "10.0.0.7", "port": "80"}],
            "backends": [{"name": "bk_app1", "servers": ["s1"]}, {"name": "bk_app1_tls", "servers": ["s2"]},
                         {"name": "bk_mixed", "servers": ["s1", "s4"]}, {"name": "bk_app10", "servers": ["s3"]}],
            "hosts": [{"match": "exact", "value": "app.example.com", "acl": "App", "active": True, "backends": ["bk_app1"]},
                      {"match": "exact", "value": "shared.example.com", "acl": "Shared", "active": True,
                       "backends": ["bk_app1"]},
                      {"match": "regex", "value": "^api\\.", "acl": "Api", "active": True, "backends": ["bk_app1_tls"]},
                      {"match": "exact", "value": "mixed.example.com", "acl": "Mixed", "active": True,
                       "backends": ["bk_mixed"]},
                      {"match": "exact", "value": "app10.example.com", "acl": "App10", "active": True,
                       "backends": ["bk_app10"]}]},
                "acme": {"certificates": [{"name": "app", "enabled": True, "names": ["app.example.com"]}]}},
        "fw2": {"haproxy": {"servers": [{"uuid": "t1", "name": "web2", "address": "10.0.1.2", "port": "80"}],
                            "backends": [{"name": "bk_web2", "servers": ["t1"]}],
                            "hosts": [{"match": "exact", "value": "shared.example.com", "acl": "Shared2",
                                       "active": True, "backends": ["bk_web2"]}]}}}}

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)
        (self.root / "dns").mkdir()
        (self.root / "dns/example.com.yaml").write_text(self.COM)
        (self.root / "dns/example.net.yaml").write_text(self.NET)
        (self.root / "discovery").mkdir()
        (self.root / "discovery/opnsense.json").write_text(json.dumps(self.OPN))
        self.cfg = {"_root": str(self.root), "dns": {"zones": [{"name": "example.com", "provider": "cloudflare"},
                                                                {"name": "example.net", "provider": "active24"}]}}
        self.s = d.settings(self.cfg)

    def view(self, fp):
        return {z: [(e["name"], e["type"], e["keep"]) for e in es] for z, (_, _, es) in fp["zones"].items()}

    def test_name_address_and_cname_chain(self):
        fp = d.forget_plan(self.cfg, self.s, ["web1.lab", "198.51.100.7"])
        self.assertEqual(self.view(fp), {
            "example.com": [("web1", "A", None), ("blog", "CNAME", None), ("old", "CNAME", None),
                            ("multi", "A", ["192.0.2.30"])],                   # only the address goes
            "example.net": [("alias", "CNAME", None)]})
        self.assertIn("dns/example.com.yaml: @ MX 10 web1.example.com names a removed name", "\n".join(fp["other"]))
        self.assertEqual(fp["firewall"], [])

    def test_haproxy_chain(self):
        fp = d.forget_plan(self.cfg, self.s, ["app1"])
        self.assertEqual(self.view(fp), {"example.com": [("app", "CNAME", None)]})
        text = "\n".join(d.forget_lines(fp))
        self.assertIn("app CNAME: remove the entry (HAProxy sends it only to bk_app1)", text)
        self.assertIn("shared.example.com: kept, fw2 Shared2 still routes it (to bk_web2)", text)
        self.assertIn("fw1: HAProxy rule Api (regex ^api\\.) sends only to bk_app1_tls", text)
        self.assertIn("fw1: HAProxy server app1-8443 (10.0.0.5:8443)", text)
        self.assertIn("fw1: ACME certificate app names app.example.com", text)
        self.assertNotIn("bk_mixed", text)                       # another server is left in it
        self.assertNotIn("app10", text)                          # app1 is not app10's
        self.assertEqual(d.forget_plan(self.cfg, self.s, ["10.0.0.5"])["zones"].keys(), {"example.com"})

    def test_shared_front_warning(self):
        (self.root / "dns/example.com.yaml").write_text(self.COM + "".join(
            f"  - {{name: s{i}, type: CNAME, values: [front.example.com]}}\n" for i in range(4)))
        lines = d.forget_lines(d.forget_plan(self.cfg, self.s, ["front"]))
        self.assertTrue(lines[0].startswith("WARNING: front.example.com is the target of 6 other names"))

    def test_write(self):
        rc_out = io.StringIO()
        with unittest.mock.patch.object(hmlib, "load_config", lambda *a, **k: self.cfg), \
                contextlib.redirect_stdout(rc_out):
            self.assertEqual(d.main(["forget", "web1", "198.51.100.7"]), 0)
            self.assertEqual((self.root / "dns/example.com.yaml").read_text(), self.COM)   # listed only
            self.assertEqual(d.main(["forget", "web1", "198.51.100.7", "--write"]), 0)
        com = d.load_yaml(self.root / "dns/example.com.yaml")
        self.assertEqual([r["name"] for r in com["records"]], ["@", "www", "multi", "app", "shared", "front", "@"])
        self.assertEqual(com["records"][2]["values"], ["192.0.2.30"])
        net = d.load_yaml(self.root / "dns/example.net.yaml")
        self.assertEqual(net["records"][0], {"name": "alias", "type": "CNAME", "absent": True})   # managed: listed
        self.assertIn("{name: keep, type: TXT, values: [hello]}", (self.root / "dns/example.net.yaml").read_text())
        self.assertIn("Edited dns/example.com.yaml, dns/example.net.yaml. Next: dns_api.py plan example.com "
                      "example.net", rc_out.getvalue())

    def test_forget_host_lists_it(self):
        import forget_host
        lines = forget_host.dns_lines(self.cfg, ["app1"])
        self.assertEqual(lines[0], "Public DNS and the firewalls still name it (nothing changed):")
        self.assertIn("  With the user's yes: dns_api.py forget app1 --write, then plan and apply each zone.", lines)
        self.assertEqual(forget_host.dns_lines(self.cfg, ["nothing1"]), [])
        self.assertIsNone(forget_host.dns_lines({"_root": str(self.root)}, ["app1"]))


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
