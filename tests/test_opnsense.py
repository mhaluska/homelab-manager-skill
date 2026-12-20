"""Tests for opnsense_api.py (GitHub issue #235): parsing, findings, dry run vs --apply, firmware jobs, backups, and the
joins in security_audit.py, overview.py and check_env.py. All data is synthetic."""
import contextlib
import io
import json
import os
import ssl
import stat
import sys
import tempfile
import time
import types
import unittest
import unittest.mock
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from helpers import ROOT, SCRIPTS  # noqa: E402,F401

sys.path.insert(0, str(SCRIPTS))
import hmlib  # noqa: E402
import opnsense_api as o  # noqa: E402

NOW = 1_800_000_000.0
DAY = 86400


def ts(days_from_now):
    return str(int(NOW + days_from_now * DAY))


class FakeFW:
    """A firewall API: routes {(method, path): answer}; an answer is a dict/list (200 JSON), bytes (200 raw), an int
    (that HTTP status), an exception (raised), a callable(body) returning one of those, or a Seq of answers used one
    after another (the last one stays)."""

    def __init__(self, routes):
        self.routes = dict(routes)
        self.calls = []

    def __call__(self, method, path, body):
        self.calls.append((method, path, body))
        ans = self.routes.get((method, path), 404)
        if isinstance(ans, Seq):
            ans = ans.next()
        if callable(ans) and not isinstance(ans, (dict, list)):
            ans = ans(body)
        if isinstance(ans, Exception):
            raise ans
        if isinstance(ans, int):
            return ans, b""
        if isinstance(ans, bytes):
            return 200, ans
        return 200, json.dumps(ans).encode()


class Seq:
    def __init__(self, *answers):
        self.answers = list(answers)

    def next(self):
        return self.answers.pop(0) if len(self.answers) > 1 else self.answers[0]


def fw_status(status="none", updates=0, last=0, msg=None, reboot="0"):
    doc = {"status": status, "status_msg": msg or ("There are no updates available on the selected mirror."
                                                   if status == "none" else f"There are {updates} updates available."),
           "product": {"product_version": "26.7.1", "product_latest": "26.7.10" if status == "update" else "26.7.1"},
           "last_check": time.strftime("%a %b %d %H:%M:%S UTC %Y", time.gmtime(NOW + last * DAY)),
           "status_reboot": reboot}
    if status == "update":
        doc["all_packages"] = {f"pkg{i}": {"reason": "upgrade"} for i in range(updates)}
    if status == "upgrade":
        doc["upgrade_major_version"] = "27.1"
        doc["all_sets"] = {"base": {}, "kernel": {}}
    return doc


def base_routes(pf="Disabled for 3 days", plugins=("os-haproxy",)):
    return {
        ("GET", "diagnostics/system/system_information"): {"name": "fw1.example.test", "versions": ["OPNsense 26.7.1"]},
        ("GET", "core/system/status"): {"subsystems": {"System": {"status": "OK"}, "Crash": {"status": "Warning",
                                                                                           "message": "a crash report"}}},
        ("GET", "diagnostics/system/system_time"): {"boottime": "Mon Jan 1 0:00:00 UTC 2027", "uptime": "3 days"},
        ("GET", "core/firmware/status"): fw_status(),
        ("GET", "core/firmware/info"): {"plugin": [{"name": p, "installed": "1"} for p in plugins]
                                        + [{"name": "os-zabbix8-agent", "installed": "0"}]},
        ("GET", "interfaces/overview/interfaces_info"): 403,
        ("GET", "routes/gateway/status"): {"items": [{"name": "WAN_GW", "address": "192.0.2.1", "status_translated": "Online"}]},
        ("GET", "diagnostics/interface/get_vip_status"): {"rows": [{"interface": "LAN", "vhid": "1", "subnet": "198.51.100.1",
                                                                    "status": "BACKUP", "mode": "carp"}]},
        ("GET", "diagnostics/firewall/pf_statistics/info"): {"info": {"uptime": pf}},
    }


def pf_info_267(searches):
    """pf_statistics/info as OPNsense 26.7 answers it: pfctl -vvsinfo sections, no `uptime` (its Status line is read as
    a heading)."""
    return {"info": {"state-table": {"current-entries": {"total": 42}, "searches": {"total": searches, "rate": 12.5},
                                     "inserts": {"total": 900, "rate": 0.1}},
                     "source-tracking-table": {"current-entries": {"total": 0}},
                     "counters": {"match": {"total": 950, "rate": 0.1}, "bad-offset": {"total": 0, "rate": 0.0}},
                     "limit-counters": {"max-states-per-rule": {"total": 0, "rate": 0.0}}}}


def audit_routes(plugins=("os-haproxy", "os-acme-client", "os-zabbix7-agent"), **kw):
    r = base_routes(plugins=plugins, **kw)
    r.update({
        ("GET", "core/backup/backups/this"): {"items": [{"time": f"{NOW - 2 * DAY:.2f}"}, {"time": f"{NOW - 9 * DAY:.2f}"}]},
        ("GET", "core/service/search"): 403,
        ("GET", "diagnostics/interface/get_arp"): 403,
        ("POST", "trust/cert/search"): {"rows": [
            {"descr": "app.example.test (ACME Client)", "refid": "r-app", "valid_to": ts(-3), "in_use": "1"},
            {"descr": "soon.example.test (ACME Client)", "refid": "r-soon", "valid_to": ts(5), "in_use": "1"},
            {"descr": "old-web", "refid": "r-old", "valid_to": ts(-100), "in_use": "1"},
            {"descr": "leftover", "refid": "r-left", "valid_to": ts(-30), "in_use": "0"},
            {"descr": "gui", "refid": "r-gui", "valid_to": ts(-1), "in_use": "1"},
            {"descr": "fine", "refid": "r-fine", "valid_to": ts(300), "in_use": "1"}]},
        ("POST", "haproxy/settings/search_frontends"): {"rows": [
            {"uuid": "f1", "name": "https", "enabled": "1", "ssl_certificates": "r-old,r-fine", "ssl_default_certificate": ""},
            {"uuid": "f2", "name": "off", "enabled": "0", "ssl_certificates": "r-left"}]},
        ("POST", "haproxy/settings/search_backends"): {"rows": [
            {"name": "bk_web", "enabled": "1", "linkedServers": "s1,s2"},
            {"name": "bk_gone", "enabled": "1", "linkedServers": "00000000-dead-beef-0000-000000000000"},
            {"name": "bk_empty", "enabled": "1", "linkedServers": ""},
            {"name": "bk_fcgi", "enabled": "1", "linkedServers": "", "linkedFcgi": "c1"},
            {"name": "bk_disabled", "enabled": "0", "linkedServers": ""}]},
        ("POST", "haproxy/settings/search_servers"): {"rows": [
            {"uuid": "s1", "name": "web1", "address": "192.0.2.11", "port": "443", "enabled": "1"},
            {"uuid": "s2", "name": "web2", "address": "192.0.2.12", "port": "443", "enabled": "1"}]},
        ("GET", "haproxy/statistics/counters"): [
            {"pxname": "bk_web", "svname": "web1", "addr": "192.0.2.11:443", "status": "UP", "check_status": "L7OK"},
            {"pxname": "bk_web", "svname": "web2", "addr": "192.0.2.12:443", "status": "DOWN", "check_status": "L4CON"},
            {"pxname": "bk_web", "svname": "BACKEND", "status": "UP"},
            {"pxname": "bk_app", "svname": "app1", "addr": "192.0.2.21:8080", "status": "DOWN", "check_status": "L4TOUT"},
            {"pxname": "stats", "svname": "s", "addr": "", "status": "DOWN"}],
        ("POST", "acmeclient/certificates/search"): {"rows": [
            {"name": "app.example.test", "enabled": "1", "lastUpdate": ts(-200), "statusCode": "400", "certRefId": "r-app",
             "renewInterval": "60", "autoRenewal": "1"},
            {"name": "soon.example.test", "enabled": "1", "lastUpdate": ts(-55), "statusCode": "200", "certRefId": "r-soon",
             "renewInterval": "60", "autoRenewal": "1"},
            {"name": "off.example.test", "enabled": "0", "lastUpdate": ts(-900), "certRefId": "r-left"}]},
        ("GET", "acmeclient/settings/get"): {"acmeclient": {"settings": {"enabled": "1", "autoRenewal": "1",
                                                                         "UpdateCron": {"": {"value": "none", "selected": 1}}}}},
        ("GET", "zabbixagent/settings/get"): zbx_doc(),
        ("GET", "zabbixagent/service/status"): {"status": "running"},
    })
    return r


def zbx_doc(encryption="0", psk="", identity="", server="192.0.2.50", hostname="Zabbix agent", local=True):
    feat = {"enableActiveChecks": "1", "activeCheckServers": {server: {"value": server, "selected": 1}} if server else {},
            "enableRemoteCommands": "0", "encryption": encryption, "encryptionidentity": identity, "encryptionpsk": psk}
    main = {"enabled": "1", "serverList": {server: {"value": server, "selected": 1}} if server else {}}
    doc = {"zabbixagent": {"settings": {"main": main, "features": feat}}}
    if local:
        doc["zabbixagent"]["local"] = {"hostname": hostname}
    else:
        main["hostname"] = hostname
    return doc


def client(routes, role="ro"):
    fake = FakeFW(routes)
    return o.Client("https://fw1.example.test:8443", "k:s", role, transport=fake), fake


def keys(fs):
    return {f["key"]: f["severity"] for f in fs}


class ParsingTests(unittest.TestCase):
    def test_firmware_state(self):
        self.assertEqual(o.firmware_state(fw_status(), NOW)["state"], "current")
        up = o.firmware_state(fw_status("update", 3, -1, reboot="1"), NOW)
        self.assertEqual((up["state"], up["updates"], up["reboot"], up["check_age_days"]), ("update", 3, True, 1))
        self.assertEqual(o.firmware_state(fw_status("upgrade"), NOW)["state"], "major")
        self.assertEqual(o.firmware_state({"status": "error", "status_msg": "Could not verify the repository fingerprint."},
                                          NOW)["state"], "error")
        un = o.firmware_state({"status": "none", "status_msg": "Firmware status requires to check for update first to "
                               "provide more information.", "product": {"product_version": "26.7.1"}}, NOW)
        self.assertEqual((un["state"], un["check_age_days"]), ("unchecked", None))

    def test_parse_time_forms(self):
        self.assertEqual(o.parse_time("1796328436.04"), 1796328436.04)
        self.assertEqual(o.parse_time(1700000000), 1700000000.0)
        self.assertIsNotNone(o.parse_time("Wed Dec  3 10:00:00 CET 2026"))
        self.assertIsNotNone(o.parse_time("2026-12-03T10:00:00+00:00"))
        self.assertIsNone(o.parse_time(""))
        self.assertEqual(o.days(ts(-3), NOW), -3)

    def test_csv_and_selected(self):
        self.assertEqual(o.csv_list("a, b,"), ["a", "b"])
        self.assertEqual(o.csv_list({"a": {"value": "a", "selected": 1}, "b": {"selected": 0}}), ["a"])
        self.assertEqual(o.selected({"x": {"value": "X", "selected": 1}, "y": {"selected": 0}}), ["x"])

    def test_job_state_and_out_of_date(self):
        self.assertEqual(o.job_state({"status": "done"}), "done")
        self.assertEqual(o.job_state({"status": "reboot", "log": "***REBOOT***"}), "reboot")
        self.assertEqual(o.job_state({}), "running")
        self.assertTrue(o.out_of_date("Installation out of date. The update to opnsense-26.7.10 is required."))
        self.assertFalse(o.out_of_date("***DONE***"))

    def test_match_servers_is_exact(self):
        live = o.live_servers(o.counters(audit_routes()[("GET", "haproxy/statistics/counters")]))
        self.assertEqual([s["server"] for s in o.match_servers(live, "192.0.2.11")], ["web1"])
        self.assertEqual([s["server"] for s in o.match_servers(live, "web2", "bk_web")], ["web2"])
        self.assertEqual(o.match_servers(live, "192.0.2.1"), [])     # never a substring
        self.assertEqual(o.match_servers(live, "web"), [])


class HostRuleTests(unittest.TestCase):   # GitHub issue #313: dns_api.py check
    def test_hap_hosts(self):
        acls = [{"uuid": "a1", "name": "Web", "expression": "hdr", "negate": "0", "hdr": "WWW.example.com."},
                {"uuid": "a2", "name": "Web SNI", "expression": "ssl_sni", "negate": "0", "ssl_sni": "www.example.com",
                 "hdr": "stale.example.com"},                      # an old value in another field never counts
                {"uuid": "a3", "name": "Apps", "expression": "hdr_end", "negate": "0", "hdr_end": "apps.example.com"},
                {"uuid": "a4", "name": "Re", "expression": "hdr_reg", "negate": "0", "hdr_reg": "^(a|b)\\.example\\.com$"},
                {"uuid": "a5", "name": "Not", "expression": "hdr", "negate": "1", "hdr": "neg.example.com"},
                {"uuid": "a6", "name": "Src", "expression": "src", "negate": "0", "src": "192.0.2.0/24"},
                {"uuid": "a7", "name": "Off", "expression": "hdr", "negate": "0", "hdr": "off.example.com"},
                {"uuid": "a8", "name": "Unlinked", "expression": "hdr", "negate": "0", "hdr": "x.example.com"},
                {"uuid": "a9", "name": "Web", "expression": "hdr", "negate": "0", "hdr": "www.example.com"}]
        actions = [{"uuid": "u1", "type": "use_backend", "enabled": "1", "linkedAcls": "a1,a6", "%use_backend": "bk_web"},
                   {"uuid": "u2", "type": "use_backend", "enabled": "1", "linkedAcls": "a2,a3,a4,a5",
                    "%use_backend": "bk_tls"},
                   {"uuid": "u3", "type": "use_backend", "enabled": "0", "linkedAcls": "a7", "%use_backend": "bk_off"},
                   {"uuid": "u4", "type": "http-request", "enabled": "1", "linkedAcls": "a8"},
                   {"uuid": "u5", "type": "use_backend", "enabled": "1", "linkedAcls": "a9", "%use_backend": "bk_web2"},
                   {"uuid": "u6", "type": "use_backend", "enabled": "1", "linkedAcls": "a8", "%use_backend": "bk_x"}]
        fronts = [{"name": "ft", "enabled": "1", "linkedActions": "u1,u2,u3,u4,u5"},
                  {"name": "ft_off", "enabled": "0", "linkedActions": "u6"}]
        got = {(h["match"], h["value"], h["acl"]): (h["backends"], h["active"]) for h in o.hap_hosts(acls, actions, fronts)}
        self.assertEqual(got, {
            ("exact", "www.example.com", "Web"): (["bk_web", "bk_web2"], True),     # two ACLs of one name merged
            ("exact", "www.example.com", "Web SNI"): (["bk_tls"], True),
            ("suffix", "apps.example.com", "Apps"): (["bk_tls"], True),
            ("regex", "^(a|b)\\.example\\.com$", "Re"): (["bk_tls"], True),
            ("exact", "off.example.com", "Off"): (["bk_off"], False),              # disabled action
            ("exact", "x.example.com", "Unlinked"): (["bk_x"], False)})             # only on a disabled frontend

    def test_acme_names(self):
        self.assertEqual(o.acme_names({"name": "Example.com", "altNames": "www.example.com, example.com\nmail.example.com."}),
                         ["example.com", "www.example.com", "mail.example.com"])
        self.assertEqual(o.acme_names({"name": "a.example.com", "altNames": ""}), ["a.example.com"])


class ClientTests(unittest.TestCase):
    def test_read_only_key_never_writes(self):
        c, fake = client({("POST", "trust/cert/search"): {"rows": []}})
        c.post("trust/cert/search", o.SEARCH)
        for path in ("zabbixagent/settings/set", "core/firmware/update", "haproxy/maintenance/server_state"):
            with self.assertRaisesRegex(o.ApiError, "is a write"):
                c.post(path, {})
        self.assertEqual([x[1] for x in fake.calls], ["trust/cert/search"])   # nothing else was sent

    def test_never_called_paths(self):
        for role in ("ro", "rw"):
            c, fake = client({}, role)
            for path in ("haproxy/maintenance/search_server", "trust/cert/get/abc", "trust/cert/raw_dump/abc"):
                with self.assertRaisesRegex(o.ApiError, "never called"):
                    c.get(path)
            self.assertEqual(fake.calls, [])
            for path in ("haproxy/maintenance/searchServer", "HAProxy/Maintenance/search-server?x=1",
                         "trust/cert/rawDump/abc"):          # the router camelizes and ignores case
                with self.assertRaisesRegex(o.ApiError, "never called"):
                    c.get(path)
            self.assertEqual(fake.calls, [])

    def test_http_errors_name_the_cause(self):
        c, _ = client({("GET", "core/firmware/status"): 403, ("GET", "core/system/status"): 401})
        with self.assertRaisesRegex(o.ApiError, "System: Firmware .page-system-firmware-manualupdate."):
            c.get("core/firmware/status")
        with self.assertRaisesRegex(o.ApiError, "128 characters"):
            c.get("core/system/status")


class AuditTests(unittest.TestCase):
    def collect(self, routes, **kw):
        c, fake = client(routes)
        rec = o.collect(c, True, NOW)
        return rec, fake

    def test_haproxy_only_box_has_no_rule_findings(self):
        rec, fake = self.collect(audit_routes())
        self.assertEqual(rec["role"], "haproxy")
        self.assertNotIn("opnsense-filter-disabled", keys(o.findings(rec, NOW)))
        self.assertNotIn(("POST", "firewall/filter/search_rule"), [(m, p) for m, p, _ in fake.calls])
        self.assertIn("interfaces", rec["unread"])
        self.assertEqual(rec["carp"][0]["status"], "BACKUP")
        self.assertEqual(rec["status_issues"], ["Crash: a crash report"])
        # only reads: GETs and searches
        self.assertTrue(all(m == "GET" or p.rsplit("/", 1)[-1].startswith("search") for m, p, _ in fake.calls))

    def test_router_and_firewall_roles(self):
        rec, _ = self.collect(audit_routes(plugins=("os-acme-client",)))
        self.assertEqual(rec["role"], "router")
        self.assertEqual(keys(o.findings(rec, NOW))["opnsense-filter-disabled"], "low")
        routes = audit_routes(pf="Enabled for 3 days")
        routes[("GET", "diagnostics/firewall/pf_statistics/rules")] = {"rules": {"filter rules": {"r1": {}, "r2": {}}}}
        routes[("POST", "firewall/filter/search_rule")] = {"total": 0, "rows": []}
        rec, _ = self.collect(routes)
        self.assertEqual((rec["role"], rec["pf"]["loaded_rules"], rec["pf"]["visible_rules"]), ("firewall+haproxy", 2, 0))
        self.assertFalse([k for k in keys(o.findings(rec, NOW)) if "rule" in k or "filter" in k])
        routes[("GET", "diagnostics/firewall/pf_statistics/info")] = 403
        rec, _ = self.collect(routes)
        self.assertEqual(rec["role"], "unknown")

    def test_26_7_counters_decide_the_role(self):
        """26.7 sends no `Status:` line (GitHub #242): the state-table searches between two reads decide."""
        for plugins, grows, role in ((("os-haproxy",), True, "firewall+haproxy"), (("os-haproxy",), False, "haproxy"),
                                     ((), True, "firewall"), ((), False, "router")):
            routes = base_routes(plugins=plugins)
            routes[("GET", o.PF_INFO)] = Seq(pf_info_267(1000), pf_info_267(1040 if grows else 1000))
            c, fake = client(routes)
            rec = o.collect(c, False, NOW)
            self.assertEqual((rec["role"], rec["pf"]["source"]), (role, "counter"), (plugins, grows))
            self.assertNotIn("packet filter", rec["unread"])
            self.assertEqual([p for _, p, _ in fake.calls].count(o.PF_INFO), 2)
            self.assertNotIn(("GET", o.PF_RULES), [(m, p) for m, p, _ in fake.calls])

    def test_26_7_audit_counts_loaded_rules(self):
        routes = audit_routes(plugins=("os-acme-client",))
        routes[("GET", o.PF_INFO)] = Seq(pf_info_267(10), pf_info_267(25))
        routes[("GET", o.PF_RULES)] = {"rules": {"filter rules": {"pass in quick on lo0 all": {}, "block in all": {}},
                                                 "nat rules": {}}}
        routes[("POST", "firewall/filter/search_rule")] = {"total": 7, "rows": []}
        rec, _ = self.collect(routes)
        self.assertEqual((rec["role"], rec["pf"]["loaded_rules"], rec["pf"]["visible_rules"]), ("firewall", 2, 7))

    def test_26_7_without_counters_falls_back_to_the_loaded_rules(self):
        routes = base_routes()
        routes[("GET", o.PF_INFO)] = {"info": {"counters": {"match": {"total": 5, "rate": 0.0}}}}
        routes[("GET", o.PF_RULES)] = {"rules": {"filter rules": {}, "nat rules": {}}}
        rec = o.collect(client(routes)[0], False, NOW)
        self.assertEqual((rec["role"], rec["pf"]), ("haproxy", {"enabled": False, "source": "no rules", "loaded_rules": 0}))
        routes[("GET", o.PF_RULES)] = {"rules": {"filter rules": {"block in all": {}}}}
        rec = o.collect(client(routes)[0], True, NOW)
        self.assertEqual((rec["role"], rec["pf"]["enabled"], rec["pf"]["loaded_rules"]), ("unknown", None, 1))
        self.assertIn("neither the filter status nor the state-table counters", rec["unread"]["packet filter"])
        self.assertNotIn("opnsense-filter-disabled", keys(o.findings(rec, NOW)))
        routes[("GET", o.PF_RULES)] = 403
        rec = o.collect(client(routes)[0], False, NOW)
        self.assertEqual(rec["role"], "unknown")
        self.assertIn("could not be read", rec["unread"]["packet filter"])
        self.assertIn("Diagnostics: Firewall statistics", rec["unread"]["pf rules"])

    def test_findings(self):
        rec, _ = self.collect(audit_routes())
        rec["local_backup"] = {}
        f = keys(o.findings(rec, NOW, key_name="opnsense-fw1-ro"))
        self.assertEqual(f["opnsense-acme-expired-app-example-test"], "medium")
        self.assertEqual(f["opnsense-acme-renewal-stale-app-example-test"], "medium")
        self.assertEqual(f["opnsense-acme-expiring-soon-example-test"], "low")
        self.assertNotIn("opnsense-acme-renewal-stale-soon-example-test", f)
        self.assertEqual(f["opnsense-cert-expired-haproxy-old-web"], "medium")
        self.assertEqual(f["opnsense-cert-expired-unused-leftover"], "low")      # only in a disabled frontend
        self.assertEqual(f["opnsense-cert-expired-in-use-gui"], "medium")
        self.assertNotIn("opnsense-cert-expired-in-use-app-example-test-acme-client", f)   # its ACME entry covers it
        self.assertEqual(f["opnsense-haproxy-backend-dead-bk-gone"], "medium")
        self.assertEqual(f["opnsense-haproxy-backend-empty-bk-empty"], "low")
        self.assertNotIn("opnsense-haproxy-backend-empty-bk-fcgi", f)
        self.assertNotIn("opnsense-haproxy-backend-empty-bk-disabled", f)
        self.assertEqual(f["opnsense-haproxy-down-bk-web"], "low")         # 1 of 2
        self.assertEqual(f["opnsense-haproxy-down-bk-app"], "medium")      # all of them
        self.assertNotIn("opnsense-haproxy-down-stats", f)
        self.assertEqual(f["opnsense-zabbix-agent-unencrypted"], "low")
        self.assertEqual(f["opnsense-acme-no-auto-renewal"], "medium")     # UpdateCron: nothing selected
        self.assertEqual(f["opnsense-backup-missing"], "low")
        self.assertNotIn("opnsense-api-key-broad", f)
        self.assertNotIn("opnsense-firmware-update", f)
        self.assertEqual(set(f.values()) - {"medium", "low", "info"}, set())

    def test_broad_key_firmware_and_backup_age(self):
        routes = audit_routes()
        routes[("GET", "core/service/search")] = {"rows": []}
        routes[("GET", "core/firmware/status")] = fw_status("update", 4, -10)
        routes[("GET", "zabbixagent/settings/get")] = zbx_doc("1", "00" * 32, "psk-id")
        rec, _ = self.collect(routes)
        rec["local_backup"] = {"file": "fw1-config-x.xml", "revision": o.iso(NOW - 5 * DAY)}
        fs = o.findings(rec, NOW, key_name="opnsense-fw1-ro")
        f = keys(fs)
        self.assertEqual(f["opnsense-api-key-broad"], "medium")
        self.assertIn("Status: Services", next(x["text"] for x in fs if x["key"] == "opnsense-api-key-broad"))
        self.assertEqual(f["opnsense-firmware-update"], "medium")
        self.assertEqual(f["opnsense-firmware-check-stale"], "info")
        self.assertEqual(f["opnsense-backup-outdated"], "low")
        self.assertNotIn("opnsense-zabbix-agent-unencrypted", f)
        self.assertNotIn("00" * 32, json.dumps(rec))          # the PSK never lands in the record
        rec["local_backup"]["revision"] = o.iso(NOW - DAY)
        self.assertNotIn("opnsense-backup-outdated", keys(o.findings(rec, NOW)))


class ZabbixPlanTests(unittest.TestCase):
    want = {"server": ["192.0.2.50"], "server_active": ["192.0.2.50"], "hostname": "fw1.example.test",
            "psk": ("psk-id", "ab" * 16)}

    def test_plan_and_body(self):
        changes, body = o.zbx_plan(zbx_doc(), self.want)
        self.assertEqual([c[0] for c in changes], ["Hostname", "PSK encryption"])
        self.assertNotIn("ab" * 16, json.dumps(changes))           # the PSK is never shown
        feat = body["zabbixagent"]["settings"]["features"]
        self.assertEqual((feat["encryption"], feat["encryptionidentity"], feat["encryptionpsk"]), ("1", "psk-id", "ab" * 16))
        self.assertEqual(body["zabbixagent"]["local"], {"hostname": "fw1.example.test"})
        changes, body = o.zbx_plan(zbx_doc(local=False), self.want)
        self.assertEqual(body["zabbixagent"]["settings"]["main"]["hostname"], "fw1.example.test")

    def test_nothing_to_do(self):
        doc = zbx_doc("1", "AB" * 16, "psk-id", hostname="fw1.example.test")
        self.assertEqual(o.zbx_plan(doc, self.want)[0], [])
        changes, body = o.zbx_plan(doc, {**self.want, "server": ["192.0.2.60"], "server_active": ["192.0.2.60"]})
        self.assertEqual(body["zabbixagent"]["settings"]["main"]["serverList"], "192.0.2.60")
        self.assertEqual({c[0] for c in changes}, {"Server", "ServerActive"})


class CommandBase(unittest.TestCase):
    """A configured firewall fw1 with both keys in the environment and a fake clock."""

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name) / "repo"
        self.root.mkdir()
        self.backups = Path(self.tmp.name) / "backups"
        self.cfg = {"_root": str(self.root), "secrets": {
            "opnsense-fw1-ro": {"service": "homelab/opnsense-fw1-ro", "kind": "env", "env": "OPN_FW1_RO"},
            "opnsense-fw1-rw": {"service": "homelab/opnsense-fw1-rw", "kind": "env", "env": "OPN_FW1_RW"},
            "zabbix-psk": {"service": "homelab/zabbix-psk", "kind": "env", "env": "ZBX_PSK"}},
            "zabbix": {"agent": {"server": "192.0.2.50", "psk_secret": "zabbix-psk", "psk_identity": "psk-id"}},
            "appliances": {"opnsense": {"backup_dir": str(self.backups), "backup_keep": 2, "firewalls": [
                {"name": "fw1", "address": "192.0.2.1", "port": 8443, "zabbix_host": "fw1.example.test"}]}}}
        env = {"OPN_FW1_RO": "key:secret", "OPN_FW1_RW": "key:secret", "ZBX_PSK": "cd" * 16}
        self.env = unittest.mock.patch.dict(os.environ, env)
        self.env.start()
        self.sleeps = []
        self.clock = [0.0]
        self.pacer = unittest.mock.patch.multiple(o.Pacer, sleep=staticmethod(self.fake_sleep),
                                                  clock=staticmethod(lambda: self.clock[0]))
        self.pacer.start()

    def tearDown(self):
        self.pacer.stop()
        self.env.stop()
        self.tmp.cleanup()

    def fake_sleep(self, s):
        self.sleeps.append(s)
        self.clock[0] += s

    def run_cmd(self, routes, *argv):
        fake = FakeFW(routes() if callable(routes) else routes)     # a callable gives every run fresh sequences
        real = o.Client

        def make(cfg, fw, cred, role):
            return real(o.base_url(fw), cred, role, transport=fake)
        out = io.StringIO()
        with unittest.mock.patch.object(o, "client", make), contextlib.redirect_stdout(out):
            a = o.parser().parse_args(list(argv))
            rc = o.COMMANDS[(a.cmd, getattr(a, "action", None))](self.cfg, a)
        return rc, out.getvalue(), fake

    def writes(self, fake):
        return [p for m, p, _ in fake.calls if m == "POST" and not p.rsplit("/", 1)[-1].startswith("search")]


class CommandTests(CommandBase):
    """The write commands against a fake firewall: nothing is sent without --apply."""

    def test_zabbix_agent_set_dry_run_and_apply(self):
        state = {"doc": zbx_doc()}

        def set_(body):
            feat = body["zabbixagent"]["settings"]["features"]
            state["doc"]["zabbixagent"]["settings"]["features"].update(feat)
            state["doc"]["zabbixagent"]["local"].update(body["zabbixagent"].get("local") or {})
            return {"result": "saved"}
        routes = {("GET", "zabbixagent/settings/get"): lambda b: state["doc"],
                  ("POST", "zabbixagent/settings/set"): set_,
                  ("POST", "zabbixagent/service/reconfigure"): {"status": "ok"},
                  ("GET", "zabbixagent/service/status"): {"status": "running"}}
        rc, out, fake = self.run_cmd(routes, "zabbix-agent", "set", "fw1")
        self.assertEqual((rc, self.writes(fake)), (0, []))
        self.assertIn("dry run", out)
        self.assertIn("Hostname: Zabbix agent -> fw1.example.test", out)
        self.assertNotIn("cd" * 16, out)
        rc, out, fake = self.run_cmd(routes, "zabbix-agent", "set", "fw1", "--apply")
        self.assertEqual(rc, 0, out)
        self.assertEqual(self.writes(fake), ["zabbixagent/settings/set", "zabbixagent/service/reconfigure"])
        self.assertIn("verified", out)
        self.assertNotIn("cd" * 16, out)
        rc, out, fake = self.run_cmd(routes, "zabbix-agent", "set", "fw1", "--apply")
        self.assertIn("nothing to do", out)
        self.assertEqual(self.writes(fake), [])

    def test_haproxy_state(self):
        live = audit_routes()[("GET", "haproxy/statistics/counters")]
        drained = [dict(r, status="DRAIN") if r.get("svname") == "web1" else r for r in live]
        routes = {("GET", "haproxy/statistics/counters"): Seq(live, drained),
                  ("POST", "haproxy/maintenance/server_state"): {"status": "ok"}}
        rc, out, fake = self.run_cmd(routes, "haproxy-state", "fw1", "--server", "192.0.2.11", "--state", "drain")
        self.assertEqual((rc, self.writes(fake)), (0, []))
        self.assertIn("bk_web/web1 192.0.2.11:443 UP -> drain (dry run", out)
        rc, out, fake = self.run_cmd(routes, "haproxy-state", "fw1", "--server", "192.0.2.11", "--state", "drain",
                                     "--apply")
        self.assertEqual(rc, 0, out)
        self.assertEqual([b for m, p, b in fake.calls if p == "haproxy/maintenance/server_state"],
                         [{"backend": "bk_web", "server": "web1", "state": "drain"}])
        self.assertIn("now bk_web/web1: DRAIN", out)
        rc, out, _ = self.run_cmd(routes, "haproxy-state", "fw1", "--server", "192.0.2.1", "--state", "ready")
        self.assertEqual(rc, 1)

    def test_haproxy_state_match(self):
        """--match (#243): lists every match, --apply acts on all; never empties a backend."""
        live = [{"pxname": "bk_web", "svname": "web1", "addr": "192.0.2.11:443", "status": "UP"},
                {"pxname": "bk_web", "svname": "web2", "addr": "192.0.2.12:443", "status": "UP"},
                {"pxname": "bk_web", "svname": "web3", "addr": "192.0.2.13:443", "status": "MAINT"},
                {"pxname": "bk_api", "svname": "api-web1", "addr": "192.0.2.21:8080", "status": "UP"},
                {"pxname": "bk_api", "svname": "api2", "addr": "192.0.2.22:8080", "status": "UP"}]
        drained = [dict(r, status="DRAIN") if r["svname"] in ("web1", "api-web1") else r for r in live]
        routes = lambda: {("GET", "haproxy/statistics/counters"): Seq(live, drained),  # noqa: E731
                          ("POST", "haproxy/maintenance/server_state"): {"status": "ok"}}
        rc, out, fake = self.run_cmd(routes, "haproxy-state", "fw1", "--match", "WEB1", "--state", "drain")
        self.assertEqual((rc, self.writes(fake)), (0, []), out)
        self.assertIn("2 server(s) match 'WEB1'", out)
        self.assertIn("bk_web/web1", out)
        self.assertIn("bk_api/api-web1", out)
        rc, out, fake = self.run_cmd(routes, "haproxy-state", "fw1", "--match", "web1", "--state", "drain", "--apply")
        self.assertEqual(rc, 0, out)
        self.assertEqual([b["server"] for m, p, b in fake.calls if p == "haproxy/maintenance/server_state"],
                         ["web1", "api-web1"])
        # web1 + web2 with web3 already in MAINT: bk_web would have no server left
        rc, out, fake = self.run_cmd(routes, "haproxy-state", "fw1", "--match", "192.0.2.1", "--state", "maint",
                                     "--apply")
        self.assertEqual((rc, self.writes(fake)), (1, []), out)
        self.assertIn("refused", out)
        self.assertIn("bk_web", out)
        rc, out, fake = self.run_cmd(routes, "haproxy-state", "fw1", "--match", "192.0.2.1", "--state", "ready",
                                     "--apply")
        self.assertNotIn("refused", out)                   # ready never empties a backend
        self.assertEqual(len(self.writes(fake)), 3)
        rc, out, _ = self.run_cmd(routes, "haproxy-state", "fw1", "--match", "nothing", "--state", "drain")
        self.assertEqual(rc, 1)
        with contextlib.redirect_stderr(io.StringIO()), self.assertRaises(SystemExit):
            o.parser().parse_args(["haproxy-state", "fw1", "--server", "a", "--match", "b", "--state", "drain"])

    def test_package_install_needs_an_up_to_date_base(self):
        info = {"plugin": [{"name": "os-zabbix7-agent", "installed": "1"}, {"name": "os-zabbix8-agent", "installed": "0"}]}
        routes = {("GET", "core/firmware/info"): info, ("GET", "core/firmware/status"): fw_status("update", 2)}
        rc, out, fake = self.run_cmd(routes, "package", "install", "fw1", "os-zabbix8-agent", "--apply")
        self.assertEqual((rc, self.writes(fake)), (1, []))
        self.assertIn("Update the firmware first", out)
        self.assertIn("replaces os-zabbix7-agent", out)

    def test_package_install_apply(self):
        info_before = {"plugin": [{"name": "os-zabbix7-agent", "installed": "1"},
                                  {"name": "os-zabbix8-agent", "installed": "0"}]}
        info_after = {"plugin": [{"name": "os-zabbix7-agent", "installed": "0"},
                                 {"name": "os-zabbix8-agent", "installed": "1"}]}
        routes = lambda: {  # noqa: E731
                  ("GET", "core/firmware/info"): Seq(info_before, info_after),
                  ("GET", "core/firmware/status"): fw_status(),
                  ("POST", "core/firmware/check"): {"status": "ok"},
                  ("POST", "core/firmware/install/os-zabbix8-agent"): {"status": "ok"},
                  ("GET", "core/firmware/upgradestatus"): Seq({"status": "done", "log": "***DONE***"},
                                                              {"status": "running"},
                                                              {"status": "done", "log": "installed\n***DONE***"}),
                  ("GET", "zabbixagent/service/status"): Seq({"status": "stopped"}, {"status": "running"}),
                  ("POST", "zabbixagent/service/reconfigure"): {"status": "ok"}}
        rc, out, fake = self.run_cmd(routes, "package", "install", "fw1", "os-zabbix8-agent")
        self.assertEqual((rc, self.writes(fake)), (0, []))
        rc, out, fake = self.run_cmd(routes, "package", "install", "fw1", "os-zabbix8-agent", "--apply")
        self.assertEqual(rc, 0, out)
        self.assertEqual(self.writes(fake), ["core/firmware/check", "core/firmware/install/os-zabbix8-agent",
                                             "zabbixagent/service/reconfigure"])
        self.assertNotIn("remove", " ".join(p for _, p, _ in fake.calls))
        self.assertIn("service zabbixagent: running", out)

    def remove_routes(self, plugins=("os-haproxy", "os-zabbix8-agent", "os-acme-client"), gone=None):
        before = {"plugin": [{"name": p, "installed": "1"} for p in plugins]}
        after = {"plugin": [{"name": p, "installed": "0" if p == gone else "1"} for p in plugins]}
        return lambda: {  # noqa: E731
            ("GET", "core/firmware/info"): Seq(before, after),
            ("GET", o.PF_INFO): Seq(pf_info_267(500), pf_info_267(500)),          # filter off: a HAProxy box
            ("GET", "core/backup/download/this"): b"<?xml version=\"1.0\"?>\n<opnsense><revision><time>1"
                                                  b"700000000.5</time></revision></opnsense>\n",
            (("POST", f"core/firmware/remove/{gone}") if gone else ("POST", "none")): {"status": "ok"},
            ("GET", "core/firmware/upgradestatus"): {"status": "done", "log": "removed\n***DONE***"},
            ("GET", "haproxy/service/status"): {"status": "running"},
            ("GET", "zabbixagent/service/status"): {"status": "running"}}

    def test_package_remove_refuses_role_critical_plugins(self):
        """#243: os-haproxy on a HAProxy box and the Zabbix agent of a Zabbix host need --critical-ok."""
        for argv in ([], ["--apply"]):
            rc, out, fake = self.run_cmd(self.remove_routes(gone="os-haproxy"), "package", "remove", "fw1",
                                         "os-haproxy", *argv)
            self.assertEqual((rc, self.writes(fake)), (1, []), out)
            self.assertIn("role is haproxy", out)
            self.assertIn("--critical-ok", out)
        (self.root / "discovery").mkdir()
        zbx = self.root / "discovery" / "zabbix.json"
        zbx.write_text(json.dumps({"hosts": {"fw1": {"host": "fw1.example.test", "name": "fw1.example.test"}}}))
        rc, out, fake = self.run_cmd(self.remove_routes(gone="os-zabbix8-agent"), "package", "remove", "fw1",
                                     "os-zabbix8-agent", "--apply")
        self.assertEqual((rc, self.writes(fake)), (1, []), out)
        self.assertIn("host in Zabbix", out)
        zbx.write_text(json.dumps({"hosts": {"web1": {"host": "web1.example.test"}}, "unmatched_in_scope": []}))
        rc, out, fake = self.run_cmd(self.remove_routes(gone="os-zabbix8-agent"), "package", "remove", "fw1",
                                     "os-zabbix8-agent")
        self.assertEqual((rc, self.writes(fake)), (0, []), out)
        self.assertIn("plan:", out)
        self.assertNotIn("critical", out)

    def test_package_remove_apply_backs_up_and_verifies(self):
        rc, out, fake = self.run_cmd(self.remove_routes(gone="os-haproxy"), "package", "remove", "fw1", "os-haproxy",
                                     "--critical-ok", "--apply")
        self.assertEqual(rc, 0, out)
        self.assertEqual(self.writes(fake), ["core/firmware/remove/os-haproxy"])
        self.assertIn("DESTRUCTIVE".lower(), out.lower())
        self.assertIn("os-haproxy removed", out)
        self.assertIn("service zabbixagent: running", out)
        self.assertEqual(len(list(self.backups.glob("fw1-config-*.xml"))), 1)
        rc, out, fake = self.run_cmd(self.remove_routes(gone=None), "package", "remove", "fw1", "os-telegraf", "--apply")
        self.assertEqual((rc, self.writes(fake)), (0, []))
        self.assertIn("not installed", out)
        rc, out, fake = self.run_cmd({}, "package", "remove", "fw1", "pkg;rm", "--apply")
        self.assertEqual((rc, fake.calls), (1, []))

    def test_package_install_out_of_date_log(self):
        routes = {("GET", "core/firmware/info"): {"plugin": [{"name": "os-haproxy", "installed": "0"}]},
                  ("GET", "core/firmware/status"): fw_status(),
                  ("POST", "core/firmware/check"): {"status": "ok"},
                  ("POST", "core/firmware/install/os-haproxy"): {"status": "ok"},
                  ("GET", "core/firmware/upgradestatus"): Seq({"status": "done"}, {"status": "done", "log":
                                                              "Installation out of date. The update to opnsense-26.7.10 "
                                                              "is required.\n***DONE***"})}
        rc, out, _ = self.run_cmd(routes, "package", "install", "fw1", "os-haproxy", "--apply")
        self.assertEqual(rc, 1)
        self.assertIn("base system needs an update first", out)

    def test_firmware_update_waits_through_the_window_and_the_reboot(self):
        unreachable = o.ApiError("not reachable (connection refused)")
        routes = lambda: {  # noqa: E731
                  ("GET", "core/firmware/status"): Seq(fw_status("update", 3), fw_status("update", 3), fw_status()),
                  ("GET", "diagnostics/interface/get_vip_status"): {"rows": [{"status": "BACKUP", "mode": "carp"}]},
                  ("POST", "core/firmware/check"): {"status": "ok"},
                  ("GET", "core/backup/download/this"): b"<?xml version=\"1.0\"?>\n<opnsense><revision><time>1"
                                                        b"700000000.5</time></revision></opnsense>\n",
                  ("GET", "diagnostics/system/system_time"): Seq({"boottime": "boot A"}, unreachable, unreachable,
                                                                 {"boottime": "boot B"}),
                  ("POST", "core/firmware/update"): {"status": "ok"},
                  ("GET", "core/firmware/upgradestatus"): Seq({"status": "done"}, {"status": "running", "log": "a"}, 404,
                                                              502, {"status": "running", "log": "Installing base"},
                                                              unreachable, unreachable, unreachable, {"status": "done"}),
                  ("GET", "core/firmware/info"): {"plugin": []}}
        rc, out, fake = self.run_cmd(routes, "firmware", "update", "fw1")
        self.assertEqual((rc, self.writes(fake)), (0, []))
        self.assertIn("plan:", out)
        rc, out, fake = self.run_cmd(routes, "firmware", "update", "fw1", "--apply")
        self.assertEqual(rc, 0, out)
        self.assertIn("HTTP 404", out)
        self.assertIn("waiting for the reboot", out)
        self.assertIn("26.7.1 -> 26.7.1 · current", out)
        self.assertEqual(self.writes(fake), ["core/firmware/check", "core/firmware/update", "core/firmware/check"])
        files = list(self.backups.glob("fw1-config-*.xml"))
        self.assertEqual(len(files), 1)
        self.assertEqual(stat.S_IMODE(files[0].stat().st_mode), 0o600)

    def test_firmware_update_refuses_the_carp_master(self):
        routes = {("GET", "core/firmware/status"): fw_status("update", 3),
                  ("GET", "diagnostics/interface/get_vip_status"): {"rows": [{"status": "MASTER", "mode": "carp"}]}}
        rc, out, fake = self.run_cmd(routes, "firmware", "update", "fw1", "--apply")
        self.assertEqual((rc, self.writes(fake)), (1, []))
        self.assertIn("backup node first", out)

    def test_wait_job_counts_lost_answers_only_during_an_update(self):
        down = o.ApiError("not reachable")
        c, _ = client({("GET", "core/firmware/upgradestatus"): Seq({"status": "running"}, down, down, down,
                                                                     {"status": "done"})}, "rw")
        self.assertEqual(o.wait_job(c, update=True, say=lambda *_: None)["status"], "lost")
        c, _ = client({("GET", "core/firmware/upgradestatus"): Seq(down, down, down, {"status": "error", "log": "x"})}, "rw")
        self.assertEqual(o.wait_job(c, say=lambda *_: None)["status"], "error")
        c, _ = client({("GET", "core/firmware/upgradestatus"): {"status": "running"}}, "rw")
        self.assertEqual(o.wait_job(c, timeout=60, say=lambda *_: None)["status"], "timeout")

    def test_get_reads_one_path_masked_and_capped(self):
        """`get` (GitHub #244): GET only, with the read-only key, secrets masked, output capped."""
        routes = {("GET", "zabbixagent/settings/get"): zbx_doc("1", "ab" * 16, "psk-id"),
                  ("GET", "core/firmware/info"): {"plugin": [{"name": f"os-p{i}", "installed": "1"} for i in range(400)]},
                  ("GET", "core/backup/download/this"): b"<?xml version=\"1.0\"?><opnsense/>",
                  ("GET", "diagnostics/system/raw"): b"not json"}
        rc, out, fake = self.run_cmd(routes, "get", "fw1", "/api/zabbixagent/settings/get")
        self.assertEqual(rc, 0, out)
        self.assertNotIn("ab" * 16, out)
        self.assertIn('"encryptionpsk": "***"', out)
        self.assertIn('"encryptionidentity": "psk-id"', out)
        self.assertEqual(fake.calls, [("GET", "zabbixagent/settings/get", None)])
        rc, out, _ = self.run_cmd(routes, "get", "fw1", "core/firmware/info", "--max-chars", "1000")
        self.assertEqual(rc, 0)
        self.assertIn("truncated", out)
        self.assertLess(len(out), 1400)
        for path in ("core/backup/download/this", "haproxy/maintenance/searchServer", "core/service/restart/haproxy",
                     "zabbixagent/service/reconfigure", "firewall/filter/toggleRule/x", "core/firmware/upgrade"):
            rc, out, fake = self.run_cmd(routes, "get", "fw1", path)
            self.assertEqual((rc, fake.calls), (1, []), path)
            self.assertIn("refused", out)
        rc, out, _ = self.run_cmd(routes, "get", "fw1", "diagnostics/system/raw")
        self.assertEqual(rc, 1)
        self.assertIn("not JSON", out)
        for bad in ("../etc/passwd", "core//firmware", "https://other.example/api/x", "core"):
            with self.assertRaises(hmlib.ConfigError):
                self.run_cmd(routes, "get", "fw1", bad)
        rc, out, _ = self.run_cmd({("GET", "core/system/status"): 403}, "get", "fw1", "core/system/status")
        self.assertEqual(rc, hmlib.UNREACHABLE)
        self.assertIn("System: Status", out)

    def test_unreachable_keeps_the_last_findings_until_recovered(self):   # GitHub issue #358
        path = self.root / "discovery" / "opnsense.json"
        fw = lambda: json.loads(path.read_text())["firewalls"]["fw1"]
        rc, _, _ = self.run_cmd(audit_routes, "audit", "fw1")
        self.assertEqual(rc, 0)
        good = fw()
        keys = {f["key"] for f in good["findings"]}
        self.assertTrue(keys)
        down = o.ApiError("not reachable (connection refused)")
        rc, out, _ = self.run_cmd(lambda: {k: down for k in audit_routes()}, "audit", "fw1")
        self.assertEqual(rc, hmlib.UNREACHABLE)
        d = fw()
        self.assertEqual({f["key"] for f in d["findings"]}, keys | {"not-inspected"})   # not an empty list
        self.assertEqual((d["audited_at"], d["firmware"], d["role"]), (good["audited_at"], good["firmware"], good["role"]))
        self.assertIn("connection refused", d["last_error"])
        note = f"not reachable since {d['stale_since'][:10]}; findings as of {good['audited_at'][:10]}"
        self.assertIn(note, out)
        import overview
        self.assertTrue(overview.opnsense_state(d).startswith(note))
        rc, _, _ = self.run_cmd(audit_routes, "audit", "fw1")    # back: the marks of the failure go
        self.assertEqual(rc, 0)
        d = fw()
        self.assertFalse({"error", "last_error", "last_attempt_at", "stale_since"} & set(d))
        self.assertEqual({f["key"] for f in d["findings"]}, keys)

    def test_unreachable_without_a_record_before(self):   # GitHub issue #358: not-inspected, not no findings
        down = o.ApiError("not reachable (connection refused)")
        rc, out, _ = self.run_cmd(lambda: {k: down for k in audit_routes()}, "audit", "fw1")
        self.assertEqual(rc, hmlib.UNREACHABLE)
        d = json.loads((self.root / "discovery" / "opnsense.json").read_text())["firewalls"]["fw1"]
        self.assertEqual([f["key"] for f in d["findings"]], ["not-inspected"])
        self.assertIn("- high: not inspected: ", out)

    def test_audit_prints_the_missing_privileges_and_where_to_add_them(self):
        """#243 part 4: print the exact privileges and the UI path; nothing changes the API users."""
        routes = audit_routes()
        routes[("GET", "zabbixagent/settings/get")] = 403
        routes[("GET", "core/backup/backups/this")] = 403
        rc, out, fake = self.run_cmd(routes, "audit", "fw1", "--no-write")
        self.assertEqual(self.writes(fake), [])
        fix = next(x for x in out.splitlines() if x.startswith("- fix:"))
        for want in ("Status: Interfaces (page-status-interfaces)", "Services: Zabbix Agent (page-services-zabbixagent)",
                     "Diagnostics: Configuration History (page-diagnostics-configurationhistory)",
                     "System → Access → Users → (the user of opnsense-fw1-ro) → Effective privileges"):
            self.assertIn(want, fix)
        self.assertNotIn("Status: Services", fix)       # the broad-key probes are meant to be denied
        self.assertNotIn("auth/user", " ".join(p for _, p, _ in fake.calls))
        rec = o.collect(client(base_routes())[0], False, NOW)
        self.assertEqual(rec["missing_privileges"], [{"id": "page-status-interfaces", "name": "Status: Interfaces",
                                                      "sections": ["interfaces"]}])
        rec = o.collect(client({**base_routes(), ("GET", "interfaces/overview/interfaces_info"): {"rows": []}})[0],
                        False, NOW)
        self.assertEqual((rec["missing_privileges"], o.privilege_fix(rec, "x")), ([], ""))

    def test_rules_stores_names_and_counts_only(self):
        """`rules` (#243): searches only, with the read-only key; no rule contents land in the repo."""
        routes = {
            ("POST", "firewall/filter/search_rule"): {"total": 3, "rows": [
                {"uuid": "u1", "enabled": "1", "action": "pass", "interface": "lan", "description": "LAN out",
                 "source_net": "198.51.100.0/24"},
                {"uuid": "u2", "enabled": "0", "action": "block", "interface": "wan", "description": "old"},
                {"uuid": "automatic_x", "enabled": "1", "action": "pass", "interface": "", "description": "anti-lockout"}]},
            ("POST", "firewall/alias/search_item"): {"rows": [
                {"uuid": "a1", "name": "web_hosts", "type": "host", "enabled": "1", "description": "web",
                 "content": "192.0.2.11\n192.0.2.12"}]},
            ("POST", "firewall/d_nat/search_rule"): {"rows": [
                {"uuid": "d1", "disabled": "0", "%interface": "WAN", "descr": "https to haproxy",
                 "target": "192.0.2.11"}]},
            ("POST", "firewall/source_nat/search_rule"): 403,
            ("POST", "firewall/one_to_one/search_rule"): {"rows": []}}
        rc, out, fake = self.run_cmd(routes, "rules", "fw1")
        self.assertEqual(rc, 0, out)
        self.assertEqual(self.writes(fake), [])
        self.assertEqual({p for _, p, _ in fake.calls}, {p for _, p in o.RULE_SOURCES})
        self.assertIn("filter 3 (2 on)", out)
        self.assertIn("Firewall: NAT: Source NAT (page-filter-snat-api)", out)
        self.assertIn("not read: nat npt: HTTP 404", out)
        doc = json.loads((self.root / "discovery" / "opnsense.json").read_text())
        r = doc["firewalls"]["fw1"]["rules"]
        self.assertEqual(r["filter"]["items"][0], {"description": "LAN out", "interface": "lan", "action": "pass",
                                                   "enabled": True})
        self.assertTrue(r["filter"]["items"][2]["automatic"])
        self.assertEqual(r["aliases"]["items"], [{"name": "web_hosts", "type": "host", "description": "web",
                                                  "enabled": True}])
        self.assertEqual((r["nat destination"]["total"], r["nat destination"]["items"][0]["enabled"]), (1, True))
        self.assertEqual(r["nat 1:1"]["total"], 0)
        text = json.dumps(doc)
        for secret_ish in ("198.51.100.0/24", "192.0.2.12", "192.0.2.11"):    # no sources, targets or alias contents
            self.assertNotIn(secret_ish, text)
        self.assertEqual(r["missing_privileges"][0]["id"], "page-filter-snat-api")
        self.run_cmd(base_routes(), "info")                  # info keeps the rules section (merged per key)
        doc = json.loads((self.root / "discovery" / "opnsense.json").read_text())
        self.assertIn("rules", doc["firewalls"]["fw1"])
        rc, out, _ = self.run_cmd({}, "rules", "fw1", "--no-write")
        self.assertEqual(rc, hmlib.UNREACHABLE)

    def test_read_commands_need_the_ro_secret(self):
        with unittest.mock.patch.dict(os.environ, {"OPN_FW1_RO": ""}):
            with self.assertRaisesRegex(hmlib.ConfigError, "with_secrets.py opnsense-fw1-ro"):
                self.run_cmd({}, "info", "fw1")

    def test_info_writes_discovery(self):
        rc, out, fake = self.run_cmd(base_routes(), "info")
        self.assertEqual(rc, 0, out)
        doc = json.loads((self.root / "discovery" / "opnsense.json").read_text())
        rec = doc["firewalls"]["fw1"]
        self.assertEqual((rec["role"], rec["site"], rec["address"]), ("haproxy", "default", "192.0.2.1"))
        self.assertEqual(self.writes(fake), [])


class BackupTests(unittest.TestCase):
    def test_mode_rotation_and_unchanged(self):
        with tempfile.TemporaryDirectory() as t:
            d = Path(t) / "b"
            f1, new, _ = o.save_backup(d, "fw1", b"<?xml?><opnsense>1</opnsense>", 2, now=NOW)
            self.assertTrue(new)
            self.assertEqual(stat.S_IMODE(f1.stat().st_mode), 0o600)
            self.assertEqual(stat.S_IMODE(d.stat().st_mode), 0o700)
            f2, new, _ = o.save_backup(d, "fw1", b"<?xml?><opnsense>1</opnsense>", 2, now=NOW + 60)
            self.assertEqual((f2, new), (f1, False))
            o.save_backup(d, "fw1", b"<?xml?><opnsense>2</opnsense>", 2, now=NOW + 120)
            _, _, removed = o.save_backup(d, "fw1", b"<?xml?><opnsense>3</opnsense>", 2, now=NOW + 180)
            self.assertEqual(removed, [f1])
            self.assertEqual(len(o.backup_files(d, "fw1")), 2)
            (d / "fw10-config-20270101-000000.xml").write_text("other firewall")
            self.assertEqual(len(o.backup_files(d, "fw1")), 2)

    def test_revision_time_and_repo_refusal(self):
        xml = (b"<?xml version=\"1.0\"?>\n<opnsense>\n  <revision>\n    <username>u</username>\n    <description>d"
               b"</description>\n    <time>1796328436.04</time>\n  </revision>\n</opnsense>\n")
        self.assertEqual(o.revision_time(xml), 1796328436.04)
        with tempfile.TemporaryDirectory() as t:
            cfg = {"_root": t}
            with self.assertRaisesRegex(hmlib.ConfigError, "Git repository"):
                o.backup_dir(cfg, {"backup_dir": str(Path(t) / "backups")}, None)


class ConfigTests(unittest.TestCase):
    def test_settings_defaults_and_errors(self):
        cfg = {"sites": [{"name": "home", "ranges": ["192.0.2.0/24"]}, {"name": "lab", "ranges": ["198.51.100.0/24"]}],
               "appliances": {"opnsense": {"firewalls": [{"name": "fw1", "address": "198.51.100.1", "port": 8443},
                                                         {"name": "fw2", "address": "fw2.example.test"}]}}}
        s = hmlib.opnsense_settings(cfg)
        fw1, fw2 = s["firewalls"]
        self.assertEqual((fw1["site"], fw1["ro"], fw1["rw"], fw1["port"]), ("lab", "opnsense-fw1-ro", "opnsense-fw1-rw", 8443))
        self.assertEqual((fw2["site"], fw2["port"]), ("home", 443))
        self.assertEqual((s["backup_keep"], s["backup_dir"]), (10, hmlib.OPNSENSE_BACKUP_DIR))
        for bad, msg in (({"name": "FW", "address": "a"}, "lowercase"), ({"name": "x"}, "needs name and address"),
                         ({"name": "x", "address": "a:443"}, "port goes in"), ({"name": "x", "address": "a", "port": 0},
                                                                                  "web UI port"),
                         ({"name": "x", "address": "a", "url": "https://a"}, "unknown key"),
                         ({"name": "x", "address": "a", "site": "nope"}, "not a site")):
            with self.assertRaisesRegex(hmlib.ConfigError, msg):
                hmlib.opnsense_settings({"appliances": {"opnsense": {"firewalls": [bad]}}})
        self.assertEqual(hmlib.opnsense_settings({})["firewalls"], [])

    def test_ipv6_address_url(self):
        s = hmlib.opnsense_settings({"appliances": {"opnsense": {"firewalls": [{"name": "fw6", "address": "2001:db8::1"}]}}})
        self.assertEqual(o.base_url(s["firewalls"][0]), "https://[2001:db8::1]:443")

    def test_check_env(self):
        import check_env
        cfg = {"_root": "/nonexistent", "secrets": {"opnsense-fw1-ro": {"service": "s", "kind": "env", "env": "A"}},
               "appliances": {"opnsense": {"firewalls": [{"name": "fw1", "address": "192.0.2.1"}]}}}
        err = ssl.SSLCertVerificationError("bad")
        err.verify_message = "IP address mismatch"
        r = check_env.check_opnsense(cfg, handshake=lambda *a: err)
        self.assertFalse(r[0]["ok"])
        self.assertIn("opnsense-fw1-rw missing", r[0]["detail"])
        self.assertIn("IP address mismatch", r[0]["detail"])
        cfg["secrets"]["opnsense-fw1-rw"] = {"service": "s", "kind": "env", "env": "B"}
        self.assertTrue(check_env.check_opnsense(cfg, handshake=lambda *a: None)[0]["ok"])
        self.assertIsNone(check_env.check_opnsense(cfg, handshake=lambda *a: OSError("timed out"))[0]["ok"])
        self.assertEqual(check_env.check_opnsense({}), [])


class JoinTests(unittest.TestCase):
    """security_audit.py counts the findings with the site's; overview.py lists the firewalls."""

    def doc(self):
        return {"firewalls": {"fw1": {"site": "default", "address": "192.0.2.1", "role": "haproxy",
                                      "audited_at": "2027-01-15T10:00:00+00:00",
                                      "firmware": {"state": "update", "updates": 3, "version": "26.7.1"},
                                      "findings": [{"key": "opnsense-firmware-update", "severity": "medium", "text": "t"},
                                                   {"key": "opnsense-firmware-check-stale", "severity": "info", "text": "i"},
                                                   {"key": "bad", "severity": "weird", "text": "x"}]},
                              "fw2": {"site": "lab", "findings": [{"key": "opnsense-backup-missing", "severity": "low",
                                                                   "text": "b"}]}}}

    def test_security_audit_join_and_accept(self):
        import security_audit as sa
        with tempfile.TemporaryDirectory() as t:
            (Path(t) / "discovery").mkdir()
            (Path(t) / "discovery" / "opnsense.json").write_text(json.dumps(self.doc()))
            found, when = sa.opnsense_found(Path(t), {"default"})
            self.assertEqual(when, "2027-01-15")
            self.assertEqual([f[:2] + (f[3],) for f in found["default"]],
                             [("opnsense-firmware-update", "medium", "fw1"), ("opnsense-firmware-check-stale", "info", "fw1")])
            self.assertNotIn("lab", found)
            ds = sa.as_dicts(found["default"], {"opnsense-firmware-*"}, {})
            self.assertTrue(all(d.get("accepted") for d in ds))         # a pattern accepts medium findings
            ds = sa.as_dicts(found["default"], set(), {"fw1": {"opnsense-firmware-update"}})
            self.assertEqual(ds[0].get("accepted_on"), "fw1")           # the inventory host's accept list
            self.assertEqual(sa.opnsense_found(Path(t), {"other"}), ({}, ""))

    def test_overview_rows(self):
        import overview
        st = {"name": "", "default": True}
        rows = [{"kind": "Appliance", "name": "edge", "model": "", "address": "192.0.2.1", "firmware": "", "state": "",
                 "seen": ""}]
        extra = overview.opnsense_rows({}, st, {"opnsense.json": self.doc()}, rows, {})
        self.assertEqual(extra, [])
        self.assertEqual((rows[0]["kind"], rows[0]["firmware"], rows[0]["model"]), ("OPNsense", "26.7.1", "OPNsense"))
        self.assertIn("3 update(s) pending", rows[0]["state"])
        self.assertIn("1 audit finding(s)", rows[0]["state"])
        extra = overview.opnsense_rows({}, st, {"opnsense.json": self.doc()}, [], {})
        self.assertEqual([r["name"] for r in extra], ["fw1"])


class FakeHap:
    """A stateful os-haproxy settings API: search, get, add, set (frontend linkedActions), del, configtest,
    reconfigure. Ids are u-<kind>-<n>; get_frontend answers linkedActions as OPNsense does: every action as an option,
    the selected ones first in stored order."""

    KINDS = {"server": "servers", "backend": "backends", "acl": "acls", "action": "actions", "frontend": "frontends"}

    def __init__(self, configtest="Configuration file is valid", fail_add=None, set_order=None):
        self.data = {
            "frontends": [
                {"uuid": "f-https", "name": "https", "enabled": "1", "mode": "http", "ssl_enabled": "1",
                 "ssl_certificates": "r-app", "linkedActions": "a-app"},
                {"uuid": "f-sni", "name": "sni", "enabled": "1", "mode": "ssl", "ssl_enabled": "0",
                 "ssl_certificates": "", "linkedActions": "a-git"},
                {"uuid": "f-old", "name": "old", "enabled": "0", "mode": "http", "linkedActions": ""}],
            "backends": [
                {"uuid": "b-app", "name": "bk_app", "enabled": "1", "mode": "http", "algorithm": "roundrobin",
                 "healthCheckEnabled": "0", "linkedServers": "s-app"},
                {"uuid": "b-git", "name": "bk_git", "enabled": "1", "mode": "tcp", "linkedServers": "s-git"},
                {"uuid": "b-shared", "name": "bk_shared", "enabled": "1", "mode": "http", "linkedServers": "s-sh"}],
            "servers": [
                {"uuid": "s-app", "name": "app1", "address": "192.0.2.21", "port": "8443", "ssl": "1", "sslVerify": "0",
                 "enabled": "1"},
                {"uuid": "s-git", "name": "git1", "address": "192.0.2.22", "port": "443", "ssl": "0", "enabled": "1"},
                {"uuid": "s-sh", "name": "sh1", "address": "192.0.2.23", "port": "80", "ssl": "0", "enabled": "1"}],
            "acls": [
                {"uuid": "l-app", "name": "app host", "expression": "hdr", "hdr": "app.example.test", "negate": "0"},
                {"uuid": "l-git", "name": "git sni", "expression": "ssl_sni", "ssl_sni": "git.example.test"},
                {"uuid": "l-wild", "name": "dev suffix", "expression": "hdr_end", "hdr_end": ".dev.example.test"},
                {"uuid": "l-one", "name": "one host", "expression": "hdr", "hdr": "one.example.test"},
                {"uuid": "l-two", "name": "two host", "expression": "hdr", "hdr": "two.example.test"},
                {"uuid": "l-path", "name": "acme path", "expression": "path_beg", "path_beg": "/.well-known/"}],
            "actions": [
                {"uuid": "a-app", "name": "app", "type": "use_backend", "use_backend": "b-app", "linkedAcls": "l-app",
                 "operator": "and", "enabled": "1"},
                {"uuid": "a-git", "name": "git", "type": "use_backend", "use_backend": "b-git", "linkedAcls": "l-git",
                 "operator": "and", "enabled": "1"},
                {"uuid": "a-dev", "name": "dev", "type": "use_backend", "use_backend": "b-shared",
                 "linkedAcls": "l-wild", "operator": "and", "enabled": "1"},
                {"uuid": "a-both", "name": "one or two", "type": "use_backend", "use_backend": "b-shared",
                 "linkedAcls": "l-one,l-two", "operator": "or", "enabled": "1"}]}
        self.configtest = configtest
        self.fail_add = fail_add          # a kind whose add fails validation
        self.set_order = set_order        # a function that reorders what set_frontend stores (a buggy firewall)
        self.n = 0
        self.log = []

    def routes(self):
        r = {("POST", f"haproxy/settings/search_{k}"): (lambda b, k=k: {"rows": [dict(x) for x in self.data[k]]})
             for k in self.KINDS.values()}
        r.update({
            ("GET", "haproxy/statistics/counters"): [
                {"pxname": "bk_app", "svname": "app1", "addr": "192.0.2.21:8443", "status": "UP"}],
            ("POST", "trust/cert/search"): {"rows": [{"descr": "app", "refid": "r-app", "commonname": "app.example.test"}]},
            ("POST", "acmeclient/certificates/search"): {"rows": [
                {"uuid": "c-app", "name": "app.example.test", "altNames": "", "certRefId": "r-app"},
                {"uuid": "c-new", "name": "new.example.test", "altNames": "", "certRefId": "r-new"}]},
            ("GET", "core/backup/download/this"): b"<?xml version=\"1.0\"?>\n<opnsense><revision><time>1</time>"
                                                  b"</revision></opnsense>",
            ("GET", "haproxy/service/configtest"): lambda b: {"result": self.configtest},
            ("POST", "haproxy/service/reconfigure"): lambda b: self.logged("reconfigure", {"status": "ok"})})
        for kind, pool in self.KINDS.items():
            r[("POST", f"haproxy/settings/add_{kind}")] = lambda b, kind=kind, pool=pool: self.add(kind, pool, b)
            for x in self.data[pool]:
                self.object_routes(r, kind, pool, x["uuid"])
        return r

    def logged(self, what, ans):
        self.log.append(what)
        return ans

    def object_routes(self, r, kind, pool, uuid):
        r[("POST", f"haproxy/settings/del_{kind}/{uuid}")] = lambda b: self.delete(kind, pool, uuid)
        if kind == "frontend":
            r[("GET", f"haproxy/settings/get_frontend/{uuid}")] = lambda b: self.get_front(uuid)
            r[("POST", f"haproxy/settings/set_frontend/{uuid}")] = lambda b: self.set_front(uuid, b)

    def add(self, kind, pool, body):
        if kind == self.fail_add:
            return {"result": "failed", "validations": {f"{kind}.name": "bad"}}
        self.n += 1
        uuid = f"u-{kind}-{self.n}"
        self.data[pool].append({"uuid": uuid, **body[kind]})
        self.log.append(f"add {kind}")
        self.fake.routes.update(self.extra(kind, pool, uuid))
        return {"result": "saved", "uuid": uuid}

    def extra(self, kind, pool, uuid):
        r = {}
        self.object_routes(r, kind, pool, uuid)
        return r

    def delete(self, kind, pool, uuid):
        self.data[pool] = [x for x in self.data[pool] if x["uuid"] != uuid]
        self.log.append(f"del {kind} {uuid}")
        return {"result": "deleted"}

    def front(self, uuid):
        return next(x for x in self.data["frontends"] if x["uuid"] == uuid)

    def get_front(self, uuid):
        sel = o.csv_list(self.front(uuid)["linkedActions"])
        rest = [x["uuid"] for x in self.data["actions"] if x["uuid"] not in sel]
        opts = {u: {"value": u, "selected": 1} for u in sel}
        opts.update({u: {"value": u, "selected": 0} for u in rest})
        return {"frontend": {"linkedActions": opts}}

    def set_front(self, uuid, body):
        want = o.csv_list(body["frontend"]["linkedActions"])
        if self.set_order:
            want = self.set_order(want)
        self.front(uuid)["linkedActions"] = ",".join(want)
        self.log.append(f"set {uuid} {','.join(want)}")
        return {"result": "saved"}


class HaproxySiteTests(CommandBase):
    """haproxy-sites, publish and unpublish (GitHub issue #345) against a stateful fake os-haproxy."""

    def run_hap(self, hap, *argv):
        fake = FakeFW({})
        hap.fake = fake
        fake.routes.update(hap.routes())
        real = o.Client

        def make(cfg, fw, cred, role):
            return real(o.base_url(fw), cred, role, transport=fake)
        out = io.StringIO()
        with unittest.mock.patch.object(o, "client", make), contextlib.redirect_stdout(out):
            a = o.parser().parse_args(list(argv))
            rc = o.COMMANDS[(a.cmd, getattr(a, "action", None))](self.cfg, a)
        return rc, out.getvalue(), fake

    def test_sites_listing(self):
        hap = FakeHap()
        rc, out, fake = self.run_hap(hap, "haproxy-sites", "fw1")
        self.assertEqual((rc, self.writes(fake)), (0, []), out)
        self.assertIn("app.example.test  (exact, hdr ACL 'app host')", out)
        self.assertIn("frontend https (http, TLS) · action 'app'", out)
        self.assertIn("backend  bk_app (http): app1 192.0.2.21:8443 tls UP", out)
        self.assertIn("cert     app.example.test (ACME, refid r-app)", out)
        self.assertIn("git.example.test  (exact, ssl_sni", out)
        self.assertIn("TLS passthrough", out)
        self.assertIn("(one of 2 ACLs, or)", out)
        rc, out, _ = self.run_hap(hap, "haproxy-sites", "fw1", "--host", "x.dev.example.test", "--json")
        doc = json.loads(out)
        self.assertEqual([(s["match"], s["host"], s["backend"]["name"]) for s in doc["sites"]],
                         [("suffix", ".dev.example.test", "bk_shared")])
        self.assertTrue(all(m in ("GET", "POST") and (m == "GET" or "search" in p) for m, p, _ in fake.calls))

    def test_publish_plan_and_frontend_choice(self):
        hap = FakeHap()
        rc, out, fake = self.run_hap(hap, "publish", "fw1", "--host", "new.example.test", "--to", "192.0.2.30:8080")
        self.assertEqual((rc, self.writes(fake)), (1, []), out)
        self.assertIn("no single frontend routes by host name", out)
        self.assertIn("https (http, TLS), sni (ssl)", out)
        rc, out, fake = self.run_hap(hap, "publish", "fw1", "--host", "New.Example.test.", "--to", "192.0.2.30:8080",
                                     "--frontend", "https")
        self.assertEqual((rc, self.writes(fake)), (0, []), out)
        for line in ("create server  srv_new_example_test: 192.0.2.30:8080",
                     "create backend be_new_example_test: mode http, source, health check on",
                     "create acl     acl_new_example_test: hdr new.example.test",
                     "create action  act_new_example_test: use_backend be_new_example_test if acl_new_example_test",
                     "append act_new_example_test to the end of frontend https (http, TLS) (1 action(s) before it"):
            self.assertIn(line, out)
        # --like takes the frontend, the ACL type and the backend/server settings of an existing site
        rc, out, _ = self.run_hap(hap, "publish", "fw1", "--host", "new.example.test", "--to", "192.0.2.30:8443",
                                  "--like", "app.example.test")
        self.assertEqual(rc, 0, out)
        self.assertIn("192.0.2.30:8443 tls (certificate not verified)", out)
        self.assertIn("mode http, roundrobin, health check off", out)
        self.assertIn("settings copied from app.example.test: backend bk_app, server app1", out)
        rc, out, _ = self.run_hap(hap, "publish", "fw1", "--host", "new.example.test", "--to", "192.0.2.30:443",
                                  "--like", "git.example.test", "--tls-backend")
        self.assertIn("acl_new_example_test: ssl_sni new.example.test", out)
        self.assertIn("mode tcp", out)
        self.assertIn("--tls-backend ignored", out)
        # a suffix rule already matching it is a warning; an exact one refuses
        rc, out, _ = self.run_hap(hap, "publish", "fw1", "--host", "x.dev.example.test", "--to", "192.0.2.30:80",
                                  "--frontend", "https")
        self.assertEqual(rc, 0, out)
        self.assertIn("warning: suffix ACL 'dev suffix'", out)
        rc, out, _ = self.run_hap(hap, "publish", "fw1", "--host", "app.example.test", "--to", "192.0.2.30:80",
                                  "--frontend", "https")
        self.assertEqual(rc, 1, out)
        self.assertIn("already has an exact host rule: ACL 'app host'", out)
        for bad in (["--to", "192.0.2.30"], ["--to", "192.0.2.30:0"], ["--host", "*.example.test"]):
            args = {"--host": "n.example.test", "--to": "192.0.2.30:80"}
            args[bad[0]] = bad[1]
            with self.assertRaises(hmlib.ConfigError):
                self.run_hap(hap, "publish", "fw1", *[x for kv in args.items() for x in kv], "--frontend", "https")

    def test_publish_apply_keeps_order_and_is_idempotent(self):
        hap = FakeHap()
        hap.front("f-https")["linkedActions"] = "a-app,a-dev"
        args = ("publish", "fw1", "--host", "new.example.test", "--to", "192.0.2.30:8080", "--frontend", "https")
        rc, out, fake = self.run_hap(hap, *args, "--apply")
        self.assertEqual(rc, 0, out)
        self.assertEqual([x for x in hap.log if not x.startswith("set")],
                         ["add server", "add backend", "add acl", "add action", "reconfigure"])
        self.assertEqual(hap.front("f-https")["linkedActions"], "a-app,a-dev,u-action-4")
        self.assertIn("config backup:", out)
        self.assertEqual(len(list(self.backups.glob("fw1-config-*.xml"))), 1)
        self.assertIn("configtest clean", out)
        self.assertIn("new.example.test  (exact, hdr ACL 'acl_new_example_test')", out)
        self.assertIn("cert     new.example.test (ACME, refid r-new; NOT on this frontend", out)
        be = next(x for x in hap.data["backends"] if x["name"] == "be_new_example_test")
        act = next(x for x in hap.data["actions"] if x["name"] == "act_new_example_test")
        self.assertEqual((be["linkedServers"], act["use_backend"], act["linkedAcls"]),
                         ("u-server-1", "u-backend-2", "u-acl-3"))
        # a second run finds everything
        rc, out, fake = self.run_hap(hap, *args, "--apply")
        self.assertEqual((rc, self.writes(fake)), (0, []), out)
        self.assertIn("already published, nothing to do", out)
        self.assertIn("exists server  srv_new_example_test", out)
        # a run after a partial one creates only what is missing
        hap.data["actions"] = [x for x in hap.data["actions"] if x["uuid"] != "u-action-4"]
        hap.front("f-https")["linkedActions"] = "a-app,a-dev"
        rc, out, fake = self.run_hap(hap, *args)
        self.assertEqual(rc, 0, out)
        self.assertIn("exists acl     acl_new_example_test", out)
        self.assertIn("create action  act_new_example_test", out)
        # an object of that name with other values refuses
        rc, out, fake = self.run_hap(hap, "publish", "fw1", "--host", "new.example.test", "--to", "192.0.2.31:8080",
                                     "--frontend", "https", "--apply")
        self.assertEqual((rc, self.writes(fake)), (1, []), out)
        self.assertIn("server srv_new_example_test exists with other values (address: 192.0.2.30 -> 192.0.2.31)", out)

    def test_publish_rollback(self):
        # configtest not clean: everything created is deleted newest first, the frontend restored, no reconfigure
        hap = FakeHap(configtest="[ALERT] (1) : config : parsing [/usr/local/etc/haproxy.conf:42] : unknown keyword")
        args = ("publish", "fw1", "--host", "new.example.test", "--to", "192.0.2.30:8080", "--frontend", "https",
                "--apply")
        rc, out, fake = self.run_hap(hap, *args)
        self.assertEqual(rc, 1, out)
        self.assertIn("configtest is not clean", out)
        self.assertNotIn("reconfigure", hap.log)
        self.assertEqual(hap.log[-4:], ["del action u-action-4", "del acl u-acl-3", "del backend u-backend-2",
                                        "del server u-server-1"])
        self.assertEqual(hap.front("f-https")["linkedActions"], "a-app")
        self.assertIn("rolled back: frontend actions restored", out)
        self.assertIn("nothing was reconfigured", out)
        self.assertFalse(any(x["name"].endswith("new_example_test") for k in FakeHap.KINDS.values()
                             for x in hap.data[k]))
        # a failed add: only what was created before it goes
        hap = FakeHap(fail_add="acl")
        rc, out, fake = self.run_hap(hap, *args)
        self.assertEqual(rc, 1, out)
        self.assertIn("add acl acl_new_example_test: not saved", out)
        self.assertEqual(hap.log, ["add server", "add backend", "del backend u-backend-2", "del server u-server-1"])
        # the frontend stores another order: read back fails, rolled back
        hap = FakeHap(set_order=lambda w: list(reversed(w)))
        rc, out, fake = self.run_hap(hap, *args)
        self.assertEqual(rc, 1, out)
        self.assertIn("another order", out)
        self.assertNotIn("reconfigure", hap.log)

    def test_unpublish(self):
        hap = FakeHap()
        rc, out, fake = self.run_hap(hap, "unpublish", "fw1", "--host", "one.example.test", "--apply")
        self.assertEqual((rc, self.writes(fake)), (1, []), out)
        self.assertIn("action 'one or two' also tests ACL(s) 'two host'", out)
        self.assertIn("backend 'bk_shared' is also used by 'dev'", out)
        rc, out, fake = self.run_hap(hap, "unpublish", "fw1", "--host", "x.dev.example.test")
        self.assertEqual(rc, 1, out)
        self.assertIn("suffix ACL 'dev suffix': a shared rule", out)
        # an AND-ed path condition belongs to the site; the path ACL itself stays
        hap.data["actions"].append({"uuid": "a-app-acme", "name": "app acme", "type": "use_backend",
                                    "use_backend": "b-app", "linkedAcls": "l-app,l-path", "operator": "and",
                                    "enabled": "1"})
        hap.front("f-https")["linkedActions"] = "a-dev,a-app,a-app-acme,a-both"
        rc, out, fake = self.run_hap(hap, "unpublish", "fw1", "--host", "app.example.test")
        self.assertEqual((rc, self.writes(fake)), (0, []), out)
        self.assertIn("ACME certificate 'app.example.test' stays: no other host rule needs it now", out)
        rc, out, fake = self.run_hap(hap, "unpublish", "fw1", "--host", "app.example.test", "--apply")
        self.assertEqual(rc, 0, out)
        self.assertEqual(hap.front("f-https")["linkedActions"], "a-dev,a-both")
        self.assertEqual([x for x in hap.log if not x.startswith("set")],
                         ["del action a-app", "del action a-app-acme", "del acl l-app", "del backend b-app",
                          "del server s-app", "reconfigure"])
        self.assertIn("l-path", [x["uuid"] for x in hap.data["acls"]])
        # configtest not clean after the deletes: no reconfigure
        hap = FakeHap(configtest="[ALERT] broken")
        rc, out, fake = self.run_hap(hap, "unpublish", "fw1", "--host", "git.example.test", "--apply")
        self.assertEqual(rc, 1, out)
        self.assertNotIn("reconfigure", hap.log)
        self.assertIn("nothing was reconfigured", out)

    def test_ro_key_never_writes(self):
        c, fake = client(FakeHap().routes(), "ro")
        h, unread = o.read_hap(c)
        self.assertEqual(unread, {})
        self.assertEqual(len(o.site_list(h)), 5)
        with self.assertRaises(o.ApiError):
            c.post("haproxy/settings/add_server", {})


class SnapshotFirstTests(CommandBase):
    """GitHub issue #349: --apply of `firmware update` and `package remove` snapshots a pve_vm firewall first."""

    UPDATE = ("firmware", "update", "fw1", "--apply")
    REMOVE = ("package", "remove", "fw1", "os-telegraf", "--apply")

    def setUp(self):
        super().setUp()
        self.fw = self.cfg["appliances"]["opnsense"]["firewalls"][0]
        self.fw["pve_vm"] = "fw1-vm"
        self.events = []
        self.guests = [{"vmid": 101, "name": "fw1-vm", "node": "pve1", "type": "qemu"}]
        self.fail_connect = None
        self.problems = []
        self.sites = []
        self.patches = [unittest.mock.patch.object(o.pve_snapshot, "connect", self.connect),
                        unittest.mock.patch.object(o.pve_snapshot, "find_guests", self.find_guests),
                        unittest.mock.patch.object(o.pve_snapshot, "apply", self.apply)]
        for p in self.patches:
            p.start()

    def tearDown(self):
        for p in self.patches:
            p.stop()
        super().tearDown()

    def connect(self, cfg, site, write):
        self.sites.append((site, write))
        if self.fail_connect:
            raise self.fail_connect
        return object()

    def find_guests(self, pve, wanted, hint=""):
        if wanted != ["fw1-vm"]:
            raise SystemExit(f"No VM or container {wanted[0]!r} in the cluster. {hint}")
        return self.guests

    def apply(self, pve, action, guests, name, description="", **kw):
        self.snap = (action, name, description, self.backups.glob("fw1-config-*.xml") and
                     len(list(self.backups.glob("fw1-config-*.xml"))))
        self.events.append("snapshot")
        return self.problems

    def update_routes(self):
        return lambda: {  # noqa: E731
            ("GET", "core/firmware/status"): Seq(fw_status("update", 3), fw_status("update", 3), fw_status()),
            ("GET", "diagnostics/interface/get_vip_status"): {"rows": []},
            ("POST", "core/firmware/check"): {"status": "ok"},
            ("GET", "core/backup/download/this"): b"<?xml version=\"1.0\"?>\n<opnsense><revision><time>1"
                                                  b"700000000.5</time></revision></opnsense>\n",
            ("GET", "diagnostics/system/system_time"): {"boottime": "boot A"},
            ("POST", "core/firmware/update"): {"status": "ok"},
            ("GET", "core/firmware/upgradestatus"): {"status": "done"},
            ("GET", "core/firmware/info"): {"plugin": []}}

    def remove_routes(self):
        pl = {"plugin": [{"name": "os-telegraf", "installed": "1"}]}
        return lambda: {  # noqa: E731
            ("GET", "core/firmware/info"): Seq(pl, {"plugin": []}),
            ("GET", o.PF_INFO): Seq(pf_info_267(500), pf_info_267(500)),
            ("GET", "core/backup/download/this"): b"<?xml version=\"1.0\"?>\n<opnsense><revision><time>1"
                                                  b"700000000.5</time></revision></opnsense>\n",
            ("POST", "core/firmware/remove/os-telegraf"): {"status": "ok"},
            ("GET", "core/firmware/upgradestatus"): {"status": "done", "log": "removed\n***DONE***"}}

    def run_both(self):
        yield "update", self.update_routes(), self.UPDATE
        yield "remove", self.remove_routes(), self.REMOVE

    def test_snapshot_is_made_before_the_backup_and_the_change(self):
        for what, routes, argv in self.run_both():
            self.events.clear()
            rc, out, fake = self.run_cmd(routes, *argv)
            self.assertEqual(rc, 0, out)
            self.assertRegex(out, r"  snapshot: prepatch-\d{8}-\d{4} created \(fw1-vm\)")
            self.assertLess(out.index("snapshot:"), out.index("config backup:"), what)
            self.assertEqual(self.snap[0], "create")
            self.assertTrue(self.snap[1].startswith("prepatch-"))
            self.assertEqual(self.sites[-1], (None, True))                  # default site, the write token

    def test_snapshot_comes_before_any_backup_file(self):
        for what, routes, argv in self.run_both():
            for f in list(self.backups.glob("*")) if self.backups.exists() else []:
                f.unlink()
            rc, out, fake = self.run_cmd(routes, *argv)
            self.assertEqual(rc, 0, out)
            self.assertEqual(self.snap[3] or 0, 0, what)    # no config backup existed when the snapshot was made

    def test_a_snapshot_that_cannot_be_made_stops_before_any_change(self):
        cases = [("secret", hmlib.ConfigError("Keychain item 'homelab/proxmox-rw' not readable"), [], self.guests),
                 ("pve", SystemExit("Proxmox API error 500"), [], self.guests),
                 ("problems", None, ["101 fw1-vm: create failed — storage"], self.guests)]
        for what, err, problems, guests in cases:
            for kind, routes, argv in self.run_both():
                self.fail_connect, self.problems, self.guests = err, problems, guests
                rc, out, fake = self.run_cmd(routes, *argv)
                self.assertEqual(rc, 1, f"{what} {kind}: {out}")
                self.assertIn("snapshot of fw1-vm failed", out)
                self.assertIn("proxmox-rw", out)
                self.assertIn("--no-snapshot", out)
                self.assertEqual(self.writes(fake), [] if kind == "remove" else ["core/firmware/check"], out)
                self.assertFalse([c for c in fake.calls if "backup/download" in c[1]])
                self.assertFalse(self.backups.exists() and list(self.backups.glob("*.xml")))

    def test_guest_not_found_names_the_site_and_stops(self):
        self.fw["pve_vm"] = "ghost"
        for kind, routes, argv in self.run_both():
            rc, out, fake = self.run_cmd(routes, *argv)
            self.assertEqual(rc, 1, out)
            self.assertIn("No VM or container 'ghost'", out)
            self.assertNotIn("core/firmware/update", self.writes(fake))
            self.assertFalse(self.backups.exists() and list(self.backups.glob("*.xml")))

    def test_the_firewalls_own_site_is_used(self):
        self.cfg["sites"] = [{"name": "home"}, {"name": "lab", "proxmox": {"endpoint": "https://pve.lab.example.test:8006"}}]
        self.cfg["appliances"]["opnsense"]["firewalls"][0]["site"] = "lab"
        self.fw["site"] = "lab"
        for kind, routes, argv in self.run_both():
            self.sites.clear()
            rc, out, fake = self.run_cmd(routes, *argv)
            self.assertEqual(rc, 0, out)
            self.assertEqual(self.sites, [("lab", True)], kind)

    def test_no_snapshot_skips_it_visibly(self):
        for kind, routes, argv in self.run_both():
            self.events.clear()
            self.fail_connect = SystemExit("must not be called")
            rc, out, fake = self.run_cmd(routes, *argv, "--no-snapshot")
            self.assertEqual(rc, 0, out)
            self.assertIn("snapshot: skipped (--no-snapshot)", out)
            self.assertEqual(self.events, [])

    def test_without_pve_vm_apply_says_no_snapshot_was_taken(self):
        self.fw["pve_vm"] = ""
        for kind, routes, argv in self.run_both():
            rc, out, fake = self.run_cmd(routes, *argv)
            self.assertEqual(rc, 0, out)
            self.assertIn("snapshot: none (pve_vm not set; a VM needs a snapshot by hand)", out)
            self.assertEqual(self.events, [])

    def test_the_plan_mentions_the_secret_and_the_skip_flag(self):
        for argv in (("firmware", "update", "fw1"), ("package", "remove", "fw1", "os-telegraf")):
            routes = self.update_routes() if argv[0] == "firmware" else self.remove_routes()
            rc, out, fake = self.run_cmd(routes, *argv)
            self.assertEqual((rc, self.writes(fake), self.events), (0, [], []), out)
            self.assertIn("Proxmox snapshot of fw1-vm first", out)
            self.assertIn("proxmox-rw", out)
            self.assertIn("--no-snapshot", out)


if __name__ == "__main__":
    unittest.main()
