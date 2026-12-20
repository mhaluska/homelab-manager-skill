"""Tests for synology_api.py (GitHub issue #254): a fake entry.cgi fed by tests/fixtures/synology (no network), the
allowlist, sign-in and sign-out, finding keys, accept lists, the discovery files and the joins in overview.py and
security_audit.py. All data is synthetic."""
import calendar
import contextlib
import copy
import hashlib
import http.server
import io
import json
import os
import shutil
import ssl
import subprocess
import sys
import tempfile
import threading
import unittest
import unittest.mock
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from helpers import ROOT, SCRIPTS  # noqa: E402,F401

sys.path.insert(0, str(SCRIPTS))
import hmlib  # noqa: E402
import synology_api as s  # noqa: E402

FIXTURE = json.loads((Path(__file__).resolve().parent / "fixtures" / "synology" / "dsm-7.2.json").read_text())
NOW = float(calendar.timegm((2027, 1, 15, 10, 0, 0)))
BY_NAME = ("SYNO.Docker.Container get", "SYNO.Core.Share.Snapshot list")   # answers keyed by the `name` parameter


class FakeDSM:
    """entry.cgi / query.cgi: answers each (api, method) from the fixture; an int in `errors` is a DSM error code."""

    def __init__(self, data=None, errors=None, http=None):
        self.data = copy.deepcopy(FIXTURE if data is None else data)
        self.errors = dict(errors or {})
        self.http = http
        self.calls = []

    def __call__(self, cgi, params):
        self.calls.append((cgi, dict(params)))
        if self.http:
            return self.http, b""
        key = f"{params.get('api')} {params.get('method')}"
        if key in self.errors:
            return 200, json.dumps({"success": False, "error": {"code": self.errors[key]}}).encode()
        if key not in self.data:
            return 200, json.dumps({"success": False, "error": {"code": 102}}).encode()
        data = self.data[key]
        if key in BY_NAME:
            data = data.get(params.get("name"), {})
        return 200, json.dumps({"success": True, "data": data}).encode()

    def methods(self):
        return [f"{p.get('api')} {p.get('method')}" for _, p in self.calls]


def client(fake, user="hm-audit", password="pw-secret"):
    return s.Client("https://nas1.example.test:5001", user, password, transport=fake)


def audited(fake=None, accept=frozenset()):
    fake = fake or FakeDSM()
    with client(fake) as c:
        rec = s.collect(c, True, now=NOW)
    rec["account"] = "hm-audit"
    rec["findings"] = s.device_findings(rec, accept, now=NOW)
    return rec, fake


class ClientTests(unittest.TestCase):
    def test_only_allowlisted_reads_are_sent(self):
        fake = FakeDSM()
        with client(fake) as c:
            sent = len(fake.calls)
            for api, method in (("SYNO.Core.System", "reboot"), ("SYNO.Core.System", "shutdown"),
                                ("SYNO.Core.Terminal", "set"), ("SYNO.Core.Terminal", "Get"),
                                ("SYNO.API.Auth", "login"), ("SYNO.API.Auth", "logout"),
                                ("SYNO.Core.User", "delete"), ("SYNO.Backup.Task", "backup"),
                                ("SYNO.Core.Upgrade.Server", "download"), ("SYNO.Docker.Container", "stop"),
                                ("SYNO.Backup.Config.AutoBackup", "download_private_key")):
                with self.assertRaises(s.ApiError) as e:
                    c.call(api, method)
                self.assertIn("refused", str(e.exception))
            self.assertEqual(len(fake.calls), sent)        # nothing went to the NAS
        self.assertTrue(all(s.refusal(a, m) == "" for a, m in s.READ))
        self.assertNotIn("SYNO.API.Auth", {a for a, _ in s.READ})

    def test_sign_in_and_out_around_the_reads(self):
        rec, fake = audited()
        ms = fake.methods()
        self.assertEqual(ms[:2], ["SYNO.API.Info query", "SYNO.API.Auth login"])
        self.assertEqual(ms[-1], "SYNO.API.Auth logout")
        login = fake.calls[1][1]
        self.assertEqual((login["account"], login["passwd"], login["format"], login["version"]), ("hm-audit", "pw-secret",
                                                                                                 "sid", 6))
        self.assertEqual(fake.calls[1][0], "entry.cgi")
        for _, p in fake.calls[2:]:
            self.assertEqual(p["_sid"], "fake-session-id")
            self.assertNotIn("passwd", p)
        allowed = {f"{a} {m}" for a, m in s.READ} | {"SYNO.API.Auth login", "SYNO.API.Auth logout"}
        self.assertEqual([m for m in ms if m not in allowed], [])
        terminal = next(p for _, p in fake.calls if p.get("api") == "SYNO.Core.Terminal")
        self.assertEqual(terminal["version"], 3)
        users = next(p for _, p in fake.calls if p.get("api") == "SYNO.Core.User")
        self.assertEqual(json.loads(users["additional"]), ["expired", "groups", "2fa_status"])

    def test_logout_even_when_a_read_fails(self):
        fake = FakeDSM()
        with self.assertRaises(RuntimeError):
            with client(fake) as c:
                c.call("SYNO.Core.Terminal", "get")
                raise RuntimeError("boom")
        self.assertEqual(fake.methods()[-1], "SYNO.API.Auth logout")

    def test_login_errors(self):
        for code, text in ((400, "account or password wrong"), (403, "2-step verification"), (407, "auto block")):
            fake = FakeDSM(errors={"SYNO.API.Auth login": code})
            with self.assertRaises(s.ApiError) as e:
                with client(fake):
                    pass
            self.assertIn(text, str(e.exception))
            self.assertNotIn("SYNO.API.Auth logout", fake.methods())
        with self.assertRaises(s.ApiError) as e:
            with client(FakeDSM(http=404)):
                pass
        self.assertIn("synology_port", str(e.exception))

    def test_permission_denied_and_missing_api_are_unread(self):
        fake = FakeDSM(errors={"SYNO.Core.Security.Firewall get": 105})
        rec, fake = audited(fake)
        self.assertIn("not an administrator", rec["unread"]["firewall"])
        self.assertNotIn("firewall", rec["security"])
        self.assertNotIn("firewall-off", [f["key"] for f in rec["findings"]])
        self.assertNotIn("SYNO.ActiveBackup.Task list", fake.methods())   # not on this NAS: not called


class ParsingTests(unittest.TestCase):
    def test_times(self):
        self.assertEqual(s.parse_time("Jan 20 00:00:00 2027 GMT"), calendar.timegm((2027, 1, 20, 0, 0, 0)))
        self.assertEqual(s.parse_time("Mar  5 12:00:00 2026 GMT"), calendar.timegm((2026, 3, 5, 12, 0, 0)))
        self.assertEqual(s.parse_time("2027/01/14 02:00"), calendar.timegm((2027, 1, 14, 2, 0, 0)))
        self.assertEqual(s.parse_time("GMT+01-2027.01.14-03.00.00"), calendar.timegm((2027, 1, 14, 2, 0, 0)))
        self.assertEqual(s.parse_time(1700000000000), 1700000000.0)
        for x in (None, "", 0, -1, "soon", True):
            self.assertIsNone(s.parse_time(x))

    def test_views(self):
        rec, _ = audited()
        self.assertEqual(rec["system"]["model"], "DS920+")
        self.assertEqual(rec["system"]["dsm"], "DSM 7.2.1-69057 Update 5")
        pool = rec["storage"]["pools"][0]
        self.assertEqual((pool["id"], pool["status"], pool["raid"]), ("reuse_1", "degraded", "shr"))
        self.assertEqual(pool["last_scrub"][:10], "2023-11-14")
        self.assertEqual(rec["storage"]["volumes"][0]["used_pct"], 92.1)
        self.assertEqual(rec["update"], {"available": True, "version": "7.2.2-72806", "reboot": "now"})
        users = {u["name"]: u for u in rec["users"]}
        self.assertTrue(users["bob"]["admin"])
        self.assertTrue(users["guest"]["disabled"])
        self.assertEqual(rec["snapshots"]["media"], {"count": 0, "newest": ""})
        self.assertNotIn("serial", json.dumps(rec))

    def test_containers(self):
        rec, _ = audited()
        web, db = sorted(rec["containers"], key=lambda c: c["name"], reverse=True)
        self.assertEqual(web, {"name": "web", "runtime": "docker", "image": "nginx:1.27", "state": "running",
                               "ips": ["172.17.0.2"], "networks": ["bridge"], "ports": ["8080->80/tcp"],
                               "compose_project": "site", "compose_working_dir": "/volume1/docker/site"})
        self.assertEqual((db["state"], db["ips"]), ("exited", []))
        self.assertNotIn("compose_project", db)

    def test_tolerant_of_missing_keys(self):
        self.assertEqual(s.storage_view({}), {"pools": [], "volumes": [], "disks": []})
        self.assertEqual(s.update_view(None), {"available": None, "version": "", "reboot": ""})
        self.assertEqual(s.user_view({"users": [{"name": "x"}]})[0]["two_factor"], None)
        self.assertEqual(s.backup_view(None, None)["tasks"], [])
        self.assertEqual(s.keyed_findings({"system": {}}, NOW), [])


class FindingTests(unittest.TestCase):
    def test_finding_keys(self):
        rec, _ = audited()
        got = {f["key"]: f["severity"] for f in rec["findings"]}
        self.assertEqual(got, {
            "dsm-update-7-2-2-72806": "medium",
            "disk-smart-sata2": "high", "disk-wear-sata2": "medium",
            "pool-status-reuse-1": "high", "scrub-overdue-reuse-1": "low", "volume-full-volume-1": "low",
            "telnet-enabled": "high", "ssh-enabled": "low", "firewall-off": "medium", "autoblock-off": "low",
            "https-redirect-off": "low", "quickconnect-enabled": "low", "router-port-forwarding": "medium",
            "ddns-enabled": "info", "reverse-proxy": "info",
            "default-admin-enabled": "medium", "admin-no-2fa-admin": "medium", "admin-no-2fa-bob": "medium",
            "password-policy-weak": "low", "cert-expiring-nas-web": "low", "cert-expired-old": "low",
            "backup-failed-offsite": "medium", "backup-stale-usb": "low",
            "snapshots-none-media": "low", "snapshots-stale-docs": "low"})
        # the script's own account (no 2-step verification possible) and the disabled guest are not findings
        self.assertNotIn("admin-no-2fa-hm-audit", got)
        self.assertNotIn("guest-enabled", got)

    def test_hsts_and_password_policy_texts(self):  # issues 273, 274
        rec = {"security": {"https_redirect": True, "hsts": False},
               "password_policy": {"min_length_enable": True, "min_length": 8}}
        got = {k: t for k, _, t in s.keyed_findings(rec, NOW)}
        self.assertIn("every device that opens DSM in a browser trusts its certificate", got["hsts-off"])
        self.assertIn("decline: it would expire the script's account", got["password-policy-weak"])
        self.assertNotIn("hsts-off", {k for k, _, _ in s.keyed_findings(dict(rec, tls="pinned"), NOW)})

    def test_backup_none_and_not_inspected(self):
        data = copy.deepcopy(FIXTURE)
        data["SYNO.Backup.Task list"] = {"task_list": []}
        rec, _ = audited(FakeDSM(data))
        self.assertIn("backup-none", [f["key"] for f in rec["findings"]])
        self.assertEqual(s.keyed_findings({"error": "x not reachable"}),
                         [("not-inspected", "high", "not inspected: x not reachable")])

    def test_accept_list(self):
        rec, _ = audited(accept={"ssh-enabled", "snapshots-*", "telnet-*", "gone-key"})
        acc = {f["key"]: f for f in rec["findings"] if f.get("accepted")}
        self.assertEqual(sorted(acc), ["snapshots-none-media", "snapshots-stale-docs", "ssh-enabled"])
        self.assertEqual(acc["snapshots-none-media"]["accepted_by"], "snapshots-*")   # a pattern: low findings only
        text = s.report({"nas1": rec}, {"nas1": {"ssh-enabled", "snapshots-*", "telnet-*", "gone-key"}})
        self.assertIn("Accepted (synology_audit_accept): ", text)
        self.assertIn("not found any more (remove them?): `gone-key`\n", text)   # telnet-* names a finding
        self.assertFalse(next(f for f in rec["findings"] if f["key"] == "telnet-enabled").get("accepted"))   # high
        self.assertIn("- **high** — Telnet is enabled", text)
        self.assertIn("| nas1 | DS920+ | DSM 7.2.1-69057 Update 5 |", text)


def dsm74():
    """The fixture changed where DSM 7.4.1 answers differently (GitHub issue #254, a DS1821+): the user list has names
    and `expired` only, the SHR-2 pool says `multiple` and has no scrub date, Snapshot Replication is not installed,
    and Active Backup reports its last run in `last_result`."""
    data = copy.deepcopy(FIXTURE)
    info = data["SYNO.API.Info query"]
    for api, hi in (("SYNO.Core.Group.Member", 1), ("SYNO.Storage.CGI.Scrubbing", 1), ("SYNO.ActiveBackup.Task", 2)):
        info[api] = {"path": "entry.cgi", "minVersion": 1, "maxVersion": hi}
    data["SYNO.Core.User list"] = {"offset": 0, "total": 5, "users": [
        {"name": "admin", "expired": "now"}, {"name": "guest", "expired": "now"}, {"name": "alice", "expired": "normal"},
        {"name": "bob", "expired": "normal"}, {"name": "hm-audit", "expired": "normal"}]}
    data["SYNO.Core.Group.Member list"] = {"offset": 0, "total": 3,
                                           "users": [{"name": "admin"}, {"name": "alice"}, {"name": "hm-audit"}]}
    st = data["SYNO.Storage.CGI.Storage load_info"]
    st["storagePools"][0].update(raidType="multiple", status="normal")
    del st["storagePools"][0]["data_scrubbing"]
    st["volumes"][0].update(device_type="shr_with_2_disk_protect", pool_path="reuse_1")
    data["SYNO.Storage.CGI.Scrubbing list"] = {"pools": [{"id": "reuse_1", "last_scrub_time": int(NOW) - 10 * 86400,
                                                          "next_scrub_time": int(NOW) + 20 * 86400}]}
    data["SYNO.Core.Package list"]["packages"] = [x for x in data["SYNO.Core.Package list"]["packages"]
                                                  if x["id"] != "SnapshotReplication"]
    data["SYNO.ActiveBackup.Task list"] = {"total": 1, "tasks": [{
        "task_name": "pc", "backup_type": 2, "device_count": 1, "next_trigger_time": int(NOW) + 86400,
        "sched_content": {"repeat_type": "Weekly", "run_hour": 3, "run_min": 0, "run_weekday": [1, 2, 3, 4, 5]},
        "last_result": {"status": 2, "success_count": 0, "error_count": 0, "time_start": int(NOW) - 20 * 86400 - 180,
                        "time_end": int(NOW) - 20 * 86400, "transfered_bytes": 4725185584}}]}
    return data


class Dsm74Tests(unittest.TestCase):   # GitHub issue #254: what a real DSM 7.4 answered
    def test_administrators_from_the_group(self):
        rec, fake = audited(FakeDSM(dsm74(), errors={"SYNO.Storage.CGI.Scrubbing get": 103}))
        self.assertEqual({u["name"]: u["admin"] for u in rec["users"]},
                         {"admin": True, "guest": False, "alice": True, "bob": False, "hm-audit": True})
        member = next(p for c, p in fake.calls if p.get("api") == "SYNO.Core.Group.Member")
        self.assertEqual((member["method"], member["group"], member["ingroup"]), ("list", "administrators", "true"))
        # no 2fa_status: said so, and no admin-no-2fa from a missing field
        self.assertIn("admin-no-2fa can't be checked", rec["unread"]["2-step verification"])
        self.assertNotIn("administrators", rec["unread"])
        self.assertFalse([f for f in rec["findings"] if f["key"].startswith("admin-no-2fa")])
        self.assertIn("- not read: 2-step verification: ", s.report({"nas1": rec}, {}))

    def test_member_list_without_this_account_is_not_trusted(self):
        data = dsm74()
        data["SYNO.Core.Group.Member list"]["users"] = [{"name": "alice"}, {"name": "bob"}]   # not the members, then
        rec, _ = audited(FakeDSM(data))
        self.assertFalse(any(u["admin"] for u in rec["users"]))
        self.assertIn("not trusted", rec["unread"]["administrators"])
        data["SYNO.Core.Group.Member list"]["users"] = [{"name": "hm-audit"}, {"name": "bob", "is_member": False}]
        rec, _ = audited(FakeDSM(data))
        self.assertEqual([u["name"] for u in rec["users"] if u["admin"]], ["hm-audit"])

    def test_pool_scrub_backup_snapshots(self):
        rec, fake = audited(FakeDSM(dsm74(), errors={"SYNO.Storage.CGI.Scrubbing get": 103}))
        pool = rec["storage"]["pools"][0]
        self.assertEqual(pool["raid"], "SHR-2")                                  # from its volume, not `multiple`
        self.assertIn("allocated_bytes", pool)
        self.assertNotIn("used_bytes", pool)                                     # allocated to volumes, not data
        self.assertEqual(rec["storage"]["volumes"][0]["raid"], "SHR-2")
        self.assertEqual(pool["last_scrub"][:10], "2027-01-05")                  # the method that answers
        self.assertLess(fake.methods().index("SYNO.Storage.CGI.Scrubbing get"),
                        fake.methods().index("SYNO.Storage.CGI.Scrubbing list"))
        self.assertNotIn("data scrubbing", rec["unread"])
        keys = {f["key"]: f for f in rec["findings"]}
        self.assertIn("snapshot-replication-missing", keys)                     # once, not per shared folder
        self.assertFalse([k for k in keys if k.startswith("snapshots-none-")])
        # Active Backup: last_result status 2 is a success, time_end the last run; success_count is not used
        task = next(t for t in rec["backups"]["tasks"] if t["kind"] == "Active Backup")
        self.assertEqual((task["last_result"], task["last_success"][:10], task["scheduled"]),
                         ("success", "2026-12-26", True))
        self.assertIn("scheduled, but it hasn't run since", keys["backup-stale-pc"]["text"])
        self.assertIn("| nas1 | DS920+ | DSM 7.2.1-69057 Update 5 | reuse_1 SHR-2 normal |",
                      s.report({"nas1": rec}, {}))

    def test_scrub_date_not_read(self):
        rec, _ = audited(FakeDSM(dsm74(), errors={"SYNO.Storage.CGI.Scrubbing get": 103,
                                                  "SYNO.Storage.CGI.Scrubbing list": 103}))
        self.assertIn("no last scrub date for reuse_1", rec["unread"]["data scrubbing"])
        self.assertIn("scrub-overdue can't be checked", rec["unread"]["data scrubbing"])
        data = FIXTURE
        rec, fake = audited(FakeDSM(data))                                       # DSM 7.2: load_info has the date
        self.assertNotIn("SYNO.Storage.CGI.Scrubbing get", fake.methods())


class CommandTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name)
        self.cfg = {"_root": str(self.root), "secrets": {
            "synology": {"service": "homelab/synology", "kind": "user_password", "env": "SYNOLOGY"}}}
        self.hosts = {"nas1": {"groups": ["synology"], "_groups_all": ["all", "appliances", "synology"],
                               "ansible_host": "192.0.2.20", "synology_audit_accept": ["ssh-enabled"]},
                      "other": {"groups": ["linux"], "ansible_host": "192.0.2.30"}}
        self.fake = FakeDSM()
        self.patches = [unittest.mock.patch.object(s, "inventory", lambda cfg: self.hosts),
                        unittest.mock.patch.object(s, "client", lambda cfg, n, u, p: s.Client(
                            s.base_url(n), u, p, transport=self.fake))]
        for p in self.patches:
            p.start()

    def tearDown(self):
        for p in self.patches:
            p.stop()
        self.tmp.cleanup()

    def run_cmd(self, *argv, env=None):
        out, err = io.StringIO(), io.StringIO()
        env = {"SYNOLOGY_USER": "hm-audit", "SYNOLOGY_PASSWORD": "pw-secret"} if env is None else env
        with unittest.mock.patch.dict(os.environ, env, clear=False), contextlib.redirect_stdout(out), \
                contextlib.redirect_stderr(err):
            a = s.parser().parse_args(list(argv))
            try:
                rc = s.COMMANDS[a.cmd](self.cfg, a)
            except hmlib.ConfigError as e:
                return 3, out.getvalue(), str(e)
        return rc, out.getvalue(), err.getvalue()

    def test_targets(self):
        t = s.targets({"_root": "/x"}, self.hosts)
        self.assertEqual([(n["name"], n["address"], n["port"], n["env"], n["site"]) for n in t],
                         [("nas1", "192.0.2.20", 5001, "SYNOLOGY", "default")])
        self.assertEqual(t[0]["accept"], {"ssh-enabled"})
        with self.assertRaises(hmlib.ConfigError):
            s.pick(t, ["other"], None)

    def test_audit_writes_discovery_and_containers(self):
        rc, out, err = self.run_cmd("audit")
        self.assertEqual(rc, 0, err)
        self.assertIn("# Synology audit", out)
        self.assertNotIn("pw-secret", out + err)
        doc = json.loads((self.root / "discovery" / "synology.json").read_text())
        dev = doc["devices"]["nas1"]
        self.assertEqual((dev["site"], dev["address"], dev["account"]), ("default", "192.0.2.20", "hm-audit"))
        self.assertTrue(next(f for f in dev["findings"] if f["key"] == "ssh-enabled").get("accepted"))
        self.assertNotIn("containers", dev)
        self.assertNotIn("fake-session-id", json.dumps(doc))
        cdoc = json.loads((self.root / "discovery" / "synology-containers.json").read_text())
        self.assertEqual(sorted(c["name"] for c in cdoc["hosts"]["nas1"]["containers"]), ["db", "web"])
        self.assertEqual(cdoc["hosts"]["nas1"]["site"], "default")
        # info keeps the audit's sections and findings
        rc, out, _ = self.run_cmd("info", "nas1")
        self.assertEqual(rc, 0)
        self.assertIn("nas1 (192.0.2.20): DS920+ · DSM 7.2.1-69057 Update 5", out)
        dev = json.loads((self.root / "discovery" / "synology.json").read_text())["devices"]["nas1"]
        self.assertIn("findings", dev)
        self.assertIn("security", dev)

    def test_recompute_applies_a_changed_accept_list(self):
        self.run_cmd("audit")
        self.hosts["nas1"]["synology_audit_accept"] = ["telnet-enabled"]
        calls = len(self.fake.calls)
        rc, out, _ = self.run_cmd("recompute")
        self.assertEqual(rc, 0)
        self.assertEqual(len(self.fake.calls), calls)     # no connection
        dev = json.loads((self.root / "discovery" / "synology.json").read_text())["devices"]["nas1"]
        acc = [f["key"] for f in dev["findings"] if f.get("accepted")]
        self.assertEqual(acc, ["telnet-enabled"])

    def test_unreachable_nas(self):
        self.fake.http = 503
        rc, out, _ = self.run_cmd("audit", "--no-write")
        self.assertEqual(rc, hmlib.UNREACHABLE)
        self.assertIn("`not-inspected`", out)
        self.assertFalse((self.root / "discovery").exists())

    def test_unreachable_keeps_the_last_findings_until_recovered(self):   # GitHub issue #358
        path = self.root / "discovery" / "synology.json"
        dev = lambda: json.loads(path.read_text())["devices"]["nas1"]
        self.run_cmd("audit")
        good = dev()
        keys = {f["key"] for f in good["findings"]}
        self.fake.http = 503
        rc, out, _ = self.run_cmd("audit")
        self.assertEqual(rc, hmlib.UNREACHABLE)
        d = dev()
        self.assertEqual({f["key"] for f in d["findings"]}, keys | {"not-inspected"})
        self.assertEqual((d["audited_at"], d["collected_at"], d["storage"]),
                         (good["audited_at"], good["collected_at"], good["storage"]))
        self.assertEqual(d["stale_since"], d["last_attempt_at"])
        self.assertIn(f"not reachable since {d['stale_since'][:10]}; findings as of {good['audited_at'][:10]}", out)
        self.assertIn("telnet-enabled", out)
        rc, out, _ = self.run_cmd("recompute")
        self.assertEqual(rc, 0)
        self.assertEqual({f["key"] for f in dev()["findings"]}, keys | {"not-inspected"})
        self.fake.http = None
        rc, _, _ = self.run_cmd("audit")
        self.assertEqual(rc, 0)
        d = dev()
        self.assertFalse({"error", "last_error", "last_attempt_at", "stale_since"} & set(d))
        self.run_cmd("recompute")
        self.assertEqual({f["key"] for f in dev()["findings"]}, keys)

    def test_missing_secret_names_with_secrets(self):
        rc, _, err = self.run_cmd("audit", env={"SYNOLOGY_USER": "", "SYNOLOGY_PASSWORD": ""})
        self.assertEqual(rc, 3)
        self.assertIn("with_secrets.py synology --", err)
        self.cfg["secrets"] = {}
        rc, _, err = self.run_cmd("audit", env={"SYNOLOGY_USER": "", "SYNOLOGY_PASSWORD": ""})
        self.assertIn("kind: user_password", err)
        self.assertEqual(self.fake.calls, [])

    def test_get(self):
        rc, out, _ = self.run_cmd("get", "nas1", "SYNO.Core.System", "reboot")
        self.assertEqual(rc, 1)
        self.assertIn("refused", out)
        self.assertEqual(self.fake.calls, [])
        rc, out, _ = self.run_cmd("get", "nas1", "SYNO.Core.Terminal", "get")
        self.assertEqual(rc, 0)
        self.assertIn('"enable_telnet": true', out)
        # SYNO.API.Info holds names, paths and versions only: not masked (GitHub issue #254)
        rc, out, _ = self.run_cmd("get", "nas1", "SYNO.API.Info", "query")
        self.assertEqual(rc, 0)
        self.assertIn('"SYNO.Core.User.PasswordPolicy": {', out)
        self.assertNotIn("***", out)
        rc, out, _ = self.run_cmd("get", "nas1", "SYNO.DSM.Info", "getinfo", "--param", "_sid=x")
        self.assertEqual(rc, 3)
        self.assertEqual(s.mask({"passwd": "x", "a": {"token": "t", "n": 1}}), {"passwd": "***", "a": {"token": "***",
                                                                                                         "n": 1}})


class JoinTests(unittest.TestCase):
    """overview.py shows the NAS, its containers and finding counts; security_audit.py lists the findings apart."""

    def setUp(self):
        self.d = tempfile.mkdtemp()
        self.addCleanup(__import__("shutil").rmtree, self.d)
        from helpers import run
        run("init_repo.py", self.d, "--components", "ansible,discovery", cwd=self.d)
        rec, _ = audited(accept={"ssh-enabled"})
        rec.update(site="default", address="192.0.2.20", port=5001, audited_at=rec["collected_at"])
        self.rec = rec
        self.managed = {"nas1": {"ansible_host": "192.0.2.20", "_groups_all": ["appliances", "synology"]},
                        "nas2": {"ansible_host": "192.0.2.21", "_groups_all": ["appliances", "synology"]}}

    def write(self):
        cfg = hmlib.load_config(self.d)
        with contextlib.redirect_stderr(io.StringIO()):
            s.store(cfg, {"nas1": self.rec})
        return cfg

    def test_overview(self):
        import overview
        cfg = hmlib.load_config(self.d)
        plain = overview.render(cfg, {"web": {"ansible_host": "192.0.2.5", "_groups_all": ["linux"]}}, "test")
        self.assertNotIn("ynology", plain)                    # nothing for a repo without a Synology NAS
        md = overview.render(cfg, self.managed, "test")
        self.assertIn("| discovery/synology.json | – | synology\\_api.py audit |", md)
        self.assertIn("| Synology NAS | nas2 | – | 192.0.2.21 | – | no data (synology\\_api.py audit)", md)
        cfg = self.write()
        md = overview.render(cfg, self.managed, "test")
        self.assertIn("| Synology NAS | nas1 | DS920+ | 192.0.2.20 | DSM 7.2.1-69057 Update 5 | DSM 7.2.2-72806 "
                      "available, pool reuse\\_1 not normal, 22 audit finding(s), 1 accepted (2027-01-15) |", md)
        self.assertIn("| nas1 | default | web | nginx:1.27 | 8080-&gt;80/tcp | /volume1/docker/site |", md)
        self.assertIn("Synology audit findings: 3 high, 8 medium, 11 low, 2 info, 1 accepted (`synology_api.py "
                      "audit`).", md)
        self.assertIn("Synology audit: 3 high, 8 medium", md.split("## At a glance")[1].split("##")[0])
        self.assertIn("| discovery/synology-containers.json | 2027-01-15", md)
        self.assertNotIn("| discovery/synology-containers.json | – |", md)

    def test_security_audit(self):
        import security_audit as sa
        self.write()
        root = Path(self.d)
        found, when, names = sa.synology_found(root, {"default"})
        self.assertEqual((when, names), ("2027-01-15", {"nas1"}))
        keys = [f["key"] for _, f in found]
        self.assertIn("telnet-enabled", keys)
        self.assertNotIn("ssh-enabled", keys)                    # accepted by synology_audit_accept
        self.assertNotIn("ddns-enabled", keys)                   # info: context, not listed
        self.assertEqual(sa.synology_found(root, {"other"}), ([], "", set()))
        cfg = hmlib.load_config(self.d)
        text = sa.report(cfg, {}, None, {}, set(), None, sources={"synology.json": when}, nas=found)
        self.assertIn("Synology NAS: 3 high, 8 medium, 11 low.", text)
        self.assertIn("## Synology NAS\n\nFrom `synology_api.py audit`", text)
        self.assertIn("- high: Telnet is enabled", text)
        self.assertIn("the Synology NAS audit (`synology.json`, 2027-01-15)", text)
        self.assertNotIn("## Synology NAS", sa.report(cfg, {}, None, {}, set(), None))

    def test_unreachable_nas_in_overview_and_security_audit(self):   # GitHub issue #358
        import overview
        import naslib
        import security_audit as sa
        self.rec = naslib.stale_record(self.rec, {"site": "default"}, "https://192.0.2.20:5001: HTTP 503",
                                       "2027-01-20T09:00:00+00:00", {"ssh-enabled"})
        cfg = self.write()
        md = overview.render(cfg, self.managed, "test")
        self.assertIn("| not reachable since 2027-01-20; findings as of 2027-01-15 (22 audit finding(s)): "
                      "https://192.0.2.20:5001: HTTP 503 |", md)
        found, when, _ = sa.synology_found(Path(self.d), {"default"})
        text = sa.report(cfg, {}, None, {}, set(), None, sources={"synology.json": when}, nas=found)
        self.assertIn("(not reachable since 2027-01-20; findings as of 2027-01-15) — nas1 · `not-inspected`", text)
        self.assertIn("- high: Telnet is enabled", text)


if __name__ == "__main__":
    unittest.main()


@unittest.skipUnless(shutil.which("openssl"), "openssl not installed")
class PinTests(unittest.TestCase):  # issue 271: a pinned DSM certificate over a real local TLS server
    @classmethod
    def setUpClass(cls):
        cls.dir = tempfile.mkdtemp()
        key, crt = os.path.join(cls.dir, "k.pem"), os.path.join(cls.dir, "c.pem")
        subprocess.run(["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-keyout", key, "-out", crt,
                        "-days", "2", "-subj", "/CN=synology", "-addext", "subjectAltName=DNS:synology"],
                       check=True, capture_output=True)
        cls.bodies = []

        class H(http.server.BaseHTTPRequestHandler):
            def do_POST(self):
                cls.bodies.append(self.rfile.read(int(self.headers.get("Content-Length") or 0)))
                body = json.dumps({"success": True, "data": FIXTURE["SYNO.API.Info query"]}).encode()
                self.send_response(200)
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            def log_message(self, *a):
                pass
        class Quiet(http.server.HTTPServer):
            def handle_error(self, request, client_address):
                pass                                        # a refused client drops the connection
        cls.srv = Quiet(("127.0.0.1", 0), H)
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ctx.load_cert_chain(crt, key)
        cls.srv.socket = ctx.wrap_socket(cls.srv.socket, server_side=True)
        threading.Thread(target=cls.srv.serve_forever, daemon=True).start()
        der = ssl.PEM_cert_to_DER_cert(Path(crt).read_text())
        cls.pin = hashlib.sha256(der).hexdigest()
        cls.base = f"https://127.0.0.1:{cls.srv.server_address[1]}"

    @classmethod
    def tearDownClass(cls):
        cls.srv.shutdown()
        cls.srv.server_close()
        shutil.rmtree(cls.dir)

    def ctx(self, pin):
        return s.ssl_context({"_root": self.dir}, {"name": "nas1", "cert_sha256": pin})

    def test_pinned_certificate_by_address(self):
        c = s.Client(self.base, "u", "pw", self.ctx(self.pin), timeout=10, pin=self.pin)
        self.assertIn("SYNO.API.Auth", c.query())          # an IP the certificate doesn't list: trusted by its pin

    def test_other_certificate_refused_before_sending(self):
        self.bodies.clear()
        c = s.Client(self.base, "u", "pw", self.ctx("ab" * 32), timeout=10, pin="ab" * 32)
        with self.assertRaises(s.ApiError) as e:
            c.query()
        self.assertIn("not the pinned one", str(e.exception))
        self.assertIn("synology_cert_sha256", str(e.exception))
        self.assertEqual(self.bodies, [])                   # nothing reached the server

    def test_without_pin_the_name_is_checked(self):
        c = s.Client(self.base, "u", "pw", s.ssl_context({"_root": self.dir}, {"name": "nas1"}), timeout=10)
        with self.assertRaises(s.ApiError) as e:
            c.query()
        self.assertIn("set synology_cert_sha256", str(e.exception))

    def test_target_reads_the_pin_var(self):
        hosts = {"nas1": {"groups": ["synology"], "ansible_host": "10.0.0.5", "synology_cert_sha256": "AB:" * 31 + "AB"}}
        with unittest.mock.patch.object(hmlib, "target_site", return_value=None), \
                unittest.mock.patch.object(hmlib, "site", return_value={"name": "home"}):
            n = s.targets({"_root": self.dir}, hosts)[0]
        self.assertEqual(n["cert_sha256"], "AB:" * 31 + "AB")
