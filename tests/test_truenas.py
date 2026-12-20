"""Tests for truenas_api.py (GitHub issue #276): a fake JSON-RPC transport fed by tests/fixtures/truenas (no network),
the WebSocket framing, the allowlist, sign-in and sign-out, TrueNAS 25.04 and 25.10 answers, finding keys, accept
lists, the discovery files, the snapshot command and the joins in overview.py and security_audit.py. All data is
synthetic."""
import calendar
import contextlib
import copy
import hashlib
import io
import json
import os
import struct
import sys
import tempfile
import unittest
import unittest.mock
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from helpers import ROOT, SCRIPTS  # noqa: E402,F401

sys.path.insert(0, str(SCRIPTS))
import hmlib  # noqa: E402
import naslib  # noqa: E402
import truenas_api as t  # noqa: E402

ANSWERS = json.loads((Path(__file__).resolve().parent / "fixtures" / "truenas" / "answers.json").read_text())
NOW = float(calendar.timegm((2027, 1, 15, 10, 0, 0)))
KEY = "1-goodkeygoodkeygoodkey"


def answers(version="25.10"):
    data = copy.deepcopy(ANSWERS["25.10"])
    if version == "25.04":
        for m in ANSWERS["25.04_missing"]:
            data.pop(m)
        data.update(copy.deepcopy(ANSWERS["25.04"]))
    else:
        for m in ("update.check_available", "smart.test.results", "smart.test.query"):
            data.pop(m, None)
    return data


class FakeNAS:
    """The JSON-RPC methods of one NAS: answers from the fixture, a missing one as TrueNAS reports it; `errors` maps a
    method to a JSON-RPC error object; created snapshots are recorded."""

    def __init__(self, version="25.10", errors=None, key=KEY, data=None):
        self.data = answers(version) if data is None else data
        self.errors, self.key = dict(errors or {}), key
        self.snapshot_key = "3-snapkey"
        self.calls, self.created = [], []

    def __call__(self, method, params):
        self.calls.append((method, copy.deepcopy(params)))
        if method == "auth.login_with_api_key":
            return {"result": params in ([self.key], [self.snapshot_key])}
        if method == "auth.logout":
            return {"result": True}
        if method in self.errors:
            return {"error": self.errors[method]}
        if method in ("pool.snapshot.create", "zfs.snapshot.create") and method not in self.data:
            self.created.append(params[0])
            return {"result": {"name": f"{params[0]['dataset']}@{params[0]['name']}"}}
        if method not in self.data:
            return {"error": {"code": -32601, "message": "Method does not exist"}}
        return {"result": copy.deepcopy(self.data[method])}

    def methods(self):
        return [m for m, _ in self.calls]


def client(fake, key=KEY, allowed=t.READ):
    return t.Client("192.0.2.40", 443, key, transport=fake, allowed=allowed)


def audited(version="25.10", accept=frozenset(), fake=None):
    fake = fake or FakeNAS(version)
    with client(fake) as c:
        rec = t.collect(c, True, now=NOW)
    rec["findings"] = t.device_findings(rec, accept, now=NOW)
    return rec, fake


def keys(rec):
    return {f["key"]: f["severity"] for f in rec["findings"]}


class WebSocketTests(unittest.TestCase):
    def test_accept_value(self):   # RFC 6455, section 1.3
        self.assertEqual(t.ws_accept("dGhlIHNhbXBsZSBub25jZQ=="), "s3pPLMBiTxaQ9kYGzzhZRbK+xOo=")

    def test_client_frames_are_masked(self):
        f = t.ws_frame(b"hello", mask_key=b"\x01\x02\x03\x04")
        self.assertEqual(f[:2], bytes([0x81, 0x85]))
        self.assertEqual(bytes(b ^ f[2:6][i % 4] for i, b in enumerate(f[6:])), b"hello")
        big = t.ws_frame(b"x" * 70000, mask_key=b"\0\0\0\0")
        self.assertEqual(big[1], 0x80 | 127)
        self.assertEqual(struct.unpack(">Q", big[2:10])[0], 70000)

    def test_fragments_ping_and_close(self):
        class Sock:
            def __init__(self, data):
                self.data, self.sent = data, []

            def recv(self, n):
                out, self.data = self.data[:n], self.data[n:]
                return out

            def sendall(self, b):
                self.sent.append(b)
        frames = bytes([0x01, 3]) + b'{"a' + bytes([0x89, 2]) + b"hi" + bytes([0x80, 4]) + b'":1}'
        s = Sock(frames + bytes([0x81, 126]) + struct.pack(">H", 300) + b"y" * 300 + bytes([0x88, 0]))
        ws = t.WebSocket(s)
        self.assertEqual(ws.recv(), '{"a":1}')
        self.assertEqual(len(s.sent), 1)                       # the ping was answered with a pong
        self.assertEqual(s.sent[0][0], 0x8A)
        self.assertEqual(ws.recv(), "y" * 300)
        with self.assertRaises(t.ApiError):
            ws.recv()                                           # close
        with self.assertRaises(t.ApiError):
            t.WebSocket(Sock(bytes([0x81, 0x81]) + b"\0\0\0\0a")).recv()   # a masked server frame

    def test_pin(self):
        der = b"certificate bytes"
        pin = hashlib.sha256(der).hexdigest()
        colons = ":".join(pin[i:i + 2] for i in range(0, 64, 2)).upper()
        self.assertEqual(naslib.pin_check(der, colons), "")
        self.assertIn("not the pinned one", naslib.pin_check(b"other", pin))
        self.assertIn("no certificate", naslib.pin_check(None, pin))
        self.assertEqual(naslib.fingerprint("ab:cd"), "")
        ctx = naslib.ssl_context({"_root": "/x"}, {"name": "n", "cert_sha256": colons}, "truenas")
        self.assertFalse(ctx.check_hostname)
        with self.assertRaises(hmlib.ConfigError):
            naslib.ssl_context({"_root": "/x"}, {"name": "n", "cert_sha256": "nope"}, "truenas")
        self.assertTrue(naslib.ssl_context({"_root": "/x"}, {"name": "n"}, "truenas").check_hostname)


class ClientTests(unittest.TestCase):
    def test_only_allowlisted_reads_are_sent(self):
        fake = FakeNAS()
        with client(fake) as c:
            sent = len(fake.calls)
            for m in ("pool.snapshot.create", "zfs.snapshot.create", "pool.dataset.delete", "system.reboot",
                      "system.shutdown", "update.update", "app.upgrade", "ssh.update", "auth.login_with_api_key",
                      "auth.logout", "keychaincredential.query", "api_key.query", "filesystem.get", "config.save",
                      "core.call_hook", "core.get_jobs", "Pool.query", "pool.query ", "user.update"):
                with self.assertRaises(t.ApiError) as e:
                    c.call(m)
                self.assertIn("refused", str(e.exception))
            self.assertEqual(len(fake.calls), sent)
        self.assertNotIn("pool.snapshot.create", t.READ)
        for m in t.READ:   # every allowlisted method reads
            self.assertRegex(m, r"\.(query|config|info|version|status|check_available|results|temperatures|me|"
                                r"get_state|get_disks|list)$", m)

    def test_sign_in_and_out_around_the_reads(self):
        fake = FakeNAS()
        with client(fake) as c:
            c.call("system.info")
        self.assertEqual(fake.methods(), ["auth.login_with_api_key", "system.info", "auth.logout"])
        self.assertEqual(fake.calls[0][1], [KEY])
        self.assertNotIn(KEY, json.dumps(c.calls))

    def test_logout_even_when_a_read_fails(self):
        fake = FakeNAS(errors={"system.info": {"code": -32001, "message": "boom"}})
        with self.assertRaises(t.ApiError):
            with client(fake) as c:
                c.call("system.info")
        self.assertEqual(fake.methods()[-1], "auth.logout")

    def test_bad_key(self):
        fake = FakeNAS()
        with self.assertRaises(t.ApiError) as e:
            with client(fake, key="2-wrong"):
                pass
        self.assertEqual(e.exception.kind, "auth")
        self.assertIn("plain HTTP", str(e.exception))
        self.assertNotIn("auth.logout", fake.methods())

    def test_errors(self):
        self.assertEqual(t.api_error({"code": -32601, "message": "Method does not exist"}).kind, "missing")
        e = t.api_error({"code": -32001, "message": "Method call error", "data": {
            "errname": "ENOMETHOD", "reason": "[ENOMETHOD] Method 'status' not found in 'update'", "trace": {"x": 1}}})
        self.assertEqual(e.kind, "missing")
        e = t.api_error({"code": -32001, "message": "Method call error", "data": {
            "errname": "EACCES", "reason": "Not authorized", "trace": {"formatted": "Traceback ..."}}})
        self.assertEqual(e.kind, "denied")
        self.assertNotIn("Traceback", str(e))


class CollectTests(unittest.TestCase):
    def test_25_10(self):
        rec, fake = audited("25.10")
        self.assertEqual(rec["system"]["version"], "25.10.8")
        self.assertEqual(rec["system"]["model"], "Supermicro X11SCL-F")
        self.assertEqual(rec["update"], {"available": True, "version": "25.10.9", "train": "TrueNAS-SCALE-Goldeye",
                                         "state": "NORMAL", "error": ""})
        self.assertNotIn("update.check_available", fake.methods())
        self.assertIn("SMART", rec["unread"])                     # no SMART API: not read, never a pass
        self.assertNotIn("smart", rec)
        tank = next(p for p in rec["pools"] if p["name"] == "tank")
        self.assertEqual(tank["layout"], ["RAIDZ1 ×1 (3 disks)"])
        self.assertEqual(tank["used_pct"], 92.5)
        self.assertEqual(tank["last_scrub"][:10], "2026-10-26")
        self.assertEqual(rec["boot"]["disks"], [{"name": "sdd", "bus": "USB", "model": "SanDisk Ultra", "type": "SSD"}])
        self.assertEqual(len(rec["datasets"]), 10)                 # flat and nested answers, each dataset once
        self.assertEqual([c["name"] for c in rec["containers"]], ["gitea/gitea", "gitea/postgres", "plex"])
        self.assertEqual(rec["containers"][0]["ports"], ["30008->3000/tcp"])
        self.assertEqual(rec["key"], {"user": "hm-audit", "roles": ["READONLY_ADMIN"]})
        self.assertEqual(rec["unread"].keys(), {"SMART"})
        stored = json.dumps(rec)
        for secret in ("UFJJVkFURS1LRVktREFUQQ==", "SHOULD-NOT-BE-STORED", "c3NoLXJzYSBBQUFB", KEY):
            self.assertNotIn(secret, stored)

    def test_25_04(self):
        rec, fake = audited("25.04")
        self.assertEqual(rec["update"]["version"], "25.04.2.4")
        self.assertTrue(rec["update"]["available"])
        self.assertEqual(fake.methods().count("update.status"), 1)  # tried first, missing, then check_available
        self.assertEqual(rec["smart"]["disks"]["sdb"]["status"], "FAILED")
        self.assertEqual(rec["smart"]["scheduled"], [])
        self.assertNotIn("SMART", rec["unread"])
        k = keys(rec)
        self.assertEqual(k["disk-smart-sdb"], "high")
        self.assertEqual(k["smart-tests-none"], "low")
        self.assertIn("update-25-04-2-4", k)

    def test_denied_and_missing_sections_are_unread(self):
        denied = {"code": -32001, "message": "Method call error", "data": {"errname": "EACCES", "reason": "Not authorized"}}
        rec, _ = audited(fake=FakeNAS(errors={"pool.query": denied, "ssh.config": denied, "update.status": denied}))
        self.assertIn("permission denied", rec["unread"]["pools"])
        self.assertIn("ssh.config", rec["unread"]["SSH"])
        self.assertIn("update.status", rec["unread"]["update"])
        self.assertNotIn("pools", rec)
        self.assertFalse([k for k in keys(rec) if k.startswith(("pool-", "ssh-password"))])
        data = answers()
        data.pop("pool.snapshottask.query")
        rec, _ = audited(fake=FakeNAS(data=data))
        self.assertIn("snapshot tasks", rec["unread"])
        self.assertFalse([k for k in keys(rec) if k.startswith("snapshots-none")])   # unknown, not a gap

    def test_dataset_options_fall_back(self):
        fake = FakeNAS()
        real = fake.__call__

        def picky(method, params):
            if method == "pool.dataset.query" and params:
                return {"error": {"code": -32602, "message": "Invalid params"}}
            return real(method, params)
        rec, _ = audited(fake=picky)
        self.assertEqual(len(rec["datasets"]), 10)
        self.assertNotIn("datasets", rec["unread"])

    def test_tolerant_of_missing_keys(self):
        data = {k: ({} if isinstance(v, dict) else [] if isinstance(v, list) else v) for k, v in answers().items()}
        data["pool.query"] = [{"name": "p"}]
        data["user.query"] = [{"username": "x"}]
        rec, _ = audited(fake=FakeNAS(data=data))
        self.assertEqual(rec["pools"][0]["name"], "p")
        self.assertTrue(rec["findings"])


class FindingTests(unittest.TestCase):
    def test_finding_keys(self):
        rec, _ = audited()
        k = keys(rec)
        expect = {"update-25-10-9": "medium", "app-updates": "low", "pool-status-tank": "high",
                  "pool-full-tank": "medium", "disk-errors-sdb": "high", "disk-status-sdc": "high",
                  "scrub-overdue-tank": "low", "scrub-overdue-fast": "low", "boot-on-usb": "medium",
                  "snapshots-none-tank-media": "low", "snapshots-none-tank-appdata": "low",
                  "snapshots-none-fast": "low", "snapshots-none-tank-docs-old": "low",
                  "backup-none": "medium", "task-failed-snapshot-tank-docs": "medium",
                  "alerts-critical": "high", "ssh-enabled": "low", "ssh-password-auth": "medium",
                  "ui-http-allowed": "low", "root-login-enabled": "medium", "admin-no-2fa-root": "medium",
                  "admin-no-2fa-alice": "medium", "smb-guest-media": "medium", "nfs-open-mnt-tank-media": "low",
                  "cert-expiring-nas-le": "low"}
        self.assertEqual(k, expect)
        # covered by a recursive task (tank/docs), too small, the pool root with children, app and system datasets
        for ds in ("tank-docs", "tank-empty", "tank", "fast-ix-apps", "fast-ix-apps-app-mounts-gitea", "fast-system"):
            self.assertNotIn(f"snapshots-none-{ds}", k)
        text = {f["key"]: f["text"] for f in rec["findings"]}
        self.assertIn("WDC WD40EFRX", text["disk-errors-sdb"])
        self.assertNotIn("DISK-B", json.dumps(rec["findings"]))      # serials stay out of the findings
        self.assertIn("<b>", ANSWERS["25.10"]["alert.list"][0]["formatted"])
        self.assertNotIn("<b>", text["alerts-critical"])

    def test_two_factor_off_globally_and_full_admin_key(self):
        data = answers()
        data["auth.twofactor.config"]["enabled"] = False
        data["auth.me"]["privilege"]["roles"]["$set"] = ["FULL_ADMIN"]
        data["service.query"] = [{"service": "ftp", "enable": True, "state": "RUNNING"}]
        data["replication.query"][0]["enabled"] = True
        rec, _ = audited(fake=FakeNAS(data=data))
        k = keys(rec)
        self.assertEqual(k["2fa-off"], "medium")
        self.assertFalse([x for x in k if x.startswith("admin-no-2fa")])
        self.assertEqual(k["audit-key-full-admin"], "low")
        self.assertEqual(k["ftp-enabled"], "medium")
        self.assertNotIn("ssh-enabled", k)
        self.assertNotIn("backup-none", k)                       # an enabled replication push

    def test_not_inspected_and_accept(self):
        self.assertEqual(t.keyed_findings({"error": "x"})[0][0], "not-inspected")
        rec, _ = audited(accept={"ssh-enabled", "snapshots-none-*", "pool-status-tank"})
        acc = {f["key"]: f.get("accepted_by", "") for f in rec["findings"] if f.get("accepted")}
        self.assertEqual(acc["ssh-enabled"], "")
        self.assertEqual(acc["snapshots-none-fast"], "snapshots-none-*")
        self.assertIn("pool-status-tank", acc)     # an exact key accepts a high finding; a pattern doesn't
        lines = "\n".join(naslib.finding_lines(rec, {"ssh-enabled", "gone-key"}, t.ACCEPT_VAR))
        self.assertIn("`gone-key`", lines)
        self.assertIn("not read: SMART", lines)


class CommandTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name)
        self.cfg = {"_root": str(self.root), "secrets": {
            "truenas": {"service": "homelab/truenas", "kind": "env", "env": "TRUENAS_API_KEY"},
            "truenas-snapshot": {"service": "homelab/truenas-snapshot", "kind": "env",
                                 "env": "TRUENAS_SNAPSHOT_API_KEY"}}}
        self.hosts = {"nas1": {"groups": ["truenas"], "_groups_all": ["all", "appliances", "truenas"],
                               "ansible_host": "192.0.2.40", "truenas_audit_accept": ["ssh-enabled"],
                               "truenas_cert_sha256": "ab" * 32},
                      "other": {"groups": ["linux"], "ansible_host": "192.0.2.30"}}
        self.fake = FakeNAS()
        self.patches = [unittest.mock.patch.object(t, "inventory", lambda cfg: self.hosts),
                        unittest.mock.patch.object(t, "client", lambda cfg, n, key, allowed=t.READ: t.Client(
                            n["address"], n["port"], key, transport=self.fake, allowed=allowed))]
        for p in self.patches:
            p.start()

    def tearDown(self):
        for p in self.patches:
            p.stop()
        self.tmp.cleanup()

    def run_cmd(self, *argv, env=None):
        out, err = io.StringIO(), io.StringIO()
        env = {"TRUENAS_API_KEY": KEY, "TRUENAS_SNAPSHOT_API_KEY": "3-snapkey"} if env is None else env
        with unittest.mock.patch.dict(os.environ, env, clear=False), contextlib.redirect_stdout(out), \
                contextlib.redirect_stderr(err):
            a = t.parser().parse_args(list(argv))
            try:
                rc = t.COMMANDS[a.cmd](self.cfg, a)
            except hmlib.ConfigError as e:
                return 3, out.getvalue(), str(e)
        return rc, out.getvalue(), err.getvalue()

    def test_targets(self):
        n = t.targets({"_root": "/x"}, self.hosts)
        self.assertEqual([(x["name"], x["address"], x["port"], x["env"], x["snapshot_env"], x["site"]) for x in n],
                         [("nas1", "192.0.2.40", 443, "TRUENAS", "TRUENAS_SNAPSHOT", "default")])
        self.assertEqual(n[0]["accept"], {"ssh-enabled"})
        with self.assertRaises(hmlib.ConfigError):
            t.pick(n, ["other"], None)

    def test_audit_writes_discovery_and_containers(self):
        rc, out, err = self.run_cmd("audit")
        self.assertEqual(rc, 0, err)
        self.assertIn("# TrueNAS audit", out)
        self.assertIn("| nas1 | Supermicro X11SCL-F | 25.10.8 | tank RAIDZ1 ×1 (3 disks) DEGRADED 92.5 %", out)
        self.assertIn("| ONLINE (USB) |", out)
        self.assertNotIn(KEY, out + err)
        doc = json.loads((self.root / "discovery" / "truenas.json").read_text())
        dev = doc["devices"]["nas1"]
        self.assertEqual((dev["site"], dev["address"]), ("default", "192.0.2.40"))
        self.assertTrue(next(f for f in dev["findings"] if f["key"] == "ssh-enabled").get("accepted"))
        self.assertNotIn("containers", dev)
        cdoc = json.loads((self.root / "discovery" / "truenas-containers.json").read_text())
        self.assertEqual([c["name"] for c in cdoc["hosts"]["nas1"]["containers"]], ["gitea/gitea", "gitea/postgres",
                                                                                     "plex"])
        rc, out, _ = self.run_cmd("info", "nas1")
        self.assertEqual(rc, 0)
        self.assertIn("nas1 (192.0.2.40): Supermicro X11SCL-F · TrueNAS 25.10.8 · TrueNAS 25.10.9 available · 2 "
                      "pool(s) (tank not online), 6 disk(s), 10 dataset(s) · 2 app(s), 1 with updates", out)
        dev = json.loads((self.root / "discovery" / "truenas.json").read_text())["devices"]["nas1"]
        self.assertIn("findings", dev)          # info keeps the audit's sections and findings
        self.assertIn("security", dev)
        self.assertNotIn("ssh.config", self.fake.methods()[-12:])   # info reads no security settings

    def test_recompute_applies_a_changed_accept_list(self):
        self.run_cmd("audit")
        self.hosts["nas1"]["truenas_audit_accept"] = ["ui-http-allowed"]
        calls = len(self.fake.calls)
        rc, out, _ = self.run_cmd("recompute")
        self.assertEqual(rc, 0)
        self.assertEqual(len(self.fake.calls), calls)     # no connection
        dev = json.loads((self.root / "discovery" / "truenas.json").read_text())["devices"]["nas1"]
        self.assertEqual([f["key"] for f in dev["findings"] if f.get("accepted")], ["ui-http-allowed"])

    def test_unreachable_nas(self):
        self.fake.key = "something else"
        rc, out, _ = self.run_cmd("audit", "--no-write")
        self.assertEqual(rc, hmlib.UNREACHABLE)
        self.assertIn("`not-inspected`", out)
        self.assertFalse((self.root / "discovery").exists())

    def test_unreachable_keeps_the_last_findings_until_recovered(self):   # GitHub issue #358
        path = self.root / "discovery" / "truenas.json"
        dev = lambda: json.loads(path.read_text())["devices"]["nas1"]
        self.run_cmd("audit")
        good = dev()
        keys = {f["key"] for f in good["findings"]}
        self.fake.key = "something else"
        rc, out, _ = self.run_cmd("audit")
        self.assertEqual(rc, hmlib.UNREACHABLE)
        d = dev()
        self.assertEqual({f["key"] for f in d["findings"]}, keys | {"not-inspected"})
        self.assertEqual((d["audited_at"], d["collected_at"], d["pools"]),
                         (good["audited_at"], good["collected_at"], good["pools"]))
        self.assertTrue(next(f for f in d["findings"] if f["key"] == "ssh-enabled").get("accepted"))
        self.assertEqual(d["error"], d["last_error"])
        self.assertEqual(d["stale_since"], d["last_attempt_at"])
        note = f"not reachable since {d['stale_since'][:10]}; findings as of {good['audited_at'][:10]}"
        self.assertIn(note, next(f for f in d["findings"] if f["key"] == "not-inspected")["text"])
        self.assertIn(note, out)
        self.assertIn("boot-on-usb", out)                       # the last findings are in the report
        doc = json.loads(path.read_text())                      # a later failure keeps the first one's date
        doc["devices"]["nas1"]["stale_since"] = "2027-01-10T08:00:00+00:00"
        path.write_text(json.dumps(doc))
        self.run_cmd("audit")
        self.assertEqual(dev()["stale_since"], "2027-01-10T08:00:00+00:00")
        self.assertEqual(sum(1 for f in dev()["findings"] if f["key"] == "not-inspected"), 1)
        self.hosts["nas1"]["truenas_audit_accept"] = ["ui-http-allowed"]
        rc, out, _ = self.run_cmd("recompute")                  # stale: the last findings stay, accepts again
        self.assertEqual(rc, 0)
        d = dev()
        self.assertEqual({f["key"] for f in d["findings"]}, keys | {"not-inspected"})
        self.assertEqual([f["key"] for f in d["findings"] if f.get("accepted")], ["ui-http-allowed"])
        self.assertIn("not reachable since 2027-01-10", out)
        self.fake.key = KEY                                     # back: the marks of the failure go
        rc, _, _ = self.run_cmd("audit")
        self.assertEqual(rc, 0)
        d = dev()
        for k in naslib.STALE_KEYS:
            self.assertNotIn(k, d)
        self.assertNotIn("not-inspected", {f["key"] for f in d["findings"]})
        self.run_cmd("recompute")
        self.assertEqual({f["key"] for f in dev()["findings"]}, keys)

    def test_error_an_older_version_left_after_a_good_read(self):   # GitHub issue #358
        path = self.root / "discovery" / "truenas.json"
        self.run_cmd("audit")
        doc = json.loads(path.read_text())
        doc["devices"]["nas1"]["error"] = "192.0.2.40:443: timed out"
        path.write_text(json.dumps(doc))
        rc, out, _ = self.run_cmd("recompute")
        self.assertEqual(rc, 0)
        d = json.loads(path.read_text())["devices"]["nas1"]
        self.assertNotIn("error", d)
        self.assertNotIn("not-inspected", {f["key"] for f in d["findings"]})
        self.assertIn("boot-on-usb", {f["key"] for f in d["findings"]})

    def test_missing_secret_names_with_secrets(self):
        rc, _, err = self.run_cmd("audit", env={"TRUENAS_API_KEY": ""})
        self.assertEqual(rc, 3)
        self.assertIn("with_secrets.py truenas --", err)
        self.cfg["secrets"] = {}
        rc, _, err = self.run_cmd("audit", env={"TRUENAS_API_KEY": ""})
        self.assertIn("kind: env", err)
        self.assertEqual(self.fake.calls, [])

    def test_get(self):
        rc, out, _ = self.run_cmd("get", "nas1", "system.reboot")
        self.assertEqual(rc, 1)
        self.assertIn("refused", out)
        self.assertEqual(self.fake.calls, [])
        rc, out, _ = self.run_cmd("get", "nas1", "ssh.config")
        self.assertEqual(rc, 0)
        self.assertIn('"host_rsa_key": "***"', out)
        self.assertIn('"host_rsa_key_pub": "c3NoLXJzYSBBQUFB"', out)
        self.assertIn('"passwordauth": true', out)              # a boolean is never masked
        self.assertNotIn("UFJJVkFURS1LRVktREFUQQ==", out)
        rc, out, _ = self.run_cmd("get", "nas1", "cloudsync.query")
        self.assertNotIn("SHOULD-NOT-BE-STORED", out)
        rc, out, _ = self.run_cmd("get", "nas1", "pool.query", "--params", '[[["name", "=", "fast"]]]')
        self.assertEqual(self.fake.calls[-2], ("pool.query", [[["name", "=", "fast"]]]))
        rc, _, err = self.run_cmd("get", "nas1", "pool.query", "--params", '{"a": 1}')
        self.assertEqual(rc, 3)

    def test_snapshot_plan_then_apply(self):
        rc, out, _ = self.run_cmd("snapshot", "nas1", "--app", "gitea", "--dataset", "tank/docs", "--name", "gitea-1-23")
        self.assertEqual(rc, 0, out)
        self.assertRegex(out, r"- fast/ix-apps/app_mounts/gitea@hm-gitea-1-23-\d{8}-\d{6} \(recursive\) — app gitea: "
                              r"its ix-volumes")
        self.assertIn("tank/appdata@", out)
        self.assertIn("app gitea: host path /mnt/tank/appdata/gitea-repos", out)
        self.assertIn("tank/docs@", out)
        self.assertIn("Plan only", out)
        self.assertEqual(self.fake.created, [])
        self.assertNotIn("pool.snapshot.create", self.fake.methods())
        rc, out, _ = self.run_cmd("snapshot", "nas1", "--app", "gitea", "--apply")
        self.assertEqual(rc, 0, out)
        self.assertEqual(sorted((c["dataset"], c["recursive"]) for c in self.fake.created),
                         [("fast/ix-apps/app_mounts/gitea", True), ("tank/appdata", False)])
        self.assertTrue(all(c["name"].startswith("hm-pre-update-") for c in self.fake.created))
        logins = [p for m, p in self.fake.calls if m == "auth.login_with_api_key"]
        self.assertEqual(logins[-1], ["3-snapkey"])             # created with the snapshot key
        self.assertIn("Created fast/ix-apps/app_mounts/gitea@hm-pre-update-", out)

    def test_snapshot_refusals(self):
        rc, out, _ = self.run_cmd("snapshot", "nas1", "--dataset", "tank/nope", "--apply")
        self.assertEqual(rc, 1)
        self.assertIn("does not exist", out)
        self.assertEqual(self.fake.created, [])
        rc, _, err = self.run_cmd("snapshot", "nas1", "--dataset", "tank@x")
        self.assertEqual(rc, 3)
        rc, _, err = self.run_cmd("snapshot", "nas1", "--dataset", "tank", "--name", "Bad Name")
        self.assertEqual(rc, 3)
        rc, _, err = self.run_cmd("snapshot", "nas1")
        self.assertEqual(rc, 3)
        rc, _, err = self.run_cmd("snapshot", "nas1", "--dataset", "tank/docs", "--apply",
                                  env={"TRUENAS_API_KEY": KEY, "TRUENAS_SNAPSHOT_API_KEY": ""})
        self.assertEqual(rc, 3)
        self.assertIn("with_secrets.py truenas truenas-snapshot --", err)
        self.assertEqual(self.fake.created, [])

    def test_snapshot_older_method_name(self):
        real = self.fake.__call__

        def old(method, params):
            if method == "pool.snapshot.create":
                self.fake.calls.append((method, params))
                return {"error": {"code": -32601, "message": "Method does not exist"}}
            return real(method, params)
        self.patches[1].stop()
        self.patches[1] = unittest.mock.patch.object(t, "client", lambda cfg, n, key, allowed=t.READ: t.Client(
            n["address"], n["port"], key, transport=old, allowed=allowed))
        self.patches[1].start()
        rc, out, _ = self.run_cmd("snapshot", "nas1", "--dataset", "tank/docs", "--apply")
        self.assertEqual(rc, 0, out)
        self.assertEqual([c["dataset"] for c in self.fake.created], ["tank/docs"])
        self.assertIn("zfs.snapshot.create", self.fake.methods())


class JoinTests(unittest.TestCase):
    """overview.py shows the TrueNAS, its apps' containers and finding counts; security_audit.py lists the findings
    apart, next to a Synology NAS's."""

    def setUp(self):
        self.d = tempfile.mkdtemp()
        self.addCleanup(__import__("shutil").rmtree, self.d)
        from helpers import run
        run("init_repo.py", self.d, "--components", "ansible,discovery", cwd=self.d)
        rec, _ = audited(accept={"ssh-enabled"})
        rec.update(site="default", address="192.0.2.40", port=443, audited_at=rec["collected_at"])
        self.rec = rec
        self.managed = {"nas1": {"ansible_host": "192.0.2.40", "_groups_all": ["appliances", "truenas"]},
                        "nas2": {"ansible_host": "192.0.2.41", "_groups_all": ["appliances", "truenas"]}}

    def write(self):
        cfg = hmlib.load_config(self.d)
        with contextlib.redirect_stderr(io.StringIO()):
            t.store(cfg, {"nas1": self.rec})
        return cfg

    def test_overview(self):
        import overview
        cfg = hmlib.load_config(self.d)
        plain = overview.render(cfg, {"web": {"ansible_host": "192.0.2.5", "_groups_all": ["linux"]}}, "test")
        self.assertNotIn("truenas", plain.lower())             # nothing for a repo without a TrueNAS
        md = overview.render(cfg, self.managed, "test")
        self.assertIn("| discovery/truenas.json | – | truenas\\_api.py audit |", md)
        self.assertIn("| TrueNAS | nas2 | – | 192.0.2.41 | – | no data (truenas\\_api.py audit)", md)
        self.assertNotIn("synology", md.lower())
        cfg = self.write()
        md = overview.render(cfg, self.managed, "test")
        self.assertIn("| TrueNAS | nas1 | Supermicro X11SCL-F | 192.0.2.40 | 25.10.8 | TrueNAS 25.10.9 available, 1 app "
                      "update(s), pool tank not online, 24 audit finding(s), 1 accepted (2027-01-15) |", md)
        self.assertIn("| nas1 | default | gitea/gitea | gitea/gitea:1.22.1 | 30008-&gt;3000/tcp |", md)
        self.assertIn("TrueNAS audit findings: 4 high, 10 medium, 10 low, 1 accepted (`truenas_api.py audit`).", md)
        self.assertIn("TrueNAS audit: 4 high, 10 medium", md.split("## At a glance")[1].split("##")[0])
        self.assertIn("| discovery/truenas-containers.json | 2027-01-15", md)

    def test_unreachable_nas_in_overview_and_security_audit(self):   # GitHub issue #358
        import overview
        import security_audit as sa
        self.rec = naslib.stale_record(self.rec, {"site": "default"}, "192.0.2.40:443: timed out",
                                       "2027-01-20T09:00:00+00:00", {"ssh-enabled"})
        cfg = self.write()
        md = overview.render(cfg, self.managed, "test")
        self.assertIn("| nas1 | Supermicro X11SCL-F | 192.0.2.40 | 25.10.8 | not reachable since 2027-01-20; findings "
                      "as of 2027-01-15 (24 audit finding(s)): 192.0.2.40:443: timed out |", md)
        found, when, _ = sa.nas_found(Path(self.d), {"default"}, "truenas.json")
        self.assertEqual(when, "2027-01-15")
        k = [f["key"] for _, f in found]
        self.assertIn("boot-on-usb", k)
        text = sa.report(cfg, {}, None, {}, set(), None, sources={"truenas.json": when}, nas=found,
                         nas_labels={"nas1": "TrueNAS"})
        self.assertIn("- high: not inspected: 192.0.2.40:443: timed out (not reachable since 2027-01-20; findings as "
                      "of 2027-01-15) — nas1 · `not-inspected`", text)
        self.assertIn("- medium: the boot pool is on USB media (sdd)", text)
        self.rec = naslib.stale_record(None, {"site": "default"}, "timed out", "2027-01-20T09:00:00+00:00")
        md = overview.render(self.write(), self.managed, "test")   # never read: nothing from before
        self.assertIn("| 25.10.8 | not read: timed out (2027-01-20) |", md)

    def test_security_audit(self):
        import security_audit as sa
        import synology_api
        from test_synology import audited as syn_audited
        self.write()
        root = Path(self.d)
        srec, _ = syn_audited()
        srec.update(site="default", address="192.0.2.20", port=5001, audited_at=srec["collected_at"])
        cfg = hmlib.load_config(self.d)
        with contextlib.redirect_stderr(io.StringIO()):
            synology_api.store(cfg, {"syn1": srec})
        found, when, names = sa.nas_found(root, {"default"}, "truenas.json")
        self.assertEqual((when, names), ("2027-01-15", {"nas1"}))
        k = [f["key"] for _, f in found]
        self.assertIn("boot-on-usb", k)
        self.assertNotIn("ssh-enabled", k)                     # accepted by truenas_audit_accept
        sfound, swhen, _ = sa.nas_found(root, {"default"}, "synology.json")
        text = sa.report(cfg, {}, None, {}, set(), None, sources={"truenas.json": when, "synology.json": swhen},
                         nas=found + sfound, nas_labels={"nas1": "TrueNAS", "syn1": "Synology NAS"})
        self.assertIn("Synology NAS: 3 high, 8 medium, 12 low. TrueNAS: 4 high, 10 medium, 10 low.**", text)
        self.assertIn("## TrueNAS\n\nFrom `truenas_api.py audit` (discovery/truenas.json; its own accept list "
                      "`truenas_audit_accept`)", text)
        self.assertIn("## Synology NAS\n\nFrom `synology_api.py audit`", text)
        self.assertIn("- medium: the boot pool is on USB media (sdd)", text)
        self.assertIn("the TrueNAS audit (`truenas.json`, 2027-01-15)", text)
        tn = text.split("## TrueNAS")[1].split("\n## ")[0]
        self.assertNotIn("Telnet", tn)                         # the Synology findings stay in their section


if __name__ == "__main__":
    unittest.main()
