"""Tests for the read-only Zabbix queries (zbx_query.py): get, groups, history, trends, events, alerts, auditlog
(GitHub issues #244, #247). Synthetic API answers only; nothing touches the network.

    python3 -m unittest tests.test_zabbix_query -v
"""
import contextlib
import io
import json
import sys
import unittest
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parent))
from helpers import SCRIPTS  # noqa: E402

sys.path.insert(0, str(SCRIPTS))
import hmlib  # noqa: E402
import zbxlib  # noqa: E402
import zbx_query as q  # noqa: E402
import zabbix_api  # noqa: E402

NOW = 1_800_000_000


class FakeClient(zbxlib.Client):
    """Answers come from {method: result or callable(params)}; a missing method answers "No permissions"."""

    def __init__(self, answers: dict, role: str = "ro"):
        super().__init__("https://zabbix.example.test", "token", role)
        self.answers = answers
        self.params = []

    def call(self, method, params=None):
        if self.role == "ro" and not zbxlib.is_read(method):
            raise zbxlib.ZabbixError(f"{method} is a write: the read-only token never calls it")
        self.calls.append(method)
        self.params.append((method, params))
        if method not in self.answers:
            raise zbxlib.ZabbixError("Application error.", -32500, f'No permissions to call "{method}".')
        a = self.answers[method]
        return a(params or {}) if callable(a) else a

    def sent(self, method):
        return [p for m, p in self.params if m == method]


CFG = {"zabbix": {"url": "https://zabbix.example.test"}}
HOSTS = [{"hostid": "10001", "host": "web1.example.lan", "name": "web1.example.lan"},
         {"hostid": "10002", "host": "db1.example.lan", "name": "Database"}]


def host_get(p):
    flt = p.get("filter") or {}
    if "host" in flt:
        return [h for h in HOSTS if h["host"] in flt["host"]]
    if "name" in flt:
        return [h for h in HOSTS if h["name"] in flt["name"]]
    s = (p.get("search") or {}).get("host", "")
    return [h for h in HOSTS if h["host"].startswith(s)]


ITEMS = {"system.cpu.util": {"itemid": "1", "name": "CPU utilization", "key_": "system.cpu.util", "value_type": "0",
                             "units": "%"},
         "system.uname": {"itemid": "2", "name": "System description", "key_": "system.uname", "value_type": "1",
                          "units": ""}}


def item_get(p):
    keys = (p.get("filter") or {}).get("key_")
    if keys:
        return [ITEMS[k] for k in keys if k in ITEMS]
    s = (p.get("search") or {}).get("key_", "")
    return [{"key_": k, "name": v["name"]} for k, v in ITEMS.items() if s.split(".")[0] in k]


def history_get(p):
    if p["history"] == 0:
        return [{"itemid": "1", "clock": str(NOW - 60), "ns": "0", "value": "12.5"},
                {"itemid": "1", "clock": str(NOW - 120), "ns": "0", "value": "7.5"}]
    return [{"itemid": "2", "clock": str(NOW - 60), "ns": "0", "value": "Linux web1\x1b[31m 6.8"}]


READS = {"apiinfo.version": "8.0.3", "host.get": host_get, "item.get": item_get, "history.get": history_get,
         "trend.get": [{"itemid": "1", "clock": str(NOW - 3600), "num": "60", "value_min": "1", "value_avg": "10",
                        "value_max": "50"},
                       {"itemid": "1", "clock": str(NOW - 7200), "num": "20", "value_min": "2", "value_avg": "30",
                        "value_max": "40"}]}


class MethodAndClientTests(unittest.TestCase):
    def test_only_get_methods(self):
        for m in ("host.get", "hostgroup.get", "usermacro.get", "apiinfo.version", "settings.get"):
            self.assertEqual(q.check_method(m), m)
        for m in ("host.update", "host.create", "configuration.import", "configuration.importcompare",
                  "configuration.export", "user.checkAuthentication", "user.login", "event.acknowledge",
                  "Host.get", "host.get.x", "host.get ", "host_get", "history.clear", "token.generate"):
            with self.assertRaises(q.QueryError, msg=m):
                q.check_method(m)

    def _open(self, env, role="ro", required=True):
        with mock.patch.object(zbxlib.Client, "version", lambda self: "8.0.3"):
            return q.open_client(CFG, role, env=env, required=required)

    def test_admin_token_still_gets_a_read_only_client(self):
        c = self._open({"ZABBIX_ADMIN_TOKEN": "adm"}, "admin")
        self.assertEqual((c.role, c.token), ("ro", "adm"))
        with self.assertRaises(zbxlib.ZabbixError) as e:
            c.call("host.create", {"host": "x"})
        self.assertIn("read-only", str(e.exception))
        self.assertEqual(c.calls, [])        # refused before anything was sent

    def test_ro_falls_back_to_rw_token_and_missing_tokens(self):
        c = self._open({"ZABBIX_RW_TOKEN": "rw"})
        self.assertEqual((c.role, c.token), ("ro", "rw"))
        self.assertIsNone(self._open({}, "admin", required=False))
        with self.assertRaises(hmlib.ConfigError) as e:
            self._open({}, "admin")
        self.assertIn("zabbix-admin", str(e.exception))
        with self.assertRaises(hmlib.ConfigError):        # the admin token never stands in for ro, nor rw for admin
            self._open({"ZABBIX_RW_TOKEN": "rw"}, "admin")

    def test_old_server_refused(self):
        with mock.patch.object(zbxlib.Client, "version", lambda self: "6.0.30"), self.assertRaises(hmlib.ConfigError):
            q.open_client(CFG, "ro", env={"ZABBIX_RO_TOKEN": "t"})


class GetTests(unittest.TestCase):
    def test_limit_and_cut(self):
        c = FakeClient({"host.get": lambda p: [{"hostid": str(i)} for i in range(p["limit"])]})
        res, total = q.run_get(c, "host.get", {"output": ["hostid"]}, 3)
        self.assertEqual(c.sent("host.get")[0]["limit"], 4)       # one more, to know there was more
        self.assertEqual((len(res), total), (3, 4))
        res, total = q.run_get(c, "host.get", {"limit": 2}, 3)    # the caller's own limit wins
        self.assertEqual((len(res), total), (2, None))
        c = FakeClient({"settings.get": {"url": "x"}, "apiinfo.version": "8.0.3"})
        q.run_get(c, "settings.get", {}, 3)
        self.assertNotIn("limit", c.sent("settings.get")[0])
        self.assertEqual(q.run_get(c, "apiinfo.version", {"x": 1}, 3), ("8.0.3", None))
        self.assertIsNone(c.sent("apiinfo.version")[0])
        with self.assertRaises(q.QueryError):
            q.run_get(c, "host.get", ["not", "an", "object"], 3)
        with self.assertRaises(q.QueryError):
            q.run_get(c, "host.delete", {}, 3)
        self.assertEqual(c.calls, ["settings.get", "apiinfo.version"])

    def test_secrets_masked(self):
        answer = [{"macro": "{$PW}", "type": "1", "value": "s3cret"},
                  {"macro": "{$VAULT}", "type": "2", "value": "kv/zabbix:pw"},
                  {"macro": "{$PLAIN}", "type": "0", "value": "visible"},
                  {"mediatypeid": "1", "passwd": "smtp-pw", "parameters": [{"name": "Token", "value": "bot-123"},
                                                                          {"name": "To", "value": "ops"}]},
                  {"details": {"community": "public", "authpassphrase": "x", "privpassphrase": "y"},
                   "headers": [{"name": "Authorization", "value": "Bearer abc"}]},
                  {"fields": [{"type": "1", "name": "key", "value": "kept"}], "note": "a\x1b[2Jb"}]
        res, _ = q.run_get(FakeClient({"usermacro.get": answer}), "usermacro.get", {}, 100)
        text = json.dumps(res)
        for secret in ("s3cret", "smtp-pw", "bot-123", "public", "Bearer abc"):
            self.assertNotIn(secret, text)
        for kept in ("kv/zabbix:pw", "visible", '"ops"', '"kept"'):
            self.assertIn(kept, text)
        self.assertEqual(res[5]["note"], "a[2Jb")      # control characters cleaned

    def test_capped_json(self):
        rows = [{"n": i, "pad": "x" * 100} for i in range(100)]
        text, note = q.capped_json(rows, max_bytes=2000)
        self.assertLessEqual(len(text.encode()), 2000)
        self.assertTrue(json.loads(text))
        self.assertIn("rows shown", note)
        text, note = q.capped_json({"host": "h", "rows": rows}, "rows", max_bytes=3000)
        self.assertTrue(json.loads(text)["truncated"])
        self.assertEqual(q.capped_json([1], max_bytes=2000), ("[\n  1\n]", ""))
        with self.assertRaises(q.QueryError):
            q.capped_json({"big": "x" * 5000}, max_bytes=2000)

    def test_cli_get_prints_json_and_refuses_writes(self):
        c = FakeClient({"hostgroup.get": [{"groupid": "1", "name": "Home"}]})
        roles = []

        def fake_open(cfg, role="ro", env=None, required=True):
            roles.append(role)
            return c
        with mock.patch.object(zabbix_api, "repo", lambda: (Path("/nonexistent"), CFG)), \
                mock.patch.object(q, "open_client", fake_open):
            out = io.StringIO()
            with contextlib.redirect_stdout(out):
                rc = zabbix_api.main(["get", "hostgroup.get", "--params", '{"output": ["name"]}', "--admin"])
            self.assertEqual(rc, 0)
            self.assertEqual(json.loads(out.getvalue()), [{"groupid": "1", "name": "Home"}])
            self.assertEqual(roles, ["admin"])
            err = io.StringIO()
            with contextlib.redirect_stderr(err):
                self.assertEqual(zabbix_api.main(["get", "host.update", "--params", '{"hostid": "1"}']), 2)
                self.assertEqual(zabbix_api.main(["get", "host.get", "--params", "{bad"]), 2)
            self.assertIn("not a read", err.getvalue())
            self.assertEqual(roles, ["admin"])            # no client was even opened for a write
            self.assertEqual(c.calls, ["hostgroup.get"])


class TimeTests(unittest.TestCase):
    def test_parse_time(self):
        self.assertEqual(q.parse_time("now", NOW), NOW)
        self.assertEqual(q.parse_time("24h", NOW), NOW - 86400)
        self.assertEqual(q.parse_time("30m", NOW), NOW - 1800)
        self.assertEqual(q.parse_time("2w", NOW), NOW - 14 * 86400)
        self.assertEqual(q.parse_time(str(NOW - 5), NOW), NOW - 5)
        import datetime
        self.assertEqual(q.parse_time("2026-12-03 14:00", NOW),
                         int(datetime.datetime(2026, 12, 3, 14, 0).timestamp()))
        self.assertEqual(q.parse_time("2026-12-03", NOW), int(datetime.datetime(2026, 12, 3).timestamp()))
        for bad in ("yesterday", "5", "24x", "2026-13-01"):
            with self.assertRaises(q.QueryError):
                q.parse_time(bad, NOW)


GROUPS = [{"groupid": "1", "name": "Home", "hosts": []},
          {"groupid": "2", "name": "Home/KVM", "hosts": [{"hostid": "10001", "host": "web1.example.lan", "status": "0"},
                                                          {"hostid": "10003", "host": "old.example.lan", "status": "1"}]},
          {"groupid": "3", "name": "Linux servers", "hosts": [{"hostid": "10002", "host": "db1.example.lan",
                                                               "status": "0"}]},
          {"groupid": "4", "name": "Homework", "hosts": []}]
ADMIN_ANSWERS = {
    "hostgroup.get": GROUPS,
    "usergroup.get": [{"usrgrpid": "7", "name": "Ops", "users_status": "0",
                       "hostgroup_rights": [{"id": "1", "permission": "3"}, {"id": "2", "permission": "2"}],
                       "tag_filters": [{"groupid": "2", "tag": "env", "value": "prod"}]},
                      {"usrgrpid": "8", "name": "Old", "users_status": "1",
                       "hostgroup_rights": [{"id": "2", "permission": "0"}], "tag_filters": []}],
    "action.get": [{"actionid": "1", "name": "Notify ops", "filter": {"conditions": [
        {"conditiontype": "0", "operator": "0", "value": "2"}, {"conditiontype": "4", "value": "3"}]},
        "operations": [{"operationtype": "1", "opcommand_grp": [{"groupid": "3"}]}],
        "recovery_operations": [], "update_operations": []},
        {"actionid": "2", "name": "Autoreg", "filter": {"conditions": []},
         "operations": [{"operationtype": "4", "opgroup": [{"groupid": "2"}]},
                        {"operationtype": "5", "opgroup": [{"groupid": "4"}]}]}],
    "maintenance.get": [{"maintenanceid": "1", "name": "Patch window", "hostgroups": [{"groupid": "2"}]}],
    "dashboard.get": [{"dashboardid": "1", "name": "Home overview", "pages": [{"widgets": [
        {"type": "problems", "name": "Problems", "fields": [{"type": "2", "name": "groupids.0", "value": "1"},
                                                             {"type": "1", "name": "tags.0.tag", "value": "2"}]}]}]}],
    "script.get": [{"scriptid": "1", "name": "Ping", "groupid": "0"}, {"scriptid": "2", "name": "Restart agent",
                                                                       "groupid": "2"}],
    "hostprototype.get": [{"hostid": "9", "host": "{#VM.NAME}", "discoveryRule": {"name": "VMs"},
                           "groupLinks": [{"groupid": "2"}]}],
}


class GroupsTests(unittest.TestCase):
    def test_tree_rights_and_references(self):
        admin = FakeClient(ADMIN_ANSWERS)
        ro = FakeClient({})
        d = q.collect_groups(ro, admin)
        self.assertEqual(ro.calls, [])                   # with the admin token everything is read through it
        by = {g["name"]: g for g in d["groups"]}
        self.assertEqual(list(by), ["Home", "Home/KVM", "Homework", "Linux servers"])
        self.assertEqual(by["Home"]["rights"], [{"user_group": "Ops", "permission": "read-write"}])
        self.assertEqual(by["Home/KVM"]["rights"], [{"user_group": "Ops", "permission": "read"},
                                                    {"user_group": "Old (disabled)", "permission": "deny"}])
        self.assertEqual(by["Home/KVM"]["tag_filters"], [{"user_group": "Ops", "tag": "env", "value": "prod"}])
        used = {(u["kind"], u["name"], u["how"]) for u in by["Home/KVM"]["used_by"]}
        self.assertEqual(used, {("action", "Notify ops", "condition"), ("action", "Autoreg", "adds hosts"),
                                ("maintenance", "Patch window", "covers the group"),
                                ("script", "Restart agent", "may run on the group's hosts"),
                                ("host prototype", "{#VM.NAME}", "discovered hosts land here (rule VMs)")})
        self.assertEqual({(u["kind"], u["how"]) for u in by["Home"]["used_by"]}, {("dashboard", "widget 'Problems'")})
        self.assertEqual(by["Linux servers"]["used_by"][0]["how"], "runs a remote command")
        self.assertEqual(by["Homework"]["used_by"][0]["how"], "removes hosts")
        self.assertEqual(by["Home/KVM"]["hosts"], [{"host": "old.example.lan", "enabled": False},
                                                   {"host": "web1.example.lan", "enabled": True}])
        self.assertEqual(d["not_read"], [])
        self.assertTrue(all(zbxlib.is_read(m) for m in admin.calls))
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            q.print_groups(d)
        self.assertIn("  Home/KVM  (2 hosts: old.example.lan (disabled), web1.example.lan)", out.getvalue())
        self.assertIn("rights: Ops read, Old (disabled) deny", out.getvalue())

    def test_prefix(self):
        d = q.collect_groups(FakeClient(ADMIN_ANSWERS), FakeClient(ADMIN_ANSWERS), "Home")
        self.assertEqual([g["name"] for g in d["groups"]], ["Home", "Home/KVM"])     # not Homework
        d = q.collect_groups(FakeClient(ADMIN_ANSWERS), None, "Home*")
        self.assertEqual([g["name"] for g in d["groups"]], ["Home", "Home/KVM", "Homework"])

    def test_read_only_token_degrades(self):
        ro = FakeClient({"hostgroup.get": GROUPS, "maintenance.get": ADMIN_ANSWERS["maintenance.get"],
                         "dashboard.get": [], "script.get": [], "hostprototype.get": []})
        d = q.collect_groups(ro, None)
        self.assertNotIn("usergroup.get", ro.calls)
        self.assertTrue(any(x.startswith("user-group rights") and "admin token" in x for x in d["not_read"]))
        self.assertTrue(any(x.startswith("actions:") for x in d["not_read"]))         # action.get denied
        kvm = next(g for g in d["groups"] if g["name"] == "Home/KVM")
        self.assertEqual(kvm["rights"], [])
        self.assertEqual(kvm["used_by"][0]["kind"], "maintenance")


class HistoryTests(unittest.TestCase):
    def test_history_numeric(self):
        c = FakeClient(READS)
        d = q.read_history(c, "web1", "system.cpu.util", NOW - 3600, NOW, 100)   # web1 → web1.example.lan
        self.assertEqual(d["host"], "web1.example.lan")
        self.assertEqual([r["value"] for r in d["rows"]], [7.5, 12.5])          # oldest first
        self.assertEqual(d["summary"], {"min": 7.5, "avg": 10.0, "max": 12.5, "count": 2})
        p = c.sent("history.get")[0]
        self.assertEqual((p["history"], p["itemids"], p["time_from"], p["sortorder"]), (0, ["1"], NOW - 3600, "DESC"))
        self.assertFalse(d["truncated"])
        self.assertEqual((q.fmt(1.7597999999999985), q.fmt(2.0), q.fmt(1234567.5), q.fmt(3)),
                         ("1.7598", "2", "1234567.5", "3"))

    def test_history_text_and_lookups(self):
        c = FakeClient(READS)
        d = q.read_history(c, "Database", "system.uname", 0, NOW, 1)       # by visible name
        self.assertEqual(d["rows"][0]["value"], "Linux web1[31m 6.8")
        self.assertEqual((d["summary"], d["truncated"], d["value_type"]), ({}, True, "character"))
        with self.assertRaises(q.QueryError) as e:
            q.read_history(c, "web1", "system.cpu.load", 0, NOW, 10)
        self.assertIn("similar keys: system.cpu.util", str(e.exception))
        with self.assertRaises(q.QueryError) as e:
            q.read_history(c, "nope", "system.cpu.util", 0, NOW, 10)
        self.assertIn("no Zabbix host", str(e.exception))

    def test_ambiguous_host(self):
        c = FakeClient({"host.get": lambda p: [] if "filter" in p else HOSTS})
        with self.assertRaises(q.QueryError) as e:
            q.resolve_host(c, "x")
        self.assertIn("ambiguous", str(e.exception))

    def test_trends(self):
        c = FakeClient(READS)
        d = q.read_trends(c, "web1.example.lan", "system.cpu.util", NOW - 86400, NOW, 1000)
        self.assertEqual([r["clock"] for r in d["rows"]], [NOW - 7200, NOW - 3600])
        self.assertEqual(d["summary"], {"min": 1, "max": 50, "hours": 2, "avg": 15.0})   # weighted by num
        with self.assertRaises(q.QueryError) as e:
            q.read_trends(c, "web1", "system.uname", 0, NOW, 10)
        self.assertIn("numeric", str(e.exception))
        self.assertEqual(len(c.sent("trend.get")), 1)

    def test_cli_history_json(self):
        c = FakeClient(READS)
        with mock.patch.object(zabbix_api, "repo", lambda: (Path("/nonexistent"), CFG)), \
                mock.patch.object(q, "open_client", lambda cfg, role="ro", env=None, required=True: c):
            out = io.StringIO()
            with contextlib.redirect_stdout(out):
                self.assertEqual(zabbix_api.main(["history", "web1", "system.cpu.util", "--from", "2h", "--json"]), 0)
            self.assertEqual(json.loads(out.getvalue())["summary"]["count"], 2)
            out = io.StringIO()
            with contextlib.redirect_stdout(out):
                self.assertEqual(zabbix_api.main(["trends", "web1", "system.cpu.util"]), 0)
            self.assertIn("2 hours: min 1, avg 15, max 50 %", out.getvalue())


class EventAlertAuditTests(unittest.TestCase):
    def test_events(self):
        c = FakeClient({"host.get": host_get, "event.get": [
            {"eventid": "5", "clock": str(NOW), "name": "High CPU", "severity": "4", "acknowledged": "1",
             "r_eventid": "0", "suppressed": "0", "hosts": [{"host": "web1.example.lan"}]},
            {"eventid": "4", "clock": str(NOW - 10), "name": "Low disk", "severity": "1", "acknowledged": "0",
             "r_eventid": "6", "suppressed": "0", "hosts": [{"host": "web1.example.lan"}]}]})
        rows = q.read_events(c, NOW - 3600, "web1", "warning", 50)
        p = c.sent("event.get")[0]
        self.assertEqual((p["hostids"], p["severities"], p["value"], p["limit"]), (["10001"], [2, 3, 4, 5], 1, 50))
        self.assertEqual([(r["name"], r["severity"], r["resolved"], r["acknowledged"]) for r in rows],
                         [("High CPU", "high", False, True)])           # below the floor dropped client-side too
        with self.assertRaises(q.QueryError):
            q.read_events(c, NOW, None, "critical")

    def test_alerts(self):
        c = FakeClient({"alert.get": [
            {"clock": str(NOW), "alerttype": "0", "status": "2", "error": "SMTP timeout", "retries": "3",
             "subject": "Problem: High CPU", "sendto": "ops@example.com", "mediatypes": [{"name": "Email"}],
             "users": [{"username": "ops"}]},
            {"clock": str(NOW), "alerttype": "1", "status": "1", "subject": "", "mediatypes": [], "users": []}]})
        rows = q.read_alerts(c, NOW - 60)
        self.assertEqual([(r["type"], r["status"]) for r in rows], [("message", "failed"), ("remote command", "executed")])
        self.assertEqual((rows[0]["media"], rows[0]["user"], rows[0]["error"]), ("Email", "ops", "SMTP timeout"))
        self.assertNotIn("hostids", c.sent("alert.get")[0])

    def test_auditlog(self):
        c = FakeClient({"auditlog.get": [
            {"clock": str(NOW), "username": "Admin", "ip": "192.0.2.10", "action": "1", "resourcetype": "4",
             "resourceid": "10001", "resourcename": "web1.example.lan", "recordsetid": "x",
             "details": json.dumps({"host.tls_psk": ["update", "******", "******"],
                                    "host.macros[1].value": ["update", "a", "b"], "password": "pw"})},
            {"clock": str(NOW), "username": "ops", "action": "9", "resourcetype": "0", "details": ""}]})
        rows = q.read_auditlog(c, NOW - 60, user="Admin", action="update", resource="host group", limit=5)
        p = c.sent("auditlog.get")[0]
        self.assertEqual(p["filter"], {"username": "Admin", "action": "1", "resourcetype": "14"})
        self.assertEqual((rows[0]["action"], rows[0]["resource"], rows[1]["action"]), ("update", "host", "failed login"))
        self.assertEqual(rows[0]["details"]["password"], q.MASK)
        self.assertEqual(q.read_auditlog(c, 0, action="7")[0]["user"], "Admin")
        with self.assertRaises(q.QueryError):
            q.read_auditlog(c, 0, action="explode")

    def test_auditlog_needs_admin(self):
        ro = FakeClient({})

        def fake_open(cfg, role="ro", env=None, required=True):
            return None if role == "admin" else ro
        err = io.StringIO()
        with mock.patch.object(zabbix_api, "repo", lambda: (Path("/nonexistent"), CFG)), \
                mock.patch.object(q, "open_client", fake_open), contextlib.redirect_stderr(err):
            self.assertEqual(zabbix_api.main(["auditlog", "--since", "7d"]), 2)
        self.assertIn("Super admin", err.getvalue())


if __name__ == "__main__":
    unittest.main()
