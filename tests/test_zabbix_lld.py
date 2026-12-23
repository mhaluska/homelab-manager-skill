"""Zabbix: when a changed macro takes effect in LLD rules, and execute-now (GitHub issue #363).

    python3 -m unittest tests.test_zabbix_lld -v
"""
import argparse
import contextlib
import copy
import io
import sys
import unittest
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parent))
from test_zabbix import CFG, INV, FakeZabbix, base_data  # noqa: E402
import hmlib  # noqa: E402
import zabbix_api  # noqa: E402
import zbx_lld  # noqa: E402
import zbx_sync  # noqa: E402
import zbxlib  # noqa: E402

BEAT = [{"type": "20", "params": "6h"}]


def rule(itemid, hostid, key, type_="0", delay="1h", master="0", steps=(), macro="{$FS.NOT_MATCHES}", status="0"):
    return {"itemid": itemid, "hostid": hostid, "name": key, "key_": key, "type": type_, "delay": delay,
            "status": status, "state": "0", "error": "", "master_itemid": master, "preprocessing": list(steps),
            "filter": {"conditions": [{"macro": "{#FSNAME}", "operator": "9", "value": macro}]}, "overrides": []}


def item(itemid, hostid, key, **kw):
    r = rule(itemid, hostid, key, **kw)
    del r["filter"], r["overrides"]
    return {**r, "lastclock": "100", "lastns": "0", "lastvalue": "1", "units": "", "flags": "0"}


def found(itemid, key, ruleid, status="0", lost="0"):
    return {"itemid": itemid, "hostid": "10001", "key_": key, "status": status, "flags": "4",
            "discoveryRule": {"itemid": ruleid}, "itemDiscovery": {"status": lost, "ts_delete": lost}}


class LldZabbix(FakeZabbix):
    """FakeZabbix that filters items and rules as the server does; on_task(data) is what a run changes."""
    on_task = None

    def call(self, method, params=None):
        rows = super().call(method, params)
        if method in ("item.get", "discoveryrule.get"):
            for k, want in ((params or {}).get("filter") or {}).items():
                want = want if isinstance(want, list) else [want]
                rows = [r for r in rows if str(r.get(k)) in want]
            for k, f in (("hostids", "hostid"), ("itemids", "itemid")):
                if (params or {}).get(k):
                    rows = [r for r in rows if r.get(f) in params[k]]
            for k, v in ((params or {}).get("search") or {}).items():
                rows = [r for r in rows if v in r.get(k, "")]
        elif method == "task.create" and self.on_task:
            self.on_task(self.data)
        return rows


class TimingTests(unittest.TestCase):
    def test_times(self):
        for v, want in (("6h", 21600), ("90", 90), ("1w", 604800), ("0", None), ("{$X}", None), ("1h;wd1-5", None),
                        ("", None), (None, None)):
            self.assertEqual(zbx_lld.seconds(v), want, v)
        self.assertEqual([zbx_lld.span(s) for s in (25200, 5400, 86400, 5)], ["7h", "1h 30m", "1d", "5s"])

    def test_bound_adds_interval_and_every_heartbeat_of_the_chain(self):
        r = rule("1", "10001", "fs.dep", "18", "0", "2", BEAT)
        m = item("2", "10001", "fs.get", delay="5m", steps=[{"type": "20", "params": "1h"}])
        t = zbx_lld.timing(zbx_lld.chain(r, {"2": m}))
        self.assertEqual((t["every"], t["beats"], t["bound"]), ("5m", ["6h", "1h"], 7 * 3600 + 300))
        self.assertIn("at the latest in 7h 5m", zbx_lld.timing_text(t))
        t = zbx_lld.timing([rule("1", "10001", "fs", delay="{$I}", steps=BEAT)])
        self.assertIsNone(t["bound"])
        self.assertNotIn("at the latest", zbx_lld.timing_text(t))
        t = zbx_lld.timing([rule("1", "10001", "fs", steps=[{"type": "19", "params": ""}])])
        self.assertIn("only once the discovered list changes", zbx_lld.timing_text(t))

    def test_uses_matches_the_whole_macro_name_and_contexts(self):
        r = rule("1", "10001", "fs", macro='{$FS.NOT_MATCHES:"x"}')
        self.assertTrue(zbx_lld.uses(r, "{$FS.NOT_MATCHES}"))
        self.assertFalse(zbx_lld.uses(r, "{$FS.NOT}"))
        r["filter"], r["overrides"] = {}, [{"filter": {"conditions": [{"value": "{$FS.NOT_MATCHES}"}]}}]
        self.assertTrue(zbx_lld.uses(r, "{$FS.NOT_MATCHES}"))


class MacroNoteTests(unittest.TestCase):
    def notes(self, conf, data):
        c = LldZabbix(data)
        st = zbx_sync.read_state(c, None)
        plan = zbx_sync.build_plan(CFG, conf, st, INV, admin=False)
        self.assertEqual(plan.errors, [])
        return zbx_lld.macro_notes(c, plan, st), c

    def data(self, **kw):
        d = base_data()
        d["discoveryrule"] = [rule("1", "10001", "vfs.fs.get[short]", **kw), rule("2", "10002", "vfs.fs.get[short]", **kw),
                              rule("3", "10001", "net.if", macro="{$IF}")]
        return d

    def test_host_macro_names_rule_and_bound(self):
        conf = {"hosts": {"web1": {"macros": {"{$FS.NOT_MATCHES}": "^/x"}}}}
        got, _ = self.notes(conf, self.data(steps=BEAT))
        self.assertEqual(len(got), 1)
        self.assertIn("LLD rule vfs.fs.get[short] on web1.home.arpa: takes effect at the latest in 7h", got[0])
        self.assertIn("can't shorten", got[0])
        got, _ = self.notes(conf, self.data())
        self.assertIn("at the latest in 1h", got[0])
        self.assertIn("applies it sooner", got[0])

    def test_no_note_for_unused_macros_new_hosts_or_a_new_description(self):
        for conf in ({"hosts": {"web1": {"macros": {"{$CPU}": "5"}}}},
                     {"hosts": {"new1": {"groups": ["Home/KVM"], "macros": {"{$FS.NOT_MATCHES}": "x"}}}}):
            self.assertEqual(self.notes(conf, self.data())[0], [])
        d = self.data()
        d["host"][0]["macros"] = [{"hostmacroid": "7", "macro": "{$FS.NOT_MATCHES}", "value": "x", "type": "0",
                                   "description": ""}]
        conf = {"hosts": {"web1": {"macros": {"{$FS.NOT_MATCHES}": {"value": "x", "description": "new"}}}}}
        self.assertEqual(self.notes(conf, d)[0], [])
        self.assertEqual(len(self.notes({"hosts": {"web1": {"macros": {}}}}, d)[0]), 1)      # deleting it counts

    def test_wrapper_macro_reaches_linked_hosts_without_their_own(self):
        conf = {"wrappers": {"Home Linux": {"group": "Templates/Home/OS", "macros": {"{$FS.NOT_MATCHES}": "^/x"}}}}
        got, _ = self.notes(conf, self.data())
        self.assertIn("on 2 hosts", got[0])
        d = self.data()
        d["host"][0]["macros"] = [{"hostmacroid": "7", "macro": "{$FS.NOT_MATCHES}", "value": "y", "type": "0"}]
        got, _ = self.notes(conf, d)
        self.assertIn("on db1.home.arpa", got[0])

    def test_unreadable_rules_never_break_the_plan(self):
        c = LldZabbix(self.data())
        st = zbx_sync.read_state(c, None)
        plan = zbx_sync.build_plan(CFG, {"hosts": {"web1": {"macros": {"{$A}": "1"}}}}, st, INV, admin=False)
        with mock.patch.object(c, "call", side_effect=zbxlib.ZabbixError("denied")):
            self.assertIn("LLD rules not read (denied)", zbx_lld.macro_notes(c, plan, st)[0])


class ExecuteNowTests(unittest.TestCase):
    def run_now(self, data, key, host="web1", on_task=None, wait=40):
        c = LldZabbix(data, role="rw")
        c.on_task = on_task
        clock = [1000.0]
        out, err = io.StringIO(), io.StringIO()
        with mock.patch.object(zbxlib, "connect", lambda cfg, role="ro", env=None: c), \
                mock.patch.object(zabbix_api, "inventory", lambda root, cfg: INV), \
                mock.patch.object(zbx_lld.time, "time", lambda: clock[0]), \
                mock.patch.object(zbx_lld.time, "sleep", lambda s: clock.__setitem__(0, clock[0] + s)), \
                contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            try:
                rc = zbx_lld.cmd_execute_now(argparse.Namespace(host=host, key=key, wait=wait), CFG)
            except hmlib.ConfigError as e:
                rc = str(e)
        return rc, c.writes, out.getvalue(), err.getvalue()

    def data(self, items=(), rules=()):
        return {**base_data(), "item": copy.deepcopy(list(items)), "discoveryrule": copy.deepcopy(list(rules))}

    def test_rule_reports_what_changed(self):
        d = self.data([found("5", "fs[/x]", "1"), found("6", "fs[/]", "1")], [rule("1", "10001", "fs")])

        def ran(data):
            data["item"][0].update(status="1", itemDiscovery={"status": "1", "ts_delete": "99"})
        rc, writes, out, _ = self.run_now(d, "fs", on_task=ran)
        self.assertEqual(rc, 0)
        self.assertEqual(writes, [("task.create", [{"type": 6, "request": {"itemid": "1"}}])])
        self.assertIn("1 discovered item(s) changed", out)
        self.assertIn("fs[/x]: discovered → no longer discovered, disabled", out)
        self.assertNotIn("Note:", out)

    def test_no_change_is_said_and_the_run_repeated_once(self):
        d = self.data([found("5", "fs[/x]", "1")], [rule("1", "10001", "fs", steps=BEAT)])
        rc, writes, out, _ = self.run_now(d, "fs")
        self.assertEqual(rc, 0)
        self.assertEqual(len(writes), 2)                     # again after the configuration cache was reloaded
        self.assertLess(out.index("Note: preprocessing discards an unchanged list"), out.index("Requested"))
        self.assertIn("at the latest in 7h", out)
        self.assertIn("No change seen", out)

    def test_dependent_runs_its_top_master_and_item_shows_its_value(self):
        d = self.data([item("1", "10001", "dep", type_="18", delay="0", master="2"),
                       item("2", "10001", "mid", type_="18", delay="0", master="3"), item("3", "10001", "top")])
        rc, writes, out, _ = self.run_now(d, "dep", on_task=lambda x: x["item"][0].update(lastclock="200", lastvalue="42"))
        self.assertEqual(rc, 0)
        self.assertEqual([w[1][0]["request"]["itemid"] for w in writes], ["3"])
        self.assertIn("dep depends on top", out)
        self.assertIn("New value: 42", out)

    def test_refused_before_anything_is_sent(self):
        d = self.data([item("1", "10001", "active", type_="7"), item("2", "10001", "off", status="1"),
                       item("3", "10001", "dep.active", type_="18", master="1"),
                       item("4", "10001", "orphan", type_="18", master="99"), item("5", "10003", "x")])
        for key, host, text in (("active", "web1", "active agent"), ("dep.active", "web1", "active agent"),
                                ("off", "web1", "disabled"), ("orphan", "web1", "can't be read"),
                                ("activ", "web1", "similar keys: active"), ("x", "web1.other.example", "not a managed")):
            rc, writes, _, _ = self.run_now(d, key, host)
            self.assertIn(text, str(rc), key)
            self.assertEqual(writes, [], key)

    def test_unsupported_item_fails(self):
        d = self.data([item("1", "10001", "bad")])
        rc, _, _, err = self.run_now(d, "bad", on_task=lambda x: x["item"][0].update(state="1", error="no such key"))
        self.assertEqual(rc, 1)
        self.assertIn("no such key", err)


if __name__ == "__main__":
    unittest.main()
