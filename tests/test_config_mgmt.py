"""Tests for configuration management (GitHub issue #249): the ownership rules (hm_ownership filter plugin),
config_plan.py (plan summary, compliance.json), and the compliance lines drift_report.py and OVERVIEW.md show."""
import base64
import json
import shutil
import sys
import tempfile
import unittest
import unittest.mock
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from helpers import SCRIPTS, run  # noqa: E402

sys.path.insert(0, str(SCRIPTS))
import cmlib  # noqa: E402
import config_plan as cp  # noqa: E402

R = cmlib.rules
NOW = "2026-12-04T06:00:00+00:00"


def task(name, path, hosts):
    return {"task": {"name": name, "path": path, "id": "x"}, "hosts": hosts}


def run_doc(tasks, stats):
    return {"plays": [{"play": {"name": "Configuration management"}, "tasks": tasks}], "stats": stats}


OWN = "/repo/ansible/roles/hm_ownership/tasks/main.yml:9"


def owners_result(owned, **other):
    o = {c: ("skill" if c in owned else other.get(c, "none")) for c in R.CLASSES}
    return {"changed": False, "ansible_facts": {"hm_ownership_resolved": {"owners": o, "owned": owned, "errors": []}}}


class OwnershipTests(unittest.TestCase):
    def test_resolution_order(self):
        table = {"version": 1, "default": {"all": "none"}, "sites": {"home": {"all": "skill", "firewall": "rudder"}},
                 "groups": {"linux": {"storage": "none"}, "web": {"firewall": "skill"}},
                 "hosts": {"h1": {"backup": "none"}}}
        r = R.resolve(table, "h1", ["linux", "site_home", "web"])
        self.assertEqual(r["errors"], [])
        self.assertEqual(r["owners"]["firewall"], "skill")     # group beats site
        self.assertEqual(r["owners"]["storage"], "none")
        self.assertEqual(r["owners"]["backup"], "none")        # host beats all
        self.assertEqual(r["owners"]["users"], "skill")
        self.assertEqual(r["owned"][:3], ["users", "packages", "services"])   # apply order
        self.assertNotIn("backup", r["owned"])
        # no site group: sites.default
        r = R.resolve({"sites": {"default": {"time": "skill"}}}, "h2", ["linux"])
        self.assertEqual(r["owned"], ["time"])

    def test_empty_table_owns_nothing(self):
        self.assertEqual(R.resolve({}, "h", [])["owned"], [])
        self.assertEqual(R.resolve(None, "h", [])["owned"], [])

    def test_errors(self):
        r = R.resolve({"groups": {"a": {"users": "skill"}, "b": {"users": "rudder"}}}, "h", ["a", "b"])
        self.assertTrue(any("disagree on users" in e for e in r["errors"]))
        self.assertEqual(R.resolve({"groups": {"a": {"users": "skill"}, "b": {"all": "skill"}}}, "h",
                                   ["a", "b"])["errors"], [])
        bad = R.validate({"default": {"userz": "skill", "time": "Rudder!"}, "extra": 1, "version": 2,
                          "enforce": ["time", "firewall", "nope"]})
        text = "; ".join(bad)
        for part in ("unknown class 'userz'", "owner 'Rudder!'", "unknown key 'extra'", "version 2",
                     "firewall is a risky class", "unknown class 'nope'"):
            self.assertIn(part, text)
        r = R.resolve({}, "h", ["site_a", "site_b"])
        self.assertTrue(any("several site groups" in e for e in r["errors"]))

    def test_forced_and_enforce(self):
        own = R.resolve({"default": {"all": "skill", "firewall": "rudder", "mac": "none"}}, "h", [])
        self.assertEqual(R.forced(own, ["all"]), [])
        self.assertEqual(R.forced(own, ["users", "firewall", "mac"]), ["firewall (rudder)", "mac (none)"])
        self.assertEqual(R.enforce_classes({"enforce": ["time", "firewall", "logging"]}), ["time", "logging"])

    def test_template_table_is_valid_and_inert(self):
        tmp = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, tmp)
        (tmp / "ansible").mkdir()
        shutil.copy(cmlib.TEMPLATE / "ansible" / "ownership.yml", tmp / "ansible" / "ownership.yml")
        t = cmlib.load_ownership(tmp)
        self.assertEqual(R.validate(t), [])
        self.assertEqual(R.resolve(t, "any", ["linux", "site_x"])["owned"], [])

    def test_playbook_applies_contract_classes_in_order(self):
        text = (cmlib.TEMPLATE / "ansible" / "playbooks" / "config.yml").read_text()
        roles = [line.split("hm_", 1)[1].strip() for line in text.splitlines() if line.strip().startswith("- role: hm_")]
        self.assertEqual(roles, list(R.CLASSES))
        for c in R.CLASSES:
            self.assertIn(f"when: \"'{c}' in hm_owned_classes\"\n      tags: [{c}]", text)
            self.assertTrue((cmlib.TEMPLATE / "ansible" / "roles" / f"hm_{c}" / "tasks" / "main.yml").is_file())


class AuditLinkTests(unittest.TestCase):
    def test_config_fix_names_a_contract_class_and_variable(self):
        import security_audit as sa
        self.assertEqual(sa.config_fix("sudo-nopasswd-deploy"), ("users", "hm_users_sudo_rules"))
        self.assertEqual(sa.config_fix("empty-password-bob")[0], "users")
        self.assertEqual(sa.config_fix("no-auto-updates"), ("autoupdates", "hm_autoupdates_enabled: true"))
        self.assertIsNone(sa.config_fix("pve-no-tfa-root-pam"))
        for _, c, var in sa.CONFIG_FIX:
            self.assertIn(c, R.CLASSES)
            self.assertTrue(var.startswith(f"hm_{c}_") or var.startswith("hm_"), var)

    def test_playbook_turns_accept_lists_into_hardening_exceptions(self):
        text = (cmlib.TEMPLATE / "ansible" / "playbooks" / "config.yml").read_text()
        self.assertIn("hm_hardening_exceptions: >-", text)
        self.assertIn("'^security_audit_accept_.+'", text)

    def test_playbook_adds_list_parts_to_their_list(self):
        # hm_<var>__<part> lists from several groups add up instead of the later group replacing the list
        text = (cmlib.TEMPLATE / "ansible" / "playbooks" / "config.yml").read_text()
        self.assertIn("'^hm_[a-z0-9_]+?__.+$'", text)
        self.assertIn("'^' ~ item ~ '__.+$'", text)
        pre, roles = text.split("  roles:", 1)
        self.assertIn("List parts added to their list", pre)


class PlanTests(unittest.TestCase):
    def doc(self):
        users = "/r/ansible/roles/hm_users/tasks/main.yml:3"
        fw = "/r/ansible/roles/hm_firewall/tasks/main.yml:3"
        tm = "/r/ansible/roles/hm_time/tasks/main.yml:3"
        state = "/r/ansible/playbooks/tasks/config-state.yml:5"
        return run_doc([
            task("Gathering Facts", "/r/ansible/playbooks/config.yml:10", {"h1": {"changed": False},
                                                                           "h2": {"changed": False}}),
            task("hm_ownership : Resolve which tool owns each class here", OWN,
                 {"h1": owners_result(["users", "time"], firewall="rudder"),
                  "h2": owners_result(["users", "time", "firewall", "backup"])}),
            task("hm_users : Users", users, {
                "h1": {"changed": True, "results": [{"changed": True, "item": {"name": "alice"}},
                                                     {"changed": False, "item": {"name": "bob"}}]},
                "h2": {"changed": False}}),
            task("hm_firewall : Rules", fw, {"h1": {"skipped": True, "changed": False},
                                              "h2": {"failed": True, "msg": "nft -c failed"}}),
            task("hm_time : chrony.conf", tm, {
                "h1": {"changed": False},
                "h2": {"changed": True, "diff": {"before_header": "/etc/chrony.conf", "after_header": "/etc/chrony.conf"}}}),
            task("Config state: packages", state, {
                "h1": {"changed": False, "ansible_facts": {"packages": {"curl": [{"version": "8.1", "release": "2"}],
                                                                          "vim": [{"version": "9.0"}]}}}}),
            task("Config state: services", state, {
                "h1": {"changed": False, "ansible_facts": {"services": {"ssh.service": {"state": "running",
                                                                                          "status": "enabled"}}}}}),
            task("Config state: backup marker", state, {
                "h2": {"changed": False, "content": base64.b64encode(b"1764800000\n").decode()}}),
        ], {"h1": {"unreachable": 0}, "h2": {"unreachable": 0}, "h3": {"unreachable": 1}})

    def test_load_run_skips_noise(self):
        text = "[WARNING]: something\n" + json.dumps(self.doc(), indent=4) + "\nper-host timing ...\n"
        self.assertIn("plays", cp.load_run(text))
        with self.assertRaises(ValueError):
            cp.load_run("no json here")

    def test_parse_and_plan(self):
        run_ = cp.parse_run(self.doc())
        self.assertTrue(run_["h3"]["unreachable"])
        self.assertEqual(run_["h1"]["classes"]["users"]["changed"], ["Users (alice)"])
        self.assertNotIn("firewall", run_["h1"]["classes"])      # skipped: not owned
        self.assertEqual(run_["h2"]["classes"]["time"]["changed"], ["chrony.conf (/etc/chrony.conf)"])
        self.assertEqual(run_["h2"]["classes"]["firewall"]["failed"], ["Rules: nft -c failed"])
        self.assertEqual(run_["h1"]["packages"], {"curl": "8.1-2", "vim": "9.0"})
        self.assertEqual(run_["h2"]["backup_epoch"], 1764800000)
        lines, counts = cp.plan_lines(run_, list(R.CLASSES))
        text = "\n".join(lines)
        self.assertIn("| h1 | users | Users (alice) | **risky**: sudo rules, key removal |", text)
        self.assertIn("| h2 | time | chrony.conf (/etc/chrony.conf) |  |", text)
        self.assertIn("- `h1`: firewall (rudder)", text)
        self.assertIn("- `h2` firewall: Rules: nft -c failed", text)
        self.assertIn("Unreachable: `h3`.", text)
        self.assertIn("-l h1", text)
        self.assertEqual(counts["risky"], {"users": ["h1"]})

    def test_compliance(self):
        run_ = cp.parse_run(self.doc())
        state = {"h1": {"at": "2026-12-03T06:00:00+00:00", "packages": {"curl": "8.0-1", "nano": "7"},
                        "services": {"ssh.service": "stopped/enabled"}}}
        old = {"hosts": {"h3": {"status": "compliant", "last_success": "2026-12-01T06:00:00+00:00",
                                "classes": {"users": {"owner": "skill", "status": "compliant"}}}}}
        doc, state2 = cp.update_compliance(old, run_, list(R.CLASSES), NOW, False, state, 48)
        h1, h2, h3 = doc["hosts"]["h1"], doc["hosts"]["h2"], doc["hosts"]["h3"]
        self.assertEqual(h1["status"], "drifted")
        self.assertEqual(h1["classes"]["users"]["status"], "drifted")
        self.assertEqual(h1["classes"]["time"]["status"], "compliant")
        self.assertEqual(h1["classes"]["firewall"], {"owner": "rudder"})
        self.assertEqual(h1["last_success"], NOW)
        sc = h1["state_changes"]
        self.assertEqual((sc["packages_added"], sc["packages_removed"], sc["packages_changed"]),
                         (["vim"], ["nano"], ["curl"]))
        self.assertEqual(sc["services_changed"], ["ssh.service: stopped/enabled → running/enabled"])
        self.assertEqual(h2["status"], "error")
        self.assertEqual(h2["classes"]["firewall"]["status"], "error")
        self.assertTrue(h2["backup"]["stale"])                  # 1764800000 is days before NOW
        self.assertEqual(h3["status"], "unreachable")
        self.assertEqual(h3["last_success"], "2026-12-01T06:00:00+00:00")
        self.assertEqual(h3["classes"]["users"]["status"], "unreachable")
        self.assertEqual(state2["h1"]["packages"]["vim"], "9.0")
        # a real (enforce) run: changes applied are compliant
        doc2, _ = cp.update_compliance({}, run_, ["users"], NOW, True, {}, 48)
        self.assertEqual(doc2["hosts"]["h1"]["classes"]["users"]["status"], "compliant")
        self.assertEqual(doc2["hosts"]["h1"]["classes"]["users"]["applied"], ["Users (alice)"])
        self.assertNotIn("time", doc2["hosts"]["h1"]["classes"])   # outside --tags

        s = cmlib.summary(doc)
        self.assertEqual(s["drifted"], {"h1": ["users"], "h2": ["time"]})
        self.assertEqual(s["errors"], {"h2": ["firewall"]})
        self.assertEqual(s["unreachable"], ["h3"])
        self.assertEqual(cmlib.glance(doc), "Configuration: 2 hosts drifted, 1 with errors, 1 unreachable, "
                                             "1 without a recent backup")
        lines = "\n".join(cmlib.report_lines(doc))
        self.assertIn("- `h1`: drifted — users drifted; outside Ansible since 2026-12-03T06:00:00+00:00: 1 packages "
                      "added, 1 packages removed, 1 packages changed, 1 services changed", lines)
        self.assertIn("last backup", lines)

    def test_parity_run_records_the_other_tools_classes(self):
        fw = "/r/ansible/roles/hm_firewall/tasks/main.yml:3"
        own = owners_result(["users"], firewall="rudder", mac="rudder")
        own["ansible_facts"]["hm_owned_classes"] = ["users", "firewall", "mac"]   # --parity: theirs checked too
        d = run_doc([task("hm_ownership : Resolve", OWN, {"h1": own}),
                     task("hm_firewall : Rules", fw, {"h1": {"changed": True}})], {"h1": {"unreachable": 0}})
        run_ = cp.parse_run(d)
        lines, counts = cp.plan_lines(run_, list(R.CLASSES))
        self.assertIn("| h1 | firewall | Rules | parity check only (owned by rudder) |", "\n".join(lines))
        self.assertEqual(counts["risky"], {})
        doc, _ = cp.update_compliance({}, run_, list(R.CLASSES), NOW, False, {}, 48)
        cl = doc["hosts"]["h1"]["classes"]
        self.assertEqual((cl["firewall"]["parity"], cl["mac"]["parity"]), ("drifted", "no data"))
        self.assertNotIn("status", cl["firewall"])
        self.assertEqual(doc["hosts"]["h1"]["status"], "compliant")   # the skill's own classes decide
        self.assertEqual(R.resolve({"default": {"all": "rudder", "users": "skill", "time": "none"}}, "h", [])["parity"],
                         [c for c in R.CLASSES if c != "time"])

    def test_scope(self):
        self.assertEqual(cp.parse_scope("time,users"), ["users", "time"])
        self.assertEqual(cp.parse_scope(None), list(R.CLASSES))
        with self.assertRaises(ValueError):
            cp.parse_scope("users,sshd")


class ScriptTests(unittest.TestCase):
    def setUp(self):
        self.d = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, self.d)
        self.repo = self.d / "repo"
        self.repo.mkdir()
        run("init_repo.py", str(self.repo), "--components", "proxmox,ansible,discovery", cwd=self.repo)

    def test_from_json_writes_compliance(self):
        doc = PlanTests().doc()
        (self.d / "run.json").write_text(json.dumps(doc))
        with unittest.mock.patch.dict("os.environ", {"HOME": str(self.d)}):
            r = run("config_plan.py", "--from-json", str(self.d / "run.json"), cwd=self.repo)
        self.assertEqual(r.returncode, 4, r.stderr)          # h3 unreachable
        self.assertIn("| h1 | users |", r.stdout)
        comp = json.loads((self.repo / "discovery" / "compliance.json").read_text())
        self.assertEqual(comp["hosts"]["h1"]["status"], "drifted")
        st = run("config_plan.py", "--status", cwd=self.repo)
        self.assertEqual(st.returncode, 0)
        self.assertIn("1 unreachable of 3 host(s)", st.stdout)

    def test_drift_report_and_overview_show_compliance(self):
        run_ = cp.parse_run(PlanTests().doc())
        doc, _ = cp.update_compliance({}, run_, list(R.CLASSES), NOW, False, {}, 48)
        (self.repo / "discovery" / "compliance.json").write_text(json.dumps(doc))
        r = run("drift_report.py", "--no-tofu", "--out", "-", cwd=self.repo)
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertIn("## Configuration (compliance)", r.stdout)
        self.assertIn("**Hosts not compliant (3)**", r.stdout)
        self.assertIn("- `h2`: error — time drifted, firewall error", r.stdout)
        o = run("overview.py", "--out", "-", "--no-ansible", cwd=self.repo)
        self.assertEqual(o.returncode, 0, o.stderr)
        self.assertIn("Configuration: 2 hosts drifted, 1 with errors, 1 unreachable", o.stdout)
        self.assertIn("discovery/compliance.json", o.stdout)
        self.assertIn("- h1: drifted — users drifted", o.stdout)

    def test_bad_ownership_refused(self):
        (self.repo / "ansible" / "ownership.yml").write_text("default: {all: skil l}\n")
        (self.d / "run.json").write_text(json.dumps(PlanTests().doc()))
        r = run("config_plan.py", "--from-json", str(self.d / "run.json"), "--no-write", cwd=self.repo)
        self.assertEqual(r.returncode, 3)
        self.assertIn("ownership.yml", r.stderr)


if __name__ == "__main__":
    unittest.main()
