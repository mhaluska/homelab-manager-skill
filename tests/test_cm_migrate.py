"""Tests for cm_migrate.py (GitHub issue #249): Rudder's API answers (synthetic, in the documented shapes) mapped to
setting classes and hm_* data, the parity check against compliance.json and the handover steps."""
import json
import os
import shutil
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from helpers import SCRIPTS, run  # noqa: E402

sys.path.insert(0, str(SCRIPTS))
import cm_migrate as cm  # noqa: E402


def params(*sections):
    return {"name": "sections", "sections": [{"section": {"name": n, "vars": [{"var": {"name": k, "value": v}}
                                                                              for k, v in vs]}} for n, vs in sections]}


API = {
    "rules": {"rules": [
        {"id": "r1", "displayName": "Base", "enabled": True, "directives": ["d-pkg", "d-ntp", "d-motd"],
         "targets": [{"include": {"or": ["special:all"]}, "exclude": {"or": ["policyServer:root", "group:g-db"]}}]},
        {"id": "r2", "displayName": "Admins", "enabled": True, "directives": ["d-users", "d-keys", "d-sudo"],
         "targets": ["group:g-web"]},
        {"id": "r3", "displayName": "Off", "enabled": False, "directives": ["d-pkg"], "targets": ["special:all"]},
        {"id": "sys", "displayName": "System", "system": True, "directives": [], "targets": []}]},
    "directives": {"directives": [
        {"id": "d-pkg", "displayName": "Tools", "techniqueName": "packageManagement", "techniqueVersion": "2.0",
         "enabled": True, "parameters": params(("Package", [("PACKAGE_LIST", "vim, curl"), ("PACKAGE_STATE", "present")]))},
        {"id": "d-ntp", "displayName": "Time", "techniqueName": "ntpConfiguration", "enabled": True,
         "parameters": params(("Servers", [("NTP_SERVER", "0.pool.ntp.org"), ("NTP_SERVER", "1.pool.ntp.org")]),
                              ("Zone", [("NTP_TIMEZONE", "Europe/Prague")]))},
        {"id": "d-motd", "displayName": "MOTD", "techniqueName": "motdConfiguration", "enabled": True,
         "parameters": params(("Motd", [("MOTD", "Hello")]))},
        {"id": "d-users", "displayName": "Admins", "techniqueName": "userManagement", "enabled": True,
         "parameters": params(("User", [("USERGROUP_USER_LOGIN", "alice"), ("USERGROUP_USER_NAME", "Alice"),
                                        ("USERGROUP_USER_SHELL", "/bin/bash"), ("USERGROUP_USER_ACTION", "add")]))},
        {"id": "d-keys", "displayName": "Keys", "techniqueName": "sshKeyDistribution", "enabled": True,
         "parameters": params(("Key", [("SSH_KEY_DISTRIBUTION_NAME", "alice"),
                                       ("SSH_KEY_DISTRIBUTION_KEY", "ssh-ed25519 AAAAexample alice"),
                                       ("SSH_KEY_DISTRIBUTION_FLUSH", "true")]))},
        {"id": "d-sudo", "displayName": "Ops sudo", "techniqueName": "sudoParameters", "enabled": True,
         "parameters": params(("Sudo", [("SUDO_NAME", "ops"), ("SUDO_TYPE", "group"), ("SUDO_NOPASSWD", "true"),
                                        ("SUDO_ALL", "true")]))},
        {"id": "dsys", "displayName": "inventory", "techniqueName": "inventory", "system": True}]},
    "groups": {"groups": [{"id": "g-web", "displayName": "Web", "nodeIds": ["n1"]},
                          {"id": "g-db", "displayName": "DB", "nodeIds": ["n2"]}]},
    "nodes?include=minimal,os,ipAddresses": {"nodes": [
        {"id": "root", "hostname": "rudder.example.com", "ipAddresses": ["192.0.2.2"]},
        {"id": "n1", "hostname": "web1.example.com", "ipAddresses": ["192.0.2.11"], "os": {"fullName": "Debian 12"}},
        {"id": "n2", "hostname": "db1", "ipAddresses": ["192.0.2.12"]},
        {"id": "n3", "hostname": "old1", "ipAddresses": ["192.0.2.13"]}]},
    "compliance/nodes?level=2": {"nodes": [
        {"id": "n1", "name": "web1", "compliance": 97.5, "policyMode": "enforce", "rules": [
            {"id": "r1", "directives": [{"id": "d-pkg", "compliance": 100}, {"id": "d-ntp", "compliance": 90}]},
            {"id": "r2", "directives": [{"id": "d-users", "compliance": 100}, {"id": "d-keys", "compliance": 100},
                                        {"id": "d-sudo", "compliance": 100}]}]},
        {"id": "n2", "name": "db1", "compliance": 100, "rules": [{"id": "r1", "directives": {"id": "d-pkg",
                                                                                              "compliance": 100}}]}]},
}
MANAGED = {"web1": {"ansible_host": "192.0.2.11"}, "db1": {"ansible_host": "192.0.2.12"},
           "web2": {"ansible_host": "192.0.2.21"}}


def doc():
    return {"collected_at": "2026-12-04T06:00:00+00:00", "server": "https://rudder.example.com/rudder/api/latest",
            **cm.read_rudder(lambda path: API[path])}


class RudderMapTests(unittest.TestCase):
    def test_read_compacts_and_skips_system_items(self):
        d = doc()
        self.assertEqual([r["id"] for r in d["rules"]], ["r1", "r2", "r3"])
        self.assertNotIn("dsys", [x["id"] for x in d["directives"]])
        ntp = next(x for x in d["directives"] if x["id"] == "d-ntp")
        self.assertEqual(ntp["params"]["NTP_SERVER"], ["0.pool.ntp.org", "1.pool.ntp.org"])
        self.assertEqual(d["compliance"]["n1"]["directives"]["d-ntp"], 90)
        self.assertEqual(d["compliance"]["n2"]["directives"], {"d-pkg": 100})   # one directive as an object
        self.assertEqual(cm.base_url("https://rudder.example.com/"), "https://rudder.example.com/rudder/api/latest")

    def test_read_uses_rudders_routes(self):
        """A fake that routes like Rudder 8.x (GitHub issue #267): `nodes/<id>` is one node, so a path Rudder
        reads as an unknown node ID fails with HTTP 500 instead of a fixture answering it."""
        node_ids = {n["id"] for n in API["nodes?include=minimal,os,ipAddresses"]["nodes"]}
        asked = []

        def rudder(path):
            asked.append(path)
            route = path.split("?", 1)[0]
            if path in API:
                return API[path]
            if route.startswith("nodes/") and route.split("/")[1] not in node_ids:
                raise cm.RudderError(f"GET {path}: HTTP 500")
            raise cm.RudderError(f"GET {path}: HTTP 404")
        d = cm.read_rudder(rudder)
        self.assertIn("compliance/nodes?level=2", asked)
        self.assertEqual(sorted(d["compliance"]), ["n1", "n2"])
        with self.assertRaisesRegex(cm.RudderError, "HTTP 500"):
            rudder("nodes/compliance?level=2")

    def test_rule_targets(self):
        groups = {"g-web": {"n1"}, "g-db": {"n2"}}
        nodes = {"root", "n1", "n2", "n3"}
        self.assertEqual(cm.rule_nodes(API["rules"]["rules"][0], groups, nodes), {"n1", "n3"})
        self.assertEqual(cm.rule_nodes(API["rules"]["rules"][1], groups, nodes), {"n1"})
        self.assertEqual(cm.rule_nodes({"targets": ["special:all_exceptPolicyServers"]}, groups, nodes),
                         {"n1", "n2", "n3"})

    def test_directive_mapping(self):
        d = {x["id"]: x for x in doc()["directives"]}
        self.assertEqual(cm.map_directive(d["d-pkg"])[:2], ("packages", {"hm_packages_present": ["vim", "curl"]}))
        self.assertEqual(cm.map_directive(d["d-ntp"])[1], {"hm_time_servers": ["0.pool.ntp.org", "1.pool.ntp.org"],
                                                           "hm_time_timezone": "Europe/Prague"})
        cls, data, left = cm.map_directive(d["d-users"])
        self.assertEqual((cls, data["hm_users_users"][0]["name"], data["hm_users_users"][0]["shell"]),
                         ("users", "alice", "/bin/bash"))
        self.assertEqual(cm.map_directive(d["d-keys"])[1]["hm_users_users"][0]["exclusive_keys"], True)
        self.assertEqual(cm.map_directive(d["d-sudo"])[1]["hm_users_sudo_rules"][0]["content"],
                         "%ops ALL=(ALL) NOPASSWD: ALL")
        cls, data, left = cm.map_directive(d["d-motd"])
        self.assertEqual((cls, data, left), ("files", {}, ["the whole directive", "MOTD"]))
        self.assertEqual(cm.technique_class("sshConfiguration"), "hardening")
        self.assertIsNone(cm.technique_class("someCustomThing"))

    def test_plan_and_drafts(self):
        plan = cm.host_plan(doc(), MANAGED)
        self.assertEqual(plan["_unmatched"], ["old1"])
        self.assertNotIn("db1", plan)                                    # excluded by group:g-db
        web = plan["web1"]
        self.assertEqual(sorted(web["classes"]), ["files", "packages", "time", "users"])
        self.assertEqual(web["data"]["hm_users_users"][0]["name"], "alice")
        alice = web["data"]["hm_users_users"]
        self.assertEqual(len(alice), 1)                                 # the user and its keys, one entry
        self.assertEqual((alice[0]["shell"], alice[0]["authorized_keys"], alice[0]["exclusive_keys"]),
                         ("/bin/bash", ["ssh-ed25519 AAAAexample alice"], True))
        files = cm.drafts(plan, "https://rudder.example.com", "2026-12-04")
        self.assertIn("host_vars/web1.yml", files)
        self.assertIn('hm_packages_present: ["vim", "curl"]', files["host_vars/web1.yml"])
        self.assertIn('  "web1": {users: rudder, packages: rudder, time: rudder, files: rudder}',
                      files["ownership-excerpt.yml"])
        self.assertIn("MOTD (technique `motdConfiguration`, class files): the whole directive, MOTD", files["unmapped.md"])
        self.assertIn("old1", files["unmapped.md"])

    def test_common_values_go_to_group_vars(self):
        two = dict(MANAGED, db1={"ansible_host": "192.0.2.99"})
        d = doc()
        d["nodes"].append({"id": "n4", "hostname": "web2", "ips": []})
        d["groups"][0]["nodes"].append("n4")
        files = cm.drafts(cm.host_plan(d, two), "s", "w")
        self.assertIn('hm_time_timezone: "Europe/Prague"', files["group_vars/linux.yml"])
        self.assertNotIn("hm_time_timezone", files.get("host_vars/web1.yml", ""))

    def test_parity_and_handover(self):
        plan = cm.host_plan(doc(), MANAGED)
        comp = {"hosts": {"web1": {"classes": {
            "packages": {"owner": "rudder", "parity": "compliant"},
            "time": {"owner": "rudder", "parity": "compliant"},
            "users": {"owner": "rudder", "parity": "drifted"}}}}}
        lines, bad = cm.parity(doc(), plan, comp)
        text = "\n".join(lines)
        self.assertIn("- `web1` packages: Rudder 100 %, skill compliant — ready", text)
        self.assertIn("- `web1` time: Rudder 90 %, skill compliant — Rudder itself is not compliant", text)
        self.assertIn("- `web1` users: Rudder 100 %, skill drifted — mismatch", text)
        self.assertIn("- `web1` files: Rudder ?, skill ? — not checked yet", text)
        self.assertEqual(bad, 2)
        steps = "\n".join(cm.handover(["web1"], ["packages"], plan))
        self.assertIn("set packages: skill for web1", steps)
        self.assertIn("directives (Tools)", steps)
        self.assertIn("rudder-agent state=absent", steps)


class ScriptTests(unittest.TestCase):
    def setUp(self):
        self.d = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, self.d)
        self.repo = self.d / "repo"
        self.repo.mkdir()
        run("init_repo.py", str(self.repo), "--components", "ansible,discovery", cwd=self.repo)

    def test_read_needs_url_and_token(self):
        env = {k: v for k, v in os.environ.items() if k != cm.TOKEN_ENV}
        import subprocess
        r = subprocess.run([sys.executable, str(SCRIPTS / "cm_migrate.py"), "rudder", "read"], cwd=self.repo,
                           capture_output=True, text=True, env=env)
        self.assertEqual(r.returncode, 3)
        self.assertIn("config_management.rudder.url", r.stderr)

    def test_map_writes_drafts_outside_the_inventory(self):
        if not shutil.which("ansible-inventory"):
            self.skipTest("ansible-inventory not installed")
        hosts = self.repo / "ansible" / "inventory" / "managed" / "hosts.yml"
        hosts.write_text(hosts.read_text().replace("        debian: {}",
                                                   "        debian:\n          hosts:\n"
                                                   "            web1: {ansible_host: 192.0.2.11}"))
        (self.repo / "discovery" / "rudder.json").write_text(json.dumps(doc()))
        r = run("cm_migrate.py", "rudder", "map", cwd=self.repo)
        self.assertEqual(r.returncode, 0, r.stderr)
        out = self.repo / "ansible" / "migration" / "rudder"
        self.assertTrue((out / "host_vars" / "web1.yml").is_file())
        self.assertFalse((self.repo / "ansible" / "inventory" / "managed" / "host_vars").exists())
        p = run("cm_migrate.py", "rudder", "parity", cwd=self.repo)
        self.assertEqual(p.returncode, 0, p.stderr)     # nothing checked yet: no mismatch
        self.assertIn("not checked yet", p.stdout)


if __name__ == "__main__":
    unittest.main()
