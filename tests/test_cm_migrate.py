"""Tests for cm_migrate.py (GitHub issue #249): Rudder's API answers (synthetic, in the documented shapes) mapped to
setting classes and hm_* data, the parity check against compliance.json and the handover steps."""
import copy
import json
import os
import re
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
    # Rudder's shape (GitHub issue #297): node -> rules -> directives; level 2 stops at the rules
    "compliance/nodes?level=2": {"nodes": [
        {"id": "n1", "name": "web1", "compliance": 97.5, "policyMode": "enforce",
         "rules": [{"id": "r1", "compliance": 95}, {"id": "r2", "compliance": 100}]},
        {"id": "n2", "name": "db1", "compliance": 100, "rules": [{"id": "r1", "compliance": 100}]}]},
    "compliance/nodes?level=3": {"nodes": [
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
        self.assertIn("compliance/nodes?level=3", asked)
        self.assertEqual(sorted(d["compliance"]), ["n1", "n2"])
        with self.assertRaisesRegex(cm.RudderError, "HTTP 500"):
            rudder("nodes/compliance?level=3")

    def test_read_a_directive_in_two_rules_keeps_the_lowest(self):
        api = dict(API)
        api["compliance/nodes?level=3"] = {"nodes": [{"id": "n1", "compliance": 90, "rules": [
            {"id": "r1", "directives": [{"id": "d-pkg", "compliance": 80}]},
            {"id": "r2", "directives": [{"id": "d-pkg", "compliance": 100}]}]}]}
        self.assertEqual(cm.read_rudder(lambda p: api[p])["compliance"]["n1"]["directives"], {"d-pkg": 80})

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
        cls, data, left, _ = cm.map_directive(d["d-users"])
        self.assertEqual((cls, data["hm_users_users"][0]["name"], data["hm_users_users"][0]["shell"]),
                         ("users", "alice", "/bin/bash"))
        self.assertEqual(cm.map_directive(d["d-keys"])[1]["hm_users_users"][0]["exclusive_keys"], True)
        self.assertEqual(cm.map_directive(d["d-sudo"])[1]["hm_users_sudo_rules"][0]["content"],
                         "%ops ALL=(ALL) NOPASSWD: ALL")
        cls, data, left, extra = cm.map_directive(d["d-motd"])
        self.assertEqual((cls, data, left), ("files", {"hm_files": [{"path": "/etc/motd", "template": "motd.j2"}]},
                                             []))
        self.assertEqual(extra["templates"], {"motd.j2": "Hello\n"})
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
        self.assertIn('hm_packages_present__tools: ["vim", "curl"]', files["host_vars/web1.yml"])   # one part per directive
        self.assertIn("hm_users_users: ", files["host_vars/web1.yml"])                            # merged by name, no parts
        self.assertIn('  "web1": {users: rudder, packages: rudder, time: rudder, files: rudder}',
                      files["ownership-excerpt.yml"])
        self.assertEqual(files["templates/motd.j2"].splitlines()[1], "Hello")
        # Ansible finds hm_files templates next to config.yml (GitHub issue #296)
        self.assertIn("Goes to ansible/playbooks/templates/", files["templates/motd.j2"].splitlines()[0])
        self.assertIn("old1", files["unmapped.md"])

    def test_common_values_go_to_group_vars(self):
        two = {"web1": {"ansible_host": "192.0.2.11", "_groups_all": ["linux", "web"]},
               "web2": {"ansible_host": "192.0.2.21", "_groups_all": ["linux", "web"]},
               "db1": {"ansible_host": "192.0.2.99", "_groups_all": ["linux"]}}
        d = doc()
        d["nodes"].append({"id": "n4", "hostname": "web2", "ips": []})
        d["groups"][0]["nodes"].append("n4")
        files = cm.drafts(cm.host_plan(d, two), "s", "w", two)
        self.assertIn('hm_time_timezone: "Europe/Prague"', files["group_vars/web.yml"])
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
        self.assertIn("(directives Tools)", steps)
        self.assertIn("also for users, time, files, which stay with Rudder", steps)
        self.assertIn("rudder decommission --host web1", steps)
        self.assertIn("rudder exclude --host web1", steps)

    def test_parity_falls_back_to_the_node(self):
        """No per-directive data (a rudder.json read at level 2, GitHub issue #297): a node at 100 % counts for
        its directives, with a note; a node below 100 % is not ready."""
        d = doc()
        for c in d["compliance"].values():
            c["directives"] = {}
        plan = cm.host_plan(d, MANAGED)
        comp = {"hosts": {"web1": {"classes": {"packages": {"owner": "rudder", "parity": "compliant"}}}}}
        d["compliance"]["n1"]["compliance"] = 100
        lines, bad = cm.parity(d, plan, comp, ["web1"])
        text = "\n".join(lines)
        self.assertIn("run `rudder read` again", lines[0])
        self.assertIn("- `web1` packages: Rudder 100 % (node; per-directive data not available), skill compliant "
                      "— ready", text)
        self.assertEqual(bad, 0)
        d["compliance"]["n1"]["compliance"] = 90
        lines, bad = cm.parity(d, plan, comp, ["web1"])
        self.assertIn("- `web1` packages: Rudder ? (node 90 %, per-directive data missing), skill compliant — not "
                      "ready", "\n".join(lines))
        self.assertEqual(bad, 4)      # every class of the host
        lines, _ = cm.parity(doc(), plan, comp, ["web1"])
        self.assertNotIn("rudder read` again", "\n".join(lines))


def directive(name, technique, **params):
    """A directive as `rudder read` stores it: {VAR: [values]}."""
    return {"id": name, "name": name, "technique": technique, "enabled": True,
            "params": {k: v if isinstance(v, list) else [v] for k, v in params.items()}}


def file_directive(name, rows):
    cols = {}
    for r in rows:
        r = {"GENERIC_FILE_CONTENT_ENFORCE": "true", "GENERIC_FILE_CONTENT_SECTION_MANAGEMENT": "false",
             "GENERIC_FILE_CONTENT_MODIFICATION_BOOLEAN": "false", "GENERIC_FILE_CONTENT_DELETION_BOOLEAN": "false",
             "GENERIC_FILE_CONTENT_OWNER": "root", "GENERIC_FILE_CONTENT_GROUP": "root",
             "GENERIC_FILE_CONTENT_PERM": "644", "GENERIC_FILE_CONTENT_POST_HOOK_RUN": "false",
             "GENERIC_FILE_CONTENT_POST_HOOK_COMMAND": "", "GENERIC_FILE_CONTENT_ZONE_HEADER": "### Beginning", **r}
        for k, v in r.items():
            cols.setdefault(k, []).append(v)
    return {"id": name, "name": name, "technique": "checkGenericFileContent", "enabled": True, "params": cols}


class TechniqueTests(unittest.TestCase):
    """The built-in techniques a real Rudder 8.3 setup uses (GitHub issue #292)."""

    def test_ssh_configuration(self):
        d = directive("050-ssh", "sshConfiguration", OPENSSH_SERVER_PASSWORDAUTHENTICATION="no",
                      OPENSSH_SERVER_PERMITEMPTYPASSWORDS="no", OPENSSH_SERVER_X11FORWARDING="no",
                      OPENSSH_SERVER_CHALLENGERESPONSEAUTHENTICATION="no",
                      OPENSSH_SERVER_PERMITROOTLOGIN="without-password", OPENSSH_SERVER_ADDRESSFAMILY="inet",
                      OPENSSH_SERVER_LOGINGRACETIME="60", OPENSSH_SERVER_MAXAUTHTRIES="3",
                      OPENSSH_SERVER_MAXSESSIONS="10", OPENSSH_SERVER_SYSLOGFACILITY="AUTH",
                      OPENSSH_SERVER_PRINTMOTD="dontchange", OPENSSH_SERVER_PROTOCOL="2",
                      OPENSSH_SERVER_PORTS="22", OPENSSH_SERVER_PORTSEDIT="true", OPENSSH_SERVER_ADDRESSES="0.0.0.0",
                      OPENSSH_SERVER_ADDRESSESEDIT="false", OPENSSH_SERVER_CONFFILE="/etc/ssh/sshd_config")
        cls, data, left, extra = cm.map_directive(d)
        self.assertEqual(data, {"hm_hardening_fix": ["ssh-empty-passwords", "ssh-password-auth", "ssh-x11-forwarding"],
                                "hm_users_root_ssh": "prohibit-password",
                                "hm_hardening_sshd_settings": {"AddressFamily": "inet", "LoginGraceTime": "60",
                                                               "MaxAuthTries": "3"}})
        self.assertEqual((cls, left), ("hardening", []))
        notes = "\n".join(extra["notes"])
        # Rudder writes OpenSSH's default; EL sets AUTHPRIV on purpose: the distribution's value applies
        self.assertIn("the distribution sets on purpose, not carried over (its value applies): SyslogFacility AUTH",
                      notes)
        self.assertNotIn("SyslogFacility", str(data))
        self.assertIn("OpenSSH's defaults, not carried over: MaxSessions 10", notes)
        self.assertIn("hm_hardening_sshd_include: true", notes)       # hosts without the Include (#298)
        other = cm.map_directive(directive("p", "sshConfiguration", OPENSSH_SERVER_PORTS=["22", "2222"],
                                           OPENSSH_SERVER_PORTSEDIT="true", OPENSSH_SERVER_PERMITROOTLOGIN="yes"))
        self.assertTrue(any("2222" in x for x in other[2]))
        self.assertTrue(any("hm_users_root_ssh takes" in x for x in other[2]))

    def test_services_localtime_and_variables(self):
        d = directive("999-base-services", "servicesManagement", SERVICE_MANAGED_NAME="sshd",
                      PROCESS_MANAGED_NAME="/usr/sbin/sshd", PROCESS_MANAGED_RUNNING="true",
                      PROCESS_MANAGED_BOOTSTART="true", PROCESS_MANAGED_CHECK_RANGE="false",
                      PROCESS_MANAGED_MIN_INSTANCES="", PROCESS_MANAGED_MAX_INSTANCES="",
                      PROCESS_MANAGED_KILLING_METHOD="graceful")
        self.assertEqual(cm.map_directive(d)[1:3], ({"hm_services": [{"name": "sshd", "state": "started",
                                                                       "enabled": True}]}, []))
        tz = directive("005-localtime", "fileManagement", FILE_AND_FOLDER_MANAGEMENT_PATH="/etc/localtime",
                       FILE_AND_FOLDER_MANAGEMENT_ACTION="symlink", FILE_AND_FOLDER_MANAGEMENT_PERM="000",
                       FILE_AND_FOLDER_MANAGEMENT_SYMLINK_SOURCE="/usr/share/zoneinfo/Europe/Prague")
        self.assertEqual(cm.map_directive(tz)[:3], ("time", {"hm_time_timezone": "Europe/Prague"}, []))
        var = directive("005-vars", "genericCommandVariableDefinition", GENERIC_COMMAND_VARIABLE_NAME="osname")
        self.assertEqual(cm.map_directive(var)[3]["dropped"], "defines variables for other directives (e.g. the MOTD) only")

    def test_rudder_itself_is_not_carried_over(self):
        own = directive("055-rudder-packages", "packageManagement", PACKAGE_LIST="rudder-agent",
                        PACKAGE_VERSION="latest", PACKAGE_POST_HOOK_COMMAND="rudder agent update -f")
        self.assertIn("Rudder's own package", cm.map_directive(own)[3]["dropped"])
        mixed = directive("002-base", "packageManagement", PACKAGE_LIST=["vim", "rudder-agent"],
                          PACKAGE_VERSION=["any", "any"], PACKAGE_MANAGER=["default", "default"],
                          PACKAGE_ARCHITECTURE=["default", "default"], PACKAGE_POST_HOOK_COMMAND=["", ""])
        cls, data, left, extra = cm.map_directive(mixed)
        self.assertEqual((data, left), ({"hm_packages_present": ["vim"]}, []))
        repo = file_directive("050-rudder-repo", [{"GENERIC_FILE_CONTENT_PATH": "/etc/yum.repos.d/rudder.repo",
                                                   "GENERIC_FILE_CONTENT_PAYLOAD": "[Rudder]"}])
        self.assertIn("Rudder's own file", cm.map_directive(repo)[3]["dropped"])

    def test_file_content_by_path(self):
        cert = "-----BEGIN CERTIFICATE-----\r\nMIIB\r\n-----END CERTIFICATE-----"
        d = file_directive("110-ca", [
            {"GENERIC_FILE_CONTENT_PATH": "/etc/pki/ca-trust/source/anchors/home-ca.pem",
             "GENERIC_FILE_CONTENT_PAYLOAD": cert, "GENERIC_FILE_CONTENT_POST_HOOK_RUN": "true",
             "GENERIC_FILE_CONTENT_POST_HOOK_COMMAND": "update-ca-trust"},
            {"GENERIC_FILE_CONTENT_PATH": "/usr/local/share/ca-certificates/other.crt",
             "GENERIC_FILE_CONTENT_PAYLOAD": cert}])
        cls, data, left, extra = cm.map_directive(d)
        self.assertEqual([c["name"] for c in data["hm_certificates_ca_trust"]], ["home-ca", "other"])
        self.assertEqual(data["hm_certificates_ca_trust"][0]["content"],
                         "-----BEGIN CERTIFICATE-----\nMIIB\n-----END CERTIFICATE-----\n")
        self.assertEqual((cls, left), ("certificates", []))
        self.assertEqual(len(extra["notes"]), 1)            # only the .pem changes its name
        loc = file_directive("020-locale", [{"GENERIC_FILE_CONTENT_PATH": "/etc/locale.conf",
                                             "GENERIC_FILE_CONTENT_PAYLOAD": "LANG=en_US.utf8"}])
        self.assertEqual(cm.map_directive(loc)[:2], ("locale", {"hm_locale_lang": "en_US.utf8"}))
        sysconfig = file_directive("020-sshd", [{"GENERIC_FILE_CONTENT_PATH": "/etc/sysconfig/sshd",
                                                 "GENERIC_FILE_CONTENT_PAYLOAD": "SSH_USE_STRONG_RNG=0\r\nCRYPTO_POLICY="}])
        cls, data, left, extra = cm.map_directive(sysconfig)
        self.assertEqual((data, extra["dropins"][0]["override"]), ({}, None))
        self.assertIn("opts sshd out of the system-wide crypto policy", extra["notes"][0])
        vim = file_directive("500-vimrc", [{"GENERIC_FILE_CONTENT_PATH": "/etc/vimrc",
                                            "GENERIC_FILE_CONTENT_PAYLOAD": "set background=dark"}])
        cls, data, left, extra = cm.map_directive(vim)
        self.assertEqual((cls, data, left), ("files", {}, []))
        self.assertEqual(extra["dropins"], [{"path": "/etc/vimrc", "override": "/etc/vimrc.local",
                                             "content": "set background=dark\n", "hook": "", "directive": "500-vimrc"}])
        plain = file_directive("005-path", [{"GENERIC_FILE_CONTENT_PATH": "/etc/profile.d/path.sh",
                                             "GENERIC_FILE_CONTENT_PAYLOAD": "export PATH=$PATH:/usr/local/sbin",
                                             "GENERIC_FILE_CONTENT_PERM": "640",
                                             "GENERIC_FILE_CONTENT_POST_HOOK_RUN": "true",
                                             "GENERIC_FILE_CONTENT_POST_HOOK_COMMAND": "systemctl restart x"}])
        cls, data, left, extra = cm.map_directive(plain)
        self.assertEqual(data, {"hm_files": [{"path": "/etc/profile.d/path.sh", "mode": "0640",
                                              "content": "export PATH=$PATH:/usr/local/sbin\n"}]})
        self.assertIn("systemctl restart x", extra["notes"][0])
        part = file_directive("x", [{"GENERIC_FILE_CONTENT_PATH": "/etc/x.conf", "GENERIC_FILE_CONTENT_PAYLOAD": "a",
                                     "GENERIC_FILE_CONTENT_SECTION_MANAGEMENT": "true"}])
        self.assertIn("/etc/x.conf (only part of the file", "\n".join(cm.map_directive(part)[2]))

    def test_motd_becomes_a_template(self):
        text, notes = cm.motd_template("#### This system is managed by Rudder ####\r\n\r\n Rudder IP: ${sys.policy_hub}"
                                       "\r\n\r\n Host: ${sys.host}\r\n OS: ${generic_cmd_var_def.osname}"
                                       " ${generic_cmd_var_def.osrelease}\r\n X: ${node.properties[x]}")
        self.assertEqual(text, "#### This system is managed by Ansible ####\n\n Host: {{ ansible_facts.hostname }}\n"
                               " OS: {{ ansible_facts.distribution }} {{ ansible_facts.distribution_version }}\n"
                               " X: {# rudder ${node.properties[x]} #}\n")
        self.assertTrue(any("policy_hub" in n for n in notes))
        self.assertTrue(any("node.properties[x]} has no Ansible equivalent" in n for n in notes))


def grouped_doc():
    """Two OS families, a backup rule across both, rules matching inventory groups and one that doesn't."""
    nodes = [{"id": f"n{i}", "hostname": h, "ips": []} for i, h in enumerate(["el1", "el2", "deb1", "deb2", "deb3"])]
    pkg = lambda name, names: directive(name, "packageManagement", PACKAGE_LIST=names)  # noqa: E731
    return {"nodes": nodes, "groups": [{"id": "g-el", "nodes": ["n0", "n1"]},
                                       {"id": "g-deb", "nodes": ["n2", "n3", "n4"]},
                                       {"id": "g-bak", "nodes": ["n1", "n2", "n3"]}],
            "directives": [pkg("002-el-base", ["vim-enhanced", "sudo"]), pkg("002-deb-base", ["needrestart"]),
                           pkg("055-borg", ["borgbackup"]),
                           directive("tz", "ntpConfiguration", NTP_TIMEZONE="Europe/Prague"),
                           directive("tz-utc", "ntpConfiguration", NTP_TIMEZONE="UTC")],
            "rules": [{"name": "010-el-base", "enabled": True, "directives": ["002-el-base"], "targets": ["group:g-el"]},
                      {"name": "010-deb-base", "enabled": True, "directives": ["002-deb-base"],
                       "targets": ["group:g-deb"]},
                      {"name": "020-backup-policy", "enabled": True, "directives": ["055-borg"],
                       "targets": ["group:g-bak"]},
                      {"name": "all", "enabled": True, "directives": ["tz"], "targets": ["group:g-el", "group:g-deb"]}]}


GROUPED = {"el1": {"_groups_all": ["linux", "rocky"]}, "el2": {"_groups_all": ["linux", "rocky"]},
           "deb1": {"_groups_all": ["linux", "debian"]}, "deb2": {"_groups_all": ["linux", "debian"]},
           "deb3": {"_groups_all": ["linux", "debian"]}, "other": {"_groups_all": ["linux", "debian"]},
           "fw": {"_groups_all": ["appliances"]}}


class PlacementTests(unittest.TestCase):
    def test_parts_land_in_their_groups(self):
        plan = cm.host_plan(grouped_doc(), GROUPED)
        place = cm.placement(plan, GROUPED)
        gv = place["group_vars"]
        self.assertEqual(gv["rocky"], {"hm_packages_present__el_base": ["vim-enhanced", "sudo"]})
        self.assertEqual(gv["debian"], {"hm_packages_present__deb_base": ["needrestart"]})
        self.assertEqual(gv["linux"], {"hm_time_timezone": "Europe/Prague"})
        # no inventory group has exactly el2, deb1, deb2: a new group named after the rule with that directive
        self.assertEqual(place["new_groups"], {"backup_policy": ["deb1", "deb2", "el2"]})
        self.assertEqual(gv["backup_policy"], {"hm_packages_present__borg": ["borgbackup"]})
        self.assertEqual(place["extra_hosts"], {"debian": ["other"], "linux": ["other"]})
        self.assertEqual(place["host_vars"], {})
        files = cm.drafts(plan, "s", "w", GROUPED)
        self.assertIn("not managed by Rudder: other", files["group_vars/debian.yml"])
        self.assertIn("    backup_policy:\n      hosts:\n        deb1:", files["inventory-groups.yml"])

    def test_values_that_would_meet_on_a_host_go_to_host_vars(self):
        d = grouped_doc()
        d["rules"].append({"name": "utc", "enabled": True, "directives": ["tz-utc"], "targets": ["group:g-deb"]})
        d["rules"][3]["targets"] = ["group:g-el"]       # el: Prague, deb: UTC (both scalars, no parts)
        place = cm.placement(cm.host_plan(d, GROUPED), GROUPED)
        self.assertEqual(place["group_vars"]["debian"]["hm_time_timezone"], "UTC")
        self.assertEqual(place["group_vars"]["rocky"]["hm_time_timezone"], "Europe/Prague")
        # a host outside Rudder in both groups would get both values, in no defined order: the smaller set of
        # Rudder hosts keeps its value in host_vars instead
        managed = dict(GROUPED, other={"_groups_all": ["linux", "rocky", "debian"]})
        place = cm.placement(cm.host_plan(d, managed), managed)
        self.assertEqual(place["group_vars"]["debian"]["hm_time_timezone"], "UTC")
        self.assertNotIn("hm_time_timezone", place["group_vars"]["rocky"])
        self.assertEqual(place["host_vars"]["el1"]["hm_time_timezone"], "Europe/Prague")


class DropinTests(unittest.TestCase):
    STOCK = ('" stock comment\nif has("syntax")\n  syntax on\nendif\nset showcmd\n'
             'silent! while 0\n  set nocompatible\nsilent! endwhile\n'
             'if filereadable("/etc/vimrc.local")\n  source /etc/vimrc.local\nendif\n')
    RUDDER = ('" stock comment\nif has("syntax")\n  syntax on\nendif\n" mine\nset background=dark\n'
              'if &term=="xterm"\n  set t_Co=8\nendif\nau BufReadPost * if line("\'\\"") > 1 | exe "x" | endif\n'
              'autocmd BufReadPost *\n  \\ if 1 |\n  \\ endif\n')

    def test_units_keep_blocks_whole(self):
        u = cm.units(self.STOCK)
        self.assertIn(['silent! while 0', '  set nocompatible', 'silent! endwhile'], u)
        self.assertIn(['autocmd BufReadPost *', '  \\ if 1 |', '  \\ endif'], cm.units(self.RUDDER))
        self.assertIn(["if [ -x /x ]; then", "  run", "fi"], cm.units("if [ -x /x ]; then\n  run\nfi\n"))

    def test_override_holds_what_rudder_adds(self):
        body, missing = cm.override_draft(self.STOCK, self.RUDDER)
        self.assertEqual(body, '" mine\nset background=dark\nif &term=="xterm"\n  set t_Co=8\nendif\n'
                               'au BufReadPost * if line("\'\\"") > 1 | exe "x" | endif\n'
                               'autocmd BufReadPost *\n  \\ if 1 |\n  \\ endif\n')
        self.assertEqual(missing, ["set showcmd", "silent! while 0", 'if filereadable("/etc/vimrc.local")'])
        self.assertEqual(cm.override_draft(self.STOCK, self.STOCK), ("", []))

    def test_dropin_drafts_read_one_host_per_os(self):
        vim = {"path": "/etc/vimrc", "override": "/etc/vimrc.local", "content": self.RUDDER, "hook": "",
               "directive": "500-vimrc"}
        ssh = {"path": "/etc/sysconfig/sshd", "override": None, "content": "SSH_USE_STRONG_RNG=0\n", "hook": "",
               "directive": "020-sshd"}
        plan = {"a": {"dropins": [vim, ssh]}, "b": {"dropins": [vim]}, "c": {"dropins": [vim]}, "_dropped": {}}
        asked = []

        def fetch(h, hv, path):
            asked.append((h, path))
            if h == "a" and path == "/etc/vimrc":
                return None, "ssh failed"
            return (self.STOCK if path == "/etc/vimrc" else "# stock\n"), ""
        files, report = cm.dropin_drafts(plan, {}, {"a": "Rocky 9", "b": "Rocky 9", "c": "Debian 13"}, fetch=fetch)
        self.assertEqual(sorted(asked), [("a", "/etc/sysconfig/sshd"), ("a", "/etc/vimrc"), ("b", "/etc/vimrc"),
                                         ("c", "/etc/vimrc")])
        rocky = files["dropins/etc-vimrc--rocky-9.yml"]
        self.assertIn("Stock file read on b.", rocky)
        self.assertIn('hm_files__etc_vimrc: [{"path": "/etc/vimrc.local", "content": "\\" mine', rocky)
        self.assertIn("3 statement(s) of the stock file are not in Rudder's file", rocky)
        sshd = files["dropins/etc-sysconfig-sshd--rocky-9.yml"]
        self.assertIn("the stock file is the target, nothing of Rudder's copy is kept", sshd)
        self.assertIn("#   SSH_USE_STRONG_RNG=0", sshd)
        self.assertNotIn("hm_files", sshd)
        self.assertEqual(len(report), 3)

    def test_handover_restores_the_stock_file(self):
        plan = {"web1": {"classes": {"files": ["500-vimrc"]}, "dropins": [
            {"path": "/etc/vimrc", "override": "/etc/vimrc.local", "content": "x", "hook": "", "directive": "v"}]}}
        steps = "\n".join(cm.handover(["web1"], ["files"], plan))
        self.assertIn("3a. Full files back to the distribution's version", steps)
        self.assertIn("(/etc/vimrc → /etc/vimrc.local)", steps)
        self.assertIn("--force-confmiss", steps)
        self.assertNotIn("3a.", "\n".join(cm.handover(["web1"], ["packages"], plan)))
        self.assertIn("p='/etc/a b'", cm.restore_command("/etc/a b"))

    def test_handover_of_a_mixed_batch_goes_per_class_set(self):  # GitHub issue #311
        el = {"classes": {"users": ["u"], "packages": ["p"], "locale": ["l"], "files": ["f"]},
              "dropins": [{"path": "/etc/vimrc", "override": "/etc/vimrc.local", "content": "x", "hook": "",
                           "directive": "v"}]}
        deb = {"classes": {"users": ["u"], "packages": ["p2"], "files": ["f2"]}, "dropins": []}
        plan = {"el1": el, "el2": el, "deb1": deb, "other": {"classes": {"time": ["t"]}}}
        steps = "\n".join(cm.handover(["el1", "deb1", "el2"], [], plan))
        self.assertIn("- el1, el2: users, packages, locale, files", steps)
        self.assertIn("- deb1: users, packages, files", steps)
        self.assertIn("`config_plan.py -l el1,el2 --tags users,packages,locale,files`", steps)
        self.assertIn("`config_plan.py -l deb1 --tags users,packages,files`", steps)
        self.assertIn("`ansible-playbook playbooks/config.yml -l deb1 --tags users,packages,files`", steps)
        self.assertNotIn("deb1 --tags users,packages,locale", steps)
        self.assertIn("`ansible el1,el2 -b -m ansible.builtin.shell", steps)       # vimrc only where Rudder had it
        self.assertIn("set users: skill, packages: skill, locale: skill, files: skill for el1, el2; users: skill",
                      steps)
        steps = "\n".join(cm.handover(["el1", "other"], ["locale"], plan))       # asked classes a host lacks
        self.assertIn("- other: none of these classes from Rudder (left out)", steps)
        self.assertIn("`config_plan.py -l el1 --tags locale`", steps)
        one = "\n".join(cm.handover(["el1", "el2"], [], plan))                    # one class set: as before
        self.assertNotIn("once per group", one)
        self.assertIn("`config_plan.py -l el1,el2 --tags users,packages,locale,files`", one)


class SourcePathTests(unittest.TestCase):
    """hm_files sources live next to config.yml (GitHub issue #296): ansible/playbooks/templates/ and
    ansible/playbooks/files/; ansible/templates/ and ansible/files/ are never searched."""

    def test_no_wrong_source_directories(self):
        skill = SCRIPTS.parent
        role = skill / "assets" / "repo-template" / "ansible" / "roles" / "hm_files"
        files = [*sorted((skill / "references").glob("*.md")), *sorted(p for p in role.rglob("*") if p.is_file()),
                 SCRIPTS / "cm_migrate.py"]
        for f in files:
            text = f.read_text(errors="replace")
            for wrong in ("ansible/templates/", "ansible/files/"):
                self.assertNotIn(wrong, text, f"{f.relative_to(skill)} names {wrong}")
        self.assertTrue((skill / "assets" / "repo-template" / "ansible" / "playbooks" / "templates").is_dir())


class FakeRudder:
    """Rudder 8.x as far as exclude and decommission use it: a static group's members change only on a reload of
    its query (GitHub issue #300); every write is recorded, in order, in events (shared with the playbook)."""

    def __init__(self, rules, groups, nodes, change_requests=False, events=None):
        self.rules, self.groups, self.nodes = copy.deepcopy(rules), copy.deepcopy(groups), copy.deepcopy(nodes)
        self.change_requests = change_requests
        self.events = events if events is not None else []
        self.writes = []

    def fetch(self, path):
        if path == "rules":
            return {"rules": copy.deepcopy(self.rules)}
        if path == "groups":
            return {"groups": copy.deepcopy(self.groups)}
        if path == cm.NODES_LIVE:
            return {"nodes": copy.deepcopy(self.nodes)}
        if path == "settings/enable_change_request":
            return {"enable_change_request": self.change_requests}
        raise cm.RudderError(f"GET {path}: HTTP 404")

    def call(self, method, path, body=None):
        if not any(m == method and rx.fullmatch(path) for m, rx in cm.WRITES):
            raise AssertionError(f"not an allowed write: {method} {path}")
        self.writes.append((method, path, body))
        self.events.append(f"{method} {path}")
        if (method, path) == ("PUT", "groups"):
            g = {"id": "g-new", "displayName": body["displayName"], "nodeIds": [], "dynamic": body["dynamic"],
                 "query": body["query"]}
            self.groups.append(g)
            return {"groups": [copy.deepcopy(g)]}
        m = re.fullmatch(r"groups/([^/]+)(/reload)?", path)
        if m:
            g = next(x for x in self.groups if x["id"] == m.group(1))
            if m.group(2):
                ids = {w["value"] for w in g["query"]["where"]}
                g["nodeIds"] = sorted(n["id"] for n in self.nodes if n["id"] in ids)
            else:
                g.update(body)
            return {"groups": [copy.deepcopy(g)]}
        m = re.fullmatch(r"rules/([^/]+)", path)
        if m:
            r = next(x for x in self.rules if x["id"] == m.group(1))
            r.update(body)
            return {"rules": [copy.deepcopy(r)]}
        m = re.fullmatch(r"nodes/([^/]+)", path)
        self.nodes = [n for n in self.nodes if n["id"] != m.group(1)]
        return {"nodes": []}


LIVE_NODES = [{"id": "root", "hostname": "rudder.example.com", "ipAddresses": ["192.0.2.2"], "policyServerId": "root"},
              {"id": "n1", "hostname": "web1.example.com", "ipAddresses": ["192.0.2.11"], "policyServerId": "root"},
              {"id": "n2", "hostname": "db1", "ipAddresses": ["192.0.2.12"], "policyServerId": "root"},
              {"id": "n3", "hostname": "other1", "ipAddresses": ["192.0.2.13"], "policyServerId": "root"}]
LIVE_GROUPS = [{"id": "g-web", "displayName": "Web", "nodeIds": ["n1"]},
               {"id": "g-db", "displayName": "DB", "nodeIds": ["n2"]},
               {"id": "hasPolicyServer-root", "displayName": "All", "nodeIds": ["root", "n1", "n2", "n3"],
                "system": True}]
LIVE_RULES = [
    {"id": "r-all", "displayName": "Global", "enabled": True, "targets": ["special:all_exceptPolicyServers"]},
    {"id": "r-web", "displayName": "Web base", "enabled": True,
     "targets": [{"include": {"or": ["group:g-web"]}, "exclude": {"or": []}}]},
    {"id": "r-db", "displayName": "DB base", "enabled": True,
     "targets": [{"include": {"or": ["group:g-db"]}, "exclude": {"or": []}}]},
    {"id": "r-off", "displayName": "Old", "enabled": False, "targets": ["group:g-web"]},
    {"id": "r-sys", "displayName": "Inventory", "enabled": True, "system": True, "targets": ["special:all"]}]
LIVE_MANAGED = {"web1": {"ansible_host": "192.0.2.11", "_groups_all": ["linux"]},
                "db1": {"ansible_host": "192.0.2.12", "_groups_all": ["linux"]},
                "other1": {"ansible_host": "192.0.2.13", "_groups_all": ["linux"]},
                "rudder": {"ansible_host": "192.0.2.2", "_groups_all": ["linux"]}}
HM = "hm-skill-managed"


def live(**kw):
    return FakeRudder(kw.pop("rules", LIVE_RULES), kw.pop("groups", LIVE_GROUPS), kw.pop("nodes", LIVE_NODES), **kw)


class ExcludeTests(unittest.TestCase):
    """cm_migrate.py rudder exclude (GitHub issue #300)."""

    def plan(self, r, hosts, undo=False):
        return cm.exclusion_plan(cm.live_state(r.fetch), hosts, LIVE_MANAGED, HM, undo)

    def test_dry_run_plans_without_writing(self):
        r = live()
        p = self.plan(r, ["web1"])
        self.assertEqual((p["refused"], p["nodes"], p["expected"]), ([], {"web1": "n1"}, {"n1"}))
        self.assertEqual({x["id"]: new for x, new in p["rules"]}, {
            "r-all": [{"include": {"or": ["special:all_exceptPolicyServers"]}, "exclude": {"or": ["group:<new>"]}}],
            "r-web": [{"include": {"or": ["group:g-web"]}, "exclude": {"or": ["group:<new>"]}}]})
        self.assertEqual(p["disabled"], ["Old"])                    # listed, left as it is
        text = "\n".join(cm.exclusion_lines(p, HM, False))
        self.assertIn(f"create the static group {HM} with web1", text)
        self.assertIn("rule Global: targets", text)
        self.assertNotIn("DB base", text)
        self.assertNotIn("Inventory", text)                          # system rules stay
        self.assertEqual(r.writes, [])

    def change(self, r, argv, cfg=None):
        import argparse
        import contextlib
        import io
        from unittest import mock
        a = argparse.Namespace(cmd=argv[0], host=argv[1], apply="--apply" in argv, undo="--undo" in argv)
        out = io.StringIO()
        with mock.patch.object(cm.hmlib, "load_ansible", return_value=(LIVE_MANAGED, "")), \
                contextlib.redirect_stdout(out), contextlib.redirect_stderr(io.StringIO()):
            code = cm.rudder_change(a, cfg or {"_root": "/nonexistent"}, Path("/nonexistent"), "https://x",
                                    fetch_fn=r.fetch, call=r.call, run_playbook=lambda h, n, c: (True, ""))
        return code, out.getvalue()

    def test_command_dry_run_and_apply(self):
        r = live()
        code, out = self.change(r, ["exclude", ["web1"]])
        self.assertEqual((code, r.writes), (0, []))
        self.assertIn("(dry run)", out)
        self.assertIn("Nothing changed", out)
        code, out = self.change(r, ["exclude", ["web1"], "--apply"])
        self.assertEqual(code, 0, out)
        self.assertIn("`rudder agent run` shows only Rudder's system checks", out)
        code, out = self.change(r, ["exclude", ["rudder"], "--apply"])
        self.assertEqual(code, 1)
        self.assertIn("Refused:", out)
        code, out = self.change(r, ["exclude", ["web1"]], {"_root": "/x", "config_management": {
            "rudder": {"exclusion_group": "bad;name"}}})
        self.assertEqual(code, 3)

    def test_apply_creates_the_group_reloads_and_verifies(self):
        r = live()
        p = self.plan(r, ["web1"])
        lines, ok = cm.apply_exclusion(p, None, HM, r.call, r.fetch)
        self.assertTrue(ok, lines)
        self.assertEqual([w[:2] for w in r.writes], [("PUT", "groups"), ("GET", "groups/g-new/reload"),
                                                    ("POST", "rules/r-all"), ("POST", "rules/r-web")])
        put = r.writes[0][2]
        self.assertEqual((put["dynamic"], put["category"], [w["value"] for w in put["query"]["where"]]),
                         (False, "GroupRoot", ["n1"]))
        self.assertEqual(r.writes[2][2], {"targets": [{"include": {"or": ["special:all_exceptPolicyServers"]},
                                                       "exclude": {"or": ["group:g-new"]}}]})
        self.assertIn("checked: no enabled rule targets these hosts any more", lines)
        self.assertEqual(next(x for x in r.rules if x["id"] == "r-sys")["targets"], ["special:all"])
        # run again: the group is extended (nothing to add), no rule changes
        r.writes.clear()
        p = self.plan(r, ["web1"])
        self.assertEqual(p["rules"], [])
        self.assertTrue(cm.apply_exclusion(p, None, HM, r.call, r.fetch)[1])
        self.assertEqual([w[:2] for w in r.writes], [("POST", "groups/g-new"), ("GET", "groups/g-new/reload")])

    def test_an_existing_group_keeps_its_other_members(self):
        groups = LIVE_GROUPS + [{"id": "g-hm", "displayName": HM, "nodeIds": ["n3"], "dynamic": False}]
        rules = [dict(x, targets=[{"include": {"or": ["special:all"]}, "exclude": {"or": ["group:g-hm"]}}])
                 if x["id"] == "r-all" else x for x in LIVE_RULES]
        r = live(groups=groups, rules=rules)
        p = self.plan(r, ["web1"])
        self.assertEqual(p["expected"], {"n1", "n3"})
        self.assertEqual([x["id"] for x, _ in p["rules"]], ["r-web"])     # r-all excludes the group already
        lines, ok = cm.apply_exclusion(p, None, HM, r.call, r.fetch)
        self.assertTrue(ok, lines)
        self.assertEqual(next(g for g in r.groups if g["id"] == "g-hm")["nodeIds"], ["n1", "n3"])
        # --undo: web1 out of the group again, other1 stays; the rules keep the exclusion
        p = self.plan(r, ["web1"], undo=True)
        r.writes.clear()
        lines, ok = cm.apply_exclusion(p, None, HM, r.call, r.fetch, undo=True)
        self.assertTrue(ok, lines)
        self.assertEqual(next(g for g in r.groups if g["id"] == "g-hm")["nodeIds"], ["n3"])
        self.assertEqual([w[:2] for w in r.writes], [("POST", "groups/g-hm"), ("GET", "groups/g-hm/reload")])

    def test_a_group_that_does_not_reload_as_expected_stops_before_the_rules(self):
        r = live()
        p = self.plan(r, ["web1"])
        p["expected"] = {"n1", "n9"}                  # a member Rudder doesn't have
        lines, ok = cm.apply_exclusion(p, None, HM, r.call, r.fetch)
        self.assertFalse(ok)
        self.assertIn("stopped before any rule changed", lines[-1])
        self.assertFalse([w for w in r.writes if w[1].startswith("rules/")])

    def test_unknown_target_shape_is_left_to_the_user(self):
        rules = LIVE_RULES + [{"id": "r-odd", "displayName": "Odd", "enabled": True,
                               "targets": [{"include": {"or": ["group:g-web"]}, "exclude": {"and": ["group:g-db"]}}]}]
        r = live(rules=rules)
        p = self.plan(r, ["web1"])
        self.assertEqual([x["id"] for x, _ in p["manual"]], ["r-odd"])
        self.assertIn("BY HAND: rule Odd", "\n".join(cm.exclusion_lines(p, HM, False)))
        lines, ok = cm.apply_exclusion(p, None, HM, r.call, r.fetch)
        self.assertFalse(ok)                          # the check after the change finds it
        self.assertIn("still targeted after the change: Odd", lines[-1])
        self.assertEqual(next(x for x in r.rules if x["id"] == "r-odd")["targets"], rules[-1]["targets"])
        self.assertIsNone(cm.with_exclusion({"or": ["group:a"]}, "g"))

    def test_refusals(self):
        p = self.plan(live(), ["web1", "rudder", "ghost"])
        self.assertEqual(p["refused"], ["rudder: is a Rudder policy server or relay; it stays on Rudder",
                                        "ghost: no Rudder node has its name or address"])
        self.assertIn("change requests", "\n".join(self.plan(live(change_requests=True), ["web1"])["refused"]))
        self.assertIn("nothing to undo", "\n".join(self.plan(live(), ["web1"], undo=True)["refused"]))
        two = LIVE_GROUPS + [{"id": "a", "displayName": HM}, {"id": "b", "displayName": HM}]
        self.assertIn("2 groups are named", "\n".join(self.plan(live(groups=two), ["web1"])["refused"]))
        dyn = LIVE_GROUPS + [{"id": "a", "displayName": HM, "dynamic": True}]
        self.assertIn("must be static", "\n".join(self.plan(live(groups=dyn), ["web1"])["refused"]))

    def test_only_allowed_writes_go_out(self):
        with self.assertRaisesRegex(cm.RudderError, "not a request cm_migrate sends"):
            cm.send("https://rudder.example.com/rudder/api/latest", "DELETE", "rules/r1", "t", None)
        with self.assertRaisesRegex(cm.RudderError, "not a request cm_migrate sends"):
            cm.send("https://rudder.example.com/rudder/api/latest", "POST", "groups/../settings", "t", None)
        self.assertEqual(cm.group_query([])["where"][0]["value"], cm.NO_NODE)   # an empty group matches no node


class DecommissionTests(unittest.TestCase):
    """cm_migrate.py rudder decommission (GitHub issue #300)."""
    OWN = {"version": 1, "default": {"all": "none"}, "hosts": {"web1": {"all": "skill"}, "other1": {"all": "skill"},
                                                               "db1": {"users": "rudder", "time": "skill"}}}

    def handed_over(self, **kw):
        """web1 and other1 out of every rule (the exclusion done)."""
        groups = LIVE_GROUPS + [{"id": "g-hm", "displayName": HM, "nodeIds": ["n1", "n3"]}]
        rules = [dict(x, targets=[{"include": {"or": ["special:all"]}, "exclude": {"or": ["group:g-hm"]}}])
                 if x["id"] in ("r-all", "r-web") else x for x in LIVE_RULES]
        return live(groups=groups, rules=rules, **kw)

    def test_refusals(self):
        state = cm.live_state(live().fetch)
        plan = {"other1": {"classes": {"packages": ["x"]}}}
        own = dict(self.OWN, hosts=dict(self.OWN["hosts"], other1={"users": "skill"}))
        nodes, refused = cm.decommission_checks(state, ["web1", "db1", "rudder", "other1", "ghost"], LIVE_MANAGED,
                                                own, plan)
        text = "\n".join(refused)
        self.assertIn("web1: still in rule(s) Global, Web base: `rudder exclude` first", text)
        self.assertIn("db1: not handed over yet in ansible/ownership.yml: users", text)
        self.assertIn("rudder: is a Rudder policy server or relay", text)
        self.assertIn("other1: not handed over yet in ansible/ownership.yml: packages", text)   # mapped, not skill
        self.assertIn("ghost: no Rudder node", text)
        self.assertIn("ansible/ownership.yml is missing",
                      "\n".join(cm.decommission_checks(state, ["web1"], LIVE_MANAGED, None, {})[1]))
        nodes, refused = cm.decommission_checks(cm.live_state(self.handed_over().fetch), ["web1", "other1"],
                                                LIVE_MANAGED, self.OWN, {})
        self.assertEqual((nodes, refused), ({"web1": "n1", "other1": "n3"}, []))

    def test_agent_first_then_the_node_and_a_check(self):
        events = []
        r = self.handed_over(events=events)

        def playbook(h, n, check):
            events.append(f"playbook {h} {n} check={check}")
            return True, ""
        lines, ok = cm.decommission({"web1": "n1", "other1": "n3"}, ["web1", "other1"], False, playbook, r.call,
                                    r.fetch)
        self.assertTrue(ok)
        self.assertEqual(events, ["playbook web1 n1 check=True", "playbook other1 n3 check=True"])   # dry run
        events.clear()
        lines, ok = cm.decommission({"web1": "n1", "other1": "n3"}, ["web1", "other1"], True, playbook, r.call,
                                    r.fetch)
        self.assertTrue(ok, lines)
        self.assertEqual(events, ["playbook web1 n1 check=False", "DELETE nodes/n1",
                                  "playbook other1 n3 check=False", "DELETE nodes/n3"])
        self.assertIn("web1: node n1 deleted in Rudder (checked)", lines)
        self.assertEqual([n["id"] for n in r.nodes], ["root", "n2"])

    def test_a_failed_playbook_keeps_the_node(self):
        r = self.handed_over()
        lines, ok = cm.decommission({"web1": "n1"}, ["web1"], True, lambda h, n, c: (False, "exit 2"), r.call, r.fetch)
        self.assertFalse(ok)
        self.assertIn("the node stays in Rudder", lines[-1])
        self.assertEqual(r.writes, [])

    def test_a_node_still_listed_after_the_delete_stops(self):
        r = self.handed_over()
        call = lambda m, p, b=None: r.writes.append((m, p))  # noqa: E731 (Rudder ignores the delete)
        lines, ok = cm.decommission({"web1": "n1"}, ["web1"], True, lambda h, n, c: (True, ""), call, r.fetch)
        self.assertFalse(ok)
        self.assertIn("still in Rudder's node list", lines[-1])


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
        self.assertTrue((out / "host_vars" / "web1.yml").is_file())       # its groups hold no other host
        self.assertFalse((self.repo / "ansible" / "inventory" / "managed" / "host_vars").exists())
        p = run("cm_migrate.py", "rudder", "parity", cwd=self.repo)
        self.assertEqual(p.returncode, 0, p.stderr)     # nothing checked yet: no mismatch
        self.assertIn("not checked yet", p.stdout)


if __name__ == "__main__":
    unittest.main()
