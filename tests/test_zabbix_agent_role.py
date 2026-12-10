"""The zabbix_agent2 role's settings logic (tasks/settings.yml), run on localhost with made-up agent configs, package
states and facts: which configuration counts, Server/ServerActive by mode, HostMetadata (GitHub issues #178, #179),
carried UserParameters and what would stop Agent 2 (#231, #233, #234), the autoregistration preview of a changed
HostMetadata (#304), the pattern marker that lets a value follow new facts (#303), the installed version below the
configured line (#340)."""
import base64
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import textwrap
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from helpers import SCRIPTS  # noqa: E402

ROLES = SCRIPTS.parent / "assets/repo-template/ansible/roles"
MAIN, DROPIN, CLASSIC = "/etc/zabbix/zabbix_agent2.conf", "/etc/zabbix/zabbix_agent2.d/homelab-manager.conf", \
    "/etc/zabbix/zabbix_agentd.conf"
FAKE_FACTS = '''#!/usr/bin/python
from ansible.module_utils.basic import AnsibleModule
m = AnsibleModule(argument_spec={"facts": {"type": "dict", "required": True}})
m.exit_json(changed=False, ansible_facts=m.params["facts"])
'''
PLAY = '''- hosts: all
  connection: local
  gather_facts: false
  tasks:
    - fake_facts:
        facts: "{{ facts }}"
      check_mode: false
    - ansible.builtin.include_role:
        name: zabbix_agent2
        tasks_from: settings
        public: true
    - ansible.builtin.copy:
        dest: "{{ out_dir }}/{{ inventory_hostname }}.json"
        content: >-
          {{ {'settings': zbx_settings, 'sources': zbx_sources, 'leftover': zbx_leftover, 'metadata': zbx_metadata,
              'unmatched': zbx_metadata_unmatched | bool, 'userparams': zbx_userparams,
              'not_copied': zbx_not_copied, 'content': zbx_userparams_content, 'differs': zbx_metadata_differs | bool,
              'pattern': zbx_metadata_pattern, 'have': zbx_agent2_have, 'below': zbx_agent2_below | bool} | to_json }}
      delegate_to: localhost
      check_mode: false
    - ansible.builtin.template:
        src: "{{ dropin_template }}"
        dest: "{{ out_dir }}/{{ inventory_hostname }}.conf"
      delegate_to: localhost
      check_mode: false
'''


def facts(running=(), distro="Debian", major="13", virt=("guest", "lxc")):
    return {"system": "Linux", "os_family": "Debian" if distro in ("Debian", "Ubuntu") else "RedHat",
            "distribution": distro, "distribution_major_version": major,
            "virtualization_role": virt[0], "virtualization_type": virt[1],
            "services": {f"{s}.service": {"state": "running"} for s in running}}


def read(files: dict[str, str]) -> dict:
    return {"results": [{"item": {"item": p}, "content": base64.b64encode(t.encode()).decode()}
                        for p, t in files.items()]}


@unittest.skipUnless(shutil.which("ansible-playbook"), "needs ansible-playbook")
class AgentSettingsTests(unittest.TestCase):
    def setUp(self):
        self.d = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, self.d)
        pb = self.d / "ansible/playbooks"
        (pb / "library").mkdir(parents=True)
        (pb / "library/fake_facts.py").write_text(FAKE_FACTS)
        (pb / "t.yml").write_text(PLAY)
        (self.d / "out").mkdir()
        self.agent = {"version": "8.0"}
        self.homelab = {}

    def run_role(self, hosts: dict[str, dict], autoreg=None, extra=(), host_vars=None, zhosts=None, config=None):
        (self.d / "homelab.yaml").write_text(json.dumps(
            {**self.homelab, "zabbix": {"url": "https://z.test", "host_match": [{"pattern": "{host}.lab"}], "agent": self.agent}}))
        for f in (self.d / "out").iterdir():
            f.unlink()
        if autoreg is not None:
            (self.d / "discovery").mkdir(exist_ok=True)
            (self.d / "discovery/zabbix.json").write_text(json.dumps({"autoregistration": autoreg,
                                                                      "hosts": zhosts or {}}))
        if config is not None:
            (self.d / "zabbix").mkdir(exist_ok=True)
            (self.d / "zabbix/config.yaml").write_text(json.dumps(config))
        inv = {"all": {"hosts": {}, "children": {"proxmox_nodes": {"hosts": {}}, "site_home": {"hosts": {}}}}}
        for name, h in hosts.items():
            hv = {"ansible_python_interpreter": "auto_silent",
                  "dropin_template": str(ROLES / "zabbix_agent2/templates/homelab-manager.conf.j2"),
                  "out_dir": str(self.d / "out"), "facts": h.get("facts") or facts(),
                  "zbx_read": read(h.get("files") or {}),
                  "zbx_inc_read": {"results": [{"item": {"path": p}, "content": base64.b64encode(t.encode()).decode()}
                                               for p, t in (h.get("inc") or {}).items()]},
                  "zbx_pkg_state": {"stdout": "\n".join(h.get("pkgs", [])), "stdout_lines": h.get("pkgs", [])}}
            hv.update(host_vars or {})
            inv["all"]["hosts"][name] = hv
            for g in h.get("groups", []):
                inv["all"]["children"].setdefault(g, {"hosts": {}})["hosts"][name] = {}
        (self.d / "inv.json").write_text(json.dumps(inv))
        env = dict(os.environ, ANSIBLE_ROLES_PATH=str(ROLES), ANSIBLE_LOCALHOST_WARNING="0",
                   ANSIBLE_INVENTORY_UNPARSED_WARNING="0", ANSIBLE_NOCOLOR="1")
        r = subprocess.run(["ansible-playbook", "-i", str(self.d / "inv.json"), str(self.d / "ansible/playbooks/t.yml"),
                            *extra], capture_output=True, text=True, env=env, timeout=300)
        return r, {n: json.loads((self.d / "out" / f"{n}.json").read_text())
                   for n in hosts if (self.d / "out" / f"{n}.json").exists()}

    def test_server_active_and_modes(self):   # GitHub issue #178
        self.agent.update(server="10.0.0.5", server_active="proxy.lab:10051")
        r, out = self.run_role({"h1": {"pkgs": ["zabbix-agent2 ii"], "files": {MAIN: "Server=127.0.0.1\n"}}})
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        self.assertEqual(out["h1"]["settings"]["Server"], "10.0.0.5")
        self.assertEqual(out["h1"]["settings"]["ServerActive"], "proxy.lab:10051")
        del self.agent["server_active"]
        _, out = self.run_role({"h1": {}})
        self.assertEqual(out["h1"]["settings"]["ServerActive"], "10.0.0.5")          # falls back to server
        self.agent["mode"] = "passive"
        _, out = self.run_role({"h1": {"files": {MAIN: "ServerActive=old.lab\n"}, "pkgs": ["zabbix-agent2 ii"]}})
        self.assertEqual(out["h1"]["settings"]["ServerActive"], "")                    # left out of the drop-in
        self.agent.update(mode="active", server_active="z.lab")
        _, out = self.run_role({"h1": {}})
        self.assertEqual((out["h1"]["settings"]["Server"], out["h1"]["settings"]["ServerActive"]), ("", "z.lab"))
        self.agent["mode"] = "sometimes"
        r, out = self.run_role({"h1": {}})
        self.assertNotEqual(r.returncode, 0)
        self.assertIn("zabbix.agent.mode is sometimes", r.stdout)

    def test_settings_come_from_the_running_agent(self):   # GitHub issue #179
        self.agent["server"] = ""
        stale = {MAIN: "Server=10.9.9.9\nHostMetadata=:Linux:Debian10:LXC:\nTimeout=10\n",
                 CLASSIC: "Server=10.0.0.5\nHostMetadata=:Linux:Debian13:LXC:\nUserParameter=x.y,echo 1\n"}
        r, out = self.run_role({
            "removed": {"files": stale, "pkgs": ["zabbix-agent ii", "zabbix-agent2 rc"],
                        "facts": facts(running=["zabbix-agent"])},
            "beside": {"files": stale, "pkgs": ["zabbix-agent ii", "zabbix-agent2 ii"],
                       "facts": facts(running=["zabbix-agent"])},
            "switched": {"files": stale, "pkgs": ["zabbix-agent ii", "zabbix-agent2 ii"],
                         "facts": facts(running=["zabbix-agent2"])}})
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        for name in ("removed", "beside"):
            s = out[name]["settings"]
            self.assertEqual((s["Server"], s["HostMetadata"]), ("10.0.0.5", ":Linux:Debian13:LXC:"), name)
            self.assertNotIn("Timeout", s, name)
            self.assertEqual(out[name]["userparams"], ["UserParameter=x.y,echo 1"])
        self.assertEqual(out["removed"]["leftover"], [MAIN])
        self.assertEqual(out["beside"]["leftover"], [])                    # not read while classic runs, not left over
        self.assertEqual(out["switched"]["settings"]["Server"], "10.9.9.9")             # Agent 2 runs: its file
        self.assertEqual(out["switched"]["settings"]["Timeout"], "10")

    def test_host_metadata_pattern_only_for_hosts_without(self):   # GitHub issue #179
        self.agent.update(server="z.lab", host_metadata=":{os}:{distro}{major}:{virt}:")
        hosts = {"bare": {}, "has": {"files": {MAIN: "HostMetadata=:Linux:Old:\n"}, "pkgs": ["zabbix-agent2 ii"]},
                 "node": {"groups": ["proxmox_nodes"], "facts": facts(virt=("host", "kvm"))},
                 "vm": {"facts": facts(distro="Rocky", major="9", virt=("guest", "kvm"))}}
        none = {"groups": [], "templates": []}
        autoreg = [{"name": "LXC", "enabled": True, "eval": "and", "adds": none, "metadata": [
                        {"op": "contains", "value": ":Linux:"}, {"op": "contains", "value": ":LXC:"}]},
                   {"name": "KVM", "enabled": True, "eval": "and", "adds": none, "metadata": [
                        {"op": "contains", "value": ":KVM:"}, {"op": "not contains", "value": ":HETZNER:"}]},
                   {"name": "PVE", "enabled": True, "eval": "or", "adds": none,
                    "metadata": [{"op": "contains", "value": ":Proxmox:"}]}]
        r, out = self.run_role(hosts, autoreg=autoreg)
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        self.assertEqual(out["bare"]["metadata"], ":Linux:Debian13:LXC:")
        self.assertEqual(out["has"]["metadata"], ":Linux:Old:")                       # kept
        self.assertEqual(out["node"]["metadata"], ":Linux:Debian13:Proxmox:")
        self.assertEqual(out["vm"]["metadata"], ":Linux:Rocky9:KVM:")
        self.assertEqual({n: o["unmatched"] for n, o in out.items()},
                         {"bare": False, "has": True, "node": False, "vm": False})    # :Linux:Old: has no :LXC:
        _, out = self.run_role(hosts, autoreg=autoreg, extra=["-e", "zabbix_agent_host_metadata_force=true"])
        self.assertEqual(out["has"]["metadata"], ":Linux:Debian13:LXC:")
        self.agent["host_metadata"] = "site={site} os={distro}{major}"
        _, out = self.run_role({"bare": {"groups": ["site_home"]}},
                               autoreg=autoreg + [{"name": "Win", "enabled": True, "eval": "and/or", "adds": none,
                                                   "metadata": [{"op": "matches", "value": "^Windows"}]}])
        self.assertEqual(out["bare"]["metadata"], "site=home os=Debian13")
        self.assertTrue(out["bare"]["unmatched"])                                       # no action would take it
        self.agent["host_metadata"] = ""
        _, out = self.run_role({"bare": {}}, autoreg=autoreg)
        self.assertEqual(out["bare"]["metadata"], "")                                   # no pattern: no metadata
        self.assertFalse(out["bare"]["unmatched"])

    def test_forced_metadata_preview(self):   # GitHub issue #304: another site's action would take the host
        self.agent.update(server="z.lab", host_metadata=":{os}:{distro}{major}:{virt}:")
        hosts = {"h1": {"files": {MAIN: "HostMetadata=:Linux:Debian12:LXC:FAR:\n"}, "pkgs": ["zabbix-agent2 ii"]}}
        autoreg = [{"name": "Home LXC", "enabled": True, "eval": "and",
                    "metadata": [{"op": "contains", "value": ":LXC:"}, {"op": "not contains", "value": ":FAR:"}],
                    "adds": {"groups": ["Home/LXC"], "templates": ["Home LXC"]}},
                   {"name": "Far LXC", "enabled": True, "eval": "and",
                    "metadata": [{"op": "contains", "value": ":LXC:"}, {"op": "contains", "value": ":FAR:"}],
                    "adds": {"groups": ["Far/LXC"], "templates": ["Home LXC"]}},
                   {"name": "Old", "enabled": False, "eval": "and", "metadata": [],
                    "adds": {"groups": ["Retired"], "templates": []}}]
        zhosts = {"h1": {"groups": ["Far/LXC"], "templates": ["Home LXC"]}}
        force = ["-e", "zabbix_agent_host_metadata_force=true"]
        r, out = self.run_role(hosts, autoreg=autoreg, zhosts=zhosts, extra=force)
        self.assertNotEqual(r.returncode, 0)
        self.assertIn("HostMetadata :Linux:Debian13:LXC: would make autoregistration add group Home/LXC "
                      "(actions Home LXC)", r.stdout)
        self.assertNotIn("Retired", r.stdout)                                 # a disabled action
        self.assertEqual(out, {})                                             # stopped before anything
        r, out = self.run_role(hosts, autoreg=autoreg, zhosts=zhosts, extra=force + ["--check"])
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)                # check mode: the preview only
        self.assertIn("HostMetadata :Linux:Debian12:LXC:FAR: → :Linux:Debian13:LXC:: autoregistration runs again, "
                      "matching Home LXC; it would add group Home/LXC", r.stdout)
        self.assertIn("the run stops for this host", r.stdout)
        self.assertEqual(out["h1"]["metadata"], ":Linux:Debian12:LXC:FAR:")  # nothing would change
        r, out = self.run_role(hosts, autoreg=autoreg, zhosts=zhosts,
                               extra=force + ["-e", "zabbix_agent_autoreg_additions=accept"])
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        self.assertEqual(out["h1"]["metadata"], ":Linux:Debian13:LXC:")
        self.assertNotIn("without a tag of its own", r.stdout)
        self.homelab["sites"] = [{"name": "main"}, {"name": "home"}]           # h1 is in site_home, not the default
        r, _ = self.run_role({"h1": {**hosts["h1"], "groups": ["site_home"]}}, autoreg=autoreg, zhosts=zhosts,
                             extra=force + ["--check"])
        self.assertIn("site home uses the default HostMetadata pattern, without a tag of its own", r.stdout)
        # the host already has the group in Zabbix, or zabbix/config.yaml wants it (a profile by Ansible group)
        for zh, conf in (({"h1": {"groups": ["Home/LXC"], "templates": ["Home LXC"]}}, None),
                         (zhosts, {"profiles": {"linux": {"groups": ["Home/LXC"]}}})):
            hosts["h1"]["groups"] = ["linux"]
            r, out = self.run_role(hosts, autoreg=autoreg, zhosts=zh, config=conf, extra=force)
            self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
            self.assertEqual(out["h1"]["metadata"], ":Linux:Debian13:LXC:")
            self.assertIn("nothing this host doesn't have or zabbix/config.yaml doesn't want", r.stdout)
        # a discovery file from before #304 (no operations recorded): force is refused, also in check mode
        old = [{k: v for k, v in a.items() if k != "adds"} for a in autoreg]
        for mode in ([], ["--check"]):
            r, out = self.run_role(hosts, autoreg=old, zhosts=zhosts, extra=force + mode)
            self.assertNotEqual(r.returncode, 0)
            self.assertIn("Run `zabbix_api.py discover` first", r.stdout)
        # an unchanged value, or a host without one, needs no preview
        r, out = self.run_role({"h1": {"files": {MAIN: "HostMetadata=:Linux:Debian13:LXC:\n"},
                                       "pkgs": ["zabbix-agent2 ii"]}, "bare": {}}, autoreg=old, extra=force)
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        self.assertEqual(out["bare"]["metadata"], ":Linux:Debian13:LXC:")
        self.assertNotIn("autoregistration runs again", r.stdout)

    def test_metadata_follows_new_facts_of_its_own_pattern(self):   # GitHub issue #303
        pattern = ":{os}:{distro}{major}:{virt}:"
        self.agent.update(server="z.lab", host_metadata=pattern)
        autoreg = [{"name": "LXC", "enabled": True, "eval": "and", "adds": {"groups": ["Home/LXC"], "templates": []},
                    "metadata": [{"op": "contains", "value": ":LXC:"}]}]
        zhosts = {n: {"groups": ["Home/LXC"], "templates": []} for n in ("ours", "foreign", "older")}
        agent2 = ["zabbix-agent2 ii"]

        def dropin(value, marker=None):
            return {DROPIN: (f"# HostMetadata pattern: {marker}\n" if marker else "") + f"HostMetadata={value}\n"}
        hosts = {"ours": {"files": dropin(":Linux:Debian12:LXC:", pattern), "pkgs": agent2},     # release upgrade
                 "foreign": {"files": dropin(":Linux:Debian12:LXC:"), "pkgs": agent2},          # no marker
                 "older": {"files": dropin(":Linux:Debian12:LXC:", ":{os}:{virt}:"), "pkgs": agent2},
                 "same": {"files": dropin(":Linux:Debian13:LXC:"), "pkgs": agent2}}
        r, out = self.run_role(hosts, autoreg=autoreg, zhosts=zhosts)
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        self.assertEqual(out["ours"]["metadata"], ":Linux:Debian13:LXC:")                 # refreshed, no force
        self.assertIn("ours: HostMetadata :Linux:Debian12:LXC: → :Linux:Debian13:LXC: (the pattern with the facts "
                      "of now): autoregistration runs again, matching LXC; nothing this host", r.stdout)
        self.assertEqual({n: (o["metadata"], o["differs"], o["pattern"]) for n, o in out.items()}, {
            "ours": (":Linux:Debian13:LXC:", False, pattern),
            "foreign": (":Linux:Debian12:LXC:", True, ""),                 # kept and reported, no marker written
            "older": (":Linux:Debian12:LXC:", True, ":{os}:{virt}:"),      # another pattern: kept, its marker too
            "same": (":Linux:Debian13:LXC:", False, pattern)})             # the pattern's value: marked from now on
        conf = (self.d / "out/ours.conf").read_text().splitlines()
        self.assertEqual(conf[3], f"# HostMetadata pattern: {pattern}")             # after the header
        self.assertIn("HostMetadata=:Linux:Debian13:LXC:", conf)
        self.assertNotIn("HostMetadata pattern", (self.d / "out/foreign.conf").read_text())
        # the refresh goes through the preview: an action that would add a new group keeps the old value
        zhosts["ours"] = {"groups": [], "templates": []}
        r, out = self.run_role({"ours": hosts["ours"]}, autoreg=autoreg, zhosts=zhosts)
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        self.assertEqual((out["ours"]["metadata"], out["ours"]["differs"], out["ours"]["pattern"]),
                         (":Linux:Debian12:LXC:", True, pattern))
        self.assertIn("it would add group Home/LXC (in neither Zabbix nor zabbix/config.yaml for this host): the value "
                      "is kept", r.stdout)
        # so does a discovery file without the actions' operations
        r, out = self.run_role({"ours": hosts["ours"]}, autoreg=[{k: v for k, v in a.items() if k != "adds"}
                                                                 for a in autoreg])
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        self.assertEqual(out["ours"]["metadata"], ":Linux:Debian12:LXC:")
        self.assertIn("run `zabbix_api.py discover` first; the value is kept", r.stdout)

    def test_os_tag_placeholder(self):   # GitHub issue #302
        self.agent.update(server="z.lab", host_metadata=":{os}:{os_tag}:{virt}:")
        hosts = {d.lower(): {"facts": facts(distro=d, major=m)} for d, m in (
            ("Rocky", "9"), ("AlmaLinux", "8"), ("RedHat", "10"), ("CentOS", "9"), ("OracleLinux", "9"),
            ("Fedora", "41"), ("Debian", "13"), ("Ubuntu", "24"))}
        r, out = self.run_role(hosts)
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        self.assertEqual({n: o["metadata"].split(":")[2] for n, o in out.items()}, {
            "rocky": "RHEL-9", "almalinux": "RHEL-8", "redhat": "RHEL-10", "centos": "RHEL-9", "oraclelinux": "RHEL-9",
            "fedora": "Fedora-41", "debian": "Debian-13", "ubuntu": "Ubuntu-24"})   # Fedora is not RHEL
        self.agent["host_metadata"] = ":{os}:{distro}{major}:{family}:{virt}:"            # old patterns as before
        _, out = self.run_role({"rocky": hosts["rocky"]})
        self.assertEqual(out["rocky"]["metadata"], ":Linux:Rocky9:RedHat:LXC:")

    def test_carried_userparameters_one_per_line(self):   # GitHub issue #234
        self.agent["server"] = "z.lab"
        classic = {CLASSIC: "Server=z.lab\n"}
        inc = {"/etc/zabbix/zabbix_agentd.d/userparameter_unbound.conf":
               "UserParameter=unbound.type[*],echo 1\nUserParameter=unbound.mem[*],echo 2\nUserParameter=x.y,echo 3\n",
               "/etc/zabbix/zabbix_agent2.d/x.conf": "UserParameter=x.y,echo 3\n"}
        r, out = self.run_role({"h1": {"files": classic, "inc": inc, "pkgs": ["zabbix-agent ii", "zabbix-agent2 ii"],
                                       "facts": facts(running=["zabbix-agent"])}})
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        self.assertEqual(out["h1"]["userparams"], ["UserParameter=unbound.type[*],echo 1",
                                                   "UserParameter=unbound.mem[*],echo 2"])   # x.y: Agent 2 has it
        lines = out["h1"]["content"].splitlines()
        self.assertEqual(lines[1:], out["h1"]["userparams"])
        self.assertTrue(lines[0].startswith("# Managed by Ansible"))
        self.assertNotIn("\\n", out["h1"]["content"])

    def test_risky_lines_set_in_extra_are_decided(self):   # GitHub issue #231
        self.agent["server"] = "z.lab"
        classic = {CLASSIC: "Server=z.lab\nDenyKey=system.run[*]\nAllowKey=system.run[uptime]\nEnableRemoteCommands=0\n"}
        host = {"files": classic, "pkgs": ["zabbix-agent ii"], "facts": facts(running=["zabbix-agent"])}
        _, out = self.run_role({"h1": host})
        self.assertEqual(len(out["h1"]["not_copied"]), 3)
        _, out = self.run_role({"h1": host}, host_vars={"zabbix_agent_extra": ["DenyKey = system.run[*]",
                                                                             "EnableRemoteCommands=1"]})
        self.assertEqual(out["h1"]["not_copied"], ["AllowKey=system.run[uptime]"])

    def test_plugin_keys_and_long_lines_stop_the_run(self):   # GitHub issue #233
        self.agent["server"] = "z.lab"
        long_cmd = "UserParameter=app.big," + "x" * 2100
        host = {"files": {CLASSIC: "Server=z.lab\n"}, "pkgs": ["zabbix-agent ii", "zabbix-agent2 ii"],
                "facts": facts(running=["zabbix-agent"]),
                "inc": {"/etc/zabbix/zabbix_agent2.d/mysql.conf": "UserParameter=mysql.ping[*],mysqladmin ping\n",
                        "/etc/zabbix/zabbix_agentd.d/app.conf": long_cmd + "\nUserParameter=pgsql.ping,true\n"}}
        r, _ = self.run_role({"h1": host})
        self.assertNotEqual(r.returncode, 0)
        self.assertIn("zabbix_agent2.d/mysql.conf: mysql.ping[*] is a key of an Agent 2 plugin", r.stdout)
        self.assertIn("classic app.big is 2122 bytes long", r.stdout)
        self.assertNotIn("pgsql.ping", r.stdout)                         # PostgreSQL plugin not installed
        host["pkgs"].append("zabbix-agent2-plugin-postgresql ii")
        r, _ = self.run_role({"h1": host})
        self.assertIn("classic pgsql.ping is a key of an Agent 2 plugin", r.stdout)
        del host["inc"]["/etc/zabbix/zabbix_agent2.d/mysql.conf"]
        host["inc"]["/etc/zabbix/zabbix_agentd.d/app.conf"] = "UserParameter=app.ok,true\n"
        r, out = self.run_role({"h1": host})
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)


    def test_installed_version_below_the_line(self):   # GitHub issue #340
        self.agent["server"] = "z.lab"
        hosts = {"deb7": {"pkgs": ["zabbix-agent2 ii  1:7.0.5-1+debian12", "zabbix-agent2-plugin-mongodb ii  1:8.0.1-1"]},
                 "rpm8": {"pkgs": ["zabbix-agent2 ii 8.0.3"], "facts": facts(distro="Rocky", major="9")},
                 "newer": {"pkgs": ["zabbix-agent2 ii 1:8.2.0-1+debian13"]},
                 "removed": {"pkgs": ["zabbix-agent2 rc 1:7.0.5-1+debian12"]},
                 "old_query": {"pkgs": ["zabbix-agent2 ii"]}, "bare": {}}
        r, out = self.run_role(hosts)
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        got = {n: (o["have"], o["below"]) for n, o in out.items()}
        self.assertEqual(got, {"deb7": ("7.0.5", True), "rpm8": ("8.0.3", False), "newer": ("8.2.0", False),
                               "removed": ("", False), "old_query": ("", False), "bare": ("", False)})

    def test_result_line_names_the_version_and_the_step(self):   # GitHub issue #340
        text = (ROLES / "zabbix_agent2/tasks/linux.yml").read_text()
        self.assertIn("${Package} ${db:Status-Abbrev} ${Version}", text)
        self.assertIn("%{NAME} ii\n    %{VERSION}", text)
        result = text[text.index("- name: Result\n"):]
        self.assertIn("zabbix-agent2 {{ (zbx_agent2_have ~ ' → ' ~ zbx_agent2_now)", result)
        self.assertIn("'; installed ' ~ zbx_agent2_have ~ ', below the ' ~ zabbix_agent_version ~ ' line: run with'\n"
                      "           ' -e zabbix_agent_upgrade=true", result)
        self.assertIn("'; would upgrade ' ~ zbx_agent2_have ~ ' → ' ~ zabbix_agent_version", result)
        self.assertIn("state: \"{{ 'latest' if zabbix_agent_upgrade | bool else 'present' }}\"", text)  # default: no upgrade

@unittest.skipUnless(shutil.which("ansible-playbook"), "needs ansible-playbook")
class NotMonitoredTests(unittest.TestCase):
    """zabbix_monitor: false and zabbix.ignore_groups keep the agent off a host (GitHub issue #305)."""

    def test_hosts_not_monitored_are_skipped(self):
        d = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, d)
        pb = d / "ansible/playbooks"
        (pb / "library").mkdir(parents=True)
        (pb / "library/fake_facts.py").write_text(FAKE_FACTS)
        (pb / "t.yml").write_text(textwrap.dedent('''\
            - hosts: all
              connection: local
              gather_facts: false
              tasks:
                - fake_facts:
                    facts: {os_family: Unsupported, distribution: Plan9, distribution_major_version: "4",
                            distribution_version: "4"}
                  check_mode: false
                - ansible.builtin.include_role:
                    name: zabbix_agent2
            '''))
        (d / "homelab.yaml").write_text(json.dumps({"zabbix": {"ignore_groups": ["lab"], "agent": {"version": "8.0"}}}))
        inv = {"all": {"hosts": {"off1": {"zabbix_monitor": False}, "lab1": {}, "on1": {}},
                       "children": {"lab": {"hosts": {"lab1": {}}}}}}
        for h in inv["all"]["hosts"].values():
            h["ansible_python_interpreter"] = "auto_silent"
        (d / "inv.json").write_text(json.dumps(inv))
        env = dict(os.environ, ANSIBLE_ROLES_PATH=str(ROLES), ANSIBLE_LOCALHOST_WARNING="0", ANSIBLE_NOCOLOR="1")
        r = subprocess.run(["ansible-playbook", "-i", str(d / "inv.json"), str(pb / "t.yml"), "--check"],
                           capture_output=True, text=True, env=env, timeout=300)
        out = r.stdout
        self.assertIn("off1: skipped, not monitored on purpose (zabbix_monitor: false)", out)
        self.assertIn("lab1: skipped, not monitored on purpose (group lab in zabbix.ignore_groups)", out)
        self.assertIn("on1: Plan9 4 is not supported", out)                 # a monitored host goes on
        self.assertNotIn("off1: Plan9", out)
        self.assertNotIn("lab1: Plan9", out)
        text = (ROLES.parent / "playbooks/zabbix-agent2.yml").read_text()
        self.assertIn("skipped, not monitored on purpose: {{ hm_skipped | join(', ') }}", text)


@unittest.skipUnless(shutil.which("ansible-playbook"), "needs ansible-playbook")
class SnmpDesPreflightTests(unittest.TestCase):
    """dist-upgrade-el.yml: a Zabbix server or proxy going to EL9 lists the SNMPv3 DES devices it polls (#306)."""

    def run_tasks(self, discovery, packages, ack=False):
        pb = (ROLES.parent / "playbooks/dist-upgrade-el.yml").read_text()
        a = pb.index("    - name: SNMPv3 devices with DES privacy this Zabbix server or proxy polls")
        b = pb.index("    - name: Pre-flight report")
        d = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, d)
        (d / "ansible/playbooks").mkdir(parents=True)
        if discovery is not None:
            (d / "discovery").mkdir()
            (d / "discovery/zabbix.json").write_text(json.dumps(discovery))
        play = ("- hosts: all\n  connection: local\n  gather_facts: false\n  tasks:\n"
                "    - ansible.builtin.set_fact:\n        hm_preflight: []\n" + pb[a:b]
                + "    - ansible.builtin.copy:\n        dest: \"{{ out }}\"\n"
                  "        content: \"{{ {'des': hm_el_snmp_des | default([]), 'pre': hm_preflight} | to_json }}\"\n")
        (d / "ansible/playbooks/t.yml").write_text(play)
        out = d / "out.json"
        extra = {"hm_el_zbx": {"stdout": packages}, "out": str(out),
                 "ansible_python_interpreter": sys.executable}
        if ack:
            extra["el_snmp_des_ack"] = True
        r = subprocess.run(["ansible-playbook", "-i", "zbx1,", str(d / "ansible/playbooks/t.yml"),
                            "-e", json.dumps(extra)], capture_output=True, text=True, timeout=300,
                           env=dict(os.environ, ANSIBLE_NOCOLOR="1", ANSIBLE_LOCALHOST_WARNING="0"))
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        return json.loads(out.read_text())

    def test_des_devices_of_this_poller(self):
        des = {"type": "snmp", "ip": "10.0.0.7", "snmp": {"version": "3", "securitylevel": "2", "privprotocol": "0"}}
        aes = {"type": "snmp", "ip": "10.0.0.8", "snmp": {"version": "3", "securitylevel": "2", "privprotocol": "1"}}
        disc = {"proxies": [{"name": "zbx1", "proxyid": "5"}],
                "hosts": {"nas1": {"proxyid": "0", "interfaces": [des]}, "nas2": {"proxyid": "0", "interfaces": [aes]},
                          "far1": {"proxyid": "5", "interfaces": [dict(des, ip="10.9.0.7")]}}}
        out = self.run_tasks(disc, "zabbix-server-pgsql")
        self.assertEqual(out["des"], ["nas1 (10.0.0.7)"])
        self.assertIn("Zabbix server on EL9 cannot poll SNMPv3 with DES privacy", out["pre"][0])
        self.assertIn("el_snmp_des_ack=true", out["pre"][0])
        self.assertEqual(self.run_tasks(disc, "zabbix-proxy-sqlite3")["des"], ["far1 (10.9.0.7)"])
        self.assertEqual(self.run_tasks(disc, "zabbix-server-pgsql", ack=True)["pre"], [])
        self.assertEqual(self.run_tasks(disc, ""), {"des": [], "pre": []})            # not a Zabbix server
        old = {"hosts": {"nas1": {"proxyid": "0", "interfaces": [{"type": "snmp", "ip": "10.0.0.7"}]}}}
        self.assertIn("no SNMP details", self.run_tasks(old, "zabbix-server-mysql")["pre"][0])
        self.assertIn("no discovery/zabbix.json", self.run_tasks(None, "zabbix-server-mysql")["pre"][0])


WIN_DIR = "C:\\Program Files\\Zabbix Agent 2"
WIN_MAIN, WIN_DROPIN = WIN_DIR + "\\zabbix_agent2.conf", WIN_DIR + "\\zabbix_agent2.d\\homelab-manager.conf"
# what the MSI writes (upstream src/go/conf/zabbix_agent2.win.conf with SERVER/SERVERACTIVE/HOSTNAME set), shortened
WIN_STOCK = ("# This is a configuration file for Zabbix agent 2 (Windows)\r\n"
             "# Server=\r\n\r\nServer=10.0.0.5\r\n\r\n# ServerActive=\r\nServerActive=10.0.0.5\r\n"
             "Hostname=WIN1\r\n# ListenPort=10050\r\nControlSocket=\\\\.\\pipe\\agent.sock\r\n"
             "# Include configuration files for plugins\r\nInclude=.\\zabbix_agent2.d\\plugins.d\\*.conf\r\n"
             "# Include=c:\\zabbix\\zabbix_agent2.conf.d\\*.conf\r\n")
WIN_PLAY = '''- hosts: all
  connection: local
  gather_facts: false
  tasks:
    - ansible.builtin.include_role:
        name: zabbix_agent2
        tasks_from: windows-settings
        public: true
    - ansible.builtin.copy:
        dest: "{{ out_dir }}/{{ inventory_hostname }}.json"
        content: "{{ {'settings': zbx_settings, 'main': zbx_win_main_new} | to_json }}"
      delegate_to: localhost
      check_mode: false
    - ansible.builtin.template:
        src: "{{ dropin_template }}"
        dest: "{{ out_dir }}/{{ inventory_hostname }}.conf"
      delegate_to: localhost
      check_mode: false
'''


@unittest.skipUnless(shutil.which("ansible-playbook"), "needs ansible-playbook")
class WindowsSettingsTests(unittest.TestCase):
    """Windows gets the Linux drop-in: Server, ServerActive, Hostname, ListenPort and TLS only with a PSK; those keys
    commented out of the MSI's zabbix_agent2.conf, one Include for the drop-ins (GitHub issues #332, #333)."""

    def setUp(self):
        self.d = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, self.d)
        (self.d / "ansible/playbooks").mkdir(parents=True)
        (self.d / "ansible/playbooks/t.yml").write_text(WIN_PLAY)
        (self.d / "out").mkdir()

    def run_role(self, files, agent=None, env=None):
        agent = {"version": "8.0", "server": "10.0.0.5", **(agent or {})}
        (self.d / "homelab.yaml").write_text(json.dumps(
            {"secrets": {"zbx-psk": {"kind": "env", "env": "TEST_ZBX_PSK"}},
             "zabbix": {"host_match": [{"pattern": "{host}.lab"}], "agent": agent}}))
        hv = {"ansible_python_interpreter": sys.executable, "out_dir": str(self.d / "out"),
              "dropin_template": str(ROLES / "zabbix_agent2/templates/homelab-manager.conf.j2"),
              "zbx_win_read": read(files)}
        (self.d / "inv.json").write_text(json.dumps({"all": {"hosts": {"win1": hv}}}))
        r = subprocess.run(["ansible-playbook", "-i", str(self.d / "inv.json"), str(self.d / "ansible/playbooks/t.yml")],
                           capture_output=True, text=True, timeout=300,
                           env=dict(os.environ, ANSIBLE_ROLES_PATH=str(ROLES), ANSIBLE_NOCOLOR="1",
                                    ANSIBLE_LOCALHOST_WARNING="0", **(env or {})))
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        out = json.loads((self.d / "out/win1.json").read_text())
        return out["settings"], out["main"], (self.d / "out/win1.conf").read_text()

    def test_stock_conf_keys_move_to_the_dropin(self):
        settings, main, dropin = self.run_role({WIN_MAIN: WIN_STOCK})
        self.assertEqual(settings, {"Server": "10.0.0.5", "ServerActive": "10.0.0.5", "Hostname": "win1.lab",
                                    "ListenPort": "10050"})
        lines = main.split("\r\n")
        self.assertTrue(main.endswith("\r\n") and "\n" not in main.replace("\r\n", ""))
        for k in ("Server", "ServerActive", "Hostname"):
            self.assertFalse([l for l in lines if re.match(rf"\s*{k}\s*=", l)], k)   # no key twice
        self.assertIn("# Server=10.0.0.5   (set in zabbix_agent2.d\\homelab-manager.conf)", lines)
        self.assertIn("Include=.\\zabbix_agent2.d\\plugins.d\\*.conf", lines)      # the MSI's other settings stay
        self.assertIn("ControlSocket=\\\\.\\pipe\\agent.sock", lines)
        self.assertEqual([l for l in lines if l.startswith("Include=")],
                         ["Include=.\\zabbix_agent2.d\\plugins.d\\*.conf",
                          "Include=C:\\Program Files\\Zabbix Agent 2\\zabbix_agent2.d\\*.conf"])
        self.assertIn("Hostname=win1.lab", dropin.splitlines())
        self.assertNotIn("TLS", dropin)                                              # no PSK, no TLS keys
        # the second run changes nothing
        _, again, _ = self.run_role({WIN_MAIN: main, WIN_DROPIN: dropin})
        self.assertEqual(again, main)

    def test_existing_include_is_not_added_twice(self):
        for inc in ("Include=.\\zabbix_agent2.d\\*.conf", "Include=C:\\Program Files\\Zabbix Agent 2\\zabbix_agent2.d\\",
                    "include = c:/program files/zabbix agent 2/zabbix_agent2.d/homelab-manager.conf"):
            _, main, _ = self.run_role({WIN_MAIN: WIN_STOCK + inc + "\r\n"})
            self.assertEqual(len([l for l in main.split("\r\n") if "zabbix_agent2.d" in l and "plugins.d" not in l
                                  and not l.startswith("#")]), 1, inc)

    def test_psk_sets_tls_keys_and_comments_them_out(self):
        conf = WIN_STOCK + "TLSConnect=unencrypted\r\nTLSAccept=unencrypted\r\n"
        settings, main, dropin = self.run_role({WIN_MAIN: conf}, agent={"psk_secret": "zbx-psk", "psk_identity": "lab"},
                                               env={"TEST_ZBX_PSK": "ab" * 32})
        self.assertEqual({k: settings[k] for k in ("TLSConnect", "TLSAccept", "TLSPSKIdentity", "TLSPSKFile")},
                         {"TLSConnect": "psk", "TLSAccept": "psk", "TLSPSKIdentity": "lab",
                          "TLSPSKFile": WIN_DIR + "\\zabbix_agent2.psk"})
        self.assertNotIn("ab" * 32, main + dropin + json.dumps(settings))              # the PSK only in its file
        self.assertIn("TLSAccept=psk", dropin.splitlines())
        self.assertFalse([l for l in main.split("\r\n") if l.startswith("TLS")])

    def test_tls_set_by_hand_moves_to_the_dropin(self):
        conf = WIN_STOCK + "TLSConnect=psk\r\nTLSAccept=psk\r\nTLSPSKIdentity=old\r\nTLSPSKFile=C:\\z\\k.psk\r\n"
        settings, main, dropin = self.run_role({WIN_MAIN: conf}, agent={"mode": "active"})
        self.assertEqual(settings["TLSPSKIdentity"], "old")
        self.assertEqual(settings["Server"], "")                       # active only: Server commented out, unset
        self.assertNotIn("Server=", [l[:7] for l in dropin.splitlines()])
        self.assertIn("TLSPSKFile=C:\\z\\k.psk", dropin.splitlines())
        self.assertFalse([l for l in main.split("\r\n") if re.match(r"(TLS|Server=)", l)])


WIN_PLAN_PLAY = '''- hosts: all
  connection: local
  gather_facts: false
  tasks:
    - ansible.builtin.include_role:
        name: zabbix_agent2
        tasks_from: windows-plan
        public: true
    - ansible.builtin.copy:
        dest: "{{ out_dir }}/{{ inventory_hostname }}.json"
        content: "{{ {'action': zbx_win_action, 'have': zbx_win_have, 'outdated': zbx_win_outdated} | to_json }}"
      delegate_to: localhost
      check_mode: false
'''
SHA = "ab" * 32


@unittest.skipUnless(shutil.which("ansible-playbook"), "needs ansible-playbook")
class WindowsPlanTests(unittest.TestCase):
    """tasks/windows-plan.yml: the MSI pin is needed only to install or upgrade; without one an installed agent is
    configured and an outdated one reported with the step to upgrade it (GitHub issue #334)."""

    def setUp(self):
        self.d = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, self.d)
        (self.d / "ansible/playbooks").mkdir(parents=True)
        (self.d / "ansible/playbooks/t.yml").write_text(WIN_PLAN_PLAY)
        (self.d / "homelab.yaml").write_text(json.dumps({"zabbix": {"agent": {"version": "8.0"}}}))
        (self.d / "out").mkdir()

    def plan(self, installed, pin=("", ""), check=False):
        """installed: the version -V prints (None: no zabbix_agent2.exe)."""
        hv = {"ansible_python_interpreter": sys.executable, "out_dir": str(self.d / "out"),
              "zbx_win_exe_stat": {"stat": {"exists": installed is not None}},
              "zbx_win_v": {"stdout": f"zabbix_agent2 (Zabbix) {installed}\nRevision 1"} if installed else {}}
        if pin[0]:
            hv["zabbix_agent_windows_version"] = pin[0]
        if pin[1]:
            hv["zabbix_agent_windows_sha256"] = pin[1]
        (self.d / "inv.json").write_text(json.dumps({"all": {"hosts": {"win1": hv}}}))
        f = self.d / "out/win1.json"
        f.unlink(missing_ok=True)
        r = subprocess.run(["ansible-playbook", "-i", str(self.d / "inv.json"), str(self.d / "ansible/playbooks/t.yml"),
                            *(["--check"] if check else [])], capture_output=True, text=True, timeout=300,
                           env=dict(os.environ, ANSIBLE_ROLES_PATH=str(ROLES), ANSIBLE_NOCOLOR="1",
                                    ANSIBLE_LOCALHOST_WARNING="0"))
        return r, (json.loads(f.read_text()) if f.exists() else None)

    def test_no_pin_and_an_installed_agent_configures(self):
        for check in (False, True):
            r, out = self.plan("8.0.2", check=check)
            self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
            self.assertEqual(out, {"action": "configure", "have": "8.0.2", "outdated": ""})
        self.assertEqual(self.plan("garbled")[1]["action"], "unknown")       # unreadable version: still configured

    def test_no_pin_and_no_agent_fails(self):
        r, out = self.plan(None)
        self.assertNotEqual(r.returncode, 0)
        self.assertIsNone(out)
        self.assertIn("win1: set zabbix_agent_windows_version (a full 8.0.x version) and zabbix_agent_windows_sha256",
                      r.stdout)
        self.assertIn("Nothing was installed.", r.stdout)
        self.assertNotIn("Or leave both unset", r.stdout)
        self.assertEqual(self.plan(None, pin=("8.0.3", SHA))[1]["action"], "install")

    def test_a_partial_or_malformed_pin_fails(self):
        for pin in (("8.0.3", ""), ("", SHA), ("8.0", SHA), ("7.4.6", SHA), ("8.0.3", "abc")):
            r, out = self.plan("7.4.6", pin=pin)
            self.assertNotEqual(r.returncode, 0, pin)
            self.assertIsNone(out, pin)
            self.assertIn("Or leave both unset: the installed agent is then configured", r.stdout, pin)

    def test_pin_upgrades_keeps_or_leaves_newer(self):
        self.assertEqual(self.plan("7.4.6", pin=("8.0.3", SHA))[1], {"action": "upgrade", "have": "7.4.6",
                                                                     "outdated": ""})
        self.assertEqual(self.plan("8.0.3", pin=("8.0.3", SHA.upper()))[1]["action"], "current")
        self.assertEqual(self.plan("8.0.5", pin=("8.0.3", SHA))[1]["action"], "newer")

    def test_outdated_agent_is_reported_with_the_step(self):
        for check in (False, True):
            out = self.plan("7.4.6", check=check)[1]
            self.assertEqual(out["action"], "configure")
            self.assertEqual(out["outdated"], "older than the server (8.0): to upgrade it, set "
                             "zabbix_agent_windows_version and zabbix_agent_windows_sha256 in group_vars/windows.yml"
                             ' (references/monitoring.md "Agent 2")')
        self.assertEqual(self.plan("8.0.0")[1]["outdated"], "")
        self.assertEqual(self.plan("8.2.1")[1]["outdated"], "")                 # newer than the server's line
        text = (ROLES / "zabbix_agent2/tasks/windows.yml").read_text()
        result = text[text.index("- name: Result\n"):]
        self.assertIn("(' (' ~ zbx_win_outdated ~ ')') if zbx_win_outdated", result)
        self.assertNotIn("when:", result)                                      # printed in check mode too


class WindowsRoleTextTests(unittest.TestCase):
    """tasks/windows.yml: the PSK never reaches the MSI or the log, the configuration is tested before the restart,
    and an upgrade is reported in check mode and configured again in the same run (GitHub issues #332, #333)."""
    def setUp(self):
        self.text = (ROLES / "zabbix_agent2/tasks/windows.yml").read_text()
        self.plan = (ROLES / "zabbix_agent2/tasks/windows-plan.yml").read_text()

    def task(self, name):
        a = self.text.index(f"- name: {name}\n")
        b = self.text.find("- name: ", a + 10)
        return self.text[a:b if b > 0 else None]

    def test_psk_written_with_no_log_and_never_an_msi_property(self):
        psk = self.task("PSK")
        self.assertIn("no_log: true", psk)
        self.assertIn("lookup('ansible.builtin.env', zbx_psk_env)", psk)
        msi = self.task("Zabbix Agent 2")
        self.assertNotRegex(msi, r"(?i)psk|tls")
        self.assertIn("ansible.windows.win_acl_inheritance", self.text)
        self.assertEqual(self.text.count("lookup('ansible.builtin.env'"), 1)

    def test_tested_before_restart_and_checked_after(self):
        self.assertLess(self.text.index('"-T"]'), self.text.index("ansible.builtin.meta: flush_handlers"))
        self.assertLess(self.text.index("ansible.builtin.meta: flush_handlers"), self.text.index('"agent.ping"]'))
        handlers = (ROLES / "zabbix_agent2/handlers/main.yml").read_text()
        self.assertIn("- name: Restart Zabbix Agent 2 (Windows)", handlers)
        self.assertEqual(self.text.count("notify: Restart Zabbix Agent 2 (Windows)"), 3)

    def test_upgrade_reported_and_reconfigured(self):
        self.assertIn("would upgrade Zabbix Agent 2 ' ~ zbx_win_have ~ ' → ' ~ zabbix_agent_windows_version", self.text)
        self.assertIn("zbx_win_have is version(zabbix_agent_windows_version, '<')", self.plan)
        self.assertIn("include_tasks: windows-plan.yml", self.text)
        block = self.text[self.text.index("- name: Install or upgrade\n"):self.text.index("# --- configure")]
        self.assertIn("include_tasks: windows-settings.yml", block)       # the installer's new file, same run
        self.assertIn("zabbix_agent_windows_sha256 | string is match('^[0-9a-fA-F]{64}$')", self.plan)


class OldAgentHintTests(unittest.TestCase):
    """The report's "Agents older than the server" hint names both upgrade paths (GitHub issue #340)."""
    def test_hint_names_linux_flag_and_windows_pin(self):
        text = (SCRIPTS / "zbx_reports.py").read_text()
        hint = text[text.index('section("Agents older than the server"'):]
        hint = hint[:hint.index("\n    section(")]
        self.assertIn("on Linux \"\n            \"`-e zabbix_agent_upgrade=true`", hint)
        self.assertIn("on Windows a newer zabbix_agent_windows_version", hint)
        self.assertNotIn("upgrades them", hint)
        doc = (SCRIPTS.parent / "references/monitoring.md").read_text()
        self.assertIn("- **Linux upgrade**:", doc)
        self.assertIn("`--check -l <hosts> -e zabbix_agent_upgrade=true`", doc)


class ReleaseUpgradeHintTests(unittest.TestCase):
    """A release upgrade leaves HostMetadata naming the old release: the summary of each dist-upgrade playbook names
    zabbix-agent2.yml for hosts the role set up, and zabbix-agent2.yml counts the values it kept (GitHub issue #303)."""
    def test_dist_upgrade_summaries_name_the_role(self):
        pbs = SCRIPTS.parent / "assets/repo-template/ansible/playbooks"
        for name in ("dist-upgrade-el.yml", "dist-upgrade-debian.yml", "dist-upgrade-ubuntu.yml"):
            text = (pbs / name).read_text()
            result = text[text.index("    - name: Result\n"):]
            self.assertIn("path: /etc/zabbix/zabbix_agent2.d/homelab-manager.conf\n      register: hm_zbx_dropin",
                          text, name)
            self.assertIn("{{ ('zabbix-agent2.yml -l ' ~ inventory_hostname ~ ': HostMetadata follows the new release",
                          result, name)
            self.assertIn("if hm_zbx_dropin.stat.exists", result, name)
        play = (pbs / "zabbix-agent2.yml").read_text()
        self.assertIn("hostvars[h].zbx_metadata_differs | default(false) | bool", play)
        self.assertIn("keep a HostMetadata that differs from the pattern", play)


class TemplateEscapesTests(unittest.TestCase):
    """Ansible protects backslashes only inside {{ }}: in a {% %} statement '\\1' becomes a control character, and
    join('\\n') in a YAML block scalar writes a literal backslash-n (GitHub issue #234)."""
    def test_no_unprotected_escapes(self):
        bad = []
        for f in sorted((SCRIPTS.parent / "assets/repo-template/ansible").rglob("*.yml")):
            for n, line in enumerate(f.read_text().splitlines(), 1):
                code = "" if line.lstrip().startswith("#") else line.split("{#", 1)[0]
                if re.search(r"\{%.*'\\[0-9]'", code) or re.search(r"join\('\\n'\)", code):
                    bad.append(f"{f.name}:{n}: {line.strip()}")
        self.assertEqual(bad, [])


if __name__ == "__main__":
    unittest.main()
