"""Repository invariants of the configuration-management roles hm_firewall, hm_fail2ban, hm_hardening,
hm_certificates, hm_mac, hm_storage and hm_backup (GitHub issue #249): the files the contract asks for, the contract
variables, role-prefixed names, no role dependencies, fully qualified modules from the allowed collections, no real
addresses, the hardening README covering every host finding of security_audit.py, and the exception patterns."""
import ipaddress
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from helpers import SCRIPTS  # noqa: E402

ROLES = SCRIPTS.parent / "assets/repo-template/ansible/roles"
FAMILIES = ("Debian", "RedHat", "Suse", "Alpine", "Archlinux", "default")
CONTRACT = {
    "hm_firewall": ["hm_firewall_backend", "hm_firewall_rules", "hm_firewall_management_sources"],
    "hm_fail2ban": ["hm_fail2ban_enabled", "hm_fail2ban_jails"],
    "hm_hardening": ["hm_hardening_os", "hm_hardening_ssh", "hm_hardening_os_vars", "hm_hardening_ssh_vars",
                     "hm_hardening_exceptions"],
    "hm_certificates": ["hm_certificates_ca_trust", "hm_certificates_acme"],
    "hm_mac": ["hm_mac_selinux_state", "hm_mac_selinux_booleans", "hm_mac_apparmor_profiles"],
    "hm_storage": ["hm_storage_mounts", "hm_storage_swap", "hm_storage_lvm", "hm_storage_filesystems"],
    "hm_backup": ["hm_backup_tool", "hm_backup_repositories", "hm_backup_paths", "hm_backup_excludes",
                  "hm_backup_schedule", "hm_backup_retention", "hm_backup_password_env"],
}
# the value each data variable must have by default, so that a host without data is left alone
EMPTY = {"hm_firewall_backend": "null", "hm_firewall_rules": "[]", "hm_fail2ban_enabled": "null",
         "hm_fail2ban_jails": "{}", "hm_hardening_os": "false", "hm_hardening_ssh": "false",
         "hm_certificates_ca_trust": "[]", "hm_certificates_acme": "[]", "hm_mac_selinux_state": "null",
         "hm_mac_selinux_booleans": "{}", "hm_mac_apparmor_profiles": "[]", "hm_storage_mounts": "[]",
         "hm_storage_swap": "null", "hm_storage_lvm": "[]", "hm_storage_filesystems": "[]", "hm_backup_tool": "null"}
COLLECTIONS = {"ansible.builtin", "ansible.posix", "community.general", "community.crypto", "devsec.hardening"}
SHORT_MODULES = ("command", "shell", "copy", "template", "package", "service", "systemd", "lineinfile",
                 "blockinfile", "apt", "dnf", "yum", "zypper", "apk", "pacman", "debug", "set_fact", "assert", "fail",
                 "include_tasks", "import_tasks", "include_role", "import_role", "include_vars", "slurp", "stat",
                 "mount", "seboolean", "selinux", "ufw", "firewalld", "filesystem", "lvg", "lvol")
DOC_NETS = [ipaddress.ip_network(n) for n in
            ("127.0.0.0/8", "0.0.0.0/32", "192.0.2.0/24", "198.51.100.0/24", "203.0.113.0/24", "255.255.255.0/24")]


def role_files(role, suffixes=(".yml", ".j2", ".md", ".pem", ".sh")):
    return [p for p in sorted((ROLES / role).rglob("*")) if p.is_file() and p.suffix in suffixes]


def top_keys(path):
    return re.findall(r"^([A-Za-z_][\w]*):", path.read_text(), re.M)


class RoleLayoutTests(unittest.TestCase):
    def test_contract_files(self):
        for role in CONTRACT:
            d = ROLES / role
            for rel in ["defaults/main.yml", "tasks/main.yml", "handlers/main.yml", "meta/main.yml", "README.md",
                        "molecule/default/molecule.yml", "molecule/default/converge.yml",
                        "molecule/default/verify.yml", *[f"vars/{f}.yml" for f in FAMILIES]]:
                self.assertTrue((d / rel).is_file(), f"{role}/{rel}")
            main = (d / "tasks/main.yml").read_text()
            self.assertIn("first_found", main, role)
            for part in ("ansible_facts.distribution", "ansible_facts.os_family", "default.yml"):
                self.assertIn(part, main, f"{role}: include_vars over {part}")

    def test_contract_variables_and_empty_defaults(self):
        for role, names in CONTRACT.items():
            keys = top_keys(ROLES / role / "defaults/main.yml")
            for name in names:
                self.assertIn(name, keys, f"{role}: {name} missing from defaults")
            text = (ROLES / role / "defaults/main.yml").read_text()
            for name, value in EMPTY.items():
                if name.startswith(role + "_"):
                    self.assertRegex(text, rf"(?m)^{name}: {re.escape(value)}\s*(#.*)?$", name)

    def test_variables_carry_the_role_prefix(self):
        for role in CONTRACT:
            for path in [ROLES / role / "defaults/main.yml", *sorted((ROLES / role / "vars").glob("*.yml"))]:
                for key in top_keys(path):
                    self.assertTrue(key.startswith(role + "_"), f"{path.relative_to(ROLES)}: {key}")

    def test_no_role_dependencies(self):
        for role in CONTRACT:
            meta = (ROLES / role / "meta/main.yml").read_text()
            self.assertIn("galaxy_info:", meta, role)
            self.assertIn("platforms:", meta, role)
            self.assertNotRegex(meta, r"(?m)^\s*-\s*(role:\s*)?hm_", role)
            m = re.search(r"(?m)^dependencies:(.*)$", meta)
            if m:
                self.assertEqual(m.group(1).strip(), "[]", role)

    def test_modules_are_fully_qualified_from_allowed_collections(self):
        key = re.compile(r"^(\s*)(-\s+)?([\w.]+):(\s|$)")
        for role in CONTRACT:
            for path in role_files(role, (".yml",)):
                if path.parent.name in ("defaults", "vars") or path.name == "molecule.yml":
                    continue
                rel = path.relative_to(ROLES)
                task_indent = None          # the indent of the keys of the task being read
                for n, line in enumerate(path.read_text().splitlines(), 1):
                    m = key.match(line)
                    if not m:
                        continue
                    indent = len(m.group(1)) + (len(m.group(2)) if m.group(2) else 0)
                    if m.group(2):
                        task_indent = indent
                    if indent != task_indent:
                        continue
                    name = m.group(3)
                    self.assertNotIn(name, SHORT_MODULES, f"{rel}:{n}: {name} without its collection")
                    if name.count(".") == 2:
                        self.assertIn(name.rsplit(".", 1)[0], COLLECTIONS, f"{rel}:{n}: {name}")

    def test_molecule_scenario(self):
        for role in CONTRACT:
            mol = (ROLES / role / "molecule/default/molecule.yml").read_text()
            for part in ("driver:", "docker", "MOLECULE_IMAGE:-geerlingguy/docker-debian12-ansible:latest",
                         "privileged: true", "cgroupns_mode: host", "/sys/fs/cgroup", "verifier:"):
                self.assertIn(part, mol, f"{role}: {part}")
            self.assertIn(f"role: {role}", (ROLES / role / "molecule/default/converge.yml").read_text().replace(
                f"name: {role}", f"role: {role}"), role)

    def test_no_real_addresses(self):
        ip = re.compile(r"(?<![\w.])(\d{1,3}(?:\.\d{1,3}){3})(?:/\d+)?(?![\w.])")
        for role in CONTRACT:
            for path in role_files(role):
                for addr in ip.findall(path.read_text()):
                    try:
                        a = ipaddress.ip_address(addr)
                    except ValueError:
                        continue
                    self.assertTrue(any(a in n for n in DOC_NETS), f"{path.relative_to(ROLES)}: {addr}")

    def test_secrets_are_not_logged(self):
        for path in [ROLES / "hm_backup/tasks/configure.yml", ROLES / "hm_storage/tasks/mounts.yml"]:
            text = path.read_text()
            self.assertIn("no_log: true", text, path.name)


class HardeningReadmeTests(unittest.TestCase):
    def test_every_host_finding_is_mapped(self):
        src = (SCRIPTS / "security_audit.py").read_text()
        body = src.split("def host_findings", 1)[1].split("\ndef ", 1)[0]
        ids = set(re.findall(r"\(\(f?\"([a-z0-9][a-z0-9-]*?)-?[{\"]", body))
        self.assertIn("ssh-password-auth", ids)
        self.assertGreater(len(ids), 15)
        readme = (ROLES / "hm_hardening/README.md").read_text()
        for fid in sorted(ids):
            self.assertIn(f"`{fid}", readme, f"hm_hardening/README.md does not map {fid}")

    def test_fixes_are_known(self):
        text = (ROLES / "hm_hardening/vars/main.yml").read_text()
        readme = (ROLES / "hm_hardening/README.md").read_text()
        for fid in ("ssh-password-auth", "ssh-empty-passwords", "ssh-x11-forwarding"):
            self.assertRegex(text, rf"(?m)^  {fid}:", fid)
            self.assertIn(fid, readme)


PLAY = """- hosts: all
  connection: local
  gather_facts: false
  vars_files:
    - {defaults}
    - {vars}
  tasks:
    - name: Write the result
      ansible.builtin.copy:
        content: "{{{{ {{'skip': hm_hardening_skip, 'fixes': hm_hardening_fixes, 'lines': hm_hardening_lines,
                      'expect': hm_hardening_setting_expect}} | to_json }}}}"
        dest: "{out}"
        mode: "0644"
"""


@unittest.skipUnless(shutil.which("ansible-playbook"), "needs ansible-playbook")
class HardeningExceptionTests(unittest.TestCase):
    """hm_hardening_exceptions and the audit's accept lists (with * and ? patterns) keep a fix off."""

    def run_vars(self, host_vars):
        d = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, d)
        role = ROLES / "hm_hardening"
        hv = {"ansible_python_interpreter": "auto_silent",
              "hm_hardening_fix": ["ssh-password-auth", "ssh-empty-passwords", "ssh-x11-forwarding"]}
        hv.update(host_vars)
        (d / "inv.json").write_text(json.dumps({"all": {"hosts": {"h1": hv}}}))
        # vars_files sit below inventory host vars, unlike role defaults; load the defaults first so host data wins
        play = PLAY.format(defaults=d / "defaults.yml", vars=role / "vars/main.yml", out=d / "out.json")
        defaults = "\n".join(line for line in (role / "defaults/main.yml").read_text().splitlines()
                             if not line.startswith(tuple(hv)))
        (d / "defaults.yml").write_text(defaults + "\n")
        (d / "t.yml").write_text(play)
        env = dict(os.environ, ANSIBLE_LOCALHOST_WARNING="0", ANSIBLE_INVENTORY_UNPARSED_WARNING="0",
                   ANSIBLE_NOCOLOR="1")
        r = subprocess.run(["ansible-playbook", "-i", str(d / "inv.json"), str(d / "t.yml")],
                           capture_output=True, text=True, env=env, timeout=300)
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        return json.loads((d / "out.json").read_text())

    def test_no_exceptions(self):
        out = self.run_vars({})
        self.assertEqual(out["fixes"], ["ssh-password-auth", "ssh-empty-passwords", "ssh-x11-forwarding"])

    def test_exceptions_and_accept_patterns(self):
        out = self.run_vars({"hm_hardening_exceptions": ["ssh-empty-passwords"],
                             "security_audit_accept_media": ["ssh-x11-*"]})
        self.assertEqual(out["fixes"], ["ssh-password-auth"])
        out = self.run_vars({"security_audit_accept": ["ssh-pass?ord-auth"]})
        self.assertEqual(out["fixes"], ["ssh-empty-passwords", "ssh-x11-forwarding"])
        out = self.run_vars({"security_audit_accept": ["ssh.password-auth"]})      # a dot is no wildcard
        self.assertIn("ssh-password-auth", out["fixes"])
        out = self.run_vars({"security_audit_accept": ["ssh-*"], "hm_hardening_honor_audit_accept": False})
        self.assertEqual(len(out["fixes"]), 3)

    def test_sshd_settings_follow_the_fixes(self):
        # more sshd keywords in the same drop-in, after the fix lines (sshd keeps the first value), yes/no for booleans
        out = self.run_vars({"hm_hardening_fix": ["ssh-empty-passwords"],
                             "hm_hardening_sshd_settings": {"MaxAuthTries": 3, "AddressFamily": "inet",
                                                            "AllowTcpForwarding": True, "PermitTunnel": False}})
        self.assertEqual(out["lines"], ["PermitEmptyPasswords no", "MaxAuthTries 3", "AddressFamily inet",
                                        "AllowTcpForwarding yes", "PermitTunnel no"])
        self.assertEqual(out["expect"], {"maxauthtries": "3", "addressfamily": "inet", "allowtcpforwarding": "yes",
                                         "permittunnel": "no"})
        self.assertEqual(self.run_vars({})["lines"][:1], ["PasswordAuthentication no"])

    def test_sshd_settings_may_not_repeat_a_fix(self):
        tasks = (ROLES / "hm_hardening/tasks/main.yml").read_text()
        self.assertIn("Settings that do not repeat a fix", tasks)
        self.assertIn("hm_hardening_sshd_settings | length > 0", tasks)



class HardeningIncludeTests(unittest.TestCase):
    """Without sshd_config.d the plan shows the block at the top of sshd_config, not a drop-in sshd would not read;
    hm_hardening_sshd_include adds the Include on request (GitHub issue #298)."""

    def setUp(self):
        self.ssh = (ROLES / "hm_hardening/tasks/ssh.yml").read_text()

    def task(self, name):
        return self.ssh.split(f"- name: {name}", 1)[1].split("\n    - name: ", 1)[0]

    def test_drop_in_only_where_sshd_reads_it(self):
        use = self.task("Drop-in or the top of sshd_config")
        self.assertIn("hm_hardening_include.rc == 0 or hm_hardening_include_added is changed", use)
        self.assertIn("(ansible_check_mode and hm_hardening_ssh | bool)", use)
        self.assertIn("when: hm_hardening_lines | length > 0 and hm_hardening_use_dropin | bool",
                      self.task("Finding fixes, read before every other file"))
        top = self.task("The same lines at the top of sshd_config (no sshd_config.d)")
        self.assertIn("when: not hm_hardening_use_dropin | bool or hm_hardening_top_there | bool", top)
        self.assertNotIn("ansible_check_mode", top)     # the plan shows the block too
        self.assertIn("validate: /usr/sbin/sshd -t -f %s", top)
        self.assertIn("the hm_hardening lines go to the top of sshd_config", self.task("No sshd_config.d here"))

    def test_include_on_request(self):
        self.assertRegex((ROLES / "hm_hardening/defaults/main.yml").read_text(),
                         r"(?m)^hm_hardening_sshd_include: false$")
        possible = self.task("Can sshd_config get the Include?")
        self.assertIn("hm_hardening_sshd_include | bool", possible)
        self.assertIn("is version('8.2', '>=')", possible)
        add = self.task("Sshd_config includes sshd_config.d (hm_hardening_sshd_include)")
        self.assertIn("line: Include /etc/ssh/sshd_config.d/*.conf", add)
        self.assertIn("validate: /usr/sbin/sshd -t -f %s", add)
        # the drop-ins that start to apply are listed before the Include goes in
        self.assertLess(self.ssh.index("- name: The drop-ins that start to apply"),
                        self.ssh.index("- name: Sshd_config includes sshd_config.d"))
        self.assertIn("`hm_hardening_sshd_include`", (ROLES / "hm_hardening/README.md").read_text())

    def test_no_include_scenario(self):
        d = ROLES / "hm_hardening/molecule/no-include"
        for f in ("molecule.yml", "prepare.yml", "converge.yml", "verify.yml"):
            self.assertTrue((d / f).is_file(), f)
        self.assertIn("No Include in sshd_config", (d / "prepare.yml").read_text())
        self.assertIn("not hm_hardening_verify_dropin.stat.exists", (d / "verify.yml").read_text())


if __name__ == "__main__":
    unittest.main()
