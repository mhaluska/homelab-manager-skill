"""The configuration management roles of setting classes users … files (GitHub issue #249): every role has the
layout of the contract (defaults, OS family vars, handlers, meta, README, Molecule scenario), defines the contract's
variables with empty defaults, and changes nothing on a host when its data is empty."""
import json
import os
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from helpers import SCRIPTS  # noqa: E402

ROLES = SCRIPTS.parent / "assets/repo-template/ansible/roles"
FAMILIES = ("Debian", "RedHat", "Suse", "Alpine", "Archlinux")
# setting class → the variables the contract requires (roles may add more)
CONTRACT = {
    "users": ["hm_users_users", "hm_users_groups", "hm_users_sudo_rules", "hm_users_root_ssh"],
    "packages": ["hm_packages_present", "hm_packages_absent", "hm_packages_pinned", "hm_packages_repos"],
    "services": ["hm_services", "hm_services_units", "hm_services_timers", "hm_services_cron"],
    "time": ["hm_time_servers", "hm_time_timezone"],
    "resolver": ["hm_resolver_nameservers", "hm_resolver_search", "hm_resolver_hosts"],
    "kernel": ["hm_kernel_sysctl", "hm_kernel_modules", "hm_kernel_limits"],
    "locale": ["hm_locale_lang", "hm_locale_extra"],
    "logging": ["hm_logging_journald", "hm_logging_forward", "hm_logging_logrotate"],
    "autoupdates": ["hm_autoupdates_enabled", "hm_autoupdates_policy"],
    "files": ["hm_files", "hm_files_directories"],
}
LAYOUT = ["defaults/main.yml", "tasks/main.yml", "handlers/main.yml", "meta/main.yml", "README.md",
          "molecule/default/molecule.yml", "molecule/default/converge.yml", "molecule/default/verify.yml",
          "vars/default.yml", *(f"vars/{f}.yml" for f in FAMILIES)]


def yaml(path: Path):
    out = subprocess.run(["yq", "-o=json", ".", str(path)], capture_output=True, text=True, check=True).stdout
    return json.loads(out) if out.strip() else None


class LayoutTests(unittest.TestCase):
    def test_every_role_has_the_contract_layout(self):
        for cls in CONTRACT:
            for rel in LAYOUT:
                with self.subTest(role=f"hm_{cls}", file=rel):
                    self.assertTrue((ROLES / f"hm_{cls}" / rel).is_file())

    def test_os_vars_are_loaded_most_specific_first(self):
        for cls in CONTRACT:
            text = (ROLES / f"hm_{cls}/tasks/main.yml").read_text()
            with self.subTest(role=f"hm_{cls}"):
                self.assertIn("ansible.builtin.first_found", text)
                order = [text.index(s) for s in (
                    "{{ ansible_facts.distribution }}-{{ ansible_facts.distribution_major_version }}.yml",
                    "{{ ansible_facts.distribution }}.yml", "{{ ansible_facts.os_family }}.yml", "default.yml")]
                self.assertEqual(order, sorted(order))

    def test_readme_names_every_contract_variable(self):
        for cls, names in CONTRACT.items():
            text = (ROLES / f"hm_{cls}/README.md").read_text()
            for name in names:
                with self.subTest(var=name):
                    self.assertIn(f"`{name}`", text)

    def test_locale_skips_langpacks_with_all_langpacks(self):
        """glibc-all-langpacks provides no glibc-langpack-<language> name: with it, no langpack install (#299)."""
        text = (ROLES / "hm_locale/tasks/main.yml").read_text()
        check = text.split("- name: Is glibc-all-langpacks installed?", 1)[1].split("- name: ", 1)[0]
        for part in ("rpm -q glibc-all-langpacks", "check_mode: false", "changed_when: false", "failed_when: false"):
            self.assertIn(part, check)
        self.assertIn("hm_locale_os_method == 'langpack' and hm_locale_all_langpacks.rc | default(1) != 0", text)
        self.assertIn("glibc-all-langpacks", (ROLES / "hm_locale/README.md").read_text())

    def test_no_real_addresses_in_samples(self):
        """Samples use documentation addresses (192.0.2.0/24) and example.com, never site data."""
        import re
        private = re.compile(r"\b(10\.\d+\.\d+\.\d+|192\.168\.\d+\.\d+|172\.(1[6-9]|2\d|3[01])\.\d+\.\d+)\b")
        for cls in CONTRACT:
            for p in (ROLES / f"hm_{cls}").rglob("*"):
                if p.is_file():
                    with self.subTest(file=str(p.relative_to(ROLES))):
                        self.assertIsNone(private.search(p.read_text()))


@unittest.skipUnless(shutil.which("yq"), "needs yq")
class DefaultsTests(unittest.TestCase):
    def test_contract_variables_are_defined_and_empty(self):
        for cls, names in CONTRACT.items():
            defaults = yaml(ROLES / f"hm_{cls}/defaults/main.yml")
            for name in names:
                with self.subTest(var=name):
                    self.assertIn(name, defaults)
                    self.assertIn(defaults[name], ([], {}, None), "an empty default keeps the role a no-op")

    def test_variables_carry_the_role_prefix(self):
        for cls, names in CONTRACT.items():
            role = f"hm_{cls}"
            for f in ["defaults/main.yml", *(f"vars/{v}.yml" for v in (*FAMILIES, "default"))]:
                for name in yaml(ROLES / role / f) or {}:
                    with self.subTest(role=role, file=f, var=name):
                        self.assertTrue(name in names or name.startswith(role + "_"))
                        if f.startswith("vars/"):   # vars/ wins over inventory: internal names only
                            self.assertTrue(name.startswith(role + "_os_"))

    def test_meta_has_no_role_dependencies(self):
        for cls in CONTRACT:
            meta = yaml(ROLES / f"hm_{cls}/meta/main.yml")
            with self.subTest(role=f"hm_{cls}"):
                self.assertEqual(meta["galaxy_info"]["role_name"], f"hm_{cls}")
                self.assertEqual(meta["dependencies"], [])

    def test_molecule_runs_systemd_images_from_the_environment(self):
        for cls in CONTRACT:
            mol = yaml(ROLES / f"hm_{cls}/molecule/default/molecule.yml")
            with self.subTest(role=f"hm_{cls}"):
                self.assertEqual(mol["driver"]["name"], "docker")
                p = mol["platforms"][0]
                self.assertEqual(p["image"], "${MOLECULE_IMAGE:-geerlingguy/docker-debian12-ansible:latest}")
                self.assertTrue(p["privileged"])
                self.assertEqual(p["cgroupns_mode"], "host")
                self.assertIn("/sys/fs/cgroup:/sys/fs/cgroup:rw", p["volumes"])
                self.assertEqual(p["command"], "")
                seq = mol["scenario"]["test_sequence"]
                self.assertLess(seq.index("check"), seq.index("converge"), "a check run on the fresh host first")
                self.assertIn("idempotence", seq)


PLAY = """- hosts: all
  connection: local
  gather_facts: false
  roles:
{roles}
"""


@unittest.skipUnless(shutil.which("ansible-playbook"), "needs ansible-playbook")
class EmptyDataTests(unittest.TestCase):
    def test_empty_data_changes_nothing(self):
        """All ten roles in check mode with their defaults: nothing changes, nothing fails, nothing is skipped
        for a missing OS (vars/default.yml covers unknown families such as this Mac)."""
        with tempfile.TemporaryDirectory() as tmp:
            pb = Path(tmp, "play.yml")
            pb.write_text(PLAY.format(roles="".join(f"    - hm_{c}\n" for c in CONTRACT)))
            env = dict(os.environ, ANSIBLE_ROLES_PATH=str(ROLES), ANSIBLE_NOCOLOR="1",
                       ANSIBLE_LOCALHOST_WARNING="false", ANSIBLE_INVENTORY_UNPARSED_WARNING="false")
            r = subprocess.run(["ansible-playbook", "-i", "localhost,", "--check", str(pb)], cwd=tmp, env=env,
                               capture_output=True, text=True)
            self.assertEqual(r.returncode, 0, r.stdout[-3000:] + r.stderr[-2000:])
            recap = r.stdout[r.stdout.index("PLAY RECAP"):]
            self.assertIn("changed=0", recap)
            self.assertIn("failed=0", recap)


FAKE_TIMEDATECTL = """#!/bin/sh
case "$1" in
  show) [ -f "$FAKE/state" ] || { echo "Unknown operation show" >&2; exit 1; }; cat "$FAKE/state" ;;
  *) echo "$*" >> "$FAKE/calls"; sed 's/LocalRTC=yes/LocalRTC=no/' "$FAKE/state" > "$FAKE/s"; mv "$FAKE/s" "$FAKE/state" ;;
esac
"""


@unittest.skipUnless(shutil.which("ansible-playbook"), "needs ansible-playbook")
class HardwareClockTests(unittest.TestCase):  # GitHub issue #366
    def setUp(self):
        self.d = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, self.d)
        (self.d / "bin").mkdir()
        (self.d / "bin/timedatectl").write_text(FAKE_TIMEDATECTL)
        (self.d / "bin/timedatectl").chmod(0o755)

    def play(self, *args, state=None, container=False, rtc=True):
        """hm_time against a fake timedatectl: (output, the changing calls it got)."""
        if state is not None:
            (self.d / "state").write_text(state)
        tech = ["container", "lxc"] if container else ["kvm"]
        (self.d / "play.yml").write_text(json.dumps([{
            "hosts": "all", "connection": "local", "gather_facts": False,
            "vars": {"hm_time_rtc_utc": rtc, "ansible_facts": {
                "os_family": "Debian", "distribution": "Debian", "distribution_major_version": "13",
                "virtualization_type": tech[-1], "virtualization_tech_guest": tech}},
            "roles": ["hm_time"]}]))
        env = dict(os.environ, FAKE=str(self.d), PATH=f"{self.d / 'bin'}:{os.environ['PATH']}", ANSIBLE_NOCOLOR="1",
                   ANSIBLE_ROLES_PATH=str(ROLES), ANSIBLE_LOCALHOST_WARNING="false",
                   ANSIBLE_INVENTORY_UNPARSED_WARNING="false")
        r = subprocess.run(["ansible-playbook", "-i", "localhost,", "play.yml", *args], cwd=self.d, env=env,
                           capture_output=True, text=True, timeout=300)
        self.assertEqual(r.returncode, 0, r.stdout[-3000:] + r.stderr[-1000:])
        calls = self.d / "calls"
        got = calls.read_text().splitlines() if calls.exists() else []
        calls.unlink(missing_ok=True)
        return r.stdout, got

    def test_local_rtc_is_set_to_utc_once(self):
        local = "LocalRTC=yes\nNTPSynchronized=yes\n"
        out, calls = self.play("--check", state=local)
        self.assertEqual(calls, [])
        self.assertIn("a run without --check sets it to UTC", out)
        self.assertIn("changed=1", out)                       # config_plan.py counts it as drift
        out, calls = self.play()
        self.assertEqual(calls, ["set-local-rtc 0"])
        self.assertIn("changed=1", out)
        out, calls = self.play()                              # idempotent
        self.assertEqual(calls, [])
        self.assertIn("changed=0", out)
        self.assertNotIn("skipped, ", out)

    def test_left_alone_with_the_reason(self):
        for state, kw, reason in (
                ("LocalRTC=yes\nNTPSynchronized=no\n", {}, "not synchronised yet"),
                ("LocalRTC=yes\nNTPSynchronized=yes\n", {"container": True}, None),
                ("LocalRTC=yes\nNTPSynchronized=yes\n", {"rtc": False}, None),
                ("", {}, "timedatectl is missing or does not say")):
            with self.subTest(state=state, **kw):
                out, calls = self.play(state=state, **kw)
                self.assertEqual(calls, [])
                self.assertIn("changed=0", out)
                if reason:
                    self.assertIn(reason, " ".join(out.split()))
                else:
                    self.assertNotIn("hardware clock skipped", out)
        (self.d / "bin/timedatectl").unlink()                 # no timedatectl at all (e.g. Alpine)
        out, calls = self.play()
        self.assertIn("timedatectl is missing", out)
        self.assertIn("changed=0", out)

    def test_off_by_default_and_documented(self):
        self.assertIn("\nhm_time_rtc_utc: false\n", (ROLES / "hm_time/defaults/main.yml").read_text())
        readme = (ROLES / "hm_time/README.md").read_text()
        self.assertIn("| `hm_time_rtc_utc` | `false` |", readme)
        self.assertIn("Windows", readme)


APPEND_PLAY = """- hosts: all
  connection: local
  gather_facts: false
  tasks:
    - name: Render append per entry
      ansible.builtin.set_fact:
        out: "{{{{ out | default([]) + [{{'append': {expr}}}] }}}}"
      loop: {items}
    - name: Write the result
      ansible.builtin.copy:
        content: "{{{{ out | to_json }}}}"
        dest: "{dest}"
        mode: "0644"
"""


@unittest.skipUnless(shutil.which("ansible-playbook"), "needs ansible-playbook")
class UsersAppendTests(unittest.TestCase):
    def test_append_only_with_groups(self):
        """ansible.builtin.user needs groups when append is true: an entry without groups (keys only, e.g. root)
        sends no append (GitHub issue #295)."""
        import re
        text = (ROLES / "hm_users/tasks/main.yml").read_text()
        expr = re.search(r'^    append: "\{\{ (.+) \}\}"$', text, re.M).group(1)
        items = [{}, {"groups": ["a"]}, {"groups": ["a"], "groups_exclusive": True}, {"groups": []}]
        with tempfile.TemporaryDirectory() as tmp:
            pb, out = Path(tmp, "play.yml"), Path(tmp, "out.json")
            pb.write_text(APPEND_PLAY.format(expr=expr, items=json.dumps(items), dest=out))
            env = dict(os.environ, ANSIBLE_NOCOLOR="1", ANSIBLE_LOCALHOST_WARNING="false",
                       ANSIBLE_INVENTORY_UNPARSED_WARNING="false")
            r = subprocess.run(["ansible-playbook", "-i", "localhost,", str(pb)], cwd=tmp, env=env,
                               capture_output=True, text=True)
            self.assertEqual(r.returncode, 0, r.stdout[-3000:] + r.stderr[-2000:])
            # omit is dropped from the dict (newer ansible-core) or stays as its placeholder string
            got = [v.get("append", "omit") for v in json.loads(out.read_text())]
            got = ["omit" if str(v).startswith("__omit_place_holder__") else v for v in got]
        self.assertEqual(got, ["omit", True, False, True])


@unittest.skipUnless(shutil.which("ansible-playbook"), "needs ansible-playbook")
class SyntaxTests(unittest.TestCase):
    def test_molecule_playbooks_parse(self):
        env = dict(os.environ, ANSIBLE_ROLES_PATH=str(ROLES), ANSIBLE_NOCOLOR="1")
        pbs = [str(pb) for cls in CONTRACT for pb in sorted((ROLES / f"hm_{cls}/molecule/default").glob("*.yml"))
               if pb.name != "molecule.yml"]
        self.assertGreaterEqual(len(pbs), len(CONTRACT) * 2)
        # one call for all of them (16 s -> 1 s, GitHub issue #278); the error names the broken file
        r = subprocess.run(["ansible-playbook", "--syntax-check", "-i", "localhost,", *pbs],
                           env=env, capture_output=True, text=True)
        self.assertEqual(r.returncode, 0, r.stderr[-2000:])
        self.assertEqual(r.stdout.count("playbook: "), len(pbs), r.stdout[-2000:])   # every one was checked


if __name__ == "__main__":
    unittest.main()
