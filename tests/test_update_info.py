"""What check-updates.yml reports as information, never as a security finding: a KVM guest whose hardware clock is
read as local time (GitHub issue #366), and ZFS pools with features left to enable (GitHub issue #368)."""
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

sys.path.insert(0, str(SCRIPTS))
import overview  # noqa: E402

PBS = SCRIPTS.parent / "assets/repo-template/ansible/playbooks"


def yaml(path: Path):
    return json.loads(subprocess.run(["yq", "-o=json", ".", str(path)], capture_output=True, text=True,
                                     check=True).stdout)


def linux_tasks() -> list:
    play = next(p for p in yaml(PBS / "check-updates.yml") if p.get("name") == "Pending updates on Linux")
    return next(t for t in play["tasks"] if t.get("name") == "Check")["block"]


def health(hosts: dict) -> str:
    docs = {"updates.json": {"hosts": hosts}, "bmc.json": {}, "routeros.json": {}, "security.json": {}}
    return "\n".join(overview.health({}, Path(tempfile.gettempdir()), docs, {}, []))


class FakeHost(unittest.TestCase):
    """Runs tasks on this Mac with stub programs first in PATH."""

    def setUp(self):
        self.d = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, self.d)
        (self.d / "bin").mkdir()

    def stub(self, name: str, body: str):
        f = self.d / "bin" / name
        f.write_text("#!/bin/sh\n" + body)
        f.chmod(0o755)

    def env(self) -> dict:
        return dict(os.environ, FAKE=str(self.d), PATH=f"{self.d / 'bin'}:{os.environ['PATH']}", ANSIBLE_NOCOLOR="1",
                    ANSIBLE_LOCALHOST_WARNING="false", ANSIBLE_INVENTORY_UNPARSED_WARNING="false")

    def play(self, tasks: list, out: str, play_vars: dict | None = None, check: bool = False) -> str:
        """The value of the template `out` after the tasks."""
        (self.d / "t.yml").write_text(json.dumps([{
            "hosts": "localhost", "connection": "local", "gather_facts": False, "vars": play_vars or {},
            "tasks": [*tasks, {"ansible.builtin.copy": {"dest": str(self.d / "out"), "content": out},
                               "check_mode": False}]}]))
        r = subprocess.run(["ansible-playbook", "t.yml", *(["--check"] if check else [])], cwd=self.d, env=self.env(),
                           capture_output=True, text=True, timeout=300)
        self.assertEqual(r.returncode, 0, r.stdout[-3000:] + r.stderr[-1000:])
        return (self.d / "out").read_text()


@unittest.skipUnless(shutil.which("ansible-playbook") and shutil.which("yq"), "needs ansible-playbook and yq")
class HardwareClockTests(FakeHost):  # GitHub issue #366
    def test_only_a_kvm_guest_with_local_time_is_named(self):
        tasks = [t for t in linux_tasks() if "ardware clock" in t.get("name", "")]
        self.assertEqual(len(tasks), 2)
        for answer, kind, role, want in (("yes", "kvm", "guest", True), ("no", "kvm", "guest", False),
                                         ("yes", "kvm", "host", False), ("yes", "lxc", "guest", False)):
            with self.subTest(answer=answer, kind=kind, role=role):
                self.stub("timedatectl", f"echo {answer}\n")
                out = json.loads(self.play(
                    [{"ansible.builtin.set_fact": {"update_summary": {"pending": 0}}}, *tasks],
                    "{{ update_summary | to_json }}",
                    {"ansible_facts": {"virtualization_type": kind, "virtualization_role": role}}))
                self.assertEqual(out, {"pending": 0, "rtc_local_time": True} if want else {"pending": 0})


HEAD = """This system supports ZFS pool feature flags.

All pools are formatted using feature flags.

"""
NONE_LEFT = HEAD + "\nEvery feature flags pool has all supported and requested features enabled.\n"
SOME = HEAD + """
Some supported features are not enabled on the following pools. Once a
feature is enabled the pool may become incompatible with software
that does not support the feature. See zpool-features(7) for details.

Note that the pool 'compatibility' feature can be used to inhibit
feature upgrades.

Features marked with (*) are not applied automatically on upgrade, and
must be applied explicitly with zpool-set(7).

POOL  FEATURE
---------------
{}

"""
FAKE_ZPOOL = """[ "$#" = 1 ] && [ "$1" = upgrade ] && { cat "$FAKE/upgrade"; exit "$(cat "$FAKE/rc")"; }
[ "$1" = get ] && { printf 'rpool\\trpool/ROOT/pve-1\\ntank\\t-\\ndata\\t-\\n'; exit 0; }
echo "$*" >> "$FAKE/wrong"; exit 9
"""


@unittest.skipUnless(shutil.which("ansible-playbook") and shutil.which("yq"), "needs ansible-playbook and yq")
class ZfsUpgradeTests(FakeHost):  # GitHub issue #368
    KERNELS = {"6.14.11-4-pve": "2.3.4-pve1", "6.17.2-1-pve": "2.4.2-pve1", "7.0.2-1-pve": "2.4.10-pve1"}

    def zfs(self, listing: str, rc: int = 0, kernels: dict | None = None, check: bool = False) -> tuple[dict, str]:
        """(hm_zfs_upgrade, hm_zfs_upgrade_text) of tasks/zfs-upgrade.yml for this `zpool upgrade` output."""
        (self.d / "upgrade").write_text(listing)
        (self.d / "rc").write_text(str(rc))
        self.stub("zpool", FAKE_ZPOOL)
        self.stub("zfs", "printf 'zfs-2.4.2-pve1\\nzfs-kmod-2.4.2-pve1\\n'\n")
        shutil.rmtree(self.d / "modules", ignore_errors=True)
        cases = ""
        for k, v in (self.KERNELS if kernels is None else kernels).items():
            (self.d / "modules" / k).mkdir(parents=True)
            cases += f"  {k}) echo {v} ;;\n" if v else ""
        self.stub("modinfo", f'case "$2" in\n{cases}  *) echo "modinfo: ERROR" >&2; exit 1 ;;\nesac\n')
        tasks = yaml(PBS / "tasks/zfs-upgrade.yml")
        self.assertIn("/lib/modules/*/", tasks[0]["ansible.builtin.shell"])
        tasks[0]["ansible.builtin.shell"] = tasks[0]["ansible.builtin.shell"].replace("/lib/modules/", f"{self.d}/modules/")
        got = json.loads(self.play(tasks, "{{ [hm_zfs_upgrade, hm_zfs_upgrade_text] | to_json }}", check=check))
        self.assertFalse((self.d / "wrong").exists(), "zpool ran with something else than a listing")
        return got[0], got[1]

    def test_nothing_to_report(self):
        only_star = SOME.format("rpool\n      dynamic_gang_header(*)")
        for listing in ("no pools available\n", NONE_LEFT, only_star, only_star.replace("rpool", "tank\n      a(*)\nrpool")):
            with self.subTest(listing=listing[-60:]):
                self.assertEqual(self.zfs(listing), ({}, ""))

    def test_mix_of_pools_and_features(self):
        listing = SOME.format("rpool\n      block_cloning\n      dynamic_gang_header(*)\n      physical_rewrite\n"
                              "tank\n      dynamic_gang_header(*)\ndata\n      raidz_expansion")
        for check in (False, True):     # patch-proxmox-node.yml --check reads it too
            data, text = self.zfs(listing, check=check)
            self.assertEqual(data, {
                "pools": [{"pool": "rpool", "boot": True, "features": ["block_cloning", "physical_rewrite"]},
                          {"pool": "data", "boot": False, "features": ["raidz_expansion"]}],
                "older_kernels": [{"kernel": "6.14.11-4-pve", "zfs": "2.3.4-pve1"}]})   # 2.4.10 is newer than 2.4.2
        self.assertEqual(text, "Optional: ZFS pools with features left to enable: rpool (the node boots from it): "
                         "block_cloning, physical_rewrite; data: raidz_expansion. Installed kernels with an older ZFS "
                         "module, which may not support them: 6.14.11-4-pve (ZFS 2.3.4-pve1). zpool upgrade <pool> "
                         "can't be undone: only with the user's yes")
        data, text = self.zfs(listing, kernels={"6.17.2-1-pve": "2.4.2-pve1", "6.8.0-1-pve": ""})   # no zfs module: left out
        self.assertEqual(data["older_kernels"], [])
        self.assertNotIn("Installed kernels", text)

    def test_a_failed_listing_is_reported_and_fails_nothing(self):
        data, text = self.zfs("", rc=1)
        self.assertEqual(list(data), ["error"])
        self.assertTrue(text.startswith("ZFS pool features not checked: "), text)

    def test_host_without_zfs(self):
        tasks = yaml(PBS / "tasks/zfs-upgrade.yml")
        if shutil.which("zpool"):
            self.skipTest("zpool installed here")
        self.assertEqual(json.loads(self.play(tasks, "{{ [hm_zfs_upgrade, hm_zfs_upgrade_text] | to_json }}")), [{}, ""])

    def test_playbooks_use_it(self):
        tasks = linux_tasks()
        names = [t.get("name") for t in tasks]
        inc = tasks[names.index("ZFS pools with features left to enable")]
        self.assertEqual(inc["ansible.builtin.include_tasks"], "tasks/zfs-upgrade.yml")
        self.assertIn("groups['proxmox_nodes']", inc["when"])
        self.assertLess(names.index("Summarise"), names.index("ZFS pool features (information)"))
        node = (PBS / "patch-proxmox-node.yml").read_text()
        self.assertLess(node.index("- name: Guests after patching"), node.index("include_tasks: tasks/zfs-upgrade.yml"))
        self.assertLess(node.index("include_tasks: tasks/zfs-upgrade.yml"), node.index("- name: Result"))
        result = next(x for x in yaml(PBS / "patch-proxmox-node.yml")[-1]["post_tasks"] if x.get("name") == "Result")
        facts = {"pve_node": "pve1", "pve_upgrade": {"changed": True}, "needs_reboot": False, "hm_do_reboot": False,
                 "by_action": {}, "plan": {"stop_order": []}, "plan_keep": []}
        write = {"vars": result["vars"], "ansible.builtin.copy": {"dest": str(self.d / "msg"),
                                                                  "content": result["ansible.builtin.debug"]["msg"]}}
        for text, want in (("Optional: ZFS pools …", "new_failed_units=[]. Optional: ZFS pools …"), ("", "new_failed_units=[]")):
            self.play([write], "x", {**facts, "hm_zfs_upgrade_text": text})
            self.assertTrue((self.d / "msg").read_text().endswith(want), (self.d / "msg").read_text())


class OverviewTests(unittest.TestCase):
    def test_zfs_upgrade_is_information(self):
        z = {"pools": [{"pool": "rpool", "boot": True, "features": ["a", "b"]},
                       {"pool": "tank", "boot": False, "features": ["c|d"]}],
             "older_kernels": [{"kernel": "6.14.11-4-pve", "zfs": "2.3.4-pve1"}]}
        hosts = {"pve1": {"pending": 0, "zfs_upgrade": z}, "pve2": {"pending": 0, "zfs_upgrade": {}},
                 "pve3": {"pending": 0, "zfs_upgrade": {"error": "boom"}}}
        text = health(hosts)
        self.assertIn("Updates: 3 of 3 checked hosts up to date", text)
        self.assertIn("ZFS pools with features left to enable (optional;", text)
        self.assertIn("- pve1: rpool (the node boots from it): a, b; tank: c\\|d. Installed kernels that may not support "
                      "them: 6.14.11-4-pve (ZFS 2.3.4-pve1)", text)
        self.assertIn("- pve3: not checked (boom)", text)
        self.assertNotIn("- pve2", text)
        self.assertNotIn("ZFS pools", health({"pve2": {"pending": 0, "zfs_upgrade": {}}}))
        docs = {"updates.json": {"hosts": hosts}, "bmc.json": {}, "routeros.json": {}, "security.json": {}}
        self.assertFalse([w for w in overview.glance_warnings(docs, {}, {}) if "ZFS" in w])   # no warning

    def test_hardware_clock_is_information(self):
        text = health({"web1": {"pending": 0, "rtc_local_time": True}, "web2": {"pending": 0}})
        self.assertIn("Updates: 2 of 2 checked hosts up to date", text)      # nothing pending because of it
        self.assertRegex(text, r"Hardware clock read as local time \(information; .*`hm_time_rtc_utc: true` sets it\): web1\.")
        self.assertNotIn("Hardware clock", health({"web2": {"pending": 0}}))


if __name__ == "__main__":
    unittest.main()
