"""What check-updates.yml reports as information, never as a security finding: a KVM guest whose hardware clock is
read as local time (GitHub issue #366)."""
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


class OverviewTests(unittest.TestCase):
    def test_hardware_clock_is_information(self):
        text = health({"web1": {"pending": 0, "rtc_local_time": True}, "web2": {"pending": 0}})
        self.assertIn("Updates: 2 of 2 checked hosts up to date", text)      # nothing pending because of it
        self.assertRegex(text, r"Hardware clock read as local time \(information; .*`hm_time_rtc_utc: true` sets it\): web1\.")
        self.assertNotIn("Hardware clock", health({"web2": {"pending": 0}}))


if __name__ == "__main__":
    unittest.main()
