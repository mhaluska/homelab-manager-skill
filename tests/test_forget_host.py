"""Tests for forget_host.py: container, NAS-container and compliance records, and the discovery files it lists
(GitHub issue #325)."""
import json
import shutil
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from helpers import run  # noqa: E402


class ForgetHostDiscoveryTests(unittest.TestCase):
    def setUp(self):
        self.d = Path(tempfile.mkdtemp())
        run("init_repo.py", str(self.d), "--components", "ansible", cwd=self.d)
        inv = self.d / "ansible/inventory/managed"
        inv.mkdir(parents=True, exist_ok=True)
        (inv / "hosts.yml").write_text("all:\n  children:\n    linux:\n      hosts:\n        web1:\n")
        self.disc = self.d / "discovery"
        self.disc.mkdir(exist_ok=True)
        self.files = {
            "containers.json": ({"collected_at": "x", "hosts": {"gone1": {"containers": [{"name": "c1"}]},
                                                                 "web1": {"containers": [{"name": "c\u00e9"}]}}}, 2),
            "qnap-containers.json": ({"collected_at": "x", "hosts": {"gone1.lab": {"containers": []}}}, 4),
            "compliance.json": ({"collected_at": "x", "source": "config_plan", "hosts": {"gone1": {"status": "ok"},
                                                                                       "web1": {"status": "ok"}}}, 2),
        }
        for name, (doc, indent) in self.files.items():
            (self.disc / name).write_text(json.dumps(doc, indent=indent, sort_keys=True) + "\n")
        # kept until removed by hand: listed; rewritten by their next run: not listed
        (self.disc / "opnsense.json").write_text(json.dumps({"firewalls": {"gone1": {"version": "25"}}}, indent=2))
        (self.disc / "bmc.json").write_text(json.dumps({"hosts": {"bmc-x": {"host": "web1"}}}, indent=2))
        (self.disc / "zabbix.json").write_text(json.dumps({"hosts": [{"host": "gone1"}]}, indent=2))
        (self.disc / "proxmox.json").write_text(json.dumps({"guests": [{"name": "gone1"}]}, indent=2))

    def tearDown(self):
        shutil.rmtree(self.d)

    def test_dry_run_lists_and_changes_nothing(self):
        before = {f: (self.disc / f).read_text() for f in self.files}
        r = run("forget_host.py", "gone1", "--dry-run", cwd=self.d)
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertIn("discovery/containers.json: would drop gone1", r.stdout)
        self.assertIn("discovery/qnap-containers.json: would drop gone1.lab", r.stdout)
        self.assertIn("discovery/compliance.json: would drop gone1", r.stdout)
        refs = r.stdout.split("Still named here")[1] if "Still named here" in r.stdout else ""
        self.assertIn("discovery/opnsense.json:", refs)
        for name in ("zabbix.json", "proxmox.json", "bmc.json", "containers.json", "compliance.json"):
            self.assertNotIn(f"discovery/{name}", refs)
        self.assertEqual({f: (self.disc / f).read_text() for f in self.files}, before)

    def test_records_removed_layout_kept(self):
        r = run("forget_host.py", "gone1", cwd=self.d)
        self.assertEqual(r.returncode, 0, r.stderr)
        for name, (doc, indent) in self.files.items():
            doc["hosts"] = {h: v for h, v in doc["hosts"].items() if h.split(".")[0] != "gone1"}
            self.assertEqual((self.disc / name).read_text(), json.dumps(doc, indent=indent, sort_keys=True) + "\n",
                             name)
        self.assertIn("\\u00e9", (self.disc / "containers.json").read_text())
        self.assertIn("gone1", (self.disc / "opnsense.json").read_text())   # listed, never changed


if __name__ == "__main__":
    unittest.main()
