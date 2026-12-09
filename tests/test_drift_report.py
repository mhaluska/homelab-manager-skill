"""Tests for drift_report.py's CPU checks: cores and sockets drift (GitHub #322)."""
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from helpers import SCRIPTS  # noqa: E402

sys.path.insert(0, str(SCRIPTS))
import drift_report  # noqa: E402


def state(*guests):
    """A `tofu show -json` with VMs/LXCs: (vmid, kind, cpu block)."""
    res = [{"address": f"module.{k}[\"g{vid}\"].x", "mode": "managed",
            "type": "proxmox_virtual_environment_vm" if k == "vm" else "proxmox_virtual_environment_container",
            "values": {"vm_id": vid, "node_name": "pve1", "cpu": [cpu], "memory": [{"dedicated": 4096}],
                       "started": True}} for vid, k, cpu in guests]
    return {"values": {"root_module": {"resources": res}}}


def guest(vid, kind="vm", cpus=4, config=None, node="pve1", mem_gib=4.0):
    g = {"vmid": vid, "name": f"g{vid}", "type": kind, "node": node, "status": "running", "template": False,
         "cpus": cpus, "mem_gib": mem_gib}
    if config is not None:
        g["config"] = config
    return g


class CpuDriftTests(unittest.TestCase):
    """GitHub #322: a VM's state cores are per socket, the snapshot's cpus is sockets × cores."""

    def drift(self, st, guests):
        lines, _ = drift_report.compare_state({"guests": guests}, st)
        return [x for x in lines if x.startswith("- ")]

    def test_two_socket_vm_without_drift(self):
        st = state((100, "vm", {"cores": 2, "sockets": 2}), (101, "vm", {"cores": 4}))
        self.assertEqual(self.drift(st, [guest(100, cpus=4, config={"cores": "2", "sockets": "2"}),
                                         guest(101, cpus=4, config={"cores": "4"})]), [])   # unset sockets = 1
        self.assertEqual(self.drift(st, [guest(100, cpus=4), guest(101, cpus=4)]), [])     # no config: the total

    def test_socket_change_reports_sockets(self):
        st = state((100, "vm", {"cores": 2, "sockets": 2}))
        self.assertEqual(self.drift(st, [guest(100, cpus=2, config={"cores": "2"})]),
                         ["- 100 `module.vm[\"g100\"].x`: sockets 2 → live 1"])
        self.assertEqual(self.drift(st, [guest(100, cpus=8, config={"cores": "4", "sockets": "2"})]),
                         ["- 100 `module.vm[\"g100\"].x`: cores 2 → live 4"])
        self.assertEqual(self.drift(st, [guest(100, cpus=6)]),
                         ["- 100 `module.vm[\"g100\"].x`: vCPUs 4 (2 × 2) → live 6"])

    def test_lxc_cores_are_its_cpus(self):
        st = state((200, "lxc", {"cores": 2}))
        self.assertEqual(self.drift(st, [guest(200, "lxc", cpus=2)]), [])
        self.assertEqual(self.drift(st, [guest(200, "lxc", cpus=3)]), ["- 200 `module.lxc[\"g200\"].x`: cores 2 → live 3"])


if __name__ == "__main__":
    unittest.main()
