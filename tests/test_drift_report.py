"""Tests for drift_report.py's CPU checks: cores and sockets drift (GitHub #322), VM CPU topology (GitHub #324)."""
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


class TopologyTests(unittest.TestCase):
    """GitHub #324: VMs larger than one host socket without NUMA, and several sockets on a single-socket node."""

    def snap(self, *guests):
        return {"nodes": [{"node": "pve1", "sockets": 2, "cores_per_socket": 8, "mem_gib": 128.0},
                          {"node": "pve2", "sockets": 1, "cores_per_socket": 8, "mem_gib": 64.0},
                          {"node": "pve3", "mem_gib": 64.0}],   # an older snapshot: nothing to compare with
                "guests": list(guests)}

    def test_large_vm_without_numa(self):
        notes = drift_report.topology_notes(self.snap(
            guest(1, config={"cores": "12", "memory": "8192"}),                         # 12 vCPUs > 8 cores
            guest(2, config={"cores": "2", "memory": "98304"}),                         # 96 GiB > 64 GiB
            guest(3, config={"cores": "6", "sockets": "2", "numa": "1", "memory": "98304"}),   # NUMA on: fine
            guest(4, config={"cores": "2", "memory": "4096"}),                          # small: fine
            guest(5, config={"cores": "12"}, node="pve3"),                              # node unknown
            guest(6, cpus=12)))                                                         # no config
        self.assertEqual(len(notes), 2, notes)
        self.assertIn("1 `g1` on pve1: larger than one of the node's 2 sockets (12 vCPUs > 8 cores per socket)",
                      notes[0])
        self.assertIn("numa = true", notes[0])
        self.assertIn("(96 GiB > 64 GiB per socket)", notes[1])

    def test_sockets_on_single_socket_node(self):
        notes = drift_report.topology_notes(self.snap(guest(7, node="pve2", config={"cores": "2", "sockets": "2"}),
                                                      guest(8, node="pve2", config={"cores": "4"})))
        self.assertEqual(notes, ["- 7 `g7` on pve2: 2 sockets × 2 cores on a single-socket node (migrated?) — "
                                 "1 × 4 gives the same vCPUs"])

    def test_templates_and_lxc_skipped(self):
        t = guest(9, config={"cores": "16"})
        t["template"] = True
        self.assertEqual(drift_report.topology_notes(self.snap(t, guest(10, "lxc", config={"cores": "16"}))), [])


if __name__ == "__main__":
    unittest.main()
