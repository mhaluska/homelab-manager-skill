"""pve_pci_mapping.py: plan switching a raw hostpciN to a resource mapping (GitHub issue #318), stubbed API."""
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from helpers import SCRIPTS  # noqa: E402

sys.path.insert(0, str(SCRIPTS))
import pve_pci_mapping as m  # noqa: E402
from proxmox_inventory import PveError  # noqa: E402


def dev(addr, vendor, device, svendor="0x0000", sdevice="0x0000", group=14, name="", vname="NVIDIA Corporation"):
    return {"id": addr, "vendor": vendor, "device": device, "subsystem_vendor": svendor, "subsystem_device": sdevice,
            "iommugroup": group, "device_name": name, "vendor_name": vname, "class": "0x030000"}


GPU = [dev("0000:01:00.0", "0x10de", "0x2204", "0x1458", "0x403b", name="GA102 [GeForce RTX 3090]"),
       dev("0000:01:00.1", "0x10de", "0x1aef", "0x1458", "0x403b", name="GA102 High Definition Audio Controller")]
NIC = [dev("0000:03:00.0", "0x8086", "0x1521", "0x15d9", "0x1521", group=20, name="I350 Gigabit Network Connection",
           vname="Intel Corporation")]


class FakePVE:
    token_id = "homelab@pve!ro"

    def __init__(self, conf, pci=None, mappings=(), nodes=None, other_pci=None, mapping_error=False):
        self.conf, self.pci, self.mappings = conf, pci if pci is not None else GPU + NIC, list(mappings)
        self.nodes = nodes or [{"node": "pve1", "status": "online"}]
        self.other_pci = other_pci or {}
        self.mapping_error = mapping_error
        self.calls = []

    def get(self, path, _method="GET", **params):
        assert _method == "GET", "the plan only reads"
        self.calls.append(path)
        if path == "/cluster/resources":
            return [{"vmid": 105, "name": "gpu01", "node": "pve1", "type": "qemu"},
                    {"vmid": 200, "name": "ct01", "node": "pve1", "type": "lxc"}]
        if path == "/nodes/pve1/qemu/105/config":
            return self.conf
        if path == "/nodes/pve1/hardware/pci":
            return self.pci
        if path.startswith("/nodes/") and path.endswith("/hardware/pci"):
            return self.other_pci[path.split("/")[2]]
        if path == "/cluster/mapping/pci":
            if self.mapping_error:
                raise PveError("Proxmox API refused /cluster/mapping/pci (403).")
            return self.mappings
        if path == "/nodes":
            return self.nodes
        raise AssertionError(path)


def guest(pve, who="105"):
    found, problems = m.resolve(pve, [who])
    return found[who]


class PlanTest(unittest.TestCase):
    def plan(self, conf, want_id=None, **kw):
        pve = FakePVE(conf, **kw)
        plan, problems = m.make_plan(pve, guest(pve), want_id)
        return pve, plan, problems

    def test_all_functions_map_the_device_with_its_first_function_ids(self):
        pve, plan, problems = self.plan({"hostpci0": "0000:01:00,pcie=1,x-vga=1"})
        self.assertEqual(problems, [])
        e = plan["entries"][0]
        self.assertEqual(e["map"], "node=pve1,path=0000:01:00,id=10de:2204,subsystem-id=1458:403b,iommugroup=14")
        self.assertTrue(e["all_functions"])
        self.assertEqual(len(e["functions"]), 2)
        self.assertIn("0000:01:00.1  10de:1aef subsystem 1458:403b, IOMMU group 14", e["functions"][1])
        self.assertEqual(e["mapping"], "geforce-rtx-3090")
        self.assertEqual(e["set"], "mapping=geforce-rtx-3090,pcie=1,x-vga=1")
        out = m.render(plan, problems, "homelab@pve")
        self.assertIn("pvesh create /cluster/mapping/pci --id geforce-rtx-3090 --map node=pve1,path=0000:01:00,"
                      "id=10de:2204,subsystem-id=1458:403b,iommugroup=14", out)
        self.assertIn("pveum role add HomelabMappingUse -privs \"Mapping.Use\"", out)
        self.assertIn("pveum acl modify /mapping/pci/geforce-rtx-3090 --tokens 'homelab@pve!rw' --roles "
                      "HomelabMappingUse", out)
        self.assertIn("qm shutdown 105", out)
        self.assertIn("qm set 105 --hostpci0 mapping=geforce-rtx-3090,pcie=1,x-vga=1", out)
        self.assertIn("qm start 105", out)
        self.assertIn("lspci -nnk", out)
        self.assertTrue(all(p == "/cluster/resources" or "/qemu/" in p or "hardware/pci" in p or "mapping" in p
                            or p == "/nodes" for p in pve.calls))

    def test_single_function_short_address_and_kept_options(self):
        _, plan, problems = self.plan({"hostpci1": "host=03:00.0,rombar=0,romfile=nic.rom,pcie=1"}, want_id="wan-nic")
        self.assertEqual(problems, [])
        e = plan["entries"][0]
        self.assertFalse(e["all_functions"])
        self.assertEqual(e["map"], "node=pve1,path=0000:03:00.0,id=8086:1521,subsystem-id=15d9:1521,iommugroup=20")
        self.assertEqual(e["set"], "mapping=wan-nic,rombar=0,romfile=nic.rom,pcie=1")

    def test_unknown_address(self):
        _, plan, problems = self.plan({"hostpci0": "0000:09:00,pcie=1"})
        self.assertEqual(plan["entries"], [])
        self.assertIn("no PCI device 0000:09:00 on node pve1", problems[0])
        self.assertIn("problem: hostpci0: no PCI device", m.render(plan, problems))
        self.assertNotIn("pvesh", m.render(plan, problems))
        _, _, problems = self.plan({"hostpci0": "0000:01:00.5"})
        self.assertIn("no PCI device 0000:01:00.5", problems[0])
        _, _, problems = self.plan({"hostpci0": "gpu-card"})
        self.assertIn("is not a PCI address", problems[0])

    def test_already_mapped_needs_nothing(self):
        pve, plan, problems = self.plan({"hostpci0": "mapping=gpu,pcie=1"})
        self.assertEqual((problems, plan["entries"][0]["status"]), ([], "mapped"))
        out = m.render(plan, problems)
        self.assertIn("uses mapping gpu already: nothing to do", out)
        self.assertNotIn("qm set", out)
        self.assertNotIn("/nodes/pve1/hardware/pci", pve.calls)    # nothing raw: no device list read
        _, plan, problems = self.plan({"name": "x"})
        self.assertEqual(problems, [])
        self.assertIn("Nothing to do: the VM passes no PCI device", m.render(plan, problems))

    def test_existing_mapping_is_reused_and_ids_stay_unique(self):
        maps = [{"id": "gpu", "map": ["node=pve1,path=0000:01:00,id=10de:2204,iommugroup=14"]},
                {"id": "i350-gigabit-network-connection", "map": ["node=pve2,path=0000:05:00.0,id=8086:1521"]}]
        _, plan, problems = self.plan({"hostpci0": "0000:01:00,pcie=1", "hostpci1": "0000:03:00.0"}, mappings=maps)
        self.assertEqual(problems, [])
        gpu, nic = plan["entries"]
        self.assertEqual((gpu["mapping"], gpu["reuse"]), ("gpu", True))
        self.assertEqual((nic["mapping"], nic["reuse"]), ("i350-gigabit-network-connection-2", False))
        out = m.render(plan, problems)
        self.assertNotIn("--id gpu ", out)
        self.assertIn("--id i350-gigabit-network-connection-2 --map", out)
        self.assertIn("/mapping/pci/gpu --users", out)
        _, _, problems = self.plan({"hostpci0": "0000:03:00.0"}, want_id="gpu", mappings=maps)
        self.assertIn("exists already", problems[0])

    def test_id_rules(self):
        _, _, problems = self.plan({"hostpci0": "0000:03:00.0"}, want_id="1bad")
        self.assertIn("starts with a letter", problems[0])
        _, _, problems = self.plan({"hostpci0": "0000:01:00", "hostpci1": "0000:03:00.0"}, want_id="x1")
        self.assertIn("--id names one mapping", problems[0])

    def test_unreadable_mappings_still_plan(self):
        _, plan, problems = self.plan({"hostpci0": "0000:03:00.0"}, mapping_error=True)
        self.assertEqual(problems, [])
        self.assertIn("existing mappings not readable", m.render(plan, problems))

    def test_cluster_lists_the_same_device_on_other_nodes(self):
        nodes = [{"node": "pve1", "status": "online"}, {"node": "pve2", "status": "online"},
                 {"node": "pve3", "status": "offline"}]
        other = {"pve2": [dev("0000:41:00.0", "0x10de", "0x2204", "0x1458", "0x403b", group=30),
                          dev("0000:41:00.1", "0x10de", "0x1aef", "0x1458", "0x403b", group=30),
                          dev("0000:42:00.0", "0x10de", "0x2204", "0x1043", "0x87b3", group=31)]}
        pve, plan, problems = self.plan({"hostpci0": "0000:01:00"}, nodes=nodes, other_pci=other)
        e = plan["entries"][0]
        self.assertEqual(e["other_nodes"],
                         ["node=pve2,path=0000:41:00,id=10de:2204,subsystem-id=1458:403b,iommugroup=30"])
        self.assertEqual(plan["offline_nodes"], ["pve3"])
        out = m.render(plan, problems)
        self.assertIn("add `--map node=pve2,path=0000:41:00,", out)
        self.assertIn("Not checked (offline or unreadable): pve3.", out)
        self.assertNotIn("/nodes/pve3/hardware/pci", pve.calls)

    def test_cant_plan(self):
        _, _, problems = self.plan({"hostpci0": "0000:01:00.0;0000:03:00.0"})
        self.assertIn("several devices", problems[0])
        _, _, problems = self.plan({"hostpci0": "0000:01:00.0,mdev=nvidia-63"})
        self.assertIn("mediated device", problems[0])
        pve = FakePVE({})
        plan, problems = m.make_plan(pve, guest(pve, "ct01"))
        self.assertEqual(plan, {})
        self.assertIn("is a container", problems[0])

    def test_no_iommu_group_is_pointed_out(self):
        pci = [dev("0000:03:00.0", "0x8086", "0x1521", group=-1)]
        _, plan, problems = self.plan({"hostpci0": "0000:03:00.0"}, pci=pci)
        self.assertEqual(plan["entries"][0]["map"], "node=pve1,path=0000:03:00.0,id=8086:1521")
        self.assertIn("no IOMMU group", m.render(plan, problems))

    def test_helpers(self):
        self.assertEqual(m.normalize("01:00"), ("0000:01:00", None))
        self.assertEqual(m.normalize("0000:0A:1f.3"), ("0000:0a:1f", "3"))
        self.assertEqual(m.parse_options("host=01:00,pcie=1"), ("01:00", [("pcie", "1")]))
        self.assertEqual(m.parse_map("pve1,path=0000:01:00,id=10de:2204")["node"], "pve1")
        self.assertEqual(m.slug("TU104GL [Quadro RTX 4000]"), "quadro-rtx-4000")
        self.assertEqual(m.slug("82599ES 10-Gigabit"), "pci-82599es-10-gigabit")
        self.assertEqual(m.unique("gpu", {"gpu", "gpu-2"}), "gpu-3")


if __name__ == "__main__":
    unittest.main()
