"""Tests for Discovery: drift_report.py, guest_map.py, nmap_scan.py, ssh_probe.py and the discovery file layout."""
import contextlib
import io
import json
import os
import re
import shlex
import shutil
import subprocess
import sys
import tempfile
import textwrap
import time
import unittest
import unittest.mock
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from helpers import ROOT, SCRIPTS, closed_http_error, run, yq  # noqa: E402,F401

sys.path.insert(0, str(ROOT / "hooks"))
import guard  # noqa: E402,F401


# the line every EL8 sshd_config has (OpenSSH defaults to authorized_keys and authorized_keys2)
EL8_SSHD = "AuthorizedKeysFile .ssh/authorized_keys\n"

class DriftTests(unittest.TestCase):
    def setUp(self):
        self.d = tempfile.mkdtemp()
        run("init_repo.py", self.d, "--components", "proxmox,ansible", cwd=self.d)
        snap = {"collected_at": "2026-01-01T00:00:00+00:00", "version": "9", "cluster": None, "nodes": [],
                "networks": {}, "storage": [{"storage": "local-zfs", "node": "pve1", "content": "images,rootdir"}],
                "guests": [{"vmid": 100, "name": "dns01", "type": "vm", "node": "pve1", "status": "running",
                            "template": False, "tags": "debian;tofu"},
                           {"vmid": 104, "name": "test-old", "type": "vm", "node": "pve1", "status": "stopped",
                            "template": False, "tags": ""},
                           {"vmid": 9051, "name": "tpl", "type": "vm", "node": "pve1", "status": "stopped",
                            "template": True, "tags": ""}],
                "backup_jobs": [{"id": "daily", "enabled": True, "all": False, "vmid": "100"}]}
        Path(self.d, "discovery/proxmox.json").write_text(json.dumps(snap))

    def tearDown(self):
        shutil.rmtree(self.d)

    def test_tag_fallback_and_backups_without_state(self):
        r = run("drift_report.py", "--no-tofu", cwd=self.d)
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertIn("104 vm `test-old`", r.stdout)
        self.assertNotIn("9051", r.stdout.split("Packer templates (1)")[0])  # templates aren't "unmanaged" (#184)
        self.assertIn("Packer templates (1), built outside OpenTofu by design: 9051 `tpl`", r.stdout)
        self.assertIn("No storage accepts `backup` content", r.stdout)
        self.assertIn("104 `test-old` is in no backup job", r.stdout)
        self.assertNotIn("100 `dns01` is in no backup job", r.stdout)
        self.assertIn("references/proxmox.md", r.stdout)

    def _jobs(self, jobs):
        p = Path(self.d, "discovery/proxmox.json")
        snap = json.loads(p.read_text())
        snap["backup_jobs"] = jobs
        p.write_text(json.dumps(snap))
        return run("drift_report.py", "--no-tofu", cwd=self.d).stdout

    def test_backup_job_id_lists(self):  # issue 41
        out = self._jobs([{"id": "daily", "enabled": True, "all": False, "vmid": [100, 104]}])
        self.assertNotIn("is in no backup job", out)
        out = self._jobs([{"id": "all", "enabled": True, "all": True, "vmid": [], "exclude": [104]}])
        self.assertIn("104 `test-old` is in no backup job", out)
        self.assertNotIn("100 `dns01` is in no backup job", out)

    def test_truncated_backup_list_is_unknown(self):  # issue 41: old snapshots cut at 200 characters
        out = self._jobs([{"id": "daily", "enabled": True, "all": False, "vmid": "100,10…"}])
        self.assertIn("Can't read the guest list of job(s) `daily`", out)
        self.assertNotIn("is in no backup job", out)

    def _storage(self, yq_expr):  # issue 54: a cluster without shared storage, one node on LVM
        p = Path(self.d, "discovery/proxmox.json")
        snap = json.loads(p.read_text())
        snap["nodes"] = [{"node": n, "status": "online"} for n in ("pve1", "pve2", "pve3")]
        snap["storage"] = [{"storage": "local", "node": n, "content": "iso,vztmpl,import,backup"} for n in ("pve1", "pve2", "pve3")] \
            + [{"storage": "local-zfs", "node": n, "content": "images,rootdir"} for n in ("pve1", "pve2")] \
            + [{"storage": "tank-vm", "node": "pve1", "content": "images"},
               {"storage": "local-lvm", "node": "pve3", "content": "images,rootdir"}]
        p.write_text(json.dumps(snap))
        subprocess.run(["yq", "-i", yq_expr, str(Path(self.d, "homelab.yaml"))], check=True)
        r = run("drift_report.py", "--no-tofu", cwd=self.d)
        return r.stdout.split("## Storage")[1].split("\n## ")[0] if "## Storage" in r.stdout else r.stdout + r.stderr

    def test_storage_missing_on_a_node(self):
        out = self._storage('.proxmox.default_storage = "local-zfs" | .proxmox.image_storage = "local"')
        self.assertIn("pve3: default_storage `local-zfs` (VM disks) is not on this node — set `proxmox.nodes.pve3`", out)
        self.assertEqual(out.count("local-zfs"), 1)          # lxc_storage = the same storage: reported once
        self.assertNotIn("pve1", out)

    def test_storage_per_node_and_content(self):
        out = self._storage('.proxmox.default_storage = "local-zfs" | .proxmox.lxc_storage = "tank-vm"'
                            ' | .proxmox.nodes = {"pve3": {"default_storage": "local-lvm"}}')
        self.assertNotIn("pve3", out)                        # its own storage, LXC falls back to it
        self.assertIn("pve1: lxc_storage `tank-vm` (LXC root filesystems) doesn't take `rootdir` content (images)", out)
        self.assertIn("pve2: lxc_storage `tank-vm` (LXC root filesystems) is not on this node", out)
        out = self._storage('.proxmox.lxc_storage = "" | .proxmox.nodes.pve9 = {"default_storage": "x"}')
        self.assertIn("`proxmox.nodes.pve9`: no such node", out)
        self.assertIn("Each node has", self._storage('del(.proxmox.nodes.pve9)'))

    def test_storage_per_node_needs_default_storage(self):
        out = self._storage('.proxmox.default_storage = "local-zfs" | .proxmox.nodes = {"pve3": {"lxc_storage": "local-lvm"}}')
        self.assertIn("proxmox.nodes.pve3 needs default_storage", out)


class DriftWithoutProxmoxTests(unittest.TestCase):  # GitHub issue #123
    def setUp(self):
        self.d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.d)
        run("init_repo.py", self.d, "--components", "ansible,discovery,appliances", cwd=self.d)
        Path(self.d, "discovery/network.json").write_text(json.dumps(
            {"updated_at": "2026-11-19T10:00:00+00:00",
             "hosts": {"10.0.20.11": {"ip": "10.0.20.11", "ports": [], "hostnames": []}}}))
        Path(self.d, "ansible/inventory/managed/hosts.yml").write_text(
            "all:\n  children:\n    linux:\n      hosts:\n        seen:\n          ansible_host: 10.0.20.11\n"
            "        gone:\n          ansible_host: 10.0.20.12\n")

    def test_no_proxmox_or_tofu_sources(self):
        r = run("drift_report.py", cwd=self.d)   # no --no-tofu needed
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertIn("| Proxmox / OpenTofu | not used (components.proxmox: false) |", r.stdout)
        self.assertNotIn("Proxmox snapshot", r.stdout)
        self.assertNotIn("proxmox_inventory.py", r.stdout)
        self.assertNotIn("OpenTofu state", r.stdout)
        self.assertIn("- `gone` (10.0.20.12) — not seen on the network", r.stdout)   # the scan alone decides
        self.assertNotIn("`seen`", r.stdout)
        self.assertNotIn("Needs both snapshots", r.stdout)

    def test_overview_sources(self):
        r = run("overview.py", "--out", "-", "--no-ansible", cwd=self.d)
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertIn("| discovery/proxmox.json | not used (components.proxmox: false) |", r.stdout)
        self.assertNotIn("proxmox_inventory.py", r.stdout)
        self.assertNotIn("Proxmox node", r.stdout.split("## At a glance")[1].split("\n\n")[1])


class DriftExtraIpsTests(unittest.TestCase):
    """#31: hm_extra_ips makes a host's other addresses known; --stale says when drift.md is out of date."""

    def setUp(self):
        self.d = tempfile.mkdtemp()
        run("init_repo.py", self.d, "--components", "ansible,discovery", cwd=self.d)
        Path(self.d, "ansible/inventory/managed/hosts.yml").write_text(
            "all:\n  children:\n    appliances:\n      hosts:\n        router1:\n          ansible_host: 10.0.10.1\n"
            "          hm_extra_ips: [10.0.20.1, 10.0.30.1/24]\n")
        host = {"mac": None, "hostnames": [], "device_type_guess": "router", "vendor": None}
        net = {"updated_at": "2026-01-01", "hosts": {ip: host for ip in ("10.0.10.1", "10.0.20.1", "10.0.30.1", "10.0.10.9")}}
        Path(self.d, "discovery/network.json").write_text(json.dumps(net))

    def tearDown(self):
        shutil.rmtree(self.d)

    def test_vlan_names_in_report(self):  # issue 34
        run("config_set.py", "network.vlans+={id: 20, name: DMZ, cidr: 10.0.10.0/24}", cwd=self.d)
        out = run("drift_report.py", "--no-tofu", cwd=self.d).stdout
        self.assertIn("10.0.10.9  — router [VLAN 20 DMZ]", out)

    def test_container_ips_are_not_unmanaged(self):  # issue 40
        nas = {"hosts": {"nas1": {"containers": [{"name": "pihole", "runtime": "lxd", "ips": ["10.0.10.9"]}]}}}
        Path(self.d, "discovery/nas1-containers.json").write_text(json.dumps(nas))
        out = run("drift_report.py", "--no-tofu", cwd=self.d).stdout
        unmanaged = out.split("## Network devices not in managed inventory")[1]
        self.assertIn("None.", unmanaged.split("Container addresses")[0])
        self.assertIn("10.0.10.9 → `pihole` (lxd on `nas1`)", out)

    def test_secondary_ips_are_not_unmanaged(self):
        r = run("drift_report.py", "--no-tofu", cwd=self.d)
        self.assertEqual(r.returncode, 0, r.stderr)
        unmanaged = r.stdout.split("## Network devices not in managed inventory")[1]
        self.assertIn("1 device(s)", unmanaged)
        self.assertIn("10.0.10.9", unmanaged)
        self.assertIn("- 10.0.20.1 → `router1` (secondary)", unmanaged)
        self.assertIn("- 10.0.30.1 → `router1` (secondary)", unmanaged)

    def test_stale(self):
        self.assertEqual(run("drift_report.py", "--stale", cwd=self.d).returncode, 1)
        run("drift_report.py", "--no-tofu", cwd=self.d)
        drift = Path(self.d, "discovery/drift.md")
        os.utime(drift, (time.time() + 60, time.time() + 60))
        r = run("drift_report.py", "--stale", cwd=self.d)
        self.assertEqual(r.returncode, 0, r.stdout)
        os.utime(drift, (time.time() - 3600, time.time() - 3600))
        r = run("drift_report.py", "--stale", cwd=self.d)
        self.assertEqual(r.returncode, 1)
        self.assertIn("ansible/inventory", r.stdout)
        os.utime(drift, (time.time() + 60, time.time() + 60))           # GitHub issue #89: OVERVIEW.md too
        run("overview.py", cwd=self.d)
        self.assertEqual(run("drift_report.py", "--stale", cwd=self.d).returncode, 0)
        Path(self.d, "OVERVIEW.md").write_text("old")
        r = run("drift_report.py", "--stale", cwd=self.d)
        self.assertEqual(r.returncode, 1)
        self.assertIn("OVERVIEW.md differs", r.stdout)


class GuestNetworkMappingTests(unittest.TestCase):
    """#7: scanned addresses are matched to Proxmox guests (config/agent IP, MAC, DNS name)."""

    def setUp(self):
        self.d = tempfile.mkdtemp()
        run("init_repo.py", self.d, "--components", "proxmox,discovery", cwd=self.d)
        guest = lambda vmid, name, typ, **kw: {"vmid": vmid, "name": name, "type": typ, "node": "pve1",
                                               "status": "running", "template": False, "tags": "tofu", **kw}
        snap = {"collected_at": "2026-01-01T00:00:00+00:00", "version": "9", "cluster": None, "nodes": [],
                "networks": {}, "storage": [], "backup_jobs": None,
                "guest_ip_sources": {"agent": "forbidden: the read-only token (and its user) need VM.GuestAgent.Audit"},
                "guests": [guest(901, "dns", "lxc", config={"net0": "name=eth0,bridge=vmbr0,hwaddr=BC:24:11:00:00:01,"
                                                                     "ip=10.0.10.53/24,gw=10.0.10.1,tag=10"}),
                           guest(101, "web", "vm", config={"net0": "virtio=BC:24:11:00:00:02,bridge=vmbr0",
                                                           "ipconfig0": "ip=dhcp"},
                                 ips=[{"iface": "eth0", "mac": "bc:24:11:00:00:02", "ip": "10.0.10.80", "source": "agent"}]),
                           guest(102, "mail", "vm", config={"net0": "virtio=BC:24:11:00:00:03,bridge=vmbr0"}),
                           guest(103, "vault", "vm", config={"net0": "virtio=BC:24:11:00:00:04,bridge=vmbr0"}),
                           guest(104, "offline", "vm", config={})]}
        Path(self.d, "discovery/proxmox.json").write_text(json.dumps(snap))
        host = lambda mac=None, names=(): {"mac": mac, "hostnames": list(names), "device_type_guess": "linux", "vendor": None}
        net = {"updated_at": "2026-01-01", "hosts": {"10.0.10.53": host(), "10.0.10.80": host(),
                                                     "10.0.10.25": host(mac="BC:24:11:00:00:03"),
                                                     "10.0.10.40": host(names=["vault.lab.example"]),
                                                     "10.0.10.9": host(names=["printer.lab.example"]),
                                                     "10.0.10.7": {**host(names=["ilo-srv1"]), "device_type_guess": "bmc"}}}
        Path(self.d, "discovery/network.json").write_text(json.dumps(net))

    def tearDown(self):
        shutil.rmtree(self.d)

    def test_matching(self):
        r = run("drift_report.py", "--no-tofu", cwd=self.d)
        self.assertEqual(r.returncode, 0, r.stderr)
        section = r.stdout.split("## Proxmox guests ↔ network")[1].split("\n## ")[0]
        for line in ("10.0.10.25 → 102 vm `mail` (MAC)", "10.0.10.40 → 103 vm `vault` (DNS name vault.lab.example)",
                     "10.0.10.53 → 901 lxc `dns` (config IP)", "10.0.10.80 → 101 vm `web` (agent IP)",
                     "- 104 vm `offline`", "VM.GuestAgent.Audit"):
            self.assertIn(line, section, line)
        unmanaged = r.stdout.split("## Network devices not in managed inventory")[1]
        self.assertIn("2 device(s)", unmanaged)
        self.assertIn("10.0.10.9 printer", unmanaged)
        self.assertIn("10.0.10.7 ilo-srv1 — bmc — **management controller (BMC)**", unmanaged)  # #17
        self.assertNotIn("printer.lab.example — linux — **", unmanaged)

    def test_inventory_reads_agent_and_lxc_ips_and_degrades_on_403(self):
        import urllib.error
        sys.path.insert(0, str(SCRIPTS))
        import proxmox_inventory as inv
        pve = inv.PVE("https://pve.example:8006", "homelab@pve!ro=s3cret", None)
        calls = []

        def fake(path, **_):
            calls.append(path)
            if path.endswith("/agent/network-get-interfaces"):
                if "/101/" in path:
                    return {"result": [{"name": "lo", "ip-addresses": [{"ip-address": "127.0.0.1"}]},
                                       {"name": "eth0", "hardware-address": "bc:24:11:00:00:02",
                                        "ip-addresses": [{"ip-address": "10.0.10.80"}, {"ip-address": "fe80::1"}]}]}
                raise closed_http_error(path, 403, "Forbidden", {}, None)
            if path.endswith("/interfaces"):
                return [{"name": "eth0", "hwaddr": "bc:24:11:00:00:01", "inet": "10.0.10.53/24"}]
            raise AssertionError(path)
        pve._get = fake
        src = {"agent": "not queried", "lxc": "not queried"}
        vm = lambda vmid: {"node": "pve1", "vmid": vmid}
        self.assertEqual([a["ip"] for a in inv.guest_ips(pve, vm(101), "qemu", {"agent": "1"}, src)], ["10.0.10.80"])
        self.assertEqual(inv.guest_ips(pve, vm(102), "qemu", {"agent": "enabled=1,fstrim_cloned_disks=1"}, src), [])
        self.assertIn("VM.GuestAgent.Audit", src["agent"])
        n = len(calls)
        self.assertEqual(inv.guest_ips(pve, vm(103), "qemu", {"agent": "1"}, src), [])  # no retry after 403
        self.assertEqual(inv.guest_ips(pve, vm(104), "qemu", {"agent": "0"}, src), [])
        self.assertEqual(len(calls), n)
        self.assertEqual(inv.guest_ips(pve, vm(901), "lxc", {}, src)[0]["ip"], "10.0.10.53")


    def test_lxc_lists_configured_ip_and_marks_extra(self):  # GitHub issue #61
        sys.path.insert(0, str(SCRIPTS))
        import proxmox_inventory as inv
        pve = inv.PVE("https://pve.example:8006", "homelab@pve!ro=s3cret", None)
        pve._get = lambda path, **_: [{"name": "eth0", "hwaddr": "bc:24:11:00:00:01", "inet": "10.0.10.250/24"},
                                      {"name": "eth1", "hwaddr": "bc:24:11:00:00:02", "inet": "10.0.20.251/24"}]
        conf = {"net0": "name=eth0,bridge=vmbr0,hwaddr=BC:24:11:00:00:01,ip=10.0.10.251/24,tag=10",
                "net1": "name=eth1,bridge=vmbr0,hwaddr=BC:24:11:00:00:02,ip=10.0.20.251/24",
                "net2": "name=eth2,bridge=vmbr0,ip=dhcp"}
        out = inv.guest_ips(pve, {"node": "pve1", "vmid": 901}, "lxc", conf, {"lxc": ""})
        self.assertEqual([(a["iface"], a["ip"], a["source"], a.get("extra", False)) for a in out],
                         [("eth0", "10.0.10.251", "config", False), ("eth1", "10.0.20.251", "config", False),
                          ("eth0", "10.0.10.250", "lxc", True)])
        self.assertEqual(out[0]["mac"], "bc:24:11:00:00:01")

    def test_reachable_address_ranked_first(self):  # GitHub issue #56
        sys.path.insert(0, str(SCRIPTS))
        import ipaddress
        import hmlib
        import proxmox_to_inventory as p2i
        g = {"type": "vm", "config": {"net0": "virtio=BC:24:11:AA:BB:01,bridge=vmbr0,tag=20"},
             "ips": [{"iface": "wg0", "mac": "00:00:00:00:00:00", "ip": "10.99.0.2", "source": "agent"},
                     {"iface": "docker0", "mac": "02:42:ac:11:00:01", "ip": "172.17.0.1", "source": "agent"},
                     {"iface": "ens18", "mac": "bc:24:11:aa:bb:01", "ip": "fe80::1", "source": "agent"},
                     {"iface": "ens18", "mac": "bc:24:11:aa:bb:01", "ip": "192.168.20.15", "source": "agent"}]}
        site = [ipaddress.ip_network("192.168.20.0/24")]
        self.assertEqual(p2i.pick_ip(g, [], site), "192.168.20.15")
        self.assertEqual(p2i.pick_ip(g, [], None), "192.168.20.15")      # NIC MAC wins without ranges too
        self.assertEqual(p2i.pick_ip(g, [ipaddress.ip_network("10.99.0.0/24")], site), "10.99.0.2")  # --range
        g["config"] = {"net0": "virtio,bridge=vmbr0"}                     # no MAC to match: the range decides
        self.assertEqual(p2i.pick_ip(g, [], site), "192.168.20.15")
        g["ips"] = g["ips"][:2]                                           # only virtual interfaces left
        self.assertEqual([a["ip"] for a in hmlib.rank_guest_addresses(g, site)], ["10.99.0.2", "172.17.0.1"])  # order found
        lxc = {"type": "lxc", "config": {"net0": "name=eth0,hwaddr=BC:24:11:00:00:01,ip=10.0.10.251/24"},
               "ips": [{"iface": "eth0", "mac": "bc:24:11:00:00:01", "ip": "10.0.10.250", "source": "lxc",
                        "extra": True}]}
        self.assertEqual(p2i.pick_ip(lxc, [], None), "10.0.10.251")       # configured, not the VIP

    def test_details_keep_what_pins_a_guest_to_its_node(self):  # issue 23
        sys.path.insert(0, str(SCRIPTS))
        import proxmox_inventory as inv
        conf = {"scsi0": "ceph:vm-1-disk-0,size=32G", "efidisk0": "local-zfs:vm-1-disk-1", "hostpci0": "0000:01:00",
                "usb0": "host=1-2", "startup": "order=2,up=30", "onboot": 1, "description": "hi", "lock": "backup",
                "unused0": "local-zfs:vm-1-disk-2", "tpmstate0": "local-zfs:vm-1-disk-3", "args": "-cpu host"}
        out = inv.guest_config(conf)
        for k in ("scsi0", "efidisk0", "hostpci0", "usb0", "startup", "onboot", "unused0", "tpmstate0"):
            self.assertIn(k, out)
        self.assertNotIn("lock", out)
        self.assertNotIn("args", out)
        self.assertEqual(out["description"], "[untrusted] hi")
        lxc = inv.guest_config({"unprivileged": 1, "features": "nesting=1,keyctl=1", "hostname": "ct", "lock": "x"})
        self.assertEqual(lxc, {"unprivileged": "1", "features": "nesting=1,keyctl=1",   # GitHub issue #139
                               "hostname": "ct"})                                     # #149: an LXC entry's key

    def test_no_guests_hint_names_narrow_acl(self):  # GitHub issue #14
        sys.path.insert(0, str(SCRIPTS))
        import proxmox_inventory as inv
        pve = inv.PVE("https://pve.example:8006", "homelab@pve!ro=s3cret", None)
        perms = {"/": {"VM.Audit": 1, "VM.GuestAgent.Audit": 1}, "/vms": {"VM.GuestAgent.Audit": 1}}
        pve._get = lambda path, **_: perms
        hint = inv.no_guests_hint(pve)
        self.assertIn("/vms lacks VM.Audit", hint)
        self.assertIn("next to PVEAuditor", hint)
        del perms["/vms"]
        self.assertIsNone(inv.no_guests_hint(pve))
        self.assertIn("no VM.Audit on /", inv.no_guests_hint(type("P", (), {"_get": lambda self, p: {"/": {}}})()))
        s = inv.summary({"version": "9.1", "cluster": None, "nodes": [], "guests": [], "storage": [],
                         "warnings": ["no guests visible: x"]})
        self.assertIn("Warning: no guests visible: x.", s)


class GuestNicTests(unittest.TestCase):  # GitHub issue #97: VLAN and IP of the same NIC
    def test_nic_order_and_pairing(self):
        sys.path.insert(0, str(SCRIPTS))
        import hmlib
        g = {"config": {"net0": "virtio=BC:24:11:00:00:01,bridge=vmbr1",
                        "net10": "virtio=BC:24:11:00:00:0A,bridge=vmbr0,tag=4051",
                        "net2": "virtio=BC:24:11:00:00:02,bridge=vmbr0,tag=4040",
                        "ipconfig2": "ip=10.9.40.1/24"},
             "ips": [{"ip": "10.9.51.1", "mac": "bc:24:11:00:00:0a", "source": "agent"}]}
        self.assertEqual([n["idx"] for n in hmlib.guest_nics(g)], [0, 2, 10])
        self.assertEqual(hmlib.guest_nics(g)[2]["ips"], ["10.9.51.1"])          # agent address by MAC
        self.assertEqual(hmlib._guest_net(g), ("10.9.40.1", 4040))               # first NIC with an IP, its tag
        self.assertEqual(hmlib._guest_net(g, prefer_ip="10.9.51.1"), ("10.9.51.1", 4051))
        self.assertEqual(hmlib._guest_net({"config": {"net0": "virtio=x,bridge=vmbr0,tag=7",
                                                      "net1": "virtio=y,bridge=vmbr0,tag=8"}}), (None, 7))


class GuestMapTests(unittest.TestCase):  # GitHub issue #62
    def setUp(self):
        self.d = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, self.d)
        run("init_repo.py", str(self.d), "--components", "proxmox,ansible", cwd=self.d)
        subprocess.run(["yq", "-i", '.network.vlans = [{"id": 10, "name": "INFRA", "cidr": "10.0.10.0/24"}, '
                        '{"id": 20, "name": "DMZ", "cidr": "10.0.20.0/24"}] | .vmid_scheme = "{vlan}{octet:03d}"',
                        str(self.d / "homelab.yaml")], check=True)
        guests = [
            {"vmid": 10011, "name": "proxy1", "type": "lxc", "node": "pve1", "status": "running",
             "config": {"net0": "name=eth0,bridge=vmbr0,hwaddr=BC:24:11:00:00:01,ip=10.0.10.11/24,tag=10"},
             "ips": [{"iface": "eth0", "mac": "bc:24:11:00:00:01", "ip": "10.0.10.11", "source": "config"},
                     {"iface": "eth0", "mac": "bc:24:11:00:00:01", "ip": "10.0.10.250", "source": "lxc", "extra": True}]},
            {"vmid": 20015, "name": "web01", "type": "vm", "node": "pve1", "status": "running",
             "config": {"net0": "virtio=BC:24:11:00:00:02,bridge=vmbr0,tag=20",
                        "net1": "virtio=BC:24:11:00:00:03,bridge=vmbr0,tag=30"},
             "ips": [{"iface": "ens18", "mac": "bc:24:11:00:00:02", "ip": "10.0.10.15", "source": "agent"},
                     {"iface": "wg0", "mac": "00:00:00:00:00:00", "ip": "10.99.0.2", "source": "agent"}]},
            {"vmid": 10002, "name": "chr", "type": "vm", "node": "pve1", "status": "running",
             "config": {"net0": "virtio=BC:24:11:00:00:04,bridge=vmbr0,tag=10"}},
            {"vmid": 9000, "name": "tpl", "type": "vm", "template": True, "config": {}},
        ]
        (self.d / "discovery/proxmox.json").write_text(json.dumps({"collected_at": "t", "guests": guests}))
        (self.d / "discovery/network.json").write_text(json.dumps({"hosts": {
            "10.0.10.11": {"hostnames": ["proxy1"]}, "10.0.10.5": {"hostnames": ["switch"]}}}))
        (self.d / "discovery/routeros.json").write_text(json.dumps({"devices": {"10.0.10.1": {
            "interfaces": [{"name": "ether1", "mac-address": "BC:24:11:00:00:04"}],
            "addresses": [{"address": "10.0.10.1/24", "interface": "ether1"}]}}}))
        (self.d / "ansible/inventory/managed/hosts.yml").write_text(
            "all:\n  children:\n    linux:\n      hosts:\n        proxy1:\n          ansible_host: 10.0.10.250\n"
            "        web01:\n          ansible_host: 10.0.20.15\n          proxmox_vmid: 20015\n")

    def test_map_and_findings(self):
        r = run("guest_map.py", "--out", "-", cwd=self.d)
        self.assertEqual(r.returncode, 0, r.stderr)
        out = r.stdout
        self.assertIn("10.0.10.11 (config), +10.0.10.250 (lxc)", out)
        self.assertIn("proxy1 uses 10.0.10.250, an extra address", out)
        self.assertIn("20015 web01 net0: 10.0.10.15 is outside VLAN 20's 10.0.20.0/24", out)
        self.assertIn("net1: VLAN tag 30 is not in network.vlans", out)
        self.assertIn("net1: running, no address known", out)
        self.assertIn("Ansible host web01 has ansible_host 10.0.20.15, not one of the guest's addresses", out)
        self.assertIn("10002 chr: vmid_scheme {vlan}{octet:03d} gives 10001 for 10.0.10.1 on VLAN 10", out)
        self.assertNotIn("gives 20015", out)                                # VMID fits its scheme
        self.assertIn("10.0.10.1 (routeros)", out)                         # CHR address by MAC
        self.assertNotIn("10.99.0.2", out)                                 # tunnel interface left out
        self.assertNotIn("tpl", out)
        self.assertIn("- 10.0.10.5 switch (VLAN 10 INFRA)", out)
        self.assertNotIn("- 10.0.10.11", out)
        r = run("guest_map.py", "--no-ansible", cwd=self.d)
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertTrue((self.d / "discovery/guest-map.md").exists())


class DiscoveryLayoutTests(unittest.TestCase):  # GitHub issue #73
    def test_old_per_bmc_playbook_offered_the_merged_layout(self):
        d = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, d)
        run("init_repo.py", str(d), "--components", "ansible,appliances", cwd=d)
        ids = lambda: [n["id"] for n in json.loads(run("upgrade_notes.py", "--json", "--all", cwd=d).stdout)]
        self.assertNotIn("bmc-one-file", ids())
        pb = d / "ansible/playbooks/bmc-info.yml"
        pb.write_text(pb.read_text().replace("discovery/bmc.json", "discovery/bmc-{{ inventory_hostname }}.json"))
        self.assertIn("bmc-one-file", ids())
        pb.unlink()      # no playbook at all: bmc-redfish offers it instead
        self.assertNotIn("bmc-one-file", ids())
        self.assertIn("bmc-redfish", ids())

    def test_bmc_playbook_without_vendor_workarounds_offered_the_template(self):  # GitHub issue #74
        d = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, d)
        run("init_repo.py", str(d), "--components", "ansible,appliances", cwd=d)
        ids = lambda: [n["id"] for n in json.loads(run("upgrade_notes.py", "--json", "--all", cwd=d).stdout)]
        self.assertNotIn("bmc-vendor-quirks", ids())
        pb = d / "ansible/playbooks/bmc-info.yml"
        pb.write_text(pb.read_text().replace("bmc_categories", "bmc_cats"))   # a 0.28.0 copy: one combined call
        self.assertIn("bmc-vendor-quirks", ids())
        pb.write_text(pb.read_text().replace("discovery/bmc.json", "discovery/bmc-{{ inventory_hostname }}.json"))
        self.assertEqual([i for i in ids() if i.startswith("bmc-")], ["bmc-one-file"])   # one note, not two

    def test_sync_managed_moves_per_site_files_into_one_file_per_kind(self):  # GitHub issue #75
        d = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, d)
        run("init_repo.py", str(d), "--components", "proxmox,ansible,discovery,appliances", cwd=d)
        r = run("config_set.py", "sites+={name: home}", "sites+={name: offsite, proxmox: {endpoint: 'https://x:8006'}}",
                cwd=d)
        self.assertEqual(r.returncode, 0, r.stderr)
        disc = d / "discovery"
        old = {"proxmox.json": {"guests": [{"vmid": 100}]}, "proxmox-offsite.json": {"site": "offsite", "guests": []},
               "network.json": {"hosts": {"10.0.0.1": {}}}, "network-offsite.json": {"site": "offsite", "hosts": {}},
               "unifi.json": {"sites": ["Default"], "devices": []},
               "pve-patch-pve1.json": {"node": "pve1", "site": "home", "guests": []},
               "pve-patch-pve1-state.json": {"node": "pve1", "guests": [{"vmid": 100}]},
               "pve-patch-offsite-pve1.json": {"node": "pve1", "site": "offsite", "guests": []}}
        for name, doc in old.items():
            (disc / name).write_text(json.dumps(doc))
        out = run("init_repo.py", str(d), "--sync-managed", "--dry-run", cwd=d).stdout
        self.assertIn("discovery/: move", out)
        self.assertTrue((disc / "proxmox-offsite.json").exists())                   # dry run: nothing moved
        r = run("init_repo.py", str(d), "--sync-managed", cwd=d)
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertEqual(sorted(f.name for f in disc.glob("*.json")),
                         ["network.json", "proxmox.json", "pve-patch.json", "unifi.json"])
        sites = lambda kind: json.loads((disc / f"{kind}.json").read_text())["sites"]
        self.assertEqual(sites("proxmox"), {"home": old["proxmox.json"], "offsite": old["proxmox-offsite.json"]})
        self.assertEqual(sorted(sites("network")), ["home", "offsite"])
        self.assertNotIn("site", sites("network")["offsite"])                     # its key says it (#82)
        self.assertEqual(sites("unifi"), {"home": old["unifi.json"]})
        plans = sites("pve-patch")
        self.assertEqual(plans["home"]["pve1"]["state_before"], old["pve-patch-pve1-state.json"])
        self.assertEqual((plans["home"]["pve1"]["default_site"], plans["offsite"]["pve1"]["default_site"]),
                         (True, False))
        self.assertNotIn("discovery/: move", run("init_repo.py", str(d), "--sync-managed", "--dry-run", cwd=d).stdout)
        net = json.loads((disc / "network.json").read_text())                      # moved by 0.29.x, key kept
        net["sites"]["offsite"]["site"] = "offsite"
        (disc / "network.json").write_text(json.dumps(net))
        self.assertIn('drop the redundant "site" key of offsite',
                      run("init_repo.py", str(d), "--sync-managed", "--dry-run", cwd=d).stdout)
        run("init_repo.py", str(d), "--sync-managed", cwd=d)
        self.assertNotIn("site", sites("network")["offsite"])
        self.assertEqual(sorted(sites("proxmox")["offsite"]), ["guests", "site"])   # proxmox.json keeps its key
        import hmlib                                                                 # readers see every site
        cfg = hmlib.load_config(d)
        self.assertEqual([s["name"] for s, _ in hmlib.proxmox_snapshots(cfg)], ["home", "offsite"])

    def test_site_files_keep_other_sites_and_read_old_layout(self):  # GitHub issue #75
        import hmlib
        d = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, d)
        f = d / "discovery/network.json"
        f.parent.mkdir()
        f.write_text(json.dumps({"hosts": {"10.0.0.1": {}}}))                         # before 0.29.0
        home = {"name": "home", "default": True}
        off = {"name": "offsite", "default": False}
        self.assertEqual(hmlib.site_part(f, home), {"hosts": {"10.0.0.1": {}}})   # the default site's
        self.assertIsNone(hmlib.site_part(f, off))
        hmlib.write_site_part(f, off, {"hosts": {}})
        hmlib.write_site_part(f, home, {"hosts": {"10.0.0.2": {}}})
        self.assertEqual(json.loads(f.read_text()), {"sites": {"offsite": {"hosts": {}},
                                                               "home": {"hosts": {"10.0.0.2": {}}}}})
        unnamed = {"name": "", "default": True}                                     # no sites: in homelab.yaml
        hmlib.write_site_part(f, unnamed, {"hosts": {}})
        self.assertIn("default", hmlib.site_parts(f))
        self.assertEqual(hmlib.site_part(f, home), {"hosts": {"10.0.0.2": {}}})     # its own key wins

    def test_debian_sources(self):  # GitHub issue #84
        script = SCRIPTS.parent / "assets/repo-template/ansible/playbooks/tasks/debian-sources.sh"
        d = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, d)
        (d / "sources.list.d").mkdir()
        (d / "preferences.d").mkdir()
        (d / "sources.list").write_text(
            "# comment\n"
            "deb http://deb.debian.org/debian bullseye main contrib non-free\n"
            "deb [arch=amd64] http://security.debian.org/debian-security bullseye-security main\n"
            "deb http://deb.debian.org/debian sid main\n"
            "deb http://cache.lan:3142/debian bullseye-backports main\n")
        (d / "sources.list.d/docker.list").write_text(
            "deb [signed-by=/k.asc] https://download.docker.com/linux/debian bullseye stable\n")
        (d / "sources.list.d/x.sources").write_text(
            "Types: deb\nURIs: http://deb.debian.org/debian\nSuites: bullseye bullseye-updates\n"
            "Components: main non-free\n\nTypes: deb\nURIs: https://repo.example/apt\nSuites: bullseye\n"
            "Components: main\n")
        (d / "preferences.d/unstable").write_text("Package: *\nPin: release a=unstable\nPin-Priority: 100\n")
        sh = lambda *a: subprocess.run(["sh", str(script), *a], env={**os.environ, "HM_APT_ROOT": str(d)},
                                       capture_output=True, text=True, check=True).stdout
        kinds = lambda out: sorted((l.split("\t")[1], l.split("\t")[2]) for l in out.splitlines())
        self.assertEqual(kinds(sh("list", "bullseye")), [
            ("debian", "bullseye"), ("debian", "bullseye bullseye-updates"), ("debian", "bullseye-security"),
            ("foreign", "bullseye"), ("foreign", "bullseye"), ("foreign", "bullseye-backports"), ("foreign", "sid")])
        self.assertIn(("debian", "bullseye-backports"), kinds(sh("list", "bullseye", "http://cache.lan:3142/")))
        self.assertEqual(sh("pins").strip(), str(d / "preferences.d/unstable"))
        sh("disable", "bullseye")
        sh("rewrite", "bullseye", "bookworm")
        text = (d / "sources.list").read_text()
        self.assertIn("deb http://deb.debian.org/debian bookworm main contrib non-free non-free-firmware\n", text)
        self.assertIn("http://security.debian.org/debian-security bookworm-security main\n", text)
        self.assertIn("#hm-disabled deb http://deb.debian.org/debian sid main\n", text)
        self.assertIn("#hm-disabled deb [signed-by=/k.asc] https://download.docker.com", (d / "sources.list.d/docker.list").read_text())
        self.assertEqual((d / "sources.list.d/x.sources").read_text(),
                         "Types: deb\nURIs: http://deb.debian.org/debian\nSuites: bookworm bookworm-updates\n"
                         "Components: main non-free non-free-firmware\n\nTypes: deb\nURIs: https://repo.example/apt\n"
                         "Suites: bullseye\nComponents: main\n#hm-disabled\nEnabled: no\n")
        self.assertEqual(sorted(f.name for f in (d / "preferences.d").iterdir()), ["unstable.hm-disabled"])
        self.assertEqual([l.split("\t")[1] for l in sh("list", "bookworm").splitlines()], ["debian"] * 3)
        (d / "sources.list").write_text("deb http://security.debian.org/debian-security buster/updates main\n")
        sh("rewrite", "buster", "bullseye")                                       # the suite was renamed
        self.assertEqual((d / "sources.list").read_text(),
                         "deb http://security.debian.org/debian-security bullseye-security main\n")

    def test_debian_sources_upgrade(self):  # GitHub issues #262, #264: foreign_sources=upgrade
        script = SCRIPTS.parent / "assets/repo-template/ansible/playbooks/tasks/debian-sources.sh"
        d = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, d)
        apt, stubs, lists = d / "apt", d / "bin", d / "lists"
        for p in (apt / "sources.list.d", apt / "preferences.d", stubs, lists):
            p.mkdir(parents=True)
        (apt / "sources.list").write_text(
            "deb http://deb.debian.org/debian bookworm main\n"
            "deb http://archive.raspberrypi.org/debian/ bookworm main\n"           # moved for trixie (#264)
            "deb [signed-by=/k.asc] https://download.docker.com/linux/debian bookworm stable\n"
            "deb https://repo.example/flat ./\n"                                    # flat: agnostic
            "deb http://deb.debian.org/debian sid main\n")                         # other release: agnostic
        (apt / "sources.list.d/mongodb.list").write_text(
            "deb https://repo.mongodb.org/apt/debian bookworm/mongodb-org/7.0 main\n")   # path suite, no trixie
        (apt / "sources.list.d/rudder.sources").write_text(
            "Types: deb\nURIs: http://repository.rudder.io/apt/8.3/\nSuites: bookworm\nComponents: main\n\n"
            "Types: deb\nURIs: https://repo.example/stable\nSuites: stable\nComponents: main\n")
        (apt / "preferences.d/rudder").write_text("Package: *\nPin: release n=bookworm\nPin-Priority: 600\n")
        (apt / "preferences.d/docker").write_text("Package: docker-ce\nPin: origin download.docker.com\nPin-Priority: 900\n")
        found = d / "found"
        found.write_text("\n".join([
            "http://archive.raspberrypi.com/debian/dists/trixie/InRelease",
            "https://download.docker.com/linux/debian/dists/trixie/InRelease",
            "http://repository.rudder.io/apt/8.3/dists/trixie/Release",           # no InRelease: Release
            "https://repo.mongodb.org/apt/debian/dists/bookworm/mongodb-org/7.0/InRelease"]) + "\n")
        (stubs / "apt-helper").write_text(textwrap.dedent(f"""\
            #!/bin/sh
            echo "$@" >> {d}/helper.log
            case $1 in
              download-file) grep -qxF "$2" {found} && echo ok > "$3" ;;
              cat-file) cat "$2" ;;
            esac
            """))
        pkgs = {"deb": ("http://deb.debian.org/debian/", "bookworm", "Package: sudo\nVersion: 1.9.13\n\n"
                        "Package: dhcpcd5\nVersion: 9.4.1-24\n"),
                "rpi": ("http://archive.raspberrypi.org/debian/", "bookworm", "Package: raspi-firmware\nVersion: "
                        "1:1.2024+rpt1\n\nPackage: dhcpcd5\nVersion: 9.4.1-24\n"),
                "rudder": ("http://repository.rudder.io/apt/8.3/", "bookworm", "Package: rudder-agent\n"
                           "Version: 8.3.13-debian12\n\nPackage: rudder-api-client\nVersion: 8.3.13\n"),
                "mongo": ("https://repo.mongodb.org/apt/debian/", "bookworm/mongodb-org/7.0",
                          "Package: mongodb-org-server\nVersion: 7.0.14\n\nPackage: mongodb-org-tools\nVersion: 7.0.1\n")}
        targets = []
        for name, (uri, suite, text) in pkgs.items():
            (lists / f"{name}_Packages").write_text(text)
            targets.append(f"{lists}/{name}_Packages\t{uri}\t{suite}")
        (d / "targets").write_text("\n".join(targets) + "\n")
        (stubs / "apt-get").write_text(f"#!/bin/sh\n[ \"$1\" = indextargets ] && cat {d}/targets\n")
        (stubs / "dpkg-query").write_text("#!/bin/sh\nprintf 'ii \\tsudo\\t1.9.13\\nii \\tdhcpcd5\\t9.4.1-24\\n"
                                          "ii \\traspi-firmware\\t1:1.2024+rpt1\\nii \\trudder-agent\\t8.3.13-debian12\\n"
                                          "ii \\tmongodb-org-server\\t7.0.14\\nii \\trudder-api-client\\t8.3.13\\nrc \\tmongodb-org-tools\\t7.0.1\\n'\n")
        for f in stubs.iterdir():
            f.chmod(0o755)
        env = {**os.environ, "HM_APT_ROOT": str(apt), "HM_APT_HELPER": str(stubs / "apt-helper"),
               "PATH": f"{stubs}:{os.environ['PATH']}"}
        sh = lambda *a: subprocess.run(["sh", str(script), *a], env=env, capture_output=True, text=True,
                                       check=True).stdout
        self.assertEqual(sh("foreign-pkgs", "bookworm").splitlines(), [   # dhcpcd5 is in Debian too; tools not installed
            "mongodb-org-server\t7.0.14\thttps://repo.mongodb.org/apt/debian/\tbookworm/mongodb-org/7.0",
            "raspi-firmware\t1:1.2024+rpt1\thttp://archive.raspberrypi.org/debian/\tbookworm",
            "rudder-agent\t8.3.13-debian12\thttp://repository.rudder.io/apt/8.3/\tbookworm",
            "rudder-api-client\t8.3.13\thttp://repository.rudder.io/apt/8.3/\tbookworm"])
        before = {p: p.read_text() for p in apt.rglob("*") if p.is_file()}
        probe = {(Path(l.split("\t")[0]).name, l.split("\t")[3]): l.split("\t")[1:] for l in
                 sh("probe", "bookworm", "trixie").splitlines()}
        self.assertEqual({p: p.read_text() for p in apt.rglob("*") if p.is_file()}, before)   # reads only
        self.assertEqual(probe[("sources.list", "http://archive.raspberrypi.org/debian/")],
                         ["upgrade", "bookworm", "http://archive.raspberrypi.org/debian/", "trixie",
                          "http://archive.raspberrypi.com/debian/", "-", "raspi-firmware"])
        self.assertEqual(probe[("sources.list", "https://download.docker.com/linux/debian")][0], "upgrade")
        self.assertEqual(probe[("rudder.sources", "http://repository.rudder.io/apt/8.3/")],
                         ["upgrade", "bookworm", "http://repository.rudder.io/apt/8.3/", "trixie",
                          "http://repository.rudder.io/apt/8.3/", "-", "rudder-agent,rudder-api-client"])
        self.assertEqual(probe[("mongodb.list", "https://repo.mongodb.org/apt/debian")],
                         ["missing", "bookworm/mongodb-org/7.0", "https://repo.mongodb.org/apt/debian",
                          "trixie/mongodb-org/7.0", "https://repo.mongodb.org/apt/debian", "-", "mongodb-org-server"])
        for key in (("sources.list", "https://repo.example/flat"), ("sources.list", "http://deb.debian.org/debian"),
                    ("rudder.sources", "https://repo.example/stable")):
            self.assertEqual(probe[key][0], "agnostic", key)
        self.assertEqual(len(probe), 7)                                          # foreign entries only
        log = (d / "helper.log").read_text()
        self.assertIn("download-file http://archive.raspberrypi.com/debian/dists/trixie/InRelease", log)  # mapped
        self.assertNotIn("archive.raspberrypi.org/debian/dists/trixie", log)
        self.assertNotIn("repo.example", log)                                    # agnostic: never probed
        # the map row holds from trixie on: not for bookworm, and a missing repository is caught as missing
        self.assertNotIn("raspberrypi.com", sh("probe", "bullseye", "bookworm"))
        self.assertIn("\tmissing\tbookworm\thttp://archive.raspberrypi.org/debian/\tforky\t"
                      "http://archive.raspberrypi.com/debian/\t", sh("probe", "bookworm", "forky"))
        out = sh("upgrade", "bookworm", "trixie")
        text = (apt / "sources.list").read_text()
        self.assertIn("deb http://deb.debian.org/debian bookworm main\n", text)  # Debian: rewrite's job
        self.assertIn("deb http://archive.raspberrypi.com/debian/ trixie main\n", text)
        self.assertIn("deb [signed-by=/k.asc] https://download.docker.com/linux/debian trixie stable\n", text)
        self.assertIn("deb https://repo.example/flat ./\n", text)
        self.assertIn("deb http://deb.debian.org/debian sid main\n", text)
        self.assertEqual((apt / "sources.list.d/mongodb.list").read_text(),
                         "#hm-disabled deb https://repo.mongodb.org/apt/debian bookworm/mongodb-org/7.0 main\n")
        self.assertEqual((apt / "sources.list.d/rudder.sources").read_text(),
                         "Types: deb\nURIs: http://repository.rudder.io/apt/8.3/\nSuites: trixie\nComponents: main\n\n"
                         "Types: deb\nURIs: https://repo.example/stable\nSuites: stable\nComponents: main\n")
        self.assertEqual(sorted(f.name for f in (apt / "preferences.d").iterdir()), ["docker", "rudder.hm-disabled"])
        self.assertIn("upgraded " + str(apt / "sources.list") + ": http://archive.raspberrypi.org/debian/ bookworm -> "
                      "http://archive.raspberrypi.com/debian/ trixie", out)
        self.assertIn("disabled " + str(apt / "sources.list.d/mongodb.list"), out)
        self.assertIn("disabled pin file " + str(apt / "preferences.d/rudder"), out)
        self.assertNotIn("changed", sh("upgrade", "bookworm", "trixie"))       # a second run changes nothing
        (apt / "sources.list.d/mongodb.list").write_text(
            "deb https://repo.mongodb.org/apt/debian bookworm/mongodb-org/7.0 main\n")
        sh("upgrade", "bookworm", "trixie", "", "keep")                           # foreign_fallback=keep
        self.assertEqual((apt / "sources.list.d/mongodb.list").read_text(),
                         "deb https://repo.mongodb.org/apt/debian bookworm/mongodb-org/7.0 main\n")
        bad = subprocess.run(["sh", str(script), "upgrade", "bookworm", "trixie", "", "switch"], env=env,
                             capture_output=True, text=True)
        self.assertEqual(bad.returncode, 2)

    def test_release_pitfalls(self):  # GitHub issues #263, #265
        script = SCRIPTS.parent / "assets/repo-template/ansible/playbooks/tasks/release-pitfalls.sh"
        d = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, d)
        root, stubs = d / "root", d / "bin"
        for p in (root / "etc/sysctl.d", root / "etc/systemd/system", root / "etc/cron.d", root / "usr/local/bin",
                  root / "opt/app", root / "etc/apt", stubs):
            p.mkdir(parents=True)
        (root / "etc/sysctl.conf").write_text("# kernel settings\n#net.ipv4.conf.all.rp_filter=1\n\n"
                                              "net.ipv4.ip_forward = 1\n; note\nnet.ipv6.conf.all.forwarding=1\n")
        (root / "etc/sysctl.d/10-mine.conf").write_text("vm.swappiness = 10\n-net.core.somaxconn = 1024\nkernel.*.x = 1\n")
        (root / "etc/systemd/system/app.service").write_text("[Service]\nExecStart=/usr/bin/docker-compose up\n")
        (root / "etc/cron.d/backup").write_text("0 1 * * * root cd /opt/app && docker-compose stop\n")
        (root / "usr/local/bin/new.sh").write_text("docker compose -f docker-compose.yml up\n")      # already new
        (root / "opt/app/old.sh").write_text("exec docker-compose -f docker-compose.yaml pull\n")
        (root / "etc/apt/docker-compose.list").write_text("docker-compose \n")                    # not a caller
        state = d / "installed"
        state.write_text("docker-compose\ndocker-compose-plugin\n")
        (stubs / "dpkg-query").write_text(f"#!/bin/sh\ngrep -qx \"$3\" {state} && printf 'ii ' || printf 'un '\n")
        (stubs / "dpkg").write_text(f"#!/bin/sh\necho \"$@\" >> {d}/dpkg.log\n"
                                    f"grep -vx \"$2\" {state} > {state}.n; mv {state}.n {state}\n")
        (stubs / "sysctl").write_text("#!/bin/sh\ncase $2 in net.ipv4.ip_forward) echo 1 ;; vm.swappiness) echo 60 ;;\n"
                                      "net.ipv4.tcp_rmem) printf '4096\\t131072  6291456\\n' ;; *) exit 255 ;; esac\n")
        for f in stubs.iterdir():
            f.chmod(0o755)
        env = {**os.environ, "HM_ROOT": str(root), "PATH": f"{stubs}:{os.environ['PATH']}"}
        sh = lambda *a, check=True: subprocess.run(["sh", str(script), *a], env=env, capture_output=True, text=True,
                                                   check=check)
        found = [l.split("\t") for l in sh("check", "trixie").stdout.splitlines()]
        self.assertEqual([f[:2] for f in found], [["sysctl-conf", "-"], ["compose-conflict", "remove:docker-compose"]])
        self.assertIn("net.ipv4.ip_forward, net.ipv6.conf.all.forwarding, which trixie no longer reads", found[0][2])
        self.assertIn("-e remove_conflicting=docker-compose", found[1][2])
        self.assertTrue(found[1][2].endswith("Still calling docker-compose: /etc/cron.d/backup, "
                                             "/etc/systemd/system/app.service, /opt/app/old.sh"), found[1][2])
        self.assertEqual(sh("check", "bookworm").stdout, "")                      # pitfalls are per target release
        self.assertEqual(sh("sysctl").stdout, "net.core.somaxconn = ?\nnet.ipv4.ip_forward = 1\n"
                                              "net.ipv6.conf.all.forwarding = ?\nvm.swappiness = 60\n")
        self.assertEqual(sh("sysctl", "net.ipv4.tcp_rmem").stdout, "net.ipv4.tcp_rmem = 4096 131072 6291456\n")
        refused = sh("fix", "trixie", check=False)                               # no consent: docker-compose stays
        self.assertEqual(refused.returncode, 1)
        self.assertIn("fixed sysctl-conf", refused.stdout)
        self.assertIn("docker-compose", state.read_text().split())
        self.assertEqual((root / "etc/sysctl.d/99-local.conf").read_text(),
                         "# Moved from /etc/sysctl.conf by homelab-manager before the upgrade to trixie (GitHub issue "
                         "#263).\nnet.ipv4.ip_forward = 1\nnet.ipv6.conf.all.forwarding=1\n")
        self.assertEqual((root / "etc/sysctl.conf").read_text(),
                         "# kernel settings\n#net.ipv4.conf.all.rp_filter=1\n\n#hm-moved to sysctl.d/99-local.conf: "
                         "net.ipv4.ip_forward = 1\n; note\n#hm-moved to sysctl.d/99-local.conf: "
                         "net.ipv6.conf.all.forwarding=1\n")
        out = sh("fix", "trixie", "nginx,docker-compose").stdout
        self.assertIn("fixed compose-conflict", out)
        self.assertEqual((d / "dpkg.log").read_text(), "--remove docker-compose\n")
        self.assertEqual(sh("check", "trixie").stdout, "")                        # fixed: nothing left
        self.assertEqual(sh("fix", "trixie").stdout, "")                          # and a second fix changes nothing
        self.assertEqual(sh("sysctl").stdout.count("net.ipv4.ip_forward = 1"), 1)  # read from 99-local.conf now
        self.assertEqual(sh("bogus", check=False).returncode, 2)

    def test_dist_upgrade_release_pitfalls(self):  # GitHub issues #263, #265
        pb = (SCRIPTS.parent / "assets/repo-template/ansible/playbooks/dist-upgrade-debian.yml").read_text()
        pre, upgrade = pb.split("\n- name: Debian release upgrade\n")
        self.assertIn("tasks/release-pitfalls.sh check {{ target_release }}", pre)
        self.assertLess(pre.index("tasks/release-pitfalls.sh check"), pre.index("- name: Findings"))
        self.assertIn("remove_conflicting", pre)
        order = [upgrade.index(t) for t in (
            "/etc/sysctl.conf /etc/sysctl.d", "tasks/release-pitfalls.sh sysctl\n", "- name: Simulate the upgrade",
            "- name: It removes no package installed only from a foreign",
            "tasks/release-pitfalls.sh fix {{ target_release }}", "- name: Put the APT configuration back",
            "- systemd-run", "ansible.builtin.reboot", "tasks/release-pitfalls.sh sysctl {{")]
        self.assertEqual(order, sorted(order))                                    # fixed before the upgrade
        for pat in ("'*.dpkg-bak'", "'*.dpkg-old'", "'*.dpkg-dist'"):
            self.assertIn(pat, upgrade)
        # inside {{ }} Ansible keeps the backslash of '\t': split on hm_tab, a real tab (GitHub issue #262)
        self.assertNotIn("split', '\\t'", pb)
        self.assertEqual(pb.count('    hm_tab: "\\t"'), 2)

    def _el_fixture(self):
        """A fixture root for tasks/el-upgrade.sh (GitHub issue #266) and stubs of rpm, dnf, curl and gpg in PATH."""
        d = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, d)
        root, bin_ = d / "root", d / "bin"
        repos = root / "etc/yum.repos.d"
        for p in (repos, root / "etc/dnf/modules.d", root / "usr/local/bin", root / "etc/pki/rpm-gpg", bin_):
            p.mkdir(parents=True)
        (repos / "Rocky-BaseOS.repo").write_text(
            "[baseos]\nname=BaseOS\nmirrorlist=https://mirrors.rockylinux.org/mirrorlist?repo=BaseOS-$releasever\n"
            "enabled=1\n")
        (repos / "Rocky-PowerTools.repo").write_text(
            "[powertools]\nmirrorlist=https://mirrors.rockylinux.org/mirrorlist?repo=PowerTools-$releasever\nenabled=1\n")
        (repos / "epel.repo").write_text(
            "[epel]\nmetalink=https://mirrors.fedoraproject.org/metalink?repo=epel-8&arch=$basearch\nenabled=1\n\n"
            "[epel-testing]\nmetalink=https://mirrors.fedoraproject.org/metalink?repo=testing-epel8\nenabled=0\n")
        (repos / "zabbix.repo").write_text(
            "[zabbix]\nname=Zabbix\nbaseurl=https://repo.zabbix.com/zabbix/7.0/rhel/8/$basearch/\nenabled=1\n"
            "gpgkey=file:///etc/pki/rpm-gpg/RPM-GPG-KEY-ZABBIX\n\n"
            "[zabbix-non-supported]\nbaseurl=https://repo.zabbix.com/non-supported/rhel/8/$basearch/\nenabled=1\n")
        (repos / "zabbix-third-party.repo").write_text(   # GitHub issue #266: the distribution's name in the path
            "[zabbix-third-party]\nbaseurl=https://repo.zabbix.com/third-party/2024-10/rocky/8/$basearch/\nenabled=1\n\n"
            "[zabbix-sources]\nbaseurl=https://repo.zabbix.com/zabbix/7.2/release/rocky/8/SRPMS/\nenabled=0\n")
        (repos / "docker-ce.repo").write_text(
            "[docker-ce-stable]\nbaseurl=https://download.docker.com/linux/centos/$releasever/$basearch/stable\n"
            "enabled=1\n")
        (repos / "vendor.repo").write_text(
            "[erlang]\nbaseurl=\n  https://packagecloud.io/rabbitmq/erlang/el/8/$basearch\nenabled=1\n\n"
            "[old]\nbaseurl=https://repo.example/el8/\nenabled = 1\n\n[plain]\nbaseurl=https://repo.example/noarch/\n")
        (repos / "rpmfusion-free-updates.repo").write_text(   # GitHub issue #266: the release in the query
            "[rpmfusion-free-updates]\nname=RPM Fusion for EL 8 - Free - Updates\n"
            "#baseurl=http://download1.rpmfusion.org/free/el/updates/8/$basearch/\n"
            "mirrorlist=http://mirrors.rpmfusion.org/mirrorlist?repo=free-el-updates-released-8&arch=$basearch\n"
            "enabled=1\ngpgcheck=1\ngpgkey=file:///etc/pki/rpm-gpg/RPM-GPG-KEY-rpmfusion-free-el-8\n\n"
            "[rpmfusion-free-updates-debuginfo]\n"
            "mirrorlist=http://mirrors.rpmfusion.org/mirrorlist?repo=free-el-updates-released-debug-8&arch=$basearch\n"
            "enabled=0\n")
        (root / "etc/dnf/modules.d/nodejs.module").write_text(
            "[nodejs]\nname=nodejs\nstream=18\nprofiles=\nstate=enabled\n")
        (root / "etc/dnf/modules.d/php.module").write_text("[php]\nname=php\nstream=\nprofiles=\nstate=\n")
        for name, stream in (("postgresql", "16"), ("redis", "5"), ("nginx", "1.24"), ("perl", "5.26"),
                             ("container-tools", "rhel8"), ("mariadb", "10.5")):   # GitHub issue #266
            (root / f"etc/dnf/modules.d/{name}.module").write_text(
                f"[{name}]\nname={name}\nstream={stream}\nprofiles=\nstate=enabled\n")
        (root / "var/lib/rpm").mkdir(parents=True)
        (root / "var/lib/rpm/Packages").write_text("rpmdb")
        (root / "var/lib/rpm/__db.001").write_text("lock")
        (root / "usr/local/bin/certbot").write_text("#!/usr/bin/python3.9\nimport certbot\n")
        (root / "usr/local/bin/tool.sh").write_text("#!/bin/sh\necho\n")
        (root / "usr/local/bin/tool.bin").write_bytes(b"\x7fELF\x00\x00\x02\n")   # a binary: no warning
        (root / "etc/pki/rpm-gpg/RPM-GPG-KEY-Rocky-9").write_text("KEYID 350d275d\n")
        log = d / "calls"
        stubs = {
            # rpm: owners, package lists, erase tests, requires, keys; every call logged
            "rpm": r"""
echo "rpm $*" >> "$LOG"
case "$1" in
  # a scratch database of a repository's keys (the dry run's signature check, GitHub issue #266)
  --dbpath) kd=$2; shift 2
    case "$1" in
      --initdb) mkdir -p "$kd" ;;
      --import) sed -n 's/^KEYID //p' "$2" >> "$kd/keys" ;;
      -K) case "$2" in *ffmpeg*) echo "$2: digests SIGNATURES NOT OK" ;; *) echo "$2: digests signatures OK" ;; esac ;;
      -q) cat "$kd/keys" 2>/dev/null ;;
    esac
    exit 0 ;;
  -qf) case "${4##*/}" in Rocky-*|rocky*) echo rocky-repos ;; epel*) echo epel-release ;;
         *) echo "file $4 is not owned by any package"; exit 1 ;; esac ;;
  -qp) case "$*" in
         *SIZE*) printf 'python3-six\t3145728\n' ;;
         *RSAHEADER*) echo 'RSA/SHA256, Mon 01 Dec 2025, Key ID 1234567808efa7dd' ;;
         *) for f; do :; done; f=${f##*/}; echo "${f%%-[0-9]*}" ;;
       esac ;;
  -qa) case "$*" in
         *MODULARITYLABEL*) printf 'nodejs\t18.20.4\tnodejs:18:8100020240807161023:9b6ee0ec\n'
                            printf 'npm\t10.7.0\tnodejs:18:8100020240807161023:9b6ee0ec\n'
                            printf 'postgresql-server\t16.4\tpostgresql:16:8100020240801:1\n'
                            printf 'postgresql\t16.4\tpostgresql:16:8100020240801:1\n'
                            printf 'redis\t5.0.3\tredis:5:8100020240101:1\n'
                            printf 'nginx\t1.24.0\tnginx:1.24:8100020240101:1\n'
                            printf 'perl-libs\t5.26.3\tperl:5.26:8100020240101:1\n'
                            printf 'perl-interpreter\t5.26.3\tperl:5.26:8100020240101:1\n'
                            printf 'perl-Errno\t1.28\tperl:5.26:8100020240101:1\n'
                            printf 'podman\t4.9.4\tcontainer-tools:rhel8:8100020240101:1\n'
                            printf 'bash\t4.4.20\t(none)\n' ;;
         *SIZE*) printf 'iptables\t1048576\ngone-pkg\t1048576\nbash\t9999999\n' ;;
         *python39*) [ -f "$D/python39-gone" ] || printf 'python39\npython39-six\n' ;;
         *rpmfusion*) echo rpmfusion-free-release ;;
         *VENDOR*) printf 'kerio\tKerio Technologies\nbash\tRocky Enterprise Software Foundation\n' ;;
         *RSAHEADER*) printf 'bash\tRSA/SHA256, Mon 01 Jan 2024, Key ID 15af5dac6d745a60\n'
                      printf 'x264-libs\tRSA/SHA1, Tue 08 Jan 2019, Key ID 979f0c69158b3811\n'
                      printf 'ffmpeg-libs\tRSA/SHA1, Tue 08 Jan 2019, Key ID 979f0c69158b3811\n'
                      printf 'oldsha\tRSA/SHA1, Tue 08 Jan 2019, Key ID 979f0c69158b3811\n'
                      printf 'gone-pkg\tRSA/SHA1, Tue 08 Jan 2019, Key ID 979f0c69158b3811\n'
                      printf 'rpmfusion-free-release\tRSA/SHA1, Tue 29 Jan 2019, Key ID 979f0c69158b3811\n'   # swapped
                      printf 'gpg-pubkey\t(none)\nunsigned\t(none)\n' ;;
         # --nosignature: every package; plain rpm -qa (EL9) skips the SHA-1 signed x264-libs
         *nosignature*) printf 'spax\t1.5.3-13.el8.x86_64\nmailx\t12.5-30.el8_10.x86_64\nlibcroco\t0.6-4.el8_2.x86_64\n'
                        printf 'bash\t5.1.8-9.el9.x86_64\ngpg-pubkey\t1-1.el8\nnotel8\t1-1.el80.x86_64\n'
                        printf 'python2-pip-wheel\t9.0.3-22.module+el8.10.0+1234+abcd.noarch\n'
                        printf 'ilmbase\t2.2.0-13.el8.x86_64\nx264-libs\t0.157-12.20190717git3759fcb.el8.x86_64\n' ;;
         *"NAME} "*) echo 'spax mailx libcroco bash gpg-pubkey notel8 python2-pip-wheel ilmbase ' ;;
       esac ;;
  -e) case "$*" in
        *--test*ilmbase*) echo 'error: Failed dependencies:'
                          echo '	libIex-2_2.so.12()(64bit) is needed by (installed) ImageMagick-libs-6.9.13.25-1.el9.x86_64'
                          echo '	ilmbase is needed by (installed) spax-1.5.3-13.el8.x86_64'; exit 1 ;;
        *--test*spax*foo*) exit 0 ;;
        *--test*spax*) echo 'error: Failed dependencies:'; echo '	spax is needed by (installed) foo-1-1.el9.x86_64'; exit 1 ;;
        *--test*) exit 0 ;;
        *python39*) touch "$D/python39-gone" ;;
      esac ;;
  -Uvh) printf '[crb]\nname=CRB\nenabled=0\n' > "$HM_EL_ROOT/etc/yum.repos.d/rocky.repo" ;;
  -U) printf '\tfile /usr/lib/python3.9/site-packages/six.py from install of python3-six-1.15.0-9.el9.noarch conflicts with file from package python39-six-1.11.0-3.module+el8.4.0+595.noarch\n'
      printf '\tfile /usr/sbin/x from install of x-nft-1-1.el9.x86_64 conflicts with file from package gone-pkg-2-1.el8.x86_64\n'
      # a vendor build without a dist tag, built again for EL9: a reinstall, not a conflict (GitHub issue #266)
      printf '\tfile /usr/bin/bsondump from install of mongodb-database-tools-100.20.1-1.x86_64 conflicts with file from package mongodb-database-tools-100.20.1-1.x86_64\n'
      printf '\tfile /usr/bin/t from install of tools-2-1.x86_64 conflicts with file from package tools-1-1.x86_64\n' ;;
  -q) case "$2" in
        --nosignature) case "$*" in *nginx) echo 1.24.0 ;; esac ;;
        iptables-ebtables) [ -f "$D/ebtables-gone" ] && exit 1; exit 0 ;;
        --requires) [ "$3" = kerio ] && printf 'libcrypt.so.1()(64bit)\nlibc.so.6()(64bit)\nlibssl.so.1.1()(64bit)\n'; exit 0 ;;
        --whatprovides) echo "$3" ;;
        --qf) case "$4" in rocky-release) echo 8.10 ;; gpg-pubkey-*) echo "$4" ;; esac ;;
        gpg-pubkey) printf 'gpg-pubkey-2f86d6a1-5cf7cefb\t2f86d6a1\tgpg(Fedora EPEL (8))\n'
                    printf 'gpg-pubkey-350d275d-6279464b\t350d275d\tgpg(Rocky 9)\n'
                    printf 'gpg-pubkey-a14fe591-578876fd\ta14fe591\tgpg(Zabbix old)\n'
                    printf 'gpg-pubkey-158b3811-5c33874c\t158b3811\tgpg(RPM Fusion free repository for EL (8) <x@y>)\n' ;;
      esac ;;
esac
case "$*" in *--nodeps*iptables-ebtables*) touch "$D/ebtables-gone" ;; esac
exit 0
""",
            # dnf: a transaction for --assumeno, files for --downloadonly, URLs for repoquery
            "dnf": r"""
echo "dnf $*" >> "$LOG"
for a in "$@"; do case $a in --downloaddir=*) dir=${a#*=} ;; --installroot=*) r=${a#*=} ;; esac; done
case "$*" in
  *"module list"*) cat <<'EOF'
Rocky Linux 9 - AppStream
Name        Stream   Profiles                                    Summary
nodejs      18       common [d], development, minimal, s2i       Javascript runtime
nodejs      20       common [d], development, minimal, s2i       Javascript runtime
nodejs      22       common [d], development, minimal, s2i       Javascript runtime
nodejs      24       common [d], development, minimal, s2i       Javascript runtime
postgresql  15       client, server [d]                          PostgreSQL server and client module
postgresql  16       client, server [d]                          PostgreSQL server and client module
redis       7        common [d]                                  Redis persistent key-value database

Rocky Linux 9 - CRB
Name        Stream   Profiles                                    Summary
nodejs      22       common [d], development, minimal, s2i       Javascript runtime

Hint: [d]efault, [e]nabled, [x]disabled, [i]nstalled
EOF
    ;;
  *--assumeno*) [ -n "${r:-}" ] && ls "$r/etc/dnf/modules.d" "$r/var/lib/rpm" | grep -v : | grep . | tr '\n' ' ' >> "$LOG.root"
    echo >> "$LOG.root"
    cat <<'EOF'
Dependencies resolved.
Installing:
 python3                       x86_64   3.9.25-17.el9_9               hm-baseos      24 k
     replacing  oldsha.x86_64 1-1.el8
Upgrading:
 bash                          x86_64   5.1.8-9.el9                   hm-baseos     1.6 M
 ffmpeg-libs                   x86_64   6.1.2-1.el9                   rpmfusion-free-updates  7 M
 a-very-long-package-name-that-wraps-the-table
                               noarch   1.0-1.el9                     hm-appstream   10 k
 perl-interpreter              x86_64   4:5.32.1-481.el9              hm-appstream  72 k
 redis                         x86_64   6.2.7-1.el9                   hm-appstream 1.3 M
 postgresql-server             x86_64   16.4-1.module+el9.4.0+1+a.x   hm-appstream 6 M
Downgrading:
 nginx                         x86_64   1:1.20.1-14.el9_2.1           hm-appstream  36 k
Installing module profiles:
 postgresql/server
Enabling module streams:
 postgresql                             16
Removing dependent packages:
 iptables                      x86_64   1.8.5-11.el8                  @System       8.5 M
 gone-pkg                      x86_64   2-1.el8                       @System        1 M
Transaction Summary
Install     1 Package
Operation aborted.
EOF
    exit 1 ;;
  *--downloadonly*) mkdir -p "$dir"; head -c 2097152 /dev/zero > "$dir/python3-six-1.15.0-9.el9.noarch.rpm"
                    : > "$dir/ffmpeg-libs-6.1.2-1.el9.x86_64.rpm" ;;
  *--installed*) printf 'gone-pkg rpmfusion-free-updates\niptables baseos\n' ;;
  *repoquery*) echo "stdin [$(cat)]" >> "$LOG"   # a prompt would read this: empty (GitHub #266)
               echo https://dl.example/rpmfusion-free-release-9-1.noarch.rpm
               echo https://dl.example/rocky-release-9.9-1.0.el9.noarch.rpm
               echo https://dl.example/rocky-repos-9.9-1.0.el9.noarch.rpm
               echo https://dl.example/epel-release-9-11.el9.noarch.rpm ;;
esac
exit 0
""",
            "curl": r"""echo "curl $*" >> "$LOG"; while [ $# -gt 1 ]; do [ "$1" = -o ] && touch "$2"; shift; done""",
            # gpg: the EPEL 8 key is SHA-1 signed; key files carry their id
            "gpg": r"""
case "$*" in
  *--show-keys*) for f; do :; done; printf 'pub:-:4096:1:ABCDEF12%s:0:::\n' "$(sed -n 's/^KEYID //p' "$f")" ;;
  *--list-packets*) if grep -q 2f86d6a1; then d=2; else d=8; fi
    printf ':signature packet: algo 1, keyid X\n\tversion 4, created 1, md5len 0, sigclass 0x13\n\tdigest algo %s, begin\n' $d ;;
esac
""",
        }
        for name, body in stubs.items():
            (bin_ / name).write_text("#!/bin/sh\n" + body.lstrip("\n"))
            (bin_ / name).chmod(0o755)
        env = {**os.environ, "PATH": f"{bin_}:{os.environ['PATH']}", "HM_EL_ROOT": str(root), "HM_EL_TMP": str(d),
               "LOG": str(log), "D": str(d)}
        script = SCRIPTS.parent / "assets/repo-template/ansible/playbooks/tasks/el-upgrade.sh"
        sh = lambda *a: subprocess.run(["sh", str(script), *a], env=env, capture_output=True, text=True, check=True,
                                       input="y\n").stdout   # what a prompt would read, unless the script closes stdin
        return root, log, sh

    def _el_rpm(self, installed, provides=(), files=None, needed=()):
        """tasks/el-upgrade.sh with an rpm stub: installed is name → version-release.arch, files name → [path…]
        (rpm -ql), needed the names rpm -e --test refuses."""
        d = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, d)
        rows = "".join(f"{n}\\t{v}\\n" for n, v in installed.items())
        ql = "".join(f"    {n}) printf '%s\\n' {' '.join(fs)} ;;\n" for n, fs in (files or {}).items())
        (d / "rpm").write_text(f"""#!/bin/sh
case "$*" in
  *--whatprovides*) for a; do last=$a; done; case " {' '.join(provides)} " in *" $last "*) exit 0 ;; esac; exit 1 ;;
  *"%{{NAME}}\\t"*) printf '{rows}' ;;
  *"%{{NAME}} "*) printf '%s ' {' '.join(installed)} ;;
  "-ql "*) case "$2" in
{ql}  esac ;;
  *"-e --test"*) for a; do last=$a; done; case " {' '.join(needed)} " in *" $last "*) exit 1 ;; esac; exit 0 ;;
esac
""")
        (d / "rpm").chmod(0o755)
        script = SCRIPTS.parent / "assets/repo-template/ansible/playbooks/tasks/el-upgrade.sh"
        return d, lambda *a: subprocess.run(["sh", str(script), *a], capture_output=True, text=True, check=True,
                                            stdin=subprocess.DEVNULL, timeout=30,
                                            env={**os.environ, "PATH": f"{d}:{os.environ['PATH']}"}).stdout

    def test_el_upgrade_vendor_el8_spelling(self):  # GitHub issue #266: rudder-agent 8.3.13-1.EL.8
        d, sh = self._el_rpm({"rudder-agent": "8.3.13-1.EL.8.x86_64", "zabbix-agent2": "7.0.1-release1.el8.x86_64",
                              "nodejs": "1:20.19.2-1.module+el8.10.0+1956+8bd5d1d4.x86_64", "bash": "5.1.8-9.el9.x86_64",
                              "foo": "1.0-1.el80.x86_64", "kernel": "4.18.0-553.el8_10.x86_64"})
        self.assertEqual([l.split("\t")[0] for l in sh("leftovers", "8").splitlines()],
                         ["kernel", "nodejs", "rudder-agent", "zabbix-agent2"])          # not .el80, not el9

    def test_lxc_known_failures(self):  # GitHub issue #285: auth-rpcgss-module and kernel mounts in a container
        script = SCRIPTS.parent / "assets/repo-template/ansible/playbooks/files/lxc-known-failures.sh"
        def run(mode, failed, virt="lxc", uid_map="0 100000 65536", module=True, journal=""):
            d = Path(tempfile.mkdtemp())
            self.addCleanup(shutil.rmtree, d)
            (d / "proc/self").mkdir(parents=True)
            (d / "proc/self/uid_map").write_text(f"         {uid_map}\n")
            if module:
                (d / "sys/module/auth_rpcgss").mkdir(parents=True)
            (d / "bin").mkdir()
            (d / "bin/systemd-detect-virt").write_text(f"#!/bin/sh\necho {virt}\n")
            rows = "".join(f"{u} loaded failed failed x\\n" for u in failed)
            (d / "bin/systemctl").write_text(f"""#!/bin/sh
echo "$*" >> {d}/log
case "$1" in list-units) printf '{rows}' ;; esac
""")
            (d / "bin/journalctl").write_text(f"#!/bin/sh\nprintf '{journal}'\n")
            for b in (d / "bin").iterdir():
                b.chmod(0o755)
            r = subprocess.run(["sh", str(script), mode], capture_output=True, text=True, timeout=30,
                               env={**os.environ, "PATH": f"{d / 'bin'}:{os.environ['PATH']}", "HM_LXC_ROOT": str(d)})
            self.assertEqual(r.returncode, 0, r.stderr)
            log = (d / "log").read_text().splitlines() if (d / "log").exists() else []
            return [l.split("\t")[:2] for l in r.stdout.splitlines()], [l for l in log if not l.startswith("list-units")]
        units = ["auth-rpcgss-module.service", "sys-kernel-debug.mount", "nginx.service"]
        self.assertEqual(run("check", units), ([["mask", "auth-rpcgss-module.service"], ["mask", "sys-kernel-debug.mount"]],
                                              []))                         # read-only; nginx is a real failure
        self.assertEqual(run("fix", units), ([["masked", "auth-rpcgss-module.service"], ["masked", "sys-kernel-debug.mount"]],
                                            ["mask auth-rpcgss-module.service", "reset-failed auth-rpcgss-module.service",
                                             "mask sys-kernel-debug.mount", "reset-failed sys-kernel-debug.mount"]))
        # the node hasn't loaded the module: reported, never masked
        self.assertEqual(run("fix", units[:1], module=False), ([["node", "auth-rpcgss-module.service"]], []))
        # a privileged container can mount them: left alone
        self.assertEqual(run("fix", units, uid_map="0 0 4294967295"), ([["masked", "auth-rpcgss-module.service"]],
                                                                       ["mask auth-rpcgss-module.service",
                                                                        "reset-failed auth-rpcgss-module.service"]))
        self.assertEqual(run("fix", units, virt="none"), ([], []))           # not a container
        self.assertEqual(run("check", []), ([], []))
        # GitHub issue #266: chronyd can't set the clock in a container, rpc_pipefs can't be mounted unprivileged
        more = ["chronyd.service", "var-lib-nfs-rpc_pipefs.mount"]
        self.assertEqual(run("check", more)[0], [["mask", "chronyd.service"], ["mask", "var-lib-nfs-rpc_pipefs.mount"]])
        self.assertEqual(run("check", more, uid_map="0 0 4294967295")[0], [])   # privileged, no adjtimex error logged
        self.assertEqual(run("check", more, uid_map="0 0 4294967295",
                             journal="Fatal error : adjtimex(0x8001) failed : Operation not permitted\\n")[0],
                         [["mask", "chronyd.service"]])
        pbs = SCRIPTS.parent / "assets/repo-template/ansible/playbooks"
        for name, call in (("lxc-baseline.yml", "--, /bin/sh, -s, fix]"),
                           ("dist-upgrade-el.yml", "files/lxc-known-failures.sh fix"),
                           ("patch-linux.yml", "files/lxc-known-failures.sh {{ 'fix' if lxc_mask_known")):
            self.assertIn(call, (pbs / name).read_text(), name)
        self.assertIn("ansible/playbooks/files/lxc-known-failures.sh", (SCRIPTS / "init_repo.py").read_text())

    def test_el_upgrade_release_packages(self):  # GitHub issue #266: zabbix-release …el8 after the upgrade
        repo = ["/etc/yum.repos.d/zabbix.repo", "/etc/yum.repos.d/zabbix-third-party.repo",
                "/etc/pki/rpm-gpg/RPM-GPG-KEY-ZABBIX-B5333005"]
        d, sh = self._el_rpm({"zabbix-release": "7.2-1.el8.noarch", "vendor-release": "1-1.el8.noarch",
                              "epel-release": "8-22.el8.noarch",
                              "mytool": "1-1.el8.x86_64", "bash": "5.1.8-9.el9.x86_64"},
                             files={"zabbix-release": repo + ["/usr/share/doc/zabbix-release/README"],
                                    "vendor-release": ["/etc/yum.repos.d/vendor.repo"],
                                    "epel-release": ["/etc/yum.repos.d/epel.repo", "/etc/pki/rpm-gpg/RPM-GPG-KEY-EPEL-8"],
                                    "mytool": ["/usr/bin/mytool"]},
                             needed=["vendor-release"])
        # EPEL's (swapped by prepare), a package without repository files and one something needs are left out
        self.assertEqual(sh("releasepkgs", "8"), "zabbix-release\t" + " ".join(repo) + "\n")
        pb = (SCRIPTS.parent / "assets/repo-template/ansible/playbooks/dist-upgrade-el.yml").read_text()
        drop = pb.index("['rpm', '-e', '--justdb', '--nodeps'] + hm_el_relpkgs")    # never a plain rpm -e or dnf remove
        self.assertGreater(drop, pb.index("tasks/el-upgrade.sh releasepkgs"))
        self.assertGreater(drop, pb.index("- name: After an EL release upgrade"))

    def test_el_upgrade_release_packages_before_the_sync(self):  # GitHub issue #266: zabbix-release 7.2 el9 replaced
        script = SCRIPTS.parent / "assets/repo-template/ansible/playbooks/tasks/el-upgrade.sh"
        prepare = script.read_text()
        prepare = prepare[prepare.index("\nprepare() {"):prepare.index("\nsync() {")]
        # after the swap and the rewrite, so distro-sync finds no EL8 release package to upgrade; files stay
        self.assertGreater(prepare.index('rel=$(releasepkgs "$from"'), prepare.index("rewrite_file"))
        self.assertIn("rpm -e --justdb --nodeps $rel", prepare)
        pb = (SCRIPTS.parent / "assets/repo-template/ansible/playbooks/dist-upgrade-el.yml").read_text()
        pre = pb[:pb.index("- name: Containers only")]
        self.assertIn("tasks/el-upgrade.sh releasepkgs {{ hm_el_from }}\n          register: hm_el_relpkgs_before", pre)
        self.assertIn("release_packages_dropped:", pre)
        # the after-steps compare the repository URLs with the backup's, the EL8 → EL9 rewrite aside
        d = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, d)
        old, now = d / "old/etc/yum.repos.d", d / "root/etc/yum.repos.d"
        for p in (old, now, d / "bin", d / "tmp"):
            p.mkdir(parents=True)
        (old / "zabbix.repo").write_text(
            "[zabbix]\nname=Zabbix 8.0 (managed by homelab-manager)\nbaseurl=https://repo.zabbix.com/zabbix/8.0/stable/rhel/8/$basearch/\n"
            "enabled=1\n\n[zabbix-tools]\nbaseurl=https://repo.zabbix.com/zabbix-tools/rocky/8/$basearch/\nenabled=1\n")
        (old / "docker-ce.repo").write_text("[docker-ce-stable]\nbaseurl=https://download.docker.com/linux/centos/$releasever/x\n")
        (old / "Rocky-BaseOS.repo").write_text("[baseos]\nmirrorlist=https://mirrors.rockylinux.org/mirrorlist?repo=BaseOS-$releasever\n")
        (now / "zabbix.repo").write_text(
            "[zabbix]\nname=Zabbix Official Repository\nbaseurl=https://repo.zabbix.com/zabbix/7.2/stable/rocky/9/$basearch/\n"
            "enabled=1\n\n[zabbix-tools]\nbaseurl=https://repo.zabbix.com/zabbix-tools/rocky/9/$basearch/\nenabled=1\n")
        (now / "docker-ce.repo").write_text((old / "docker-ce.repo").read_text())
        (now / "rocky.repo").write_text("[baseos]\nmirrorlist=https://mirrors.rockylinux.org/mirrorlist?repo=BaseOS-$releasever$rltype\n")
        subprocess.run(["tar", "-C", str(d / "old"), "-czf", str(d / "backup.tar.gz"), "etc/yum.repos.d"], check=True)
        (d / "bin/rpm").write_text("#!/bin/sh\nexit 1\n")
        (d / "bin/rpm").chmod(0o755)
        r = subprocess.run(["sh", str(script), "repochanges", str(d / "backup"), "8", "9"], capture_output=True, text=True,
                           check=True, stdin=subprocess.DEVNULL, timeout=30,
                           env={**os.environ, "PATH": f"{d / 'bin'}:{os.environ['PATH']}", "HM_EL_ROOT": str(d / "root"),
                                "HM_EL_TMP": str(d / "tmp")})
        # only the section whose series changed; the distribution's own repositories are not compared
        self.assertEqual(r.stdout, "zabbix\thttps://repo.zabbix.com/zabbix/8.0/stable/rhel/9/$basearch/\t"
                                   "https://repo.zabbix.com/zabbix/7.2/stable/rocky/9/$basearch/\n")
        self.assertEqual(list((d / "tmp").iterdir()), [])
        r = subprocess.run(["sh", str(script), "repochanges", str(d / "none"), "8", "9"], capture_output=True, text=True,
                           check=True, stdin=subprocess.DEVNULL, timeout=30, env={**os.environ, "HM_EL_ROOT": str(d / "root")})
        self.assertEqual(r.stdout, "")                                      # no backup: nothing to compare
        self.assertIn("tasks/el-upgrade.sh repochanges {{ hm_el_backup_base | quote }}", pb)
        self.assertIn("repositories_changed:", pb)

    def test_el_upgrade_release_package_sections(self):  # GitHub issue #266: zabbix-non-supported gone in el9
        d = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, d)
        root, bin_ = d / "root", d / "bin"
        (root / "etc/yum.repos.d").mkdir(parents=True)
        bin_.mkdir()
        (root / "etc/yum.repos.d/zabbix.repo").write_text(
            "[zabbix]\nbaseurl=https://repo.zabbix.com/zabbix/7.0/rhel/8/$basearch/\nenabled=1\n\n"
            "[zabbix-non-supported]\nbaseurl=https://repo.zabbix.com/non-supported/rhel/8/$basearch/\nenabled=1\n\n"
            "[zabbix-unstable]\nbaseurl=https://repo.zabbix.com/zabbix/7.1/rhel/8/$basearch/\nenabled=0\n")
        stubs = {
            "rpm": """case "$*" in
  *nosignature*VERSION*) printf 'zabbix-release\\t7.0-5.el8.noarch\\nfping\\t5.2-1.el8.x86_64\\n' ;;
  *"%{NAME} "*) echo 'zabbix-release fping ' ;;
  "-ql zabbix-release") printf '/etc/yum.repos.d/zabbix.repo\\n/etc/pki/rpm-gpg/RPM-GPG-KEY-ZABBIX\\n' ;;
  -qf*) exit 1 ;;
esac
exit 0""",
            "dnf": """case "$*" in
  *--assumeno*) printf 'Dependencies resolved.\\nNothing to do.\\n' ;;
  *--installed*) printf 'fping zabbix-non-supported\\nzabbix-agent2 zabbix\\n' ;;
  *--location*zabbix-release*) echo https://repo.zabbix.com/zabbix/7.0/rocky/9/x86_64/zabbix-release-7.0-5.el9.noarch.rpm ;;
esac
exit 0""",
            "curl": 'while [ $# -gt 1 ]; do [ "$1" = -o ] && : > "$2"; shift; done',
            "rpm2cpio": "exit 0",
            "cpio": "mkdir -p etc/yum.repos.d; printf '[zabbix]\\nenabled=1\\n[zabbix-tools]\\nenabled=1\\n[zabbix-third-party]\\nenabled=0\\n'"
                    " > etc/yum.repos.d/zabbix.repo",
        }
        for n, b in stubs.items():
            (bin_ / n).write_text("#!/bin/sh\n" + b + "\n")
            (bin_ / n).chmod(0o755)
        script = SCRIPTS.parent / "assets/repo-template/ansible/playbooks/tasks/el-upgrade.sh"
        r = subprocess.run(["sh", str(script), "dryrun", "8", "9", "rocky", ""], capture_output=True, text=True, check=True,
                           stdin=subprocess.DEVNULL, timeout=30,
                           env={**os.environ, "PATH": f"{bin_}:{os.environ['PATH']}", "HM_EL_ROOT": str(root),
                                "HM_EL_TMP": str(d)})
        self.assertEqual([l for l in r.stdout.splitlines() if l.startswith("relrepo\t")], [
            "relrepo\tzabbix-release\tzabbix-non-supported\tgone\tfping",      # enabled on 8, not in the el9 package
            "relrepo\tzabbix-release\tzabbix-third-party\tnew\t-",             # a disabled EL8 section is not "gone"
            "relrepo\tzabbix-release\tzabbix-tools\tnew\t-"])
        self.assertEqual(sorted(p.name for p in d.iterdir()), ["bin", "root"])     # the temporary root is gone

    def test_el_upgrade_removed_by_upgrade(self):  # GitHub issue #266: leapp lists removals only in its log
        d, sh = self._el_rpm({"bash": "5.1.8-9.el9.x86_64", "python3-slip-dbus-new": "1-1.el9.noarch"},
                             provides=["python3-slip-dbus"])
        (d / "list").write_text("bash-4.4.20-5.el8.x86_64\nborgbackup-1.2.8-1.el8.x86_64\npython3-llfuse-1.4.1-1.el8.x86_64\n"
                                "python3-slip-dbus-0.6.4-13.el8.noarch\nredhat-lsb-core-4.1-47.el8.x86_64\n"
                                "gpg-pubkey-6d745a60-60287f36.(none)\n")
        self.assertEqual(sh("removed", str(d / "list"), "redhat-lsb-core", "leapp-*").split(),
                         ["borgbackup", "python3-llfuse"])   # kept, provided by another package, a known orphan: not

    def test_el_upgrade_selinux_after_leapp(self):  # GitHub issue #266: leapp leaves SELinux permissive
        script = SCRIPTS.parent / "assets/repo-template/ansible/playbooks/tasks/el-upgrade.sh"

        def run(before, now, conf, denials, *extra, report=False, ausearch=True, leapp=0):
            d = Path(tempfile.mkdtemp())
            self.addCleanup(shutil.rmtree, d)
            for p in ("etc/selinux", "bin", "tmp", "var/log/leapp"):
                (d / p).mkdir(parents=True)
            (d / "etc/selinux/config").write_text(f"# comment\nSELINUX={conf}\nSELINUXTYPE=targeted\n")
            if before:
                (d / "backup.selinux").write_text(before + "\n")
            if report:
                (d / "var/log/leapp/leapp-report.json").write_text('{"entries": [{"title": "SElinux will be set to permissive mode"}]}')
            stubs = {"getenforce": f"echo {now}", "setenforce": f'echo "setenforce $*" >> {d}/log'}
            if ausearch:
                avc = ("type=AVC msg=audit(1.{i}): avc:  denied  {{ read }} for  pid=1 comm=\\\"{c}\\\" name=x "
                       "scontext=system_u:system_r:{s}:s0 tcontext=system_u:object_r:var_t:s0 tclass=file permissive=1")
                lines = ([avc.format(i=i, c="httpd", s="httpd_t") for i in range(denials)]
                         + [avc.format(i=i, c=c, s="init_t") for i, c in zip(range(leapp), ["leapp3", "(leapp3)", "leapp"] * 9)])
                stubs["ausearch"] = ("echo '<no matches>' >&2; exit 1" if not lines else
                                     "".join(f'echo "----"; echo "type=SYSCALL msg=x comm=y"; echo "{l}"; ' for l in lines))
            for n, b in stubs.items():
                (d / "bin" / n).write_text("#!/bin/sh\n" + b + "\n")
                (d / "bin" / n).chmod(0o755)
            r = subprocess.run(["sh", str(script), "selinux", str(d / "backup"), *extra], capture_output=True, text=True,
                               check=True, stdin=subprocess.DEVNULL, timeout=30,
                               env={**os.environ, "PATH": f"{d / 'bin'}:/usr/bin:/bin", "HM_EL_ROOT": str(d),
                                    "HM_EL_TMP": str(d / "tmp")})
            self.assertEqual(list((d / "tmp").iterdir()), [])
            log = (d / "log").read_text() if (d / "log").exists() else ""
            return r.stdout.strip(), (d / "etc/selinux/config").read_text(), log

        self.assertEqual(run("Enforcing", "Permissive", "permissive", 0)[0], "permissive permissive permissive 0 0")
        out, conf, log = run("Enforcing", "Permissive", "permissive", 0, "fix")
        self.assertEqual((out, log), ("restored permissive permissive 0", "setenforce 1\n"))
        self.assertEqual(conf, "# comment\nSELINUX=enforcing\nSELINUXTYPE=targeted\n")
        out, conf, log = run("Enforcing", "Permissive", "permissive", 3, "fix")      # denials: left to the user
        self.assertEqual((out, log), ("permissive permissive permissive 3 0\n"
                                      "denial 3 httpd system_u:system_r:httpd_t:s0 system_u:object_r:var_t:s0 file", ""))
        self.assertIn("SELINUX=permissive", conf)
        # GitHub issue #266: leapp's own finishing step on the first boot doesn't count, and is counted apart
        out, conf, log = run("Enforcing", "Permissive", "permissive", 0, "fix", leapp=23)
        self.assertEqual((out, log), ("restored permissive permissive 23", "setenforce 1\n"))
        self.assertEqual(run("Enforcing", "Permissive", "permissive", 1, leapp=4)[0].splitlines()[0],
                         "permissive permissive permissive 1 4")
        self.assertEqual(run("Enforcing", "Permissive", "permissive", 0, "fix", ausearch=False)[0],
                         "permissive permissive permissive ? 0")                   # no audit tools: not restored
        self.assertEqual(run("Permissive", "Permissive", "permissive", 0)[0], "")   # as before
        self.assertEqual(run("Enforcing", "Enforcing", "enforcing", 0)[0], "")
        self.assertEqual(run("", "Permissive", "permissive", 0)[0], "")             # no record, no leapp report
        self.assertEqual(run("", "Permissive", "permissive", 0, report=True)[0], "permissive permissive permissive 0 0")
        self.assertEqual(run("Disabled", "Disabled", "disabled", 0)[0], "")         # a container

    def test_el_upgrade_leapp_leftovers(self):  # GitHub issue #266: what leapp leaves after a VM upgrade
        script = SCRIPTS.parent / "assets/repo-template/ansible/playbooks/tasks/el-upgrade.sh"
        d = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, d)
        (d / "etc/dnf").mkdir(parents=True)
        (d / "tmp").mkdir()
        conf = d / "etc/dnf/dnf.conf"
        conf.write_text("[main]\ngpgcheck=1\nexclude=snactor,leapp,python3-leapp,leapp-upgrade-el8toel9 kernel-rt*\n"
                        "installonly_limit=3\n")
        env = {**os.environ, "HM_EL_ROOT": str(d), "HM_EL_TMP": str(d / "tmp")}
        run = lambda *a: subprocess.run(["sh", str(script), *a], capture_output=True, text=True, check=True, env=env,
                                        stdin=subprocess.DEVNULL, timeout=30).stdout
        self.assertEqual(run("leappexclude"), "exclude snactor leapp python3-leapp leapp-upgrade-el8toel9\n")
        self.assertIn("exclude=snactor", conf.read_text())                   # only read
        self.assertEqual(run("leappexclude", "fix"), "exclude snactor leapp python3-leapp leapp-upgrade-el8toel9\n")
        self.assertEqual(conf.read_text(), "[main]\ngpgcheck=1\nexclude=kernel-rt*\ninstallonly_limit=3\n")
        conf.write_text("[main]\nexclude=leapp python3-leapp\n")             # only leapp's: the line goes
        run("leappexclude", "fix")
        self.assertEqual(conf.read_text(), "[main]\n")
        self.assertEqual(run("leappexclude"), "")
        self.assertEqual(list((d / "tmp").iterdir()), [])
        # leapp's own packages whatever their build ("+"), the rest only as EL8 builds
        d2, sh = self._el_rpm({"leapp": "0.21.0-3.el8.noarch", "leapp-deps-el9": "5.0.9-100.el9.noarch",
                               "elevate-release": "1.0-2.el9.noarch", "spax": "1.5.3-13.el8.x86_64",
                               "libcroco": "0.6.13-3.el9.x86_64", "bash": "5.1.8-9.el9.x86_64"})
        os.mkdir(d2 / "leapp-x")                                             # a pattern is never a file glob
        self.assertEqual(sh("removable", "8", "+leapp", "+leapp-*", "+elevate-release", "spax", "libcroco").split(),
                         ["elevate-release", "leapp", "leapp-deps-el9", "spax"])
        pb = (SCRIPTS.parent / "assets/repo-template/ansible/playbooks/dist-upgrade-el.yml").read_text()
        self.assertIn('"+leapp-*"', pb)
        # the keys the clean-up removes: SHA-1, EL8 only, or unused without a key file (leapp's vendors.d imports)
        rx = re.search(r"selectattr\(1, 'search', '(.*?)'\)\n", pb[pb.index("        - name: Remove those keys"):]).group(1)
        rx = rx.replace("' ~ hm_el_from ~ '", "8")
        picked = [f for f in ("el8,sha1,nofile,unused", "ok", "unused", "nofile", "nofile,unused", "el8,nofile",
                              "sha1") if re.search(rx, f)]
        self.assertEqual(picked, ["el8,sha1,nofile,unused", "nofile,unused", "el8,nofile", "sha1"])
        cleanup = pb[pb.index("    - name: Clean up (el_cleanup=true)"):]
        self.assertLess(cleanup.index("leappexclude fix"), cleanup.index("- name: Known orphans"))

    def _leappfit(self, have="", pin="-", data="1.2.1", hidden=False):
        """tasks/el-upgrade.sh leappfit with rpm and dnf stubbed: each build's rpm holds its repomaputils.py."""
        builds = {"1:0.25.0-2.el8.elevate.2": "2.0.0", "1:0.24.0-1.el8.elevate.5": "1.3.0",
                  "1:0.23.0-1.el8.elevate.1.1": "1.3.0", "1:0.22.0-3.el8.elevate.1": "1.2.1",
                  "1:0.21.0-5.el8.elevate.4": "1.2.1"}
        d = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, d)
        root, bin_, rpms = d / "root", d / "bin", d / "rpms"
        for p in (root / "etc/leapp/files", bin_, rpms, d / "tmp"):
            p.mkdir(parents=True)
        lib = "/usr/share/leapp-repository/repositories/system_upgrade/common/libraries/repomaputils.py"
        for evr, fmt in builds.items():
            (rpms / evr).write_text(f"class RepoMapData(object):\n    VERSION_FORMAT = '{fmt}'\n")
        if have:
            (root / lib.lstrip("/")).parent.mkdir(parents=True)
            (root / lib.lstrip("/")).write_text((rpms / have).read_text())
        stubs = {
            "rpm": f"""case "$*" in
  *-ql*) echo {lib} ;;
  *-q*) if [ -n "{have}" ]; then echo "{have}" | sed 's/^1:/1:/'; else echo "package leapp-upgrade-el8toel9 is not installed"; exit 1; fi ;;
esac""",
            "dnf": f"""echo "dnf $*" >> {d}/log
case "$*" in
  *"install leapp-data-rocky"*) echo '{{"version_format": "{data}", "mapping": []}}' > {root}/etc/leapp/files/repomap.json ;;
  *repoquery*) printf '%s\\n' {"" if hidden else " ".join(builds)} 0:0.16.0-6.el8_6.elevate.20 ;;
  *download*) for a; do last=$a; done; dest=$(echo "$*" | sed 's/.*--destdir \\([^ ]*\\).*/\\1/')
              evr=${{last#leapp-upgrade-el8toel9-}}; [ -f "{rpms}/$evr" ] && cp "{rpms}/$evr" "$dest/x.rpm" ;;
esac""",
            "rpm2cpio": 'cat "$1"',
            "cpio": "cat",
        }
        for name, body in stubs.items():
            (bin_ / name).write_text("#!/bin/sh\n" + body + "\n")
            (bin_ / name).chmod(0o755)
        script = SCRIPTS.parent / "assets/repo-template/ansible/playbooks/tasks/el-upgrade.sh"
        r = subprocess.run(["sh", str(script), "leappfit", "8", "9", "rocky", pin], capture_output=True, text=True,
                           stdin=subprocess.DEVNULL, timeout=30,
                           env={**os.environ, "PATH": f"{bin_}:{os.environ['PATH']}", "HM_EL_ROOT": str(root),
                                "HM_EL_TMP": str(d / "tmp")})
        self.assertEqual(list((d / "tmp").iterdir()), [])                  # the downloads are gone
        log = (d / "log").read_text().splitlines()
        return r.returncode, r.stdout.strip(), [l for l in log if " download " not in l and "repoquery" not in l]

    def test_el_upgrade_leapp_build_reads_the_data(self):  # GitHub issue #266: 0.25.0 wants 2.0.0, the data has 1.2.1
        rc, out, log = self._leappfit()
        self.assertEqual((rc, out), (0, "installed 1:0.22.0-3.el8.elevate.1 1.2.1"))   # the newest that reads 1.2.1
        self.assertEqual(log, ["dnf -y install leapp-data-rocky", "dnf -y install leapp-upgrade-el8toel9-1:0.22.0-3.el8."
                               "elevate.1 leapp-upgrade-el8toel9-deps-1:0.22.0-3.el8.elevate.1"])
        rc, out, log = self._leappfit(have="1:0.25.0-2.el8.elevate.2")    # installed by an earlier run: downgraded
        self.assertEqual(out, "installed 1:0.22.0-3.el8.elevate.1 1.2.1")
        self.assertTrue(log[-1].startswith("dnf -y downgrade leapp-upgrade-el8toel9-1:0.22.0-3"), log)
        rc, out, log = self._leappfit(have="1:0.25.0-2.el8.elevate.2", data="2.0.0")   # newer data: nothing to do
        self.assertEqual((rc, out, log), (0, "kept 1:0.25.0-2.el8.elevate.2 2.0.0", ["dnf -y install leapp-data-rocky"]))
        rc, out, log = self._leappfit(data="3.0.0")
        self.assertEqual(rc, 3)
        self.assertTrue(out.startswith("nomatch 3.0.0 1:0.25.0-2.el8.elevate.2=2.0.0 1:0.24.0-1.el8.elevate.5=1.3.0"), out)
        self.assertTrue(out.endswith(" 0.16.0-6.el8_6.elevate.20=?"), out)   # epoch 0 dropped; no rpm to read
        rc, out, log = self._leappfit(pin="1:0.21.0-5.el8.elevate.4")    # leapp_upgrade_version
        self.assertEqual(out, "installed 1:0.21.0-5.el8.elevate.4 1.2.1")
        rc, out, log = self._leappfit(pin="1:0.25.0-2.el8.elevate.2")    # a pin that can't read the data
        self.assertEqual((rc, out), (3, "nomatch 1.2.1 1:0.25.0-2.el8.elevate.2=2.0.0"))
        # excludepkgs= in [elevate] hides every build from repoquery: the installed one that reads the data is kept
        rc, out, log = self._leappfit(have="1:0.22.0-3.el8.elevate.1", hidden=True)
        self.assertEqual((rc, out, log), (0, "kept 1:0.22.0-3.el8.elevate.1 1.2.1", ["dnf -y install leapp-data-rocky"]))
        pb = (SCRIPTS.parent / "assets/repo-template/ansible/playbooks/dist-upgrade-el.yml").read_text()
        # the build the run chose is not a pending EL8 update; the pre-flight queries the real package name
        pending = pb[pb.index("- name: Pending updates of the current release"):][:400]
        self.assertIn("--exclude='leapp-upgrade-*' --exclude='leapp-data-*'", pending)
        self.assertIn("leapp-upgrade-el{{ hm_el_from }}toel{{ target_release }}", pb)
        self.assertNotIn("rpm -q leapp-upgrade\n", pb)

    def test_dist_upgrade_el_stop_services_started_again(self):  # GitHub issue #266: IdM's named stopped under leapp
        pb = (SCRIPTS.parent / "assets/repo-template/ansible/playbooks/dist-upgrade-el.yml").read_text()
        lxc = pb[pb.index("- name: Containers only"):pb.index("- name: VMs only")]
        vm = pb[pb.index("- name: VMs only"):pb.index("- name: The leapp script")]
        for play in (lxc, vm):
            stop = play.index("state: stopped")
            rescue = play.index("rescue:", stop)
            # every step after the stop up to the upgrade itself is in the block whose rescue starts them again
            self.assertGreater(rescue, play.index("tasks/el-backup.yml"))
            self.assertIn("state: started", play[rescue:])
            self.assertIn("were started again", play[rescue:])
        self.assertGreater(lxc.index("rescue:", lxc.index("state: stopped")), lxc.index("el-upgrade.sh prepare"))
        # a VM starts them again before leapp builds its target userspace (it needs the host's resolver)
        self.assertLess(vm.index("state: started"), vm.index("rescue:", vm.index("state: stopped")))
        self.assertGreater(vm.index("state: started"), vm.index("tasks/el-backup.yml"))
        # a container keeps them stopped through distro-sync: the pre-flight refuses its own resolver among them
        self.assertIn("ss -Hlnup 'sport = :53'", pb)
        self.assertIn("('ipa' in stops and u is match('named'))", pb)
        self.assertIn("are still stopped: start them once it is fixed or rolled back", lxc)

    def test_el_upgrade_inventory(self):  # GitHub issue #266: the read-only parts of tasks/el-upgrade.sh
        root, log, sh = self._el_fixture()
        self.assertEqual(sh("modules").split(), ["container-tools:rhel8", "mariadb:10.5", "nginx:1.24", "nodejs:18",
                                                 "perl:5.26", "postgresql:16", "redis:5"])
        repos = {l.split("\t")[0]: l.split("\t")[1] for l in sh("repos", "8").splitlines()}
        self.assertEqual(repos, {"baseos": "os", "powertools": "powertools", "epel": "epel", "zabbix": "hardcoded",
                                 "zabbix-non-supported": "hardcoded", "docker-ce-stable": "releasever",
                                 "erlang": "hardcoded", "old": "hardcoded", "plain": "plain",
                                 "rpmfusion-free-updates": "hardcoded",                  # ?repo=…-released-8
                                 "zabbix-third-party": "hardcoded"})                     # /rocky/8/
        self.assertEqual(sh("conflicts"), "python39\tpython39 python39-six\tremovable\nebtables\tiptables-ebtables\n")
        self.assertEqual(sh("vendor"), "kerio\tlibcrypt.so.1\tlibxcrypt-compat\nkerio\tlibssl.so.1.1\tcompat-openssl11\n")
        self.assertEqual(sh("piptools"), "/usr/local/bin/certbot\t/usr/bin/python3.9\n")
        # unused: no installed package is signed with it (the fixture's packages: 6d745a60 and 158b3811)
        self.assertEqual(sh("keys", "8"), "gpg-pubkey-2f86d6a1-5cf7cefb\tel8,sha1,nofile,unused\tgpg(Fedora EPEL (8))\n"
                                          "gpg-pubkey-350d275d-6279464b\tunused\tgpg(Rocky 9)\n"
                                          "gpg-pubkey-a14fe591-578876fd\tnofile,unused\tgpg(Zabbix old)\n"
                                          "gpg-pubkey-158b3811-5c33874c\tel8,nofile\t"
                                          "gpg(RPM Fusion free repository for EL (8) <x@y>)\n")     # named EL (8)
        # .el8 and module+el8 builds (not .el80), the SHA-1 signed one EL9's rpm skips marked, and what else needs
        # each one, the other leftovers aside (GitHub issue #266)
        self.assertEqual(sh("leftovers", "8").splitlines(), [
            "ilmbase\t2.2.0-13.el8.x86_64\tneeded by ImageMagick-libs", "libcroco\t0.6-4.el8_2.x86_64\t",
            "mailx\t12.5-30.el8_10.x86_64\t", "python2-pip-wheel\t9.0.3-22.module+el8.10.0+1234+abcd.noarch\t",
            "spax\t1.5.3-13.el8.x86_64\tneeded by foo", "x264-libs\t0.157-12.20190717git3759fcb.el8.x86_64\thidden"])
        self.assertEqual(sh("hidden"), "x264-libs\t0.157-12.20190717git3759fcb.el8.x86_64\n")
        # accepted SHA-1 signed packages: what needs them joins when the upgrade removes it anyway, else blocked
        self.assertEqual(sh("dropset", "foo,x", "spax").splitlines(), ["drop\tspax", "drop\tfoo"])
        self.assertEqual(sh("dropset", "spax", "ilmbase").splitlines(), ["blocked\tilmbase\tImageMagick-libs"])
        self.assertEqual(sh("dropset", "", "libcroco"), "drop\tlibcroco\n")
        self.assertEqual(sh("removable", "8", "spax", "libcroco", "python2-*-wheel", "x264-*").split(),
                         ["libcroco", "python2-pip-wheel"])     # spax is needed, x264-libs can't be erased by name
        self.assertNotIn("rpm -qa --qf %{NAME}\t%{VERSION}", log.read_text())   # every rpm -qa reads --nosignature
        # the dry run: only the EL9 repositories (third-party ones rewritten, DISABLE switched off), the removals,
        # and the file conflicts of rpm --test minus those with packages the transaction removes anyway
        (root / "etc/pki/rpm-gpg/RPM-GPG-KEY-rpmfusion-free-el-8").write_text("KEYID 158b3811\n")   # the repo's key
        out = sh("dryrun", "8", "9", "rocky", "old", "test", "nodejs:18,nodejs:20", "")
        # removals of packages from another repository (gone-pkg from RPM Fusion; iptables is the distribution's), and
        # the SHA-1 signed packages the transaction keeps (x264-libs; ffmpeg-libs is upgraded, oldsha replaced)
        lines = out.splitlines()
        self.assertEqual([l for l in lines if not l.startswith(("stream\t", "space\t"))],
                         ["remove\tiptables", "remove\tgone-pkg", "modular\t0", "result\tok",
                          "downgrade\tnginx\t1.24.0\t1.20.1\thm-appstream",      # a plain downgrade (GitHub #266)
                          "foreign\tgone-pkg\trpmfusion-free-updates\tthird", "hidden\tx264-libs\t158b3811",
                          "download\tok",
                          # a package the keys its repository lists don't verify (GitHub issue #266: fping, zabbix)
                          "gpgfail\tffmpeg-libs\trpmfusion-free-updates\t08efa7dd\t158b3811",
                          "conflict\tpython39-six\tpython3-six",
                          "conflict\ttools\ttools"])   # mongodb-database-tools against its own build: a reinstall
        # the space the run needs (GitHub issue #266): the 2 MB download, and 3 MB new minus the 2 MB the removed
        # packages free
        space = [l.split("\t") for l in lines if l.startswith("space\t")]
        self.assertEqual(len(space), 1)
        self.assertIn(space[0][1], ("2", "3"))                       # the directory's own block may round it up
        self.assertEqual(space[0][2], "1")
        # each enabled module stream mapped to EL9 (GitHub issue #266): kept when EL9 has it and supports it, retired
        # with the oldest supported stream not older than it proposed, a fall back to EL9's package with its version
        # (an upgrade, a downgrade), only reset when nothing of it is installed or no package carries its version
        streams = {l.split("\t")[1]: l.split("\t")[2:] for l in lines if l.startswith("stream\t")}
        self.assertEqual(streams, {
            "nodejs": ["18", "retired", "-", "18,20,22,24", "22", "nodejs", "18.20.4", "-"],
            "postgresql": ["16", "keep", "16", "15,16", "16", "postgresql", "16.4", "-"],
            "redis": ["5", "default", "6.2.7", "7", "7", "redis", "5.0.3", "up"],
            "nginx": ["1.24", "default", "1.20.1", "-", "-", "nginx", "1.24.0", "down"],
            "perl": ["5.26", "default", "5.32.1", "-", "-", "perl-interpreter", "5.26.3", "up"],
            "container-tools": ["rhel8", "default", "-", "-", "-", "-", "-", "-"],
            "mariadb": ["10.5", "reset", "-", "-", "-", "-", "-", "-"]})
        # the dry run's own root: the kept stream enabled, the rpm database copied without its lock files
        self.assertEqual(Path(str(log) + ".root").read_text().split(), ["postgresql.module", "Packages"])
        dnf = [l for l in log.read_text().splitlines() if l.startswith("dnf ") and "--assumeno" in l][0]
        self.assertIn("--installroot=", dnf)
        # streams the user chose: one EL9 has (enabled in the dry run's root), one it doesn't
        chosen = {l.split("\t")[1]: l.split("\t")[3:5]
                  for l in sh("dryrun", "8", "9", "rocky", "", "", "nodejs:18,nodejs:20", "nodejs:22,redis:6").splitlines()
                  if l.startswith("stream\t")}
        self.assertEqual((chosen["nodejs"], chosen["redis"]), (["chosen", "22"], ["badchoice", "6"]))
        # GitHub issue #286: <name>:default leaves EL9's plain packages, even for a stream EL9 still has
        plan = {l.split("\t")[1]: l.split("\t")[3:5]
                for l in sh("dryrun", "8", "9", "rocky", "", "", "", "nginx:default").splitlines() if l.startswith("stream\t")}
        self.assertEqual(plan["nginx"][0], "default")
        self.assertEqual(Path(str(log) + ".root").read_text().splitlines()[-1].split(),
                         ["nodejs.module", "postgresql.module", "Packages"])
        self.assertIn("dnf -q --disablerepo=* repoquery --installed --qf %{name} %{from_repo} gone-pkg iptables",
                      log.read_text())
        for opt in ("--releasever=9", "--setopt=module_platform_id=platform:el9", "--exclude=iptables-legacy*",
                    "--allowerasing", "--nogpgcheck"):
            self.assertIn(opt, dnf)
        self.assertNotIn("hm-el-dryrun", " ".join(p.name for p in root.parent.iterdir()))     # deleted afterwards
        tgt = root.parent / "tgt"
        sh("targetrepos", "8", "9", "rocky", "old", str(tgt))
        own = (tgt / "hm-el-target.repo").read_text()
        self.assertIn("baseurl=https://dl.rockylinux.org/pub/rocky/$releasever/CRB/$basearch/os/", own)
        self.assertIn("[hm-epel]", own)
        self.assertEqual(sorted(p.name for p in tgt.iterdir()),
                         ["docker-ce.repo", "hm-el-target.repo", "rpmfusion-free-updates.repo", "vendor.repo",
                          "zabbix-third-party.repo", "zabbix.repo"])                      # no EL8 vendor files
        self.assertIn("/third-party/2024-10/rocky/9/$basearch/", (tgt / "zabbix-third-party.repo").read_text())
        fusion = (tgt / "rpmfusion-free-updates.repo").read_text()
        self.assertIn("mirrorlist?repo=free-el-updates-released-9&arch=$basearch\n", fusion)
        self.assertIn("mirrorlist?repo=free-el-updates-released-debug-9&arch=$basearch\n", fusion)
        self.assertIn("#baseurl=http://download1.rpmfusion.org/free/el/updates/8/", fusion)  # comments stay
        self.assertIn("RPM-GPG-KEY-rpmfusion-free-el-8\n", fusion)       # the swapped release package brings el-9
        self.assertIn("baseurl=https://repo.zabbix.com/zabbix/7.0/rhel/9/$basearch/", (tgt / "zabbix.repo").read_text())
        self.assertIn("gpgkey=file:///etc/pki/rpm-gpg/RPM-GPG-KEY-ZABBIX\n", (tgt / "zabbix.repo").read_text())
        vendor = (tgt / "vendor.repo").read_text()
        self.assertIn("  https://packagecloud.io/rabbitmq/erlang/el/9/$basearch\n", vendor)
        self.assertIn("[old]\nbaseurl=https://repo.example/el9/\n#hm-disabled enabled = 1\nenabled=0\n", vendor)
        self.assertIn("[plain]\nbaseurl=https://repo.example/noarch/\n", vendor)
        self.assertIn("linux/centos/$releasever/", (tgt / "docker-ce.repo").read_text())
        self.assertFalse(any(l.startswith(("rpm -e python", "rpm -Uvh")) for l in log.read_text().splitlines()))

    def test_el_upgrade_review(self):  # GitHub issue #266: an .rpmnew keeps the package's mtime
        root, log, sh = self._el_fixture()
        old = root / "etc/pam.d/crond.rpmnew"                 # left by an EL8 update before the upgrade
        old.parent.mkdir(parents=True)
        old.write_text("x")
        time.sleep(1.1)
        ref = root.parent / "backup.tar.gz"                   # written before the upgrade
        ref.write_text("x")
        os.utime(ref, (1600000000, 1600000000))                # /etc/os-release as the reference: a package date too
        time.sleep(1.1)
        for name in ("ssh/sshd_config.rpmnew", "yum.repos.d/Rocky-PowerTools.repo.rpmsave"):
            f = root / "etc" / name
            f.parent.mkdir(parents=True, exist_ok=True)
            f.write_text("x")
            os.utime(f, (1600000000, 1600000000))             # the package's build date: older than the backup
        self.assertEqual(sh("review", str(ref)).splitlines(), [   # the stubbed rpm owns only the repository files
            "/etc/pam.d/crond.rpmnew (before the upgrade) (no package owns it)",
            "/etc/ssh/sshd_config.rpmnew (no package owns it)",
            "/etc/yum.repos.d/Rocky-PowerTools.repo.rpmsave"])

    def test_el_upgrade_settle_pgdg_repo(self):  # GitHub issue #266: pgdg-redhat-repo's .rpmnew after 8 → 9
        root, log, sh = self._el_fixture()
        repos = root / "etc/yum.repos.d"
        old = ("[pgdg-common]\nname=common\nbaseurl=https://download.postgresql.org/pub/repos/yum/common/redhat/rhel-$releasever-$basearch\n"
               "enabled=1\ngpgcheck=1\ngpgkey=file:///etc/pki/rpm-gpg/PGDG-RPM-GPG-KEY-RHEL\nexclude=libpq5\n\n"
               "[pgdg16]\nbaseurl=https://x/16/redhat/rhel-$releasever-$basearch\nenabled=1\n\n"
               "[pgdg15]\nbaseurl=https://x/15/\nenabled=0\n\n"
               "[pgdg-centos8-sysupdates]\nbaseurl=https://x/sysupdates/\nenabled=1\n")
        new = ("[pgdg-common]\nname=common\nbaseurl=https://x/common/redhat/rhel-$releasever_major.$releasever_minor-$basearch\n"
               "enabled=1\ngpgcheck=1\nrepo_gpgcheck = 1\ngpgkey=file:///etc/pki/rpm-gpg/PGDG-RPM-GPG-KEY-RHEL\n\n"
               "[pgdg17]\nbaseurl=https://x/17/\nenabled=1\ngpgkey=file:///etc/pki/rpm-gpg/PGDG-RPM-GPG-KEY-RHEL\n\n"
               "[pgdg16]\nbaseurl=https://x/16/\ngpgkey=file:///etc/pki/rpm-gpg/PGDG-RPM-GPG-KEY-RHEL\n\n"
               "[pgdg15]\nbaseurl=https://x/15/\nenabled=1\n")
        (repos / "pgdg-redhat-all.repo").write_text(old)
        (repos / "pgdg-redhat-all.repo.rpmnew").write_text(new)
        pg = "/etc/yum.repos.d/pgdg-redhat-all.repo"
        self.assertEqual(sh("settle", "vm").splitlines(), [
            f"take {pg} (the EL9 file, enabled as before: pgdg-common,pgdg16; no EL9 section for pgdg-centos8-sysupdates; "
            "exclude=/includepkgs= carried over)"])
        self.assertFalse(log.exists() and "makecache" in log.read_text())     # read-only without fix
        out = sh("settle", "vm", "fix").splitlines()
        self.assertEqual(out, [f"took {pg} (the EL9 file, enabled as before: pgdg-common,pgdg16; no EL9 section for "
                               "pgdg-centos8-sysupdates; exclude=/includepkgs= carried over; dnf makecache for pgdg ok, "
                               f"its key imported; the old one: {pg}.rpmsave)"])
        self.assertEqual((repos / "pgdg-redhat-all.repo").read_text(),
                         "[pgdg-common]\nname=common\nbaseurl=https://x/common/redhat/rhel-$releasever_major.$releasever_minor-$basearch\n"
                         "enabled=1\ngpgcheck=1\nrepo_gpgcheck = 1\ngpgkey=file:///etc/pki/rpm-gpg/PGDG-RPM-GPG-KEY-RHEL\n"
                         "exclude=libpq5\n\n"                                   # carried over
                         "[pgdg17]\nbaseurl=https://x/17/\nenabled=0\ngpgkey=file:///etc/pki/rpm-gpg/PGDG-RPM-GPG-KEY-RHEL\n\n"
                         "[pgdg16]\nbaseurl=https://x/16/\ngpgkey=file:///etc/pki/rpm-gpg/PGDG-RPM-GPG-KEY-RHEL\n"
                         "enabled=1\n\n"                                         # no enabled= line in the EL9 section
                         "[pgdg15]\nbaseurl=https://x/15/\nenabled=0\n")
        self.assertEqual((repos / "pgdg-redhat-all.repo.rpmsave").read_text(), old)
        self.assertFalse((repos / "pgdg-redhat-all.repo.rpmnew").exists())
        self.assertIn("dnf -y -q makecache --repo pgdg*", log.read_text())
        # a key from the network is not imported without a look
        (repos / "pgdg-redhat-all.repo").write_text(old)
        (repos / "pgdg-redhat-all.repo.rpmsave").unlink()
        (repos / "pgdg-redhat-all.repo.rpmnew").write_text(new.replace("file:///etc/pki/rpm-gpg/", "https://x/keys/"))
        self.assertIn("a pgdg gpgkey is not a local file", sh("settle", "vm", "fix"))

    def test_el_upgrade_review_credentials(self):  # GitHub issue #266: a plain diff printed pgbackrest's S3 key
        root, log, sh = self._el_fixture()
        etc = root / "etc"
        (etc / "pgbackrest.conf").write_text("[global]\nrepo1-s3-key-secret=TopSecret1\nrepo1-path=/backup\n"
                                              "[main]\npg1-path=/var/lib/pgsql/16/data\n")
        (etc / "pgbackrest.conf.rpmnew").write_text("[global]\nrepo1-path=/var/lib/pgbackrest\n[demo]\npg1-path=/var/lib/pgsql/data\n")
        (etc / "vimrc").write_text("set nocompatible\n")
        (etc / "vimrc.rpmnew").write_text("set nocompatible\nset ruler\n")
        (etc / "zabbix").mkdir()
        (etc / "zabbix/agent.psk").write_text("0123abcd\n")
        (etc / "zabbix/agent.psk.rpmsave").write_text("4567ef01\n")
        (etc / "my.cnf.rpmnew").write_text("# password = commented\n[client]\n")
        (etc / "my.cnf").write_text("[client]\n#password=\nuser=root\n")
        (etc / "nsswitch.conf").write_text("passwd: files sss\nshadow: files\n")     # databases, not passwords
        (etc / "nsswitch.conf.rpmnew").write_text("passwd: files\n")
        out = sh("review", "/etc/os-release").splitlines()
        marked = {l.split(" ")[0]: "(holds credentials)" in l for l in out}
        self.assertEqual(marked, {"/etc/my.cnf.rpmnew": False, "/etc/nsswitch.conf.rpmnew": False,
                                  "/etc/pgbackrest.conf.rpmnew": True,
                                  "/etc/vimrc.rpmnew": False, "/etc/zabbix/agent.psk.rpmsave": True})
        self.assertNotIn("TopSecret1", "\n".join(out))
        diff = sh("rdiff", "/etc/pgbackrest.conf", "/etc/zabbix/agent.psk.rpmsave", "/etc/nothing")
        self.assertNotIn("TopSecret1", diff)
        self.assertNotIn("0123abcd", diff)
        self.assertNotIn("4567ef01", diff)
        self.assertIn("-repo1-s3-key-secret= <redacted>\n", diff)
        self.assertIn("-repo1-path=/backup\n", diff)                                          # the rest as it is
        self.assertIn("+repo1-path=/var/lib/pgbackrest\n", diff)
        self.assertIn("== /etc/pgbackrest.conf (now) against /etc/pgbackrest.conf.rpmnew (values of credential settings redacted)", diff)
        self.assertIn("== /etc/zabbix/agent.psk (now) against /etc/zabbix/agent.psk.rpmsave (values of credential "
                      "settings redacted)\n(they differ only in redacted values)\n", diff)
        self.assertIn("== /etc/nothing: no .rpmnew or .rpmsave next to it", diff)

    def test_el_upgrade_settle_known_rpmnew(self):  # GitHub issue #266: the LXC image's edits, settled
        root, log, sh = self._el_fixture()
        etc = root / "etc"
        (etc / "pam.d").mkdir(parents=True)
        (etc / "sysconfig").mkdir(parents=True)
        files = {
            "vimrc": ('if v:lang =~ "utf8$"\n  set fileencodings=ucs-bom,utf-8\nendif\nset background=dark\n',
                      '" EL9\nset backspace=indent,eol,start\n'),
            "sysconfig/sshd": ("# comment\nSSH_USE_STRONG_RNG=0\nCRYPTO_POLICY=\n", "#SSH_RSA_BITS=3072\n"),
            "pam.d/login": ("#%PAM-1.0\nauth  substack  system-auth\n# session    required     pam_loginuid.so\n"
                            "session    optional     pam_console.so\n",
                            "#%PAM-1.0\nauth substack system-auth\nsession    required     pam_loginuid.so\n"),
            "pam.d/systemd-user": ("account include system-auth\nsession required pam_limits.so\n",   # its own line
                                   "account include system-auth\nsession required pam_loginuid.so\n"),
        }
        for name, (old, new) in files.items():
            (etc / name).write_text(old)
            (etc / f"{name}.rpmnew").write_text(new)
        self.assertEqual(sh("settle", "lxc").splitlines(), [
            "take /etc/vimrc (the EL9 file, set background=dark kept)",
            "take /etc/sysconfig/sshd (sets nothing EL9's sshd reads)",
            "take /etc/pam.d/login (the EL9 file, pam_loginuid off as before)",
            "keep /etc/pam.d/systemd-user: its own lines session required pam_limits.so"])
        self.assertTrue((etc / "vimrc.rpmnew").exists())                     # read-only without fix
        self.assertEqual(sh("settle", "vm").splitlines()[2:], ["keep /etc/pam.d/login: not a container",
                                                                "keep /etc/pam.d/systemd-user: not a container"])
        (etc / "sysconfig/sshd").write_text("OPTIONS=-u0\n")
        self.assertIn("keep /etc/sysconfig/sshd: sets OPTIONS=-u0", sh("settle", "lxc").splitlines())
        (etc / "sysconfig/sshd").write_text(files["sysconfig/sshd"][0])
        out = sh("settle", "lxc", "fix").splitlines()
        self.assertEqual(out[0], "took /etc/vimrc (the EL9 file, set background=dark kept; the old one: /etc/vimrc.rpmsave)")
        self.assertEqual((etc / "vimrc").read_text(), files["vimrc"][1] + "set background=dark\n")
        self.assertEqual((etc / "vimrc.rpmsave").read_text(), files["vimrc"][0])
        self.assertEqual((etc / "sysconfig/sshd").read_text(), "#SSH_RSA_BITS=3072\n")
        self.assertEqual((etc / "pam.d/login").read_text(),
                         "#%PAM-1.0\nauth substack system-auth\n# session    required     pam_loginuid.so\n")
        self.assertFalse(any((etc / n).with_name(Path(n).name + ".rpmnew").exists() for n in list(files)[:3]))
        self.assertTrue((etc / "pam.d/systemd-user.rpmnew").exists())        # kept for review
        self.assertEqual(sh("settle", "lxc", "fix").splitlines(), ["keep /etc/pam.d/systemd-user: its own lines "
                                                                     "session required pam_limits.so"])

    def _units_state(self, *args, state, ports=(), after=None, wait="0", ignore=""):
        """tasks/units-state.sh with systemctl, ss and ps stubbed (GitHub issue #266). state: {unit: [file state,
        active, sub]} ("-" file state: list-units only); after: the state systemctl shows from the second
        list-units on (a unit still starting, then started)."""
        d = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, d)
        bin_ = d / "bin"
        bin_.mkdir()
        (d / "state.json").write_text(json.dumps({"now": state, "after": after, "aliases": {}, "calls": 0}))
        (d / "ports").write_text("".join(f"{p} LISTEN 0 0 {a} *:* users:((\"x\",pid={pid},fd=3))\n" for p, a, pid, _ in ports))
        (d / "pids").write_text("".join(f"{pid} {u}\n" for _, _, pid, u in ports))
        (bin_ / "systemctl").write_text(textwrap.dedent(f"""\
            #!/usr/bin/env python3
            import json, sys
            f = "{d}/state.json"
            st = json.load(open(f))
            a = sys.argv[1:]
            now = st["now"]
            if a[0] == "list-units":
                st["calls"] += 1
                if st["after"] and st["calls"] > 1:
                    now = st["now"] = st["after"]
                json.dump(st, open(f, "w"))
                for u, (fs, act, sub) in sorted(now.items()):
                    print(u, "loaded", act, sub, "desc")
            elif a[0] == "list-unit-files":
                for u, (fs, act, sub) in sorted(now.items()):
                    if fs != "-" and "@" not in u:
                        print(u, fs, "-")
            elif a[0] == "is-enabled":
                print(now[a[1]][0] if a[1] in now else "not-found")
            elif a[0] == "is-active":
                for u in a[1:]:
                    print(now[u][1] if u in now else "inactive")
            elif a[0] == "show":
                u, prop = a[-1], a[2]
                tgt = st["aliases"].get(u, u)
                print(tgt if prop == "Id" else ("loaded" if tgt in now else "not-found"))
            elif a[:2] == ["enable", "--now"]:
                for u in a[2:]:
                    now[u] = ["enabled", "active", "running"]
                json.dump(st, open(f, "w"))
            """))
        (bin_ / "ss").write_text(f"#!/bin/sh\ncat {d}/ports\n")
        (bin_ / "ps").write_text(f"#!/bin/sh\nawk -v p=\"$4\" '$1 == p {{ print $2 }}' {d}/pids\n")
        for b in bin_.iterdir():
            b.chmod(0o755)
        env = {**os.environ, "PATH": f"{bin_}:{os.environ['PATH']}"}
        sh = SCRIPTS.parent / "assets/repo-template/ansible/playbooks/tasks/units-state.sh"

        def run(*a, **kw):
            if "aliases" in kw:
                st = json.loads((d / "state.json").read_text())
                st.update(kw)
                (d / "state.json").write_text(json.dumps(st))
            r = subprocess.run(["bash", str(sh), *a], capture_output=True, text=True, env=env, timeout=60,
                               stdin=subprocess.DEVNULL)
            self.assertEqual(r.returncode, 0, r.stderr)
            return r.stdout
        return d, run

    def test_units_state_compare(self):  # GitHub issue #266: coturn came back disabled, failed_units said "none new"
        before = {"sshd.service": ["enabled", "active", "running"], "coturn.service": ["enabled", "active", "running"],
                  "worker.timer": ["enabled", "active", "waiting"], "app.service": ["enabled", "active", "running"],
                  "slow.service": ["enabled", "active", "running"], "mysqld.service": ["enabled", "active", "running"],
                  "old-agent.service": ["enabled", "active", "running"], "cups.service": ["disabled", "inactive", "dead"],
                  "network.service": ["enabled", "active", "exited"], "getty@tty1.service": ["-", "active", "running"],
                  "user@0.service": ["-", "active", "running"], "docker-x.mount": ["-", "active", "mounted"],
                  "masked.service": ["enabled", "active", "running"],
                  "dnf-makecache.service": ["static", "active", "running"]}       # ran from its timer
        d, run = self._units_state(state={**before, "getty@tty1.service": ["enabled", "active", "running"],
                                          "user@0.service": ["static", "active", "running"]},
                                   ports=[("udp", "0.0.0.0:3478", 10, "coturn.service"),
                                          ("tcp", "0.0.0.0:22", 11, "sshd.service")])
        run("snapshot", str(d / "b.units"))
        snap = (d / "b.units").read_text().splitlines()
        self.assertIn("unit getty@tty1.service enabled active running", snap)          # an instance: is-enabled
        self.assertIn("unit docker-x.mount - active mounted", snap)
        self.assertEqual([l for l in snap if l.startswith("port ")],
                         ["port tcp 0.0.0.0:22 sshd.service", "port udp 0.0.0.0:3478 coturn.service"])
        self.assertEqual(oct((d / "b.units").stat().st_mode & 0o777), "0o600")
        now = {"sshd.service": ["enabled", "active", "running"], "coturn.service": ["disabled", "inactive", "dead"],
               "worker.timer": ["enabled", "inactive", "dead"], "app.service": ["enabled", "failed", "failed"],
               "slow.service": ["enabled", "activating", "start"], "mariadb.service": ["enabled", "active", "running"],
               "cups.service": ["enabled", "active", "running"], "NetworkManager.service": ["enabled", "active", "running"],
               "getty@tty1.service": ["enabled", "active", "running"], "user@0.service": ["static", "active", "running"],
               "masked.service": ["masked", "inactive", "dead"]}
        d2, run2 = self._units_state(state=now, ports=[("tcp", "0.0.0.0:22", 11, "sshd.service")],
                                     after={**now, "slow.service": ["enabled", "active", "running"]})
        shutil.copy(d / "b.units", d2 / "b.units")
        out = run2("compare", str(d2 / "b.units"), "30", "network.service NetworkManager.service user@*",
                   aliases={"mysqld.service": "mariadb.service"}).splitlines()
        self.assertEqual(out, ["disabled coturn.service disabled inactive wasactive",
                               "gone old-agent.service wasactive",
                               "masked masked.service inactive wasactive",
                               "new cups.service",
                               "renamed mysqld.service mariadb.service enabled active",
                               "stopped app.service failed/failed",
                               "stopped worker.timer inactive/dead",
                               "portgone udp 0.0.0.0:3478 coturn.service"])          # slow.service: awaited
        # still starting at the end of the wait; no file from before
        d3, run3 = self._units_state(state=now)
        shutil.copy(d / "b.units", d3 / "b.units")
        self.assertIn("starting slow.service", run3("compare", str(d3 / "b.units"), "0", "").splitlines())
        self.assertEqual(run3("compare", str(d3 / "none.units"), "0", ""), "nobefore\n")
        # restore: enabled and started, then checked
        self.assertEqual(run3("restore", "coturn.service").splitlines(), ["restored coturn.service"])
        self.assertEqual(json.loads((d3 / "state.json").read_text())["now"]["coturn.service"],
                         ["enabled", "active", "running"])

    @unittest.skipUnless(shutil.which("ansible-playbook"), "needs ansible-playbook")
    def test_units_state_report(self):  # GitHub issue #266: the playbooks' units report and restore_units=true
        before = {"coturn.service": ["enabled", "active", "running"], "agent.service": ["enabled", "active", "running"],
                  "app.service": ["enabled", "active", "running"], "network.service": ["enabled", "active", "exited"]}
        now = {"coturn.service": ["disabled", "inactive", "dead"], "app.service": ["enabled", "failed", "failed"],
               "network.service": ["disabled", "inactive", "dead"]}
        pbs = SCRIPTS.parent / "assets/repo-template/ansible/playbooks"
        for restore in (False, True):
            d, run = self._units_state(state=before, ports=[("udp", "0.0.0.0:3478", 10, "coturn.service")])
            run("snapshot", str(d / "b.units"))
            st = json.loads((d / "state.json").read_text())
            st["now"] = now
            (d / "state.json").write_text(json.dumps(st))
            (d / "ports").write_text("")
            (d / "tasks").mkdir()
            for f in ("units-state.yml", "units-state.sh"):
                shutil.copy(pbs / "tasks" / f, d / "tasks")
            (d / "t.yml").write_text(textwrap.dedent(f"""\
                - hosts: localhost
                  gather_facts: false
                  vars_files: [{pbs}/vars/patch-lists.yml]
                  tasks:
                    - ansible.builtin.include_tasks: tasks/units-state.yml
                      vars:
                        units_phase: after
                        hm_units_file: {d}/b.units
                    - ansible.builtin.copy:
                        dest: {d}/out.json
                        content: "{{{{ {{'report': hm_units_report, 'gone': hm_units_ports_gone}} | to_json }}}}"
                """))
            r = subprocess.run(["ansible-playbook", "-i", "localhost,", "-c", "local", str(d / "t.yml"),
                                "-e", f"units_wait=0 restore_units={restore}"], capture_output=True, text=True, cwd=d,
                               timeout=180, stdin=subprocess.DEVNULL,
                               env={**os.environ, "PATH": f"{d / 'bin'}:{os.environ['PATH']}", "ANSIBLE_NOCOLOR": "1"})
            self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
            out = json.loads((d / "out.json").read_text())
            rep = out["report"]
            self.assertEqual(rep["units_disabled"], ["coturn.service (now disabled, inactive, ran before)"])
            self.assertEqual(rep["units_stopped"], ["app.service (failed/failed)"])
            self.assertEqual(rep["units_gone"], ["agent.service"])
            self.assertNotIn("network.service", json.dumps(rep))                    # hm_units_expected
            self.assertEqual(out["gone"], [["portgone", "udp", "0.0.0.0:3478", "coturn.service"]])
            if restore:
                self.assertEqual(rep["units_restored"], ["coturn.service"])
                self.assertNotIn("units_restore", rep)
            else:
                self.assertEqual(rep["units_restore"],
                                 "systemctl enable --now coturn.service (or -e restore_units=true)")

    def test_el_ports_wait(self):  # GitHub issue #266: a service still starting binds its port later
        task = (SCRIPTS.parent / "assets/repo-template/ansible/playbooks/tasks/el-ports.yml").read_text()
        script = textwrap.dedent(task[task.index("  ansible.builtin.shell: |\n") + 26:task.index("  args:\n")])
        d = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, d)
        (d / "n").write_text("0")
        stubs = {   # ss: the Java port appears on the third read; sleep counts; date: 10 s per sleep
            "ss": f"""n=$(cat {d}/n); echo 'tcp LISTEN 0 128 0.0.0.0:22 0.0.0.0:* users:(("sshd",pid=1,fd=3))'
[ "$n" -ge 2 ] && echo 'tcp LISTEN 0 100 *:4440 *:* users:(("java",pid=2,fd=9))'; true""",
            "sleep": f"echo $(( $(cat {d}/n) + 1 )) > {d}/n",
            "date": f"echo $(( 1000 + $(cat {d}/n) * 10 ))",
        }
        for name, body in stubs.items():
            (d / name).write_text("#!/bin/sh\n" + body + "\n")
            (d / name).chmod(0o755)
        before = "tcp 0.0.0.0:22 sshd\ntcp *:4440 java"
        run = lambda wait, prev=before: subprocess.run(
            ["bash", "-c", script], capture_output=True, text=True, check=True,
            env={**os.environ, "PATH": f"{d}:{os.environ['PATH']}", "HM_BEFORE": prev, "HM_WAIT": str(wait)})
        self.assertEqual(run(120).stdout.splitlines(), ["tcp *:4440 java", "tcp 0.0.0.0:22 sshd"])
        self.assertEqual((d / "n").read_text().strip(), "2")                  # stopped as soon as it was back
        (d / "n").write_text("0")
        self.assertEqual(run(10).stdout.splitlines(), ["tcp 0.0.0.0:22 sshd"])  # el_port_wait over: reported missing
        (d / "n").write_text("0")
        self.assertEqual(run(0, "").stdout.splitlines(), ["tcp 0.0.0.0:22 sshd"])  # before: one read, no wait
        self.assertEqual((d / "n").read_text().strip(), "0")
        (d / "n").write_text("2")
        run(120, "tcp 0.0.0.0:22 openssh\ntcp *:4440 tomcat")        # renamed processes: back at once, no wait
        self.assertEqual((d / "n").read_text().strip(), "2")
        self.assertIn("'renamed': renamed", task)                     # reported, not missing

    def test_el_upgrade_prepare_and_sync(self):  # GitHub issue #266: the changing parts of tasks/el-upgrade.sh
        root, log, sh = self._el_fixture()
        out = sh("prepare", "8", "9", "rocky", "plain,rpmfusion-free-updates", "x264-libs", "postgresql:16,nodejs:22")
        done = [l.split("\t")[1:] for l in out.splitlines() if l.startswith("done\t")]
        self.assertEqual([d[0] for d in done][:7], ["module reset", "module enable", "removed", "removed", "removed",
                                                    "swapped", "rewritten"])
        # the kept and chosen streams enabled again after the reset, as `dnf module enable` leaves them (GitHub #266)
        self.assertEqual((root / "etc/dnf/modules.d/nodejs.module").read_text(),
                         "[nodejs]\nname=nodejs\nstream=22\nprofiles=\nstate=enabled\n")
        self.assertIn("stream=16\n", (root / "etc/dnf/modules.d/postgresql.module").read_text())
        self.assertEqual(sorted(tuple(d) for d in done if d[0] in ("rewritten", "disabled")), [
            ("disabled", "/etc/yum.repos.d/rpmfusion-free-updates.repo"),   # disabled only: not reported as rewritten
            ("disabled", "/etc/yum.repos.d/vendor.repo"),
            ("rewritten", "/etc/yum.repos.d/rpmfusion-free-updates.repo"),  # the stub's swap leaves the EL8 file
            ("rewritten", "/etc/yum.repos.d/vendor.repo"), ("rewritten", "/etc/yum.repos.d/zabbix-third-party.repo"),
            ("rewritten", "/etc/yum.repos.d/zabbix.repo")])
        self.assertEqual(done[-1][0], "enabled")
        self.assertIn(["removed", "x264-libs"], done)                     # an accepted SHA-1 signed package
        self.assertIn("rpmfusion-free-release-9-1.noarch.rpm", done[5][1])  # RPM Fusion swapped with the release
        calls = log.read_text().splitlines()
        order = [next(i for i, c in enumerate(calls) if c.startswith(p)) for p in
                 ("dnf -y -q module reset container-tools mariadb nginx nodejs perl postgresql redis",
                  "rpm -e python39 python39-six", "rpm -e --nodeps iptables-ebtables",
                  "rpm -e x264-libs", "dnf -q --releasever=9", "rpm -Uvh --replacepkgs")]
        self.assertEqual(order, sorted(order))
        query = next(c for c in calls if c.startswith("dnf -q --releasever=9"))
        self.assertIn("--setopt=skip_if_unavailable=True", query)
        self.assertIn("--nogpgcheck", query)              # a repo_gpgcheck=1 repository must not ask (GitHub #266)
        self.assertIn("stdin []", calls)                  # nor read the caller's stdin
        self.assertTrue(query.endswith("--location rocky-release rocky-repos rocky-gpg-keys epel-release rpmfusion-free-release"))
        repos = root / "etc/yum.repos.d"
        self.assertIn("/rhel/9/", (repos / "zabbix.repo").read_text())
        self.assertIn("/rhel/8/", (repos / "zabbix.repo.hm-el8").read_text())                # the original kept
        third = (repos / "zabbix-third-party.repo").read_text()   # the disabled section too, for when it is enabled
        self.assertEqual((third.count("/rocky/9/"), third.count("/rocky/8/")), (2, 0))
        self.assertIn("[plain]\nbaseurl=https://repo.example/noarch/\n#hm-disabled\nenabled=0\n", (repos / "vendor.repo").read_text())
        self.assertEqual((repos / "rocky.repo").read_text(), "[crb]\nname=CRB\nenabled=1\n")
        self.assertEqual((repos / "docker-ce.repo").read_text().count("$releasever"), 1)    # untouched
        # a second run (after a failed transaction test) changes nothing the first one did: the stubbed rpm still
        # reports release 8, so the swap (and the CRB its repo file brings) comes again
        again = sh("prepare", "8", "9", "rocky", "plain,rpmfusion-free-updates", "x264-libs")
        self.assertEqual([l.split("\t")[1] for l in again.splitlines() if l.startswith("done\t")],
                         ["module reset", "removed", "swapped", "enabled"])   # the stub still lists x264-libs
        logf = root.parent / "sync.log"
        logf.write_text("old errors\n")
        sh("sync", "9", str(logf), "libxcrypt-compat")
        self.assertNotIn("old errors", logf.read_text())                                     # truncated
        calls = log.read_text().splitlines()
        self.assertIn("dnf -y --releasever=9 --allowerasing --setopt=deltarpm=false --exclude=iptables-legacy* distro-sync",
                      calls)
        # the rpm database is converted before the compat install: EL9's rpm opens the EL8 one read-only (GitHub #266)
        self.assertEqual(calls[-2:], ["rpm --rebuilddb", "dnf -y --releasever=9 --exclude=iptables-legacy* install libxcrypt-compat"])
        self.assertTrue((root / "run/hm-dist-upgrade.synced").exists())                     # synced, not restarted
        steps = [l for l in logf.read_text().splitlines() if l.startswith("homelab-manager:")]
        self.assertEqual([" ".join(l.split()[1:3]) for l in steps],
                         ["distro-sync to", "distro-sync finished", "step rpm", "step compat", "upgrade steps"])
        # a resumed run (finish) appends to the log; a failing step is named and stops the script
        (root.parent / "bin/dnf").write_text('#!/bin/sh\necho "dnf $*" >> "$LOG"\nexit 1\n')
        with self.assertRaises(subprocess.CalledProcessError):
            sh("finish", "9", str(logf), "openldap-compat")
        steps = [l for l in logf.read_text().splitlines() if l.startswith("homelab-manager:")]
        self.assertEqual(steps[0].split()[1:3], ["distro-sync", "to"])                      # appended, not truncated
        self.assertEqual(steps[-1], "homelab-manager: failed compat packages openldap-compat")

    def test_dist_upgrade_playbook(self):  # GitHub issue #84
        pb = (SCRIPTS.parent / "assets/repo-template/ansible/playbooks/dist-upgrade-debian.yml").read_text()
        pre, upgrade = pb.split("\n- name: Debian release upgrade\n")
        self.assertIn("any_errors_fatal: true", pre)
        self.assertIn("target_release == hm_next", pre)                           # one release at a time
        self.assertIn("ansible.builtin.meta: end_play\n      when: ansible_check_mode", upgrade)  # --check: pre-flight
        self.assertIn("serial: 1", upgrade)
        self.assertLess(upgrade.index("Snapshot"), upgrade.index("Point the Debian sources"))
        self.assertLess(upgrade.index("It removes nothing protected"), upgrade.index("systemd-run"))
        self.assertLess(upgrade.index("sshd configuration still valid"), upgrade.index("ansible.builtin.reboot"))
        self.assertIn("--force-confold", (SCRIPTS.parent / "assets/repo-template/ansible/playbooks/tasks/"
                                                           "dist-upgrade-debian.sh").read_text())
        self.assertIn("ansible/playbooks/dist-upgrade-debian.yml", (SCRIPTS / "init_repo.py").read_text())

    def test_dist_upgrade_foreign_sources_upgrade(self):  # GitHub issues #262, #264
        pbs = SCRIPTS.parent / "assets/repo-template/ansible/playbooks"
        pb = (pbs / "dist-upgrade-debian.yml").read_text()
        pre, upgrade = pb.split("\n- name: Debian release upgrade\n")
        self.assertIn("tasks/debian-sources.sh probe {{ hm_from }} {{ target_release }}", pre)
        self.assertIn("in ['fail', 'upgrade', 'disable', 'keep']", pre)
        self.assertIn("(foreign_fallback | default('disable')) in ['disable', 'keep']", pre)
        self.assertIn("so staying on the ' ~ hm_from ~ ' build: '", pre)        # missing repository warning
        self.assertIn("Rollback then means restoring the disk", pre)             # no snapshot backend (#264)
        order = [upgrade.index(t) for t in (
            "- name: Back up the APT", "tasks/debian-sources.sh foreign-pkgs", "tasks/debian-sources.sh disable",
            "tasks/debian-sources.sh upgrade {{ hm_from }} {{ target_release }}", "- name: Point the Debian sources",
            "- name: It removes nothing protected", "- name: It removes no package installed only from a foreign",
            "- name: Put the APT configuration back", "- systemd-run")]
        self.assertEqual(order, sorted(order))                                    # recorded before any source changes
        self.assertIn("{{ foreign_fallback | default('disable') }}", upgrade)
        self.assertIn("| difference(hm_allow)", upgrade)
        self.assertIn("{{ out | unique | difference(hm_release_expected_removals[target_release] | default([])) }}", upgrade)
        lists = (pbs / "vars/patch-lists.yml").read_text()
        self.assertIn("hm_release_expected_removals:\n  trixie: [polkitd-pkla, policykit-1]\n", lists)
        self.assertIn("archive.raspberrypi.org/debian archive.raspberrypi.com/debian trixie",
                      (pbs / "tasks/debian-sources.sh").read_text())

    def test_dist_upgrade_survives_needrestart(self):  # GitHub issue #261
        pbs = SCRIPTS.parent / "assets/repo-template/ansible/playbooks"
        pb = (pbs / "dist-upgrade-debian.yml").read_text()
        unit = pb[pb.index("      ansible.builtin.command:\n        argv:\n          - systemd-run"):]
        unit = unit[:unit.index("register: hm_started")]
        self.assertNotIn("- -c\n", unit)                                          # no inline script to escape
        self.assertIn("- /bin/sh\n          - /root/hm-dist-upgrade.sh\n", unit)
        self.assertIn("NEEDRESTART_SUSPEND: 1", pb)
        self.assertIn("NEEDRESTART_MODE: l ", pb)
        self.assertIn("--setenv=NEEDRESTART_SUSPEND={{ hm_apt_env.NEEDRESTART_SUSPEND }}", unit)
        self.assertIn("--property=RefuseManualStop=yes", unit)
        self.assertLess(pb.index("dest: /root/hm-dist-upgrade.sh"), pb.index("- systemd-run"))
        script = (pbs / "tasks/dist-upgrade-debian.sh").read_text()
        steps = [script.index(s) for s in ("dpkg --force-confold --force-confdef --configure -a", "apt-get $o -f install",
                                           "apt-get $o upgrade --without-new-pkgs", "apt-get $o full-upgrade")]
        self.assertEqual(steps, sorted(steps))                                    # safe to run again
        self.assertIn("NEEDRESTART_SUSPEND=1", script)
        subprocess.run(["sh", "-n", str(pbs / "tasks/dist-upgrade-debian.sh")], check=True)
        ubu = (pbs / "dist-upgrade-ubuntu.yml").read_text()
        for s in ("--setenv=NEEDRESTART_SUSPEND=1", "--setenv=NEEDRESTART_MODE=l", "--property=RefuseManualStop=yes"):
            self.assertIn(s, ubu)
        for text in (pb, ubu):
            self.assertNotIn("NEEDRESTART_MODE=a", text)
            self.assertNotIn("NEEDRESTART_MODE: a", text)

    def test_dist_upgrade_ubuntu_playbook(self):  # GitHub issue #88
        pb = (SCRIPTS.parent / "assets/repo-template/ansible/playbooks/dist-upgrade-ubuntu.yml").read_text()
        pre, upgrade = pb.split("\n- name: Ubuntu release upgrade\n")
        self.assertIn("any_errors_fatal: true", pre)
        self.assertIn("hm_offered != target_release", pre)                        # Ubuntu decides the next release
        self.assertIn("'normal' if allow_non_lts | default(false) | bool else 'lts'", pre)
        self.assertIn("ansible.builtin.meta: end_play\n      when: ansible_check_mode", upgrade)
        self.assertIn("serial: 1", upgrade)
        order = [upgrade.index(t) for t in ("It offers {{ target_release }}", "- name: Snapshot\n",
                                            "- name: Back up the configuration", "DistUpgradeViewNonInteractive",
                                            "It removed nothing protected", "sshd configuration still valid",
                                            "ansible.builtin.reboot")]
        self.assertEqual(order, sorted(order))
        self.assertIn("RELEASE_UPGRADER_NO_SCREEN=1", upgrade)
        self.assertIn("ansible/playbooks/dist-upgrade-ubuntu.yml", (SCRIPTS / "init_repo.py").read_text())

    def test_dist_upgrade_el_playbook(self):  # GitHub issue #266
        pbs = SCRIPTS.parent / "assets/repo-template/ansible/playbooks"
        pb = (pbs / "dist-upgrade-el.yml").read_text()
        pre, rest = pb.split("\n- name: EL release upgrade of an LXC container (dnf distro-sync)\n")
        lxc, rest = rest.split("\n- name: EL release upgrade of a VM (leapp/ELevate)\n")
        vm, after = rest.split("\n- name: After an EL release upgrade (leftovers, keys, configuration review, checks)\n")
        self.assertIn("any_errors_fatal: true", pre)
        self.assertIn("if ansible_facts.distribution == 'RedHat'", pre)               # RHEL refused
        self.assertIn("dryrun", pre)                                                # the transaction is tried first
        for play in (lxc, vm, after):
            self.assertIn("ansible.builtin.meta: end_play\n      when: ansible_check_mode", play)  # --check: pre-flight
            self.assertIn("serial: 1", play)
        order = [lxc.index(t) for t in ("- name: Snapshot\n", "- name: Prepare (", "'systemd-run', '--unit=hm-dist-upgrade'",
                                        "- name: The upgrade succeeded", "sshd configuration still valid",
                                        "ansible.builtin.reboot")]
        self.assertEqual(order, sorted(order))
        for play in (lxc, vm):                                                      # a script file, never sh -c
            self.assertIn("/root/hm-el-upgrade.sh", play)
            self.assertNotIn("sh -c", play)
        self.assertLess(vm.index("- name: Snapshot\n"), vm.index("systemd-run"))
        self.assertIn("leapp-report.yml", vm)
        self.assertIn("when: el_cleanup | default(false) | bool", after)            # removals only with a yes
        # GitHub issue #266: removals from other repositories and SHA-1 signed packages left as they are stop the run
        # unless accepted; an accepted SHA-1 signed package must be removable, and prepare removes it
        for t in ("hm_el_foreign_left | length > 0", "{%- if hidden | length > 0 -%}",
                  "{%- if hm_el_hidden_blocked | length > 2 -%}",
                  "tasks/el-upgrade.sh dropset '{{ hm_el_removes | join(',') }}'"):
            self.assertIn(t, pre)
        self.assertLess(pre.index("- name: The accepted SHA-1 signed packages can be removed before the upgrade"),
                        pre.index("- name: Findings that stop the upgrade"))
        self.assertIn("'{{ hm_el_hidden_rm | default([]) | join(',') }}'", lxc)
        self.assertIn("tasks/el-upgrade.sh hidden", after)
        self.assertIn('hm_tab: "\\t"', after)
        self.assertNotIn("left_from_el8: \"{{", after)                            # regex_replace on a real tab
        # GitHub issue #266: module streams mapped to EL9 (support dates from the skill's support-dates.json), the
        # kept or chosen ones enabled again by prepare, the others refused on a downgrade, a retired stream, or an
        # upgrade while EL9 offers a choice, unless accepted
        self.assertIn("hm_scripts ~ '/../assets/support-dates.json'", pre)
        self.assertTrue((SCRIPTS.parent / "assets/support-dates.json").is_file())
        self.assertIn("'{{ hm_el_retired | join(',') }}' '{{ hm_el_choose | join(',') }}'", pre)
        self.assertIn("'{{ 'test' if el_conflict_test | default(true) | bool else '' }}'", pre)   # an empty one stays
        for t in ("{%- elif s[3] == 'retired' -%}", "(s[9] == 'down' or (s[9] == 'up' and s[5] != '-'))",
                  "{%- elif s[1] in hm_el_allow_stream or (s[1] ~ ':default') in hm_el_choose -%}", "not an enabled module stream here"):
            self.assertIn(t, pre)
        self.assertIn("'{{ hm_el_enable | default([]) | join(',') }}'", lxc)
        self.assertIn("tasks/el-upgrade.sh modules", after)
        # network-scripts: removed without a yes only when NetworkManager runs the network, never by the generic
        # autoremove_protect finding
        self.assertIn("else 'fine' if hm_el_nm and not hm_el_legacy_net else 'risky'", pre)
        self.assertIn("if pkg not in hm_el_allow and pkg != 'network-scripts'", pre)
        # free space: from the conflict test plus a margin, the flat figure without it or when set; none on EL9
        self.assertIn("dist_upgrade_min_free_mb is defined or hm_el_space | length < 3", pre)
        # GitHub issue #266: the backup after the snapshot needs tar; the pre-flight reports it missing
        tools = pre[pre.index("- name: Tools the backup needs (tar, gzip)"):]
        self.assertIn("when: hm_el_state not in ['done', 'synced']", tools[:tools.index("\n\n")])
        self.assertIn("which the configuration backup '", pre[pre.index("- name: Findings that stop the upgrade"):])
        df = pre[pre.index("- name: Free space on / and /var"):]
        self.assertIn("when: hm_el_state not in ['done', 'synced']", df[:df.index("\n\n")])
        # GitHub issue #266 (2026-12-07/08): leapp answers stored before the first preupgrade; a host synced but not
        # restarted resumes with the steps after distro-sync instead of counting as done; failed units of an
        # after-only run compared with the backup's units file; leapp's space failure says how to go on
        self.assertIn("argv: [leapp, answer, --add, --section,", vm)
        self.assertIn("else ('synced' if hm_synced.rc == 0 else 'done')", pre)
        self.assertIn("tasks/el-upgrade.sh finish {{ target_release }} /var/log/hm-dist-upgrade.log", lxc)
        self.assertLess(lxc.index("- name: Resume after distro-sync"), lxc.index("- name: Python for Ansible after the upgrade"))
        self.assertIn("distro-sync finished, so the host is on", lxc)
        self.assertIn("awk '$1 == \"unit\" && $4 == \"failed\" { print $2 }'", after)
        self.assertLess(after.index("- name: Failed units before the upgrade, from the backup's units file"),
                        after.index("- name: Failed systemd units after the upgrade"))
        self.assertIn("not enough space|more space needed|disk requirements", vm)
        self.assertIn("tasks/el-upgrade.sh rdiff {{ hm_el_diff_files", after)
        helper = (pbs / "tasks/el-upgrade.sh").read_text()
        self.assertIn("--exclude='iptables-legacy*'", helper)
        self.assertTrue(helper.startswith("#!/bin/sh"))
        self.assertIn("ansible/playbooks/dist-upgrade-el.yml", (SCRIPTS / "init_repo.py").read_text())

    def _el_sshd_switch(self, el8_config, dropins=None, step="switch", keys=""):
        """Run dist-upgrade-el.yml's sshd_config check or switch on a copy of /etc/ssh with a stubbed sshd (GitHub #266).

        compare / restore: after a leapp upgrade, with the backup (sshd -T and sshd_config) taken from el8_config and
        leapp's Include put before it; keys: the settings restore puts back."""
        pb = (SCRIPTS.parent / "assets/repo-template/ansible/playbooks/dist-upgrade-el.yml").read_text()
        name, end = {"check": ("        - name: What the EL9 file changes (sshd -T of both)\n", "          register: hm_sshd_diff"),
                     "switch": ("        - name: Switch, keeping the EL8 values of the settings it would change\n",
                                "          when: hm_sshd_risky"),
                     "compare": ("    - name: SSH settings the upgrade changed (sshd -T before and now)\n",
                                 "      environment:"),
                     "restore": ("    - name: The EL8 values of those settings back (el_cleanup=true;", "      environment:")}[step]
        task = pb[pb.index(name):]
        script = textwrap.dedent(task[task.index("|\n") + 2:task.index(end)])
        for var in ("hm_sshd_sh", "hm_sshd_set8_sh"):
            sh = pb[pb.index(f"    {var}: |\n") + len(f"    {var}: |\n"):]
            sh = textwrap.dedent(sh[:re.search(r"\n    [#\w]", sh).start() + 1])
            script = script.replace("{{ %s }}" % var, sh)
        keep = re.search(r"hm_sshd_keep_list: \[(.*?)\]", pb, re.S).group(1)
        login = re.search(r"hm_sshd_login_keys: (\S+)", pb).group(1)
        d = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, d)
        ssh, bin_, tmp = d / "etc/ssh", d / "bin", d / "tmp"
        (ssh / "sshd_config.d").mkdir(parents=True)
        bin_.mkdir()
        tmp.mkdir()
        script = script.replace("/etc/ssh", str(ssh))
        for k, v in (("hm_sshd_keep_keys", "|".join(x.strip() for x in keep.split(","))),
                     ("hm_sshd_login_keys", login),
                     ("hm_sshd_login_keys", login),
                     ("hm_sshd_old", str(d / "sshd_config.el8")),
                     ("hm_sshd_kept", str(ssh / "sshd_config.d/01-hm-el8-kept.conf")),
                     ("hm_el_from", "8"), ("target_release", "9")):
            script = script.replace("{{ %s }}" % k, v)
        self.assertNotIn("{{", script)
        (ssh / "sshd_config").write_text(el8_config)
        (ssh / "sshd_config.rpmnew").write_text(   # EL9's file: the drop-ins first, no password setting of its own
            f"Include {ssh}/sshd_config.d/*.conf\nAuthorizedKeysFile .ssh/authorized_keys\nKbdInteractiveAuthentication no\n")
        (ssh / "sshd_config.d/50-redhat.conf").write_text("X11Forwarding yes\nUsePAM yes\nGSSAPIAuthentication yes\n")
        for name, text in (dropins or {}).items():
            (ssh / "sshd_config.d" / name).write_text(text)
        # sshd -T: the first value of each keyword wins, an Include is read in place; OpenSSH's defaults for the rest,
        # the listen addresses from the address family and port when no ListenAddress is set
        (bin_ / "sshd").write_text(textwrap.dedent(r"""            #!/usr/bin/env python3
            import glob, os, sys
            args = sys.argv[1:]
            if args == ["-t"]:
                sys.exit(0)
            seen, multi = {}, {"allowusers", "allowgroups", "denyusers", "denygroups", "listenaddress", "acceptenv"}
            def read(lines):
                for line in lines:
                    w = line.split(None, 1)
                    if not w or w[0].startswith("#"):
                        continue
                    k, v = w[0].lower(), w[1].strip()
                    if k == "challengeresponseauthentication" and os.environ.get("HM_STUB_EL9"):
                        k = "kbdinteractiveauthentication"     # EL9's sshd: only an alias
                    if k == "include":
                        for g in sorted(glob.glob(v)):
                            read(open(g))
                    elif k in multi:
                        seen.setdefault(k, []).extend(v.split())
                    else:
                        seen.setdefault(k, v)
            read(open(args[args.index("-f") + 1] if "-f" in args else "%s/sshd_config"))
            for k, v in {"passwordauthentication": "yes", "x11forwarding": "no", "permitrootlogin": "yes",
                         "kbdinteractiveauthentication": "yes", "pubkeyauthentication": "yes", "port": "22",
                         "addressfamily": "any", "authorizedkeysfile": ".ssh/authorized_keys .ssh/authorized_keys2"}.items():
                seen.setdefault(k, v)
            fam = seen["addressfamily"].lower()
            seen["listenaddress"] = [a if ":" in a.replace("[::]", "") else a + ":" + seen["port"]
                                     for a in seen.get("listenaddress") or
                                     {"inet": ["0.0.0.0"], "inet6": ["[::]"], "any": ["[::]", "0.0.0.0"]}[fam]]
            for k, v in sorted(seen.items()):
                for x in (v if isinstance(v, list) else [v.lower() if k not in ("ciphers", "subsystem") else v]):
                    print(k, x)
            """ % ssh))
        (bin_ / "systemctl").write_text(f"#!/bin/sh\necho \"$*\" >> {d}/systemctl\n")
        for b in bin_.iterdir():
            b.chmod(0o755)
        env = {**os.environ, "PATH": f"{bin_}:{os.environ['PATH']}", "TMPDIR": str(tmp), "HM_BASE": str(d / "backup"),
               "HM_KEYS": keys}
        if step in ("compare", "restore"):   # the backup before the upgrade, then leapp's Include before the EL8 file
            (d / "backup.sshd").write_text(subprocess.run([str(bin_ / "sshd"), "-T"], capture_output=True, text=True,
                                                          check=True).stdout)
            subprocess.run(["tar", "-C", str(d), "-czf", str(d / "backup.tar.gz"), "etc/ssh/sshd_config"], check=True)
            (ssh / "sshd_config").write_text(f"Include {ssh}/sshd_config.d/*.conf\n" + el8_config)
            env["HM_STUB_EL9"] = "1"
        r = subprocess.run(["bash", "-c", script], capture_output=True, text=True, stdin=subprocess.DEVNULL, timeout=60,
                           env=env)
        self.assertEqual(list(tmp.iterdir()), [])                            # temp files gone
        return r, ssh, d

    def test_dist_upgrade_el_sshd_switch(self):  # GitHub issue #266: the switch had turned password logins back on
        el8 = (f"{EL8_SSHD}PasswordAuthentication no\nX11Forwarding no\nChallengeResponseAuthentication no\nAllowUsers ansible admin\n"
               "Ciphers aes256-gcm@openssh.com\nUsePAM yes\nGSSAPIAuthentication yes\n")
        r, ssh, d = self._el_sshd_switch(el8, step="check")
        self.assertEqual((r.returncode, r.stdout), (0, ""), r.stderr)        # nothing that refuses it
        r, ssh, d = self._el_sshd_switch(el8)
        self.assertEqual(r.returncode, 0, r.stderr)
        kept = [l for l in (ssh / "sshd_config.d/01-hm-el8-kept.conf").read_text().splitlines() if not l.startswith("#")]
        self.assertEqual(kept, ["allowusers admin", "allowusers ansible", "ciphers aes256-gcm@openssh.com",  # set here
                                "passwordauthentication no", "x11forwarding no"])  # kbd-interactive, PAM: the same on EL9
        self.assertEqual(r.stdout.splitlines(), ["kept " + l for l in kept])
        self.assertIn("Include", (ssh / "sshd_config").read_text())          # the EL9 file
        self.assertFalse((ssh / "sshd_config.rpmnew").exists())
        self.assertIn("PasswordAuthentication no", (d / "sshd_config.el8").read_text())
        self.assertEqual((d / "systemctl").read_text(), "reload sshd\n")
        # EL8's default file (X11 on, keyboard-interactive off through the old keyword): nothing to keep, no drop-in
        r, ssh, d = self._el_sshd_switch(f"{EL8_SSHD}X11Forwarding yes\nChallengeResponseAuthentication no\nUsePAM yes\n"
                                         "GSSAPIAuthentication yes\n")
        self.assertEqual((r.returncode, r.stdout), (0, ""), r.stderr)
        self.assertFalse((ssh / "sshd_config.d/01-hm-el8-kept.conf").exists())

    def test_dist_upgrade_el_sshd_switch_address_family(self):  # GitHub issue #266: AddressFamily inet refused it
        el8 = f"{EL8_SSHD}AddressFamily inet\nListenAddress 10.0.0.5\nPasswordAuthentication no\n"
        r, ssh, d = self._el_sshd_switch(el8, step="check")
        self.assertEqual((r.returncode, r.stdout), (0, ""), r.stderr)        # the kept values log in the same way
        r, ssh, d = self._el_sshd_switch(el8)
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertEqual(r.stdout.splitlines(), ["kept addressfamily inet", "kept kbdinteractiveauthentication yes",
                                                 "kept listenaddress 10.0.0.5:22", "kept passwordauthentication no",
                                                 "kept x11forwarding no"])   # the EL8 defaults too
        r, ssh, d = self._el_sshd_switch(f"{EL8_SSHD}Port 2222\n")
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertIn("kept port 2222", r.stdout.splitlines())

    def test_dist_upgrade_el_sshd_switch_refused(self):  # GitHub issue #266: only what the kept values can't hold
        # a drop-in read before the kept file overrides it
        r, ssh, d = self._el_sshd_switch(f"{EL8_SSHD}AddressFamily inet\n", {"00-cloud.conf": "AddressFamily any\n"},
                                         step="check")
        self.assertEqual(r.stdout.splitlines(), ["old addressfamily inet", "new addressfamily any",
                                                 "new listenaddress [::]:22"])
        # a login value the EL8 file had only by default, which the EL9 file sets: nothing to keep
        r, ssh, d = self._el_sshd_switch("PasswordAuthentication no\n", step="check")
        self.assertEqual(r.stdout.splitlines(), ["old authorizedkeysfile .ssh/authorized_keys .ssh/authorized_keys2",
                                                 "new authorizedkeysfile .ssh/authorized_keys"])
        r, ssh, d = self._el_sshd_switch(f"{EL8_SSHD}Match User backup\n  PasswordAuthentication yes\n", step="check")
        self.assertEqual(r.stdout.splitlines(), ["old match (1 blocks in sshd_config the EL9 file does not have)"])
        # the EL9 crypto policy is reported, not a reason to refuse
        r, ssh, d = self._el_sshd_switch(EL8_SSHD, {"40-policy.conf": "Ciphers aes256-gcm@openssh.com\n"},
                                         step="check")
        self.assertEqual(r.stdout.splitlines(), ["crypto ciphers aes256-gcm@openssh.com"])
        pb = (SCRIPTS.parent / "assets/repo-template/ansible/playbooks/dist-upgrade-el.yml").read_text()
        self.assertIn("select('match', '(?i)^(old|new) (' ~ hm_sshd_login_keys ~ '|match) ')", pb)
        self.assertIn("select('match', '(?i)^crypto ')", pb)

    def test_dist_upgrade_el_sshd_after_leapp(self):  # GitHub issue #266: leapp's Include brought X11Forwarding yes
        el8 = f"{EL8_SSHD}X11Forwarding no\nPasswordAuthentication no\nUsePAM yes\nGSSAPIAuthentication yes\n"
        el9_default = {"40-defaults.conf": "PermitRootLogin prohibit-password\n"}
        r, ssh, d = self._el_sshd_switch(el8, el9_default, step="compare")
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertEqual(r.stdout.splitlines(), ["default permitrootlogin yes → prohibit-password",   # only reported
                                                 "setting x11forwarding no → yes"])
        r, ssh, d = self._el_sshd_switch(el8, el9_default, step="restore", keys="x11forwarding")
        self.assertEqual((r.returncode, r.stdout), (0, "kept x11forwarding no\n"), r.stderr)
        kept = (ssh / "sshd_config.d/01-hm-el8-kept.conf").read_text()
        self.assertTrue(kept.startswith("# homelab-infrastructure (dist-upgrade-el.yml): EL8 sshd values kept on EL9."))
        self.assertEqual([l for l in kept.splitlines() if not l.startswith("#")], ["x11forwarding no"])
        self.assertEqual((d / "systemctl").read_text(), "reload sshd\n")
        # an earlier kept file (the rpmnew switch) keeps its other lines
        r, ssh, d = self._el_sshd_switch(el8, {**el9_default, "01-hm-el8-kept.conf": "# old\nallowusers ansible\n"},
                                         step="restore", keys="x11forwarding")
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertEqual([l for l in (ssh / "sshd_config.d/01-hm-el8-kept.conf").read_text().splitlines()
                          if not l.startswith("#")], ["allowusers ansible", "x11forwarding no"])
        # a drop-in read first wins: the old state comes back and sshd is not reloaded
        r, ssh, d = self._el_sshd_switch(el8, {"00-cloud.conf": "X11Forwarding yes\n"}, step="restore",
                                         keys="x11forwarding")
        self.assertEqual(r.returncode, 1)
        self.assertIn("x11forwarding no", r.stderr)
        self.assertFalse((ssh / "sshd_config.d/01-hm-el8-kept.conf").exists())
        self.assertFalse((d / "systemctl").exists())
        # keyboard-interactive: EL8 said no through ChallengeResponseAuthentication
        r, ssh, d = self._el_sshd_switch(f"{EL8_SSHD}ChallengeResponseAuthentication no\nUsePAM yes\n"
                                         "GSSAPIAuthentication yes\nX11Forwarding yes\n",
                                         {"00-cloud.conf": "KbdInteractiveAuthentication yes\n"}, step="compare")
        self.assertEqual(r.stdout.splitlines(), ["setting kbdinteractiveauthentication no → yes"])
        r, ssh, d = self._el_sshd_switch(f"{EL8_SSHD}ChallengeResponseAuthentication no\nUsePAM yes\n"
                                         "GSSAPIAuthentication yes\nX11Forwarding yes\n",
                                         {"00-cloud.conf": "KbdInteractiveAuthentication yes\n"}, step="restore",
                                         keys="kbdinteractiveauthentication")
        self.assertEqual(r.returncode, 1)          # the cloud drop-in is read first: rolled back, reported
        self.assertIn("kbdinteractiveauthentication no", r.stderr)
        r, ssh, d = self._el_sshd_switch(f"{EL8_SSHD}ChallengeResponseAuthentication no\nUsePAM yes\n"
                                         "GSSAPIAuthentication yes\nX11Forwarding yes\n",
                                         {"50-cloud.conf": "KbdInteractiveAuthentication yes\n"}, step="restore",
                                         keys="kbdinteractiveauthentication")
        self.assertEqual((r.returncode, r.stdout), (0, "kept kbdinteractiveauthentication no\n"), r.stderr)
        r, ssh, d = self._el_sshd_switch(el8, step="compare")
        self.assertEqual(r.stdout.splitlines(), ["setting x11forwarding no → yes"])
        pb = (SCRIPTS.parent / "assets/repo-template/ansible/playbooks/dist-upgrade-el.yml").read_text()
        self.assertIn("select('match', '^setting ')", pb[pb.index("    - name: The EL8 values of those settings back"):])

    def test_dist_upgrade_el_sshd_accept_env(self):  # GitHub issue #266: the rpmnew switch dropped EL8's AcceptEnv
        el8 = (f"{EL8_SSHD}AcceptEnv LANG LC_CTYPE\nAcceptEnv XMODIFIERS\nPasswordAuthentication no\n"
               "Subsystem sftp /usr/libexec/openssh/sftp-server\n")
        r, ssh, d = self._el_sshd_switch(el8)
        self.assertEqual(r.returncode, 0, r.stderr)
        kept = [l for l in (ssh / "sshd_config.d/01-hm-el8-kept.conf").read_text().splitlines() if not l.startswith("#")]
        self.assertEqual([l for l in kept if l.startswith("acceptenv")],     # one line per value, the case kept
                         ["acceptenv LANG", "acceptenv LC_CTYPE", "acceptenv XMODIFIERS"])
        self.assertNotIn("subsystem", " ".join(kept))                     # EL9 defines sftp itself
        # after leapp: a drop-in read first changes a keyword outside the kept ones: reported as "other"
        r, ssh, d = self._el_sshd_switch(el8, {"00-cloud.conf": "Subsystem sftp internal-sftp\n"}, step="compare")
        self.assertEqual(r.stdout.splitlines(), [   # 50-redhat.conf's values: EL9 defaults; then the other keyword
            "default gssapiauthentication (none) → yes", "default usepam (none) → yes", "default x11forwarding no → yes",
            "other subsystem sftp /usr/libexec/openssh/sftp-server → sftp internal-sftp"])
        pb = (SCRIPTS.parent / "assets/repo-template/ansible/playbooks/dist-upgrade-el.yml").read_text()
        self.assertIn("'^other (.*)$', '\\1 — sshd_config set it; not carried over: check it'", pb)

    def test_dist_upgrade_el_sshd_switch_rollback(self):  # GitHub issue #266
        # a drop-in read before the kept one sets the value back: the EL8 file returns and sshd is not reloaded
        r, ssh, d = self._el_sshd_switch(f"{EL8_SSHD}PasswordAuthentication no\n",
                                         {"00-cloud.conf": "PasswordAuthentication yes\n"})
        self.assertEqual(r.returncode, 1)
        self.assertIn("passwordauthentication no", r.stderr)
        self.assertEqual((ssh / "sshd_config").read_text(), f"{EL8_SSHD}PasswordAuthentication no\n")
        self.assertFalse((ssh / "sshd_config.d/01-hm-el8-kept.conf").exists())
        self.assertTrue((ssh / "sshd_config.rpmnew").exists())
        self.assertFalse((d / "systemctl").exists())

    def test_target_playbooks_check_the_target_first(self):  # GitHub issue #281
        pbs = SCRIPTS.parent / "assets/repo-template/ansible/playbooks"
        check = (pbs / "tasks/target-check.yml").read_text()
        for t in ("groups['all'] | length > 0", "query('inventory_hostnames'", "hm_target_required"):
            self.assertIn(t, check)
        takes = []
        for pb in sorted(pbs.glob("*.yml")):
            text = pb.read_text()
            if not re.search(r"^  hosts: .*\btarget\b", text, re.M):
                continue
            takes.append(pb.name)
            first = re.search(r"^- .*\n.*", text, re.M).group(0)
            self.assertEqual(first, "- name: The target matches a host\n  import_playbook: tasks/target-check.yml",
                             pb.name)   # no comment after the path: the guard reads it as part of the path
            head = text[text.index(first):text.index("\n- name: ", text.index(first) + 1)]
            plays = re.findall(r"^  hosts: (.*)", text, re.M)
            # a playbook that does nothing without a target says so; one with Linux exclusions everywhere names them
            self.assertEqual("hm_target_required: true" in head, all("__no_target__" in h for h in plays
                             if "target" in h) and "zabbix" not in pb.name, pb.name)
            if all(":!windows:!appliances:!qnap" in h for h in plays):
                self.assertIn('hm_target_exclude: ":!windows:!appliances:!qnap"', head, pb.name)
        self.assertEqual(len(takes), 22)   # rudder-decommission.yml (GitHub issue #300)

    def _el_render(self, key, extra_vars, after=None):
        """Render one expression of dist-upgrade-el.yml (the block of `key:`, the first one after `after`) with
        ansible, extra_vars as -e; returns its value (JSON round trip)."""
        pb = (SCRIPTS.parent / "assets/repo-template/ansible/playbooks/dist-upgrade-el.yml").read_text()
        start = pb.index(after) if after else 0
        m = re.compile(rf"\n( +){re.escape(key)}: ").search(pb, start)
        indent = m.group(1)
        rest = pb[m.start() + 1:]
        end = re.search(rf"\n(?!{indent} )", rest[1:]).start() + 1          # the next line not indented deeper
        block = textwrap.indent(textwrap.dedent(rest[:end]), " " * 8)
        d = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, d)
        (d / "t.yml").write_text("- hosts: localhost\n  gather_facts: false\n  tasks:\n    - ansible.builtin.set_fact:\n"
                                 + block.replace(f"        {key}:", "        hm_out:", 1)
                                 + f'\n    - ansible.builtin.copy:\n        dest: {d}/out.json\n'
                                 + '        content: "{{ hm_out | to_json }}"\n')
        r = subprocess.run(["ansible-playbook", "-i", "localhost,", "-c", "local", str(d / "t.yml"),
                            "-e", json.dumps(extra_vars)],
                           capture_output=True, text=True, cwd=d, timeout=120, stdin=subprocess.DEVNULL)
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        return json.loads((d / "out.json").read_text())

    @unittest.skipUnless(shutil.which("ansible-playbook"), "needs ansible-playbook")
    def test_el_results_266(self):  # GitHub issue #266: the reports of 2026-12-07/08, as the user reads them
        # leapp's own denials are left out and counted apart; the others grouped
        res = "- name: Result\n"
        sel = {"hm_el_selinux": {"stdout_lines": ["permissive permissive permissive 2 23",
                                                  "denial 2 httpd system_u:system_r:httpd_t:s0 system_u:object_r:var_t:s0 file"]}}
        self.assertEqual(self._el_render("selinux", sel, res),
                         "permissive now, config permissive: enforcing before the upgrade (leapp sets permissive). "
                         "2 denials since boot (23 of leapp's own, from its last step on the first boot, left out), by "
                         "process, source and target context and class: httpd system_u:system_r:httpd_t:s0 "
                         "system_u:object_r:var_t:s0 file (2×). Fix them (or judge them harmless and setenforce 1 by "
                         "hand), then el_cleanup=true sets it back.")
        sel["hm_el_selinux_fixed"] = {"stdout_lines": ["restored permissive permissive 23"]}
        self.assertEqual(self._el_render("selinux", sel, res),
                         "enforcing again (leapp had set permissive; no SELinux denials since boot (23 of leapp's own, "
                         "from its last step on the first boot, left out))")
        self.assertEqual(self._el_render("selinux", {"hm_el_selinux": {"stdout_lines": []}}, res), "as before the upgrade")
        # failed units: without a record from before, "failed now", not "new"
        self.assertEqual(self._el_render("failed_units", {"hm_el_failed_compared": False,
                                                          "hm_new_failed_all": ["chronyd.service"]}, res),
                         "failed now (not compared: no record of the units before the upgrade): chronyd.service")
        self.assertEqual(self._el_render("failed_units", {"hm_el_failed_compared": True, "hm_failed_units_msg": ""}, res),
                         "none new")
        # credentials: the review says how to compare without printing them
        out = self._el_render("review_config", {"hm_review": {"stdout_lines": [
            "/etc/pgbackrest.conf.rpmnew (holds credentials)", "/etc/vimrc.rpmnew"]}}, res)
        self.assertEqual(out[-1], "(holds credentials): compare with -e el_config_diff=<file>,… (values redacted), never a "
                                  "plain diff")
        self.assertEqual(len(out), 3)
        # the dry run's downgrades and the vendor's EL9 release package against its EL8 repository files
        pre = "- name: Pre-flight report\n"
        self.assertEqual(self._el_render("downgrades", {"hm_el_downgrades": [
            ["downgrade", "fping", "5.2", "5.1", "zabbix-non-supported"]]}, pre), ["fping 5.2 → 5.1 (zabbix-non-supported)"])
        rel = [["relrepo", "zabbix-release", "zabbix-non-supported", "gone", "fping"],
               ["relrepo", "zabbix-release", "zabbix-third-party", "new", "-"], ["relrepo", "foo-release", "-", "none", "-"]]
        self.assertEqual(self._el_render("release_package_repositories", {"hm_el_relrepo": rel}, pre), [
            "zabbix-non-supported: not in zabbix-release el9; installed from it: fping",
            "zabbix-third-party: new in zabbix-release el9", "foo-release: no EL9 build found to compare with"])

    @unittest.skipUnless(shutil.which("ansible-playbook"), "needs ansible-playbook")
    def test_el_preflight_266(self):  # GitHub issue #266: signatures, vanished repositories, leapp's space
        base = {"hm_df": {"stdout_lines": []}, "hm_el_need": {}, "hm_pending": {"stdout": "0"}, "hm_dnf_check": {"stdout": ""},
                "hm_locks": {"stdout": "", "stdout_lines": []}, "hm_el_tools": {"stdout": ""}, "hm_sshd": {"rc": 0},
                "hm_el_method": "distro-sync", "hm_el_state": "el8", "hm_el_python39": [], "hm_el_stop": [],
                "hm_el_dry_ok": True, "hm_el_download": "download ok", "hm_el_conflicts": [], "hm_el_netscripts": "none",
                "hm_el_streams": [], "hm_el_choose": [], "hm_el_allow_stream": [], "hm_el_protected": [],
                "hm_el_foreign_left": [], "hm_el_hidden": [], "hm_el_allow": [], "hm_el_hidden_blocked": [],
                "hm_el_disable": [], "hm_el_gpgfail": [], "hm_el_relrepo": [], "hm_el_stream_choices": {},
                "hm_el_stream_dates": {}, "target_release": 9}
        after = "- name: Findings that stop the upgrade\n"
        self.assertEqual(self._el_render("hm_preflight", base, after), [])
        out = self._el_render("hm_preflight", {**base, "hm_el_gpgfail": [
            ["gpgfail", "fping", "zabbix-non-supported", "08efa7dd", "79ea5ed4"]]}, after)
        self.assertEqual(len(out), 1)
        self.assertIn('"GPG check FAILED": fping from zabbix-non-supported (signed with 08efa7dd, the repository lists '
                      '79ea5ed4)', out[0])
        rel = [["relrepo", "zabbix-release", "zabbix-non-supported", "gone", "fping"],
               ["relrepo", "zabbix-release", "zabbix-third-party", "new", "-"]]
        out = self._el_render("hm_preflight", {**base, "hm_el_relrepo": rel}, after)
        self.assertEqual(out, ["repositories the vendor's EL9 release package no longer has: zabbix-non-supported (not in "
                               "zabbix-release el9; installed from it: fping) — any dnf install from them fails on EL9: "
                               "-e el_disable_repos=zabbix-non-supported (what came from it stays at its EL8 build until "
                               "the repository with its EL9 build is set up, e.g. zabbix-third-party of the EL9 package)"])
        self.assertEqual(self._el_render("hm_preflight", {**base, "hm_el_relrepo": rel,
                                                          "hm_el_disable": ["zabbix-non-supported"]}, after), [])
        # a resumed (synced) host: none of the container's pre-upgrade findings
        self.assertEqual(self._el_render("hm_preflight", {**base, "hm_el_state": "synced", "hm_el_dry_ok": False,
                                                          "hm_el_gpgfail": [["gpgfail", "a", "b", "c", "d"]]}, after), [])
        # leapp: 1.5 × the installed packages, at least 6000 MB, on the file system of /var/lib/leapp
        need = {"hm_df": {"stdout_lines": ["/dev/sda1 10000 5000 4733 52% /"]}, "hm_el_space": [],
                "hm_el_method": "leapp", "hm_el_installed_mb": {"stdout": "2500"}}
        self.assertEqual(self._el_render("hm_el_need", need), {"/": [6000, "leapp: installed packages 2500 MB × 1.5, at least 6000"]})
        need["hm_el_installed_mb"] = {"stdout": "5000"}
        self.assertEqual(self._el_render("hm_el_need", need)["/"][0], 7500)
        need["hm_df"] = {"stdout_lines": ["/dev/sda1 10000 5000 4733 52% /", "/dev/sdb1 20000 5000 9000 30% /var"]}
        self.assertEqual(self._el_render("hm_el_need", need), {"/": [3000, "flat"],
                                                               "/var": [7500, "leapp: installed packages 5000 MB × 1.5, at least 6000"]})
        self.assertEqual(self._el_render("hm_el_need", {**need, "dist_upgrade_min_free_mb": 4000}),
                         {"/": [4000, "flat"], "/var": [4000, "flat"]})

    @unittest.skipUnless(shutil.which("ansible-playbook"), "needs ansible-playbook")
    def test_el_stream_choices(self):  # GitHub issue #266: every supported EL9 stream with its end of support
        pb = (SCRIPTS.parent / "assets/repo-template/ansible/playbooks/dist-upgrade-el.yml").read_text()
        expr = pb[pb.index("        hm_el_stream_choices: >-\n"):]
        expr = expr[:re.search(r"\n        \w", expr[1:]).start() + 2]
        d = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, d)
        data = json.loads((SCRIPTS.parent / "assets/support-dates.json").read_text())
        dates = data["el_streams"]
        (d / "t.yml").write_text(textwrap.dedent("""\
            - hosts: localhost
              gather_facts: false
              vars:
                target_release: 9
              tasks:
                - ansible.builtin.set_fact:
            """) + expr + f"""\
    - ansible.builtin.copy:
        dest: {d}/out.json
        content: "{{{{ hm_el_stream_choices | to_json }}}}"
""")
        T = "\t"
        streams = [["stream", "nodejs", "20", "retired", "-", "18,20,22,24,26", "22", "nodejs", "20.19.2", "-"],
                   ["stream", "php", "8.2", "keep", "8.2", "8.1,8.2,8.3", "8.2", "php", "8.2.13", "-"],
                   ["stream", "redis", "6", "default", "-", "7", "7", "redis", "6.2", "-"],
                   ["stream", "foo", "1", "reset", "-", "-", "-", "-", "-", "-"],
                   ["stream", "nginx", "1.24", "keep", "1.24", "1.22,1.24,1.26", "1.24", "nginx", "1.24.0", "-"],
                   ["stream", "postgresql", "12", "default", "-", "15,16", "15", "postgresql", "12.22", "-"]]
        r = subprocess.run(["ansible-playbook", "-i", "localhost,", "-c", "local", str(d / "t.yml"),
                            "-e", json.dumps({"hm_el_streams": streams, "hm_el_stream_dates": dates,
                                              "hm_el_stream_defaults": data["el_defaults"],
                                              "hm_el_retired": [k for k, v in dates["9"].items() if v < "2026-12-06"]})],
                           capture_output=True, text=True, cwd=d, timeout=120, stdin=subprocess.DEVNULL)
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        out = json.loads((d / "out.json").read_text())
        self.assertEqual(out["nodejs"], "nodejs:22 → 2027-04-30 (oldest compatible), nodejs:24 → 2028-04-30, "
                                        "nodejs:26 → 2029-04-30 (longest support)")
        # GitHub issue #286: the plain packages as one more choice (nodejs 16 ended in 2024: not offered)
        self.assertEqual(out["php"], "php:8.2 → 2029-05-31 (oldest compatible), php:8.3 → 2029-05-31, "
                                     "php:default (plain packages, php 8.0) → 2032-05-31 (longest support, a downgrade "
                                     "from 8.2)")
        self.assertEqual(out["nginx"], "nginx:1.24 → 2027-05-31 (oldest compatible), nginx:1.26 → 2028-05-31, "
                                       "nginx:default (plain packages, nginx 1.20) → 2032-05-31 (longest support, "
                                       "a downgrade from 1.24)")
        self.assertEqual(out["postgresql"], "postgresql:15 → 2028-11-30 (oldest compatible), postgresql:16 → 2029-05-31, "
                                            "postgresql:default (plain packages, postgresql 13) → 2032-05-31 (longest "
                                            "support)")                                      # 13 after 12: no downgrade
        self.assertNotIn("foo", out)

    @unittest.skipUnless(shutil.which("ansible-playbook"), "needs ansible-playbook")
    def test_target_check_with_limit(self):  # GitHub issue #283: -l skipped the check, the run did nothing, exit 0
        d = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, d)
        (d / "tasks").mkdir()
        shutil.copy(SCRIPTS.parent / "assets/repo-template/ansible/playbooks/tasks/target-check.yml", d / "tasks")
        (d / "hosts").write_text("[linux]\nh1 ansible_connection=local\nh2 ansible_connection=local\n"
                                 "[windows]\nw1 ansible_host=192.0.2.1\n")
        (d / "pb.yml").write_text(textwrap.dedent("""\
            - name: The target matches a host
              import_playbook: tasks/target-check.yml
              vars:
                hm_target_exclude: ":!windows:!appliances:!qnap"
                hm_target_required: true
            - name: Work
              hosts: "{{ target | default('__no_target__') | replace(',', ':') }}:!windows:!appliances:!qnap"
              gather_facts: false
              tasks:
                - ansible.builtin.debug:
                    msg: "worked on {{ inventory_hostname }}"
            """))

        def run(*args):
            r = subprocess.run(["ansible-playbook", "-i", "hosts", "pb.yml", *args], capture_output=True, text=True,
                               cwd=d, timeout=120, stdin=subprocess.DEVNULL, env={**os.environ, "ANSIBLE_NOCOLOR": "1"})
            return r.returncode, r.stdout + r.stderr

        for args, msg in ((["-l", "h1"], "needs -e target=<host or group>; -l only narrows a target."),
                          (["-l", "h1", "-e", "target=h2"], "-l h1 leaves none of the hosts -e target=h2 matches."),
                          (["-l", "w1", "-e", "target=linux"], "-l w1 leaves none of the hosts -e target=linux matches."),
                          ([], "This playbook needs -e target=<host or group>."),
                          (["-e", "target=w1"], "but this playbook leaves out windows, appliances, qnap.")):
            rc, out = run(*args)
            self.assertNotEqual(rc, 0, (args, out))
            self.assertIn(msg, out, args)
            self.assertNotIn("worked on", out, args)
        for args, hosts in ((["-l", "h1", "-e", "target=linux"], ["h1"]), (["-e", "target=h2"], ["h2"]),
                            (["-l", "h1,h2", "-e", "target=h2"], ["h2"])):
            rc, out = run(*args)
            self.assertEqual(rc, 0, (args, out))
            self.assertEqual(re.findall(r"worked on (\w+)", out), hosts, args)

    @unittest.skipUnless(shutil.which("ansible-playbook"), "needs ansible-playbook")
    def test_leapp_report_errors(self):  # GitHub issue #266: an actor error read as "no inhibitors"
        tasks = (SCRIPTS.parent / "assets/repo-template/ansible/playbooks/tasks/leapp-report.yml").read_text()
        d = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, d)
        (d / "tasks").mkdir()
        (d / "tasks/leapp-report.yml").write_text(tasks.replace("/var/log/leapp", str(d)))
        (d / "t.yml").write_text(textwrap.dedent(f"""\
            - hosts: localhost
              gather_facts: false
              tasks:
                - ansible.builtin.include_tasks: tasks/leapp-report.yml
                - ansible.builtin.copy:
                    dest: {d}/out.json
                    content: "{{{{ {{'errors': hm_leapp_errors, 'inhibitors': hm_leapp_inhibitors,
                                    'high': hm_leapp_high, 'report': hm_leapp_report}} | to_json }}}}"
            """))
        repomap = "The repository mapping file is invalid: The obtained repomap data has unsupported version of format. Get 1.2.1 required 2.0.0"

        def run(entries, txt, phase="", log=""):
            (d / "leapp-report.json").write_text(json.dumps({"entries": entries}))
            (d / "leapp-report.txt").write_text(txt)
            if log:
                (d / f"leapp-{phase}.log").write_text(log)
            r = subprocess.run(["ansible-playbook", "-i", "localhost,", "-c", "local", str(d / "t.yml")]
                               + (["-e", f"hm_leapp_log_phase={phase}"] if phase else []),
                               capture_output=True, text=True, cwd=d, timeout=120, stdin=subprocess.DEVNULL,
                               env={**os.environ, "ANSIBLE_NOCOLOR": "1"})
            self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
            return json.loads((d / "out.json").read_text())

        # leapp 0.21: the error entries have no flags and no groups; only the text report says "(error)"
        err = {"severity": "high", "flags": [], "title": repomap, "actor": "vendor_repositories_mapping", "tags": []}
        txt = "".join(f"Risk Factor: high (error)\nTitle: {repomap}\nSummary: x\nKey: k\n" + "-" * 40 + "\n" for _ in (1, 2))
        out = run([err, dict(err, actor="target_content_resolver")], txt)
        self.assertEqual(out, {"errors": [repomap], "inhibitors": [], "high": [], "report": True})
        # newer leapp: groups name it; an inhibitor and an ordinary high-risk entry stay what they are
        out = run([{"severity": "high", "groups": ["error"], "title": "Actor failed"},
                   {"severity": "high", "groups": ["inhibitor"], "title": "Missing required answers in the answer file"},
                   {"severity": "high", "flags": [], "title": "Packages not signed by Red Hat found on the system"}],
                  "Risk Factor: high (inhibitor)\nTitle: Missing required answers in the answer file\n" + "-" * 40 + "\n"
                  "Risk Factor: high\nTitle: Packages not signed by Red Hat found on the system\n")
        self.assertEqual(out["errors"], ["Actor failed"])
        self.assertEqual(out["inhibitors"], ["Missing required answers in the answer file"])
        self.assertEqual(out["high"], ["Packages not signed by Red Hat found on the system"])
        # right after a run: an interrupted workflow is an error even without one in the report
        out = run([], "", phase="preupgrade", log="INFO leapp.workflow: Workflow interrupted due to the FailPhase error policy\n")
        self.assertEqual(out["errors"], [f"leapp interrupted its preupgrade workflow (an actor failed): see "
                                         f"{d}/leapp-preupgrade.log"])          # /var/log/leapp in the template
        out = run([], "")                                                    # the last report only: no log read
        self.assertEqual(out["errors"], [])
        pb = (SCRIPTS.parent / "assets/repo-template/ansible/playbooks/dist-upgrade-el.yml").read_text()
        vm = pb[pb.index("- name: EL release upgrade of a VM (leapp/ELevate)"):]
        before = vm[vm.index("    - name: Before the upgrade itself"):vm.index("        - name: Snapshot\n")]
        self.assertIn("that: hm_leapp_errors | length == 0", before)          # leapp_upgrade=true refuses
        self.assertIn("hm_leapp_log_phase: \"{{ hm_leapp_phase }}\"", vm)
        self.assertIn("- hm_leapp_errors | length == 0", vm[vm.index("    - name: leapp upgrade succeeded"):])

    def _el_pg_check(self, version, reindex, two_dbs=True, refresh_fails=False, reindex_fails=False):
        """dist-upgrade-el.yml's PostgreSQL collation step with rpm, systemctl and runuser stubbed (GitHub #266).

        The psql stub reads the refresh statements as psql does: lines until a ';' make one statement, so a missing
        ';' joins them into one that fails; only applied statements clear the stale list."""
        pb = (SCRIPTS.parent / "assets/repo-template/ansible/playbooks/dist-upgrade-el.yml").read_text()
        task = pb[pb.index("    - name: PostgreSQL collation version after the glibc change\n"):]
        script = textwrap.dedent(task[task.index("|\n") + 2:task.index("      register: hm_el_pg")])
        script = script.replace("{{ el_pg_reindex | default(false) | bool }}", str(reindex))
        self.assertNotIn("{{", script)
        d = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, d)
        dbs = "postgres app" if two_dbs else "app"
        stmts = ", ".join(f"'ALTER DATABASE \"{db}\" REFRESH COLLATION VERSION{{end}}'" for db in dbs.split())
        psql = f"""#!/usr/bin/env python3
import sys
args = sys.argv[1:]
log = open("{d}/log", "a")
log.write(" ".join(args) + "\\n")
if "-c" not in args:                                   # statements from stdin, ';' ends each one
    if "ON_ERROR_STOP=1" not in args:
        sys.exit("stub: no ON_ERROR_STOP")
    buf, done = "", []
    for line in sys.stdin.read().splitlines():
        buf += line + " "
        if line.rstrip().endswith(";"):
            done.append(buf.strip()); buf = ""
    if buf.strip():
        done.append(buf.strip())
    for st in done:
        log.write("SQL " + st + "\\n")
        if st.count("ALTER DATABASE") != 1 or {refresh_fails}:
            print('ERROR:  syntax error at or near "ALTER"', file=sys.stderr); sys.exit(3)
        print("NOTICE:  changing version from 2.28 to 2.34", file=sys.stderr)
    open("{d}/refreshed", "w").close()
    sys.exit(0)
q = args[args.index("-c") + 1]
import os
if "server_version_num" in q:
    print({version})
elif "format(" in q:
    end = ";" if "VERSION;" in q else ""
    for s in [{stmts}]:
        print(s.format(end=end))
elif "datcollversion" in q and not os.path.exists("{d}/refreshed"):
    print("\\n".join("{dbs}".split()))
"""
        stubs = {"rpm": "echo postgresql-server-15.10-1.module+el9", "systemctl": "echo postgresql.service loaded active",
                 "runuser": 'shift 3; exec "$@"',
                 "reindexdb": f'echo "reindexdb $*" >> {d}/log; '
                              + ('echo "reindexdb: error: connection failed" >&2; exit 1' if reindex_fails else "exit 0")}
        for name, body in stubs.items():
            (d / name).write_text("#!/bin/sh\n" + body + "\n")
            (d / name).chmod(0o755)
        (d / "psql").write_text(psql)
        (d / "psql").chmod(0o755)
        r = subprocess.run(["bash", "-c", script], capture_output=True, text=True, stdin=subprocess.DEVNULL,
                           timeout=30, env={**os.environ, "PATH": f"{d}:{os.environ['PATH']}"})
        self.assertEqual(r.returncode, 0, r.stderr)
        return r.stdout.strip(), (d / "log").read_text() if (d / "log").exists() else ""

    def test_dist_upgrade_el_postgresql_collation(self):  # GitHub issue #266
        out, log = self._el_pg_check(150010, False)
        self.assertTrue(out.startswith("built with the old collation version: postgres app — reindexdb --all"), out)
        self.assertNotIn("reindexdb", log)                                   # only reads without the yes
        self.assertNotIn("SQL ", log)
        out, log = self._el_pg_check(150010, True)
        self.assertEqual(out, "reindexed every database; collation version refreshed: postgres app")
        self.assertIn("reindexdb --all -q", log)
        self.assertIn('SQL ALTER DATABASE "app" REFRESH COLLATION VERSION;', log)  # quoted by format('%I'), one each
        self.assertIn('SQL ALTER DATABASE "postgres" REFRESH COLLATION VERSION;', log)
        out, log = self._el_pg_check(150010, True, two_dbs=False)
        self.assertEqual(out, "reindexed every database; collation version refreshed: app")
        out, log = self._el_pg_check(150010, True, refresh_fails=True)      # never claims what didn't happen
        self.assertEqual(out, "reindexed every database, but the collation version is still the old one: postgres app"
                              ' — psql: ERROR:  syntax error at or near "ALTER"')
        out, log = self._el_pg_check(150010, True, reindex_fails=True)
        self.assertEqual(out, "reindexdb --all failed, nothing refreshed: reindexdb: error: connection failed")
        self.assertNotIn("SQL ", log)
        out, log = self._el_pg_check(130020, False)
        self.assertIn("does not record the collation version", out)
        self.assertNotIn("reindexdb", log)
        out, log = self._el_pg_check(130020, True)
        self.assertEqual(out, "reindexed every database")
        out, log = self._el_pg_check(130020, True, reindex_fails=True)
        self.assertTrue(out.startswith("reindexdb --all failed"), out)

    def test_dist_upgrade_el_mariadb_upgrade(self):  # GitHub issue #266: the new server's system tables
        pb = (SCRIPTS.parent / "assets/repo-template/ansible/playbooks/dist-upgrade-el.yml").read_text()
        task = pb[pb.index("    - name: MariaDB data upgraded to the new server"):]
        script = textwrap.dedent(task[task.index("|\n") + 2:task.index("      args:\n")])
        d = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, d)
        for name in ("rpm", "systemctl"):
            (d / name).write_text("#!/bin/sh\nexit 0\n")
        cases = {"This installation of MariaDB is already upgraded to 10.5.29-MariaDB.\nThere is no need to run "
                 "mariadb-upgrade again for 10.5.29-MariaDB.": (0, "already upgraded"),
                 "Phase 7/7: Running 'FLUSH PRIVILEGES'\nOK": (0, "upgraded: OK"),
                 "Got error: 1045: Access denied for user 'root'@'localhost'": (1, "mariadb-upgrade failed (run it")}
        for out, (rc, want) in cases.items():
            (d / "mariadb-upgrade").write_text(f"#!/bin/sh\ncat <<'EOF'\n{out}\nEOF\nexit {rc}\n")
            for b in d.iterdir():
                b.chmod(0o755)
            r = subprocess.run(["bash", "-c", script], capture_output=True, text=True, stdin=subprocess.DEVNULL,
                               timeout=30, env={**os.environ, "PATH": f"{d}:{os.environ['PATH']}"})
            self.assertEqual(r.returncode, 0)
            self.assertTrue(r.stdout.startswith(want), r.stdout)
        self.assertIn("changed_when: hm_el_mariadb.stdout is match('upgraded:')", task)
        self.assertIn("when: el_db_upgrade | default(true) | bool", task[:task.index("\n\n")])

    def test_routeros_restrict_playbook(self):  # GitHub issue #80
        pb = (SCRIPTS.parent / "assets/repo-template/ansible/playbooks/routeros-restrict-management.yml").read_text()
        order = [pb.index(t) for t in ("- name: Read the state\n", "- name: Safe to apply", "- name: Applying needs the user's yes",
                                       "- name: Limit the services", "- name: Read the state again", "- name: Everything planned")]
        self.assertEqual(order, sorted(order))
        self.assertIn("hm_me | length > 0 and hm_outside | length == 0", pb)           # never locks Ansible out
        self.assertIn("homelab_read_only | default(true)", pb)
        self.assertIn("find where !dynamic and name=", pb)                              # not the live connections
        self.assertEqual(pb.count("when: not ansible_check_mode") + pb.count("and not ansible_check_mode"), 5)
        self.assertIn("management_ranges: []", (SCRIPTS.parent / "assets/repo-template/homelab.yaml").read_text())
        self.assertIn("ansible/playbooks/routeros-restrict-management.yml", (SCRIPTS / "init_repo.py").read_text())

    def test_routeros_routerboot_playbook(self):  # GitHub issue #140
        pb = (SCRIPTS.parent / "assets/repo-template/ansible/playbooks/routeros-routerboot-upgrade.yml").read_text()
        order = [pb.index(t) for t in ("- name: Read the state\n", "- name: One device per run", "- name: Upgrade RouterBOOT\n",
                                       "- name: Applying needs the user's yes", "- name: Stage the firmware",
                                       "- name: The log says the firmware was upgraded", "- name: Reboot\n",
                                       "- name: Wait for the device to go down", "- name: Wait for SSH to come back",
                                       "- name: The new firmware is running")]
        self.assertEqual(order, sorted(order))
        self.assertIn("homelab_read_only | default(true)", pb)
        self.assertIn("serial: 1", pb)
        self.assertIn("routeros_routerboot_many | default(false)", pb)
        self.assertIn("routeros_routerboot_gateway | default(false)", pb)
        self.assertIn("route -n get default", pb)
        self.assertNotIn("check_mode: false", pb[pb.index("- name: Upgrade RouterBOOT\n"):])  # nothing runs under --check
        self.assertEqual(pb.count(":execute script="), 2)                    # no interactive prompt over network_cli
        self.assertIn("ansible/playbooks/routeros-routerboot-upgrade.yml", (SCRIPTS / "init_repo.py").read_text())

    def test_routeros_upgrade_playbook(self):  # GitHub issue #161
        pb = (SCRIPTS.parent / "assets/repo-template/ansible/playbooks/routeros-upgrade.yml").read_text()
        order = [pb.index(t) for t in ("- name: Read the state\n", "- name: One device per run", "- name: Upgrade RouterOS\n",
                                       "- name: Applying needs the user's yes", "- name: Check for updates on the device",
                                       "- name: Download the packages", "- name: The download is complete",
                                       "- name: Reboot (installs", "- name: Wait for the device to go down",
                                       "- name: Wait for SSH to come back", "- name: The new RouterOS is running")]
        self.assertEqual(order, sorted(order))
        plan = pb[pb.index("- name: Read RouterOS update state\n"):pb.index("- name: Upgrade RouterOS\n")]
        self.assertNotIn("check-for-updates", plan)                          # the plan asks no update server
        self.assertIn("check-for-updates once", pb[pb.index("- name: Upgrade RouterOS\n"):])
        self.assertIn("homelab_read_only | default(true)", pb)
        self.assertIn("serial: 1", pb)
        self.assertIn("routeros_upgrade_many | default(false)", pb)
        self.assertIn("routeros_upgrade_gateway | default(false)", pb)
        self.assertNotIn("check_mode: false", pb[pb.index("- name: Upgrade RouterOS\n"):])  # nothing runs under --check
        self.assertEqual(pb.count(":execute script="), 2)                    # background jobs, no prompt over network_cli
        self.assertNotIn("stdout[0] | trim", pb)                             # value lines only (GitHub #160)
        self.assertIn("ansible/playbooks/routeros-upgrade.yml", (SCRIPTS / "init_repo.py").read_text())

    def test_autoremove_keeps_ansibles_python(self):  # GitHub issue #229
        pbs = SCRIPTS.parent / "assets/repo-template/ansible/playbooks"
        task = (pbs / "tasks/python-package.yml").read_text()
        self.assertIn('- "{{ ansible_facts.python.executable }}"', task)        # an argument, not script text
        self.assertNotIn("{{", task[task.index("- |"):task.index("      - sh\n      - \"{{")])
        for name in ("check-updates.yml", "patch-linux.yml"):
            pb = (pbs / name).read_text()
            self.assertIn("ansible.builtin.include_tasks: tasks/python-package.yml", pb, name)
            self.assertIn("{%- for pat in hm_protect_patterns", pb, name)
            self.assertNotIn("for pat in autoremove_protect", pb, name)
            self.assertLess(pb.index("tasks/python-package.yml"), pb.index("for pat in hm_protect_patterns"), name)
        for name in ("dist-upgrade-debian.yml", "dist-upgrade-ubuntu.yml", "dist-upgrade-el.yml"):  # an upgrade replaces it
            self.assertNotIn("python-package.yml", (pbs / name).read_text())

    @unittest.skipUnless(shutil.which("ansible-playbook"), "needs ansible-playbook")
    def test_autoremove_allow(self):  # GitHub issue #266: unused leftovers matching autoremove_protect by name
        pbs = SCRIPTS.parent / "assets/repo-template/ansible/playbooks"
        pb = (pbs / "patch-linux.yml").read_text()
        protected = pb[pb.index("        hm_protected: >-\n"):pb.index("      when: autoremove | bool\n\n    - name: Autoremove skipped")]
        why = pb[pb.index("        hm_skip_why: >-\n"):pb.index("        hm_removable: >-\n")]
        cu = (pbs / "check-updates.yml").read_text()     # the same rule in the read-only report
        self.assertIn(textwrap.indent(textwrap.dedent(protected), " " * 12), cu)
        d = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, d)
        (d / "t.yml").write_text(textwrap.dedent("""\
            - hosts: localhost
              gather_facts: false
              vars:
                hm_protect_patterns: [krb5-*, dbus*, systemd*, sssd*, python3.12]
                hm_python_package: python3.12
                hm_removable: [krb5-devel, libkrb5-dev, dbus-glib, systemd-boot-unsigned, sssd-common, python3.12, libfoo]
              tasks:
                - debug:
                    msg: "[{{ hm_skip_why | default('', true) }}]"
                  vars:
            """) + textwrap.indent(why + protected, "  "))
        def run(*extra):
            r = subprocess.run(["ansible-playbook", "-i", "localhost,", "-c", "local", str(d / "t.yml"), *extra],
                               capture_output=True, text=True, timeout=120)
            self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
            return re.search(r'"msg": "\[(.*)\]"', r.stdout).group(1)
        self.assertEqual(run(), "would remove protected packages dbus-glib, systemd-boot-unsigned, sssd-common, python3.12;"
                                " once checked: -e autoremove_allow=dbus-glib,systemd-boot-unsigned,sssd-common")
        self.assertEqual(run("-e", "autoremove_allow=dbus-glib,systemd-boot-unsigned,sssd-common,python3.12"),
                         "would remove protected packages python3.12")      # never Ansible's own Python
        self.assertEqual(run("-e", '{"autoremove_allow": ["dbus-glib", "systemd-boot-unsigned", "sssd-common"],'
                                   ' "hm_python_package": "none"}'), "would remove protected packages python3.12;"
                         " once checked: -e autoremove_allow=python3.12")

    def _dnf_autoremove(self, autoremove_out, unneeded, rc=1):
        """tasks/dnf-autoremove.yml's script with a stubbed dnf (GitHub issue #282)."""
        t = (SCRIPTS.parent / "assets/repo-template/ansible/playbooks/tasks/dnf-autoremove.yml").read_text()
        script = textwrap.dedent(t[t.index("|\n") + 2:t.index("  args:\n")])
        d = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, d)
        (d / "out").write_text(autoremove_out)
        (d / "dnf").write_text(f"""#!/bin/sh
case "$*" in *repoquery*) printf '{"".join(n + chr(92) + "n" + chr(92) + "n" for n in unneeded)}' ;;
  *autoremove*) cat {d}/out; exit {rc} ;; esac
""")
        (d / "dnf").chmod(0o755)
        r = subprocess.run(["bash", "-c", script], capture_output=True, text=True, stdin=subprocess.DEVNULL, timeout=30,
                           env={**os.environ, "PATH": f"{d}:{os.environ['PATH']}"})
        self.assertEqual(r.returncode, 0, r.stderr)
        lines = r.stdout.splitlines()
        return ([l[7:] for l in lines if l.startswith("remove ")], [l[5:] for l in lines if l.startswith("kept ")])

    def test_dnf_autoremove_counts_what_dnf_removes(self):  # GitHub issue #282: protected packages were counted
        unneeded = ["brotli", "gettext", "gettext-libs", "grub2-common", "grub2-tools-minimal",
                    "python3-jwt+crypto", "systemd-boot-unsigned-very-long-package-name"]
        dnf4 = """Last metadata expiration check: 3:45:27 ago on Sun Dec  6 16:35:20 2026.
Unneeded protected package: grub2-tools-minimal-1:2.06-134.el9.rocky.0.2.x86_64 (and its dependencies) cannot be removed, either mark it as user-installed or change protected_packages configuration option.
Dependencies resolved.
================================================================================
 Package                 Arch     Version                    Repository    Size
================================================================================
Removing:
 brotli                  x86_64   1.0.9-10.el9_8.1           @appstream   753 k
 python3-jwt+crypto      noarch   2.4.0-1.el9                @epel        5.4 k
 systemd-boot-unsigned-very-long-package-name
                         x86_64   252-79.el9_9.1.rocky.0.1   @appstream   520 k

Transaction Summary
================================================================================
Remove  3 Packages

Freed space: 1.3 M
Operation aborted.
"""
        removing, kept = self._dnf_autoremove(dnf4, unneeded)
        self.assertEqual(removing, ["brotli", "python3-jwt+crypto", "systemd-boot-unsigned-very-long-package-name"])
        self.assertEqual(kept, ["gettext", "gettext-libs", "grub2-common", "grub2-tools-minimal"])
        dnf5 = """Package                  Arch    Version             Repository      Size
Removing unused dependencies:
 brotli                  x86_64  1.1.0-5.fc41        fedora     31.6 KiB

Transaction Summary:
 Removing:           1 package

Operation aborted by the user.
"""
        removing, kept = self._dnf_autoremove(dnf5, ["brotli"])
        self.assertEqual((removing, kept), (["brotli"], []))
        removing, kept = self._dnf_autoremove("Dependencies resolved.\nNothing to do.\nComplete!\n",
                                              ["grub2-tools-minimal"], rc=0)
        self.assertEqual((removing, kept), ([], ["grub2-tools-minimal"]))
        # dnf failed (a locked database, a broken repository): what repoquery lists, as before
        removing, kept = self._dnf_autoremove("Error: Failed to download metadata for repo 'x'\n", ["brotli", "xz"])
        self.assertEqual((removing, kept), (["brotli", "xz"], []))
        pbs = SCRIPTS.parent / "assets/repo-template/ansible/playbooks"
        for pb in ("check-updates.yml", "patch-linux.yml"):
            text = (pbs / pb).read_text()
            self.assertIn("ansible.builtin.include_tasks: tasks/dnf-autoremove.yml", text, pb)
            self.assertNotIn("repoquery --unneeded", text, pb)
        self.assertIn("autoremove_kept:", (pbs / "check-updates.yml").read_text())

    def test_check_updates_target_scopes_every_play(self):  # GitHub issue #92
        pb = (SCRIPTS.parent / "assets/repo-template/ansible/playbooks/check-updates.yml").read_text()
        hosts = dict(re.findall(r'^- name: (.+)\n  hosts: "(.+)"$', pb, re.M))
        self.assertEqual(hosts["Pending updates on Linux"],
                         "{{ (target | replace(',', ':')) if target is defined else 'linux' }}:!windows:!appliances:!qnap")
        self.assertEqual(hosts["Pending updates on Windows (search only, installs nothing)"],
                         "{{ windows_target | default((target | replace(',', ':') ~ ':&windows') if target is defined "
                         "else 'windows') }}")
        self.assertIn("target | replace(',', ':') ~ ':&qnap'", hosts["Firmware and app versions on QNAP NAS (reads files only)"])
        self.assertTrue(hosts["Write discovery/updates.json"].startswith(
            "{{ (target | replace(',', ':')) if target is defined else 'linux:windows:qnap' }}"))

    def test_linux_playbooks_never_run_on_appliances_or_this_mac(self):  # GitHub issue #166
        pbs = SCRIPTS.parent / "assets/repo-template/ansible/playbooks"
        pb = (pbs / "docker-containers.yml").read_text()
        self.assertEqual(re.search(r'^- name: Containers on Linux hosts\n  hosts: "(.+)"$', pb, re.M).group(1),
                         "{{ (target | replace(',', ':')) if target is defined else 'linux' }}:!windows:!appliances:!qnap")
        guard = pb.split("- name: Not a Linux host over SSH")[1].split("\n    - name:")[0]
        for s in ("'local'", "'network_cli' in ansible_connection", "'localhost'", "container_error:"):
            self.assertIn(s, guard)
        rt = pb.split("- name: Container runtimes and Kubernetes")[1].split("\n    - name:")[0]
        self.assertIn("when: container_error is not defined", rt)            # nothing runs for such a host
        self.assertIn('[ "$os" = Linux ] || {', rt)
        self.assertLess(pb.index("- name: Not a Linux host over SSH"), pb.index("- name: Container runtimes"))
        self.assertIn("if name in groups['all'] and name not in skip", pb)     # old entries of appliances dropped
        self.assertIn("skip: \"{{ groups['windows'] | default([]) + groups['appliances'] | default([]) + "
                      "groups['qnap'] | default([]) }}\"", pb)
        for f in ("patch-linux.yml", "dist-upgrade-debian.yml", "dist-upgrade-ubuntu.yml", "dist-upgrade-el.yml"):
            text = (pbs / f).read_text()
            hosts = [h for h in re.findall(r'^  hosts: "?([^"\n]+)"?$', text, re.M) if "target" in h]
            self.assertTrue(hosts, f)
            for h in hosts:
                self.assertEqual(h, "{{ target | default('__no_target__') | replace(',', ':') }}"
                                    ":!windows:!appliances:!qnap", f)
        # the BMC group runs on this Mac: that is why the exclusion matters
        self.assertIn("ansible_connection: local",
                      (SCRIPTS.parent / "assets/repo-template/ansible/inventory/managed/group_vars/bmc.yml").read_text())

    def test_check_updates_comma_target_never_splits_a_pattern(self):  # GitHub issue #129
        # Ansible splits a pattern on commas first, so `a,b:&windows` intersects only b: wherever a target is
        # joined to more pattern terms, its commas must have become colons
        pb = (SCRIPTS.parent / "assets/repo-template/ansible/playbooks/check-updates.yml").read_text()
        hosts = re.findall(r'^  hosts: "(.+)"$', pb, re.M)
        self.assertEqual(len(hosts), 4)
        for h in hosts:
            for var in re.findall(r"\b(target|windows_target|qnap_target)\b(?! is defined)(?! \| default)", h):
                self.assertRegex(h, rf"\b{var} \| replace\(',', ':'\)")
            self.assertNotRegex(h, r"\btarget \| default\(")

    def test_set_fact_blocks_that_render_nothing_stay_strings(self):  # GitHub issue #136
        # Ansible turns a set_fact value whose Jinja block renders nothing into None, and `None | length` fails
        # the host: a block that may be empty goes in task vars, the fact is `default('', true)` of it
        for pb in sorted((SCRIPTS.parent / "assets/repo-template/ansible/playbooks").glob("*.yml")):
            text = pb.read_text()
            for task in re.split(r"\n    - name: ", text):
                if "ansible.builtin.set_fact:" not in task:
                    continue
                facts = task.split("ansible.builtin.set_fact:")[1].split("\n      vars:")[0]
                self.assertNotRegex(facts, r"\n        \w+: >-\n *\{%-? if", f"{pb.name}: {task.splitlines()[0]}")
        pb = (SCRIPTS.parent / "assets/repo-template/ansible/playbooks/patch-linux.yml").read_text()
        self.assertIn("hm_autoremove_skip: \"{{ hm_skip_why | default('', true) }}\"", pb)
        self.assertNotIn("hm_autoremove_skip | default('') |", pb)

    @unittest.skipUnless(shutil.which("ansible-playbook") and shutil.which("yq"), "needs ansible-playbook and yq")
    def test_patch_linux_compose_containers(self):  # GitHub issue #342
        pb = SCRIPTS.parent / "assets/repo-template/ansible/playbooks/patch-linux.yml"
        text = pb.read_text()
        up = text[text.index("    - name: Start their Compose projects again"):]
        self.assertNotIn("check_mode", up[:up.index("\n\n")])           # skipped in --check
        d = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, d)
        (d / "bin").mkdir()
        (d / "app").mkdir()
        tasks = subprocess.run(["yq", 'explode(.) | .[2].post_tasks | map(select(.name | test("ontainer|ompose|^Result$")))',
                                str(pb)], capture_output=True, text=True, check=True).stdout
        (d / "tasks.yml").write_text(tasks)
        # a fake Docker: `ps` lists the state file, `inspect` gives compose labels, `compose up` starts web and db
        (d / "bin/docker").write_text(textwrap.dedent("""\
            #!/bin/bash
            case "$1" in
              ps) cat "$FAKE/state" ;;
              inspect)
                if [[ "$3" == *compose* ]]; then
                  case "$4" in
                    web|db) echo "shop|$FAKE/app|$FAKE/app/compose.yaml" ;;
                    old) echo "old|$FAKE/gone|$FAKE/gone/compose.yaml" ;;
                    *) echo "<no value>|<no value>|<no value>" ;;
                  esac
                else echo "exited (0) "; fi ;;
              compose)
                [ "$2" = version ] && exit 0
                echo "docker $*" >> "$FAKE/compose.log"
                printf 'web\\ndb\\n' >> "$FAKE/state" ;;
            esac
            """))
        (d / "bin/systemctl").write_text("#!/bin/sh\nexit 0\n")
        for f in ("docker", "systemctl"):
            (d / "bin" / f).chmod(0o755)
        (d / "run.yml").write_text(textwrap.dedent("""\
            - hosts: localhost
              gather_facts: false
              vars:
                containers_before: {stdout_lines: [docker web, docker db, docker solo, docker old]}
                container_retries: 0
                needs_reboot: false
                restart_pending: []
                snapshot: false
                snap: {}
              tasks:
                - ansible.builtin.include_tasks: tasks.yml
            """))
        env = dict(os.environ, FAKE=str(d), PATH=f"{d / 'bin'}:{os.environ['PATH']}", ANSIBLE_NOCOLOR="1",
                   ANSIBLE_LOCALHOST_WARNING="false", ANSIBLE_INVENTORY_UNPARSED_WARNING="false")

        def run(*extra):
            (d / "state").write_text("")
            (d / "compose.log").unlink(missing_ok=True)
            out = subprocess.run(["ansible-playbook", "run.yml", *extra], cwd=d, env=env, capture_output=True,
                                 text=True, timeout=300)
            return out.stdout + out.stderr, (d / "compose.log").read_text() if (d / "compose.log").exists() else ""

        out, log = run()                                                 # default: nothing started, the fix named
        self.assertEqual(log, "")
        self.assertIn(f"docker web: exited (0), Compose project shop in {d}/app", out)
        self.assertIn(f"cd {d}/app && docker compose -p shop up -d", out)
        self.assertIn("set `restart: unless-stopped` in the compose file; or rerun with -e patch_compose_up=true", out)
        self.assertIn("docker solo: exited (0)", out)
        self.assertIn("A container without a restart policy doesn't come back after a reboot", out)
        out, log = run("-e", "patch_compose_up=true")
        self.assertEqual(log, f"docker compose --project-directory {d}/app -f {d}/app/compose.yaml -p shop up -d --no-build\n")
        self.assertNotIn("docker web:", out)                             # started again
        self.assertIn(f"docker compose up failed: old in {d}/gone (its directory {d}/gone no longer exists)", out)
        self.assertNotIn("-e patch_compose_up=true", out)
        out, log = run("-e", "patch_compose_up=true", "-e", '{"containers_before": {"stdout_lines": ["docker web"]}}')
        self.assertIn("compose projects started: shop", out)

    def test_patch_linux_reboot_reasons_stale_services_and_slow_hosts(self):  # GitHub issues #198, #199
        pb = (SCRIPTS.parent / "assets/repo-template/ansible/playbooks/patch-linux.yml").read_text()
        self.assertLess(pb.index("- name: Restart services still running replaced code"),
                        pb.index("- name: Reboot (reboot=always, or if_required and needed)"))
        self.assertLess(pb.index("- name: Pre-reboot command"), pb.index("- name: Reboot (reboot=always"))
        self.assertIn("when: hm_reboot_why | length > 0\n", pb)
        self.assertIn("else reboot_timeout | default(900) }}", pb)
        self.assertIn("'rebooted (' ~ hm_reboot_why | join('; ')", pb.split("- name: Result")[1])
        if not shutil.which("ansible-playbook"):
            return
        play = [p for p in json.loads(subprocess.run(["yq", "-o=json", ".", "-"], input=pb, capture_output=True,
                                                     text=True, check=True).stdout) if "import_playbook" not in p][1]
        decide = next(t for t in play["tasks"] if t.get("name", "").startswith("Services left to restart, and"))
        d = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, d)
        (d / "ansible/playbooks").mkdir(parents=True)
        keep = ("allow_reboot", "reboot", "restart_services", "reboot_on_stale_services", "restart_exclude")
        (d / "ansible/playbooks/t.yml").write_text(json.dumps([{
            "hosts": "localhost", "connection": "local", "gather_facts": False,
            "vars": {k: play["vars"][k] for k in keep},
            "tasks": [{"ansible.builtin.set_fact": {
                          "needs_reboot": "{{ kernel | bool }}",
                          "reboot_reasons": "{{ ['kernel 2 installed, 1 running'] if kernel | bool else [] }}",
                          "restart_pending": ["sshd.service", "dbus.service"]}},
                      decide,
                      {"ansible.builtin.copy": {"dest": str(d / "out"),
                                                "content": "{{ hm_reboot_why | join('; ') }}|{{ restart_pending | join(',') }}"}}]}]))
        stale = "stale services: dbus.service"
        for conf, extra, kernel, want in (
                ("", [], False, "|sshd.service,dbus.service"),                                      # reboot=never
                ("", ["-e", "reboot=if_required"], True, "kernel 2 installed, 1 running|sshd.service,dbus.service"),
                ("", ["-e", "reboot=if_required"], False, "|sshd.service,dbus.service"),
                ("", ["-e", "reboot=if_required", "-e", "restart_services=true"], False, "|dbus.service"),
                ("", ["-e", "reboot=if_required", "-e", "restart_services=true", "-e", "reboot_on_stale_services=true"],
                 False, stale + "|dbus.service"),
                ("ansible: {reboot_on_stale_services: true}\n", ["-e", "reboot=if_required", "-e", "restart_services=true"],
                 False, stale + "|dbus.service"),
                ("ansible: {reboot_on_stale_services: true}\n", ["-e", "reboot=if_required"], False,
                 "stale services: sshd.service, dbus.service|sshd.service,dbus.service"),
                ("ansible: {reboot_on_stale_services: true}\n", [], False, "|sshd.service,dbus.service"),  # never
                ("", ["-e", "reboot=always"], False, "reboot=always|sshd.service,dbus.service")):
            (d / "homelab.yaml").write_text(conf)
            r = subprocess.run(["ansible-playbook", "ansible/playbooks/t.yml", "-e", f"kernel={kernel}", *extra],
                               cwd=d, capture_output=True, text=True, timeout=300)
            self.assertEqual(r.returncode, 0, r.stdout[-1500:])
            self.assertEqual((d / "out").read_text(), want, (conf, extra, kernel))

    def test_patch_linux_names_sssd_socket_conflict(self):  # GitHub issue #142
        playbooks = SCRIPTS.parent / "assets/repo-template/ansible/playbooks"
        linux = (playbooks / "patch-linux.yml").read_text()
        self.assertEqual(linux.count("include_tasks: tasks/failed-units.yml"), 2)   # before and after (#162)
        self.assertLess(linux.index("failed_units_phase: before"), linux.index("failed_units_phase: after"))
        pb = (playbooks / "tasks/failed-units.yml").read_text()
        task = pb.split("- name: New failed SSSD units with the socket-activation conflict")[1].split("- name:")[0]
        self.assertIn("grep -q socket-activated", task)            # both SSSD 2.8 and 2.10 wordings say it
        self.assertIn("failed_when: false", task)
        pattern = re.search(r"select\('match', '([^']+)'\)", task).group(1)
        units = ["sssd-nss.socket", "sssd-pam-priv.socket", "sssd-pac.service", "sssd.service", "sssd-kcm.socket.d",
                 "chrony.service"]
        self.assertEqual([u for u in units if re.match(pattern, u)],
                         ["sssd-nss.socket", "sssd-pam-priv.socket", "sssd-pac.service"])
        check = pb.split("- name: What to tell the user")[1].split("\n    - name:")[0]
        self.assertIn("Known SSSD socket conflict, not caused by the update", check)
        self.assertIn("selectattr('rc', 'eq', 0)", check)
        self.assertIn('"SSSD socket conflict"', check)
        self.assertLess(pb.index("New failed SSSD units"), pb.index("- name: What to tell the user"))
        self.assertLess(pb.index("- name: What to tell the user"), pb.index("- name: No new failed units"))
        self.assertIn("fail_msg: \"{{ hm_failed_units_msg }}\"", pb.split("- name: No new failed units")[1])
        self.assertIn("### SSSD socket conflict", (SCRIPTS.parent / "references/patching.md").read_text())

    def test_check_updates_covers_qnap_read_only(self):  # GitHub issue #81
        pb = (SCRIPTS.parent / "assets/repo-template/ansible/playbooks/check-updates.yml").read_text()
        play = pb.split("- name: Firmware and app versions on QNAP NAS")[1].split("\n- name:")[0]
        self.assertIn("qnap_target | default((target | replace(',', ':') ~ ':&qnap') if target is defined else 'qnap')", play)
        self.assertIn("(':' ~ qnap_target | replace(',', ':')) if qnap_target is defined",
                      pb.split("- name: Write discovery/updates.json")[1])
        self.assertNotIn("become", play)                                         # raw only, as the NAS user
        modules = set(re.findall(r"^\s+(ansible\.builtin\.\w+):", play, re.M))
        self.assertEqual(modules, {"ansible.builtin.raw", "ansible.builtin.set_fact"})
        self.assertNotRegex(play, r"curl|wget|qpkg_cli|live_update|update\.qnap")  # asks no server, changes nothing
        self.assertIn("version_type='loose'", play)                              # newer only, not just different

    def test_bmc_playbook_reads_one_category_per_call(self):  # GitHub issue #74
        pb = (SCRIPTS.parent / "assets/repo-template/ansible/playbooks/bmc-info.yml").read_text()
        self.assertIn('category: "{{ item.category }}"', pb)
        self.assertIn("ignore_errors: true", pb)
        for c in ("Systems", "Chassis", "Manager", "Update"):
            self.assertIn(f"{{category: {c}, command:", pb)
        self.assertIn("/Thermal", pb.replace("'Thermal'", "/Thermal"))
        self.assertIn("PowerMetrics.AverageConsumedWatts", pb)
        gv = (SCRIPTS.parent / "assets/repo-template/ansible/inventory/managed/group_vars/bmc.yml").read_text()
        self.assertIn("bmc_secret_env ~ '_USER'", gv)


    def test_discovery_readme_lists_every_file_written_there(self):
        """Every discovery/ file a script or scaffolded playbook names matches an entry of discovery/README.md."""
        assets = SCRIPTS.parent / "assets"
        readme = (assets / "repo-template/discovery/README.md").read_text()

        def pattern(p):  # `network[-<site>].json`: [..] optional, <..> any name
            out = ""
            for tok in re.findall(r"<[^>]+>|\[|\]|[^<\[\]]+", p):
                out += "[^/]+" if tok.startswith("<") else "(?:" if tok == "[" else ")?" if tok == "]" else re.escape(tok)
            return re.compile(out + r"\Z")

        entries = [pattern(e) for e in re.findall(r"^- `([^`]+\.(?:json|md))`", readme, re.M)]
        self.assertGreater(len(entries), 5)
        files = [*SCRIPTS.glob("*.py"), *(assets / "repo-template/ansible/playbooks").rglob("*.yml")]
        seen = set()
        for f in files:
            for m in re.finditer(r'discovery(?:/|"\s*/\s*\(?f?")([\w\-\[\]<>{}.*]+?\.(?:json|md))', f.read_text()):
                name = re.sub(r"<[^>]+>|\{[^}]+\}|\b[A-Z]{2,}\b", "x", m.group(1)).replace("-*", "-x").replace("*", "")
                name = name.replace("[", "").replace("]", "")
                seen.add(name)
                self.assertTrue(any(e.match(name) for e in entries), f"{f.name}: discovery/{m.group(1)}")
        self.assertIn("bmc.json", seen)
        self.assertFalse([e for e in re.findall(r"^- `([^`]+)`", readme, re.M) if "site" in e])  # #75


    def test_old_discovery_readme_is_replaced_or_offered(self):
        d = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, d)
        run("init_repo.py", str(d), "--components", "discovery", cwd=d)
        ids = lambda: [n["id"] for n in json.loads(run("upgrade_notes.py", "--json", "--all", cwd=d).stdout)]
        self.assertNotIn("discovery-readme-complete", ids())
        old = subprocess.run(["git", "show", "v0.27.0:skills/homelab-manager/assets/repo-template/discovery/README.md"],
                             cwd=ROOT, capture_output=True, text=True)
        if old.returncode:
            self.skipTest("release tags not available")
        readme = d / "discovery/README.md"
        readme.write_text(old.stdout)       # unedited old template: --sync-managed replaces it
        run("init_repo.py", str(d), "--sync-managed", cwd=d)
        self.assertIn("nothing needs adding to it", readme.read_text())
        readme.write_text(old.stdout + "- `guest-map.md` — added by hand\n")   # edited: offered instead
        run("init_repo.py", str(d), "--sync-managed", cwd=d)
        self.assertIn("added by hand", readme.read_text())
        self.assertIn("discovery-readme-complete", ids())


FAKE_NMAP = r'''#!/usr/bin/env python3
import json, os, sys
args = sys.argv[1:]
with open(os.environ["FAKE_NMAP_LOG"], "a") as f:
    f.write(json.dumps(args) + "\n")
out = args[args.index("-oX") + 1]
rows = "".join(f'<host><status state="up" reason="syn-ack"/><address addr="{ip}" addrtype="ipv4"/></host>'
               for ip in ("10.0.0.5", "10.0.0.9"))
open(out, "w").write(f"<nmaprun>{rows}</nmaprun>")
'''

# runs nmap_scan.main() with the probes nmap_scan sends itself faked, so tests send no packets (GitHub issue #128):
# FAKE_ICMP = addresses that answer the ICMP sweep, FAKE_ARP = `arp -an` output, FAKE_ROUTE = "en0" or "en0,gw"
NMAP_SCAN_RUNNER = r'''
import json, os, sys
sys.path.insert(0, os.environ["HM_SCRIPTS"])
import nmap_scan
answers = set(filter(None, os.environ.get("FAKE_ICMP", "").split(",")))
def fake_icmp(addrs, unsent=None, **kw):
    if os.environ.get("FAKE_ICMP") == "none":   # no unprivileged ICMP socket
        return None
    if os.environ.get("FAKE_ICMP") == "blocked":   # macOS Local Network privacy (GitHub issue #253)
        unsent.update(dict.fromkeys(addrs, "No route to host"))
        return set()
    if os.environ.get("FAKE_BLOCKED"):   # only this network is blocked (GitHub issue #364)
        net = nmap_scan.ipaddress.ip_network(os.environ["FAKE_BLOCKED"])
        unsent.update({a: "No route to host" for a in addrs if nmap_scan.ipaddress.ip_address(a) in net})
    with open(os.environ["FAKE_NMAP_LOG"] + ".icmp", "a") as f:
        f.write(json.dumps(addrs) + "\n")
    return {a for a in addrs if a in answers}
nmap_scan.icmp_sweep = fake_icmp
nmap_scan.arp_table = lambda: nmap_scan.parse_arp(os.environ.get("FAKE_ARP", ""))
if "FAKE_ROUTE" in os.environ:
    iface, _, gw = os.environ["FAKE_ROUTE"].partition(",")
    nmap_scan.route_get = lambda ip: (iface or None, gw == "gw")
nmap_scan.reverse_names = lambda ips, **kw: {}
nmap_scan.hmlib.local_network_app = lambda *a, **kw: json.loads(os.environ.get("FAKE_LN_APP") or "null")
nmap_scan.own_interfaces = lambda: nmap_scan.parse_ifconfig(os.environ.get("FAKE_IFCONFIG", ""))
sys.executable = os.environ.get("FAKE_PYTHON") or sys.executable
sys.argv = ["nmap_scan.py", *sys.argv[1:]]
sys.exit(nmap_scan.main())
'''


class WindowsUpdatesTests(unittest.TestCase):  # GitHub issues #329, #330, #331, #335
    PBS = SCRIPTS.parent / "assets/repo-template/ansible/playbooks"

    def test_reboot_probe_is_read_only_and_shared(self):  # #335
        probe, parse = json.loads(subprocess.run(["yq", "-o=json", ".", str(self.PBS / "tasks/win-reboot-pending.yml")],
                                                 capture_output=True, text=True, check=True).stdout)
        self.assertEqual((probe["check_mode"], probe["changed_when"], probe["failed_when"]), (False, False, False))
        script = probe["ansible.windows.win_shell"]
        for key in (r"Component Based Servicing\RebootPending", r"WindowsUpdate\Auto Update\RebootRequired",
                    "PendingFileRenameOperations", r"ServicingStorage\ServerComponentCache", "RestartRequired",
                    "LastModified_UTC", "LastBootUpTime"):
            self.assertIn(key, script)
        self.assertNotRegex(script, r"(?i)\b(Set|New|Remove|Clear)-Item")
        _, plays = self.plays("patch-windows.yml")
        post = [t.get("name") for t in plays[-1]["post_tasks"]]
        self.assertLess(post.index("Reboot pending (read-only)"), post.index("Result"))
        self.assertEqual(plays[-1]["post_tasks"][post.index("Reboot pending (read-only)")]
                         ["ansible.builtin.include_tasks"], "tasks/win-reboot-pending.yml")

    def test_reboot_probe_parsing_and_stale_server_manager_cache(self):  # #335
        _, parse = json.loads(subprocess.run(["yq", "-o=json", ".", str(self.PBS / "tasks/win-reboot-pending.yml")],
                                             capture_output=True, text=True, check=True).stdout)
        d = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, d)
        boot = "2026-12-09T21:03:11Z"
        cases = {
            "cbs_wu": {"cbs": True, "wu": True, "file_renames": False, "server_manager_cache": False},
            "stale": {"cbs": False, "wu": False, "file_renames": False, "server_manager_cache": True,
                      "sm_cache_modified": "2026-11-02T08:00:00Z"},
            "fresh": {"cbs": False, "wu": False, "file_renames": False, "server_manager_cache": True,
                      "sm_cache_modified": "2026-12-10T07:00:00Z"},
            "no_time": {"cbs": False, "wu": False, "file_renames": False, "server_manager_cache": True,
                        "sm_cache_modified": None},
            "with_renames": {"cbs": False, "wu": False, "file_renames": True, "server_manager_cache": True,
                             "sm_cache_modified": "2026-11-02T08:00:00Z"},
            "none": {"cbs": False, "wu": False, "file_renames": False, "server_manager_cache": False},
        }
        tasks = []
        for name, flags in cases.items():
            out = "#< CLIXML\r\nHM-REBOOT " + json.dumps({**flags, "last_boot": boot}, separators=(",", ":")) + "\r\n"
            tasks += [{"ansible.builtin.set_fact": {"hm_reboot_probe": {"stdout": out, "rc": 0}}}, parse,
                      self.writer("{{ hm_reboot | to_json }}", d / name)]
        tasks += [{"ansible.builtin.set_fact": {"hm_reboot_probe": {"stdout": "", "stderr": "Access is denied.\r\n",
                                                                    "rc": 1}}}, parse,
                  self.writer("{{ hm_reboot | to_json }}", d / "failed")]
        rc, log = self.render(tasks)
        self.assertEqual(rc, 0, log[-1500:])
        got = {n: json.loads((d / n).read_text()) for n in [*cases, "failed"]}
        brief = {n: (g["pending"], g["sources"], g["stale"]) for n, g in got.items()}
        self.assertEqual(brief, {
            "cbs_wu": (True, ["cbs", "wu"], []),
            "stale": (False, [], ["server_manager_cache"]),      # booted after the cache value was written
            "fresh": (True, ["server_manager_cache"], []),       # written after the last boot: counts
            "no_time": (True, ["server_manager_cache"], []),     # no LastModified_UTC: can't call it stale
            "with_renames": (True, ["file_renames", "server_manager_cache"], []),  # not the only flag
            "none": (False, [], []),
            "failed": (None, None, [])})
        self.assertEqual((got["stale"]["last_boot"], got["stale"]["sm_cache_modified"]), (boot, "2026-11-02T08:00:00Z"))
        self.assertEqual(got["failed"]["error"], "Access is denied.")

    def plays(self, name):
        text = (self.PBS / name).read_text()
        return text, [p for p in json.loads(subprocess.run(["yq", "-o=json", ".", "-"], input=text, capture_output=True,
                                                           text=True, check=True).stdout) if "import_playbook" not in p]

    def render(self, tasks, play_vars=None, check=False, extra=None):
        """Run tasks on localhost (local connection): (rc, stdout)."""
        if not shutil.which("ansible-playbook"):
            self.skipTest("ansible-playbook not installed")
        d = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, d)
        (d / "t.yml").write_text(json.dumps([{"hosts": "localhost", "connection": "local", "gather_facts": False,
                                              "vars": play_vars or {}, "tasks": tasks}]))
        r = subprocess.run(["ansible-playbook", "t.yml", *(["--check"] if check else []),
                            *(["-e", json.dumps(extra)] if extra else [])],
                           cwd=d, capture_output=True, text=True, timeout=300)
        return r.returncode, r.stdout

    @staticmethod
    def writer(content, out):
        return {"ansible.builtin.copy": {"dest": str(out), "content": content}, "check_mode": False}

    def test_windows_group_sets_its_own_health_services(self):  # #329
        gv = (SCRIPTS.parent / "assets/repo-template/ansible/inventory/managed/group_vars/windows.yml").read_text()
        self.assertIn("health_services: []", gv)
        self.assertIn('"Zabbix Agent 2"', gv)
        note = next(n for n in json.loads((SCRIPTS.parent / "assets/upgrade-notes.json").read_text())["notes"]
                    if n["id"] == "windows-health-services")
        self.assertEqual(note["when"]["file_lacks"],
                         [["ansible/inventory/managed/group_vars/windows.yml", "health_services"]])

    def test_missing_health_service_fails_before_any_host_is_patched(self):  # #329
        text, plays = self.plays("patch-windows.yml")
        check, install = plays
        self.assertNotIn("serial", check)                          # runs over every target before play 2
        names = [t["name"] for t in check["tasks"]]
        i = names.index("health_services installed on every target (before any host is patched)")
        info, assert_ = check["tasks"][i - 1], check["tasks"][i]
        self.assertIs(info["check_mode"], False)                   # also in --check
        self.assertIs(info["any_errors_fatal"], True)
        self.assertIs(assert_["any_errors_fatal"], True)
        services = {"services": [{"name": "W32Time", "display_name": "Windows Time"},
                                 {"name": "Zabbix Agent 2", "display_name": "Zabbix Agent 2"}]}
        task = {k: v for k, v in assert_.items() if k not in ("any_errors_fatal",)}
        pv = {"hm_health_services": check["vars"]["hm_health_services"]}
        for hs, ok in ((["zabbix-agent2", "w32time"], False), ("zabbix agent 2, Windows Time", True), ([], True)):
            rc, out = self.render([{"ansible.builtin.set_fact": {"hm_svc_all": services}}, task], pv,
                                     extra={"health_services": hs})
            self.assertEqual(rc == 0, ok, (hs, out[-1500:]))
            if not ok:
                self.assertIn("health_services not installed on localhost: zabbix-agent2 (a Linux unit name", out)
                self.assertNotIn("w32time,", out)

    def test_health_wait_stops_on_a_missing_service_and_in_check_mode(self):  # #329
        _, (_, install) = self.plays("patch-windows.yml")
        wait = next(t for t in install["tasks"] if t["name"] == "Required services running")
        self.assertIn("ansible_check_mode or hm_health.services | default([]) | length == 0", wait["until"])
        self.assertIn("hm_health.services | default([]) | length == 0", wait["failed_when"])
        self.assertIn("not ansible_check_mode and", wait["failed_when"])

    def test_result_splits_installed_failed_and_found_elsewhere(self):  # #331
        _, (_, install) = self.plays("patch-windows.yml")
        result = next(t for t in install["post_tasks"] if t["name"] == "Result")
        hm_win = {"found_update_count": 3, "installed_update_count": 1, "failed_update_count": 1,
                  "reboot_required": True, "updates": {
                      "a": {"title": "2026-12 Cumulative Update (KB5070001)", "installed": True, "kb": ["5070001"]},
                      "b": {"title": "Security Intelligence Update for Microsoft Defender", "installed": False},
                      "c": {"title": "Servicing Stack (KB5070002)", "installed": False,
                            "failure_hresult_code": 2149842976}}}
        d = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, d)
        task = {"vars": result["vars"], **self.writer(result["ansible.builtin.debug"]["msg"], d / "out")}
        setup = {"ansible.builtin.set_fact": {"hm_win": hm_win}}
        pv = {"snapshot": False, "snap": {"changed": False}}
        rc, out = self.render([setup, task], pv)
        msg = (d / "out").read_text()
        self.assertEqual(rc, 0, out[-1500:])
        self.assertIn("localhost: installed 1 (2026-12 Cumulative Update (KB5070001)), failed 1 "
                      "(Servicing Stack (KB5070002) (0x80240020)); found but not installed by this run (installed "
                      "elsewhere, e.g. Defender's own update, or superseded): Security Intelligence Update for "
                      "Microsoft Defender", msg)
        self.assertTrue(msg.endswith("reboot_pending=True (win_updates)"), msg)
        hm_reboot = {"pending": True, "sources": ["cbs"], "stale": [], "sm_cache_modified": None, "error": None}
        rc, out = self.render([setup, {"ansible.builtin.set_fact": {"hm_reboot": hm_reboot}}, task], pv)
        self.assertEqual(rc, 0, out[-1500:])
        self.assertTrue((d / "out").read_text().endswith("reboot_pending=True (cbs, win_updates)"))
        hm_reboot.update(pending=False, sources=[], stale=["server_manager_cache"], sm_cache_modified="2026-11-02T08:00:00Z")
        rc, out = self.render([{"ansible.builtin.set_fact": {"hm_win": {**hm_win, "reboot_required": False}}},
                               {"ansible.builtin.set_fact": {"hm_reboot": hm_reboot}}, task], pv)
        self.assertEqual(rc, 0, out[-1500:])
        self.assertTrue((d / "out").read_text().endswith(
            "reboot_pending=False (likely stale Server Manager cache: RestartRequired set 2026-11-02T08:00:00Z, "
            "before the last boot; not counted)"), (d / "out").read_text())
        rc, out = self.render([setup, {"ansible.builtin.set_fact": {"hm_health": {"results": [
            {"services": [{"name": "Zabbix Agent 2", "state": "stopped"}]}, {"services": [{"name": "W32Time",
                                                                                           "state": "started"}]}]}}},
            task], pv, check=True)
        msg = (d / "out").read_text()
        self.assertEqual(rc, 0, out[-1500:])
        self.assertIn("localhost: would install 3 (2026-12 Cumulative Update (KB5070001); Security Intelligence", msg)
        self.assertIn(", health_services not running now: Zabbix Agent 2,", msg)

    def test_check_updates_records_windows_titles_other_categories_and_os(self):  # #330, #331
        text, plays = self.plays("check-updates.yml")
        win = next(p for p in plays if p["name"].startswith("Pending updates on Windows"))
        names = [t.get("name") for t in win["tasks"]]
        self.assertLess(names.index("OS facts"), names.index("Search"))
        facts = win["tasks"][names.index("OS facts")]
        self.assertEqual(facts["ansible.windows.setup"]["gather_subset"],
                         ["!all", "!min", "distribution", "platform", "uptime"])
        summary, show = win["tasks"][names.index("Summarise")], win["tasks"][names.index("Pending updates")]
        win_upd = {"found_update_count": 2, "reboot_required": False, "updates": {
                       "x": {"title": "2026-12 Cumulative Update (KB5070001)", "kb": ["5070001"],
                             "categories": ["Security Updates", "Windows Server 2022"], "installed": False},
                       "y": {"title": "2026-12 .NET Rollup", "kb": ["5070003"], "categories": ["Update Rollups"]}},
                   "filtered_updates": {
                       "z": {"title": "Security Intelligence Update (KB2267602)", "kb": ["2267602"],
                             "categories": ["Definition Updates"], "filtered_reasons": ["category_names"]},
                       "h": {"title": "Hidden driver", "kb": [], "categories": ["Drivers"],
                             "filtered_reasons": ["category_names", "hidden"]}}}
        d = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, d)
        # the play reads ansible_facts (setup); here they come from a play var
        summary = json.loads(json.dumps(summary).replace("ansible_facts.", "hm_f."))
        facts = {"hm_f": {"distribution": "Microsoft Windows Server 2022 Datacenter",
                                   "distribution_version": "10.0.20348.0", "lastboot": "2026-12-09 21:03:11Z",
                                   "reboot_pending": True}}
        self.assertLess(names.index("Record a failure"), names.index("Reboot pending (read-only)"))
        self.assertLess(names.index("Reboot pending (read-only)"), names.index("Summarise"))
        self.assertEqual(win["tasks"][names.index("Reboot pending (read-only)")]["ansible.builtin.include_tasks"],
                         "tasks/win-reboot-pending.yml")
        tasks = [{"ansible.builtin.set_fact": {"win_upd": win_upd}}, summary,
                 {"vars": show["vars"], **self.writer(show["ansible.builtin.debug"]["msg"], d / "msg")},
                 self.writer("{{ update_summary | to_json }}", d / "out")]
        # the probe failed (hm_reboot.pending none): reboot_pending is the setup fact's, without sources
        probe_failed = {"ansible.builtin.set_fact": {"hm_reboot": {"pending": None, "sources": None, "stale": [],
                                                                   "error": "x"}}}
        tasks.insert(0, probe_failed)
        rc, log = self.render(tasks, facts)
        self.assertEqual(rc, 0, log[-1500:])
        s = json.loads((d / "out").read_text())
        self.assertEqual((s["os"], s["os_build"], s["last_boot"], s["reboot_pending"]),
                         ("Microsoft Windows Server 2022 Datacenter", "10.0.20348.0", "2026-12-09 21:03:11Z", True))
        self.assertEqual((int(s["pending"]), int(s["security"])), (2, 1))              # as before
        self.assertEqual(s["updates"], [
            {"title": "2026-12 .NET Rollup", "kb": ["5070003"], "categories": ["Update Rollups"]},
            {"title": "2026-12 Cumulative Update (KB5070001)", "kb": ["5070001"],
             "categories": ["Security Updates", "Windows Server 2022"]}])
        self.assertEqual(s["other_categories"], [{"title": "Security Intelligence Update (KB2267602)",
                                                  "kb": ["2267602"], "categories": ["Definition Updates"]}])
        msg = (d / "msg").read_text()
        self.assertIn("localhost (Microsoft Windows Server 2022 Datacenter 10.0.20348.0): 2 pending: 2026-12 .NET "
                      "Rollup (KB5070003, Update Rollups); 2026-12 Cumulative Update (KB5070001) (KB5070001, "
                      "Security Updates, Windows Server 2022); in other categories (not counted): 1: Security "
                      "Intelligence Update (KB2267602) (KB2267602, Definition Updates); reboot_required=False, "
                      "reboot_pending=True, last boot 2026-12-09 21:03:11Z", msg)
        self.assertIsNone(s["reboot_pending_sources"])
        # the probe's flags win over the fact and are named (#335)
        tasks[0] = {"ansible.builtin.set_fact": {"hm_reboot": {"pending": True, "sources": ["cbs", "wu"], "stale": [],
                                                               "error": None}}}
        rc, log = self.render(tasks, facts)
        self.assertEqual(rc, 0, log[-1500:])
        s = json.loads((d / "out").read_text())
        self.assertEqual((s["reboot_pending"], s["reboot_pending_sources"], s["reboot_pending_stale"]),
                         (True, ["cbs", "wu"], []))
        self.assertIn("reboot_pending=True (cbs, wu), last boot", (d / "msg").read_text())
        # only a stale Server Manager cache value: not pending, though the setup fact says so
        tasks[0] = {"ansible.builtin.set_fact": {"hm_reboot": {"pending": False, "sources": [],
                                                               "stale": ["server_manager_cache"],
                                                               "sm_cache_modified": "2026-11-02T08:00:00Z",
                                                               "error": None}}}
        rc, log = self.render(tasks, facts)
        self.assertEqual(rc, 0, log[-1500:])
        s = json.loads((d / "out").read_text())
        self.assertEqual((s["reboot_pending"], s["reboot_pending_sources"], s["reboot_pending_stale"]),
                         (False, [], ["server_manager_cache"]))
        self.assertIn("reboot_pending=False (likely stale Server Manager cache: RestartRequired set "
                      "2026-11-02T08:00:00Z, before the last boot; not counted), last boot", (d / "msg").read_text())
        tasks.pop(0)
        # without facts (a non-admin login, an older collection): still a summary, os falls back to Windows
        rc, log = self.render(tasks, {"hm_f": {}})
        self.assertEqual(rc, 0, log[-1500:])
        self.assertEqual(json.loads((d / "out").read_text())["os"], "Windows")


class PerSiteScanTests(unittest.TestCase):  # GitHub #72, #66: scans know their site, exclusions may name one
    def setUp(self):
        self.d = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, self.d)
        run("init_repo.py", str(self.d), "--components", "ansible,discovery", cwd=self.d)
        r = run("config_set.py", "network.authorized_ranges+=10.0.0.0/24",
                "sites+={name: home, ranges: [10.0.0.0/24]}", "sites+={name: offsite, ranges: [10.0.0.0/24]}",
                "network.excluded_hosts+=10.0.0.1", "network.excluded_hosts+={ip: 10.0.0.5, site: offsite}",
                "discovery.ignore_unmanaged+={ip: 10.0.0.9, site: home}", cwd=self.d)
        self.assertEqual(r.returncode, 0, r.stderr)
        bin_ = self.d / "bin"
        bin_.mkdir()
        (bin_ / "nmap").write_text(FAKE_NMAP)
        (bin_ / "nmap").chmod(0o755)
        self.log = self.d / "nmap.log"
        self.env = {**os.environ, "PATH": f"{bin_}:{os.environ['PATH']}", "FAKE_NMAP_LOG": str(self.log),
                    "HM_SCRIPTS": str(SCRIPTS), "FAKE_ICMP": "10.0.0.5,10.0.0.9",
                    "FAKE_PYTHON": "/opt/homebrew/bin/python3"}
        self.runner = bin_ / "nmap_scan_runner.py"
        self.runner.write_text(NMAP_SCAN_RUNNER)
        sys.path.insert(0, str(SCRIPTS))
        import hmlib
        self.h = hmlib

    def nmap(self, *args, **env):
        return subprocess.run([sys.executable, str(self.runner), *args], cwd=self.d, env={**self.env, **env},
                              capture_output=True, text=True)

    def test_host_timeout(self):
        for args, want in [((), ["--host-timeout", "15m"]), (("--host-timeout", "5m"), ["--host-timeout", "5m"]),
                           (("--host-timeout", "0"), [])]:
            r = self.nmap("10.0.0.0/24", "--site", "home", "--profile", "services", *args)
            self.assertEqual(r.returncode, 0, r.stderr)
            argv = json.loads(self.log.read_text().splitlines()[-1])
            got = argv[argv.index("--host-timeout"):argv.index("--host-timeout") + 2] if "--host-timeout" in argv else []
            self.assertEqual(got, want, args)
        r = self.nmap("10.0.0.0/24", "--site", "home", "--tcp")    # a ping sweep has no per-host timeout
        self.assertNotIn("--host-timeout", json.loads(self.log.read_text().splitlines()[-1]))

    def test_ctrl_c_stops_nmap(self):
        sys.path.insert(0, str(SCRIPTS))
        import nmap_scan
        slow = self.d / "slow.py"
        slow.write_text("import time\nprint('Stats: 0:00:01 elapsed', flush=True)\ntime.sleep(60)\n")
        procs = []
        real_popen = subprocess.Popen

        def popen(*a, **kw):
            procs.append(real_popen(*a, **kw))
            return procs[-1]

        def interrupt(*a, **kw):
            raise KeyboardInterrupt
        with unittest.mock.patch.object(nmap_scan.subprocess, "Popen", popen), \
                unittest.mock.patch("builtins.print", interrupt), self.assertRaises(KeyboardInterrupt):
            nmap_scan.run_nmap([sys.executable, str(slow)])
        self.assertIsNotNone(procs[0].poll())   # the child is gone, not left running

    def scan(self, *args):
        r = self.nmap("10.0.0.0/24", "--tcp", *args)
        self.assertEqual(r.returncode, 0, r.stderr)
        last = json.loads(self.log.read_text().splitlines()[-1])
        return last[last.index("--exclude") + 1], r

    def test_entries_and_scope(self):
        h = self.h
        cfg = h.load_config(self.d)
        ex = lambda st: [str(n) for n in h.scan_scope(cfg, st)[1]]
        self.assertEqual(ex("home"), ["10.0.0.1/32"])
        self.assertEqual(ex("offsite"), ["10.0.0.1/32", "10.0.0.5/32"])
        self.assertEqual(ex(None), ["10.0.0.1/32", "10.0.0.5/32"])                  # site unknown: every entry
        self.assertEqual([str(n) for n in h.site_entries(cfg, "discovery.ignore_unmanaged", "offsite")], [])
        self.assertEqual(h.network_file("/r").name, "network.json")   # every site inside (#75)
        self.assertEqual(h.outside_site(cfg, h.site(cfg, "home"), ["10.0.0.0/25", "10.0.1.5"]), ["10.0.1.5"])
        found = "\n".join(h.site_ambiguities(cfg))
        self.assertIn("network.excluded_hosts: 10.0.0.1 is in ranges sites home and offsite share", found)
        self.assertNotIn("10.0.0.5 is in", found)                                   # names its site
        for bad in ({"ip": "10.0.0.7", "site": "moon"}, {"ip": "10.0.0.7"}):
            with self.assertRaises(h.ConfigError):
                h.sites({**cfg, "network": {**cfg["network"], "excluded_hosts": [bad]}})
        r = run("config_set.py", "network.excluded_hosts+={ip: 10.0.0.7, site: moon}", cwd=self.d)
        self.assertNotEqual(r.returncode, 0)                                         # refused before writing
        import ssh_probe
        db = {"hosts": {"10.0.0.5": {"ports": [{"port": 22}]}}}
        self.assertEqual(ssh_probe.select(db, [], cfg, set(), False, 22, "home")[0], ["10.0.0.5"])
        self.assertEqual(ssh_probe.select(db, [], cfg, set(), False, 22, "offsite")[0], [])

    def test_address_ranges_in_exclusions(self):  # GitHub issue #124
        r = run("config_set.py", "network.excluded_hosts+=10.0.0.101-254",
                "network.excluded_hosts+={ip: 10.0.0.20-23, site: offsite}",
                "discovery.ignore_unmanaged+=10.0.0.30-31", cwd=self.d)
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertIn(" 10.0.0.101-254,", (self.d / "homelab.yaml").read_text())     # kept as written
        cfg = self.h.load_config(self.d)
        ex = [n for n in self.h.scan_scope(cfg, "home")[1]]
        import ipaddress
        covered = {str(a) for n in ex for a in n}
        self.assertEqual(covered, {"10.0.0.1"} | {f"10.0.0.{i}" for i in range(101, 255)})
        self.assertNotIn("10.0.0.20", {str(a) for n in self.h.scan_scope(cfg, "home")[1] for a in n})
        self.assertIn("10.0.0.21", {str(a) for n in self.h.scan_scope(cfg, "offsite")[1] for a in n})
        self.assertTrue(self.h.ignored_address(cfg, "10.0.0.31", "home"))
        self.assertFalse(self.h.ignored_address(cfg, "10.0.0.32", "home"))
        excl, _ = self.scan("--site", "home")
        self.assertIn("10.0.0.128/26", excl.split(","))
        self.assertTrue(all(ipaddress.ip_network(x) for x in excl.split(",")))      # nmap gets CIDR blocks
        with self.assertRaisesRegex(self.h.ConfigError, "a range a.b.c.x-y"):        # backwards range
            self.h.scan_scope({**cfg, "network": {**cfg["network"], "excluded_hosts": ["10.0.0.200-100"]}}, "home")
        with self.assertRaisesRegex(self.h.ConfigError, "'TVs' is one device"):      # a named device: one address
            self.h.sites({**cfg, "discovery": {"ignore_unmanaged": [{"ip": "10.0.0.40-41", "name": "TVs"}]}})
        with self.assertRaises(self.h.ConfigError):   # scan scope stays IPs and CIDRs
            self.h.scan_scope({**cfg, "network": {**cfg["network"], "authorized_ranges": ["10.0.0.1-50"]}})

    def test_ping_sweep_marks_missing_hosts_and_forget_drops_them(self):  # GitHub issue #127
        nmap = self.nmap
        net = self.h.network_file(self.d)
        home = self.h.site(self.h.load_config(self.d), "home")
        self.h.write_site_part(net, home, {"hosts": {ip: {"ip": ip, "last_seen": "2026-01-01T00:00:00+00:00"}
                                                     for ip in ("10.0.0.7", "10.0.0.1", "10.0.1.7")}})
        r = nmap("10.0.0.0/24", "--site", "home", "--tcp")
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertIn("1 known host(s) did not answer", r.stdout)
        hosts = self.h.site_part(net, home, "t")["hosts"]
        self.assertIn("missing_since", hosts["10.0.0.7"])          # inside the targets, did not answer
        self.assertNotIn("missing_since", hosts["10.0.0.1"])       # excluded: never scanned
        self.assertNotIn("missing_since", hosts["10.0.1.7"])       # outside the targets
        self.assertNotIn("missing_since", hosts["10.0.0.5"])       # answered
        first = hosts["10.0.0.7"]["missing_since"]
        hosts["10.0.0.7"]["missing_since"] = "2026-01-01T00:00:00+00:00"
        self.h.write_site_part(net, home, {"hosts": hosts})
        r = nmap("10.0.0.0/24", "--site", "home", "--profile", "services")   # --open: never marks
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertNotIn("did not answer", r.stdout)
        self.assertEqual(self.h.site_part(net, home, "t")["hosts"]["10.0.0.7"]["missing_since"],
                         "2026-01-01T00:00:00+00:00")             # the first miss is kept
        self.assertTrue(first > "2026-01-01")
        before = self.log.read_text()
        self.assertNotEqual(nmap("--forget-missing", "30", "10.0.0.0/24", "--site", "home").returncode, 0)
        r = nmap("--forget-missing", "30", "--dry-run", "--site", "home")
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertIn("10.0.0.7", r.stdout)
        self.assertIn("10.0.0.7", self.h.site_part(net, home, "t")["hosts"])
        r = nmap("--forget-missing", "30", "--site", "home")
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertIn("Dropped 1 host(s)", r.stdout)
        self.assertEqual(sorted(self.h.site_part(net, home, "t")["hosts"]),
                         ["10.0.0.1", "10.0.0.5", "10.0.0.9", "10.0.1.7"])
        self.assertEqual(self.log.read_text(), before)             # --forget-missing ran no nmap

    def test_forget_host_drops_a_destroyed_guest(self):  # GitHub issue #240
        net = self.h.network_file(self.d)
        home = self.h.site(self.h.load_config(self.d), "home")
        self.h.write_site_part(net, home, {"hosts": {
            "10.0.0.20": {"ip": "10.0.0.20", "hostnames": ["gone1.lab"], "note": "caf\u00e9"},
            "10.0.0.21": {"ip": "10.0.0.21", "ssh_probe": {"hostname": "gone1"}},
            "10.0.0.22": {"ip": "10.0.0.22", "hostnames": ["web1.lab"]}}}, sort_keys=True)
        disc = self.d / "discovery"
        sec = {"hosts": {"gone1": {"output": "x"}, "web1": {"output": "y"}}, "mac": {"z": "\u00b7"}}
        (disc / "security.json").write_text(json.dumps(sec, indent=2, sort_keys=True) + "\n")
        (disc / "updates.json").write_text(json.dumps({"hosts": {"gone1.lab": {}, "web1": {}}}, indent=4, sort_keys=True))
        inv = self.d / "ansible/inventory/managed"
        inv.mkdir(parents=True, exist_ok=True)
        (inv / "hosts.yml").write_text("all:\n  children:\n    linux:\n      hosts:\n        web1:\n")
        (inv / "host_vars").mkdir(exist_ok=True)
        (inv / "host_vars/gone1.yml").write_text("zabbix_host_name: g\n")
        before = {f: (disc / f).read_text() for f in ("network.json", "security.json", "updates.json")}
        r = run("forget_host.py", "gone1", "--dry-run", cwd=self.d)
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertIn("would drop home: 10.0.0.20, home: 10.0.0.21", r.stdout)
        self.assertIn("ansible/inventory/managed/host_vars/gone1.yml", r.stdout)
        self.assertEqual({f: (disc / f).read_text() for f in before}, before)          # dry run: unchanged
        self.assertEqual(run("forget_host.py", "web1", cwd=self.d).returncode, 3)      # still in the inventory
        r = run("forget_host.py", "gone1", cwd=self.d)
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertEqual(sorted(self.h.site_part(net, home, "t")["hosts"]), ["10.0.0.22"])
        sec.pop("hosts")["web1"]
        self.assertEqual((disc / "security.json").read_text(),
                         json.dumps({**sec, "hosts": {"web1": {"output": "y"}}}, indent=2, sort_keys=True) + "\n")
        self.assertEqual((disc / "updates.json").read_text(), json.dumps({"hosts": {"web1": {}}}, indent=4))  # its layout
        self.assertIn("\\u00b7", (disc / "security.json").read_text())
        r = run("forget_host.py", "10.0.0.22", "--dry-run", cwd=self.d)                 # by address
        self.assertIn("would drop home: 10.0.0.22", r.stdout)

    def test_deeper_scans_record_how_nmap_found_a_host(self):  # GitHub issue #240
        sys.path.insert(0, str(SCRIPTS))
        import nmap_scan
        p = self.d / "s.xml"
        p.write_text('<nmaprun><host><status state="up" reason="syn-ack"/><address addr="10.0.0.30" addrtype="ipv4"/>'
                     '</host><host><status state="up" reason="user-set"/><address addr="10.0.0.31" addrtype="ipv4"/>'
                     '</host></nmaprun>')
        a, b = nmap_scan.parse_xml(p)
        self.assertEqual((a["discovered_by"], b["discovered_by"]), (["tcp"], []))     # -Pn: nmap didn't ping

    def test_ping_is_icmp_first_then_tcp_and_arp_on_request(self):  # GitHub issue #128
        net = self.h.network_file(self.d)
        home = self.h.site(self.h.load_config(self.d), "home")
        hosts = lambda: self.h.site_part(net, home, "t")["hosts"]
        r = self.nmap("10.0.0.0/24", "--site", "home")
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertFalse(self.log.exists())                                    # ICMP only: no nmap
        self.assertIn("2 host(s) up (ICMP: 2)", r.stdout)
        self.assertIn("Re-run with --tcp", r.stdout)
        self.assertNotIn("--arp", r.stdout)                                    # routed (or unknown): no ARP hint
        r = self.nmap("10.0.0.0/24", "--site", "home", FAKE_ROUTE="en0")
        self.assertIn("or --arp (the Mac's ARP table", r.stdout)
        swept = json.loads(Path(str(self.log) + ".icmp").read_text().splitlines()[-1])
        self.assertEqual(len(swept), 253)                                      # .1-.254 minus the excluded .1
        self.assertNotIn("10.0.0.1", swept)
        self.assertEqual(hosts()["10.0.0.5"]["discovered_by"], ["icmp"])
        r = self.nmap("10.0.0.0/24", "--site", "home", "--tcp", FAKE_ICMP="10.0.0.9")
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertIn("-PS22,80,443", " ".join(json.loads(self.log.read_text().splitlines()[-1])))
        self.assertIn("(ICMP: 1, TCP: 2)", r.stdout)
        self.assertEqual(hosts()["10.0.0.5"]["discovered_by"], ["tcp"])       # ICMP was sent and not answered
        self.assertEqual(hosts()["10.0.0.9"]["discovered_by"], ["icmp", "tcp"])
        r = self.nmap("10.0.0.0/24", "--site", "home", FAKE_ICMP="10.0.0.5")   # ICMP only again
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertIn("missing_since", hosts()["10.0.0.9"])                    # answered ICMP before: missing now
        self.assertEqual(hosts()["10.0.0.5"]["discovered_by"], ["icmp", "tcp"])  # tcp not sent: kept
        h = hosts()
        h["10.0.0.6"] = {"ip": "10.0.0.6", "discovered_by": ["tcp"]}
        h["10.0.0.7"] = {"ip": "10.0.0.7"}                                      # from before 0.43.0
        self.h.write_site_part(net, home, {"hosts": h})
        r = self.nmap("10.0.0.0/24", "--site", "home", FAKE_ICMP="10.0.0.5")
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertNotIn("missing_since", hosts()["10.0.0.6"])                 # only TCP ever saw it
        self.assertNotIn("missing_since", hosts()["10.0.0.7"])                 # nmap's TCP probes found it
        r = self.nmap("10.0.0.0/24", "--site", "home", "--tcp", FAKE_ICMP="10.0.0.5")
        self.assertIn("missing_since", hosts()["10.0.0.6"])
        self.assertIn("missing_since", hosts()["10.0.0.7"])

        r = self.nmap("10.0.0.0/24", "--site", "home", "--arp", FAKE_ROUTE="en0,gw")
        self.assertEqual(r.returncode, 4)
        self.assertIn("reached through a gateway", r.stderr)
        arp = ("? (10.0.0.20) at 0:c:29:a:b:c on en0 ifscope [ethernet]\n"
               "? (10.0.0.9) at 52:54:0:12:34:56 on en0 ifscope [ethernet]\n"
               "? (10.0.0.30) at (incomplete) on en0 ifscope [ethernet]\n"
               "? (10.0.0.40) at 0:c:29:a:b:d on en1 ifscope [ethernet]\n"
               "? (10.0.0.1) at 0:c:29:a:b:e on en0 ifscope [ethernet]\n"
               "? (10.0.1.20) at 0:c:29:a:b:f on en0 ifscope [ethernet]\n")
        r = self.nmap("10.0.0.0/24", "--site", "home", "--arp", FAKE_ROUTE="en0", FAKE_ARP="")
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertIn("ARP table has no entry on en0", r.stderr)               # e.g. Local Network privacy
        self.assertIn("reached the network (ICMP answered), but macOS still hides the ARP table", r.stderr)  # #135
        self.assertIn("Re-run with the system Python: /usr/bin/python3 ", r.stderr)
        self.assertNotIn("Turn it on in System Settings", r.stderr)            # already allowed: nothing to do there
        r = self.nmap("10.0.0.0/24", "--site", "home", "--arp", FAKE_ROUTE="en0", FAKE_ARP="", FAKE_ICMP="none")
        self.assertIn("Turn it on in System Settings", r.stderr)               # no ICMP: maybe not allowed yet
        self.assertIn("re-run with the system Python: /usr/bin/python3 ", r.stderr)
        r = self.nmap("10.0.0.0/24", "--site", "home", "--arp", FAKE_ROUTE="en0", FAKE_ARP=arp, FAKE_ICMP="10.0.0.9")
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertNotIn("ARP table has no entry", r.stderr)
        self.assertIn("(ICMP: 1, ARP: 2)", r.stdout)
        self.assertEqual(hosts()["10.0.0.20"]["discovered_by"], ["arp"])
        self.assertEqual(hosts()["10.0.0.20"]["mac"], "00:0C:29:0A:0B:0C")
        self.assertEqual(hosts()["10.0.0.9"]["discovered_by"], ["arp", "icmp", "tcp"])
        for ip in ("10.0.0.30", "10.0.0.40", "10.0.0.1", "10.0.1.20"):          # incomplete, other NIC, excluded,
            self.assertNotIn(ip, hosts())                                       # outside the targets
        self.assertIn("Re-run with --tcp", r.stdout)
        self.assertNotIn("--arp (", r.stdout)
        r = self.nmap("10.0.0.0/24", "--site", "home", "--arp", "--tcp", FAKE_ROUTE="en0", FAKE_ARP=arp)
        self.assertNotIn("Re-run", r.stdout)                                   # every probe sent

        r = self.nmap("10.0.0.0/24", "--site", "home", FAKE_ICMP="none")       # no ICMP socket: nmap's probes
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertIn("(TCP: 2)", r.stdout)
        self.assertNotIn("missing_since", hosts()["10.0.0.20"])                # ARP-only: not probed this time

    def test_no_ping_and_profile_options(self):  # GitHub issue #128
        r = self.nmap("10.0.0.5", "--no-ping")
        self.assertEqual(r.returncode, 2)
        self.assertIn("--no-ping goes with --profile services or os", r.stderr)
        for opt in ("--tcp", "--arp"):
            r = self.nmap("10.0.0.5", "--profile", "services", opt)
            self.assertEqual(r.returncode, 2)
            self.assertIn("go with the ping profile", r.stderr)
        r = self.nmap("10.0.0.0/24", "--site", "home", "--profile", "services", "--no-ping")
        self.assertEqual(r.returncode, 4)
        self.assertIn("at most 16 addresses", r.stderr)
        self.assertFalse(self.log.exists())
        r = self.nmap("10.0.0.16/28", "--site", "home", "--profile", "services", "--no-ping")
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertIn("-Pn", json.loads(self.log.read_text().splitlines()[-1]))
        r = self.nmap("10.0.0.0/24", "--site", "home", "--profile", "services")
        self.assertNotIn("-Pn", json.loads(self.log.read_text().splitlines()[-1]))
        net = self.h.network_file(self.d)
        home = self.h.site(self.h.load_config(self.d), "home")
        self.h.write_site_part(net, home, {"hosts": {"10.0.0.5": {"ip": "10.0.0.5"},
                                                     "10.0.0.6": {"ip": "10.0.0.6", "missing_since": "2026-01-01"}}})
        r = self.nmap("10.0.0.0/24", "--site", "home", "--profile", "services", "--only-live")
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertEqual(json.loads(self.log.read_text().splitlines()[-1])[-1:], ["10.0.0.5"])   # not the missing

    def test_site_scan_without_targets(self):  # GitHub #118: the site's ranges, clipped to the authorized ones
        r = run("config_set.py", "sites+={name: lab, ranges: [10.0.0.0/23, 10.9.0.0/24]}", cwd=self.d)
        self.assertEqual(r.returncode, 0, r.stderr)
        cfg = self.h.load_config(self.d)
        self.assertEqual(self.h.site_scan_ranges(cfg, "home"), (["10.0.0.0/24"], []))
        self.assertEqual(self.h.site_scan_ranges(cfg, "lab"),
                         (["10.0.0.0/24"], ["10.0.0.0/23 (scanning only 10.0.0.0/24)", "10.9.0.0/24"]))
        with self.assertRaises(self.h.ConfigError):
            self.h.site_scan_ranges(cfg, "moon")
        net = {"authorized_ranges": ["10.0.1.0/24", "10.0.0.0/16"]}
        with self.assertRaisesRegex(self.h.ConfigError, "has no ranges"):   # next to other sites: refused
            self.h.site_scan_ranges({"network": net, "sites": [{"name": "home"}, {"name": "lab"}]}, "lab")
        only = {"network": net, "sites": [{"name": "home"}]}
        self.assertEqual(self.h.site_scan_ranges(only, "home"), (["10.0.0.0/16"], []))   # GitHub #125
        nmap = self.nmap
        r = nmap("--site", "lab", "--profile", "services")
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertEqual(json.loads(self.log.read_text().splitlines()[-1])[-1], "10.0.0.0/24")
        self.assertIn("left out (not in network.authorized_ranges): 10.0.0.0/23 (scanning only 10.0.0.0/24), "
                      "10.9.0.0/24", r.stderr)
        self.assertNotIn("is this the right --site", r.stderr)
        self.assertEqual(sorted(json.loads((self.d / "discovery/network.json").read_text())["sites"]), ["lab"])
        r = nmap("--site=lab", "--only-live", "--profile", "services")
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertEqual(json.loads(self.log.read_text().splitlines()[-1])[-2:], ["10.0.0.5", "10.0.0.9"])
        self.assertIn("-Pn", json.loads(self.log.read_text().splitlines()[-1]))   # known hosts: no ping (#128)
        r = nmap("10.9.0.0/24", "--site", "lab")                                   # explicit targets: still refused
        self.assertEqual(r.returncode, 4)
        self.assertIn("outside the authorized ranges", r.stderr)
        r = nmap("--profile", "services")                                           # no targets, no site
        self.assertEqual(r.returncode, 3)
        self.assertIn("--site NAME", r.stderr)
        r = run("config_set.py", "sites+={name: vpn, ranges: [10.9.0.0/24]}", cwd=self.d)
        self.assertEqual(r.returncode, 0, r.stderr)
        r = nmap("--site", "vpn")
        self.assertEqual(r.returncode, 3)
        self.assertIn("nothing to scan", r.stderr)

    def test_site_from_target_addresses(self):  # GitHub issue #226
        r = run("config_set.py", "network.authorized_ranges+=10.1.0.0/24", "network.authorized_ranges+=10.2.0.0/24",
                "sites+={name: lab, ranges: [10.1.0.0/24]}", "sites+={name: dmz, ranges: [10.2.0.0/25]}", cwd=self.d)
        self.assertEqual(r.returncode, 0, r.stderr)
        parts = lambda: json.loads((self.d / "discovery/network.json").read_text())["sites"]
        r = self.nmap("10.1.0.5", "10.1.0.9", "--tcp")
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertIn("site lab, from the targets' addresses", r.stderr)
        self.assertEqual(list(parts()), ["lab"])                                     # not the default site home
        r = self.nmap("10.1.0.5", "--site", "home", "--tcp")                         # --site still wins
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertIn("not in site home's ranges", r.stderr)
        for targets, why in ((["10.1.0.5", "10.2.0.5"], "different sites (10.1.0.5: lab, 10.2.0.5: dmz)"),
                             (["10.2.0.200"], "10.2.0.200 is in no site's ranges"),
                             (["10.0.0.5"], "10.0.0.5 is in ranges sites home and offsite share")):
            r = self.nmap(*targets, "--tcp")
            self.assertEqual(r.returncode, 3, targets)
            self.assertIn(why, r.stderr)
        cfg = {"_root": str(self.d), "sites": [{"name": "home"}, {"name": "lab", "ranges": ["10.1.0.0/24"]}]}
        self.assertEqual(self.h.site_of_targets(cfg, ["10.2.0.5"])["name"], "home")   # a site without ranges
        self.assertEqual(self.h.site_of_targets(cfg, ["10.1.0.0/25"])["name"], "lab")
        with self.assertRaises(self.h.ConfigError) as e:
            self.h.site_of_targets(cfg, ["10.1.0.0/23"])
        self.assertIn("reaches into the ranges of site(s) lab", str(e.exception))
        cfg["sites"] = [{"name": "home"}]
        self.assertEqual(self.h.site_of_targets(cfg, ["10.9.0.1"])["name"], "home")   # one site: always it

    def test_raw_files_never_shared_and_broken_xml(self):  # GitHub issue #228
        import nmap_scan
        folder = self.d / "discovery/nmap"
        a = nmap_scan.raw_file(folder, "home", "services")
        b = nmap_scan.raw_file(folder, "home", "services")
        self.assertNotEqual(a, b)                                                    # same second, same process
        self.assertRegex(a.name, r"^\d{8}-\d{6}-home-services-\d+\.xml$")
        self.assertEqual(nmap_scan.raw_file(folder, "a/b", "ping").name.split("-")[2], "a_b")
        bin_ = self.d / "bin"
        (bin_ / "nmap").write_text(FAKE_NMAP.replace('f"<nmaprun>{rows}</nmaprun>"', '"<nmaprun><host"'))
        r = self.nmap("10.0.0.0/24", "--site", "home", "--profile", "services")
        self.assertEqual(r.returncode, 6, r.stderr)
        self.assertIn("is not readable XML", r.stderr)
        self.assertNotIn("Traceback", r.stderr)
        self.assertFalse((self.d / "discovery/network.json").exists())

    def test_scan_per_site_and_drift(self):
        excl, _ = self.scan("--site", "offsite")
        self.assertEqual(excl, "10.0.0.1/32,10.0.0.5/32")
        parts = lambda: json.loads((self.d / "discovery/network.json").read_text())["sites"]
        self.assertEqual(list(parts()), ["offsite"])
        self.assertEqual(sorted(parts()["offsite"]["hosts"]), ["10.0.0.5", "10.0.0.9"])
        self.assertEqual(list(self.d.glob("discovery/network-*.json")), [])        # no site in a file name (#75)
        excl, _ = self.scan("--site", "home")
        self.assertEqual(excl, "10.0.0.1/32")
        self.assertEqual(sorted(parts()), ["home", "offsite"])
        r = self.nmap("10.0.0.0/24", "--tcp")                                       # no --site, shared range
        self.assertEqual(r.returncode, 3)                                            # GitHub issue #226
        self.assertIn("10.0.0.0/24 is in ranges sites home and offsite share: pass --site NAME", r.stderr)
        hosts = self.d / "ansible/inventory/managed/hosts.yml"
        hosts.write_text(hosts.read_text().replace("    linux:\n", "    site_offsite:\n      hosts:\n"
                                                   "        web: {ansible_host: 10.0.0.5}\n    linux:\n", 1))
        r = run("drift_report.py", "--no-tofu", cwd=self.d)
        self.assertEqual(r.returncode, 0, r.stderr)
        out = r.stdout
        home = out[out.index("## Network devices not in managed inventory — site home"):]
        home, offsite = home.split("## Network devices not in managed inventory — site offsite")
        self.assertIn("- 10.0.0.5", home)          # the inventory host 10.0.0.5 is offsite's
        self.assertNotIn("10.0.0.9", home)         # ignored at home only
        self.assertIn("- 10.0.0.9", offsite)
        self.assertNotIn("10.0.0.5", offsite.split("##")[0])
        self.assertIn("| Network scan — site offsite |", out)
        import upgrade_notes
        note = next(n for n in upgrade_notes.all_notes() if n["id"] == "network-scans-per-site")
        self.assertTrue(upgrade_notes._check(note, self.h.load_config(self.d), self.d)[0])


class NmapLocalProbeTests(unittest.TestCase):  # GitHub issue #128
    def setUp(self):
        sys.path.insert(0, str(SCRIPTS))
        import nmap_scan
        import ipaddress
        self.n, self.ip = nmap_scan, ipaddress

    def test_sweep_addresses(self):
        net = self.ip.ip_network
        self.assertEqual(len(self.n.sweep_addresses(["10.0.0.0/24"], [])), 254)
        self.assertEqual(self.n.sweep_addresses(["10.0.0.0/24"], [net("10.0.0.0/25"), net("10.0.0.128/26"),
                                                                  net("10.0.0.192/27"), net("10.0.0.224/28"),
                                                                  net("10.0.0.240/29")]),
                         [f"10.0.0.{i}" for i in range(248, 255)])
        self.assertEqual(self.n.sweep_addresses(["10.0.0.7", "10.0.0.6-8", "10.0.0.10/31"], []),
                         ["10.0.0.7", "10.0.0.6", "10.0.0.8", "10.0.0.10", "10.0.0.11"])
        self.assertEqual(len(self.n.sweep_addresses(["10.0.0.0/16"], [], limit=1000)), 1000)
        self.assertEqual(self.n.sweep_addresses(["fd00::/120"], []), [])        # ICMP sweep: IPv4 only

    def test_icmp_reply_type(self):
        echo = bytes([0, 0, 0, 0, 0x12, 0x34, 0, 1])
        self.assertEqual(self.n.icmp_reply_type(echo), 0)                       # Linux: no IP header
        self.assertEqual(self.n.icmp_reply_type(bytes([0x45]) + bytes(19) + echo), 0)   # macOS: with it
        self.assertEqual(self.n.icmp_reply_type(bytes([0x46]) + bytes(23) + bytes([3, 1, 0, 0])), 3)
        self.assertIsNone(self.n.icmp_reply_type(b""))
        hdr = bytes([8, 0, 0, 0, 0x12, 0x34, 0, 1]) + b"homelab-manager"
        pkt = hdr[:2] + self.n._icmp_checksum(hdr).to_bytes(2, "big") + hdr[4:]
        self.assertEqual(self.n._icmp_checksum(pkt), 0)

    def test_icmp_sweep(self):
        import errno, types
        n = self.n

        class Sock:
            AF_INET = SOCK_DGRAM = IPPROTO_ICMP = 0
            fail, queue, sent, tries = None, [], [], 0

            def __init__(self, *a):
                pass

            def __enter__(self):
                return self

            def __exit__(self, *a):
                return False

            def setblocking(self, flag):
                pass

            def sendto(self, pkt, addr):
                Sock.tries += 1
                if Sock.fail:
                    raise OSError(Sock.fail, os.strerror(Sock.fail))
                Sock.sent.append(addr[0])
                if addr[0] in ("10.0.0.2", "10.0.0.3"):   # macOS: with the IP header
                    Sock.queue.append((bytes([0x45]) + bytes(19) + bytes([0]) + pkt[1:], (addr[0], 0)))
                Sock.queue.append((bytes([3, 1, 0, 0]), ("10.0.0.254", 0)))   # an unreachable from a router

            def recvfrom(self, size):
                if not Sock.queue:
                    raise BlockingIOError
                return Sock.queue.pop(0)

        fake = types.SimpleNamespace(socket=Sock, AF_INET=0, SOCK_DGRAM=0, IPPROTO_ICMP=0)
        sel = types.SimpleNamespace(select=lambda r, w, x, t: (r if Sock.queue else [], [], []))
        addrs = [f"10.0.0.{i}" for i in range(1, 6)]
        with unittest.mock.patch.object(n, "socket", fake), unittest.mock.patch.object(n, "select", sel):
            self.assertEqual(n.icmp_sweep(addrs, rate=10000, wait=0), {"10.0.0.2", "10.0.0.3"})
            self.assertEqual(Sock.sent.count("10.0.0.1"), 2)                    # unanswered: asked twice
            self.assertEqual(Sock.sent.count("10.0.0.2"), 1)
            Sock.fail = errno.EHOSTUNREACH
            unsent, Sock.tries = {}, 0
            self.assertEqual(n.icmp_sweep(addrs, rate=10000, wait=0, unsent=unsent), set())   # nothing went out (#253)
            self.assertEqual(Sock.tries, 5)                                     # and isn't asked again
            self.assertIn("could not send to 5 of 5 addresses (No route to host (5))", n.unsent_text(unsent, addrs))
            Sock.fail = errno.EHOSTDOWN                                         # own segment, ARP found nobody
            unsent = {}
            self.assertEqual(n.icmp_sweep(addrs, rate=10000, wait=0, unsent=unsent), set())
            self.assertEqual(unsent, {})                                        # a sweep, not a blocked one

    def test_blocked_ranges(self):  # GitHub issue #364
        n = self.n
        own = [f"192.0.2.{i}" for i in range(1, 255)]
        routed = [f"198.51.{j}.{i}" for j in range(100, 104) for i in range(1, 255)]
        gone = dict.fromkeys(own, "No route to host")

        def names(targets, addrs, unsent):
            return [str(x) for x in n.blocked_ranges(targets, addrs, unsent)]
        self.assertEqual(names(["192.0.2.0/24", "198.51.100.0/22"], own + routed, gone), ["192.0.2.0/24"])
        self.assertEqual(names(["192.0.2.0/24", "198.51.100.0/22"], own + routed, {}), [])
        self.assertEqual(names(["198.51.100.0/22"], routed, dict.fromkeys(routed[:254], "x")), ["198.51.100.0/24"])
        halves = ["192.0.2.0/25", "192.0.2.128/25"]                             # narrower than /24: each on its own
        self.assertEqual(names(halves, own, dict.fromkeys(own[:127], "x")), ["192.0.2.0/25"])
        self.assertEqual(names(["192.0.2.0/24"], own, dict.fromkeys(own[:200], "x")), [])   # below 90 %

    def test_parse_arp(self):
        out = ("? (192.0.2.5) at 8:55:31:2b:39:83 on en0 ifscope [ethernet]\n"
               "? (192.0.2.6) at (incomplete) on en0 ifscope [ethernet]\n"
               "? (192.0.2.7) at d0:11:e5:94:5:95 on en0 ifscope permanent [ethernet]\n"
               "? (192.0.2.255) at ff:ff:ff:ff:ff:ff on en0 ifscope [ethernet]\n"
               "? (224.0.0.251) at 1:0:5e:0:0:fb on en0 ifscope permanent [ethernet]\n"
               "? (192.0.2.8) at 0:0:5e:0:1:1 on en0 ifscope [ethernet]\n"
               "gw.lan (198.51.100.1) at aa:bb:cc:dd:ee:ff [ether] on eth0\n")        # Linux net-tools
        self.assertEqual(self.n.parse_arp(out), {"192.0.2.5": ("08:55:31:2B:39:83", "en0"),
                                                 "192.0.2.8": ("00:00:5E:00:01:01", "en0"),
                                                 "198.51.100.1": ("AA:BB:CC:DD:EE:FF", "eth0")})

    def test_arp_hosts_and_proxy_arp(self):
        table = {f"10.0.0.{i}": (f"00:00:5E:00:01:{i:02X}", "en0") for i in range(2, 6)}
        table["10.0.0.9"] = ("00:00:5E:00:01:09", "en1")
        addrs = {f"10.0.0.{i}" for i in range(1, 255)}
        found, proxy = self.n.arp_hosts(table, {"en0"}, addrs, {"10.0.0.2"})
        self.assertEqual(sorted(found), ["10.0.0.3", "10.0.0.4", "10.0.0.5"])
        self.assertIsNone(proxy)
        same = {f"10.0.0.{i}": ("00:00:5E:00:01:01", "en0") for i in range(2, 40)}
        self.assertEqual(self.n.arp_hosts(same, {"en0"}, addrs, set()), ({}, "00:00:5E:00:01:01"))

    def test_mac_vendor(self):
        vendors = {"000C29": "VMware", "0050C2A": "Longer", "70B3D5123": "Longest"}
        self.assertEqual(self.n.mac_vendor("00:0C:29:0A:0B:0C", vendors), "VMware")
        self.assertEqual(self.n.mac_vendor("00:50:C2:A1:00:00", vendors), "Longer")
        self.assertEqual(self.n.mac_vendor("70:B3:D5:12:34:56", vendors), "Longest")
        self.assertIsNone(self.n.mac_vendor("12:85:75:45:2E:FF", vendors))    # locally administered (random)
        self.assertIsNone(self.n.mac_vendor("00:11:22:33:44:55", vendors))
        nmap = shutil.which("nmap")
        if nmap:                                                               # the real list, when installed
            self.assertTrue(len(self.n.mac_vendors(nmap)) > 1000)

    def test_ping_probes(self):
        self.assertIn("-PS" + self.n.DISCOVERY_PORTS, self.n.PROFILES["ping"])
        self.assertEqual(self.n.DISCOVERY_PORTS.split(",")[0], "22")


class NmapReguessTests(unittest.TestCase):  # GitHub issue #252: every host of the site is guessed again
    setUp = PerSiteScanTests.setUp
    nmap = PerSiteScanTests.nmap

    def test_missing_host_gets_the_current_guess(self):
        net = self.h.network_file(self.d)
        home = self.h.site(self.h.load_config(self.d), "home")
        mac_ports = [{"port": 22, "service": "ssh", "product": "OpenSSH"},
                     {"port": 5000, "service": "rtsp"}, {"port": 7000, "service": "rtsp"},
                     {"port": 5900, "service": "vnc", "product": "Apple remote desktop vnc", "ostype": "Mac OS X"}]
        self.h.write_site_part(net, home, {"hosts": {
            "10.0.0.7": {"ip": "10.0.0.7", "ports": mac_ports, "discovered_by": ["icmp"],
                         "device_type_guess": "camera", "missing_since": "2026-01-02T03:04:05+00:00"}}})
        r = self.nmap("10.0.0.0/24", "--site", "home", FAKE_ICMP="10.0.0.5")
        self.assertEqual(r.returncode, 0, r.stderr)
        h = self.h.site_part(net, home)["hosts"]["10.0.0.7"]
        self.assertEqual(h["device_type_guess"], "macos")                         # not reached, guessed again
        self.assertEqual(h["missing_since"], "2026-01-02T03:04:05+00:00")         # still missing since then


class NmapLocalNetworkTests(unittest.TestCase):  # GitHub issues #253, #251: macOS Local Network privacy
    setUp = PerSiteScanTests.setUp
    nmap = PerSiteScanTests.nmap
    CLAUDE_CODE = {"name": "Claude Code", "id": "com.anthropic.claude-code", "allowed": False, "decided": False}
    CLT = "/Library/Developer/CommandLineTools/usr/bin/python3"

    def hosts(self):
        return self.h.site_part(self.h.network_file(self.d), self.h.site(self.h.load_config(self.d), "home"))["hosts"]

    def test_blocked_sweep_marks_nothing_missing(self):
        home = self.h.site(self.h.load_config(self.d), "home")
        self.h.write_site_part(self.h.network_file(self.d), home, {"hosts": {
            "10.0.0.7": {"ip": "10.0.0.7", "discovered_by": ["icmp"]}}})
        r = self.nmap("10.0.0.0/24", "--site", "home", FAKE_ICMP="blocked", FAKE_ROUTE="en0",
                      FAKE_LN_APP=json.dumps(self.CLAUDE_CODE))
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertIn("-PS22,80,443", " ".join(json.loads(self.log.read_text().splitlines()[-1])))  # TCP fallback
        self.assertEqual(self.hosts()["10.0.0.5"]["discovered_by"], ["tcp"])
        self.assertNotIn("missing_since", self.hosts()["10.0.0.7"])               # not trusted as down
        self.assertIn("could not send to 253 of 253 addresses", r.stderr)
        self.assertIn("Local Network privacy probably blocks Claude Code (com.anthropic.claude-code) (never asked",
                      r.stderr)
        self.assertIn("restart Claude Code", r.stderr)
        self.assertIn("Terminal panel", r.stderr)                                 # undecided: the workaround
        self.assertIn("don't conclude that a host is down or answers only ARP", r.stderr)
        self.assertIn("marks no host missing", r.stderr)
        self.assertIn("re-run with the system Python: /usr/bin/python3 ", r.stderr)  # a Homebrew Python
        self.assertIn("Unreliable:", r.stdout)
        self.assertNotIn("marked missing_since", r.stdout)
        self.assertNotIn("Re-run with", r.stdout)                                # more probes don't help
        r = self.nmap("10.0.0.0/24", "--site", "home", FAKE_ICMP="blocked", FAKE_PYTHON=self.CLT, FAKE_ROUTE="en0",
                      FAKE_LN_APP=json.dumps({**self.CLAUDE_CODE, "decided": True}))
        self.assertIn("(turned off there)", r.stderr)
        self.assertNotIn("Terminal panel", r.stderr)
        self.assertNotIn("/usr/bin/python3", r.stderr)                            # already the system Python (#251)
        r = self.nmap("10.0.0.0/24", "--site", "home", FAKE_ICMP="10.0.0.5")       # a working sweep marks again
        self.assertIn("missing_since", self.hosts()["10.0.0.7"])

    def test_blocked_range_among_others(self):  # GitHub issue #364
        home = self.h.site(self.h.load_config(self.d), "home")
        known = {ip: {"ip": ip, "discovered_by": ["icmp"]} for ip in ("10.0.0.7", "10.0.0.5", "10.0.0.200")}
        scan = ("10.0.0.0/25", "10.0.0.128/25", "--site", "home")
        self.h.write_site_part(self.h.network_file(self.d), home, {"hosts": known})
        r = self.nmap(*scan, FAKE_BLOCKED="10.0.0.0/25", FAKE_ICMP="10.0.0.130", FAKE_ROUTE="en0",
                      FAKE_LN_APP=json.dumps(self.CLAUDE_CODE))
        self.assertEqual(r.returncode, 0, r.stderr)
        cmd = json.loads(self.log.read_text().splitlines()[-1])
        self.assertEqual(cmd[cmd.index("--exclude") + 2:], ["10.0.0.0/25"])   # TCP probes only where blocked
        self.assertIn("10.0.0.0/25: the ICMP sweep could not send to 125 of 125", r.stderr)
        self.assertIn("Local Network privacy probably blocks Claude Code", r.stderr)
        self.assertIn("Unreliable for 10.0.0.0/25", r.stdout)
        hosts = self.hosts()
        self.assertNotIn("missing_since", hosts["10.0.0.7"])                      # blocked: not judged
        self.assertIn("missing_since", hosts["10.0.0.200"])                       # the other range is, as usual
        self.assertEqual(hosts["10.0.0.5"]["discovered_by"], ["icmp", "tcp"])     # no ICMP went there: kept
        # the blocked range is behind a gateway: a route problem, not Local Network privacy
        r = self.nmap(*scan, FAKE_BLOCKED="10.0.0.0/25", FAKE_ROUTE="en0,gw", FAKE_ICMP="10.0.0.130")
        self.assertIn("10.0.0.0/25: the ICMP sweep could not send", r.stderr)
        self.assertIn("behind a gateway", r.stderr)
        self.assertNotIn("Local Network", r.stderr)
        r = self.nmap(*scan, FAKE_ICMP="blocked", FAKE_ROUTE="en0,gw")
        self.assertIn("behind a gateway", r.stderr)
        self.assertNotIn("Local Network", r.stderr)
        self.assertIn("marks no host missing", r.stderr)

    def test_empty_arp_table_is_no_probe(self):
        home = self.h.site(self.h.load_config(self.d), "home")
        self.h.write_site_part(self.h.network_file(self.d), home, {"hosts": {
            "10.0.0.20": {"ip": "10.0.0.20", "discovered_by": ["arp"]}}})
        r = self.nmap("10.0.0.0/24", "--site", "home", "--arp", FAKE_ROUTE="en0", FAKE_ARP="", FAKE_PYTHON=self.CLT,
                      FAKE_LN_APP=json.dumps(self.CLAUDE_CODE))
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertIn("ARP is left out of this sweep's probes", r.stderr)
        self.assertIn("(ICMP: 2)", r.stdout)
        self.assertNotIn("missing_since", self.hosts()["10.0.0.20"])              # only ARP saw it, ARP not read
        self.assertEqual(self.hosts()["10.0.0.20"]["discovered_by"], ["arp"])

    def test_hint(self):
        import nmap_scan as n
        head = "nmap_scan: the ARP table has no entry on en0, not even the router's."
        with unittest.mock.patch.object(n.sys, "executable", self.CLT):
            text = n.local_network_hint(head, app=self.CLAUDE_CODE)
            self.assertNotIn("/usr/bin/python3", text)
            self.assertIn("Turn it on in System Settings > Privacy & Security > Local Network, then restart Claude "
                          "Code", text)
            text = n.local_network_hint(head, icmp_answered=True, app={**self.CLAUDE_CODE, "allowed": True})
            self.assertIn("macOS lists Claude Code (com.anthropic.claude-code) as allowed", text)
            self.assertNotIn("Turn it on", text)
            text = n.local_network_hint(head, app={})                          # no app found
            self.assertIn("probably blocks the app this runs in and every program", text)
        with unittest.mock.patch.object(n.sys, "executable", "/opt/homebrew/bin/python3.13"):
            text = n.local_network_hint(head, app=self.CLAUDE_CODE)
            self.assertIn("This Python (/opt/homebrew/bin/python3.13) may need the permission itself", text)
            self.assertIn("re-run with the system Python: /usr/bin/python3", text)
            text = n.local_network_hint(head, icmp_answered=True, app=self.CLAUDE_CODE)   # #135: only that helps
            self.assertIn("macOS still hides the ARP table", text)


IFCONFIG_MAC = """lo0: flags=8049<UP,LOOPBACK,RUNNING,MULTICAST> mtu 16384
\tinet 127.0.0.1 netmask 0xff000000
\tinet6 ::1 prefixlen 128
en0: flags=8863<UP,BROADCAST,SMART,RUNNING,SIMPLEX,MULTICAST> mtu 1500
\toptions=50b<RXCSUM,TXCSUM,VLAN_HWTAGGING,AV,CHANNEL_IO>
\tether 0:0:5e:0:53:1
\tinet6 fe80::1c2d:3e4f:5a6b:7c8d%en0 prefixlen 64 secured scopeid 0xe
\tinet {en0} netmask 0xffffff00 broadcast 10.0.0.255
\tinet6 2001:db8::5 prefixlen 64 autoconf secured
\tstatus: active
en1: flags=8863<UP,BROADCAST,SMART,RUNNING,SIMPLEX,MULTICAST> mtu 1500
\tether 02:00:5e:00:53:02
\tinet 192.0.2.40 netmask 0xffffff00 broadcast 192.0.2.255
awdl0: flags=8863<UP,BROADCAST,SMART,RUNNING,PROMISC,SIMPLEX,MULTICAST> mtu 1500
\tether 02:00:5e:00:53:03
\tinet6 fe80::1%awdl0 prefixlen 64 scopeid 0x10
utun3: flags=8051<UP,POINTOPOINT,RUNNING,MULTICAST> mtu 1380
\tinet 198.51.100.7 --> 198.51.100.7 netmask 0xffffffff
"""


class NmapThisHostTests(unittest.TestCase):  # GitHub issue #250: the scanning Mac's own addresses
    setUp = PerSiteScanTests.setUp
    nmap = PerSiteScanTests.nmap
    MAC = "00:00:5E:00:53:01"

    def test_parse_ifconfig(self):
        import nmap_scan as n
        self.assertEqual(n.parse_ifconfig(IFCONFIG_MAC.format(en0="10.0.0.8")), {
            "10.0.0.8": {"iface": "en0", "mac": self.MAC}, "2001:db8::5": {"iface": "en0", "mac": self.MAC},
            "192.0.2.40": {"iface": "en1", "mac": "02:00:5E:00:53:02"},
            "198.51.100.7": {"iface": "utun3", "mac": None}})                     # no loopback or link-local
        linux = ("eth0: flags=4163<UP,BROADCAST,RUNNING,MULTICAST>  mtu 1500\n"
                 "        inet 192.0.2.9  netmask 255.255.255.0  broadcast 192.0.2.255\n"
                 "        ether 00:00:5e:00:53:09  txqueuelen 1000  (Ethernet)\n"
                 "eth1      Link encap:Ethernet  HWaddr 00:00:5E:00:53:0A\n"
                 "          inet addr:192.0.2.10  Bcast:192.0.2.255  Mask:255.255.255.0\n")
        self.assertEqual(n.parse_ifconfig(linux), {"192.0.2.9": {"iface": "eth0", "mac": "00:00:5E:00:53:09"},
                                                   "192.0.2.10": {"iface": "eth1", "mac": "00:00:5E:00:53:0A"}})
        self.assertEqual(n.parse_ifconfig(""), {})

    def hosts(self):
        return self.h.site_part(self.h.network_file(self.d), self.h.site(self.h.load_config(self.d), "home"))["hosts"]

    def test_scan_marks_this_mac(self):
        net, home = self.h.network_file(self.d), self.h.site(self.h.load_config(self.d), "home")
        self.h.write_site_part(net, home, {"hosts": {"10.0.0.8": {"ip": "10.0.0.8", "discovered_by": ["icmp"]}}})
        r = self.nmap("10.0.0.0/24", "--site", "home", FAKE_ICMP="10.0.0.5,10.0.0.8",
                      FAKE_IFCONFIG=IFCONFIG_MAC.format(en0="10.0.0.8"))
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertIn("This Mac (scanner): 10.0.0.8 (en0)", r.stdout)
        h = self.hosts()["10.0.0.8"]
        self.assertEqual((h["this_host"], h["mac"]), ({"iface": "en0", "mac": self.MAC}, self.MAC))
        self.assertNotIn("this_host", self.hosts()["10.0.0.5"])
        # a new DHCP lease: the mark moves, the old record keeps the MAC and goes missing
        r = self.nmap("10.0.0.0/24", "--site", "home", FAKE_ICMP="10.0.0.5",
                      FAKE_IFCONFIG=IFCONFIG_MAC.format(en0="10.0.0.5"))
        self.assertEqual(r.returncode, 0, r.stderr)
        hosts = self.hosts()
        self.assertEqual(hosts["10.0.0.5"]["this_host"], {"iface": "en0", "mac": self.MAC})
        self.assertNotIn("this_host", hosts["10.0.0.8"])
        self.assertEqual(hosts["10.0.0.8"]["mac"], self.MAC)
        self.assertIn("missing_since", hosts["10.0.0.8"])

        r = run("drift_report.py", cwd=self.d)
        self.assertEqual(r.returncode, 0, r.stderr)
        drift = r.stdout.split("## Network devices not in managed inventory")[1].split("\n## ")[0]
        self.assertIn("This Mac (scanner), its own addresses (1):\n\n- 10.0.0.5 — this Mac (scanner), en0", drift)
        self.assertIn("- 10.0.0.8 — missing since", drift)
        self.assertIn("— earlier address of this Mac (scanner)", drift)
        self.assertIn("None.", drift)                                             # no unknown device
        r = run("overview.py", "--out", "-", "--no-ansible", cwd=self.d)
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertIn("| 10.0.0.5 | this Mac (scanner), en0 | its own interfaces |", r.stdout)
        self.assertIn("| 10.0.0.8 | earlier address of this Mac (scanner) | its own interfaces |", r.stdout)
        self.assertNotIn("nothing names, not answering", r.stdout)

        hosts["10.0.0.8"]["missing_since"] = "2026-01-02T03:04:05+00:00"
        self.h.write_site_part(net, home, {"hosts": hosts})
        r = self.nmap("--forget-missing", "1", "--dry-run", "--site", "home", FAKE_IFCONFIG="")
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertIn("10.0.0.8", r.stdout)
        self.assertIn("— earlier address of this Mac (scanner)", r.stdout)         # by the MAC this_host recorded
        # another device answers at the Mac's earlier address: the Mac's MAC goes
        r = self.nmap("10.0.0.0/24", "--site", "home", FAKE_ICMP="10.0.0.5,10.0.0.8",
                      FAKE_IFCONFIG=IFCONFIG_MAC.format(en0="10.0.0.5"))
        self.assertNotIn("mac", self.hosts()["10.0.0.8"])


class NmapInterfaceTests(unittest.TestCase):  # issue 18
    def setUp(self):
        sys.path.insert(0, str(ROOT / "skills/homelab-manager/scripts"))
        import nmap_scan
        self.n = nmap_scan

    def test_parse_route(self):
        direct = "   route to: 10.0.10.5\ndestination: 10.0.10.0\n  interface: en0\n      flags: <UP,DONE,CLONING>\n"
        routed = "   route to: 10.0.20.5\n    gateway: 10.0.10.1\n  interface: en0\n      flags: <UP,GATEWAY,DONE,STATIC>\n"
        self.assertEqual(self.n.parse_route(direct), ("en0", False))
        self.assertEqual(self.n.parse_route(routed), ("en0", True))
        self.assertEqual(self.n.parse_route(""), (None, False))

    def test_probe_ip(self):
        self.assertEqual(self.n.probe_ip("10.0.10.0/24"), "10.0.10.1")
        self.assertEqual(self.n.probe_ip("10.0.10.5"), "10.0.10.5")
        self.assertEqual(self.n.probe_ip("10.0.10.20-30"), "10.0.10.21")

    def _xml(self, hosts):
        rows = "".join(f'<host><status state="up" reason="{r}"/><address addr="{ip}" addrtype="ipv4"/>'
                       + (f'<address addr="{m}" addrtype="mac"/>' if m else "") + "</host>" for ip, r, m in hosts)
        p = Path(tempfile.mkdtemp()) / "s.xml"
        p.write_text(f"<nmaprun>{rows}</nmaprun>")
        return p

    def test_proxy_arp_detected(self):
        same = [(f"10.0.10.{i}", "arp-response", "AA:BB:CC:00:00:01") for i in range(1, 40)]
        self.assertEqual(self.n.proxy_arp_mac(self._xml(same)), "aa:bb:cc:00:00:01")
        real = [(f"10.0.10.{i}", "arp-response", f"AA:BB:CC:00:00:{i:02x}") for i in range(1, 40)]
        self.assertIsNone(self.n.proxy_arp_mac(self._xml(real)))
        few = same[:5]
        self.assertIsNone(self.n.proxy_arp_mac(self._xml(few)))
        nomac = [(f"10.0.10.{i}", "syn-ack", None) for i in range(1, 40)]
        self.assertIsNone(self.n.proxy_arp_mac(self._xml(nomac)))

    def test_live_hosts(self):
        db = {"hosts": {"10.0.10.5": {}, "10.0.10.40": {}, "10.0.11.2": {}, "fe80::1": {}}}
        self.assertEqual(self.n.live_hosts(db, ["10.0.10.0/24"]), ["10.0.10.5", "10.0.10.40"])
        self.assertEqual(self.n.live_hosts(db, ["10.0.10.1-10"]), ["10.0.10.5"])

    def test_merge_guesses_from_all_scans(self):  # issue 21
        ports = [{"port": 22, "service": "ssh", "product": "OpenSSH Debian"},
                 {"port": 3128, "service": "http", "product": "Proxmox VE spiceproxy"}]
        svc = self.n.merge_host({}, {"ip": "10.0.10.2", "os": [], "ports": ports}, "services", "t1")
        self.assertEqual(svc["device_type_guess"], "hypervisor")
        os_scan = self.n.merge_host(svc, {"ip": "10.0.10.2", "os": [{"name": "Linux 6.x"}], "ports": ports}, "os", "t2")
        self.assertEqual(os_scan["device_type_guess"], "hypervisor")
        again = self.n.merge_host(os_scan, {"ip": "10.0.10.2", "os": [], "ports": ports[:1]}, "services", "t3")
        self.assertEqual(again["os"], [{"name": "Linux 6.x"}])   # earlier OS evidence kept and used
        ping = self.n.merge_host(os_scan, {"ip": "10.0.10.2", "os": [], "ports": []}, "ping", "t4")
        self.assertEqual(ping["device_type_guess"], "hypervisor")
        self.assertEqual(ping["first_seen"], "t1")

    def test_answer_clears_missing_mark(self):  # GitHub issue #127
        back = self.n.merge_host({"ip": "10.0.10.2", "missing_since": "t1"}, {"ip": "10.0.10.2", "os": [], "ports": []},
                                 "ping", "t2")
        self.assertNotIn("missing_since", back)
        db = {"hosts": {"10.0.10.5": {}, "10.0.10.6": {"missing_since": "t0"}, "10.0.10.1": {}, "10.0.11.2": {}}}
        gone = self.n.mark_missing(db, ["10.0.10.0/24"], [self.n.ipaddress.ip_network("10.0.10.1/32")], {"10.0.10.5"}, "t3")
        self.assertEqual(gone, ["10.0.10.6"])
        self.assertEqual(db["hosts"]["10.0.10.6"]["missing_since"], "t0")

    # GitHub issue #28: the gateway's OS fingerprint mustn't turn a Debian VM behind it into `network`
    GW_OS = [{"name": "Linux 4.15 - 5.19", "accuracy": 92}, {"name": "MikroTik RouterOS 7.2 - 7.14 (Linux 5.6.3)",
             "accuracy": 91}, {"name": "OpenWrt 21.02 (Linux 5.4)", "accuracy": 90}]

    def _vm(self, **kw):
        return {"ip": "10.0.20.11", "os": [dict(o) for o in self.GW_OS], **kw,
                "ports": [{"port": 22, "service": "ssh", "product": "OpenSSH", "version": "10.0p2 Debian 7+deb13u4"},
                          {"port": 8080, "service": "http", "product": "Apache Tomcat", "version": None}]}

    def test_debian_banner_beats_borrowed_routeros_guess(self):
        self.assertEqual(self.n.guess_type(self._vm()), "linux")
        self.assertEqual(self.n.guess_type(self._vm(os_suspect=["10.0.20.1"])), "linux")

    def test_ostype_and_windows_banner(self):
        h = {"os": [{"name": "MikroTik RouterOS 7"}], "os_suspect": ["10.0.20.1"],
             "ports": [{"port": 135, "service": "msrpc", "product": "Microsoft Windows RPC", "ostype": "Windows"}]}
        self.assertEqual(self.n.guess_type(h), "windows")
        self.assertEqual(self.n.banner_os({"product": "Apache httpd", "version": "2.4.62", "ostype": "Linux"}), "linux")
        self.assertIsNone(self.n.banner_os({"product": "OpenSSH", "version": "9.6"}))

    def test_mac_with_airplay_is_macos_not_camera(self):  # GitHub issue #121
        mac = {"ports": [{"port": 22, "service": "ssh", "product": "OpenSSH", "version": "10.5"},
                         {"port": 88, "service": "tcpwrapped"}, {"port": 5000, "service": "rtsp"},
                         {"port": 5900, "service": "vnc", "product": "Apple remote desktop vnc", "ostype": "Mac OS X"},
                         {"port": 7000, "service": "rtsp"}]}
        self.assertEqual(self.n.guess_type(mac), "macos")
        self.assertEqual(self.n.banner_os({"product": "Apple remote desktop vnc", "ostype": "Mac OS X"}), "macos")
        self.assertIsNone(self.n.banner_os({"product": "Cisco IOS XR sshd"}))
        cam = {"ports": [{"port": 554, "service": "rtsp"}, {"port": 8554, "service": "rtsp"}]}
        self.assertEqual(self.n.guess_type(cam), "camera")
        hik = {"ports": [{"port": 22, "service": "ssh", "product": "OpenSSH"}, {"port": 554, "service": "rtsp"},
                         {"port": 80, "service": "http", "product": "Hikvision IP camera httpd"}]}
        self.assertEqual(self.n.guess_type(hik), "camera")

    def test_airplay_speaker_is_not_camera_or_network(self):  # GitHub issue #130
        speaker = {"ports": [{"port": 53, "service": "domain", "product": "dnsmasq"},
                             {"port": 5000, "service": "rtsp"}, {"port": 7000, "service": "rtsp"},
                             {"port": 49152, "service": "tcpwrapped"},
                             {"port": 49153, "service": "bandwidth-test", "product": "MikroTik bandwidth-test server"}]}
        self.assertEqual(self.n.guess_type(speaker), "media")                    # Apple, no Mac (#132)
        ports = [p["port"] for p in self.n.evidence_ports(speaker["ports"])]
        self.assertEqual(sorted(ports), [53, 7000])                              # the dynamic range doesn't count
        self.assertEqual(self.n.evidence_ports([{"port": 5000, "service": "rtsp"}]),
                         [{"port": 5000, "service": "rtsp"}])                    # one rtsp port alone stays rtsp
        btest = {"ports": [{"port": 2000, "service": "bandwidth-test", "product": "MikroTik bandwidth-test server"}]}
        self.assertEqual(self.n.guess_type(btest), "network")                   # on its own port it still counts

    def test_smart_home_devices(self):  # GitHub issue #132
        g = self.n.guess_type
        web = [{"port": 80, "service": "http"}]
        lwip = [{"name": "lwIP 1.4.1 - 2.0.3", "accuracy": 95}]
        self.assertEqual(g({"ports": web, "os": lwip}), "iot")                          # a plug, no MAC (routed)
        self.assertEqual(g({"vendor": "TP-Link Systems", "ports": web, "os": lwip}), "iot")  # beats the vendor
        self.assertEqual(g({"vendor": "TP-Link Systems", "ports": web}), "iot/network")   # can't tell
        self.assertEqual(g({"vendor": "TP-Link Technologies", "ports": web + [{"port": 22, "service": "ssh"}]}),
                         "network")
        self.assertEqual(g({"vendor": "Netatmo", "ports": [{"port": 5001, "service": "commplex-link"}]}), "iot")
        self.assertEqual(g({"vendor": "Xiaomi Electronics,CO.", "ports": []}), "iot")
        self.assertEqual(g({"vendor": "Sonos", "ports": [{"port": 1400, "service": "http", "product": "Sonos upnpd"}]}),
                         "media")
        airplay = [{"port": 5000, "service": "rtsp"}, {"port": 7000, "service": "rtsp"}]
        ios = [{"name": "Apple iOS 16.0", "accuracy": 96}]
        self.assertEqual(g({"vendor": "Apple", "ports": airplay, "os": ios}), "media")   # HomePod, Apple TV
        self.assertEqual(g({"vendor": "Apple", "ports": [{"port": 62078, "service": "iphone-sync"}], "os": ios}),
                         "macos")                                                         # an iPhone stays
        self.assertEqual(g({"ports": airplay + [{"port": 445, "service": "microsoft-ds"}],
                            "os": [{"name": "Apple macOS 13", "accuracy": 95}]}), "macos")  # a Mac
        ssh = [{"port": 22, "service": "ssh", "product": "OpenSSH", "version": "9.2p1 Debian 2"}]
        for nic in ("Proxmox Server Solutions GmbH", "VMware", "QEMU virtual NIC"):     # a VM's NIC says nothing
            self.assertEqual(g({"vendor": nic, "ports": ssh}), "linux")
        merged = self.n.merge_host({"ip": "10.0.0.5", "mac": "BC:24:11:00:00:01", "mac_source": "router"},
                                   {"ip": "10.0.0.5", "mac": "BC:24:11:00:00:01"}, "ping", "2026-11-19T00:00:00+00:00")
        self.assertNotIn("mac_source", merged)                                            # nmap saw it itself

    def test_real_router_keeps_network(self):
        gw = {"os": [dict(o) for o in self.GW_OS], "os_suspect": ["10.0.20.11"],
              "ports": [{"port": 22, "service": "ssh", "product": "MikroTik RouterOS sshd"},
                        {"port": 8291, "service": "unknown", "product": None}]}
        self.assertEqual(self.n.guess_type(gw), "network")
        alone = {"os": [{"name": "MikroTik RouterOS 7.2 - 7.14 (Linux 5.6.3)"}],   # no banner says otherwise
                 "ports": [{"port": 22, "service": "ssh", "product": "OpenSSH"}]}
        self.assertEqual(self.n.guess_type(alone), "network")

    def test_flag_shared_os(self):
        hosts = [{"ip": "10.0.20.1", "os": list(self.GW_OS)}, {"ip": "10.0.20.11", "os": list(self.GW_OS)},
                 {"ip": "10.0.20.12", "os": [{"name": "Linux 6.x"}]}, {"ip": "10.0.20.13", "os": []}]
        self.n.flag_shared_os(hosts)
        self.assertEqual(hosts[0]["os_suspect"], ["10.0.20.11"])
        self.assertEqual(hosts[1]["os_suspect"], ["10.0.20.1"])
        self.assertIs(hosts[2]["os_suspect"], False)
        self.assertNotIn("os_suspect", hosts[3])
        # a later services scan (no OS) keeps the flag; a clean os scan clears it
        merged = self.n.merge_host(hosts[1], {"ip": "10.0.20.11", "os": [], "ports": []}, "services", "t")
        self.assertEqual(merged["os_suspect"], ["10.0.20.1"])
        clean = self.n.merge_host(merged, {"ip": "10.0.20.11", "os": [{"name": "Linux 6.x"}], "os_suspect": False,
                                           "ports": []}, "os", "t2")
        self.assertIs(clean["os_suspect"], False)

    def test_parse_xml_reads_ostype(self):
        p = Path(tempfile.mkdtemp()) / "o.xml"
        p.write_text('<nmaprun><host><status state="up"/><address addr="10.0.20.11" addrtype="ipv4"/><ports>'
                     '<port protocol="tcp" portid="22"><state state="open"/><service name="ssh" product="OpenSSH" '
                     'version="10.0p2 Debian 7+deb13u4" ostype="Linux"/></port></ports></host></nmaprun>')
        (h,) = self.n.parse_xml(p)
        self.assertEqual(h["ports"][0]["ostype"], "Linux")
        self.assertEqual(h["device_type_guess"], "linux")


FAKE_SSH = r'''#!/usr/bin/env python3
import json, os, sys
if "-G" in sys.argv:   # config lookup (GitHub issue #122): not a connection, not logged
    sys.stdout.write(os.environ.get("FAKE_SSH_G", "user admin\nidentityfile /nonexistent/id_ed25519\n"))
    sys.exit(0)
host = sys.argv[-3]
with open(os.environ["FAKE_SSH_LOG"], "a") as f:
    f.write(json.dumps(sys.argv[1:]) + "\n")
script = sys.stdin.read()
assert "hm_probe=1" in script and sys.argv[-2:] == ["sh", "-s"]
replies = {
    "10.0.20.11": "hm_probe=1\nhostname=db01.example.test\nkernel=Linux 4.18.0\nos_id=rocky\nos_version=8.10\n"
                  "os_like=rhel centos fedora\nos_name=Rocky Linux 8.10 (Green Obsidian)\nvirt=kvm\n"
                  "python_default=/usr/bin/python3 Python 3.6.8\npython=/usr/bin/python3 Python 3.6.8\n"
                  "python=/usr/bin/python3.12 Python 3.12.5\npython=/usr/libexec/platform-python Python 3.6.8\n",
    "10.0.20.20": "hm_probe=1\nhostname=pve2\nkernel=Linux 6.8.12-4-pve\nos_id=debian\nos_version=12\n"
                  "os_name=Debian GNU/Linux 12 (bookworm)\nproduct=pve-manager/8.3.1/fb48e850ef9dde27 (running kernel: 6.8)\n"
                  "virt=none\npython_default=/usr/bin/python3 Python 3.11.2\n",
}
if host == "10.0.20.12":
    sys.stderr.write("admin@10.0.20.12: Permission denied (publickey).\n")
    sys.exit(255)
if host == "10.0.20.15":
    sys.stdout.write("bad command name sh (line 1 column 1)\n")
    sys.exit(1)
if host == "10.0.20.16":   # Windows OpenSSH, PowerShell as the default shell (GitHub issue #331)
    sys.stderr.write("sh : The term 'sh' is not recognized as the name of a cmdlet, function, script file, or "
                     "operable program.\n    + FullyQualifiedErrorId : CommandNotFoundException\n")
    sys.exit(1)
if host == "10.0.20.18":   # cmd.exe
    sys.stderr.write("'sh' is not recognized as an internal or external command,\noperable program or batch file.\n")
    sys.exit(1)
sys.stdout.write(replies[host])
'''


FAKE_SSH_ADD = r'''#!/usr/bin/env python3
import os, sys
if os.environ.get("FAKE_AGENT_EMPTY") and os.environ.get("SSH_AUTH_SOCK") != os.environ.get("FAKE_AGENT_FULL_SOCK"):
    print("The agent has no identities.")
    sys.exit(1)
print("256 SHA256:abc admin@mac (ED25519)")
'''


class SshProbeTests(unittest.TestCase):  # issue 25
    def setUp(self):
        self.d = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, self.d)
        run("init_repo.py", str(self.d), "--components", "ansible,discovery", cwd=self.d)
        run("config_set.py", "network.authorized_ranges+=10.0.20.0/24", "network.excluded_hosts+=10.0.20.99",
            "defaults.admin_user=admin", cwd=self.d)
        ssh = lambda: [{"port": 22, "proto": "tcp", "service": "ssh", "product": "OpenSSH", "version": None}]
        hosts = {
            "10.0.20.11": {"ip": "10.0.20.11", "ports": ssh(), "os": [], "hostnames": [], "last_profile": "services"},
            "10.0.20.12": {"ip": "10.0.20.12", "ports": ssh(), "os": [], "hostnames": [], "last_profile": "services"},
            "10.0.20.13": {"ip": "10.0.20.13", "ports": [{"port": 80, "proto": "tcp"}], "last_profile": "services"},
            "10.0.20.14": {"ip": "10.0.20.14", "ports": [], "last_profile": "ping"},
            "10.0.20.15": {"ip": "10.0.20.15", "ports": ssh(), "os": [], "hostnames": [], "last_profile": "services"},
            "10.0.20.17": {"ip": "10.0.20.17", "ports": ssh(), "last_profile": "services"},
            "10.0.20.99": {"ip": "10.0.20.99", "ports": ssh(), "last_profile": "services"},
            "10.0.30.5": {"ip": "10.0.30.5", "ports": ssh(), "last_profile": "services"},
        }
        (self.d / "discovery/network.json").write_text(json.dumps({"hosts": hosts}))
        (self.d / "ansible/inventory/managed/hosts.yml").write_text(
            "all:\n  children:\n    linux:\n      hosts:\n        known:\n          ansible_host: 10.0.20.17\n")
        bin_ = self.d / "bin"
        bin_.mkdir()
        (bin_ / "ssh").write_text(FAKE_SSH)
        (bin_ / "ssh").chmod(0o755)
        (bin_ / "ssh-add").write_text(FAKE_SSH_ADD)
        (bin_ / "ssh-add").chmod(0o755)
        self.log = self.d / "ssh.log"
        self.env = {**os.environ, "PATH": f"{bin_}:{os.environ['PATH']}", "FAKE_SSH_LOG": str(self.log)}

    def probe(self, *args):
        return subprocess.run([sys.executable, str(SCRIPTS / "ssh_probe.py"), *args], cwd=self.d, env=self.env,
                              capture_output=True, text=True)

    def test_probes_ssh_hosts_in_range_and_merges(self):
        r = self.probe("10.0.20.0/24", "10.0.20.20")
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertIn("skip 10.0.20.13: no SSH seen on 22/tcp", r.stderr)
        self.assertIn("skip 10.0.20.14: only ping-scanned", r.stderr)
        self.assertIn("skip 10.0.20.17: already in the managed inventory", r.stderr)
        self.assertIn("skip 10.0.20.99: in network.excluded_hosts", r.stderr)
        self.assertNotIn("10.0.30.5", r.stderr + r.stdout)                          # not in the targets
        self.assertRegex(r.stdout, r"10\.0\.20\.11 +db01\.example\.test +Rocky Linux 8\.10.*3\.12\.5 \(python3 is 3\.6\.8\) +el8")
        self.assertIn("10.0.20.11 → /usr/bin/python3.12", r.stdout)
        self.assertIn("10.0.20.12       —                        auth failed", r.stdout)
        self.assertIn("10.0.20.15       —                        logged in, but `sh` did not run", r.stdout)
        self.assertRegex(r.stdout, r"10\.0\.20\.20 +pve2 +pve-manager.*proxmox_nodes")
        calls = [json.loads(l) for l in self.log.read_text().splitlines()]
        self.assertEqual(sorted(c[-3] for c in calls), ["10.0.20.11", "10.0.20.12", "10.0.20.15", "10.0.20.20"])
        for c in calls:
            self.assertIn("-T", c)
            self.assertIn("BatchMode=yes", c)
            self.assertIn("StrictHostKeyChecking=accept-new", c)
            kh = next(o for o in c if o.startswith("UserKnownHostsFile="))
            self.assertNotIn(".ssh", kh)                                            # throwaway known_hosts
            self.assertEqual(c[c.index("-l") + 1], "admin")                          # defaults.admin_user
        net = json.loads((self.d / "discovery/network.json").read_text())["sites"]["default"]["hosts"]
        self.assertEqual(net["10.0.20.20"]["device_type_guess"], "hypervisor")      # new host, from the probe
        self.assertEqual(net["10.0.20.11"]["ssh_probe"]["os_id"], "rocky")
        self.assertFalse(net["10.0.20.12"]["ssh_probe"]["ok"])
        self.assertNotIn("ssh_probe", net["10.0.20.13"])

    def test_windows_openssh_is_named(self):  # GitHub issue #331
        r = self.probe("10.0.20.16", "10.0.20.18", "10.0.20.15")
        self.assertEqual(r.returncode, 0, r.stderr)
        for ip in ("10.0.20.16", "10.0.20.18"):
            self.assertRegex(r.stdout, ip.replace(".", r"\.") + r" .*logged in, but the shell is PowerShell/cmd "
                             r"\(Windows OpenSSH: put it in the windows group; check-updates\.yml reads it\)")
        self.assertRegex(r.stdout, r"10\.0\.20\.15 .*no POSIX shell: network appliance\?")   # RouterOS: as before
        net = json.loads((self.d / "discovery/network.json").read_text())["sites"]["default"]["hosts"]
        self.assertEqual(net["10.0.20.16"]["device_type_guess"], "windows")
        self.assertEqual(net["10.0.20.15"]["ssh_probe"].get("os_name"), None)

    def test_empty_agent_says_no_key_loaded(self):  # GitHub issue #122
        env = {**self.env, "FAKE_AGENT_EMPTY": "1"}
        r = subprocess.run([sys.executable, str(SCRIPTS / "ssh_probe.py"), "10.0.20.12", "--no-write"], cwd=self.d,
                           env=env, capture_output=True, text=True)
        self.assertIn("warning: no SSH key to offer 1 host(s)", r.stderr)
        self.assertIn("auth failed (no SSH key loaded — ssh-add", r.stdout)
        self.assertNotIn("try --user", r.stdout)
        key = self.d / "id_ed25519"
        key.write_text("k")
        for extra in ({"FAKE_SSH_G": f"identityfile {key}\n"},                     # a key file on disk
                      {"FAKE_SSH_G": "identityagent ~/agent.sock\n",               # the agent ssh config names
                       "FAKE_AGENT_FULL_SOCK": os.path.expanduser("~/agent.sock")}):
            r = subprocess.run([sys.executable, str(SCRIPTS / "ssh_probe.py"), "10.0.20.12", "--no-write"],
                               cwd=self.d, env={**env, **extra}, capture_output=True, text=True)
            self.assertNotIn("warning: no SSH key", r.stderr, extra)
            self.assertIn("key not authorized for this user — try --user", r.stdout, extra)

    def test_draft_and_no_write(self):
        before = (self.d / "discovery/network.json").read_text()
        r = self.probe("10.0.20.11", "10.0.20.20", "--draft", "--no-write", "--user", "ops")
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertEqual((self.d / "discovery/network.json").read_text(), before)
        self.assertIn('    el8:\n      hosts:\n        db01:  # Rocky Linux 8.10 (Green Obsidian)\n'
                      '          ansible_host: "10.0.20.11"\n          ansible_user: "ops"\n'
                      '          ansible_python_interpreter: "/usr/bin/python3.12"', r.stdout)
        self.assertIn("    proxmox_nodes:", r.stdout)
        data = json.loads(subprocess.run(["yq", "-o=json", "."], input=r.stdout, capture_output=True, text=True).stdout)
        self.assertEqual(sorted(data["all"]["children"]), ["el8", "proxmox_nodes"])

    def test_site_and_user_from_inventory(self):  # issue 82
        r = run("config_set.py", "network.authorized_ranges+=10.0.30.0/24", "sites+={name: home}",
                "sites+={name: offsite, ranges: [10.0.30.0/24]}", cwd=self.d)
        self.assertEqual(r.returncode, 0, r.stderr)
        net = self.d / "discovery/network.json"
        home = json.loads(net.read_text())
        off = {"hosts": {"10.0.30.5": {"ip": "10.0.30.5", "ports": [], "last_profile": "services"}},
               "updated_at": "2026-11-01T00:00:00+00:00", "note": "x"}
        net.write_text(json.dumps({"sites": {"home": home, "offsite": off}}))
        (self.d / "ansible/inventory/managed/hosts.yml").write_text(
            "all:\n  children:\n    linux:\n      hosts:\n"
            "        known:\n          ansible_host: 10.0.20.17\n"
            "        far:\n          ansible_host: 10.0.30.5\n          ansible_user: ops\n"
            "    site_offsite:\n      hosts:\n        far:\n")
        r = self.probe("10.0.30.5", "10.0.20.11", "--include-managed")
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertIn("at site offsite as ops", r.stderr)
        self.assertIn("at site home as admin", r.stderr)
        users = {c[-3]: c[c.index("-l") + 1] for c in map(json.loads, self.log.read_text().splitlines())}
        self.assertEqual(users, {"10.0.30.5": "ops", "10.0.20.11": "admin"})   # inventory ansible_user, default
        parts = json.loads(net.read_text())["sites"]
        self.assertEqual(sorted(parts), ["home", "offsite"])
        self.assertEqual(parts["offsite"]["hosts"]["10.0.30.5"]["ssh_probe"]["user"], "ops")
        self.assertNotIn("ssh_probe", parts["home"]["hosts"]["10.0.30.5"])      # not filed under the default site
        self.assertIn("ssh_probe", parts["home"]["hosts"]["10.0.20.11"])
        r = self.probe("10.0.30.5", "--include-managed", "--site", "home", "--user", "root", "--no-write")
        self.assertIn("at site home as root", r.stderr)                         # --site and --user still win

    def test_inventory_name_is_probed_as_its_address(self):  # GitHub issue #204
        r = self.probe("known", "--no-write")
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertNotIn("already in the managed inventory", r.stderr)              # naming it asks for it
        self.assertEqual([c[-3] for c in map(json.loads, self.log.read_text().splitlines())], ["10.0.20.17"])
        r = self.probe("10.0.20.17", "--no-write")
        self.assertIn("skip 10.0.20.17: already in the managed inventory", r.stderr)  # an address still skips
        r = self.probe("ghost", "--no-write")
        self.assertEqual(r.returncode, 4)
        self.assertIn("'ghost' is not an IP, CIDR or a.b.c.x-y range, nor a managed inventory host", r.stderr)

    def test_no_interpreter_hint_when_the_inventory_sets_it(self):  # GitHub issue #206
        (self.d / "ansible/inventory/managed/hosts.yml").write_text(
            "all:\n  children:\n    linux:\n      hosts:\n        db01:\n          ansible_host: 10.0.20.11\n"
            "    el8:\n      hosts:\n        db01:\n      vars:\n        ansible_python_interpreter: /usr/bin/python3.12\n")
        r = self.probe("10.0.20.11", "--include-managed", "--no-write")
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertRegex(r.stdout, r"10\.0\.20\.11 .*3\.12\.5 \(inventory\)")
        self.assertNotIn("Set ansible_python_interpreter", r.stdout)

    def test_templated_inventory_user_is_skipped(self):  # issue 101
        (self.d / "ansible/inventory/managed/hosts.yml").write_text(
            "all:\n  vars:\n    ansible_user: \"{{ homelab_admin_user | default(omit) }}\"\n"
            "  children:\n    appliances:\n      hosts:\n        box:\n          ansible_host: 10.0.20.11\n")
        r = self.probe("10.0.20.11", "--include-managed", "--no-write")
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertNotIn("{{", r.stderr)
        users = [c[c.index("-l") + 1] for c in map(json.loads, self.log.read_text().splitlines())]
        self.assertEqual(users, ["admin"])                                       # defaults.admin_user

    def test_scope(self):
        r = self.probe("10.0.30.0/24")
        self.assertEqual(r.returncode, 4)
        self.assertIn("outside the authorized ranges", r.stderr)
        self.assertFalse(self.log.exists())

    def test_python_rules(self):
        sys.path.insert(0, str(SCRIPTS))
        import ssh_probe as p
        self.assertEqual(p.min_target_python((2, 16)), (3, 6))
        self.assertEqual(p.min_target_python((2, 17)), (3, 7))
        self.assertEqual(p.min_target_python((2, 21)), (3, 8))
        old = {"python_default": {"path": "/usr/bin/python3", "version": "3.6.8"},
               "pythons": [{"path": "/usr/bin/python3", "version": "3.6.8"}]}
        self.assertEqual(p.python_advice(old, (3, 8)), ("3.6.8 — too old, needs 3.8+", None))
        self.assertEqual(p.python_advice(old, (3, 6)), ("3.6.8 ok", None))
        el8 = {"python_default": {"path": "/usr/bin/python3", "version": "3.6.8"},       # GitHub issue #206
               "pythons": [{"path": "/usr/bin/python3", "version": "3.6.8"},
                           {"path": "/usr/bin/python3.12", "version": "3.12.5"}]}
        self.assertEqual(p.python_advice(el8, (3, 8)), ("3.12.5 (python3 is 3.6.8)", "/usr/bin/python3.12"))
        self.assertEqual(p.python_advice(el8, (3, 8), "/usr/bin/python3.12"), ("3.12.5 (inventory)", None))
        self.assertEqual(p.python_advice(el8, (3, 8), "/usr/bin/python3"),
                         ("3.12.5 (inventory's /usr/bin/python3 is 3.6.8)", "/usr/bin/python3.12"))
        self.assertEqual(p.python_advice(el8, (3, 8), "/opt/venv/bin/python"),
                         ("/opt/venv/bin/python (inventory, not checked)", None))
        self.assertEqual(p.python_advice(el8, (3, 8), "auto_silent")[1], "/usr/bin/python3.12")
        self.assertEqual(p.suggest_group({"os_id": "almalinux", "os_version": "9.4"}), "el9")
        self.assertEqual(p.suggest_group({"kernel": "FreeBSD 14.1-RELEASE", "os_freebsd": "14.1",
                                          "product": "pfSense 2.7.2"}), "appliances")
        self.assertEqual(p.suggest_group({"kernel": "FreeBSD 14.1-RELEASE", "os_freebsd": "14.1"}), "freebsd")


class SshProbeMergeTests(unittest.TestCase):  # GitHub issue #110
    def test_failure_keeps_last_good_facts(self):
        sys.path.insert(0, str(SCRIPTS))
        import ssh_probe
        good = {"ok": True, "hostname": "kvm1", "kernel": "Linux 5.10", "user": "root", "collected_at": "2026-01-01"}
        bad = {"ok": False, "error": "auth failed", "user": "admin", "collected_at": "2026-01-02"}
        kept = ssh_probe.merge_probe(good, bad)
        self.assertEqual(kept["hostname"], "kvm1")
        self.assertTrue(kept["ok"])
        self.assertEqual(kept["collected_at"], "2026-01-01")
        self.assertEqual((kept["last_error"], kept["last_error_at"], kept["last_error_user"]),
                         ("auth failed", "2026-01-02", "admin"))
        self.assertEqual(ssh_probe.merge_probe(kept, {**bad, "error": "x"})["last_error"], "x")
        self.assertEqual(ssh_probe.merge_probe(kept, good), good)            # a good probe clears the error
        self.assertEqual(ssh_probe.merge_probe(None, bad), bad)
        self.assertEqual(ssh_probe.merge_probe(bad, bad), bad)


class SshSafetyTests(unittest.TestCase):
    """Every ssh the scripts start forwards nothing, offers no password and takes the host after `--`."""

    def test_ssh_host(self):
        import hmlib
        self.assertEqual(hmlib.ssh_host(" pve1.home.arpa "), "pve1.home.arpa")
        for bad in ("-oProxyCommand=touch x", "", None, "a b", "host\n-o x"):
            with self.assertRaises(ValueError, msg=repr(bad)):
                hmlib.ssh_host(bad)

    def test_probe_command(self):
        import hmlib
        import ssh_probe
        cmd = ssh_probe.ssh_command("10.0.10.5", "root", 22, 5, "/tmp/kh")
        self.assertEqual(cmd[cmd.index("--") + 1:], ["10.0.10.5", "sh", "-s"])
        for opt in ("ForwardAgent=no", "ClearAllForwardings=yes", "PasswordAuthentication=no"):
            self.assertIn(opt, cmd)
        opts = [x for x in hmlib.SSH_SAFE_OPTS if x != "-o"]
        self.assertEqual(opts, [x for x in cmd if x in opts])

    def test_inventory_host_never_an_option(self):
        import lxd_snapshot
        import routeros_audit
        with unittest.mock.patch("subprocess.run") as run_:
            self.assertEqual(lxd_snapshot.ssh_run({"address": "-oProxyCommand=x"}, "true", 5)[0], 255)
            ok, why = routeros_audit.ssh_run("-oProxyCommand=x", "admin", 22, 5, "/system/resource/print")
            self.assertFalse(ok)
            self.assertIn("not a host name", why)
            run_.assert_not_called()


@unittest.skipUnless(shutil.which("ansible-playbook"), "needs ansible-playbook")
class FailedUnitsTaskTests(unittest.TestCase):  # GitHub issue #162: tasks/failed-units.yml, run against a fake systemctl
    PLAY = textwrap.dedent("""\
        - hosts: localhost
          connection: local
          gather_facts: false
          vars:
            failed_units_ignore: [ignored.service]
            hm_path: "{{ bin }}:{{ lookup('env', 'PATH') }}"
          tasks:
            - environment: {FAILED_FILE: "{{ bin }}/before", PATH: "{{ hm_path }}"}
              block:
                - ansible.builtin.include_tasks: tasks/failed-units.yml
                  vars: {failed_units_phase: before}
            - environment: {FAILED_FILE: "{{ bin }}/after", PATH: "{{ hm_path }}"}
              block:
                - ansible.builtin.include_tasks: tasks/failed-units.yml
                  vars: {failed_units_phase: after}
            - ansible.builtin.copy:
                dest: "{{ bin }}/result.json"
                content: "{{ {'new': hm_new_failed | sort, 'disabled': hm_new_failed_disabled | sort,
                              'msg': hm_failed_units_msg} | to_json }}"
        """)
    SYSTEMCTL = textwrap.dedent("""\
        #!/bin/sh
        case "$1" in
          list-units) cat "$FAILED_FILE" ;;
          show) [ "$5" = once.service ] && echo oneshot || echo simple ;;
          is-enabled) [ "$2" = nut-server.service ] && { echo disabled; exit 1; }; echo enabled ;;
        esac
        """)

    def setUp(self):
        self.d = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, self.d)
        (self.d / "tasks").mkdir()
        shutil.copy(SCRIPTS.parent / "assets/repo-template/ansible/playbooks/tasks/failed-units.yml", self.d / "tasks")
        (self.d / "t.yml").write_text(self.PLAY)
        for name, text in (("systemctl", self.SYSTEMCTL), ("journalctl", "#!/bin/sh\nexit 0\n")):
            (self.d / name).write_text(text)
            (self.d / name).chmod(0o755)
        (self.d / "before").write_text("old.service loaded failed failed Old\n")
        (self.d / "after").write_text("".join(f"{u} loaded failed failed x\n" for u in (
            "old.service", "ignored.service", "nut-server.service", "once.service", "web.service")))

    def play(self, *extra):
        r = subprocess.run(["ansible-playbook", "t.yml", "-e", f"bin={self.d}", *extra], cwd=self.d,
                           capture_output=True, text=True, timeout=300)
        out = json.loads((self.d / "result.json").read_text()) if (self.d / "result.json").exists() else None
        return r, out

    def test_fail_mode_stops_with_the_hints(self):  # patch-linux.yml's default, unchanged
        r, out = self.play()
        self.assertNotEqual(r.returncode, 0)
        self.assertIsNone(out)
        self.assertIn("New failed units:", r.stdout)
        self.assertIn("Oneshot (may fail on every boot", r.stdout)
        self.assertNotIn("ignored.service", r.stdout.split("New failed units:")[1])
        self.assertNotIn("old.service", r.stdout.split("New failed units:")[1])

    def test_report_mode_splits_disabled_and_takes_accepted_units(self):  # patch-proxmox-node.yml
        r, out = self.play("-e", "failed_units_mode=report", "-e", "failed_units_split_disabled=true",
                           "-e", "failed_units_accept=web.service")
        self.assertEqual(r.returncode, 0, r.stdout[-2000:])
        self.assertEqual(out["new"], ["once.service"])
        self.assertEqual(out["disabled"], ["nut-server.service"])
        self.assertTrue(out["msg"].startswith("New failed units: once.service. Oneshot"))
        r, out = self.play("-e", "failed_units_mode=report", "-e", "failed_units_split_disabled=true",
                           "-e", "failed_units_accept=web.service,once.service")
        self.assertEqual((out["new"], out["msg"]), ([], ""))


if __name__ == "__main__":
    unittest.main()
