"""Tests for routeros_audit.py."""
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
from helpers import ROOT, SCRIPTS, run, yq  # noqa: E402,F401

sys.path.insert(0, str(ROOT / "hooks"))
import guard  # noqa: E402,F401


FAKE_ROS_SSH = r'''#!/usr/bin/env python3
import json, os, re, sys
if "-G" in sys.argv:                       # ssh -G: the user from ssh config
    print("hostname " + sys.argv[-1] + "\nuser cfguser\nport 22"); sys.exit(0)
host, cmd = sys.argv[-2], sys.argv[-1]
with open(os.environ["FAKE_SSH_LOG"], "a") as f:
    f.write(json.dumps(sys.argv[1:]) + "\n")
if host == "10.0.0.9" or host in os.environ.get("FAKE_ROS_DOWN", "").split(","):
    sys.stderr.write("auditor@10.0.0.9: Permission denied (publickey).\n"); sys.exit(255)
chr_ = host == "10.0.0.2"
out = {
 "/system identity print without-paging": "  name: " + ("core-chr" if chr_ else "sw-rack") + "\n",
 "/system resource print without-paging": (
   "                   uptime: 3w2d4h\n                  version: " + ("7.15.3" if chr_ else "7.16.1") + " (stable)\n"
   "              free-memory: 400.0MiB\n             total-memory: 512.0MiB\n"
   "           free-hdd-space: " + ("80.0MiB" if chr_ else "3.1MiB") + "\n          total-hdd-space: 128.0MiB\n"
   "        architecture-name: " + ("x86_64" if chr_ else "arm") + "\n"
   "               board-name: " + ("CHR QEMU Standard PC (i440FX + PIIX, 1996)" if chr_ else "CRS326-24G-2S+") + "\n"),
 "/system routerboard print without-paging": "       routerboard: yes\n             model: CRS326-24G-2S+\n"
   "  current-firmware: 7.12\n  upgrade-firmware: 7.16.1\n",
 "/system package update print without-paging": "          channel: stable\n  installed-version: "
   + ("7.15.3" if chr_ else "7.16.1") + "\n     latest-version: 7.16.1\n",
 "/system license print without-paging": ("  system-id: abc\n      level: free\n  next-renewal-at: 2099-12-01 10:00:00\n"
   if chr_ else "  software-id: XYZ\n  level: 5\n"),
 "/interface print terse without-paging": " 0  R name=ether1 default-name=ether1 type=ether mtu=1500\n"
   " 1 X  name=ether2 default-name=ether2 type=ether mtu=1500\n",
 "/ip address print terse without-paging": " 0   address=10.0.0.1/24 network=10.0.0.0 interface=bridge\n",
 "/interface bridge print terse without-paging": " 0  R name=bridge vlan-filtering=yes comment=\"syntax error here\"\n",
 "/interface bridge vlan print terse without-paging": " 0   bridge=bridge vlan-ids=20 tagged=bridge,sfp1\n",
 "/interface vlan print terse without-paging": "",
 "/ip service print terse without-paging": (
   " 0   name=telnet port=23 address=\"\" vrf=main\n 1 X name=ftp port=21 address=\"\"\n"
   " 2   name=www port=80 address=10.0.0.0/24\n 3   name=ssh port=22 address=\"\"\n"),
 "/user print terse without-paging": " 0   name=admin group=full\n 1   name=auditor group=read\n",
 "/tool mac-server print without-paging": "  allowed-interface-list: " + ("MGMT" if chr_ else "all") + "\n",
 "/tool mac-server mac-winbox print without-paging": "  allowed-interface-list: MGMT\n",
 "/ip neighbor discovery-settings print without-paging": "  discover-interface-list: " + ("MGMT" if chr_ else "all")
   + "\n           protocol: cdp\n                     lldp\n",
 "/ip dhcp-server lease print terse without-paging": "" if chr_ else (
   " 0   address=10.0.0.40 mac-address=AA:BB:CC:00:00:01 host-name=LGwebOSTV comment=\"Living room TV\" status=bound\n"
   " 1 D address=10.0.0.41 mac-address=AA:BB:CC:00:00:02 host-name=\"ev';rm -rf ~;'charger\" status=bound\n"
   " 2 D address=10.0.0.99 mac-address=AA:BB:CC:00:00:03 host-name=phone status=bound\n"),
 "/ip arp print terse without-paging": " 0   address=10.0.0.42 mac-address=AA:BB:CC:00:00:02 interface=bridge\n",
 "/ip firewall filter print terse without-paging": "" if chr_ else (
   " 0    chain=input action=accept connection-state=established,related,untracked\n"
   " 1    chain=input action=drop connection-state=invalid\n"
   " 2    chain=input action=add-src-to-address-list protocol=tcp dst-port=1234 address-list=knock\n"
   " 3    chain=input action=accept protocol=tcp dst-port=22,8291 in-interface-list=MGMT\n"
   " 4    chain=input action=accept protocol=tcp dst-port=22 src-address-list=knock\n"
   " 5 X  chain=input action=accept protocol=tcp dst-port=22\n"
   " 6    chain=input action=accept protocol=icmp\n"
   " 7    chain=input action=accept protocol=tcp dst-port=80 src-address=10.0.0.0/24 comment=\"web ui\"\n"
   " 8    chain=input action=drop\n"
   " 9    chain=forward action=fasttrack-connection\n"),
 "/interface list member print terse without-paging": " 0   list=WAN interface=ether1\n 1   list=LAN interface=bridge\n",
 "/interface bridge port print terse without-paging": " 0   interface=ether2 bridge=bridge\n",
 "/system ntp client print without-paging": "  enabled: yes\n  mode: unicast\n",
 "/ip firewall nat print terse without-paging": "" if chr_ else (
   " 0    comment=web chain=dstnat action=dst-nat to-addresses=10.0.0.5 to-ports=443 protocol=tcp dst-port=443\n"),
}
flaky = os.environ.get("FAKE_ROS_FLAKY", "")   # "host:section": that section fails in the batch only (#131)
if cmd.startswith(':put "==hm:'):          # one session, every section after a marker (GitHub issue #131)
    for put, do in zip(*[iter(cmd.split("\n"))] * 2):
        section = re.fullmatch(r':put "==hm:(\w+)=="', put).group(1)
        inner = re.fullmatch(r':do \{ \[:parse "(.+)"\] \} on-error=\{ :put "==hm-error==" \}', do).group(1)
        print("==hm:" + section + "==")
        if inner not in out or (chr_ and "routerboard" in inner) or flaky == host + ":" + section:
            print("==hm-error==")
        else:
            sys.stdout.write(out[inner])
    sys.exit(0)
if cmd not in out or (chr_ and "routerboard" in cmd):
    print("bad command name routerboard (line 1 column 9)"); sys.exit(1)
sys.stdout.write(out[cmd])
'''


class RouterosAuditTests(unittest.TestCase):  # issue 26
    def setUp(self):
        sys.path.insert(0, str(SCRIPTS))
        import routeros_audit
        self.ra = routeros_audit
        self.d = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, self.d)
        run("init_repo.py", str(self.d), "--components", "ansible,appliances", cwd=self.d)
        inv = self.d / "ansible/inventory/managed"
        (inv / "hosts.yml").write_text("all:\n  children:\n    appliances:\n      children:\n        routeros:\n"
                                       "          hosts:\n            sw-rack:\n              ansible_host: 10.0.0.1\n"
                                       "            chr1:\n              ansible_host: 10.0.0.2\n")
        (inv / "group_vars/routeros.yml").write_text("ansible_user: auditor\n")
        (inv / "hosts.yml").write_text((inv / "hosts.yml").read_text() + "    linux:\n      hosts:\n"
                                       "        web1:\n          ansible_host: 10.0.0.5\n")
        bin_ = self.d / "bin"
        bin_.mkdir()
        (bin_ / "ssh").write_text(FAKE_ROS_SSH)
        (bin_ / "ssh").chmod(0o755)
        self.log = self.d / "ssh.log"
        self.env = {**os.environ, "PATH": f"{bin_}:{os.environ['PATH']}", "FAKE_SSH_LOG": str(self.log)}

    def audit(self, *args):
        return subprocess.run([sys.executable, str(SCRIPTS / "routeros_audit.py"), *args], cwd=self.d,
                              env=self.env, capture_output=True, text=True)

    def test_leases_propose_names_for_unknown_addresses(self):  # GitHub issue 100
        (self.d / "discovery").mkdir(exist_ok=True)
        (self.d / "discovery/network.json").write_text(json.dumps({"hosts": {
            ip: {"ip": ip, "device_type_guess": "camera"} for ip in ("10.0.0.5", "10.0.0.40", "10.0.0.42", "10.0.0.77")}}))
        r = self.audit("--group", "routeros", "--no-write")
        self.assertNotIn("dhcp-server", self.log.read_text())                  # only with --leases
        self.assertNotIn("Names for unknown", r.stdout)
        r = self.audit("--group", "routeros", "--leases", "--no-write")
        self.assertEqual(r.returncode, 0, r.stderr)
        out = r.stdout[r.stdout.index("## Names for unknown scanned addresses"):]
        self.assertIn("2 of 3 unknown scanned address(es) have a DHCP lease name", out)
        self.assertIn("| 10.0.0.40 | Living room TV | aa:bb:cc:00:00:01 | – | sw-rack lease comment | camera |", out)
        self.assertIn("| 10.0.0.42 | evrm -rf charger | aa:bb:cc:00:00:02 | – | sw-rack lease host-name (leased 10.0.0.41) |",
                      out)                                                     # by ARP MAC; quotes and ; dropped
        self.assertNotIn("10.0.0.77 |", out)
        self.assertNotIn("10.0.0.5 |", out)                                    # an inventory host
        cmd = out[out.index("```bash\n") + 8:out.rindex("```")]
        self.assertEqual(cmd.count("'"), 4)                                    # two single-quoted arguments, nothing else
        args = shlex.split(cmd.replace("python3 $HM/scripts/config_set.py", "").replace("\\\n", " "))
        self.assertEqual(args, ['discovery.ignore_unmanaged+={ip: 10.0.0.40, name: "Living room TV", mac: "aa:bb:cc:00:00:01"}',
                                'discovery.ignore_unmanaged+={ip: 10.0.0.42, name: "evrm -rf charger", mac: "aa:bb:cc:00:00:02"}'])
        r = run("config_set.py", *args, cwd=self.d)
        self.assertEqual(r.returncode, 0, r.stderr)
        r = self.audit("--group", "routeros", "--leases")
        self.assertIn("No lease names any of the 1 unknown scanned address(es).", r.stdout)
        saved = json.loads((self.d / "discovery/routeros.json").read_text())["devices"]
        self.assertFalse({"leases", "arp"} & {k for d in saved.values() for k in list(d) + list(d["errors"])})

    def test_leases_scoped_to_range_or_vlan(self):  # GitHub issue #137
        (self.d / "discovery").mkdir(exist_ok=True)
        f = self.d / "discovery/network.json"
        hosts = {ip: {"ip": ip, "mac": None, "vendor": None, "ports": [], "os": [], "device_type_guess": "unknown"}
                 for ip in ("10.0.0.40", "10.0.0.42", "10.0.0.99")}
        f.write_text(json.dumps({"hosts": hosts}))
        r = run("config_set.py", "network.vlans+={id: 40, name: IoT, cidr: 10.0.0.32/28}", cwd=self.d)
        self.assertEqual(r.returncode, 0, r.stderr)
        r = self.audit("--group", "routeros", "--leases", "--no-write")
        self.assertIn("Would give 3 scanned host(s) without a MAC", r.stderr)            # unscoped: all of them
        self.assertIn("| 10.0.0.99 | phone |", r.stdout)
        r = self.audit("--group", "routeros", "--leases-only", "--vlan", "iot")
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertIn("Gave 2 scanned host(s) in VLAN 40 IoT (10.0.0.32/28) without a MAC", r.stderr)
        self.assertNotIn("# RouterOS audit", r.stdout)                                     # no audit
        self.assertIn("Only inside VLAN 40 IoT (10.0.0.32/28) (--range/--vlan).", r.stdout)
        self.assertIn("2 of 2 unknown scanned address(es) have a DHCP lease name", r.stdout)
        self.assertNotIn("10.0.0.99", r.stdout)
        got = json.loads(f.read_text())["sites"]["default"]["hosts"]
        self.assertEqual(got["10.0.0.40"]["mac_source"], "router")
        self.assertIsNone(got["10.0.0.99"]["mac"])                                         # outside the VLAN
        self.assertFalse((self.d / "discovery/routeros.json").exists())                    # --leases-only
        sent = [json.loads(l)[-1] for l in self.log.read_text().splitlines()]
        self.assertIn("/ip dhcp-server lease print", sent[-1])
        self.assertNotIn("/ip service", sent[-1])                                          # only what it needs
        r = self.audit("sw-rack", "--leases-only", "--range", "10.0.0.96/28", "--no-write")   # by inventory name
        self.assertEqual(r.returncode, 0, r.stderr)
        call = json.loads(self.log.read_text().splitlines()[-1])
        self.assertEqual((call[-2], call[call.index("-l") + 1]), ("10.0.0.1", "auditor+ct512w"))
        self.assertIn("1 of 1 unknown scanned address(es)", r.stdout)
        self.assertIn("| 10.0.0.99 | phone |", r.stdout)
        r = self.audit("--group", "routeros", "10.0.0.1", "--leases-only", "--no-write")
        self.assertEqual(r.stderr.count("Inspecting 2 device(s)"), 1)                      # 10.0.0.1 = sw-rack, once
        r = self.audit("--group", "routeros", "--range", "10.0.0.0/24")
        self.assertEqual(r.returncode, 2)
        self.assertIn("--range and --vlan limit --leases", r.stderr)
        r = self.audit("--group", "routeros", "--leases", "--vlan", "cameras")
        self.assertEqual(r.returncode, 3)
        self.assertIn("--vlan 'cameras': no VLAN with that ID or name and a cidr", r.stderr)
        cfg = {"network": {"vlans": [{"id": 40, "name": "IoT", "cidr": "10.0.0.32/28", "site": "a"},
                                     {"id": 41, "name": "IoT", "cidr": "10.0.1.0/24", "site": "b"},
                                     {"id": 42, "name": "iot", "cidr": "10.0.2.0/24", "site": "b"}]},
               "sites": [{"name": "a", "ranges": ["10.0.0.0/24"]}, {"name": "b", "ranges": ["10.0.1.0/24"]}]}
        nets, labels = self.ra.scope_networks(cfg, ["192.0.2.0/25"], ["IoT"], ["a"])        # the device's site only
        self.assertEqual(labels, ["192.0.2.0/25", "VLAN 40 IoT (10.0.0.32/28)"])
        with self.assertRaisesRegex(self.ra.hmlib.ConfigError, "ambiguous .* at site b"):
            self.ra.scope_networks(cfg, [], ["iot"], ["a", None])                           # no site: every site
        self.assertEqual(self.ra.scope_networks(cfg, [], ["41"], [None])[1], ["VLAN 41 IoT (10.0.1.0/24)"])
        self.assertTrue(self.ra.in_scope("10.0.0.40", nets))
        self.assertFalse(self.ra.in_scope("10.0.1.7", nets))
        self.assertFalse(self.ra.in_scope("2001:db8::1", nets))
        self.assertTrue(self.ra.in_scope("2001:db8::1", []))

    def test_one_session_retry_and_incomplete_leases(self):  # GitHub issue #131
        (self.d / "discovery").mkdir(exist_ok=True)
        (self.d / "discovery/network.json").write_text(json.dumps({"hosts": {
            ip: {"ip": ip, "device_type_guess": "unknown"} for ip in ("10.0.0.40", "10.0.0.77")}}))
        self.env["FAKE_ROS_FLAKY"] = "10.0.0.1:nat"
        r = self.audit("--group", "routeros", "--leases", "--no-write", "10.0.0.9")
        self.assertEqual(r.returncode, 0, r.stderr)
        calls = [json.loads(l)[-2:] for l in self.log.read_text().splitlines()]
        self.assertEqual(sorted(h for h, c in calls if c.startswith(":put")), ["10.0.0.1", "10.0.0.2", "10.0.0.9"])
        self.assertEqual([c for h, c in calls if not c.startswith(":put")],
                         ["/ip firewall nat print terse without-paging"])     # only the failed section, alone
        self.assertNotIn("nat:", r.stdout)                                     # the retry read it
        out = r.stdout[r.stdout.index("## Names for unknown scanned addresses"):]
        self.assertIn("**Incomplete:**", out)
        self.assertIn("- 10.0.0.9: not reachable (auth failed", out)
        self.assertIn("1 of 2 unknown scanned address(es) have a DHCP lease name", out)

    def test_leases_give_routed_hosts_a_mac(self):  # GitHub issue #132
        (self.d / "discovery").mkdir(exist_ok=True)
        hosts = {"10.0.0.42": {"ip": "10.0.0.42", "mac": None, "vendor": None, "ports": [], "os": [],
                               "device_type_guess": "unknown"},
                 "10.0.0.40": {"ip": "10.0.0.40", "mac": None, "vendor": None, "ports": [], "os": []},
                 "10.0.0.41": {"ip": "10.0.0.41", "mac": "02:00:00:00:00:09", "vendor": None, "ports": [], "os": []}}
        f = self.d / "discovery/network.json"
        f.write_text(json.dumps({"hosts": hosts}))
        r = self.audit("--group", "routeros", "--leases", "--no-write")
        self.assertIn("Would give 2 scanned host(s) without a MAC", r.stderr)
        self.assertEqual(json.loads(f.read_text()), {"hosts": hosts})                   # --no-write: unchanged
        r = self.audit("--group", "routeros", "--leases")
        self.assertEqual(r.returncode, 0, r.stderr)
        got = json.loads(f.read_text())["sites"]["default"]["hosts"]
        self.assertEqual((got["10.0.0.42"]["mac"], got["10.0.0.42"]["mac_source"]), ("AA:BB:CC:00:00:02", "router"))
        self.assertEqual(got["10.0.0.40"]["mac"], "AA:BB:CC:00:00:01")                 # a bound lease
        self.assertEqual(got["10.0.0.41"]["mac"], "02:00:00:00:00:09")                 # nmap's own is kept
        self.assertNotIn("mac_source", got["10.0.0.41"])
        self.assertIn("device_type_guess", got["10.0.0.40"])
        proxy = [{"address": f"10.0.1.{i}", "mac-address": "00:0C:42:00:00:01", "_flags": "DC"} for i in range(20)]
        devs = [{"host": "r1", "arp": proxy + [{"address": "10.0.0.7", "mac-address": "70:ee:50:12:34:56"},
                                               {"address": "10.0.0.8", "_flags": "D"},
                                               {"address": "10.0.0.9", "mac-address": "70:ee:50:12:34:57", "_flags": "I"}],
                 "leases": [{"address": "10.0.0.7", "mac-address": "70:EE:50:00:00:99", "status": "bound"},
                            {"address": "10.0.0.10", "mac-address": "70:EE:50:00:00:10", "status": "waiting"}]}]
        self.assertEqual(self.ra.router_macs(devs), {"10.0.0.7": ("70:EE:50:12:34:56", "r1")})  # ARP wins; no proxy ARP

    def test_batch_fallbacks(self):  # GitHub issue #131
        ra = self.ra
        detail = "board-name: hEX\nversion: 7.20\n"
        seen = []
        def old_router(h, u, p, t, cmd):                                       # ignores the script: no markers
            seen.append(cmd)
            return True, detail
        dev = ra.collect("r1", "u", 22, 5, runner=old_router)
        self.assertTrue(dev["reachable"])
        self.assertEqual(len(seen), 1 + len(ra.COMMANDS))                      # the script, then one per command
        def lost_leases(h, u, p, t, cmd):
            if cmd.startswith(":put"):
                return True, "".join(f"==hm:{s}==\n" + ("==hm-error==\n" if s in ("leases", "arp") else detail)
                                     for s in {**ra.COMMANDS, **ra.LEASE_COMMANDS})
            return False, "auth failed (key not authorized for this user — --user?)"
        dev = ra.collect("r1", "u", 22, 5, runner=lost_leases, leases=True)
        self.assertEqual(sorted(dev["errors"]), ["arp", "leases"])
        self.assertEqual(ra.unread_tables([{**dev, "identity": {"name": "core"}}]),
                         ["core: leases, arp (auth failed (key not authorized for this user — --user?))"])
        report = ra.proposal_report([], 3, False, ra.unread_tables([dev]))
        self.assertIn("- r1: leases, arp", report)
        report = ra.proposal_report([], 3, True, ["r1: leases (timeout)"])
        self.assertIn("No lease read names any of the 3 unknown scanned address(es).", report)
        self.assertEqual(ra.proposal_report([], 3, True, []).count("Incomplete"), 0)

    def test_live_connection_is_not_a_second_service(self):
        dev = {"reachable": True, "services": [
            {"name": "api", "port": "8728", "_flags": ""},
            {"name": "api", "port": "8728", "_flags": "Dc", "local": "10.9.0.1", "remote": "10.9.0.5:50150"}]}
        texts = [t for _, t in self.ra.findings(dev)]
        self.assertEqual(sum("plain-text service `api`" in t for t in texts), 1)
        self.assertEqual(self.ra.plaintext_enabled(dev), ["api"])

    def test_service_ranges_on_724(self):  # GitHub issue #260: RouterOS 7.24 prints available-from
        def dev(field, value):
            return {"reachable": True, "errors": {}, "services": [
                {"name": n, "port": p, "_flags": "", field: value}
                for n, p in (("www-ssl", "443"), ("ssh", "22"), ("www", "80"))]}
        for field in ("address", "available-from"):
            with self.subTest(field=field):
                limited = dev(field, "192.0.2.0/24")
                self.assertEqual(self.ra.open_management(limited), [])
                f = {k: (s, t) for k, s, t in self.ra.keyed_findings(limited)}
                self.assertNotIn("www-ssl-any-address", f)
                self.assertEqual(f["plaintext-www"][0], "low")                   # limited: one step lower
                self.assertIn("limited to 192.0.2.0/24", f["plaintext-www"][1])
                self.assertFalse(self.ra.wide_open(limited))
                self.assertIsNone(self.ra.fix_hint(limited, "r1", {"plaintext-www"}))
                anywhere = dev(field, "")
                self.assertEqual(self.ra.open_management(anywhere), ["www-ssl", "ssh"])
                self.assertEqual({k: s for k, s, _ in self.ra.keyed_findings(anywhere)}["plaintext-www"], "medium")

    def test_flash_by_device_class(self):  # GitHub issue #112
        f = lambda free, total, **kw: self.ra.flash_finding(self.ra.size_bytes(free), self.ra.size_bytes(total),
                                                            free, total, **kw)
        self.assertIsNone(f("2992.0KiB", "16.0MiB"))                    # normal on 16 MiB flash
        self.assertEqual(f("300.0KiB", "16.0MiB")[0], "info")
        self.assertIsNone(f("700.0KiB", "16.0MiB"))
        self.assertEqual(f("700.0KiB", "16.0MiB", min_free=2**20)[0], "info")
        self.assertEqual(f("3.1MiB", "128.0MiB")[0], "low")
        self.assertIsNone(f("80.0MiB", "128.0MiB"))
        run("config_set.py", "routeros_audit.min_free_flash=1MiB", cwd=self.d)
        self.assertEqual(self.ra.min_free_flash(self.ra.hmlib.load_config(self.d)), 2**20)
        run("config_set.py", "routeros_audit.min_free_flash=lots", cwd=self.d)
        with self.assertRaises(self.ra.hmlib.ConfigError):
            self.ra.min_free_flash(self.ra.hmlib.load_config(self.d))

    def test_recompute_without_connecting(self):  # GitHub issue #112
        (self.d / "discovery").mkdir(exist_ok=True)
        (self.d / "discovery/routeros.json").write_text(json.dumps({"devices": {"10.0.0.7": {
            "reachable": True, "resource": {"free-hdd-space": "2.5MiB", "total-hdd-space": "16.0MiB"},
            "findings": [{"severity": "medium", "text": "low free flash: 2.5MiB of 16.0MiB"}]}}}))
        r = self.audit("--recompute")
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertEqual(json.loads((self.d / "discovery/routeros.json").read_text())["devices"]["10.0.0.7"]["findings"], [])
        self.assertFalse(self.log.exists() and self.log.read_text().strip())   # nothing collected

    def test_broken_routeros_json_is_kept(self):
        (self.d / "discovery").mkdir(exist_ok=True)
        f = self.d / "discovery/routeros.json"
        f.write_text('{"devices": {')
        r = self.audit("--recompute")
        self.assertEqual(r.returncode, 3)
        self.assertIn("routeros.json is not valid JSON", r.stderr)
        r = self.audit("--group", "routeros")                                  # checked before connecting
        self.assertEqual(r.returncode, 3)
        self.assertFalse(self.log.exists() and self.log.read_text().strip())
        self.assertEqual(f.read_text(), '{"devices": {')
        r = self.audit("--group", "routeros", "--no-write", "--jobs", "1")     # nothing to write: it runs
        self.assertEqual(r.returncode, 0, r.stderr)

    def test_parsers(self):
        rows = self.ra.parse_terse(' 0 X name=ftp port=21 address=""\n 1   name=ssh comment="a b=c"\nFlags: X\n')
        self.assertEqual(rows, [{"name": "ftp", "port": "21", "address": "", "_flags": "X"},
                                {"name": "ssh", "comment": "a b=c", "_flags": ""}])
        self.assertEqual(self.ra.parse_detail("   board-name: CRS326\n  version: 7.16 (stable)\n"),
                         {"board-name": "CRS326", "version": "7.16 (stable)"})
        wrapped = "  name: a\r\n        b\r\n        c\r\n        -\r\n        1\r\n"   # issue 70: no pty, width 1
        self.assertEqual(self.ra.parse_detail(wrapped), {"name": "abc-1"})
        wrapped = "  version: 7\n           .\n           1\n            \n           (\n  arch: arm\n"
        self.assertEqual(self.ra.parse_detail(wrapped), {"version": "7.1 (", "arch": "arm"})
        self.assertEqual(self.ra.parse_detail("                   uptime: 3w\n                  version: 7.16\n"),
                         {"uptime": "3w", "version": "7.16"})
        self.assertEqual(self.ra.size_bytes("3.1MiB"), 3.1 * 2**20)
        self.assertEqual(self.ra.size_bytes("1024KiB"), 2**20)
        self.assertEqual(self.ra.parse_date("dec/01/2026 10:00:00"), self.ra.dt.date(2026, 12, 1))
        self.assertEqual(self.ra.parse_date("2026-12-01 10:00:00"), self.ra.dt.date(2026, 12, 1))

    def test_group_audit(self):
        r = self.audit("--group", "routeros", "10.0.0.9")
        self.assertEqual(r.returncode, 0, r.stderr)
        calls = [json.loads(l) for l in self.log.read_text().splitlines()]
        for c in calls:
            self.assertIn("-T", c)                                                   # no pty: raw-style hang
            self.assertIn("BatchMode=yes", c)
            if c[-2] != "10.0.0.9":
                self.assertEqual(c[c.index("-l") + 1], "auditor+ct512w")              # from group_vars/routeros.yml
            else:
                self.assertEqual(c[c.index("-l") + 1], "cfguser+ct512w")              # given directly: ssh -G
            for line in c[-1].split("\n"):                                          # read-only
                self.assertRegex(line, r'^(:put "==hm:\w+=="|:do \{ \[:parse "/[a-z /-]+ print( terse)? without-paging"\] '
                                       r'\} on-error=\{ :put "==hm-error==" \})$')
        self.assertEqual(sorted(c[-2] for c in calls), ["10.0.0.1", "10.0.0.2", "10.0.0.9"])  # one session each (#131)
        out = r.stdout
        self.assertIn("| 10.0.0.1 | sw-rack | CRS326-24G-2S+ | 7.16.1 (stable) | 7.12 | 3.1MiB |", out)
        self.assertIn("| 10.0.0.2 | core-chr | CHR QEMU", out)
        self.assertIn("**Version drift:** 7.15.3: 10.0.0.2 (behind); 7.16.1: 10.0.0.1", out)
        sw = out[out.index("## 10.0.0.1"):out.index("## 10.0.0.2")]
        self.assertIn("**high** — plain-text service `telnet` enabled (port 23, from any address): disable it and use ssh", sw)
        self.assertIn("**low** — plain-text service `www` enabled (port 80, limited to 10.0.0.0/24): disable it and use www-ssl · `plaintext-www`\n", sw)
        self.assertNotIn("`ftp`", sw)                                                 # disabled (X flag)
        self.assertIn("RouterBOOT firmware 7.12 is behind 7.16.1", sw)
        self.assertIn("**low** — low free flash: 3.1MiB of 128.0MiB", sw)
        self.assertIn("default user `admin` is enabled", sw)
        self.assertIn("- Fix: `ansible-playbook playbooks/routeros-disable-services.yml -l sw-rack "   # GitHub #79
                      "-e '{\"routeros_disable_services\": [\"telnet\", \"www\"]}' --check`", sw)
        self.assertIn("-l chr1 ", out[out.index("## 10.0.0.2"):])
        self.assertIn("**low** — `ssh` reachable from any address (port 22): limit it to the management network "   # #80
                      "(IPv4 input firewall for port 22: accept in-interface-list=MGMT; accept src-address-list=knock; "
                      "drop the rest) · `ssh-any-address`", sw)                                     # GitHub #138
        self.assertIn("at least limit it to the management network (IPv4 input firewall for port 23: drop the rest)", sw)
        self.assertIn("(IPv4 input firewall for port 22: no rule: accepted)", out[out.index("## 10.0.0.2"):])
        self.assertIn("**medium** — MAC server (MAC Telnet) on all interfaces", sw)
        self.assertIn("**low** — neighbour discovery (MNDP/CDP/LLDP) on all interfaces", sw)
        self.assertNotIn("MAC Winbox on all", sw)
        self.assertIn("- Limit: `ansible-playbook playbooks/routeros-restrict-management.yml -l sw-rack --check`", sw)
        self.assertIn("- Upgrade: `ansible-playbook playbooks/routeros-routerboot-upgrade.yml -l sw-rack --check`", sw)  # #140
        self.assertIn("`playbooks/routeros-routerboot-upgrade.yml` (stages it and reboots: approval) · `routerboot-7.16.1`", sw)
        self.assertNotIn("routeros-routerboot-upgrade.yml -l chr1", out)                           # CHR: no RouterBOOT
        self.assertNotIn("on all interfaces", out[out.index("## 10.0.0.2"):out.index("## 10.0.0.9")])
        live = {"services": [{"name": "ssh", "_flags": "D", "remote": "10.0.0.7:5000"},
                             {"name": "ssh", "_flags": "", "address": "10.0.99.0/24"},
                             {"name": "winbox", "_flags": "", "address": ""}, {"name": "api-ssl", "_flags": "X"}]}
        self.assertEqual(self.ra.open_management(live), ["winbox"])          # live connections and limited ones don't count
        self.assertNotIn("- Fix:", out[out.index("## 10.0.0.9"):])                   # not inspected
        dev = {"services": [{"name": "api", "_flags": ""}, {"name": "ssh", "_flags": ""}]}
        self.assertIn("add the device to the `routeros` group", self.ra.fix_hint(dev, None))
        self.assertIn('["api"]', self.ra.fix_hint(dev, "r1"))
        self.assertIsNone(self.ra.fix_hint({"services": [{"name": "api", "_flags": "X"}]}, "r1"))
        dev = {"reachable": True, "errors": {}, "resource": {"version": "7.16.1"},      # patterns (GitHub issue #222)
               "services": [{"name": n, "_flags": ""} for n in ("telnet", "www", "ssh")]}
        got = {f["key"]: f for f in self.ra.device_findings(dev, {"plaintext-*", "ssh-*"})}
        self.assertNotIn("accepted", got["plaintext-telnet"])                            # high: needs its exact key
        self.assertEqual(got["plaintext-www"]["accepted_by"], "plaintext-*")
        self.assertTrue(got["ssh-any-address"]["accepted"])
        hint = self.ra.fix_hint(dev, "r1", {k for k, f in got.items() if f.get("accepted")})
        self.assertIn('["telnet"]', hint)
        chr_ = out[out.index("## 10.0.0.2"):]
        self.assertIn("RouterOS 7.16.1 available on channel stable (installed 7.15.3", chr_)
        self.assertIn("CHR licence level `free`", chr_)
        self.assertNotIn("routerboard", chr_)
        self.assertIn("## 10.0.0.9\n- **high** — not inspected: auth failed", out)
        db = json.loads((self.d / "discovery/routeros.json").read_text())["devices"]
        self.assertEqual(sorted(db), ["10.0.0.1", "10.0.0.2", "10.0.0.9"])
        self.assertEqual(db["10.0.0.1"]["bridges"][0]["vlan-filtering"], "yes")      # comment didn't look like an error
        self.assertEqual(db["10.0.0.1"]["bridge_vlans"][0]["tagged"], "bridge,sfp1")

    def test_accepted_findings(self):  # GitHub issue #138
        inv = self.d / "ansible/inventory/managed"
        (inv / "host_vars").mkdir(exist_ok=True)
        (inv / "host_vars/sw-rack.yml").write_text(
            "routeros_audit_accept: [SSH-any-address, default-admin, plaintext-telnet, winbox-any-address]\n")
        r = self.audit("--group", "routeros")
        self.assertEqual(r.returncode, 0, r.stderr)
        sw = r.stdout[r.stdout.index("## 10.0.0.1"):r.stdout.index("## 10.0.0.2")]
        self.assertNotIn("**high** — plain-text service `telnet`", sw)
        self.assertNotIn("default user `admin`", sw)
        self.assertIn("- Accepted (routeros_audit_accept): `plaintext-telnet` (high), `ssh-any-address` (low), "
                      "`default-admin` (low)", sw)
        self.assertIn("not found any more (remove them?): `winbox-any-address`", sw)
        self.assertIn('"routeros_disable_services": ["www"]', sw)                      # telnet accepted: not fixed
        self.assertIn("| 10.0.0.1 | sw-rack | CRS326-24G-2S+ | 7.16.1 (stable) | 7.12 | 3.1MiB | 5 |", r.stdout)
        chr_ = r.stdout[r.stdout.index("## 10.0.0.2"):]
        self.assertIn("default user `admin` is enabled: use named accounts and disable it · `default-admin`", chr_)
        db = json.loads((self.d / "discovery/routeros.json").read_text())["devices"]
        f = {x["key"]: x for x in db["10.0.0.1"]["findings"]}
        self.assertTrue(f["default-admin"]["accepted"])
        self.assertNotIn("accepted", f["plaintext-www"])
        self.assertNotIn("accepted", {x["key"]: x for x in db["10.0.0.2"]["findings"]}["default-admin"])
        sys.path.insert(0, str(SCRIPTS))
        import overview
        docs = {"routeros.json": {"devices": db}, "bmc.json": {}, "updates.json": {}}
        self.assertEqual(overview.ros_state(db["10.0.0.1"]), "5 audit findings, 3 accepted")
        warn = [w for w in overview.glance_warnings(docs, {}, {}) if w.startswith("RouterOS")]
        self.assertEqual(warn, ["RouterOS audit: 1 high, 3 medium"])                   # only chr1's telnet: sw-rack's is accepted
        (inv / "host_vars/sw-rack.yml").write_text("routeros_audit_accept: plaintext-www\n")
        r = self.audit("--recompute")                                                  # a changed list, no SSH
        self.assertEqual(r.returncode, 0, r.stderr)
        f = {x["key"]: x for x in json.loads((self.d / "discovery/routeros.json").read_text())["devices"]["10.0.0.1"]["findings"]}
        self.assertEqual([k for k, x in f.items() if x.get("accepted")], ["plaintext-www"])
        self.assertEqual(self.ra.accept_lists({"r1": {"ansible_host": "10.0.0.7", "routeros_audit_accept": ["{{ x }}", " "]}}), {})

    def test_behind_the_fleet(self):  # GitHub issue #159
        dev = lambda host, inst, latest=None, ch="long-term", users=(): {
            "host": host, "reachable": True, "resource": {"version": f"{inst} ({ch})"},
            "update": {"channel": ch, "installed-version": inst, **({"latest-version": latest} if latest else {})},
            "users": [{"name": n, "group": g, "_flags": ""} for n, g in users]}
        keys = lambda d, devs: [k for k, _, _ in self.ra.keyed_findings(d, fleet=self.ra.fleet_context(devs))]
        fleet = [dev("10.0.0.1", "7.24.7", "7.24.7"),
                 dev("10.0.0.2", "7.21.4"),                        # never checked: no latest-version
                 dev("10.0.0.3", "7.23.7", "7.23.7"),              # a stale check: "already up to date"
                 dev("10.0.0.4", "7.22.1", "7.24.7"),              # its own check knows: update-*, no second finding
                 dev("10.0.0.5", "7.25.1", ch="testing"),          # another channel doesn't count
                 {"host": "10.0.0.6", "reachable": False}]
        self.assertEqual(keys(fleet[1], fleet), ["behind-fleet-7.24.7"])
        self.assertEqual(keys(fleet[2], fleet), ["behind-fleet-7.24.7"])
        self.assertEqual(keys(fleet[3], fleet), ["update-7.24.7"])
        self.assertEqual(keys(fleet[0], fleet), [])
        self.assertEqual(keys(fleet[4], fleet), [])
        text = dict((k, t) for k, _, t in self.ra.keyed_findings(fleet[1], fleet=self.ra.fleet_context(fleet)))
        self.assertIn("RouterOS 7.21.4 is behind 7.24.7, the newest on channel long-term in the audited fleet "
                      "(seen on 10.0.0.1); it has no update check result", text["behind-fleet-7.24.7"])
        self.assertIn("its last update check offers only 7.23.7, so the check is stale",
                      dict((k, t) for k, _, t in self.ra.keyed_findings(fleet[2], fleet=self.ra.fleet_context(fleet)))
                      ["behind-fleet-7.24.7"])
        current = [dev("10.0.0.1", "7.24.7", "7.24.7"), dev("10.0.0.2", "7.24.7")]   # an up-to-date fleet
        self.assertEqual(keys(current[1], current), [])
        self.assertLess(self.ra.ros_vtuple("7.16beta3"), self.ra.ros_vtuple("7.16rc1"))
        self.assertLess(self.ra.ros_vtuple("7.16rc1"), self.ra.ros_vtuple("7.16"))
        self.assertLess(self.ra.ros_vtuple("7.16"), self.ra.ros_vtuple("7.16.1"))
        self.assertIsNone(self.ra.ros_vtuple("7.16 (stable)"))

    def test_user_group_drift(self):  # GitHub issue #159
        dev = lambda host, *users: {"host": host, "reachable": True, "resource": {},
                                    "users": [{"name": n, "group": g, "_flags": ""} for n, g in users]}
        fleet = [dev("10.0.0.1", ("backup", "read"), ("ops", "full")), dev("10.0.0.2", ("backup", "read")),
                 dev("10.0.0.3", ("backup", "full"), ("ops", "full"))]
        ctx = self.ra.fleet_context(fleet)
        f = {d["host"]: {k: t for k, _, t in self.ra.keyed_findings(d, fleet=ctx)} for d in fleet}
        self.assertEqual(list(f["10.0.0.1"]), [])                                      # the common group: fine
        self.assertEqual(list(f["10.0.0.3"]), ["user-group-drift-backup"])
        self.assertIn("user `backup` is in group `full` here, `read` on 10.0.0.1, 10.0.0.2", f["10.0.0.3"]["user-group-drift-backup"])
        tie = [dev("10.0.0.1", ("svc", "read")), dev("10.0.0.2", ("svc", "write"))]   # a tie: both are named
        ctx = self.ra.fleet_context(tie)
        self.assertEqual([[k for k, _, _ in self.ra.keyed_findings(d, fleet=ctx)] for d in tie],
                         [["user-group-drift-svc"], ["user-group-drift-svc"]])

    def test_fleet_findings_from_routeros_json(self):  # GitHub issue #159: recompute, accept list, report
        (self.d / "discovery").mkdir(exist_ok=True)
        dev = lambda inst, latest=None, group="read": {
            "reachable": True, "resource": {"version": f"{inst} (long-term)"},
            "update": {"channel": "long-term", "installed-version": inst,
                       **({"latest-version": latest} if latest else {})},
            "users": [{"name": "backup", "group": group, "_flags": ""}]}
        (self.d / "discovery/routeros.json").write_text(json.dumps({"devices": {
            "10.0.0.1": dev("7.24.7", "7.24.7"), "10.0.0.2": dev("7.21.4", group="full"),
            "10.0.0.3": dev("7.24.7", "7.24.7")}}))
        r = self.audit("--recompute")
        self.assertEqual(r.returncode, 0, r.stderr)
        db = json.loads((self.d / "discovery/routeros.json").read_text())["devices"]
        self.assertEqual(sorted(x["key"] for x in db["10.0.0.2"]["findings"]),
                         ["behind-fleet-7.24.7", "user-group-drift-backup"])
        self.assertIn("**Version drift:** 7.21.4: 10.0.0.2 (behind); 7.24.7: 10.0.0.1, 10.0.0.3", r.stdout)
        inv = self.d / "ansible/inventory/managed"
        (inv / "hosts.yml").write_text((inv / "hosts.yml").read_text().replace(
            "ansible_host: 10.0.0.2\n", "ansible_host: 10.0.0.2\n              routeros_audit_accept: "
            "[behind-fleet-7.24.7, user-group-drift-backup]\n"))
        r = self.audit("--recompute")
        self.assertEqual(r.returncode, 0, r.stderr)
        db = json.loads((self.d / "discovery/routeros.json").read_text())["devices"]
        self.assertTrue(all(x.get("accepted") for x in db["10.0.0.2"]["findings"]))
        self.assertIn("7.21.4: 10.0.0.2;", r.stdout)                                  # accepted: not marked

    def test_input_firewall_evidence(self):  # GitHub issue #138
        fw = lambda rules, port=22: self.ra.input_firewall({"filter": rules, "errors": {}}, port)
        self.assertIsNone(self.ra.input_firewall({"errors": {}}, 22))                        # not read
        self.assertIsNone(self.ra.input_firewall({"filter": [], "errors": {"filter": "timeout"}}, 22))
        self.assertTrue(fw([{"chain": "input", "action": "drop", "in-interface-list": "!LAN"}]).endswith(
            "drop in-interface-list=!LAN; accepted otherwise (end of chain)"))                 # default config
        self.assertTrue(fw([{"chain": "input", "action": "jump", "jump-target": "mgmt"},
                            {"chain": "input", "action": "drop"}]).endswith(": jump to mgmt (not followed)"))
        rules = [{"chain": "input", "action": "accept", "protocol": "udp"},
                 {"chain": "input", "action": "accept", "protocol": "!udp", "dst-port": "8000-8100"},
                 {"chain": "input", "action": "accept", "dst-port": "!22", "src-address": "192.0.2.0/24"},
                 {"chain": "input", "action": "accept", "connection-state": "!established", "src-address": "198.51.100.1"},
                 {"chain": "input", "action": "accept"}]
        self.assertTrue(fw(rules).endswith(": accept src-address=198.51.100.1; accept the rest"))
        self.assertTrue(fw(rules, 8080).endswith(": accept the rest"))                       # !udp, in 8000-8100
        self.assertIn(": accept src-address=192.0.2.0/24; accept src-address=198.51.100.1;", fw(rules, 23))  # !22
        many = [{"chain": "input", "action": "accept", "src-address": f"192.0.2.{i}"} for i in range(9)]
        self.assertEqual(fw(many).count(";"), 6)                                             # five, …, the last
        self.assertTrue(self.ra.port_matches("x", 22))                                       # unreadable: may match

    def test_licence_deadline(self):  # issue 71: next-renewal-at is only the next renewal attempt
        dev = {"reachable": True, "errors": {}, "resource": {"board-name": "CHR"},
               "license": {"level": "p10", "next-renewal-at": "2026-12-07 10:00:00", "deadline-at": "2027-01-06"}}
        day = self.ra.dt.date
        self.assertEqual(self.ra.findings(dev, day(2026, 11, 18)), [])                # renewal soon: healthy
        f = self.ra.findings(dev, day(2026, 12, 20))
        self.assertEqual([s for s, _ in f], ["medium"])
        self.assertIn("deadline 2027-01-06: within 30 days", f[0][1])
        self.assertEqual([s for s, _ in self.ra.findings(dev, day(2027, 1, 7))], ["high"])
        f = self.ra.licence_findings("p10", "2027-03-01", "2026-12-07", day(2026, 12, 10))  # renewal passed, not moved
        self.assertEqual([k for k, s, _ in f], ["licence-renewal-overdue"])
        self.assertIn("renewal was due 2026-12-07", f[0][2])
        dev["license"] = {"level": "p1", "next-renewal-at": "soon"}
        self.assertEqual([s for s, _ in self.ra.findings(dev, day(2026, 11, 18))], ["info"])

    def test_templated_user_is_not_passed(self):
        sys.path.insert(0, str(SCRIPTS))
        self.assertEqual(self.ra.group_hosts(self.d, "linux"), [("10.0.0.5", None, None, None)])  # all.yml's {{ … }}

    def test_unreachable_keeps_the_last_findings_until_recovered(self):   # GitHub issue #358
        f = self.d / "discovery/routeros.json"
        dev = lambda: json.loads(f.read_text())["devices"]["10.0.0.1"]
        r = self.audit("10.0.0.1")
        self.assertEqual(r.returncode, 0, r.stderr)
        good = dev()
        keys = {x["key"] for x in good["findings"]}
        self.assertIn("low-flash", keys)
        self.env["FAKE_ROS_DOWN"] = "10.0.0.1"
        r = self.audit("10.0.0.1")
        self.assertEqual(r.returncode, 4)
        d = dev()
        self.assertEqual({x["key"] for x in d["findings"]}, keys | {"not-inspected"})
        self.assertEqual((d["collected_at"], d["resource"]), (good["collected_at"], good["resource"]))
        self.assertFalse(d["reachable"])
        self.assertIn("auth failed", d["last_error"])
        self.assertEqual(d["stale_since"], d["last_attempt_at"])
        note = f"not reachable since {d['stale_since'][:10]}; findings as of {good['collected_at'][:10]}"
        self.assertIn(note, r.stdout)
        self.assertIn("free flash", r.stdout)                  # the last findings are in the report
        doc = json.loads(f.read_text())                         # a later failure keeps the first one's date
        doc["devices"]["10.0.0.1"]["stale_since"] = "2026-01-10T08:00:00+00:00"
        f.write_text(json.dumps(doc))
        self.audit("10.0.0.1")
        self.assertEqual(dev()["stale_since"], "2026-01-10T08:00:00+00:00")
        r = self.audit("--recompute")                           # no SSH: the last findings stay
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertEqual({x["key"] for x in dev()["findings"]}, keys | {"not-inspected"})
        self.assertIn("not reachable since 2026-01-10", r.stdout)
        sys.path.insert(0, str(SCRIPTS))
        import overview
        self.assertTrue(overview.ros_state(dev()).startswith("not reachable since 2026-01-10; findings as of "))
        del self.env["FAKE_ROS_DOWN"]                           # back: the whole record is new
        r = self.audit("10.0.0.1")
        self.assertEqual(r.returncode, 0, r.stderr)
        d = dev()
        self.assertTrue(d["reachable"])
        self.assertFalse({"error", "last_error", "last_attempt_at", "stale_since"} & set(d))
        self.assertEqual({x["key"] for x in d["findings"]}, keys)
        self.audit("--recompute")
        self.assertEqual({x["key"] for x in dev()["findings"]}, keys)

    def test_all_unreachable(self):
        r = self.audit("10.0.0.9", "--no-write")
        self.assertEqual(r.returncode, 4)
        self.assertFalse((self.d / "discovery/routeros.json").exists())


class StructureFindingTests(unittest.TestCase):  # GitHub issue #255
    def setUp(self):
        sys.path.insert(0, str(SCRIPTS))
        import routeros_audit
        self.ra = routeros_audit

    def keys(self, dev):
        return {k: sev for k, sev, _ in self.ra.structure_findings({"errors": {}, **dev})}

    def rule(self, chain, action="accept", flags="", **kw):
        return {"chain": chain, "action": action, "_flags": flags, **kw}

    def test_wan_list_holds_a_bridge_port(self):
        dev = {"filter": [self.rule("input", "drop", **{"in-interface-list": "WAN"}),
                          self.rule("forward", "drop", **{"in-interface-list": "WAN", "connection-nat-state": "!dstnat"})],
               "list_members": [{"list": "WAN", "interface": "ether1", "_flags": ""},
                                {"list": "LAN", "interface": "ether2", "_flags": ""}],
               "bridge_ports": [{"interface": "ether1", "bridge": "bridge", "_flags": ""},
                                {"interface": "ether2", "bridge": "bridge", "_flags": ""}]}
        f = {k: (s, t) for k, s, t in self.ra.bridge_port_in_list({"errors": {}, **dev})}
        self.assertEqual(list(f), ["list-bridge-port-wan-ether1"])     # LAN: no drop rule uses it
        self.assertEqual(f["list-bridge-port-wan-ether1"][0], "high")
        self.assertIn("2 `in-interface-list=WAN` drop rule(s) never match it", f["list-bridge-port-wan-ether1"][1])
        self.assertIn("use-ip-firewall=yes", f["list-bridge-port-wan-ether1"][1])
        dev["list_members"].append({"list": "WAN", "interface": "bridge", "_flags": ""})   # the bridge is in it
        self.assertEqual(self.ra.bridge_port_in_list({"errors": {}, **dev}), [])
        dev["list_members"].pop()
        dev["bridge_ports"][0]["_flags"] = "X"                                             # port disabled
        self.assertEqual(self.ra.bridge_port_in_list({"errors": {}, **dev}), [])
        self.assertEqual(self.ra.bridge_port_in_list({"errors": {}, "filter": dev["filter"]}), [])   # not read

    def test_input_chain_without_a_final_drop(self):
        accepts = [self.rule("input", **{"connection-state": "established,related"}),
                   self.rule("input", **{"protocol": "icmp"}),
                   self.rule("input", "drop", **{"connection-state": "invalid"})]
        self.assertEqual(self.keys({"filter": accepts}), {"input-no-final-drop": "high"})
        off = accepts + [self.rule("input", "drop", "X", **{"in-interface-list": "!LAN"},
                                   comment="defconf: drop all not coming from LAN")]
        f = self.ra.input_default_drop({"errors": {}, "filter": off})
        self.assertIn("a disabled rule would: `defconf: drop all not coming from LAN`", f[0][2])
        for last in (self.rule("input", "drop", **{"in-interface-list": "!LAN"}),     # defconf
                     self.rule("input", "drop", **{"in-interface-list": "WAN"}),
                     self.rule("input", "drop"),
                     self.rule("input", "reject", **{"src-address-list": "!mgmt"})):
            with self.subTest(last=last):
                self.assertEqual(self.ra.input_default_drop({"errors": {}, "filter": accepts + [last]}), [])
        port_only = accepts + [self.rule("input", "drop", protocol="tcp", **{"dst-port": "22"})]
        self.assertEqual(len(self.ra.input_default_drop({"errors": {}, "filter": port_only})), 1)
        jumped = accepts + [self.rule("input", "jump", **{"jump-target": "mgmt"}), self.rule("mgmt", "jump", **{"jump-target": "end"}),
                            self.rule("end", "drop")]
        self.assertEqual(self.ra.input_default_drop({"errors": {}, "filter": jumped}), [])   # jumps followed
        for dev in ({"filter": []}, {"filter": [self.rule("forward", "drop")]},           # a switch, an AP
                    {"filter": [self.rule("input", flags="X")]}, {},
                    {"filter": accepts, "errors": {"filter": "timeout"}}):
            with self.subTest(dev=dev):
                self.assertEqual(self.ra.input_default_drop({"errors": {}, **dev}), [])

    def test_open_accepts(self):
        dev = {"interfaces": [{"name": "wg-partner", "type": "wg"}, {"name": "ipip1", "type": "ipip-tunnel"},
                              {"name": "ether1", "type": "ether"}],
               "list_members": [{"list": "VPN", "interface": "wg-partner", "_flags": ""}],
               "filter": [self.rule("input", **{"src-address-list": "partner"}, comment="remote admin"),
                          self.rule("input", **{"src-address-list": "partner", "protocol": "tcp"}),   # same list: one
                          self.rule("input", **{"src-address": "198.51.100.7"}),
                          self.rule("input", protocol="tcp", **{"dst-port": "22", "src-address-list": "mgmt"}),
                          self.rule("input", protocol="icmp", **{"src-address-list": "mon"}),
                          self.rule("input", protocol="ipv6-encap", **{"src-address": "192.0.2.9"}),
                          self.rule("input", "accept", "X", **{"src-address-list": "old"}),
                          self.rule("input", **{"src-address-list": "est", "connection-state": "established,related"}),
                          self.rule("forward", **{"in-interface": "wg-partner"}),
                          self.rule("forward", **{"in-interface": "ipip1", "dst-address": "10.1.0.0/24"}),
                          self.rule("forward", **{"in-interface-list": "VPN"}),
                          self.rule("forward", **{"in-interface": "ether1"})]}
        f = {k: (s, t) for k, s, t in self.ra.open_accepts({"errors": {}, **dev})}
        self.assertEqual(sorted(f), ["forward-accept-tunnel-vpn", "forward-accept-tunnel-wg-partner",
                                     "input-accept-address-198.51.100.7", "input-accept-list-partner"])
        self.assertTrue(all(s == "medium" for s, _ in f.values()))
        self.assertIn("from list `partner` to every port of the router (`remote admin`)", f["input-accept-list-partner"][1])

    def test_accounts(self):
        users = [{"name": "admin", "group": "full", "last-logged-in": "2026-11-01 10:00:00", "_flags": ""},
                 {"name": "auditor", "group": "read", "_flags": ""},
                 {"name": "partner", "group": "full", "last-logged-in": "2026-10-01 10:00:00", "_flags": ""},
                 {"name": "spare", "group": "write", "_flags": ""},
                 {"name": "gone", "group": "full", "_flags": "X"}]
        self.assertEqual(self.keys({"users": users, "user": "auditor+ct512w"}),
                         {"full-user-partner": "low", "never-logged-in-spare": "low"})
        self.assertEqual(self.keys({"users": users}), {"never-logged-in-spare": "low", "never-logged-in-auditor": "low"})
        old = [{k: v for k, v in u.items() if k != "last-logged-in"} for u in users]   # RouterOS 6: no last login
        self.assertEqual(self.keys({"users": old, "user": "auditor"}), {"full-user-partner": "low"})

    def test_api_accounts_are_info(self):
        """The skill's REST API users never logged in until routeros_api.py runs: info, not low (GitHub issue #341)."""
        users = [{"name": "auditor", "group": "read", "last-logged-in": "2026-11-01 10:00:00", "_flags": ""},
                 {"name": "homelab-ro", "group": "hm-api-read", "_flags": ""},
                 {"name": "homelab-rw", "group": "hm-api-write", "_flags": ""},
                 {"name": "spare", "group": "write", "_flags": ""}]
        dev = {"errors": {}, "users": users, "user": "auditor"}
        f = {k: (s, t) for k, s, t in self.ra.account_findings(dev)}
        self.assertEqual({k: s for k, (s, _) in f.items()},
                         {"never-logged-in-homelab-ro": "info", "never-logged-in-homelab-rw": "info",
                          "never-logged-in-spare": "low"})
        self.assertIn("skill API account (group `hm-api-write`), unused until `routeros_api.py apply` runs",
                      f["never-logged-in-homelab-rw"][1])
        self.assertIn("(group `hm-api-read`), unused until `routeros_api.py` reads", f["never-logged-in-homelab-ro"][1])
        # renamed groups from the host's inventory vars replace the defaults; a template keeps the default
        groups = self.ra.api_group_lists({"r1": {"ansible_host": "10.0.0.7", "routeros_api_rw_group": "api-rw",
                                                 "routeros_api_ro_group": "{{ x }}"}})
        self.assertEqual(groups, {"10.0.0.7": {"hm-api-read": "read", "api-rw": "write"}})
        renamed = [*users[:2], {"name": "homelab-rw", "group": "api-rw", "_flags": ""},
                   {"name": "old-rw", "group": "hm-api-write", "_flags": ""}]
        self.assertEqual({k: s for k, s, _ in self.ra.account_findings({**dev, "users": renamed}, groups["10.0.0.7"])},
                         {"never-logged-in-homelab-ro": "info", "never-logged-in-homelab-rw": "info",
                          "never-logged-in-old-rw": "low"})
        # through device_findings and the report: counted 0, the info line shown
        d = {**dev, "host": "10.0.0.7", "reachable": True, "users": renamed[:3]}
        self.assertEqual({x["key"]: x["severity"] for x in self.ra.device_findings(d, groups=groups["10.0.0.7"])
                          if x["key"].startswith("never")},
                         {"never-logged-in-homelab-ro": "info", "never-logged-in-homelab-rw": "info"})
        self.assertIn("skill API account (group `api-rw`)", self.ra.report([d], groups=groups))

    def test_wireless_legacy_and_wifi(self):
        legacy = {"bridge_ports": [{"interface": "wlan1", "bridge": "bridge-home", "_flags": ""},
                                   {"interface": "wlan2", "bridge": "bridge-work", "_flags": ""}],
                  "wireless": [{"name": "wlan1", "ssid": "home", "mode": "ap-bridge", "security-profile": "shared", "_flags": ""},
                               {"name": "wlan2", "ssid": "work", "security-profile": "shared", "_flags": ""},
                               {"name": "wlan3", "ssid": "uplink", "mode": "station", "security-profile": "old", "_flags": ""},
                               {"name": "wlan4", "ssid": "guest", "security-profile": "default", "_flags": ""}],
                  "wireless_security": [
                      {"name": "shared", "mode": "dynamic-keys", "authentication-types": "wpa-psk,wpa2-psk",
                       "unicast-ciphers": "aes-ccm", "group-ciphers": "aes-ccm,tkip", "management-protection": "disabled"},
                      {"name": "old", "mode": "dynamic-keys", "authentication-types": "wpa-psk"},
                      {"name": "default", "mode": "none", "management-protection": "disabled"}]}
        self.assertEqual(self.keys(legacy), {"wifi-shared-security-shared": "medium", "wifi-wpa1-shared": "medium",
                                             "wifi-management-protection-off-shared": "low"})
        text = dict((k, t) for k, _, t in self.ra.wireless_findings(legacy))["wifi-shared-security-shared"]
        self.assertIn("`home` (bridge-home), `work` (bridge-work) share security profile `shared`", text)
        wifi = {"bridge_ports": legacy["bridge_ports"],
                "wifi": [{"name": "wlan1", "configuration.ssid": "home", "security.authentication-types": "wpa2-psk,wpa3-psk",
                          "_flags": ""},
                         {"name": "wlan2", "configuration": "cfg-work", "_flags": ""},
                         {"name": "wlan3", "configuration": "cfg-guest", "security": "sec-guest", "_flags": ""}],
                "wifi_configuration": [{"name": "cfg-work", "ssid": "work", "security": "sec-guest"},
                                       {"name": "cfg-guest", "ssid": "guest"}],
                "wifi_security": [{"name": "sec-guest", "authentication-types": "wpa2-psk", "encryption": "ccmp,tkip",
                                   "management-protection": "disabled"}]}
        self.assertEqual(self.keys(wifi), {"wifi-shared-security-sec-guest": "medium", "wifi-wpa1-sec-guest": "medium",
                                           "wifi-management-protection-off-sec-guest": "low"})   # wlan1 inline: fine
        self.assertEqual(self.keys({"wifi": [], "wireless": []}), {})

    def test_ntp(self):
        self.assertEqual(self.keys({"ntp": {"enabled": "no"}}), {"ntp-client-off": "low"})
        self.assertEqual(self.keys({"ntp": {"enabled": "yes"}}), {})
        self.assertEqual(self.keys({}), {})

    def test_wireless_read_only_with_a_wlan_and_never_the_keys(self):
        calls = []
        menus = {"/interface wireless print": " 0   name=wlan1 ssid=home mode=ap-bridge security-profile=default\n",
                 "/interface wireless security-profiles print": " 0   name=default mode=dynamic-keys "
                                                                "authentication-types=wpa2-psk management-protection=allowed\n"}

        def runner(host, user, port, timeout, cmd):
            calls.append(cmd)
            if cmd.startswith(':put "==hm:'):
                out = []
                for put, body in zip(*[iter(cmd.split("\n"))] * 2):
                    out.append(put[6:-1])
                    first = re.search(r'\[:parse "([^"]+)"\]', body).group(1)
                    hit = next((v for k, v in menus.items() if first.startswith(k)), None)
                    out.append(hit if hit is not None else "==hm-error==")
                return True, "\n".join(out) + "\n"
            if "print" in cmd and "/system resource" in cmd:
                return True, "  board-name: hAP\n"
            return True, ""
        dev = {"errors": {}, "interfaces": [{"name": "ether1", "type": "ether"}]}
        self.ra.collect_wireless("h", None, 22, 5, runner, dev)
        self.assertEqual(calls, [])                                            # no Wi-Fi interface: not read
        dev["interfaces"].append({"name": "wlan1", "type": "wlan"})
        self.ra.collect_wireless("h", None, 22, 5, runner, dev)
        self.assertEqual(len(calls), 1)                                        # one session
        self.assertEqual(dev["wireless"][0]["ssid"], "home")
        self.assertNotIn("wifi", dev)                                          # menu absent: not an error
        self.assertEqual(dev["errors"], {})
        for cmds in self.ra.WIRELESS_COMMANDS.values():
            for c in cmds:
                self.assertIn(" proplist=", c)
                self.assertNotRegex(c, r"key|passphrase|secret")
        script = self.ra.wireless_script()
        self.assertEqual(script.count("on-error"), sum(len(c) for c in self.ra.WIRELESS_COMMANDS.values()))
        self.assertIn('proplist=name,master-interface,configuration,security\"] } on-error={ :put', script)
        each = []                                                               # no batch: command by command
        self.ra.collect_wireless("h", None, 22, 5, lambda *a: (each.append(a[-1]) or (False, "bad command name")),
                                 dev2 := {"errors": {}, "interfaces": [{"name": "wifi1", "type": "wifi"}]}, batch=False)
        self.assertEqual(len(each), sum(len(c) for c in self.ra.WIRELESS_COMMANDS.values()))
        self.assertEqual(dev2["errors"], {})


PLAYBOOKS = ROOT / "skills" / "homelab-manager" / "assets" / "repo-template" / "ansible" / "playbooks"
# stdout[0] right after a reboot: network_cli echoes the wrapped command before the value line (GitHub issue #160)
ECHOED = ('<system routerboard get current-firmware]\n<system routerboard get current-firmware])\n\n'
          'current|7.24.7\n')


def playbook_regex(name: str, var: str) -> re.Pattern:
    """The regex_search pattern of a `<var>: "{{ … regex_search('…') … }}"` line, as Ansible sees it."""
    line = next(l for l in (PLAYBOOKS / name).read_text().splitlines() if l.strip().startswith(var + ":"))
    pattern = re.search(r"regex_search\('((?:[^'\\]|\\.)*)'", line).group(1)
    return re.compile(pattern.replace("\\\\", "\\"))   # YAML double quotes: \\ is one backslash


FILTERS = PLAYBOOKS / "filter_plugins" / "hm_routeros.py"
# State lines of routeros-api-setup.yml's script (GitHub issue #259), with network_cli's echo of the command
STATE_721 = """<foreach s in=[/ip service find where !dynamic] do={:local m [/ip service get $s]; :local n ($m->
ver|7.21.4 (long-term)
svc|www-ssl|disabled|false
svc|www-ssl|port|443
svc|www-ssl|certificate|CFSSL r1.example.lan
addr|www-ssl|192.0.2.0/24
addr|www-ssl|198.51.100.0/24
addr|www-ssl|203.0.113.7
svc|www|disabled|true
svc|www|port|80
svc|www|certificate|
svc|api|disabled|false
svc|api|port|8728
svc|api|certificate|
user|admin|full
user|hm-ro|hm-api-read
user|hm-rw|hm-api-write
group|read
pol|read|local
pol|read|read
group|hm-api-read
pol|hm-api-read|read
pol|hm-api-read|api
pol|hm-api-read|rest-api
pol|hm-api-read|!local
pol|hm-api-read|!write
group|hm-api-write
pol|hm-api-write|ftp;reboot;read;write;policy;test;sensitive;api;rest-api;!local
group|empty
cert|CFSSL r1.example.lan
me|auditor|192.0.2.50
me|other|198.51.100.9
"""
# 7.24: the property map has both names, `address` and `available-from`; REST has only available-from
STATE_724 = STATE_721.replace("7.21.4", "7.24.7").replace(
    "addr|www-ssl|203.0.113.7\n", "addr|www-ssl|203.0.113.7\naddr|www-ssl|192.0.2.0/24\naddr|www-ssl|198.51.100.0/24\n"
                                    "addr|www-ssl|203.0.113.7/32\n")


def ansible_builtins_defined(doc, where="") -> list[str]:
    """Places a YAML document (playbook or task list as JSON) defines an Ansible magic variable as a var: a task's
    or play's vars:, set_fact keys, register, loop_var."""
    out = []
    if isinstance(doc, list):
        for i, x in enumerate(doc):
            out += ansible_builtins_defined(x, f"{where}[{i}]")
    elif isinstance(doc, dict):
        names = list(doc.get("vars") or {}) if isinstance(doc.get("vars"), dict) else []
        for k in ("set_fact", "ansible.builtin.set_fact"):
            if isinstance(doc.get(k), dict):
                names += list(doc[k])
        if isinstance(doc.get("register"), str):
            names.append(doc["register"])
        if isinstance(doc.get("loop_control"), dict) and doc["loop_control"].get("loop_var"):
            names.append(doc["loop_control"]["loop_var"])
        out += [f"{where}.{doc.get('name', '')}: {n}" for n in names if n in ANSIBLE_MAGIC]
        for k, v in doc.items():
            if isinstance(v, (list, dict)) and k != "vars":
                out += ansible_builtins_defined(v, f"{where}.{k}")
    return out


# Ansible's magic variables: a var of the same name is silently shadowed (GitHub issue #259)
ANSIBLE_MAGIC = {"groups", "group_names", "hostvars", "inventory_hostname", "inventory_hostname_short", "inventory_dir",
                 "inventory_file", "omit", "play_hosts", "playbook_dir", "role_name", "role_names", "role_path",
                 "ansible_play_hosts", "ansible_play_hosts_all", "ansible_play_batch", "ansible_play_name",
                 "ansible_play_role_names", "ansible_role_names", "ansible_check_mode", "ansible_diff_mode",
                 "ansible_forks", "ansible_limit", "ansible_loop", "ansible_loop_var", "ansible_index_var",
                 "ansible_run_tags", "ansible_skip_tags", "ansible_verbosity", "ansible_version", "ansible_facts",
                 "ansible_local", "ansible_config_file", "ansible_search_path", "ansible_parent_role_names",
                 "ansible_dependent_role_names", "ansible_collection_name", "ansible_role_name", "environment",
                 "vars", "item"}


class RouterosStateFilterTests(unittest.TestCase):  # GitHub issue #259
    def setUp(self):
        import importlib.util
        spec = importlib.util.spec_from_file_location("hm_routeros", FILTERS)
        self.f = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(self.f)

    def test_721_and_724_read_the_same(self):
        a, b = self.f.hm_ros_state(STATE_721.splitlines()), self.f.hm_ros_state(STATE_724)
        self.assertEqual(a["version"], "7.21.4 (long-term)")
        self.assertEqual(b["version"], "7.24.7 (long-term)")
        a.pop("version"), b.pop("version")
        self.assertEqual(a, b)
        www = a["services"]["www-ssl"]
        self.assertEqual(www, {"enabled": True, "port": "443", "certificate": "CFSSL r1.example.lan",
                               "ranges": ["192.0.2.0/24", "198.51.100.0/24", "203.0.113.7/32"]})
        self.assertEqual(www["ranges"], self.f.hm_ros_nets(["198.51.100.0/24", "203.0.113.7/32", "192.0.2.0/24"]))
        self.assertEqual(self.f.hm_ros_nets("192.0.2.0/24,198.51.100.0/24"), ["192.0.2.0/24", "198.51.100.0/24"])
        self.assertFalse(a["services"]["www"]["enabled"])
        self.assertEqual(a["services"]["www"]["ranges"], [])                       # any address
        self.assertTrue(a["services"]["api"]["enabled"])
        self.assertEqual(a["groups"]["hm-api-read"], ["api", "read", "rest-api"])  # !policies are not granted
        self.assertEqual(a["groups"]["hm-api-write"],
                         ["api", "ftp", "policy", "read", "reboot", "rest-api", "sensitive", "test", "write"])
        self.assertEqual(a["groups"]["empty"], [])
        self.assertEqual(a["users"], {"admin": "full", "hm-ro": "hm-api-read", "hm-rw": "hm-api-write"})
        self.assertEqual(a["certs"], ["CFSSL r1.example.lan"])
        self.assertEqual(self.f.hm_ros_me(a, "auditor+cet1024w"), ["192.0.2.50"])
        self.assertEqual(self.f.hm_ros_outside(["192.0.2.50", "10.1.1.1", "x"], www["ranges"]), ["10.1.1.1", "x"])
        empty = self.f.hm_ros_state("")
        self.assertEqual((empty["services"], empty["mac"], empty["lists"]), ({}, None, {}))

    def test_restrict_management_lines(self):
        st = self.f.hm_ros_state(["svc|ssh|disabled|false", "addr|ssh|192.0.2.0/24", "mac|MGMT", "macwinbox|all",
                                  "disc|", "list|MGMT|3", "list|WAN|x", "me|auditor|192.0.2.50"])
        self.assertEqual(st["services"]["ssh"]["ranges"], ["192.0.2.0/24"])
        self.assertEqual((st["mac"], st["macwinbox"], st["disc"]), ("MGMT", "all", ""))
        self.assertEqual(st["lists"], {"MGMT": 3, "WAN": 0})

    def test_playbooks_use_the_filter_and_one_value_per_line(self):
        for name in ("routeros-api-setup.yml", "routeros-restrict-management.yml"):
            text = (PLAYBOOKS / name).read_text()
            with self.subTest(name=name):
                self.assertNotIn("get $s address", text)                           # empty on 7.24
                self.assertIn('($m->"available-from")', text)
                self.assertIn('($m->"address")', text)
                self.assertIn("hm_ros_state", text)
                self.assertNotRegex(text, r":tostr \[/user group get")          # one policy per line
        text = (PLAYBOOKS / "routeros-api-setup.yml").read_text()
        copy = text.index("- name: Keep it in the repository")
        self.assertIn("state: directory", text[text.rindex("- name:", 0, copy):copy])   # ca/routeros/ first

    def test_quote(self):  # GitHub issue #258
        q = self.f.hm_ros_quote
        self.assertEqual(q("CFSSL r1.example.lan"), '"CFSSL r1.example.lan"')
        self.assertEqual(q('a"b\\c$d?e'), '"a\\"b\\\\c\\$d\\?e"')
        self.assertEqual(q(""), '""')
        for bad in ("a\nb", "a\rb", "a\x00b", "a\x7fb"):
            with self.subTest(bad=bad), self.assertRaises(ValueError):
                q(bad)

    def test_user_values_in_commands_are_quoted(self):  # GitHub issue #258
        user_value = re.compile(r'(?:\b(?:name|certificate|interface-list|common-name|subject-alt-name|group|password)='
                                r'|/certificate sign )("?)\{\{(?P<expr>(?:(?!\}\}).)*)\}\}', re.S)
        seen = 0
        for f in sorted(PLAYBOOKS.glob("routeros-*.yml")):
            for m in user_value.finditer(f.read_text()):
                seen += 1
                with self.subTest(file=f.name, at=m.group(0)[:60]):
                    self.assertEqual(m.group(1), "", "a Jinja value in RouterOS quotes is not escaped")
                    self.assertIn("hm_ros_quote", m.group("expr"))
        self.assertGreater(seen, 10)
        self.assertIsNone(user_value.search("x=1"))
        self.assertTrue(user_value.search('certificate={{ cert_name }}'))   # what the check catches

    def test_no_playbook_var_takes_an_ansible_builtin_name(self):
        tpl = ROOT / "skills" / "homelab-manager" / "assets" / "repo-template" / "ansible"
        files = sorted([*tpl.glob("playbooks/**/*.yml"), *tpl.glob("roles/*/tasks/*.yml"),
                        *tpl.glob("roles/*/handlers/*.yml")])
        self.assertGreater(len(files), 10)
        bad = []
        for f in files:
            doc = json.loads(yq(".", f) or "null")
            bad += [f"{f.relative_to(tpl)}{x}" for x in ansible_builtins_defined(doc)]
        self.assertEqual(bad, [])
        self.assertTrue(ansible_builtins_defined([{"name": "t", "vars": {"groups": 1}}]))   # the check works


class RouterosPlaybookTests(unittest.TestCase):
    def test_routerboot_verify_reads_the_value_line(self):  # GitHub issue #160
        m = playbook_regex("routeros-routerboot-upgrade.yml", "running").search(ECHOED)
        self.assertEqual(m.group(1), "7.24.7")
        self.assertIsNone(playbook_regex("routeros-routerboot-upgrade.yml", "running").search("<echo only>\n"))

    def test_no_raw_stdout_comparison(self):  # GitHub issue #160
        for f in PLAYBOOKS.glob("routeros-*.yml"):
            self.assertNotRegex(f.read_text(), r"stdout\[0\]\s*\|\s*trim\)?\s*==", f.name)


if __name__ == "__main__":
    unittest.main()
