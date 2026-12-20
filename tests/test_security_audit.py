"""Tests for security_audit.py and the security-audit.yml template (GitHub issue #139)."""
import datetime as dt
import io
import json
import re
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SCRIPTS = ROOT / "skills" / "homelab-manager" / "scripts"
TEMPLATE = ROOT / "skills" / "homelab-manager" / "assets" / "repo-template"
sys.path.insert(0, str(SCRIPTS))
import overview  # noqa: E402
import security_audit as sa  # noqa: E402

# What security-audit.yml keeps for a Debian host with most problems (documentation addresses only)
WEAK = """@@os
name|Debian GNU/Linux 13 (trixie)
virt|lxc
@@sshd
passwordauthentication yes
kbdinteractiveauthentication no
usepam yes
permitrootlogin yes
permitemptypasswords no
x11forwarding yes
@@accounts
password|root
password|pi
empty|guest
uid0|toor
@@sudo
pi ALL=(ALL) NOPASSWD: ALL
%sudo\tALL=(ALL:ALL) NOPASSWD: ALL
zabbix ALL = NOPASSWD: /usr/sbin/unbound-control
@@firewall
unit|firewalld|inactive
unit|ufw|inactive
unit|nftables|active
nft|input|accept|0|0
@@autoupdate
pm|apt
apt|APT::Periodic::Update-Package-Lists "1";
pkg|unattended-upgrades|
timer|apt-daily-upgrade.timer|enabled|active
timer|dnf-automatic.timer||inactive
@@listen
tcp   LISTEN 0      511          0.0.0.0:6379      0.0.0.0:*    users:(("redis-server",pid=10,fd=6))
tcp   LISTEN 0      128        127.0.0.1:11211     0.0.0.0:*    users:(("memcached",pid=11,fd=26))
tcp   LISTEN 0      4096            [::]:111          [::]:*    users:(("rpcbind",pid=1,fd=4))
udp   UNCONN 0      0      127.0.0.53%lo:53        0.0.0.0:*    users:(("systemd-resolve",pid=9,fd=13))
tcp   LISTEN 0      128          0.0.0.0:22        0.0.0.0:*    users:(("sshd",pid=5,fd=3))
@@samba
share|[global]
opt|map to guest = Bad User
share|[Media]
opt|guest ok = Yes
opt|read only = No
opt|path = /srv/media
share|[photos]
opt|guest ok = Yes
share|[office]
opt|guest ok = Yes
opt|writeable = yes
opt|hosts allow = 192.0.2.0/24
share|[printers]
opt|guest ok = Yes
@@nfs
/srv/nfs/a-very-long-export-path-that-wraps
\t\t<world>(sync,wdelay,hide,no_subtree_check,sec=sys,rw,secure,no_root_squash,no_all_squash)
/srv/backup   \t192.0.2.10(sync,wdelay,hide,no_subtree_check,sec=sys,rw,secure,no_root_squash,no_all_squash)
@@containers
docker|/watchtower|containrrr/watchtower:latest|false|bridge|/var/run/docker.sock /etc/localtime
docker|/agent|example/agent:1.0|true|host|
docker|/tunnel|cloudflare/cloudflared:2025.1.0|false|host|
@@tunnel
cloudflared|cloudflared version 2024.6.1 (built 2024-06-12-1200 UTC)|active
wireguard|wg0|
@@other
fail2ban|inactive
@@end""".splitlines()

GOOD = """@@os
name|Rocky Linux 9.6 (Blue Onyx)
@@sshd
passwordauthentication no
kbdinteractiveauthentication no
usepam yes
permitrootlogin without-password
@@accounts
password|root
@@sudo
ansible ALL=(ALL) NOPASSWD: ALL
@@firewall
unit|firewalld|active
unit|ufw|inactive
unit|nftables|inactive
nft|filter_INPUT|accept|12|2
@@autoupdate
pm|dnf
timer|dnf-automatic.timer|enabled|active
dnf|apply_updates = yes
@@listen
tcp LISTEN 0 128 0.0.0.0:22 0.0.0.0:* users:(("sshd",pid=5,fd=3))
@@end""".splitlines()


# What security-audit.yml keeps for a Proxmox Backup Server (GitHub issue #148): invented users and datastores
PBS = """@@os
name|Debian GNU/Linux 13 (trixie)
@@pbs
acl|{"path":"/","propagate":true,"roleid":"Admin","ugid":"ops@pbs","ugid_type":"user"}
acl|{"path":"/","propagate":true,"roleid":"Admin","ugid":"alice@ldap","ugid_type":"user"}
acl|{"path":"/datastore/store1","propagate":true,"roleid":"DatastoreAdmin","ugid":"client1@pbs","ugid_type":"user"}
acl|{"path":"/datastore/store1","propagate":true,"roleid":"RemoteAdmin","ugid":"client1@pbs","ugid_type":"user"}
acl|{"path":"/datastore/store1","propagate":true,"roleid":"DatastoreBackup","ugid":"client2@pbs","ugid_type":"user"}
acl|{"path":"/datastore/store2","propagate":true,"roleid":"DatastorePowerUser","ugid":"client2@pbs","ugid_type":"user"}
acl|{"path":"/datastore/store2","propagate":true,"roleid":"DatastoreAdmin","ugid":"client2@pbs!pve","ugid_type":"user"}
acl|{"path":"/datastore/store1/ns/lab","propagate":true,"roleid":"DatastoreAdmin","ugid":"ops@pbs!sync","ugid_type":"token"}
acl|{"path":"/datastore/store1","propagate":true,"roleid":"DatastoreAdmin","ugid":"bob@ldap","ugid_type":"user"}
acl|{"path":"/datastore","propagate":true,"roleid":"DatastoreAdmin","ugid":"wide@pbs","ugid_type":"user"}
acl|{"path":"/datastore","propagate":false,"roleid":"DatastoreAdmin","ugid":"narrow@pbs","ugid_type":"user"}
acl|{"path":"/datastore/store1","propagate":true,"roleid":"DatastoreAdmin","ugid":"old@pbs","ugid_type":"user"}
acl|{"path":"/datastore/store1","propagate":true,"roleid":"DatastoreAdmin","ugid":"gone@pbs","ugid_type":"user"}
acl|{"path":"/datastore/store2","propagate":true,"roleid":"DatastoreAdmin","ugid":"client3@pbs!off","ugid_type":"user"}
acl|{"path":"/datastore/store2","propagate":true,"roleid":"DatastoreAdmin","ugid":"group1","ugid_type":"group"}
acl|{"path":"/datastore/store2","roleid":"DatastoreAdmin","ugid":"broken
user|root@pam||
user|ops@pbs|true|0
token|ops@pbs!sync|true|0
user|alice@ldap|true|0
user|client1@pbs|true|0
user|client2@pbs|true|0
token|client2@pbs!pve|true|0
user|client3@pbs|true|0
token|client3@pbs!off|false|0
user|wide@pbs|true|0
user|old@pbs|true|1700000000
user|gone@pbs|false|0
datastore|store1
datastore|store2
@@pve-keys
@@end""".splitlines()

PVE_NODE = """@@os
name|Debian GNU/Linux 13 (trixie)
@@pbs
@@pve-keys
dir|/etc/pve/priv
enc|pbs-home
enc|pbs-other-cluster
@@end""".splitlines()


def keys(found):
    return {k: s for k, s, _ in found}


class ParseAndJudgeTests(unittest.TestCase):
    today = dt.date(2026, 11, 21)

    def test_weak_host(self):
        facts = sa.parse_host({"output": WEAK})
        f = keys(sa.host_findings(facts, self.today))
        self.assertEqual(f["ssh-password-auth"], "medium")
        self.assertEqual(f["ssh-root-login"], "medium")                      # root has a password SSH accepts
        self.assertEqual(f["ssh-x11-forwarding"], "info")
        self.assertEqual(f["empty-password-guest"], "high")
        self.assertEqual(f["uid0-toor"], "high")
        self.assertEqual(f["password-pi"], "low")
        self.assertNotIn("password-root", f)                                 # covered by ssh-root-login
        self.assertEqual(f["sudo-nopasswd-pi"], "medium")                    # password + SSH passwords + ALL
        self.assertEqual(f["sudo-nopasswd-group-sudo"], "low")
        self.assertEqual(f["sudo-nopasswd-zabbix"], "info")                  # one command only
        self.assertEqual(f["no-firewall"], "low")                            # nftables active, empty input chain
        self.assertEqual(f["no-auto-updates"], "low")
        self.assertEqual(f["listen-redis"], "medium")
        self.assertNotIn("listen-memcached", f)                              # loopback only
        self.assertNotIn("listen-rpcbind", f)                                # an NFS server needs it
        self.assertEqual(f["smb-guest-write-media"], "medium")
        self.assertEqual(f["smb-guest-photos"], "low")
        self.assertEqual(f["smb-guest-write-office"], "low")                 # limited by hosts allow
        self.assertNotIn("smb-guest-printers", f)
        self.assertEqual(f["nfs-world-srv-nfs-a-very-long-export-path-that-wraps"], "medium")  # client on the next line
        self.assertEqual(f["nfs-no-root-squash-srv-backup"], "low")
        self.assertEqual(f["container-socket-watchtower"], "medium")
        self.assertEqual(f["container-privileged-agent"], "medium")
        self.assertEqual(f["cloudflared-2024.6.1"], "low")
        self.assertEqual(f["cloudflared-2025.1.0"], "low")                   # the image tag of a container
        self.assertEqual([t["kind"] for t in facts["tunnels"]], ["cloudflared", "wireguard", "cloudflared (container)"])
        self.assertEqual([s["address"] for s in facts["listen"]][2:4], ["::", "127.0.0.53"])
        text = dict((k, t) for k, _, t in sa.host_findings(facts, self.today))
        self.assertIn("`%sudo ALL=(ALL:ALL) NOPASSWD: ALL`", text["sudo-nopasswd-group-sudo"])   # tab collapsed
        self.assertIn("tcp 0.0.0.0 (process redis-server)", text["listen-redis"])

    def test_listen_ipv4_mapped_loopback(self):  # GitHub issue #214: a dual-stack Java socket on loopback
        lines = ['tcp LISTEN 0 4096 [::ffff:127.0.0.1]:9200 *:* users:(("java",pid=7,fd=9))',
                 'tcp LISTEN 0 4096 [::ffff:0.0.0.0]:27017 *:* users:(("mongod",pid=8,fd=9))',
                 'tcp LISTEN 0 4096 [::ffff:10.1.2.3]:6379 *:* users:(("redis-server",pid=9,fd=9))',
                 'tcp LISTEN 0 4096 *:11211 *:* users:(("memcached",pid=10,fd=9))']
        got = [(x["port"], x["loopback"], x["wide"]) for x in sa.parse_listen(lines)]
        self.assertEqual(got, [(9200, True, False), (27017, False, True), (6379, False, False), (11211, False, True)])
        f = keys(sa.host_findings(sa.parse_host({"output": ["@@listen"] + lines + ["@@end"]}), self.today))
        self.assertNotIn("listen-elasticsearch", f)
        self.assertIn("listen-mongodb", f)

    def test_good_host(self):
        f = keys(sa.host_findings(sa.parse_host({"output": GOOD}), self.today))
        self.assertEqual(f, {"sudo-nopasswd-ansible": "low"})               # key-only SSH, firewall, dnf-automatic
        rpc = WEAK[:WEAK.index("@@nfs")] + ["@@end"]
        self.assertEqual(keys(sa.host_findings(sa.parse_host({"output": rpc}), self.today))["listen-rpcbind"], "low")

    def test_pbs_acl(self):
        facts = sa.parse_host({"output": PBS})
        self.assertEqual(facts["pbs"]["datastores"], ["store1", "store2"])
        self.assertTrue(facts["pbs"]["users"]["root@pam"]["enabled"])                # no enable flag: enabled
        self.assertIsNone(facts["pve_keys"])                                         # not a Proxmox VE node
        f = keys(sa.host_findings(facts, self.today))
        self.assertEqual(f, {
            "pbs-datastore-admin-client1-pbs-store1": "medium",                     # RemoteAdmin beside it: one
            "pbs-datastore-poweruser-client2-pbs-store2": "low",
            "pbs-datastore-poweruser-client2-pbs-pve-store2": "low",                # the token is limited by its user
            "pbs-datastore-admin-ops-pbs-sync-store1": "medium",                    # an admin's token, a namespace
            "pbs-datastore-admin-wide-pbs-all": "medium"})                          # /datastore, propagated
        text = dict((k, t) for k, _, t in sa.host_findings(facts, self.today))
        self.assertIn("PBS token `ops@pbs!sync` has `DatastoreAdmin` on datastore `store1`", text[
            "pbs-datastore-admin-ops-pbs-sync-store1"])
        self.assertIn("on every datastore", text["pbs-datastore-admin-wide-pbs-all"])
        self.assertIn("give it `DatastoreBackup`", text["pbs-datastore-admin-client1-pbs-store1"])
        later = sa.host_findings(facts, dt.date(2020, 1, 1))                          # before old@pbs expired
        self.assertIn("pbs-datastore-admin-old-pbs-store1", keys(later))
        self.assertIsNone(sa.parse_host({"output": GOOD})["pbs"])
        self.assertIsNone(sa.parse_host({"output": PVE_NODE})["pbs"])                 # the section, but empty
        self.assertEqual(sa.parse_host({"output": PVE_NODE})["pve_keys"], ["pbs-home", "pbs-other-cluster"])

    def test_pbs_encryption(self):
        cfg = {"sites": [{"name": "home", "ranges": ["192.0.2.0/24"]},
                         {"name": "lab", "label": "Lab", "ranges": ["198.51.100.0/24"]}]}
        home, lab = sa.hmlib.sites(cfg)
        pbs = lambda sid, server, node="pve1": {"storage": sid, "node": node, "type": "pbs", "server": server,
                                                "datastore": "store1"}
        storages = [pbs("pbs-home", "192.0.2.10"), pbs("pbs-local", "192.0.2.10"),
                    pbs("pbs-local", "192.0.2.10", "pve2"), pbs("pbs-lab", "198.51.100.7"),
                    pbs("pbs-cloud", "203.0.113.9"), pbs("pbs-named", "pbs-lab1"), pbs("pbs-dns", "backup.example"),
                    {"storage": "nas", "node": "pve1", "type": "nfs", "server": "192.0.2.20"}]
        found = sa.encryption_findings(cfg, home, storages, {"pbs-home"}, "Proxmox home", {"pbs-lab1": "198.51.100.8"})
        self.assertEqual({k: s for k, s, _, _ in found}, {
            "pbs-no-encryption-pbs-local": "low",                                   # same site, once for two nodes
            "pbs-no-encryption-pbs-lab": "medium",                                  # on another site
            "pbs-no-encryption-pbs-cloud": "medium",                                # outside the site's ranges
            "pbs-no-encryption-pbs-named": "medium",                                # an inventory name, on lab
            "pbs-no-encryption-pbs-dns": "low"})                                    # can't place it
        text = {k: t for k, _, t, _ in found}
        self.assertIn("Proxmox storage `pbs-lab` (PBS 198.51.100.7, datastore store1) has no encryption key; the "
                      "Backup Server is on site lab (Lab)", text["pbs-no-encryption-pbs-lab"])
        self.assertIn("outside the site's ranges", text["pbs-no-encryption-pbs-cloud"])
        self.assertIn("`pvesm set pbs-local --encryption-key autogen`", text["pbs-no-encryption-pbs-local"])
        self.assertEqual({w for *_, w in found}, {"Proxmox home"})
        bare = {"sites": [{"name": "home"}]}                                         # no ranges: nothing to compare
        self.assertEqual([s for _, s, _, _ in sa.encryption_findings(bare, sa.hmlib.sites(bare)[0],
                                                                      [pbs("x", "203.0.113.9")], set(), "Proxmox")],
                         ["low"])

    def test_firewall_and_updates_edge_cases(self):
        fw = lambda **kw: sa.firewall_state({"units": {}, "nft": [], "iptables": None, "ufw": None, "pvefw": None, **kw})
        self.assertEqual(fw(units={"firewalld": "inactive"})[0], False)       # no nft or iptables command at all
        self.assertIsNone(fw()[0])
        self.assertTrue(fw(iptables={"policy": "ACCEPT", "rules": 3, "drops": 0, "pvefw": 1})[0])   # pve-firewall jump
        self.assertTrue(fw(pvefw="Status: enabled/running")[0])
        self.assertIn("2 nft input chains: policy accept/drop", fw(nft=[
            {"chain": "INPUT", "policy": "accept", "rules": 0, "drops": 0},
            {"chain": "input", "policy": "drop", "rules": 4, "drops": 0}])[1])
        au = lambda **kw: sa.auto_updates({"pm": [], "apt": {}, "pkg": None, "timers": {}, "dnf": {}, **kw})
        self.assertIsNone(au()[0])                                           # neither apt nor dnf
        self.assertTrue(au(pm=["apt"], pkg="install ok installed", apt={"APT::Periodic::Unattended-Upgrade": "1"},
                           timers={"apt-daily-upgrade.timer": {"enabled": "enabled"}})[0])
        self.assertTrue(au(pm=["dnf"], timers={"dnf-automatic-install.timer": {"enabled": "enabled"}})[0])
        self.assertFalse(au(pm=["dnf"], timers={"dnf-automatic.timer": {"enabled": "enabled"}})[0])   # download only
        pve = WEAK + ["@@firewall", "pvefw|Status: disabled/running"]
        self.assertNotIn("no-auto-updates", keys(sa.host_findings(sa.parse_host({"output": pve}), self.today)))
        self.assertIsNone(sa.ssh_password({"passwordauthentication": "yes", "authenticationmethods": "publickey,password"}))

    def test_untrusted_output(self):
        evil = ["@@os", "name|x\x1b[31m" + "A" * 1000, "@@containers", "docker|/a|b`c|false|host|", "@@end"]
        facts = sa.parse_host({"output": evil})
        self.assertNotIn("\x1b", facts["os"])
        self.assertLess(len(facts["os"]), 420)
        self.assertEqual(sa.key_part("We|ird Name/..!"), "we-ird-name")
        self.assertEqual(sa.md("a|b<script>"), "a\\|b&lt;script>")

    def test_mac(self):
        outputs = {"fdesetup": "FileVault is Off.\n", "--getglobalstate": "Firewall is disabled. (State = 0)\n",
                   "--getstealthmode": "Firewall stealth mode is off\n",
                   "csrutil": "System Integrity Protection status: enabled.\n", "spctl": "assessments enabled\n",
                   "defaults": "someone\n", "ssh-add": "256 SHA256:x a (ED25519)\n",
                   "softwareupdate": "Software Update Tool\n\n* Label: macOS Tahoe 27.2.2-25C99\n\tTitle: …\n"}

        class R:
            def __init__(self, out):
                self.returncode, self.stdout, self.stderr = 0, out, ""

        def run(cmd, **kw):
            return R(next(v for k, v in outputs.items() if k in cmd or k == cmd[0]))
        st = sa.mac_checks(True, run=run)
        self.assertEqual((st["filevault"], st["firewall"], st["stealth"], st["sip"], st["gatekeeper"]),
                         ("off", False, False, True, True))
        self.assertTrue(st["auto_login"])
        self.assertNotIn("someone", json.dumps(st))                          # never the auto-login user's name
        self.assertEqual(st["agent_keys"], 1)
        f = keys(sa.mac_findings(st))
        self.assertEqual(f, {"mac-filevault-off": "info", "mac-firewall-off": "low",
                             "macos-update-macos-tahoe-27.2.2-25c99": "medium"})
        self.assertEqual(keys(sa.mac_findings({"filevault": "off", "auto_login": False, "sip": False})),
                         {"mac-filevault-off": "low", "mac-sip-off": "high"})



class SupportTests(unittest.TestCase):  # GitHub issue #269
    today = dt.date(2026, 12, 5)

    def facts(self, pretty, osid, ver, like="", modules=None):
        out = ["@@os", f"name|{pretty}", f"id|{osid}|{ver}|{like}"]
        if modules is not None:
            out += ["@@modules"] + modules
        return sa.parse_host({"output": out + ["@@end"]})

    def test_el8_retired_streams_and_runtimes(self):
        facts = self.facts("Rocky Linux 8.10 (Green Obsidian)", "rocky", "8.10", "rhel centos fedora", [
            "pkg|python3.12", "pkg|java-11-openjdk-headless",
            "stream|nodejs:20|4|npm nodejs-full-i18n nodejs-docs",
            "stream|perl-IO-Socket-SSL:2.066|2|perl-IO-Socket-SSL perl-Net-SSLeay",
            "stream|python27:2.7|6|python2-setuptools python2-setuptools-wheel python2",
            "stream|python36:3.6|1|python36", "stream|postgresql:15|5|postgresql postgresql-server x",
            "stream|nodejs:22|2|nodejs npm", "stream|httpd:2.4|1|httpd-tools"])
        self.assertEqual(facts["modules"]["streams"]["nodejs:20"]["count"], 4)
        found = sa.host_findings(facts, self.today)
        f = keys(found)
        self.assertEqual({k: v for k, v in f.items() if k.startswith(("el-", "os-"))}, {
            "el-stream-retired-nodejs-20": "medium", "el-stream-retired-python27-2.7": "low",
            "el-stream-retiring-nodejs-22": "info", "el-runtime-retired-java-11-openjdk-headless": "medium"})
        text = dict((k, t) for k, _, t in found)
        self.assertIn("4 installed package(s) of the EL8 module stream `nodejs:20` (npm, nodejs-full-i18n, "
                      "nodejs-docs, …) get no updates since 2026-04-30", text["el-stream-retired-nodejs-20"])

    def test_el9_default_packages_offered(self):  # GitHub issue #286: nginx 1.20 is supported longer than 1.24
        facts = self.facts("Rocky Linux 9.6 (Blue Onyx)", "rocky", "9.6", "rhel centos fedora", [
            "stream|nginx:1.24|3|nginx nginx-core nginx-filesystem", "stream|nodejs:22|2|nodejs npm",
            "stream|php:8.1|4|php php-fpm php-cli php-common"])
        found = sa.host_findings(facts, self.today)
        text = {k: t for k, _, t in found if k.startswith("el-")}
        self.assertEqual(set(text), {"el-stream-retiring-nginx-1.24", "el-stream-retiring-nodejs-22",
                                     "el-stream-retired-php-8.1"})                  # the keys as before
        self.assertTrue(text["el-stream-retiring-nginx-1.24"].endswith(
            "plan the move to a newer stream; or the EL9 default nginx 1.20 (plain packages, no module; supported until "
            "2032-05-31, the longest supported): `dnf module reset nginx` then `dnf distro-sync 'nginx*'`, a downgrade "
            "from 1.24: check the configuration and what uses it"), text["el-stream-retiring-nginx-1.24"])
        self.assertNotIn("default", text["el-stream-retiring-nodejs-22"])           # nodejs 16 ended in 2024
        self.assertIn("or the EL9 default php 8.0 (plain packages, no module; supported until 2032-05-31, the longest "
                      "supported)", text["el-stream-retired-php-8.1"])
        data = sa.support_dates()
        self.assertTrue(sa.el_default_option(data, "9", "postgresql:12", dt.date(2026, 5, 31), self.today).endswith(
            "`dnf module reset postgresql` then `dnf distro-sync 'postgresql*'`"))   # an upgrade: no warning
        self.assertEqual(sa.el_default_option(data, "8", "nginx:1.24", dt.date(2027, 5, 31), self.today), "")

    def test_os_releases(self):
        f = keys(sa.host_findings(self.facts("Debian GNU/Linux 12 (bookworm)", "debian", "12"), self.today))
        self.assertEqual(f, {"os-standard-ended-debian-12": "low"})
        f = keys(sa.host_findings(self.facts("Debian GNU/Linux 11 (bullseye)", "debian", "11"), self.today))
        self.assertEqual(f, {"os-eol-debian-11": "medium"})
        ubuntu = self.facts("Ubuntu 22.04.5 LTS", "ubuntu", "22.04", "debian")
        self.assertEqual(keys(sa.host_findings(ubuntu, self.today)), {})               # 207 days left
        self.assertEqual(keys(sa.support_findings(ubuntu, dt.date(2027, 1, 15))), {"os-eol-soon-ubuntu-22.04": "info"})
        f = keys(sa.host_findings(self.facts("CentOS Stream 8", "centos", "8", "rhel fedora"), self.today))
        self.assertEqual(f, {"os-eol-centos-stream-8": "medium"})
        for args in (("Debian GNU/Linux 13 (trixie)", "debian", "13"), ("Arch Linux", "arch", "rolling"),
                     ("Rocky Linux 9.9", "rocky", "9.9", "rhel centos fedora", [])):
            self.assertEqual(sa.support_findings(self.facts(*args), self.today), [])
        old = sa.parse_host({"output": ["@@os", "name|Debian GNU/Linux 11 (bullseye)", "@@end"]})
        self.assertEqual(sa.support_findings(old, self.today), [])        # collected before the id line

    def test_data_file(self):
        data = sa.support_dates()
        age = (dt.date.today() - dt.date.fromisoformat(data["checked"])).days
        self.assertLess(age, 400, "assets/support-dates.json is over a year old: check its sources and update it")
        for fam in data["os"].values():
            for rel in fam.values():
                self.assertLessEqual(rel["standard"], rel["end"])
        for table in list(data["el_streams"].values()) + list(data["el_packages"].values()):
            for k, v in table.items():
                dt.date.fromisoformat(v)
        for k in data["el_streams"]["8"]:
            self.assertRegex(k, r"^[a-z0-9-]+:[\w.]+$")


class FakePVE:
    """GET answers by path (documentation names and addresses only); a missing path is a 403."""
    def __init__(self, answers):
        self.answers = answers
        self.calls = []

    def _get(self, path, **params):
        import urllib.error
        self.calls.append((path, params))
        key = path + ("?" + "&".join(f"{k}={v}" for k, v in sorted(params.items())) if params else "")
        for k in (key, path):
            if k in self.answers:
                return self.answers[k]
        raise urllib.error.HTTPError(path, 403, "forbidden", {}, io.BytesIO(b"{}"))

    def get(self, path, **params):
        return self._get(path, **params)


PVE_ANSWERS = {
    "/version": {"version": "9.1.4"},
    "/access/permissions": {"/": {"Sys.Audit": 1, "VM.Audit": 1}},
    "/access/permissions?userid=root@pam": {"/": {"Permissions.Modify": 1, "Sys.Audit": 1}},
    "/access/permissions?userid=root@pam!pdm-admin": {"/": {"Permissions.Modify": 1}},
    "/access/permissions?userid=root@pam!mon": {"/": {"Sys.Audit": 1}},
    "/access/permissions?userid=ops@ldap": {"/": {"Permissions.Modify": 1}},
    "/access/permissions?userid=ops@ldap!ci": {"/": {"Permissions.Modify": 1}},
    "/access/permissions?userid=ops@ldap!old": {"/": {}},
    "/access/permissions?userid=homelab@pve": {"/": {"Sys.Audit": 1}},
    "/access/permissions?userid=homelab@pve!ro": {"/": {"Sys.Audit": 1}},
    "/access/permissions?userid=gone@pve": {"/": {"Permissions.Modify": 1}},
    "/access/users": [
        {"userid": "root@pam", "enable": 1, "expire": 0, "realm-type": "pam", "email": "root@example.test",
         "tokens": [{"tokenid": "pdm-admin", "privsep": 0, "expire": 0}, {"tokenid": "mon", "privsep": 1}]},
        {"userid": "ops@ldap", "enable": 1, "expire": 0, "realm-type": "ldap", "firstname": "Some", "comment": "x",
         "tokens": [{"tokenid": "ci", "privsep": 0}, {"tokenid": "old", "privsep": 1, "expire": 1000}]},
        {"userid": "homelab@pve", "realm-type": "pve", "tokens": [{"tokenid": "ro", "privsep": 1}]},
        {"userid": "gone@pve", "enable": 0, "realm-type": "pve"}],
    "/access/tfa": [{"userid": "homelab@pve", "entries": [{"type": "totp", "id": "a"}], "totp-locked": True}],
    "/access/domains": [{"realm": "pam", "type": "pam"}, {"realm": "ldap", "type": "ldap"}],
    "/access/domains/ldap": {"type": "ldap", "secure": 1},
    "/access/domains/pam": {"type": "pam"},
    "/cluster/firewall/options": {"enable": 1, "policy_in": "ACCEPT"},
    "/nodes": [{"node": "pve1", "status": "online"}, {"node": "pve2", "status": "online"},
               {"node": "pve3", "status": "offline"}],
    "/nodes/pve1/firewall/options": {"enable": 0},
    "/nodes/pve2/firewall/options": {},
    "/cluster/resources": [
        {"type": "lxc", "vmid": 101, "name": "web", "node": "pve1", "status": "running"},
        {"type": "lxc", "vmid": 102, "name": "db", "node": "pve1", "status": "running"},
        {"type": "lxc", "vmid": 103, "name": "safe", "node": "pve2", "status": "running"},
        {"type": "lxc", "vmid": 104, "name": "spare", "node": "pve2", "status": "stopped"},
        {"type": "lxc", "vmid": 900, "name": "tpl", "node": "pve2", "template": 1},
        {"type": "qemu", "vmid": 200, "name": "vm", "node": "pve1"},
        {"type": "qemu", "vmid": 201, "name": "win", "node": "pve1", "status": "running"},
        {"type": "qemu", "vmid": 202, "name": "fixed", "node": "pve1", "status": "running"},
        {"type": "qemu", "vmid": 203, "name": "partial", "node": "pve2", "status": "stopped"},
        {"type": "qemu", "vmid": 204, "name": "nokeys", "node": "pve2", "status": "running"},
        {"type": "qemu", "vmid": 205, "name": "legacy", "node": "pve2", "status": "running"},
        {"type": "qemu", "vmid": 901, "name": "efi-tpl", "node": "pve2", "template": 1}],
    "/nodes/pve1/qemu/200/config": {"ostype": "l26", "scsi0": "local-lvm:vm-200-disk-0"},
    "/nodes/pve1/qemu/201/config": {"ostype": "win11", "efidisk0": "local-lvm:vm-201-disk-0,efitype=4m,"
                                    "pre-enrolled-keys=1,size=4M"},
    "/nodes/pve1/qemu/202/config": {"ostype": "l26", "efidisk0": "local-lvm:vm-202-disk-0,efitype=4m,"
                                    "ms-cert=2023k,pre-enrolled-keys=1,size=4M"},
    "/nodes/pve2/qemu/203/config": {"ostype": "l26", "efidisk0": "local-lvm:vm-203-disk-0,efitype=4m,"
                                    "ms-cert=2023w,pre-enrolled-keys=1,size=4M"},
    "/nodes/pve2/qemu/204/config": {"ostype": "l26", "efidisk0": "local-lvm:vm-204-disk-0,efitype=4m,"
                                    "pre-enrolled-keys=0,size=4M"},
    "/nodes/pve2/qemu/205/config": {"ostype": "l26", "efidisk0": "local-lvm:vm-205-disk-0,size=1M"},
    "/nodes/pve2/qemu/901/config": {"ostype": "l26", "efidisk0": "local-lvm:base-901-disk-0,efitype=4m,"
                                    "pre-enrolled-keys=1,size=4M"},
    "/nodes/pve1/lxc/101/config": {"features": "nesting=1,mount=nfs;cifs", "net0": "name=eth0,ip=192.0.2.21/24",
                                   "lxc": [["lxc.apparmor.profile", "unconfined"], ["lxc.cap.drop", ""],
                                           ["lxc.mount.entry", "/dev/x dev/x none bind"]]},
    "/nodes/pve1/lxc/102/config": {"net0": "name=eth0,ip=dhcp"},
    "/nodes/pve2/lxc/103/config": {"unprivileged": 1, "features": "nesting=1", "net0": "name=eth0,ip=192.0.2.23/24"},
    "/nodes/pve2/lxc/104/config": {"net0": "name=eth0,ip=192.0.2.21/24"},
}


class ProxmoxTests(unittest.TestCase):
    def collect(self, **change):
        return sa.pve_collect(FakePVE({**PVE_ANSWERS, **change}))

    def test_collect(self):
        fake = FakePVE(PVE_ANSWERS)
        d = sa.pve_collect(fake)
        self.assertTrue(all(c[0].startswith("/") for c in fake.calls))
        text = json.dumps(d)
        for private in ("example.test", "Some", "comment"):
            self.assertNotIn(private, text)                                  # never e-mail, names or comments
        users = {u["userid"]: u for u in d["users"]}
        self.assertTrue(users["root@pam"]["admin"] and users["ops@ldap"]["admin"])
        self.assertFalse(users["homelab@pve"]["admin"])
        self.assertEqual([(t["id"], t["privsep"], t["admin"]) for t in users["root@pam"]["tokens"]],
                         [("pdm-admin", False, True), ("mon", True, False)])
        self.assertEqual(d["tfa"], {"homelab@pve": {"types": ["totp"], "locked": True}})
        self.assertEqual(d["realms"]["ldap"], {"type": "ldap", "tfa": None})
        self.assertEqual(d["firewall"], {"enable": True, "policy_in": "ACCEPT"})
        self.assertEqual(d["nodes"], {"pve1": {"firewall": False}, "pve2": {"firewall": True}})
        lxc = {c["vmid"]: c for c in d["lxc"]}
        self.assertEqual(sorted(lxc), [101, 102, 103, 104])                 # no template, no VM
        self.assertEqual(lxc[101]["ips"], ["192.0.2.21"])
        self.assertEqual(lxc[102]["ips"], [])                                # dhcp
        self.assertTrue(lxc[103]["unprivileged"])
        efi = {v["vmid"]: v for v in d["efi"]}
        self.assertEqual(sorted(efi), [201, 202, 203, 204, 205, 901])        # 200 has no EFI disk
        self.assertEqual((efi[201]["pre_enrolled"], efi[201]["ms_cert"], efi[201]["windows"]), (True, None, True))
        self.assertEqual((efi[203]["ms_cert"], efi[203]["windows"]), ("2023w", False))
        self.assertFalse(efi[204]["pre_enrolled"])
        self.assertTrue(efi[901]["template"])
        self.assertNotIn("vm-201-disk-0", text)                              # volume names are not kept
        self.assertNotIn("unread", d)
        no_audit = self.collect(**{"/access/permissions": {"/vms": {"VM.Audit": 1}}})
        self.assertIsNone(no_audit["tfa"])                                   # [] would mean "nobody", not "unknown"
        self.assertIn("second factors", no_audit["unread"])
        gone = {k: v for k, v in PVE_ANSWERS.items() if k != "/cluster/firewall/options"}
        d = sa.pve_collect(FakePVE(gone))
        self.assertIsNone(d["firewall"])
        self.assertEqual(d["unread"]["firewall"], "HTTP 403")

    def test_findings(self):
        d = self.collect()
        f = {k: (s, w) for k, s, _, w in sa.pve_findings(d, now=2000)}
        self.assertEqual(f["pve-no-tfa-root-pam"], ("medium", "Proxmox"))
        self.assertEqual(f["pve-no-tfa-ops-ldap"], ("medium", "Proxmox"))
        self.assertNotIn("pve-no-tfa-homelab-pve", f)                        # has TOTP, and no admin
        self.assertNotIn("pve-no-tfa-gone-pve", f)                           # disabled
        self.assertEqual(f["pve-tfa-locked-homelab-pve"][0], "info")
        self.assertEqual(f["pve-root-token-pdm-admin"][0], "medium")
        self.assertEqual(f["pve-root-token-mon"][0], "low")
        self.assertEqual(f["pve-token-privsep-ops-ldap-ci"][0], "low")
        self.assertEqual(f["pve-token-expired-ops-ldap-old"][0], "info")
        self.assertNotIn("pve-token-privsep-homelab-pve-ro", f)
        self.assertEqual(f["pve-firewall-accept-in"][0], "info")
        self.assertEqual(f["pve-node-firewall-off-pve1"], ("low", "pve1"))
        self.assertNotIn("pve-firewall-off", f)
        self.assertEqual(f["lxc-privileged-101"], ("medium", "web"))
        self.assertEqual(f["lxc-privileged-102"], ("low", "db"))
        self.assertNotIn("lxc-privileged-103", f)                            # unprivileged
        text = {k: t for k, _, t, _ in sa.pve_findings(d, now=2000)}
        self.assertIn("`nesting=1`, `mount=nfs;cifs`, `lxc.apparmor.profile: unconfined`, `lxc.cap.drop: (empty)`",
                      text["lxc-privileged-101"])
        self.assertNotIn("lxc.mount.entry", text["lxc-privileged-101"])
        # Secure Boot EFI disks without the Microsoft 2023 certificates (GitHub issue #145)
        self.assertEqual(f["pve-efi-ms-cert-201"], ("medium", "win"))
        self.assertEqual(f["pve-efi-ms-cert-203"], ("low", "partial"))      # stopped
        self.assertEqual(f["pve-efi-ms-cert-901"], ("low", "efi-tpl"))      # template
        for vmid in (200, 202, 204, 205):                                    # none, 2023k, no keys, legacy 2 MB
            self.assertNotIn(f"pve-efi-ms-cert-{vmid}", f)
        self.assertIn("qm enroll-efi-keys 201", text["pve-efi-ms-cert-201"])
        self.assertIn("BitLocker", text["pve-efi-ms-cert-201"])
        self.assertIn("2011", text["pve-efi-ms-cert-201"])
        self.assertIn("partly enrolled (`ms-cert=2023w`)", text["pve-efi-ms-cert-203"])
        self.assertNotIn("BitLocker", text["pve-efi-ms-cert-203"])
        self.assertIn("each clone", text["pve-efi-ms-cert-901"])
        self.assertNotIn("Proxmox VE 9", text["pve-efi-ms-cert-201"])
        old = {k: t for k, _, t, _ in sa.pve_findings(dict(d, version="8.4.1"), now=2000)}
        self.assertIn("needs Proxmox VE 9", old["pve-efi-ms-cert-201"])
        self.assertFalse(any(k.startswith("pve-efi") for k, *_ in sa.pve_findings(dict(d, efi=None), now=2000)))
        exposed = {"192.0.2.21": ["r1 tcp 443"]}
        f = {k: s for k, s, _, _ in sa.pve_findings(d, exposed, verify_tls=False, now=2000)}
        self.assertEqual(f["lxc-privileged-101"], "high")                    # weakened and forwarded
        self.assertEqual(f["lxc-privileged-104"], "low")                     # same address, but stopped
        self.assertEqual(f["pve-tls-verify-off"], "low")
        off = dict(d, firewall={"enable": False, "policy_in": "DROP"}, tfa=None)
        f = {k: s for k, s, _, _ in sa.pve_findings(off, now=2000)}
        self.assertEqual(f["pve-firewall-off"], "low")
        self.assertNotIn("pve-node-firewall-off-pve1", f)                    # the datacenter's is off anyway
        self.assertEqual(f["pve-tfa-unreadable"], "info")
        self.assertFalse(any(k.startswith("pve-no-tfa") for k in f))


ROUTEROS = {"devices": {"192.0.2.1": {"identity": {"name": "r1"}, "collected_at": "2026-11-21T07:00:00", "nat": [
    {"chain": "dstnat", "action": "dst-nat", "protocol": "tcp", "dst-port": "3390", "to-addresses": "192.0.2.5",
     "to-ports": "3389", "_flags": ""},
    {"chain": "dstnat", "action": "dst-nat", "protocol": "tcp", "dst-port": "443,8443", "to-addresses": "192.0.2.21",
     "src-address-list": "!TRUSTED", "_flags": ""},
    {"chain": "dstnat", "action": "dst-nat", "protocol": "tcp", "dst-port": "22", "to-addresses": "192.0.2.6",
     "src-address-list": "TRUSTED", "_flags": ""},
    {"chain": "dstnat", "action": "dst-nat", "to-addresses": "192.0.2.53", "connection-mark": "dns", "_flags": ""},
    {"chain": "dstnat", "action": "dst-nat", "to-addresses": "192.0.2.99", "_flags": ""},
    {"chain": "dstnat", "action": "dst-nat", "protocol": "tcp", "dst-port": "139,445", "to-addresses": "192.0.2.7",
     "_flags": ""},
    {"chain": "dstnat", "action": "dst-nat", "protocol": "tcp", "dst-port": "80", "to-addresses": "192.0.2.8",
     "_flags": "X"}],
    "findings": [{"key": "plaintext-www", "severity": "medium", "text": "plain-text service `www`"},
                 {"key": "ssh-any-address", "severity": "low", "text": "ssh", "accepted": True},
                 {"key": "x", "severity": "info", "text": "info only"}]}}}


class StaleAcceptTests(unittest.TestCase):  # GitHub issue #328
    ZABBIX = {"version": "8.0.3", "health": {"visible": True, "items": {}}}
    ADMIN = {"admin_user": {"enabled": False}, "guest": {"enabled": False}, "sso": {"saml": False},
             "mfa": {"configured": True, "groups_without": []}, "tokens": []}

    def pve(self, **change):
        e = sa.pve_collect(FakePVE({**PVE_ANSWERS, **change}))
        return e, {f[0] for f in sa.pve_findings(e)}

    def test_source_table(self):
        self.assertEqual(sa.accept_source("zabbix-tokens-no-expiry"), "zabbix-tokens")
        self.assertEqual(sa.accept_source("zabbix-health-queue"), "zabbix-health")
        self.assertEqual(sa.accept_source("Pve-Node-Firewall-Off-pve1"), "pve-node-firewall")
        self.assertEqual(sa.accept_source("pve-no-tfa-*"), "pve-tfa")                  # a pattern entry too
        self.assertEqual(sa.accept_source("lxc-privileged-101"), "pve-lxc")
        self.assertEqual(sa.accept_source("pve-tls-verify-off"), "pve")
        self.assertIsNone(sa.accept_source("zabbix-agent-system-run"))                  # the host's own audit
        self.assertIsNone(sa.accept_source("ssh-password-auth"))
        self.assertIsNone(sa.accept_source("forward-ssh-web1"))

    def test_unchecked_source_is_not_stale(self):
        acc = {"zabbix-tokens-no-expiry", "zabbix-guest-access", "zabbix-health-queue", "zabbix-gone"}
        ran = sa.zabbix_sources({**self.ZABBIX, "health": {"visible": False}})         # no admin token, no health
        self.assertEqual(sa.accept_review(acc, set(), ran), (
            ["zabbix-gone"], ["zabbix-guest-access", "zabbix-health-queue", "zabbix-tokens-no-expiry"]))
        ran = sa.zabbix_sources({**self.ZABBIX, "admin": {"error": "user.get: denied"}})
        self.assertIn("zabbix-tokens-no-expiry", sa.accept_review(acc, set(), ran)[1])
        ran = sa.zabbix_sources({**self.ZABBIX, "admin": {**self.ADMIN, "tokens_error": "denied"}})
        self.assertEqual(sa.accept_review(acc, set(), ran)[1], ["zabbix-tokens-no-expiry"])
        self.assertEqual(sa.accept_review({"lxc-privileged-101"}, set(), set()), ([], ["lxc-privileged-101"]))
        self.assertEqual(sa.accept_review({"ssh-gone"}, set(), set()), (["ssh-gone"], []))   # its audit ran
        self.assertEqual(sa.pve_sources(None), set())
        self.assertEqual(sa.pve_sources({"error": "unreachable"}), set())

    def test_source_ran_is_stale(self):
        acc = {"zabbix-tokens-no-expiry", "zabbix-guest-access", "zabbix-health-queue", "zabbix-gone"}
        ran = sa.zabbix_sources({**self.ZABBIX, "admin": self.ADMIN})
        self.assertEqual(sa.accept_review(acc, {"zabbix-guest-access"}, ran),
                         (["zabbix-gone", "zabbix-health-queue", "zabbix-tokens-no-expiry"], []))
        self.assertEqual(sa.accept_review(acc, set()), (sorted(acc), []))               # None: every check ran
        e, found = self.pve()
        self.assertEqual(sa.accept_review({"lxc-privileged-101", "lxc-privileged-999", "pve-efi-ms-cert-999"},
                                          found, sa.pve_sources(e)),
                         (["lxc-privileged-999", "pve-efi-ms-cert-999"], []))

    def test_firewall_pair(self):
        pair = {"pve-firewall-off", "pve-firewall-accept-in"}
        e, found = self.pve(**{"/cluster/firewall/options": {"enable": 0}})
        self.assertIn("pve-firewall-off", found)
        self.assertEqual(sa.accept_review(pair | {"pve-node-firewall-off-pve1"}, found, sa.pve_sources(e)), ([], []))
        e, found = self.pve()                                                           # on, input ACCEPT
        self.assertIn("pve-firewall-accept-in", found)
        self.assertEqual(sa.accept_review(pair, found, sa.pve_sources(e)), ([], []))
        e, found = self.pve(**{"/cluster/firewall/options": {"enable": 1, "policy_in": "DROP"},
                               "/nodes/pve1/firewall/options": {"enable": 1}})
        self.assertEqual(found & pair, set())                                           # neither state: both stale
        self.assertEqual(sa.accept_review(pair, found, sa.pve_sources(e)), (sorted(pair), []))
        # a node accept on its own host: the nodes aren't checked under a datacenter firewall that is off
        e, found = self.pve(**{"/cluster/firewall/options": {"enable": 0}})
        self.assertEqual(sa.accept_review({"pve-node-firewall-off-pve1"}, set(), sa.pve_sources(e)),
                         ([], ["pve-node-firewall-off-pve1"]))

    def test_unread_section(self):
        e = sa.pve_collect(FakePVE({k: v for k, v in PVE_ANSWERS.items() if k != "/nodes/pve1/lxc/101/config"}))
        found = {f[0] for f in sa.pve_findings(e)}
        self.assertIn("LXC configs", e["unread"])
        self.assertNotIn("lxc-privileged-101", found)
        self.assertEqual(sa.accept_review({"lxc-privileged-101", "pve-root-token-gone"}, found, sa.pve_sources(e)),
                         (["pve-root-token-gone"], ["lxc-privileged-101"]))
        e = sa.pve_collect(FakePVE({k: v for k, v in PVE_ANSWERS.items() if k != "/cluster/firewall/options"}))
        self.assertEqual(sa.accept_review({"pve-firewall-off", "pve-firewall-accept-in"},
                                          {f[0] for f in sa.pve_findings(e)}, sa.pve_sources(e)),
                         ([], ["pve-firewall-accept-in", "pve-firewall-off"]))
        e = self.pve(**{"/access/permissions": {"/vms": {"VM.Audit": 1}}})[0]           # no Sys.Audit on /access
        self.assertEqual(sa.accept_review({"pve-no-tfa-*"}, set(), sa.pve_sources(e)), ([], ["pve-no-tfa-*"]))

    def test_mfa_sibling(self):
        acc = {"zabbix-password-bypasses-sso", "zabbix-no-mfa", "zabbix-users-without-mfa"}
        for mfa, saml, key in (({"configured": False, "groups_without": []}, False, "zabbix-no-mfa"),
                               ({"configured": True, "groups_without": ["ops"]}, False, "zabbix-users-without-mfa"),
                               ({"configured": True, "groups_without": ["ops"]}, True, "zabbix-password-bypasses-sso")):
            d = {**self.ZABBIX, "admin": {**self.ADMIN, "mfa": mfa, "sso": {"saml": saml}}}
            found = {f[0] for f in sa.zabbix_findings(d)}
            self.assertEqual(found & acc, {key})
            self.assertEqual(sa.accept_review(acc, found, sa.zabbix_sources(d)), ([], []), key)
        d = {**self.ZABBIX, "admin": self.ADMIN}                                         # MFA everywhere: all stale
        self.assertEqual(sa.accept_review(acc, set(), sa.zabbix_sources(d)), (sorted(acc), []))
        d = {**self.ZABBIX, "admin": {**self.ADMIN, "mfa": {"error": "denied"}}}
        self.assertEqual(sa.accept_review(acc, set(), sa.zabbix_sources(d)), ([], sorted(acc)))


class JoinTests(unittest.TestCase):
    def test_audit_behind_the_update_check(self):  # GitHub issue #221
        local = lambda s: dt.datetime.fromisoformat(s).astimezone(dt.timezone.utc).isoformat(timespec="seconds")
        docs = {"updates.json": {"hosts": {
            "patched": {"collected_at": "2026-12-02T22:00:00", "security": 0},                 # local time, no zone
            "same": {"collected_at": "2026-12-02T21:00:00", "security": 3},
            "failed": {"collected_at": "2026-12-02T23:00:00", "error": "unreachable"},
            "unaudited": {"collected_at": "2026-12-02T23:00:00"}}},
            "security.json": {"hosts": {
                "patched": {"findings_at": local("2026-12-02T21:30:00"), "findings": []},
                "same": {"findings_at": local("2026-12-02T21:30:00"), "findings": []},
                "failed": {"findings_at": local("2026-12-02T21:30:00"), "findings": []},
                "unaudited": {"error": "unreachable"}}}}
        self.assertEqual(overview.security_behind_updates(docs), ["patched"])
        self.assertEqual(overview.security_behind_updates({"updates.json": {}, "security.json": {}}), [])

    def cfg(self):
        return {"_root": "/nonexistent", "sites": [{"name": "home", "ranges": ["192.0.2.0/24"]},
                                                   {"name": "lab", "ranges": ["198.51.100.0/24"]}]}

    def test_forwards(self):
        fwds = sa.port_forwards(self.cfg(), ROUTEROS["devices"])
        self.assertEqual([(x["to"], x["any_source"]) for x in fwds],
                         [("192.0.2.5", True), ("192.0.2.21", True), ("192.0.2.6", False), ("192.0.2.53", False),
                          ("192.0.2.99", True), ("192.0.2.7", True)])                # the disabled one is gone
        self.assertEqual(fwds[0]["ports"], {3389})                                  # the target's port (to-ports)
        self.assertEqual({x["site"] for x in fwds}, {"home"})
        f = {k: (s, w) for k, s, _, w in sa.forward_findings(fwds, {"192.0.2.5": "term1"})}
        self.assertEqual(f, {"forward-rdp-term1": ("high", "term1"), "forward-all-192.0.2.99": ("high", "192.0.2.99"),
                             "forward-smb-192.0.2.7": ("high", "192.0.2.7")})        # 139 and 445: one finding
        self.assertEqual(sa.exposure(fwds)["home"]["192.0.2.21"], ["r1 tcp 443,8443"])
        self.assertNotIn("192.0.2.6", sa.exposure(fwds)["home"])

    def test_network_and_updates(self):
        net = {"hosts": {"192.0.2.30": {"last_seen": "2026-11-20T10:00:00", "ports": [
            {"port": 23, "proto": "tcp"}, {"port": 111, "proto": "tcp"}, {"port": 11211, "proto": "tcp"}]},
            "192.0.2.5": {"ports": [{"port": 6379, "proto": "tcp"}]}}}
        f = {k: s for k, s, _, _ in sa.network_findings(net, {"192.0.2.5"}, {"192.0.2.30": "cam1"})}
        self.assertEqual(f, {"net-telnet-cam1": "high", "net-memcached-cam1": "medium"})   # no rpcbind, no audited host
        u = {"security": 3, "reboot_required": True, "reboot_reasons": ["linux-image"], "collected_at": "2026-11-20"}
        self.assertEqual({k: s for k, s, _ in sa.update_findings(u)},
                         {"security-updates": "low", "reboot-required": "info"})
        self.assertEqual(sa.update_findings(u, ["r1 tcp 443"])[0][1], "medium")
        self.assertEqual(sa.update_findings({"security": 0}), [])
        self.assertEqual(sa.update_findings({"error": "unreachable", "security": 3}), [])
        # Windows (#335): the named flags (and the search's own) are the reasons; a stale cache alone, or an older
        # entry's reboot_pending without sources, is no finding
        win = {"security": 0, "reboot_required": True, "reboot_pending": True, "reboot_pending_sources": ["cbs", "wu"],
               "reboot_pending_stale": [], "collected_at": "2026-11-20"}
        (key, sev, text), = sa.update_findings(win)
        self.assertEqual((key, sev), ("reboot-required", "info"))
        self.assertIn("a reboot is pending (cbs, wu, win_updates, 2026-11-20): installed updates take effect", text)
        self.assertEqual(sa.update_findings({**win, "reboot_required": False, "reboot_pending": False,
                                             "reboot_pending_sources": [],
                                             "reboot_pending_stale": ["server_manager_cache"]}), [])
        self.assertEqual(sa.update_findings({"security": 0, "reboot_required": False, "reboot_pending": True}), [])

    def test_site_accepts(self):
        import hmlib
        cfg = self.cfg()
        self.assertEqual(sa.site_accepts(cfg), {})
        cfg["security_audit"] = {"accept": ["Pve-Firewall-Off"]}
        self.assertEqual(sa.site_accepts(cfg), {"*": {"pve-firewall-off"}})
        cfg["security_audit"] = {"accept": {"lab": ["lxc-privileged-5"]}}
        self.assertEqual(sa.site_accepts(cfg), {"lab": {"lxc-privileged-5"}})
        cfg["security_audit"] = {"accept": {"nowhere": ["x"]}}
        with self.assertRaises(hmlib.ConfigError):
            sa.site_accepts(cfg)
        found = sa.as_dicts([("a", "low", "t", "web"), ("b", "low", "t", "Proxmox"), ("c", "low", "t")],
                            {"b"}, {"web": {"a"}})
        self.assertEqual([x.get("accepted") for x in found], [True, True, None])

class CommandTests(unittest.TestCase):
    def setUp(self):
        self.d = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, self.d)
        r = subprocess.run([sys.executable, str(SCRIPTS / "init_repo.py"), str(self.d), "--components", "ansible"],
                           cwd=self.d, capture_output=True, text=True)
        self.assertEqual(r.returncode, 0, r.stderr)
        subprocess.run([sys.executable, str(SCRIPTS / "config_set.py"),
                        "sites+={name: home}", "sites+={name: lab}"], cwd=self.d, capture_output=True, text=True)
        inv = self.d / "ansible/inventory/managed"
        (inv / "hosts.yml").write_text(
            "all:\n  children:\n    linux:\n      hosts:\n        web1:\n          ansible_host: 192.0.2.5\n"
            "        db1:\n          ansible_host: 192.0.2.6\n        lab1:\n          ansible_host: 198.51.100.5\n"
            "    site_lab:\n      hosts:\n        lab1:\n")
        (inv / "host_vars").mkdir()
        (inv / "host_vars/web1.yml").write_text("security_audit_accept: [SSH-password-auth, listen-redis, gone-key]\n")
        (self.d / "discovery").mkdir(exist_ok=True)
        self.db = self.d / "discovery/security.json"
        self.db.write_text(json.dumps({"collected_at": "2026-11-21T07:00:00+00:00", "hosts": {
            "web1": {"output": WEAK, "collected_at": "2026-11-21T07:00:00+00:00", "site": None},
            "db1": {"output": GOOD, "collected_at": "2026-11-20T07:00:00+00:00", "site": None},
            "lab1": {"error": "unreachable: timed out", "collected_at": "2026-11-21T07:00:00+00:00", "site": "lab"}}}))

    def audit(self, *args):
        return subprocess.run([sys.executable, str(SCRIPTS / "security_audit.py"), "--no-mac", *args], cwd=self.d,
                              capture_output=True, text=True)

    def test_group_wide_accepts_merge(self):  # GitHub issue #218
        inv = self.d / "ansible/inventory/managed"
        (inv / "group_vars").mkdir(exist_ok=True)
        (inv / "group_vars/linux.yml").write_text(
            "security_audit_accept_linux: [no-auto-updates, sudo-nopasswd-ansible, never-seen]\n")
        accepts, policy = sa.host_accepts(sa.load_inventory(self.d))
        self.assertIn("no-auto-updates", accepts["web1"])                         # merged into its own list
        self.assertIn("ssh-password-auth", accepts["web1"])
        self.assertEqual(policy["db1"], {k: "security_audit_accept_linux"
                                         for k in ("no-auto-updates", "sudo-nopasswd-ansible", "never-seen")})
        r = self.audit()
        self.assertEqual(r.returncode, 0, r.stderr)
        out = r.stdout
        self.assertIn("`no-auto-updates` (low)", out[out.index("## Accepted"):])  # accepted on web1
        self.assertIn("- db1: `sudo-nopasswd-ansible` (low)", out)
        self.assertNotIn("- db1: in security_audit_accept but not found", out)    # policy: not stale per host
        self.assertIn("- security_audit_accept_linux (a group or host var): found on no host any more "
                      "(remove them?): `never-seen`", out)
        self.assertNotIn("`no-auto-updates`", out.split("- security_audit_accept_linux")[1].split("\n")[0])

    def test_report_and_accepted(self):
        r = self.audit()
        self.assertEqual(r.returncode, 0, r.stderr)
        out = r.stdout
        self.assertIn("2 Linux host(s) from `security-audit.yml` (collected 2026-11-20 to 2026-11-21), 1 not reachable",
                      out)
        self.assertNotIn("`ssh-password-auth`", out[:out.index("## Hosts")])             # accepted on web1
        self.assertIn("- web1: `ssh-password-auth` (medium), `listen-redis` (medium)", out)
        self.assertIn("- web1: in security_audit_accept but not found any more (remove them?): `gone-key`", out)
        self.assertIn("· `sudo-nopasswd-ansible`", out)
        self.assertIn("## Not checked\n\n- lab1: unreachable: timed out", out)
        self.assertIn("| db1 | home | Rocky Linux 9.6 (Blue Onyx) | no | without-password | yes | yes | 1 | – |", out)
        self.assertIn("## Still to check by hand", out)
        self.assertIn("- Backups, if a Proxmox Backup Server keeps them: `proxmox_inventory.py`", out)   # no proxmox.json
        db = json.loads(self.db.read_text())["hosts"]
        f = {x["key"]: x for x in db["web1"]["findings"]}
        self.assertTrue(f["ssh-password-auth"]["accepted"])
        self.assertNotIn("accepted", f["ssh-root-login"])
        self.assertNotIn("findings", db["lab1"])
        self.assertEqual(db["web1"]["output"], WEAK)                                    # the raw data stays
        docs = {"security.json": json.loads(self.db.read_text()), "bmc.json": {}, "routeros.json": {},
                "updates.json": {}}
        c = overview.security_counts(docs)
        self.assertEqual(c["accepted"], 2)
        warn = [w for w in overview.glance_warnings(docs, {}, {}) if w.startswith("Security")]
        self.assertEqual(warn, [f"Security audit: {c['high']} high, {c['medium']} medium"])

    def test_site_report_file(self):  # one current file per site, no date in its name (GitHub issue #219)
        r = self.audit("--site", "lab", "--report")
        self.assertEqual(r.returncode, 0, r.stderr)
        rep = self.d / "docs/security-audit-lab.md"
        self.assertTrue(rep.is_file())
        self.assertIn("# Security audit — lab — ", rep.read_text())
        self.assertNotIn("web1", rep.read_text())
        home = self.audit("--site", "home", "--no-write").stdout          # the default site: no site_ group
        self.assertIn("| web1 | home |", home)
        self.assertNotIn("lab1", home)
        rep.write_text("edited by hand\n")
        r = self.audit("--site", "lab", "--report")
        self.assertEqual(r.returncode, 5)                                               # not a draft of the script
        self.assertEqual(rep.read_text(), "edited by hand\n")                           # never overwritten
        self.assertEqual(self.audit("--site", "lab", "--report", "--force").returncode, 0)
        self.assertNotEqual(rep.read_text(), "edited by hand\n")

    def test_refresh_keeps_what_was_written_by_hand(self):  # GitHub issue #205
        today = dt.date.today()
        db = json.loads(self.db.read_text())
        yesterday = (today - dt.timedelta(days=1)).isoformat()
        db["audits"] = {"home": {"date": yesterday, "findings": ["web1 · ssh-root-login", "old1 · gone-finding"]}}
        self.db.write_text(json.dumps(db))
        self.assertEqual(self.audit("--site", "home", "--report").returncode, 0)
        rep = self.d / "docs/security-audit-home.md"
        text = rep.read_text()
        self.assertTrue(text.rstrip().endswith(sa.MARKER))
        repo_bullet = next(l for l in text.splitlines() if l.startswith("- Repo: "))
        text = text.replace(repo_bullet, repo_bullet + "\n  - Checked by hand: `pre-commit --history` found nothing.")
        root_bullet = next(l for l in text.splitlines() if l.endswith("· `ssh-root-login`"))
        # the configuration class that fixes it (ansible/ownership.yml exists; GitHub issue #249)
        self.assertIn("(config class `users`: `hm_users_root_ssh: prohibit-password`) — ", root_bullet)
        text = text.replace(root_bullet, root_bullet + "\n  - db1: root logs in with keys only; web1 next week.")
        rep.write_text(text + "\n## Follow-up " + today.isoformat() + "\n\n- ssh-root-login fixed on web1.\n")
        plain = self.audit("--site", "home", "--no-write")
        self.assertIn("is now out of date: `security_audit.py --site home --report` updates it", plain.stderr)
        w = json.loads(self.db.read_text())
        w["hosts"]["web1"]["output"] = [l.replace("permitrootlogin yes", "permitrootlogin without-password")
                                        for l in WEAK]
        self.db.write_text(json.dumps(w))
        r = self.audit("--site", "home", "--report")                               # keeps the hand-written parts
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertIn("updated; kept", r.stderr)
        new = rep.read_text()
        self.assertIn(f"## Since the audit of {yesterday}", new)                    # not the pre-fix draft of today
        self.assertIn("- Repo: ", new)
        self.assertIn("  - Checked by hand: `pre-commit --history` found nothing.",
                      new[new.index("- Repo: "):new.index(sa.MARKER)])                 # still under its check
        for heading in re.findall(r"^## .*$", new[:new.index(sa.MARKER)], re.M):   # every one --refresh rewrites
            self.assertRegex(heading, sa.GENERATED, heading)
        below = new[new.index(sa.MARKER):]
        self.assertIn("## Kept from the earlier draft", below)                      # its finding is gone
        self.assertIn("  - db1: root logs in with keys only; web1 next week.", below)
        self.assertIn("## Follow-up", below)
        again = self.audit("--site", "home", "--report", "--refresh")
        self.assertEqual(again.returncode, 0, again.stderr)
        self.assertEqual(rep.read_text(), new)                                       # idempotent
        rep.write_text("# Audit written by hand\n\n## High\n\n### H1 — something\n")
        r = self.audit("--site", "home", "--report", "--refresh")
        self.assertEqual(r.returncode, 5)
        self.assertIn("not a draft from security_audit.py", r.stderr)

    def test_adopt_keeps_a_report_written_by_hand(self):  # GitHub issue #256
        db = json.loads(self.db.read_text())
        yesterday = (dt.date.today() - dt.timedelta(days=1)).isoformat()
        db["audits"] = {s: {"date": yesterday, "findings": []} for s in ("home", "lab")}
        self.db.write_text(json.dumps(db))
        by_hand = "# Audit written by hand\n\n## High\n\n### H1 — something\n\n- evidence   # spacing kept\n"
        lab, home = self.d / "docs/security-audit-lab.md", self.d / "docs/security-audit-home.md"
        lab.parent.mkdir(exist_ok=True)
        lab.write_text(by_hand)
        r = self.audit("--site", "lab", "--report")
        self.assertEqual(r.returncode, 5)                                            # the plain refusal stays
        self.assertIn("pass --adopt", r.stderr)
        self.assertIn("`security_audit.py --site lab --report --adopt`", r.stderr)
        self.assertEqual(lab.read_text(), by_hand)
        r = self.audit("--site", "lab", "--report", "--adopt", "--force")
        self.assertEqual(r.returncode, 2)                                            # one or the other
        self.assertIn("not allowed with argument", r.stderr)
        self.assertEqual(self.audit("--site", "lab", "--adopt").returncode, 2)       # only with --report
        self.assertEqual(lab.read_text(), by_hand)
        home.write_text(by_hand.replace("H1", "H2"))
        r = self.audit("--report", "--adopt")                                        # every site's file
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertIn("adopted", r.stderr)
        for f, h in ((lab, "H1"), (home, "H2")):
            text = f.read_text()
            self.assertIn(sa.DRAFT_SIGN, text[:text.index(sa.MARKER)])
            self.assertTrue(text.endswith(f"{sa.MARKER}\n\n{sa.ADOPTED}\n\n{by_hand.replace('H1', h)}"))
        adopted = lab.read_text()
        r = self.audit("--site", "lab", "--report")                                  # later runs: the normal merge
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertEqual(lab.read_text(), adopted)
        r = self.audit("--site", "lab", "--report", "--adopt")                       # a draft: merged, not adopted
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertEqual(lab.read_text(), adopted)
        self.assertNotIn("adopted", r.stderr)

    def test_adopt_report(self):  # GitHub issue #256
        new = "# Security audit — home — 2026-12-01\n\nDraft from `security_audit.py`: y.\n\n" + sa.MARKER + "\n"
        text, kept = sa.adopt_report("\n# by hand\n\nnotes\n\n", new)
        self.assertEqual(text, new + "\n" + sa.ADOPTED + "\n\n# by hand\n\nnotes\n")
        self.assertEqual(kept, 3)
        self.assertEqual(sa.refresh_report(text, new), (text, kept))

    def test_refresh_merge_rules(self):  # GitHub issue #205
        old = ("# Security audit — home — 2026-12-01\n\nDraft from `security_audit.py`: x.\n\n**Result**\n\n"
               "## Medium\n\n- a thing — web1, db1 · `k1`\n  - evidence for k1\n- other — db1 · `k2`\n\n"
               "### Notes by hand\n\nparagraph\n\n## Checked by hand (2026-12-01)\n\n- PBS ACL ok\n\n"
               "## Still to check by hand\n\nNot covered:\n- Repo: x\n")
        new = ("# Security audit — home — 2026-12-01\n\nDraft from `security_audit.py`: y.\n\n**Result**\n\n"
               "## Medium\n\n- a thing — db1 · `k1`\n\n## Still to check by hand\n\nNot covered:\n- Repo: x\n\n"
               + sa.MARKER + "\n")
        text, kept = sa.refresh_report(old, new)
        self.assertIn("- a thing — db1 · `k1`\n  - evidence for k1\n", text)          # matched by key
        self.assertNotIn("`k2`", text)
        below = text[text.index(sa.MARKER):]
        self.assertIn("### Notes by hand\n\nparagraph", below)
        self.assertIn("## Checked by hand (2026-12-01)\n\n- PBS ACL ok", below)
        self.assertEqual(kept, 5)
        self.assertEqual(sa.refresh_report(text, new)[0], text)
        with self.assertRaises(ValueError):
            sa.refresh_report("# by hand\n", new)

    def test_refresh_appliance_sections_stay_above_marker(self):  # GitHub issue #361
        def section(file, label, script, finding):
            return (f"## {label}\n\nFrom `{script}` (discovery/{file}; its own accept list `x`): not counted "
                    f"above.\n\n- high: {finding} — dev1 · `k-{file}`\n\n")
        head = "# Security audit — home — 2026-12-01\n\nDraft from `security_audit.py`: x.\n\n"
        old_secs = "".join(section(f, lab, scr, "not-inspected") for f, lab, scr, *_ in sa.NAS_AUDITS)
        new_secs = "".join(section(f, lab, scr, "current") for f, lab, scr, *_ in sa.NAS_AUDITS)
        hand_edited = section("truenas.json", "TrueNAS", "truenas_api.py audit", "kept") + "checked by hand\n\n"
        stale = section("synology.json", "Synology NAS", "synology_api.py audit", "old")   # left by an older run
        old = (head + old_secs + sa.MARKER + "\n\n" + stale + "## Follow-up 2026-12-01\n\nnotes\n\n" + hand_edited)
        new = head + new_secs + sa.MARKER + "\n"
        text, kept = sa.refresh_report(old, new)
        above, below = text.split(sa.MARKER)
        for _, label, *_ in sa.NAS_AUDITS:
            self.assertIn(f"## {label}\n", above)
        self.assertNotIn("not-inspected", text)
        self.assertNotIn("- high: old", text)                          # the stale generated copy is gone
        self.assertIn("## Follow-up 2026-12-01\n\nnotes", below)
        self.assertIn("- high: kept — dev1", below)                    # edited by hand: stays
        self.assertIn("checked by hand", below)
        self.assertEqual(kept, 2 + 4)
        self.assertEqual(sa.refresh_report(text, new)[0], text)

    def test_accept_patterns(self):  # GitHub issue #222
        h = sa.hmlib
        acc = h.accept_keys(["SUDO-nopasswd-*", "smb-guest-*", "*", "*-pi", "cloudflared-20??.*", "x"])
        self.assertEqual(h.accept_match("sudo-nopasswd-pi", acc, "medium"), "sudo-nopasswd-*")
        self.assertIsNone(h.accept_match("empty-password-guest", {"empty-*"}, "high"))     # never high by pattern
        self.assertEqual(h.accept_match("empty-password-guest", {"empty-password-guest"}, "high"), "empty-password-guest")
        self.assertIsNone(h.accept_match("password-pi", acc, "low"))                        # `*`, `*-pi`: no fixed start
        self.assertEqual(h.accept_unused(acc, {"sudo-nopasswd-pi", "cloudflared-2024.6.1"}),
                         {"smb-guest-*", "*", "*-pi", "x"})
        inv = self.d / "ansible/inventory/managed"
        (inv / "group_vars").mkdir(exist_ok=True)
        (inv / "group_vars/linux.yml").write_text(
            "security_audit_accept_linux: [sudo-nopasswd-*, uid0-*, nothing-like-this-*]\n")
        out = self.audit("--no-write").stdout
        accepted = out[out.index("## Accepted"):]
        self.assertIn("`sudo-nopasswd-pi` (medium, by `sudo-nopasswd-*`)", accepted)
        self.assertIn("`sudo-nopasswd-group-sudo` (low, by `sudo-nopasswd-*`)", accepted)
        self.assertIn("· `uid0-toor`", out[:out.index("## Accepted")])                     # high: still open
        self.assertIn("found on no host any more (remove them?): `nothing-like-this-*`", accepted)
        self.assertNotIn("`sudo-nopasswd-*`,", accepted.split("found on no host")[1])       # in use: not stale
        (inv / "host_vars/web1.yml").write_text("security_audit_accept: [listen-*, gone-*]\n")
        out = self.audit("--no-write").stdout
        self.assertIn("- web1: in security_audit_accept but not found any more (remove them?): `gone-*`", out)
        self.assertIn("`listen-redis` (medium, by `listen-*`)", out)

    def test_host_accept_of_a_proxmox_guest_finding(self):  # GitHub issue #223
        db = json.loads(self.db.read_text())
        db["proxmox"] = {"home": {**sa.pve_collect(FakePVE(PVE_ANSWERS)), "collected_at": "2026-11-21T07:00:00+00:00"}}
        db["hosts"]["web"] = {**db["hosts"]["db1"], "site": None}                     # LXC 101 `web`, audited too
        self.db.write_text(json.dumps(db))
        inv = self.d / "ansible/inventory/managed"
        (inv / "hosts.yml").write_text((inv / "hosts.yml").read_text().replace(
            "        db1:\n", "        web:\n          ansible_host: 192.0.2.9\n        db1:\n", 1))
        (inv / "host_vars/web.yml").write_text("security_audit_accept: [lxc-privileged-101]\n")
        for args in ((), ("--no-proxmox",)):
            out = self.audit("--site", "home", "--no-write", *args).stdout
            acc = out[out.index("## Accepted"):]
            self.assertIn("`lxc-privileged-101` (medium, accepted on web)", acc, args)
            self.assertNotIn("not found any more (remove them?): `lxc-privileged-101`", acc, args)
            self.assertNotIn("· `lxc-privileged-101`", out[:out.index("## Accepted")], args)   # not open
        (inv / "host_vars/web.yml").write_text("security_audit_accept: []\n")
        subprocess.run(["yq", "-i", '.security_audit.accept.home = ["lxc-privileged-101"]', "homelab.yaml"],
                       cwd=self.d, check=True)
        out = self.audit("--site", "home", "--no-write", "--no-proxmox").stdout
        self.assertIn("`lxc-privileged-101` (medium)", out[out.index("## Accepted"):])   # the site accept
        self.assertNotIn("accepted on", out)

    def test_accepts_whose_check_did_not_run(self):  # GitHub issue #328
        db = json.loads(self.db.read_text())
        answers = {k: v for k, v in PVE_ANSWERS.items() if k != "/nodes/pve1/lxc/102/config"}
        db["proxmox"] = {"home": {**sa.pve_collect(FakePVE(answers)), "collected_at": "2026-11-21T07:00:00+00:00"}}
        self.db.write_text(json.dumps(db))
        inv = self.d / "ansible/inventory/managed"
        (inv / "host_vars/web1.yml").write_text(
            "security_audit_accept: [lxc-privileged-102, zabbix-agent-old, gone-key]\n")
        subprocess.run(["yq", "-i", '.security_audit.accept.home = ["pve-firewall-off", "pve-firewall-accept-in", '
                        '"lxc-privileged-102", "stale-site-key"]', "homelab.yaml"], cwd=self.d, check=True)
        r = self.audit("--site", "home", "--no-write", "--no-proxmox")
        self.assertEqual(r.returncode, 0, r.stderr)
        acc = r.stdout[r.stdout.index("## Accepted"):]
        self.assertIn("- site home: in security_audit.accept but not found any more (remove them?): "
                      "`stale-site-key`\n", acc)                                  # the firewall pair: one is found
        self.assertIn("- site home: in security_audit.accept, not checked this run (kept): `lxc-privileged-102`", acc)
        self.assertIn("- web1: in security_audit_accept but not found any more (remove them?): `gone-key`\n", acc)
        self.assertIn("- web1: in security_audit_accept, not checked this run (kept): `lxc-privileged-102`, "
                      "`zabbix-agent-old`", acc)                                  # no zabbix-audit.json

    def test_proxmox_joins_and_history(self):
        db = json.loads(self.db.read_text())
        db["proxmox"] = {"home": {**sa.pve_collect(FakePVE(PVE_ANSWERS)), "collected_at": "2026-11-21T07:00:00+00:00"}}
        self.db.write_text(json.dumps(db))
        disc = self.d / "discovery"
        (disc / "routeros.json").write_text(json.dumps(ROUTEROS))
        (disc / "updates.json").write_text(json.dumps({"collected_at": "2026-11-21T07:00:00", "hosts": {
            "web1": {"security": 2, "collected_at": "2026-11-21T07:00:00"}, "db1": {"security": 1}}}))
        (disc / "network.json").write_text(json.dumps({"sites": {"home": {"updated_at": "2026-11-20T10:00:00", "hosts": {
            "192.0.2.30": {"last_seen": "2026-11-20T10:00:00", "ports": [{"port": 23, "proto": "tcp"}]},
            "192.0.2.5": {"ports": [{"port": 2375, "proto": "tcp"}]}}}}}))
        subprocess.run(["yq", "-i", '.security_audit.accept.home = ["pve-root-token-pdm-admin", "stale-site-key"]',
                        "homelab.yaml"], cwd=self.d, check=True)
        r = self.audit("--no-proxmox", "--report")
        self.assertEqual(r.returncode, 0, r.stderr)
        out = r.stdout
        self.assertIn("Proxmox at home (read-only token)", out)
        self.assertIn("| home | 9.1.4 | 3 (2 admin, 0 of them with TFA) |", out)              # one disabled
        self.assertIn("forwards tcp 3390 from any address to web1 (192.0.2.5) port 3389 (rdp)", out)
        self.assertIn("- 2 security updates pending (check-updates.yml, 2026-11-21): patch it (patch-linux.yml); a "
                      "port forward reaches it from any address (r1 tcp 3390) — web1 · `security-updates`", out)
        self.assertIn("1 security update pending (check-updates.yml, 2026-11-21): patch it (patch-linux.yml) "
                      "— db1 · `security-updates`", out)                         # low: not forwarded
        self.assertIn("— 192.0.2.30 · `net-telnet-192.0.2.30`", out)
        self.assertNotIn("net-docker-api", out)                                      # web1 is audited by the playbook
        self.assertIn("## Routers", out)
        self.assertIn("— r1 · `plaintext-www`", out)
        self.assertNotIn("ssh-any-address", out)                                     # accepted on the router
        self.assertIn("- site home: `pve-root-token-pdm-admin` (medium)", out)
        self.assertIn("in security_audit.accept but not found any more (remove them?): `stale-site-key`", out)
        self.assertIn("— Proxmox · `pve-no-tfa-root-pam`", out.replace("Proxmox home", "Proxmox"))
        saved = json.loads(self.db.read_text())
        self.assertEqual(saved["proxmox"]["home"]["version"], "9.1.4")              # the collected data stays
        site = {x["key"]: x for x in saved["sites"]["home"]["findings"]}
        self.assertEqual(site["forward-rdp-web1"]["where"], "web1")
        self.assertEqual(sorted(saved["audits"]), ["home", "lab"])                   # each site's report (#219)
        self.assertTrue((self.d / "docs/security-audit-home.md").is_file())
        self.assertTrue((self.d / "docs/security-audit-lab.md").is_file())
        self.assertEqual(sorted(p.name for p in (self.d / "docs").glob("security-audit*")),
                         ["security-audit-home.md", "security-audit-lab.md"])
        record = saved["audits"]["home"]["findings"]
        self.assertIn("web1 · forward-rdp-web1", record)
        self.assertIn("Proxmox home · pve-no-tfa-root-pam", record)
        self.assertIn("r1 · plaintext-www", record)
        self.assertNotIn("Proxmox home · pve-root-token-pdm-admin", record)         # accepted
        docs = {"security.json": saved, "bmc.json": {}, "routeros.json": {}, "updates.json": {}}
        c = overview.security_counts(docs)
        self.assertEqual(c["accepted"], 3)                                           # two on web1, one at the site
        self.assertGreaterEqual(c["medium"], len([x for x in record if "pve-no-tfa" in x]))
        ros = json.loads(json.dumps(ROUTEROS))
        ros["devices"]["192.0.2.1"]["nat"].pop(0)                                    # the RDP forward is closed
        (disc / "routeros.json").write_text(json.dumps(ros))
        db = json.loads(self.db.read_text())
        db["hosts"]["web1"]["output"] = WEAK + ["@@listen", "tcp LISTEN 0 1 0.0.0.0:23 0.0.0.0:*"]
        self.db.write_text(json.dumps(db))
        out = self.audit("--no-proxmox", "--report", "--force").stdout
        today = dt.date.today().isoformat()
        since = out[out.index(f"## Since the audit of {today}"):out.index("## High")]
        self.assertIn("- New: web1 · listen-telnet", since)
        heads = re.findall(r"^## .*$", out, re.M)
        self.assertTrue({"## High", "## Routers", "## Proxmox", "## Accepted"} <= set(heads), heads)
        self.assertEqual([h for h in heads if not sa.GENERATED.match(h)], [])      # --refresh rewrites them all
        self.assertIn("web1 · forward-rdp-web1", since.split("Gone")[1])
        lab = self.audit("--no-proxmox", "--site", "lab", "--no-write").stdout           # lab's own record
        self.assertIn(f"## Since the audit of {today}\n\n- New: none\n- Gone: none", lab)
        old_marker = sa.OLD_MARKERS[0]
        rep = self.d / "docs/security-audit-lab.md"
        rep.write_text(rep.read_text().replace(sa.MARKER, old_marker) + "\n## Follow-up\n\n- note-7f3\n")
        self.assertEqual(self.audit("--no-proxmox", "--site", "lab", "--report").returncode, 0)
        self.assertEqual(rep.read_text().count("note-7f3"), 1)                       # a report before 0.70.0
        self.assertNotIn(old_marker, rep.read_text())

    def test_hosts_gone_from_the_inventory_are_left_out(self):  # GitHub issue #240
        db = json.loads(self.db.read_text())
        db["hosts"]["gone1"] = {"output": WEAK, "collected_at": "2026-11-21T07:00:00+00:00", "site": None}
        self.db.write_text(json.dumps(db))
        r = self.audit("--no-proxmox", "--no-write")
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertNotIn("gone1", r.stdout)
        self.assertIn("left out: gone1", r.stderr)
        self.assertIn("forget_host.py gone1", r.stderr)

    def test_pbs_acl_and_encryption(self):
        subprocess.run(["yq", "-i", '.sites[0].ranges = ["192.0.2.0/24"] | .sites[1].ranges = ["198.51.100.0/24"]',
                        "homelab.yaml"], cwd=self.d, check=True)
        db = json.loads(self.db.read_text())
        db["hosts"]["pbs1"] = {"output": PBS, "collected_at": "2026-11-21T07:00:00+00:00", "site": None}
        db["hosts"]["pve1"] = {"output": PVE_NODE, "collected_at": "2026-11-21T07:00:00+00:00", "site": None}
        self.db.write_text(json.dumps(db))
        inv = self.d / "ansible/inventory/managed"                       # audited hosts are inventory hosts (#240)
        (inv / "hosts.yml").write_text((inv / "hosts.yml").read_text().replace(
            "    site_lab:", "        pbs1:\n          ansible_host: 192.0.2.20\n        pve1:\n    site_lab:"))
        pbs = lambda sid, server, node: {"storage": sid, "node": node, "type": "pbs", "server": server,
                                         "datastore": "store1", "shared": True}
        (self.d / "discovery/proxmox.json").write_text(json.dumps({"sites": {
            "home": {"storage": [pbs("pbs-home", "192.0.2.20", "pve1"), pbs("pbs-offsite", "198.51.100.9", "pve1")]},
            "lab": {"storage": [pbs("pbs-lab", "192.0.2.20", "lab-pve1")]}}}))
        r = self.audit("--no-proxmox")
        self.assertEqual(r.returncode, 0, r.stderr)
        out = r.stdout
        self.assertIn("the ACL of 1 Backup Server(s), the encryption of 2 `pbs` storage(s) (`proxmox.json`)", out)
        self.assertIn("— pbs1 · `pbs-datastore-admin-client1-pbs-store1`", out)
        self.assertIn("the Backup Server is on site lab", out)
        self.assertIn("— Proxmox home · `pbs-no-encryption-pbs-offsite`", out)
        self.assertNotIn("pbs-no-encryption-pbs-home", out)                         # pve1 has its key
        todo = out[out.index("## Still to check by hand"):]
        self.assertIn("encryption of the `pbs` storages at lab: run `security-audit.yml` on the Proxmox nodes", todo)
        self.assertNotIn("PBS users and ACL", todo)                                  # pbs1 reported its ACL
        saved = json.loads(self.db.read_text())
        self.assertEqual({x["key"]: x["severity"] for x in saved["sites"]["home"]["findings"]},
                         {"pbs-no-encryption-pbs-offsite": "medium"})
        subprocess.run(["yq", "-i", '.security_audit.accept.home = ["pbs-no-encryption-pbs-offsite"]', "homelab.yaml"],
                       cwd=self.d, check=True)
        (inv / "host_vars/pbs1.yml").write_text("security_audit_accept: [pbs-datastore-admin-wide-pbs-all]\n")
        out = self.audit("--no-proxmox", "--no-write").stdout
        self.assertIn("- site home: `pbs-no-encryption-pbs-offsite` (medium)", out)
        self.assertIn("- pbs1: `pbs-datastore-admin-wide-pbs-all` (medium)", out)
        db = json.loads(self.db.read_text())
        db["hosts"].pop("pbs1")
        self.db.write_text(json.dumps(db))
        out = self.audit("--no-proxmox", "--no-write").stdout
        self.assertIn("- Backups: PBS users and ACL (`DatastoreBackup`, not `DatastoreAdmin`): run `security-audit.yml`",
                      out)

    def test_errors(self):
        self.assertEqual(self.audit("--site", "nowhere").returncode, 3)
        self.assertEqual(self.audit("--host", "ghost").returncode, 4)
        self.db.unlink()
        r = self.audit()
        self.assertEqual(r.returncode, 4)
        self.assertIn("security-audit.yml", r.stderr)
        self.assertEqual(self.audit("--no-write", "--host", "web1").returncode, 4)
        self.assertFalse(self.db.exists())


class TemplateTests(unittest.TestCase):
    def test_playbook_reads_only(self):
        pb = (TEMPLATE / "ansible/playbooks/security-audit.yml").read_text()
        self.assertIn("check_mode: false", pb)
        self.assertIn("changed_when: false", pb)
        self.assertIn("{% raw %}", pb)                                                  # docker's {{.Name}}
        body = pb[pb.index("{% raw %}"):pb.index("{% endraw %}")]
        for word in (r"\brm\b", r"> */(?!dev/null)", r"\btee\b", r"sed -i", r"systemctl (start|stop|restart|enable)",
                     r"apt-get (install|upgrade|update|remove)", r"\bdnf (install|upgrade|remove)", r"\bchmod\b",
                     r"\buseradd\b", r"\bpasswd\s+-"):
            self.assertIsNone(re.search(word, body), word)
        self.assertNotIn("print $2", body.replace('"password|" $1', ""))               # never the hash field
        for section in ("@@pbs", "@@pve-keys", "acl list", "user list-tokens", "datastore list"):
            self.assertIn(section, body)
        pbs = body[body.index("@@pbs"):body.index("@@other")]
        self.assertNotRegex(pbs, r"\b(cat|head|tail|less|grep|sed|awk|cp|base64)\b[^\n|]*/etc/pve")   # key names only
        self.assertNotRegex(pbs, r"(email|firstname|lastname|comment)")              # user ids and flags only
        self.assertIn("security_merged", pb)
        self.assertIn("prev | combine(", pb)                                             # the Mac's checks stay

    def test_scaffolded_with_ansible(self):
        sys.path.insert(0, str(SCRIPTS))
        import init_repo
        self.assertIn("ansible/playbooks/security-audit.yml", init_repo.COMPONENTS["ansible"][2])
        self.assertIn("ansible/playbooks/sshd-settings.yml", init_repo.COMPONENTS["ansible"][2])   # GitHub issue #227

    def test_sshd_include_check(self):  # GitHub issue #266: ipa-client's single-file Include is not the directory
        pbs = TEMPLATE / "ansible/playbooks"
        found = set()
        for f in ("tasks/sshd-dropin.yml", "dist-upgrade-el.yml"):
            text = (pbs / f).read_text()
            m = re.search(r"grep -qiE '(\^\[\[:space:\]\]\*Include.*?)' (/etc/ssh/sshd_config|\"\$f\")", text)
            self.assertIsNotNone(m, f)
            if m.group(2) == '"$f"':                                      # openSUSE 16: only the vendor file
                self.assertIn('[ -e "$f" ] || f=/usr/etc/ssh/sshd_config', text, f)
            found.add(m.group(1))
        self.assertEqual(len(found), 1)                                    # one check in both places
        pattern = found.pop()
        for line, included in (("Include /etc/ssh/sshd_config.d/*.conf", True),         # EL9, Debian, Ubuntu
                               ("  include sshd_config.d/*", True),
                               ("Include /etc/ssh/sshd_config.d/04-ipa.conf /etc/ssh/sshd_config.d/*.conf", True),
                               ("Include /etc/ssh/sshd_config.d/04-ipa.conf", False),     # ipa-client on EL8
                               ("#Include /etc/ssh/sshd_config.d/*.conf", False),
                               ("Include /etc/ssh/sshd_config.d/*.conf.bak", False)):
            r = subprocess.run(["grep", "-qiE", pattern], input=line + "\n", text=True)
            self.assertEqual(r.returncode == 0, included, line)

    def test_sshd_playbooks_share_the_safe_path(self):  # GitHub issue #227
        pbs = TEMPLATE / "ansible/playbooks"
        task = (pbs / "tasks/sshd-dropin.yml").read_text()
        for step in ("/usr/sbin/sshd -t", "/usr/sbin/sshd -T", "TriggeredBy", "ControlPath=none",
                     "Put the previous configuration back", "validate: /usr/sbin/sshd -t -f %s", "path: /run/sshd"):
            self.assertIn(step, task)
        self.assertNotIn("systemd-run", "\n".join(l for l in task.splitlines() if not l.lstrip().startswith("#")))
        keys = (pbs / "ssh-keys-only.yml").read_text()
        settings = (pbs / "sshd-settings.yml").read_text()
        for pb in (keys, settings):
            self.assertIn("ansible.builtin.include_tasks: tasks/sshd-dropin.yml", pb)
            self.assertNotIn("ansible.builtin.blockinfile", pb)                       # only through the task file
        # hosts changed before keep their drop-in and block: same first line and marker (no change on a re-run)
        self.assertIn('"# homelab-infrastructure (ssh-keys-only.yml): keys only, no passwords. Read first, so it wins."',
                      keys)
        self.assertIn('sshd_dropin_marker: "ssh-keys-only.yml: keys only"', keys)
        self.assertIn('"# {mark} homelab-infrastructure {{ sshd_dropin_marker }} (sshd uses the first value it reads)"',
                      task)
        self.assertIn("Stop when an account would lose SSH access", keys)
        self.assertLess(keys.index("path: /run/sshd"), keys.index("Accounts with a password"))   # sshd -T needs it
        refused = settings[settings.index("sshd_settings_refused:"):settings.index("sshd_settings_only:")]
        for kw in ("passwordauthentication", "permitrootlogin", "authenticationmethods", "allowusers", "port",
                   "listenaddress", "match", "usepam", "pubkeyauthentication"):
            self.assertRegex(refused, rf"\b{kw}\b")
        self.assertIn("/etc/ssh/sshd_config.d/01-homelab-settings.conf", settings)       # before 50-redhat.conf
        self.assertIn("v is boolean", settings)                                          # YAML `no` is false
        text = sa.host_findings(sa.parse_host({"output": WEAK}))
        x11 = next(t for k, _, t in text if k == "ssh-x11-forwarding")
        self.assertIn("sshd-settings.yml", x11)
        self.assertIn("50-redhat.conf", x11)


if __name__ == "__main__":
    unittest.main()
