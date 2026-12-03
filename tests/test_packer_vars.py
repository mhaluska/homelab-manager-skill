"""packer_vars.py: the Packer site files from homelab.yaml (GitHub issues #181, #182, #189, #193, #194)."""
import os
import shutil
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from helpers import SCRIPTS, run  # noqa: E402

KEY = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIExampleExampleExampleExampleExampleExam root@ci"


class PackerVarsTests(unittest.TestCase):
    def setUp(self):
        self.d = Path(tempfile.mkdtemp())
        run("init_repo.py", str(self.d), "--components", "proxmox,templates", cwd=self.d)
        self.set("proxmox.default_node=pve1", "proxmox.default_storage=local-lvm",
                 "templates.build_network.ip=192.0.2.250/24", "templates.build_network.gateway=192.0.2.1",
                 "templates.build_network.bridge=vmbr0", "templates.build_network.dns=192.0.2.53",
                 'network.vlans=[{"id": 20, "name": "Build", "cidr": "192.0.2.0/24"}]')

    def tearDown(self):
        shutil.rmtree(self.d)

    def set(self, *pairs):
        r = run("config_set.py", *pairs, cwd=self.d)
        self.assertEqual(r.returncode, 0, r.stderr)

    def pv(self, *args):
        return run("packer_vars.py", *args, cwd=self.d)

    def read(self, build, name="site.pkrvars.hcl"):
        return (self.d / "packer" / build / name).read_text()

    def test_one_site_writes_each_build_directory(self):
        self.set("templates.build_network.vlan=Build", f'templates.root_ssh_keys=["{KEY}"]',
                 'templates.site_env={"CA_URL": "https://ca.example/root.pem", "AGENT": true}',
                 "templates.lvm.root_gib=12", "templates.lvm.fs=xfs", "templates.mirrors.rocky=https://mirror.example/rocky",
                 "templates.disk_cache=writeback")
        r = self.pv()
        self.assertEqual(r.returncode, 0, r.stderr)
        for build in ("linux", "debian-iso", "rocky-iso"):
            self.assertIn(f"wrote packer/{build}/site.pkrvars.hcl", r.stdout)
        linux = self.read("linux")
        self.assertIn("Generated from homelab.yaml", linux)
        self.assertIn('node               = "pve1"', linux)
        self.assertIn('storage            = "local-lvm"', linux)
        self.assertIn("build_vlan         = 20", linux)              # the VLAN name resolved
        self.assertIn('build_dns          = "192.0.2.53"', linux)
        self.assertIn(f'root_ssh_keys = [\n  "{KEY}",\n]', linux)
        self.assertNotIn("site ", linux.split("\n", 2)[2])            # one site: no site check
        self.assertIn('site_env = {\n  CA_URL = "https://ca.example/root.pem"\n  AGENT  = "true"\n}', linux)
        self.assertNotIn("root_lv_mib", linux)                        # only what packer/linux declares
        self.assertNotIn("rocky_mirror", linux)
        self.assertNotIn("disk_cache", linux)                         # #193: a clone keeps the base image's disk
        self.assertIn('disk_cache         = "writeback"', self.read("debian-iso"))
        rocky = self.read("rocky-iso")
        self.assertIn("root_lv_mib        = 12288", rocky)
        self.assertIn('root_fs            = "xfs"', rocky)
        self.assertIn('rocky_mirror       = "https://mirror.example/rocky"', rocky)
        self.assertNotIn("debian_mirror", rocky)
        self.assertNotIn("cpu_type", rocky)                           # unset: the distro file's applies
        self.assertIn("packer/rocky-iso/site.pkrvars.hcl: current", self.pv("--check").stdout)
        self.set("templates.build_network.gateway=192.0.2.254")
        r = self.pv("--check")
        self.assertEqual(r.returncode, 1)
        self.assertIn("packer/linux/site.pkrvars.hcl: differs from homelab.yaml", r.stdout)
        self.assertNotIn("192.0.2.254", self.read("linux"))           # --check writes nothing

    def test_values_packer_would_refuse_write_nothing(self):
        cases = [("templates.build_network.gateway=198.51.100.1", "is not in 192.0.2.0/24"),
                 ("templates.build_network.ip=192.0.2.250", "must be an address with its prefix"),
                 ("templates.build_network.vlan=Nope", "VLAN 'Nope' is not in network.vlans"),
                 ('templates.root_ssh_keys=["not a key"]', "must be a list of public keys"),
                 ("templates.lvm.disk_gib=8", "too small for root and swap"),
                 ("templates.mirrors.debian=https://deb.example/debian/", "without a trailing slash"),
                 ("templates.disk_cache=fast", "disk_cache 'fast' must be one of none, directsync"),
                 ('templates.site_env={"ca-url": "x"}', "site_env must map variable names"),
                 ("templates.node=", "no build node")]
        for pair, msg in cases:
            with self.subTest(pair):
                ok = self.d / "homelab.yaml"
                before = ok.read_text()
                if pair == "templates.node=":
                    self.set("proxmox.default_node=")
                else:
                    self.set(pair)
                r = self.pv()
                self.assertEqual(r.returncode, 1, r.stdout)
                self.assertIn(msg, r.stderr)
                self.assertFalse((self.d / "packer/linux/site.pkrvars.hcl").exists())
                ok.write_text(before)

    def test_another_site_needs_its_own_build_network(self):  # #189: the top-level one is the default site's
        r = run("init_repo.py", "--name-default-site", "home", cwd=self.d)
        self.assertEqual(r.returncode, 0, r.stderr + r.stdout)
        self.set('sites+={"name": "offsite", "proxmox": {"endpoint": "https://pve-off.example:8006", '
                 '"default_node": "off1", "default_storage": "local-zfs"}}', "templates.sshd_hardening=false")
        r = self.pv("--site", "offsite")
        self.assertEqual(r.returncode, 1)
        self.assertIn("set sites[offsite].templates.build_network", r.stderr)
        self.assertIn("is not used for another site", r.stderr)
        self.assertEqual(list((self.d / "packer/linux").glob("site-offsite*")), [])
        # #194: a site without its own templates block builds none: --all skips it, --site still says why
        r = self.pv("--all", "--check")
        self.assertNotIn("not written", r.stderr)
        self.assertIn("offsite: skipped — no sites[offsite].templates block", r.stderr)
        self.assertNotIn("site-offsite", r.stdout)
        self.assertEqual(self.pv("--all").returncode, 0)
        self.assertEqual(self.pv("--all", "--check").returncode, 0)
        self.assertEqual(list((self.d / "packer/linux").glob("site-offsite*")), [])
        self.set("sites[offsite].templates.build_network.ip=198.51.100.250/24",
                 "sites[offsite].templates.build_network.gateway=198.51.100.1",
                 "sites[offsite].templates.build_network.bridge=vmbr1")
        r = self.pv("--all")
        self.assertEqual(r.returncode, 0, r.stderr)
        off = self.read("linux", "site-offsite.pkrvars.hcl")
        self.assertIn('site               = "offsite"', off)
        self.assertIn('node               = "off1"', off)
        self.assertIn('build_ip           = "198.51.100.250/24"', off)
        self.assertIn("sshd_hardening     = false", off)                # inherited from the top level
        self.assertIn('site               = "home"', self.read("linux", "site-home.pkrvars.hcl"))
        sys.path.insert(0, str(SCRIPTS))
        import hmlib
        cfg = hmlib.load_config(self.d)
        off_tpl = hmlib.site_config(cfg, "offsite")["templates"]
        self.assertEqual(off_tpl["build_network"]["bridge"], "vmbr1")
        self.set("templates.node=pve1")
        cfg = hmlib.load_config(self.d)
        self.assertNotIn("node", hmlib.site_config(cfg, "offsite")["templates"])     # site-only keys stay home's
        self.assertEqual(hmlib.site_config(cfg, "home")["templates"]["node"], "pve1")


class WithSecretsSignalTests(unittest.TestCase):  # GitHub issue #190
    def test_interrupt_reaches_the_child_of_a_wrapper_that_ignores_it(self):
        import signal
        import subprocess
        sys.path.insert(0, str(SCRIPTS))
        import with_secrets
        # like Packer: the wrapper catches INT and waits for its plugin child, which stops on INT
        child = ("import time\ntry:\n    print('ready', flush=True)\n    time.sleep(60)\n"
                 "except KeyboardInterrupt:\n    raise SystemExit(3)")
        wrapper = ("import signal, subprocess, sys; signal.signal(signal.SIGINT, lambda *a: None); "
                   f"c = subprocess.Popen([sys.executable, '-c', {child!r}]); sys.exit(10 + c.wait())")
        saved = {s: signal.getsignal(s) for s in (signal.SIGINT, signal.SIGTERM, signal.SIGHUP)}
        proc = subprocess.Popen([sys.executable, "-c", wrapper], stdout=subprocess.PIPE, text=True,
                                start_new_session=True)
        try:
            with_secrets.forward_signals(proc)
            self.assertEqual(proc.stdout.readline().strip(), "ready")
            signal.getsignal(signal.SIGINT)(signal.SIGINT, None)      # what an INT to with_secrets.py does
            self.assertEqual(proc.wait(timeout=20), 13)               # the child stopped, then the wrapper
        finally:
            for s, h in saved.items():
                signal.signal(s, h)
            if proc.poll() is None:
                os.killpg(proc.pid, signal.SIGKILL)
            proc.stdout.close()

    def test_reader_gone_exits_quietly(self):   # GitHub issue #238
        import subprocess
        # with_secrets' relay on its real stdout, read by a `head -1` that then goes away
        script = ("import subprocess, sys; sys.path.insert(0, %r); import with_secrets; "
                  "p = subprocess.Popen([sys.executable, '-c', 'for i in range(10**6): print(i)'], "
                  "stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, bufsize=1); "
                  "sys.exit(with_secrets.relay(p, []))") % str(SCRIPTS)
        proc = subprocess.Popen([sys.executable, "-c", script], stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                                text=True)
        self.assertEqual(proc.stdout.readline().strip(), "0")
        proc.stdout.close()
        _, err = proc.communicate(timeout=30)
        self.assertEqual(err, "")                     # no BrokenPipeError traceback
        self.assertNotEqual(proc.returncode, 0)       # the command did not finish its output


if __name__ == "__main__":
    unittest.main()
