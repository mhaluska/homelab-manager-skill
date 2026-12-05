"""Tests for shared helpers in hmlib.py: atomic writes and locks."""
import json
import os
import re
import shutil
import sys
import tempfile
import threading
import unittest
import unittest.mock
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from helpers import SCRIPTS  # noqa: E402

sys.path.insert(0, str(SCRIPTS))
import hmlib  # noqa: E402


class AtomicWriteTests(unittest.TestCase):
    def setUp(self):
        self.d = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, self.d)

    def test_replaces_content_and_keeps_mode(self):
        f = self.d / "homelab.yaml"
        f.write_text("old\n")
        f.chmod(0o600)
        hmlib.atomic_write(f, "new\n")
        self.assertEqual(f.read_text(), "new\n")
        self.assertEqual(f.stat().st_mode & 0o777, 0o600)
        self.assertEqual(sorted(p.name for p in self.d.iterdir()), ["homelab.yaml"])   # no temporary file left

    def test_failed_write_leaves_the_old_file(self):
        f = self.d / "network.json"
        f.write_text('{"sites": {}}\n')
        with unittest.mock.patch.object(hmlib.os, "replace", side_effect=OSError("disk full")):
            with self.assertRaises(OSError):
                hmlib.atomic_write(f, '{"sites": {"a": 1}}\n')
        self.assertEqual(f.read_text(), '{"sites": {}}\n')
        self.assertEqual(sorted(p.name for p in self.d.iterdir()), ["network.json"])
        with self.assertRaises(TypeError):   # an error while writing: same
            hmlib.atomic_write(f, None)
        self.assertEqual(f.read_text(), '{"sites": {}}\n')

    def test_concurrent_site_writes_keep_both(self):
        f = self.d / "discovery" / "network.json"
        sites = [{"name": f"s{i}", "default": False} for i in range(8)]
        orig = hmlib.site_parts

        def slow_parts(*a, **kw):   # widen the read-modify-write window
            parts = orig(*a, **kw)
            threading.Event().wait(0.02)
            return parts
        with unittest.mock.patch.object(hmlib, "site_parts", slow_parts):
            threads = [threading.Thread(target=hmlib.write_site_part, args=(f, st, {"n": i}))
                       for i, st in enumerate(sites)]
            for t in threads:
                t.start()
            for t in threads:
                t.join()
        self.assertEqual(sorted(json.loads(f.read_text())["sites"]), sorted(hmlib.site_key(s) for s in sites))

    def test_ssh_cmd(self):
        cmd = hmlib.ssh_cmd("10.0.0.1", ["sh", "-s"], user="ops", port=2222, timeout=5, options=["-o", "X=1"])
        self.assertEqual(cmd[cmd.index("--"):], ["--", "10.0.0.1", "sh", "-s"])
        self.assertIn("BatchMode=yes", cmd)
        self.assertIn("ConnectTimeout=5", cmd)
        self.assertEqual(cmd[cmd.index("-p") + 1], "2222")
        self.assertEqual(cmd[cmd.index("-l") + 1], "ops")
        self.assertLess(cmd.index("X=1"), cmd.index("ControlMaster=no"))
        for opt in hmlib.SSH_SAFE_OPTS:
            self.assertIn(opt, cmd)
        self.assertNotIn("-p", hmlib.ssh_cmd("h1", ["true"]))
        for bad in ("-oProxyCommand=x", "", "a b"):
            with self.assertRaises(ValueError):
                hmlib.ssh_cmd(bad, ["true"])

    def test_scripts_write_repository_files_atomically(self):
        allowed = {("check_env.py", "f.write_text(ssl.DER_cert_to_PEM_cert(der))"),   # a new CA file in a temp dir
                   ("init_repo.py", "(target / rel).write_text(files[rel])"),        # new files of the scaffold
                   ("init_repo.py", "(target / rel).write_text(body)")}
        found = {(p.name, m.group(0).strip()) for p in SCRIPTS.glob("*.py")
                 for m in re.finditer(r"^.*\.write_text\(.*$", p.read_text(), re.M)}
        self.assertEqual(found - allowed, set(), "use hmlib.atomic_write for files in the user's repository")



class GitIgnoredCaTests(unittest.TestCase):  # GitHub issue #270
    def test_warns_once_for_an_ignored_ca_file(self):
        import contextlib
        import io
        import subprocess
        d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, d)
        subprocess.run(["git", "init", "-q", d], check=True)
        Path(d, ".gitignore").write_text("*.pem\n!ca/**/*.pem\n")
        for rel in ("certs/nas.pem", "ca/nas.pem"):
            Path(d, rel).parent.mkdir(exist_ok=True)
            Path(d, rel).write_text("x")
        self.assertTrue(hmlib.git_ignored(d, Path(d, "certs/nas.pem")))
        self.assertFalse(hmlib.git_ignored(d, Path(d, "ca/nas.pem")))
        self.assertFalse(hmlib.git_ignored(d, "/etc/hosts"))           # outside the repo
        err = io.StringIO()
        with contextlib.redirect_stderr(err):
            for _ in range(2):
                hmlib.warn_if_git_ignored(d, Path(d, "certs/nas.pem"), "synology_ca_cert")
            hmlib.warn_if_git_ignored(d, Path(d, "ca/nas.pem"), "synology_ca_cert")
        self.assertEqual(err.getvalue().count("Warning:"), 1)
        self.assertIn("synology_ca_cert", err.getvalue())
        self.assertIn("under ca/", err.getvalue())


class InventoryCacheTests(unittest.TestCase):  # GitHub issue #278
    def setUp(self):
        self.d = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, self.d)
        (self.d / ".git").mkdir()
        self.inv = self.d / "ansible/inventory/managed"
        (self.inv / "group_vars").mkdir(parents=True)
        (self.inv / "hosts.yml").write_text("all:\n  hosts:\n    web01: {}\n")
        (self.inv / "group_vars/all.yml").write_text("a: 1\n")
        bin_ = self.d / "bin"
        bin_.mkdir()
        self.calls = self.d / "calls"
        fake = bin_ / "ansible-inventory"
        fake.write_text(f"#!/bin/sh\necho x >> {self.calls}\necho '{{\"_meta\": {{\"hostvars\": {{\"web01\": {{}}}}}}}}'\n")
        fake.chmod(0o755)
        env = {k: v for k, v in os.environ.items() if not k.startswith("ANSIBLE_")}
        patcher = unittest.mock.patch.dict(os.environ, {**env, "PATH": f"{bin_}:{os.environ['PATH']}"}, clear=True)
        patcher.start()
        self.addCleanup(patcher.stop)

    def read(self):
        hmlib._ANSIBLE.clear()                       # a new run: only the disk cache is left
        data, _ = hmlib.ansible_inventory(self.d)
        self.assertIn("web01", data["_meta"]["hostvars"])
        return len(self.calls.read_text().splitlines())

    def test_reused_until_something_changes(self):
        self.assertEqual(self.read(), 1)
        self.assertEqual(self.read(), 1)                                   # from .git/hm-ansible-inventory.json
        cache = self.d / ".git" / hmlib.INVENTORY_CACHE
        self.assertEqual(cache.stat().st_mode & 0o777, 0o600)
        (self.inv / "group_vars/all.yml").write_text("a: 22\n")           # a changed var file
        self.assertEqual(self.read(), 2)
        self.assertEqual(self.read(), 2)
        os.environ["ANSIBLE_INVENTORY_ENABLED"] = "yaml"                   # a setting that changes the answer
        self.assertEqual(self.read(), 3)
        (self.d / "ansible/ansible.cfg").write_text("[defaults]\n")
        self.assertEqual(self.read(), 4)
        cache.write_text("{broken")
        self.assertEqual(self.read(), 5)                                   # a broken cache is read again

    def test_read_only_callers_do_not_write_it(self):
        with unittest.mock.patch.object(hmlib, "INVENTORY_CACHE_WRITE", False):
            self.assertEqual(self.read(), 1)
            self.assertEqual(self.read(), 2)
        self.assertFalse((self.d / ".git" / hmlib.INVENTORY_CACHE).exists())

    def test_dynamic_inventory_and_no_git_are_not_cached(self):
        (self.inv / "proxmox.yml").write_text("plugin: community.general.proxmox\n")
        self.assertEqual(self.read(), 1)
        self.assertEqual(self.read(), 2)
        (self.inv / "proxmox.yml").unlink()
        shutil.rmtree(self.d / ".git")
        self.assertEqual(self.read(), 3)
        self.assertEqual(self.read(), 4)


class ExitCodeTests(unittest.TestCase):  # GitHub issue #156: 1 = found something, 4 = could not run
    def test_exit_main(self):
        import io
        import contextlib
        import proxmox_inventory
        def fails():
            raise proxmox_inventory.PveError("https://pve:8006: unreachable")
        err = io.StringIO()
        with contextlib.redirect_stderr(err):
            self.assertEqual(hmlib.exit_main(fails), 4)
        self.assertIn("unreachable", err.getvalue())
        self.assertEqual(hmlib.exit_main(lambda a: a, 1), 1)
        def plain():
            raise SystemExit("not an API error")
        with self.assertRaises(SystemExit):
            hmlib.exit_main(plain)


def ne_archive(rules) -> bytes:
    """A synthetic com.apple.networkextension.plist: an NSKeyedArchiver with an application firewall configuration
    and the Local Network one, whose path rules are (bundle id, DenyMulticast, MulticastPreferenceSet)."""
    import plistlib
    U, objs = plistlib.UID, ["$null"]

    def add(o):
        objs.append(o)
        return U(len(objs) - 1)
    cls = add({"$classname": "NEPathRule", "$classes": ["NEPathRule", "NSObject"]})
    listed = [add({"$class": cls, "SigningIdentifier": add(i), "DenyMulticast": deny, "MulticastPreferenceSet": dec,
                   "Path": U(0)}) for i, deny, dec in rules]
    pc = add({"$class": cls, "Rules": add({"$class": cls, "NS.objects": listed}), "Enabled": True})
    fw = add({"$class": cls, "Name": add("com.apple.preferences.application-firewall"), "PathController": U(0)})
    lan = add({"$class": cls, "Name": add({"$class": cls, "NS.string": "com.apple.preferences.networkprivacy-1"}),
               "PathController": pc})
    index = add({"$class": cls, "NS.keys": [add("UserMap")], "NS.objects": [U(0)]})
    return plistlib.dumps({"$version": 100000, "$archiver": "NSKeyedArchiver", "$objects": objs,
                           "$top": {"Version": 1, "Index": index, "A": fw, "B": lan}}, fmt=plistlib.FMT_BINARY)


class LocalNetworkTests(unittest.TestCase):  # GitHub issues #253, #251
    def setUp(self):
        import plistlib
        self.d = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, self.d)
        app = self.d / "Fake Code.app" / "Contents"
        (app / "MacOS").mkdir(parents=True)
        (app / "Info.plist").write_bytes(plistlib.dumps({"CFBundleIdentifier": "com.example.fake-code",
                                                         "CFBundleName": "Fake Code"}))
        self.ps = (f"    1     0 /sbin/launchd\n   50     1 {app}/MacOS/fake code\n   60    50 /bin/zsh\n"
                   f"   70    60 /opt/homebrew/Cellar/python/Python.app/Contents/MacOS/Python\n")
        self.prefs = self.d / "ne.plist"

    def app(self, *rules):
        self.prefs.write_bytes(ne_archive(rules))
        return hmlib.local_network_app(pid=70, ps_out=self.ps, prefs=self.prefs)

    def test_ancestors_and_bundle(self):
        self.assertEqual(hmlib.process_ancestors(70, self.ps)[0], "/bin/zsh")      # the process itself left out
        self.assertEqual(len(hmlib.process_ancestors(70, self.ps)), 3)
        self.assertEqual(hmlib.process_ancestors(5, "    5     6 /a\n    6     5 /b\n"), ["/b", "/a"])  # a loop ends
        self.assertEqual(hmlib.process_ancestors(70, ""), [])
        self.assertEqual(hmlib.app_bundle("/Applications/Claude.app/Contents/Frameworks/Claude Helper.app/Contents/"
                                          "MacOS/Claude Helper"), Path("/Applications/Claude.app"))
        self.assertIsNone(hmlib.app_bundle("/usr/bin/python3"))
        self.assertIsNone(hmlib.local_network_app(pid=50, ps_out=self.ps, prefs=self.prefs))   # no app above

    def test_rules(self):
        app = self.app(("com.example.other", True, True), ("com.example.fake-code", False, True))
        self.assertEqual((app["name"], app["id"], app["allowed"], app["decided"]),
                         ("Fake Code", "com.example.fake-code", True, True))
        app = self.app(("com.example.fake-code", True, False))                    # denied, never asked
        self.assertEqual((app["allowed"], app["decided"]), (False, False))
        app = self.app(("com.example.fake-code", True, True))                     # turned off
        self.assertEqual((app["allowed"], app["decided"]), (False, True))
        app = self.app(("com.example.other", False, True))                        # no rule of its own
        self.assertEqual((app["allowed"], app["decided"]), (None, False))
        self.prefs.write_bytes(b"not a plist")                                    # unreadable: unknown
        app = hmlib.local_network_app(pid=70, ps_out=self.ps, prefs=self.prefs)
        self.assertEqual((app["name"], app["allowed"], app["decided"]), ("Fake Code", None, None))
        app = hmlib.local_network_app(pid=70, ps_out=self.ps, prefs=self.d / "missing.plist")
        self.assertEqual((app["allowed"], app["decided"]), (None, None))
        import plistlib
        self.prefs.write_bytes(plistlib.dumps({"$objects": [], "$top": {}}))       # another layout: unknown
        self.assertIsNone(hmlib.local_network_rules(self.prefs))

    def test_system_python(self):
        self.assertTrue(hmlib.is_system_python("/Library/Developer/CommandLineTools/usr/bin/python3"))
        self.assertTrue(hmlib.is_system_python("/Applications/Xcode.app/Contents/Developer/usr/bin/python3"))
        self.assertFalse(hmlib.is_system_python("/opt/homebrew/opt/python@3.13/bin/python3.13"))

    def test_check_env(self):
        import check_env
        app = {"name": "Fake Code", "id": "com.example.fake-code", "allowed": True, "decided": True}
        with unittest.mock.patch.object(check_env.sys, "platform", "darwin"):
            self.assertEqual(check_env.check_local_network(None, app)[0]["ok"], True)
            row = check_env.check_local_network(None, {**app, "allowed": False, "decided": False})[0]
            self.assertIsNone(row["ok"])                                          # a warning, not a failure
            self.assertIn("not allowed (never asked)", row["detail"])
            self.assertIn("then restart Fake Code", row["detail"])
            self.assertIn("Terminal panel", row["detail"])
            row = check_env.check_local_network(None, {**app, "allowed": False})[0]
            self.assertIn("turned off", row["detail"])
            self.assertNotIn("Terminal panel", row["detail"])
            row = check_env.check_local_network(None, {**app, "allowed": None, "decided": None})[0]
            self.assertIn("not checked", row["detail"])
            self.assertEqual(check_env.check_local_network({"components": {"discovery": False}}, app), [])
        with unittest.mock.patch.object(check_env.sys, "platform", "linux"):
            self.assertEqual(check_env.check_local_network(None, app), [])

if __name__ == "__main__":
    unittest.main()
