"""check_env.py's ssh-agent row and hmlib's SSH key lookup (GitHub issue #359): an empty or missing agent is only a
warning while ssh's config gives the managed hosts an identity file that exists."""
import os
import shutil
import subprocess
import sys
import tempfile
import unittest
import unittest.mock
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from helpers import SCRIPTS  # noqa: E402

sys.path.insert(0, str(SCRIPTS))
import check_env  # noqa: E402
import hmlib  # noqa: E402


def inventory(**hosts):
    return {"_meta": {"hostvars": hosts}, "all": {"children": ["ungrouped"]}, "ungrouped": {"hosts": list(hosts)}}


class FakeSsh:
    """Stands in for subprocess.run: `ssh-add -l` exits add_rc, `ssh -G HOST` prints
    the options in config[HOST] (else default; None: ssh -G fails)."""

    def __init__(self, add_rc=1, default=(), config=None):
        self.add_rc, self.default, self.config = add_rc, {} if default == () else default, config or {}
        self.calls = []

    def __call__(self, cmd, **kw):
        self.calls.append(cmd)
        if cmd[-1] == "-l":
            rc = self.add_rc
            out = "256 SHA256:abc me@mac (ED25519)\n" if rc == 0 else ""
            return subprocess.CompletedProcess(cmd, rc, out, "")
        if "-G" in cmd:
            host = cmd[-1]
            opts = self.config.get(host, self.default)
            if opts is None:
                return subprocess.CompletedProcess(cmd, 255, "", "bad")
            lines = [f"{k} {v}" for k, vs in opts.items() for v in (vs if isinstance(vs, list) else [vs])]
            return subprocess.CompletedProcess(cmd, 0, "\n".join(lines) + "\n", "")
        raise AssertionError(f"unexpected command {cmd}")


class SshKeyTests(unittest.TestCase):
    def setUp(self):
        self.d = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, self.d)
        self.key = self.d / "id_ed25519"
        self.key.write_text("dummy")
        self.missing = str(self.d / "id_missing")

    def run_check(self, fake, inv, sock="/tmp/agent.sock"):
        env = {"SSH_AUTH_SOCK": sock} if sock else {}
        with unittest.mock.patch.object(hmlib.subprocess, "run", fake), \
                unittest.mock.patch.dict(os.environ, env, clear=False):
            if not sock:
                os.environ.pop("SSH_AUTH_SOCK", None)
            return check_env.check_ssh_agent(None, inv)[0]

    def test_agent_states(self):
        for rc, state in ((0, "keys"), (1, "empty"), (2, "unreachable"), (3, "unknown")):
            with unittest.mock.patch.object(hmlib.subprocess, "run", FakeSsh(add_rc=rc)), \
                    unittest.mock.patch.dict(os.environ, {"SSH_AUTH_SOCK": "/tmp/s"}):
                self.assertEqual(hmlib.ssh_agent_keys()[0], state)
        with unittest.mock.patch.dict(os.environ, {}, clear=True):
            self.assertEqual(hmlib.ssh_agent_keys(), ("unset", []))
        self.assertEqual(hmlib.ssh_agent_keys(""), ("unset", []))

    def test_agent_with_keys_is_ok(self):
        r = self.run_check(FakeSsh(add_rc=0), inventory(web={"ansible_host": "192.0.2.10"}))
        self.assertIs(r["ok"], True)
        self.assertIn("1 key(s) loaded", r["detail"])

    def test_empty_agent_with_config_identity_file_is_a_warning(self):
        fake = FakeSsh(add_rc=1, default={"identityfile": [self.missing, str(self.key)]})
        r = self.run_check(fake, inventory(web={"ansible_host": "192.0.2.10", "ansible_user": "admin"}))
        self.assertIsNone(r["ok"])
        self.assertIn("agent running but no keys loaded", r["detail"])
        self.assertIn(str(self.key), r["detail"])
        self.assertIn("keychain", r["detail"])
        self.assertIn("not tested", r["detail"])
        g = next(c for c in fake.calls if "-G" in c)
        self.assertEqual(g[g.index("-l") + 1], "admin")
        self.assertEqual(g[-1], "192.0.2.10")

    def test_no_agent_reachable_is_told_apart(self):
        fake = FakeSsh(add_rc=2, default={"identityfile": str(self.key)})
        r = self.run_check(fake, inventory(web={}))
        self.assertIsNone(r["ok"])
        self.assertIn("no ssh-agent reachable", r["detail"])
        self.assertNotIn("no keys loaded", r["detail"])

    def test_sock_unset_with_identity_file(self):
        r = self.run_check(FakeSsh(default={"identityfile": str(self.key)}), inventory(web={}), sock=None)
        self.assertIsNone(r["ok"])
        self.assertIn("SSH_AUTH_SOCK not set", r["detail"])

    def test_missing_identity_files_fail(self):
        fake = FakeSsh(add_rc=1, default={"identityfile": [self.missing, "~/.ssh/hm-test-nonexistent-key"]})
        r = self.run_check(fake, inventory(web={}, db={}))
        self.assertIs(r["ok"], False)
        self.assertIn("ssh-add --apple-use-keychain", r["detail"])

    def test_host_specific_identity_file(self):
        fake = FakeSsh(add_rc=1, default={"identityfile": self.missing},
                       config={"192.0.2.20": {"identityfile": str(self.key)}})
        r = self.run_check(fake, inventory(web={"ansible_host": "192.0.2.10"}, nas={"ansible_host": "192.0.2.20"}))
        self.assertIsNone(r["ok"])
        self.assertIn(str(self.key), r["detail"])
        self.assertIn("No key for 1 host(s): web", r["detail"])

    def test_inventory_private_key_file(self):
        fake = FakeSsh(add_rc=1, default={"identityfile": self.missing})
        r = self.run_check(fake, inventory(web={"ansible_ssh_private_key_file": str(self.key)}))
        self.assertIsNone(r["ok"])
        self.assertIn(str(self.key), r["detail"])

    def test_identity_agent_none_skips_agent(self):
        fake = FakeSsh(add_rc=0, default={"identityagent": "none", "identityfile": self.missing})
        with unittest.mock.patch.object(hmlib.subprocess, "run", fake):
            self.assertEqual(hmlib.ssh_key_source("192.0.2.10", agents={}), ("none", None))
            self.assertFalse(any(c[-1] == "-l" for c in fake.calls))   # never asked the agent
        fake = FakeSsh(add_rc=0, default={"identityagent": "~/agent.sock"})
        with unittest.mock.patch.object(hmlib.subprocess, "run", fake):
            kind, sock = hmlib.ssh_key_source("192.0.2.10", agents={})
        self.assertEqual((kind, sock), ("agent", os.path.expanduser("~/agent.sock")))

    def test_ssh_config_unreadable(self):
        with unittest.mock.patch.object(hmlib.subprocess, "run", FakeSsh(default=None)):
            self.assertEqual(hmlib.ssh_key_source("192.0.2.10"), ("unknown", None))
            self.assertTrue(hmlib.has_key("192.0.2.10", None, None, {}))
        r = self.run_check(FakeSsh(default=None), inventory(web={}))
        self.assertIsNone(r["ok"])
        self.assertIn("not checked", r["detail"])

    def test_no_inventory_is_a_warning(self):
        for inv in (None, {}, inventory()):
            r = self.run_check(FakeSsh(add_rc=1), inv)
            self.assertIsNone(r["ok"])
            self.assertIn("not checked", r["detail"])

    def test_non_ssh_and_templated_hosts(self):
        inv = inventory(win={"ansible_connection": "winrm"},
                        t={"ansible_host": "{{ lookup('env', 'X') }}", "ansible_user": "{{ u }}", "ansible_port": "2222"})
        self.assertEqual(check_env.ssh_targets(inv), [("t", "t", None, 2222, None)])

    def test_main_exits_0_when_empty_agent_is_the_only_finding(self):
        warn = [{"check": "ssh-agent", "ok": None, "detail": "agent running but no keys loaded; …"}]
        ok = [{"check": "x", "ok": True, "detail": ""}]
        names = ["check_tools", "check_gh", "check_keychain_unlocked", "check_local_network", "check_proxmox_tls",
                 "check_token_expiry", "check_token_privileges", "check_tofu_sites", "check_tofu_defaults",
                 "check_tofu_state", "check_ansible_targets", "check_site_ambiguity", "check_zabbix",
                 "check_opnsense", "check_git_upstream"]
        with contextlib_patches(names, ok) as _, \
                unittest.mock.patch.object(check_env, "check_config_and_secrets", return_value=(ok, {"_root": "/x"})), \
                unittest.mock.patch.object(check_env, "check_ssh_agent", return_value=warn) as agent, \
                unittest.mock.patch("sys.stdout"):
            self.assertEqual(check_env.main([]), 0)
        agent.assert_called_once_with({"_root": "/x"})


def contextlib_patches(names, value):
    import contextlib
    stack = contextlib.ExitStack()
    for n in names:
        stack.enter_context(unittest.mock.patch.object(check_env, n, return_value=list(value)))
    return stack


if __name__ == "__main__":
    unittest.main()
