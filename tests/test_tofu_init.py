"""GitLab-managed OpenTofu state (http backend) and local copies of a remote state (GitHub issue #326):
tofu_init.py, with_secrets.py's http_credentials, tofu_state_copy.py and check_env.py's state checks."""
import base64
import contextlib
import io
import datetime as dt
import json
import os
import shutil
import stat
import subprocess
import sys
import tempfile
import unittest
import unittest.mock
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from helpers import SCRIPTS, run  # noqa: E402

sys.path.insert(0, str(SCRIPTS))
import check_env  # noqa: E402
import hmlib  # noqa: E402
import tofu_init  # noqa: E402
import tofu_state_copy  # noqa: E402
import with_secrets  # noqa: E402

CRED_VARS = ("AWS_", "TF_HTTP_")


def yq_set(path, expr):
    subprocess.run(["yq", "-i", expr, str(path)], check=True)


def state(serial, lineage="lin-1", resources=1):
    return json.dumps({"version": 4, "serial": serial, "lineage": lineage, "outputs": {},
                       "resources": [{"type": "x", "name": f"r{i}", "instances": [{"attributes": {"password": "s3cr3t"}}]}
                                     for i in range(resources)]})


class Repo:
    """A scaffolded repo (proxmox component) with its local state directory under the same temporary directory."""

    def __init__(self, backend="http"):
        self.d = Path(tempfile.mkdtemp()).resolve()
        self.repo = self.d / "repo"
        run("init_repo.py", str(self.repo), "--components", "proxmox", cwd=self.d)
        self.cfg = self.repo / "homelab.yaml"
        self.env_dir = self.repo / "tofu" / "environments" / "homelab"
        yq_set(self.cfg, f'.opentofu.local.path = "{self.d}/st/{{env}}.tfstate"')
        if backend == "http":
            yq_set(self.cfg, '.opentofu.state_backend = "http" | .opentofu.state_secret = "gitlab-state"'
                             ' | .opentofu.gitlab.url = "https://gitlab.example/" | .opentofu.gitlab.project = "infra/home lab"'
                             ' | .secrets.gitlab-state = {"service": "homelab/gitlab-state", "kind": "http_credentials"}')
        elif backend == "s3":
            yq_set(self.cfg, '.opentofu.state_backend = "s3" | .opentofu.s3.endpoint = "https://s3.example:9000"'
                             ' | .opentofu.s3.bucket = "tf"')
        self.base_env = {k: v for k, v in os.environ.items() if not k.startswith(CRED_VARS)}

    def initialised(self, kind):
        (self.env_dir / ".terraform").mkdir(exist_ok=True)
        (self.env_dir / ".terraform" / "terraform.tfstate").write_text(json.dumps({"backend": {"type": kind}}))

    def config(self):
        return hmlib.load_config(self.repo)

    def close(self):
        shutil.rmtree(self.d)


class TofuInitHttpTests(unittest.TestCase):
    def setUp(self):
        self.r = Repo()
        self.addCleanup(self.r.close)

    def init(self, *args, env=None):
        return subprocess.run([sys.executable, str(SCRIPTS / "tofu_init.py"), *args], cwd=self.r.repo,
                              capture_output=True, text=True, env=env or self.r.base_env)

    def test_needs_credentials(self):
        r = self.init("--print")
        self.assertEqual(r.returncode, 3)
        self.assertIn("with_secrets.py gitlab-state -- python3 tofu_init.py", r.stderr)

    def test_addresses_and_locking(self):
        r = self.init("--print", env={**self.r.base_env, "TF_HTTP_USERNAME": "u", "TF_HTTP_PASSWORD": "t"})
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertIn("[http]", r.stdout)
        addr = "https://gitlab.example/api/v4/projects/infra%2Fhome%20lab/terraform/state/homelab"
        for want in (f"address={addr} ", f"lock_address={addr}/lock ", f"unlock_address={addr}/lock ",
                     "lock_method=POST", "unlock_method=DELETE", "retry_wait_min=5"):
            self.assertIn(want, r.stdout + " ")
        self.assertNotIn("=t ", r.stdout)   # the token never goes into the command line

    def test_numeric_project_and_api_url(self):
        cfg = {"opentofu": {"state_backend": "http", "gitlab": {"url": "https://gl.example/api/v4", "project": 42}}}
        self.assertEqual(tofu_init.gitlab_state_address(cfg, "offsite"),
                         "https://gl.example/api/v4/projects/42/terraform/state/offsite")
        for bad in ({"url": "", "project": 1}, {"url": "https://gl.example"}, {"url": "gl.example", "project": 1}):
            with self.assertRaises(hmlib.ConfigError):
                tofu_init.gitlab_project_url({"opentofu": {"gitlab": bad}})

    def test_backend_tf_rewritten_and_unknown_backend(self):
        with contextlib.redirect_stderr(io.StringIO()):
            self.assertTrue(tofu_init.ensure_backend_tf(self.r.env_dir, "http"))
        self.assertIn('backend "http" {}', (self.r.env_dir / "backend.tf").read_text())
        yq_set(self.r.cfg, '.opentofu.state_backend = "gitlab"')
        self.assertIn("local, s3 or http", self.init("--print").stderr)

    def test_state_secret_default(self):
        self.assertEqual(tofu_init.state_secret({"opentofu": {"state_backend": "http"}}), "gitlab-state")
        self.assertEqual(tofu_init.state_secret({"opentofu": {"state_backend": "s3"}}), "s3-state")
        self.assertEqual(tofu_init.state_secret({"opentofu": {"state_backend": "http", "state_secret": "gl"}}), "gl")

    def test_local_unchanged(self):
        yq_set(self.r.cfg, '.opentofu.state_backend = "local"')
        r = self.init("--print")
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertIn(f"[local] cd {self.r.env_dir} && tofu init -input=false -backend-config=path={self.r.d}/st/homelab.tfstate",
                      r.stdout)


class HttpCredentialsTests(unittest.TestCase):
    def env_for(self, value, name="gl"):
        cfg = {"secrets": {"gl": {"service": "x", "kind": "http_credentials"}}}
        with unittest.mock.patch.object(hmlib, "read_secret", return_value=value):
            return with_secrets.env_for(cfg, name)

    def test_user_and_token(self):
        env, _ = self.env_for("tofu-bot:glpat-abc:def")
        self.assertEqual(env, {"TF_HTTP_USERNAME": "tofu-bot", "TF_HTTP_PASSWORD": "glpat-abc:def"})

    def test_bad_values(self):
        for v in ("nocolon", ":token", "user:"):
            with self.assertRaises(hmlib.ConfigError, msg=v):
                self.env_for(v)

    def test_format_check_and_skip_for_other_backends(self):
        rx = check_env.SECRET_FORMATS["http_credentials"][0]
        self.assertRegex("user:glpat-x", rx)
        self.assertNotRegex("glpat-x", rx)


FAKE_TOFU = """#!/bin/sh
[ "$1 $2" = "state pull" ] || { echo "unexpected: $*" >&2; exit 9; }
[ -n "$FAKE_RC" ] && { echo "Error: Failed to get state: connection refused" >&2; exit "$FAKE_RC"; }
cat "$FAKE_STATE"
"""


class StateCopyTests(unittest.TestCase):
    def setUp(self):
        self.r = Repo()
        self.addCleanup(self.r.close)
        self.r.initialised("http")
        self.bin = self.r.d / "bin"
        self.bin.mkdir()
        (self.bin / "tofu").write_text(FAKE_TOFU)
        (self.bin / "tofu").chmod(0o755)
        self.statefile = self.r.d / "pulled.json"
        self.env = {**self.r.base_env, "PATH": f"{self.bin}:{os.environ['PATH']}", "FAKE_STATE": str(self.statefile),
                    "TF_HTTP_USERNAME": "u", "TF_HTTP_PASSWORD": "t"}
        self.copies = self.r.d / "st" / "copies" / "homelab"

    def copy(self, *args, env=None, **extra):
        return subprocess.run([sys.executable, str(SCRIPTS / "tofu_state_copy.py"), *args], cwd=self.r.repo,
                              capture_output=True, text=True, env={**(env or self.env), **extra})

    def names(self):
        return sorted(p.name for p in self.copies.iterdir())

    def test_copies_rotate_and_never_print(self):
        yq_set(self.r.cfg, ".opentofu.state_copies = 3")
        cfg = self.r.config()
        for serial in range(1, 6):
            self.statefile.write_text(state(serial))
            data = self.statefile.read_bytes()
            r = self.copy()
            self.assertEqual(r.returncode, 0, r.stderr)
            self.assertNotIn("s3cr3t", r.stdout + r.stderr)
            self.assertIn(f"serial {serial}", r.stdout)
            # one per second at most in a name: age the newest so the next one sorts after it
            newest = max(self.copies.iterdir())
            older = newest.name.replace(newest.name.split("-")[1], f"2026010{serial}T000000Z")
            newest.rename(self.copies / older)
            self.assertEqual((self.copies / older).read_bytes(), data)
        self.assertEqual([int(c["serial"]) for c in tofu_state_copy.copies(cfg, "homelab")], [3, 4, 5])
        self.assertEqual(stat.S_IMODE(self.copies.stat().st_mode), 0o700)
        self.assertEqual(stat.S_IMODE(self.copies.parent.stat().st_mode), 0o700)
        for p in self.copies.iterdir():
            self.assertEqual(stat.S_IMODE(p.stat().st_mode), 0o600, p)
        r = self.copy()   # the same state again: nothing new
        self.assertIn("unchanged", r.stdout)
        self.assertEqual(len(self.names()), 3)
        r = self.copy("--list")
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertEqual(len(r.stdout.splitlines()), 3)
        self.assertNotIn("s3cr3t", r.stdout)

    def test_failures_are_reported(self):
        self.statefile.write_text(state(1))
        r = self.copy(FAKE_RC="1")
        self.assertEqual(r.returncode, 1)
        self.assertIn("FAILED", r.stderr)
        self.assertIn("connection refused", r.stderr)
        self.statefile.write_text("not json s3cr3t")
        r = self.copy()
        self.assertEqual(r.returncode, 1)
        self.assertNotIn("s3cr3t", r.stdout + r.stderr)
        self.assertFalse(self.copies.exists() and any(self.copies.iterdir()))
        r = self.copy(env=self.r.base_env)   # no credentials
        self.assertEqual(r.returncode, 3)
        self.assertIn("with_secrets.py gitlab-state -- python3 tofu_state_copy.py", r.stderr)
        self.r.initialised("local")
        r = self.copy()
        self.assertEqual(r.returncode, 3)
        self.assertIn("run tofu_init.py first", r.stderr)
        yq_set(self.r.cfg, ".opentofu.state_copies = 0")
        self.assertEqual(self.copy().returncode, 3)

    def test_empty_remote_and_local_backend(self):
        self.statefile.write_text("")
        r = self.copy()
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertIn("nothing to copy", r.stdout)
        yq_set(self.r.cfg, '.opentofu.state_backend = "local"')
        r = self.copy(env=self.r.base_env)
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertIn("no copy needed", r.stdout)

    def test_lower_remote_serial_keeps_copies(self):
        yq_set(self.r.cfg, ".opentofu.state_copies = 1")
        cfg = self.r.config()
        d = tofu_state_copy.copies_dir(cfg, "homelab")
        tofu_state_copy.private_dir(d)
        old = tofu_state_copy.write_copy(d, "homelab", state(9).encode(), 9, dt.datetime(2026, 1, 1, tzinfo=dt.timezone.utc))
        self.statefile.write_text(state(2))
        r = self.copy()
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertIn("lower than the newest copy", r.stderr)
        self.assertTrue(old.exists())
        self.assertEqual(len(self.names()), 2)

    def test_copies_dir_follows_local_state_path(self):
        self.assertEqual(tofu_state_copy.copies_dir({"site": {"name": "home"}}, "offsite"),
                         Path.home() / ".local/share/homelab/tofu-state/home/copies/offsite")
        self.assertEqual(tofu_state_copy.copies_dir({"opentofu": {"local": {"path": "/x/{env}/s.tfstate"}}}, "e"),
                         Path("/x/e/copies/e"))


class CheckEnvStateTests(unittest.TestCase):
    NOW = dt.datetime(2026, 12, 9, 12, tzinfo=dt.timezone.utc)

    def setUp(self):
        self.r = Repo()
        self.addCleanup(self.r.close)
        self.cfg = self.r.config()
        self.calls = []
        self.remote = {"status": 200, "body": state(7).encode()}
        self.token = {"scopes": ["api"], "active": True, "expires_at": "2027-12-01"}
        self.access = 40

    def get(self, url, headers, ctx):
        self.calls.append((url, headers))
        if url.endswith("/personal_access_tokens/self"):
            return 200, json.dumps(self.token).encode()
        if url.endswith("/terraform/state/homelab"):
            return self.remote["status"], self.remote["body"]
        if url.endswith("/projects/infra%2Fhome%20lab"):
            return 200, json.dumps({"path_with_namespace": "infra/home lab",
                                    "permissions": {"project_access": {"access_level": self.access},
                                                    "group_access": None}}).encode()
        return 404, b""

    def check(self):
        with unittest.mock.patch.object(hmlib, "read_secret", return_value="tofu-bot:glpat-x"):
            return {r["check"]: r for r in check_env.check_tofu_state(self.cfg, get=self.get, now=self.NOW)}

    def test_token_role_and_copies(self):
        res = self.check()
        self.assertTrue(res["gitlab:token"]["ok"])
        self.assertTrue(res["gitlab:project"]["ok"])
        self.assertIsNone(res["tofu:state:homelab"]["ok"])
        self.assertIn("no local copy yet", res["tofu:state:homelab"]["detail"])
        url, headers = [c for c in self.calls if c[0].endswith("/terraform/state/homelab")][0]
        self.assertEqual(headers["Authorization"], "Basic " + base64.b64encode(b"tofu-bot:glpat-x").decode())
        d = tofu_state_copy.copies_dir(self.cfg, "homelab")
        tofu_state_copy.private_dir(d)
        tofu_state_copy.write_copy(d, "homelab", state(6).encode(), 6, self.NOW - dt.timedelta(days=2))
        res = self.check()
        self.assertIsNone(res["tofu:state:homelab"]["ok"])
        self.assertIn("older than the remote state (serial 7)", res["tofu:state:homelab"]["detail"])
        tofu_state_copy.write_copy(d, "homelab", state(7).encode(), 7, self.NOW - dt.timedelta(hours=1))
        res = self.check()
        self.assertTrue(res["tofu:state:homelab"]["ok"])
        self.assertIn("1 h old", res["tofu:state:homelab"]["detail"])
        self.assertNotIn("tofu:fallback:homelab", res)
        self.assertFalse(any("s3cr3t" in r["detail"] or "glpat" in r["detail"] for r in res.values()))

    def test_token_problems(self):
        self.token = {"scopes": ["read_api"], "active": True}
        self.access = 30
        res = self.check()
        self.assertFalse(res["gitlab:token"]["ok"])
        self.assertIn("not api", res["gitlab:token"]["detail"])
        self.assertFalse(res["gitlab:project"]["ok"])
        self.assertIn("below Maintainer", res["gitlab:project"]["detail"])
        self.token = {"scopes": ["api"], "expires_at": "2026-12-20"}
        self.assertIsNone(self.check()["gitlab:token"]["ok"])

    def test_no_state_yet_and_unreachable(self):
        self.remote = {"status": 404, "body": b""}
        res = self.check()
        self.assertIn("no GitLab state 'homelab' yet", res["tofu:state:homelab"]["detail"])

        def down(*a):
            raise OSError("connection refused")
        with unittest.mock.patch.object(hmlib, "read_secret", return_value="u:t"):
            res = check_env.check_tofu_state(self.cfg, get=down, now=self.NOW)
        self.assertEqual([(r["check"], r["ok"]) for r in res], [("gitlab", None)])

    def test_fallback_state_left_over(self):
        local = tofu_init.local_path(self.cfg, "homelab")
        local.parent.mkdir(parents=True)
        local.write_text(state(8))
        res = self.check()
        self.assertIn("newer than the remote state (serial 7)", res["tofu:fallback:homelab"]["detail"])
        self.assertIn("-migrate-state", res["tofu:fallback:homelab"]["detail"])
        local.write_text(state(5))
        self.assertIn("never migrate it back", self.check()["tofu:fallback:homelab"]["detail"])
        local.write_text(state(9, lineage="other"))
        self.assertIn("different lineage", self.check()["tofu:fallback:homelab"]["detail"])

    def test_secret_kind_and_backends_without_checks(self):
        self.cfg["secrets"]["gitlab-state"]["kind"] = "s3_credentials"
        res = self.check()
        self.assertFalse(res["tofu:state"]["ok"])
        self.assertIn("kind http_credentials", res["tofu:state"]["detail"])
        self.cfg["opentofu"]["state_backend"] = "local"
        self.assertEqual(self.check(), {})

    def test_s3_compares_pulled_serial(self):
        r = Repo(backend="s3")
        self.addCleanup(r.close)
        cfg = r.config()
        with unittest.mock.patch.object(hmlib, "read_secret", return_value="AK:SK"):
            res = check_env.check_tofu_state(cfg, pull=lambda d: (0, state(3).encode()), now=self.NOW)
        self.assertIn("remote serial 3, no local copy yet", res[0]["detail"])
        with unittest.mock.patch.object(hmlib, "read_secret", return_value="AK:SK"):
            res = check_env.check_tofu_state(cfg, now=self.NOW)   # not initialised: no pull
        self.assertIn("not initialised", res[0]["detail"])

    def test_secret_listed_only_for_its_backend(self):
        cfg = {"_root": str(self.r.repo), "opentofu": {"state_backend": "local"},
               "secrets": {"gitlab-state": {"service": "homelab/gitlab-state", "kind": "http_credentials"}}}
        with unittest.mock.patch.object(hmlib, "find_repo_root", return_value=self.r.repo), \
                unittest.mock.patch.object(hmlib, "load_config", return_value=cfg), \
                unittest.mock.patch.object(check_env, "run", side_effect=AssertionError("keychain read")):
            out, _ = check_env.check_config_and_secrets()
        self.assertEqual([r["check"] for r in out], ["config"])


if __name__ == "__main__":
    unittest.main()
