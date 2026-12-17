#!/usr/bin/env python3
"""Run a command with secrets from the macOS keychain injected as environment variables.

    with_secrets.py <secret-name> [<secret-name> ...] -- <command> [args...]

Secret names are the keys under `secrets:` in homelab.yaml. Values never go on the
command line or into a file. The command's output is filtered: a secret that gets echoed
(also URL-encoded, JSON-escaped, hex or base64) is replaced by ***REDACTED***. That filter
is best effort, since the command could transform a secret another way; so the guard hook
lets only OpenTofu, Packer, Ansible and this plugin's scripts run under it without asking.

Secret kinds (secrets.<name>.kind):
  proxmox_token  value "user@realm!tokenid=uuid" → PROXMOX_VE_ENDPOINT, PROXMOX_VE_API_TOKEN (OpenTofu bpg),
                 PROXMOX_URL, PROXMOX_USERNAME, PROXMOX_TOKEN (Packer); the endpoint is that of the site
                 whose proxmox tokens name the secret (sites: in homelab.yaml), else proxmox.endpoint
                 (with several addresses, the first that answers);
                 TF_VAR_proxmox_site / PKR_VAR_proxmox_site name that site, so an OpenTofu environment or a
                 Packer site file of another site refuses to run with it
  s3_credentials value "ACCESS_KEY_ID:SECRET_ACCESS_KEY" → AWS_ACCESS_KEY_ID, AWS_SECRET_ACCESS_KEY
                 (OpenTofu S3 state backend — MinIO, Garage, AWS)
  http_credentials value "user:token" → TF_HTTP_USERNAME, TF_HTTP_PASSWORD
                 (OpenTofu http state backend — GitLab-managed state; the token needs the api scope)
  user_password  value "user:password" → <ENV>_USER, <ENV>_PASSWORD, ENV = secrets.<name>.env (e.g. BMC)
  env            plain value → the variable named in secrets.<name>.env (default)

Stopping: the command runs in its own process group, and SIGINT / SIGTERM / SIGHUP to this script go to that whole
group. So `kill -INT <pid of with_secrets.py>` cancels a Packer build or a tofu run cleanly (Packer and its plugin
processes all get it, as from Ctrl-C: the build is cancelled and the half-built VM deleted). The exit code is the
command's.
"""
from __future__ import annotations

import os
import signal
import subprocess
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import hmlib  # noqa: E402


def env_for(cfg: dict, name: str) -> tuple[dict, str]:
    entry = hmlib.secret_entry(cfg, name)
    value = hmlib.read_secret(cfg, name)
    kind = entry.get("kind", "env")
    env: dict[str, str] = {}
    if kind == "proxmox_token":
        # the site whose tokens name this secret (several sites: each has its own endpoint)
        px = hmlib.site_of_secret(cfg, name) or {**(hmlib.site(cfg)["proxmox"] or {}), "_site": hmlib.site(cfg)["name"]}
        endpoint = hmlib.pick_endpoint(px)   # the first address that answers (GitHub issue #98)
        if not endpoint:
            raise hmlib.ConfigError(f"{px.get('_where', 'proxmox')}.endpoint is not set in homelab.yaml.")
        if "=" not in value or "!" not in value.split("=", 1)[0]:
            raise hmlib.ConfigError(f"Keychain item for {name!r} must look like user@realm!tokenid=secret.")
        token_id, secret = value.split("=", 1)
        endpoint = endpoint.rstrip("/")
        env.update(PROXMOX_VE_ENDPOINT=endpoint + "/", PROXMOX_VE_API_TOKEN=value,
                   PROXMOX_URL=endpoint + "/api2/json", PROXMOX_USERNAME=token_id, PROXMOX_TOKEN=secret,
                   TF_VAR_proxmox_site=px["_site"], PKR_VAR_proxmox_site=px["_site"])
        if px.get("verify_tls", True) is False:
            # the Packer plugin reads no insecure env var: the templates' insecure_skip_tls_verify variable it is
            env.update(PROXMOX_VE_INSECURE="true", PROXMOX_INSECURE_SKIP_TLS_VERIFY="true",
                       PKR_VAR_insecure_skip_tls_verify="true")
    elif kind == "s3_credentials":
        if ":" not in value:
            raise hmlib.ConfigError(f"Keychain item for {name!r} must look like ACCESS_KEY_ID:SECRET_ACCESS_KEY.")
        key_id, secret = value.split(":", 1)
        env.update(AWS_ACCESS_KEY_ID=key_id, AWS_SECRET_ACCESS_KEY=secret)
    elif kind == "http_credentials":
        user, _, token = value.partition(":")
        if not user or not token:
            raise hmlib.ConfigError(f"Keychain item for {name!r} must look like user:token.")
        env.update(TF_HTTP_USERNAME=user, TF_HTTP_PASSWORD=token)
    elif kind == "user_password":
        prefix = entry.get("env")
        if not prefix:
            raise hmlib.ConfigError(f"secrets.{name}.env is not set (prefix of <ENV>_USER / <ENV>_PASSWORD).")
        if ":" not in value:
            raise hmlib.ConfigError(f"Keychain item for {name!r} must look like user:password.")
        user, password = value.split(":", 1)
        env.update({f"{prefix}_USER": user, f"{prefix}_PASSWORD": password})
    else:
        var = entry.get("env")
        if not var:
            raise hmlib.ConfigError(f"secrets.{name}.env is not set (name of the environment variable).")
        env[var] = value
    return env, value


def main(argv: list[str]) -> int:
    if "--" not in argv or argv.index("--") == 0 or argv.index("--") == len(argv) - 1:
        print(__doc__, file=sys.stderr)
        return 2
    sep = argv.index("--")
    names, cmd = argv[:sep], argv[sep + 1:]
    try:
        cfg = hmlib.load_config()
        env, secrets = dict(os.environ), []
        for n in names:
            e, v = env_for(cfg, n)
            env.update(e)
            secrets.append(v)
            for sep in ("=", ":"):  # token secret / S3 secret key / http token on their own
                if sep in v:
                    secrets.append(v.split(sep, 1)[1])
    except hmlib.ConfigError as e:
        print(f"with_secrets: {e}", file=sys.stderr)
        return 3
    proc = subprocess.Popen(cmd, env=env, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, bufsize=1,
                            start_new_session=True)
    forward_signals(proc)
    return relay(proc, secrets)


def relay(proc: subprocess.Popen, secrets: list[str], out=None) -> int:
    """Copy the command's output to stdout, redacted, and return its exit code (128 + the signal when a signal ended
    it, as a shell does). When the reader goes away (`| head`), stop like a plain pipe: the command gets SIGPIPE on
    its next write and the wrapper exits quietly (GitHub issue #238)."""
    out = out or sys.stdout
    assert proc.stdout
    try:
        for line in proc.stdout:
            out.write(hmlib.redact(line, secrets))
            out.flush()
    except BrokenPipeError:
        proc.stdout.close()
        if out is sys.stdout:   # the flush at exit would fail again
            os.dup2(os.open(os.devnull, os.O_WRONLY), sys.stdout.fileno())
    rc = proc.wait()
    return 128 - rc if rc < 0 else rc


def forward_signals(proc: subprocess.Popen) -> None:
    """INT / TERM / HUP to this script go to the command's whole process group, so a wrapper process that ignores
    them (Packer's) doesn't keep its child running; the output is still read (and redacted) until it ends
    (GitHub issue #190)."""
    def forward(signum, _frame):
        try:
            os.killpg(proc.pid, signum)
        except (ProcessLookupError, PermissionError):
            pass
    for sig in (signal.SIGINT, signal.SIGTERM, signal.SIGHUP):
        signal.signal(sig, forward)


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
