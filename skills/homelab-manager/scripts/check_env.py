#!/usr/bin/env python3
"""Check that this Mac is ready to manage the homelab.

    check_env.py              tools + SSH agent + config + configured keychain items + Proxmox TLS
                              + the skill's Proxmox tokens without an expiry or expiring soon (read-only token)
                              + whether the repo is ahead of or behind its upstream (git.auto_push)
                              + Ansible targets whose Python the installed ansible-core can't use
                              + a remote OpenTofu state (s3, GitLab http): the state secret, the GitLab token's
                                scope and role, the newest local copy against the remote serial (read-only)
                              + macOS Local Network access of the app this runs in (read from its setting)
    check_env.py --keychain   also run a keychain self-test (write, read, delete a dummy item)
    check_env.py --json       machine-readable output
    check_env.py --store NAME store the keychain item of secrets.NAME: run by the user in their own terminal; it
                              asks for the value twice (hidden, no length limit), checks its format and writes it
                              through `security -i` on stdin, so it never appears in argv, `ps` or shell history.
                              The `security add-generic-password … -w` prompt cuts values at 128 characters.

Never prints secret values — only whether each item exists and is readable without
a GUI prompt (which on a headless Mac would hang forever).
"""
from __future__ import annotations

import getpass
import json
import os
import re
import secrets as pysecrets
import shlex
import shutil
import socket
import ssl
import subprocess
import sys
import tempfile
import urllib.parse
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import hmlib  # noqa: E402

TOOLS = {
    "tofu": (["tofu", "version"], "brew install opentofu"),
    "packer": (["packer", "version"], "brew tap hashicorp/tap && brew install hashicorp/tap/packer"),
    "ansible": (["ansible", "--version"], "brew install ansible"),
    "nmap": (["nmap", "--version"], "brew install nmap"),
    "yq": (["yq", "--version"], "brew install yq"),
    "jq": (["jq", "--version"], "brew install jq"),
    "git": (["git", "--version"], "xcode-select --install"),
    "gh": (["gh", "--version"], "brew install gh   (only needed to report GitHub issues)"),
}
# a tool only a component uses: skipped while homelab.yaml disables that component (GitHub issue #120)
TOOL_COMPONENT = {"tofu": "proxmox", "packer": "templates", "ansible": "ansible", "nmap": "discovery"}
SELFTEST_SERVICE = "homelab/_selftest"
TOKEN_EXPIRY_WARN_DAYS = 30   # a token (or its user) expiring this soon is a warning (GitHub issue #155)


def run(cmd, timeout=15, input_text=None, cwd=None):
    try:
        r = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout, input=input_text, cwd=cwd)
        return r.returncode, r.stdout, r.stderr
    except subprocess.TimeoutExpired:
        return 124, "", "timeout"
    except FileNotFoundError:
        return 127, "", "not found"


def check_tools(cfg=None):
    """Every tool; with a homelab.yaml, the tools of disabled components are reported as not needed."""
    out = []
    for name, (cmd, install) in TOOLS.items():
        comp = TOOL_COMPONENT.get(name)
        if cfg and comp and not hmlib.get(cfg, f"components.{comp}", True):
            out.append({"check": f"tool:{name}", "ok": None, "detail": f"not needed (components.{comp}: false)"})
            continue
        if not shutil.which(cmd[0]):
            out.append({"check": f"tool:{name}", "ok": False, "detail": f"missing — {install}"})
            continue
        _, so, se = run(cmd)
        first = (so or se).strip().splitlines()[0] if (so or se).strip() else "?"
        out.append({"check": f"tool:{name}", "ok": True, "detail": first})
    return out


AGENT_STATE = {"unset": "SSH_AUTH_SOCK not set — no agent in this session",
               "unreachable": "no ssh-agent reachable at SSH_AUTH_SOCK",
               "empty": "agent running but no keys loaded",
               "unknown": "ssh-add -l could not run"}
NON_SSH_CONNECTIONS = {"local", "ansible.builtin.local", "winrm", "ansible.builtin.winrm", "psrp", "ansible.builtin.psrp",
                       "httpapi", "ansible.netcommon.httpapi"}


def ssh_targets(inventory: dict | None) -> list[tuple[str, str, str | None, int | None, str | None]]:
    """(name, address, user, port, ansible_ssh_private_key_file) of the managed hosts Ansible reaches over SSH;
    Jinja-templated values are left to ssh's config."""
    hv = ((inventory or {}).get("_meta") or {}).get("hostvars") or {}
    out = []

    def plain(v):
        return str(v) if v not in (None, "") and "{{" not in str(v) and "{%" not in str(v) else None
    for name, v in sorted(hv.items()):
        v = v or {}
        if str(v.get("ansible_connection") or "") in NON_SSH_CONNECTIONS:
            continue
        port = plain(v.get("ansible_port") or v.get("ansible_ssh_port"))
        out.append((name, plain(v.get("ansible_host")) or name, plain(v.get("ansible_user") or v.get("ansible_ssh_user")),
                    int(port) if port and port.isdigit() else None,
                    plain(v.get("ansible_ssh_private_key_file") or v.get("ansible_private_key_file"))))
    return out


def check_ssh_agent(cfg=None, inventory: dict | None = None):
    """The SSH key Ansible and the scripts log in with (GitHub issue #359). Agent with keys: OK. Otherwise what ssh
    would use for each managed host, read from its config (`ssh -G`, no connection): an identity file there works as
    well when its passphrase is in the keychain (UseKeychain), which can't be read offline, so that is a warning;
    no key for any host is a failure."""
    state, keys = hmlib.ssh_agent_keys()
    if state == "keys":
        return [{"check": "ssh-agent", "ok": True, "detail": f"{len(keys)} key(s) loaded: {', '.join(keys)}"}]
    agent = AGENT_STATE[state]
    hint = f"load a key ({hmlib.SSH_NO_KEY_HINT}) or set IdentityFile with UseKeychain yes in ~/.ssh/config"
    if inventory is None and cfg:
        inventory = managed_inventory(cfg)
    targets = ssh_targets(inventory)
    if not targets:
        return [{"check": "ssh-agent", "ok": None,
                 "detail": f"{agent}; no managed hosts to read ssh's config for, so keys from ~/.ssh/config were not "
                           f"checked — {hint}"}]
    agents: dict = {}
    files, via_agent, keyless, unknown = set(), set(), [], []
    for name, host, user, port, keyfile in targets:
        if keyfile and Path(os.path.expanduser(keyfile)).is_file():
            files.add(os.path.expanduser(keyfile))
            continue
        kind, where = hmlib.ssh_key_source(host, user, port, agents)
        if kind == "file":
            files.add(where)
        elif kind == "agent":
            via_agent.add(where or "SSH_AUTH_SOCK")
        elif kind == "none":
            keyless.append(name)
        else:
            unknown.append(name)
    if not files and not via_agent:
        if not keyless:
            return [{"check": "ssh-agent", "ok": None,
                     "detail": f"{agent}; ssh's config could not be read for the managed hosts: not checked — {hint}"}]
        return [{"check": "ssh-agent", "ok": False,
                 "detail": f"{agent}, and no managed host has an identity file ssh would use — {hint}"}]
    used = sorted(files) + [f"the agent at {a}" for a in sorted(via_agent)]
    detail = (f"{agent}; ssh uses {', '.join(used)} from ~/.ssh/config"
              + (" — for unattended runs its passphrase must be in the keychain (UseKeychain yes)" if files else "")
              + "; read from the config, not tested")
    if keyless:
        detail += (f". No key for {len(keyless)} host(s): {', '.join(keyless[:5])}{', …' if len(keyless) > 5 else ''}"
                   f" — {hint}")
    return [{"check": "ssh-agent", "ok": None, "detail": detail}]


def check_gh():
    if not shutil.which("gh"):
        return []
    rc, so, se = run(["gh", "auth", "status"], timeout=20)
    logged = [l for l in (so + se).splitlines() if "Logged in to" in l]
    if logged:
        return [{"check": "gh:auth", "ok": True,
                 "detail": "; ".join(l.strip().lstrip("✓ ").split(" (")[0] for l in logged)}]
    return [{"check": "gh:auth", "ok": False, "detail": "not logged in — run: gh auth login (stores the token in the keychain)"}]


def check_local_network(cfg=None, app=None):
    """macOS Local Network privacy of the app this runs in (GitHub issue #253): denied, nmap_scan.py, ssh_probe.py and
    every program they start cannot reach LAN hosts. Passive: reads the setting, sends nothing. A warning, not a
    failure: only scans of the Mac's own network need it."""
    if sys.platform != "darwin" or (cfg and not hmlib.get(cfg, "components.discovery", True)):
        return []
    app = hmlib.local_network_app() if app is None else app
    check = "local-network"
    if not app:
        return [{"check": check, "ok": None, "detail": "no app found among this process's parents: not checked"}]
    who = f"{app['name']} ({app['id']})" if app.get("id") else app["name"]
    fix = (f"turn it on in {hmlib.LOCAL_NETWORK_SETTINGS}, then restart {app['name']} (macOS keeps the decision a "
           "process started with)")
    if app.get("allowed"):
        return [{"check": check, "ok": True, "detail": f"{who} is allowed"}]
    if app.get("allowed") is False or app.get("decided") is False:
        never = app.get("decided") is False
        return [{"check": check, "ok": None,
                 "detail": f"{who} is {'not allowed (never asked)' if never else 'turned off'}: scans of the local "
                           f"network are blocked or unreliable — {fix}"
                           + (". If it isn't listed there, run scans in the Claude desktop app's Terminal panel"
                              if never else "")}]
    return [{"check": check, "ok": None, "detail": f"{who}: setting not readable, not checked"}]


def check_keychain_unlocked():
    rc, so, se = run(["/usr/bin/security", "show-keychain-info"], timeout=10)
    if rc == 0:
        return [{"check": "keychain:login", "ok": True, "detail": "default keychain unlocked (" + ((so + se).strip().split()[-1] if (so + se).strip() else "?") + ")"}]
    return [{"check": "keychain:login", "ok": False,
             "detail": f"default keychain not usable ({(se or so).strip() or rc}). With auto-login it should be unlocked; "
                       "if the Mac was rebooted to the login window, log in once on the console or via Screen Sharing."}]


def check_keychain_selftest():
    """Write, read back and delete a random dummy item. Proves non-interactive access works."""
    token = pysecrets.token_hex(16)
    user = os.environ.get("USER", "")
    rc, _, se = run(["/usr/bin/security", "add-generic-password", "-U", "-T", "/usr/bin/security",
                     "-a", user, "-s", SELFTEST_SERVICE, "-w", token], timeout=15)
    if rc != 0:
        return [{"check": "keychain:selftest", "ok": False, "detail": f"cannot write test item ({se.strip() or rc})"}]
    try:
        value = hmlib.keychain_read(SELFTEST_SERVICE, user, timeout=15)
        ok = value == token
        detail = "write → read → delete OK, no GUI prompt" if ok else "read back a different value"
    except hmlib.ConfigError as e:
        ok, detail = False, str(e)
    run(["/usr/bin/security", "delete-generic-password", "-a", user, "-s", SELFTEST_SERVICE], timeout=15)
    return [{"check": "keychain:selftest", "ok": ok, "detail": detail}]


def check_config_and_secrets():
    root = hmlib.find_repo_root()
    if not root:
        return [{"check": "config", "ok": None, "detail": "not inside a homelab-infrastructure repo (no homelab.yaml)"}], None
    try:
        cfg = hmlib.load_config(root)
    except hmlib.ConfigError as e:
        return [{"check": "config", "ok": False, "detail": str(e)}], None
    out = [{"check": "config", "ok": True, "detail": str(root / hmlib.CONFIG_NAME)}]
    for name, entry in (cfg.get("secrets") or {}).items():
        if not isinstance(entry, dict) or not entry.get("service"):
            continue
        backend = hmlib.get(cfg, "opentofu.state_backend", "local")
        if (entry.get("kind") == "s3_credentials" and backend != "s3") or \
                (entry.get("kind") == "http_credentials" and backend != "http"):
            continue  # only needed for that remote state backend
        service, account = entry["service"], entry.get("account") or os.environ.get("USER")
        rc, _, _ = run(["/usr/bin/security", "find-generic-password", "-a", account, "-s", service], timeout=10)
        if rc != 0:
            out.append({"check": f"secret:{name}", "ok": False,
                        "detail": f"missing — the user creates it in their terminal: python3 {Path(__file__).resolve()} "
                                  f"--store {name}"})
            continue
        try:
            v = hmlib.keychain_read(service, account, timeout=15)
            want = SECRET_FORMATS.get(entry.get("kind"))
            fmt_ok = not want or bool(re.match(want[0], v))
            out.append({"check": f"secret:{name}", "ok": bool(v) and fmt_ok,
                        "detail": ("readable" if fmt_ok else f"readable but not in {want[1]} format")
                        + f" ({len(v)} chars)" + (TRUNCATED_HINT.format(name=name) if len(v) == PROMPT_LIMIT else "")})
        except hmlib.ConfigError as e:
            out.append({"check": f"secret:{name}", "ok": False, "detail": str(e)})
    return out, cfg


SECRET_FORMATS = {"proxmox_token": (r"^[^@\s]+@[^!\s]+![^=\s]+=\S+$", "user@realm!tokenid=secret"),
                  "pbs_token": (r"^[^@\s]+@[^!\s]+![^:=\s]+[:=]\S+$", "user@realm!tokenid:secret"),
                  "s3_credentials": (r"^[^:\s]+:\S+$", "ACCESS_KEY_ID:SECRET_ACCESS_KEY"),
                  "http_credentials": (r"^[^:\s]+:\S+$", "user:token"),
                  "user_password": (r"^[^:\s]+:.+$", "user:password")}
PROMPT_LIMIT = 128   # the `security add-generic-password … -w` prompt keeps at most this many characters
TRUNCATED_HINT = (" — exactly the keychain prompt's limit: a longer value typed or pasted into that prompt was cut; "
                  "store it again with check_env.py --store {name}")


def store_secret(name: str) -> int:
    """check_env.py --store NAME (GitHub issue #237): the user stores a secret's value. Prompts on the terminal (no
    echo, no 128-character limit), checks the format of the secret's kind, writes it with `security -i` reading
    the command from stdin and reads it back. Prints only lengths."""
    root = hmlib.find_repo_root()
    if not root:
        print("check_env.py --store: run it inside the homelab-infrastructure repo (no homelab.yaml here).", file=sys.stderr)
        return 2
    try:
        cfg = hmlib.load_config(root)
        entry = hmlib.secret_entry(cfg, name)
    except hmlib.ConfigError as e:
        print(f"check_env.py --store: {e}", file=sys.stderr)
        return 2
    if not entry.get("service"):
        print(f"check_env.py --store: secrets.{name} has no service (the keychain item's name).", file=sys.stderr)
        return 2
    if not sys.stdin.isatty():
        print("check_env.py --store asks for the value on a terminal: run it in your own terminal, never with the "
              "value piped in or pasted into a chat.", file=sys.stderr)
        return 2
    service, account = entry["service"], entry.get("account") or os.environ.get("USER", "")
    want = SECRET_FORMATS.get(entry.get("kind"))
    print(f"Storing secrets.{name} as keychain item {service}" + (f" (format {want[1]})" if want else "") + ".")
    value = getpass.getpass("Value (hidden): ")
    if value != getpass.getpass("Again: "):
        print("The two values differ: nothing stored.", file=sys.stderr)
        return 1
    if not value or "\n" in value or "\r" in value:
        print("Empty, or more than one line: nothing stored.", file=sys.stderr)
        return 1
    if want and not re.match(want[0], value):
        print(f"Not in {want[1]} format: nothing stored.", file=sys.stderr)
        return 1
    q = lambda t: '"' + t.replace("\\", "\\\\").replace('"', '\\"') + '"'   # noqa: E731
    cmd = f"add-generic-password -U -T /usr/bin/security -a {q(account)} -s {q(service)} -w {q(value)}\n"
    run_input(["/usr/bin/security", "-i"], cmd)
    try:
        ok = hmlib.keychain_read(service, account, timeout=15) == value
    except hmlib.ConfigError:
        ok = False
    if not ok:
        print(f"Keychain item {service} was not stored correctly (security -i failed or the keychain is locked).",
              file=sys.stderr)
        return 1
    print(f"Stored {service} ({len(value)} characters) and read it back: OK.")
    return 0


def run_input(cmd: list[str], text: str) -> int:
    """Run cmd with text on stdin (nothing in argv), its output discarded: the text may hold a secret."""
    try:
        return subprocess.run(cmd, input=text, text=True, capture_output=True, timeout=30).returncode
    except (OSError, subprocess.TimeoutExpired):
        return 1


def check_zabbix(cfg, client=None):
    """zabbix: in homelab.yaml (GitHub issue #168): the token secrets it names exist as kind env entries, a ca_cert
    file exists, and the API answers apiinfo.version (no token, read-only)."""
    z = (cfg or {}).get("zabbix") or {}
    if not z.get("url"):
        return []
    import zbxlib
    out = []
    zs = zbxlib.settings(cfg)
    for role in ("ro", "rw", "admin"):
        name = zs["secrets"].get(role)
        entry = hmlib.get(cfg, f"secrets.{name}") if name else None
        if entry is None:
            if role != "admin":
                out.append({"check": f"zabbix:{role}", "ok": False,
                            "detail": f"zabbix.secrets.{role} names {name!r}, which secrets: doesn't have (kind env)"})
            continue
        if entry.get("kind") != "env":
            out.append({"check": f"zabbix:{role}", "ok": False, "detail": f"secrets.{name} must be kind env"})
    ca = z.get("ca_cert")
    if ca and not Path(os.path.expanduser(str(ca))).is_file():
        out.append({"check": "zabbix:tls", "ok": False, "detail": f"zabbix.ca_cert {ca} doesn't exist"})
        return out
    try:
        c = client or zbxlib.Client(zs["url"], None, "ro", zbxlib.ssl_context(cfg), timeout=10)
        v = c.version()
        ok = zbxlib.supported(v)
        out.append({"check": "zabbix", "ok": ok, "detail": f"{zbxlib.api_url(zs['url'])}: Zabbix {v}"
                    + ("" if ok else " (needs 7.0 LTS or newer)")})
    except (zbxlib.ZabbixError, hmlib.ConfigError) as e:
        out.append({"check": "zabbix", "ok": False, "detail": str(e)})
    return out


def check_opnsense(cfg, handshake=None):
    """appliances.opnsense (GitHub issue #235): valid entries, each firewall's ro/rw secrets defined as kind env, the
    ca_cert present, and its web UI certificate trusted for the configured address (a TLS handshake, no API call)."""
    if not hmlib.get(cfg or {}, "appliances.opnsense.firewalls"):
        return []
    import opnsense_api
    try:
        fws = hmlib.opnsense_settings(cfg)["firewalls"]
    except hmlib.ConfigError as e:
        return [{"check": "opnsense", "ok": False, "detail": str(e)}]
    out = []
    for fw in fws:
        bad, note = [], ""
        for role in ("ro", "rw"):
            entry = hmlib.get(cfg, f"secrets.{fw[role]}")
            if not isinstance(entry, dict) or entry.get("kind", "env") != "env":
                bad.append(f"secrets.{fw[role]} missing or not kind env (value KEY:SECRET)")
        try:
            err = (handshake or _handshake)(fw["address"], fw["port"], opnsense_api.ssl_context(cfg, fw), 5)
        except hmlib.ConfigError as e:
            err = e
        if isinstance(err, ssl.SSLCertVerificationError):
            bad.append(f"TLS: {err.verify_message or err}: set appliances.opnsense.ca_cert and use an address the "
                       "certificate lists")
        elif isinstance(err, hmlib.ConfigError):
            bad.append(str(err))
        elif err is not None:
            note = f"{fw['address']}:{fw['port']} not reachable from here ({err})"
        out.append({"check": f"opnsense:{fw['name']}", "ok": False if bad else None if note else True,
                    "detail": "; ".join(x for x in bad + [note] if x) or f"TLS ok on {fw['address']}:{fw['port']}"})
    return out


KEYCHAINS = ["/Library/Keychains/System.keychain", str(Path.home() / "Library/Keychains/login.keychain-db")]


def _handshake(host: str, port: int, ctx: ssl.SSLContext, timeout: float = 8):
    """None if the TLS handshake (with verification as ctx says) succeeds, else the exception."""
    try:
        with socket.create_connection((host, port), timeout=timeout) as raw:
            with ctx.wrap_socket(raw, server_hostname=host):
                return None
    except (OSError, ssl.SSLError) as e:
        return e


def _chain_names(host: str, port: int) -> list[str]:
    """Common names of the issuers (and intermediates) the server presents, without verifying them."""
    ctx = ssl._create_unverified_context()
    try:
        with socket.create_connection((host, port), timeout=8) as raw, ctx.wrap_socket(raw, server_hostname=host) as s:
            chain = s.get_unverified_chain() if hasattr(s, "get_unverified_chain") else [s.getpeercert(True)]
    except (OSError, ssl.SSLError):
        return []
    names = []
    with tempfile.TemporaryDirectory() as d:
        for i, der in enumerate(chain or []):
            der = der if isinstance(der, bytes) else der.public_bytes(ssl._ssl.ENCODING_DER)
            f = Path(d) / f"{i}.pem"
            f.write_text(ssl.DER_cert_to_PEM_cert(der))
            try:
                info = ssl._ssl._test_decode_cert(str(f))
            except Exception:  # private helper; detection is best effort
                continue
            for field in ("issuer",) + (("subject",) if i else ()):
                for rdn in info.get(field, ()):
                    for k, v in rdn:
                        if k == "commonName" and v not in names:
                            names.append(v)
    return names


def _keychain_ca_fix(host: str, port: int, names: list[str]):
    """Find a keychain certificate that makes verification pass: (name, keychain) or None."""
    for name in names:
        for kc in KEYCHAINS:
            if not Path(kc).exists():
                continue
            rc, pem, _ = run(["/usr/bin/security", "find-certificate", "-a", "-c", name, "-p", kc], timeout=10)
            if rc != 0 or "BEGIN CERTIFICATE" not in pem:
                continue
            with tempfile.NamedTemporaryFile("w", suffix=".pem") as f:
                f.write(pem)
                f.flush()
                if _handshake(host, port, ssl.create_default_context(cafile=f.name)) is None:
                    return name, kc
    return None


def check_proxmox_tls(cfg):
    """The certificate of every site's Proxmox (sites: in homelab.yaml; one site without it)."""
    if not cfg:
        return []
    try:
        targets = hmlib.proxmox_sites(cfg)
    except hmlib.ConfigError as e:
        return [{"check": "sites", "ok": False, "detail": str(e)}]
    return [r for px in targets for r in _check_endpoints(cfg, px)]


def _check_endpoints(cfg, px):
    """Every address of a site's Proxmox (GitHub issue #98). One that cannot be reached is a warning while another
    answers: scripts use the first that answers (a node being patched, say)."""
    eps = px.get("endpoints") or [px["endpoint"]]
    if len(eps) == 1:
        return _check_tls(cfg, px)
    rows = []
    for i, ep in enumerate(eps, 1):
        rows += [{**r, "check": f"{r['check']}#{i}", "_ep": i - 1} for r in _check_tls(cfg, {**px, "endpoint": ep})]
    if any(r["ok"] for r in rows):
        for r in rows:
            i = r["_ep"]
            if r["ok"] is False and r["detail"].startswith("cannot connect"):
                r["ok"] = None
                r["detail"] += (" — the first endpoint is down: scripts use the next one that answers" if i == 0
                                else " — a fallback endpoint is down")
    return [{k: v for k, v in r.items() if k != "_ep"} for r in rows]


def _check_go_trust(check: str, host: str, port: int, ca: str | None) -> list[dict]:
    """Packer and OpenTofu (Go) verify the Proxmox certificate only through the macOS trust settings: they cannot
    read ca_cert, and Go ignores SSL_CERT_FILE on macOS (GitHub issue #353). With ca_cert set, ask macOS the same
    question Go does; a CA trusted only through ca_cert passes the Python check and fails in Packer and tofu."""
    if sys.platform != "darwin" or not ca:
        return []
    rc, _, _ = run(["/usr/bin/security", "verify-cert", f"https://{host}:{port}"], timeout=15)
    if rc in (0, 124, 127):   # trusted, or no answer (timeout, no security tool): nothing to say
        return []
    keychain = "~/Library/Keychains/login.keychain-db"
    return [{"check": f"{check}:go", "ok": None,
             "detail": f"macOS does not trust {host}:{port}: Python uses ca_cert, but Packer and OpenTofu (Go) trust "
                       "only the macOS keychain, so builds fail (\"failed to download ISO\", x509 errors). Trust the CA "
                       "for SSL to this host (macOS asks for your password, so run it yourself): security "
                       f"add-trusted-cert -r trustRoot -p ssl -s {shlex.quote(host)} -k {keychain} {shlex.quote(ca)}"}]


def _check_tls(cfg, px):
    check = "proxmox:tls" + (f":{px['_site']}" if px["_site"] and px["_where"] != "proxmox" else "")
    where, endpoint = px["_where"], px["endpoint"]
    if px.get("verify_tls", True) is False:
        return [{"check": check, "ok": None,
                 "detail": f"verify_tls: false — certificate not checked (prefer {where}.ca_cert)"}]
    u = urllib.parse.urlsplit(endpoint)
    if u.scheme == "http":   # hmlib.proxmox_site allows it only with allow_http: true
        return [{"check": check, "ok": None,
                 "detail": f"{where}.allow_http: true — the API token crosses the network in clear text "
                           "(use https://<host>:8006)"}]
    host, port = u.hostname, u.port or (443 if u.scheme == "https" else 8006)
    if not host:
        return [{"check": check, "ok": False, "detail": f"{where}.endpoint {endpoint!r} is not a URL"}]
    try:
        ctx = hmlib.proxmox_ssl_context(cfg, px)
    except hmlib.ConfigError as e:
        return [{"check": check, "ok": False, "detail": str(e)}]
    ca = hmlib.proxmox_ca_file(cfg, px)
    err = _handshake(host, port, ctx)
    if err is None:
        return [{"check": check, "ok": True,
                 "detail": f"{host}:{port} certificate verified ({'ca_cert ' + ca if ca else 'default CA bundle'})"}
                ] + _check_go_trust(check, host, port, ca)
    if not isinstance(err, ssl.SSLCertVerificationError):
        return [{"check": check, "ok": False, "detail": f"cannot connect to {host}:{port} ({err})"}]
    if getattr(err, "verify_code", None) == 62:
        return [{"check": check, "ok": False,
                 "detail": f"certificate does not match {host} ({err.verify_message}); use the name in the certificate"}]
    names = _chain_names(host, port)
    found = _keychain_ca_fix(host, port, names)
    if found:
        name, kc = found   # names come from the server's (not yet trusted) certificate: cleaned and shell-quoted
        slug = re.sub(r"[^A-Za-z0-9]+", "-", name).strip("-").lower()[:40] or "ca"
        return [{"check": check, "ok": False,
                 "detail": f"CA {hmlib.clean(name, 80)!r} is trusted in the macOS keychain ({kc}), but Python does not "
                           f"read the keychain. Export it and point ca_cert at it: mkdir -p ~/.config/homelab && "
                           f"security find-certificate -a -c {shlex.quote(name)} -p {kc} > ~/.config/homelab/{slug}.pem && "
                           f"python3 $HM/scripts/config_set.py '{where}.ca_cert=~/.config/homelab/{slug}.pem'"}]
    issuer = f" (issuer {hmlib.clean(names[0], 80)!r})" if names else ""
    return [{"check": check, "ok": False,
             "detail": f"certificate not trusted{issuer}: {err.verify_message}. Set {where}.ca_cert to the CA's PEM "
                       "(Proxmox's own CA: /etc/pve/pve-root-ca.pem on a node) rather than verify_tls: false: "
                       f"python3 $HM/scripts/config_set.py '{where}.ca_cert=~/.config/homelab/<ca>.pem'"}]


def token_expiry_row(check: str, tokens: dict[str, str], users: list, now: float,
                     days: int = TOKEN_EXPIRY_WARN_DAYS) -> dict:
    """One site's verdict on the skill's tokens ({kind: user@realm!tokenid}) from GET /access/users?full=1.
    Proxmox gives a token's `expire` (and its user's) but no creation time, so its age is unknown: a token without
    an expiry is a warning (rotation is up to the user), one expiring within `days` too, an expired one a failure."""
    listed = {}
    for u in users or []:
        if not isinstance(u, dict):
            continue
        for t in u.get("tokens") or []:
            if isinstance(t, dict) and t.get("tokenid"):
                ends = [int(x) for x in (t.get("expire"), u.get("expire")) if str(x or "").isdigit() and int(x) > 0]
                listed[f"{u.get('userid')}!{t['tokenid']}"] = min(ends) if ends else 0
    never, soon, gone, unknown, fine = [], [], [], [], []
    for tid in dict.fromkeys(tokens.values()):
        name = hmlib.clean(tid, 80)
        if tid not in listed:
            unknown.append(name)
        elif not listed[tid]:
            never.append(name)
        elif listed[tid] <= now:
            gone.append(name)
        elif listed[tid] - now <= days * 86400:
            soon.append(f"{name} in {max(1, int((listed[tid] - now) // 86400))} days")
        else:
            fine.append(f"{name} in {int((listed[tid] - now) // 86400)} days")
    parts = []
    if gone:
        parts.append(f"expired: {', '.join(gone)} — create a new token (docs/proxmox-tokens.md) and update its keychain item")
    if soon:
        parts.append(f"expiring: {', '.join(soon)} — rotate it before then (references/security.md \"Tokens\")")
    if never:
        parts.append(f"no expiry: {', '.join(never)} — give each one when you next rotate it "
                     "(pveum user token modify <user> <tokenid> --expire <epoch>, on a node)")
    if unknown:
        parts.append(f"not listed by Proxmox: {', '.join(unknown)} (removed, or the read-only token can't see its user)")
    if not parts:
        return {"check": check, "ok": True, "detail": "tokens expire: " + ", ".join(fine)}
    return {"check": check, "ok": False if gone else None, "detail": "; ".join(parts)}


def check_token_expiry(cfg, now: float | None = None, connect=None):
    """The skill's Proxmox tokens (read_only, provisioning) of every site: expired, expiring within
    TOKEN_EXPIRY_WARN_DAYS or without an expiry. One GET /access/users?full=1 per site with the read-only token
    (PVEAuditor: Sys.Audit); the token IDs come from the keychain values, never their secrets."""
    import time
    from proxmox_inventory import PVE, PveError
    if not cfg:
        return []
    try:
        targets = hmlib.proxmox_sites(cfg)
    except hmlib.ConfigError:
        return []   # reported by the TLS check
    now = time.time() if now is None else now
    connect = connect or (lambda px, token: PVE(hmlib.pick_endpoint(px), token, hmlib.proxmox_ssl_context(cfg, px)))
    out = []
    for px in targets:
        check = "proxmox:tokens" + (f":{px['_site']}" if px["_site"] and px["_where"] != "proxmox" else "")
        values = {}
        for kind in ("read_only", "provisioning"):
            try:
                values[kind] = hmlib.read_secret(cfg, hmlib.proxmox_token_name(px, kind))
            except hmlib.ConfigError:
                continue   # a missing or unreadable item is reported by its secret: row
        if "read_only" not in values:
            out.append({"check": check, "ok": None, "detail": "read-only token not readable: expiry not checked"})
            continue
        ids = {k: v.split("=", 1)[0] for k, v in values.items() if "!" in v.split("=", 1)[0]}
        try:
            users = connect(px, values["read_only"]).get("/access/users", full=1)
        except PveError as e:
            msg = hmlib.clean(str(e), 200)
            out.append({"check": check, "ok": False if "(401)" in msg else None, "detail": f"expiry not checked: {msg}"})
            continue
        except hmlib.ConfigError as e:
            out.append({"check": check, "ok": None, "detail": f"expiry not checked: {e}"})
            continue
        out.append(token_expiry_row(check, ids, users if isinstance(users, list) else [], now))
    return out


# The HomelabProvisioner role of docs/proxmox-tokens.md, on / (GitHub issue #185). The guest agent privilege is
# VM.GuestAgent.Audit on Proxmox VE 9 and VM.Monitor on 8.x.
PROVISIONER_PRIVS = ("Datastore.AllocateSpace Datastore.AllocateTemplate Datastore.Audit Pool.Audit SDN.Use Sys.Audit "
                     "Sys.Modify VM.Allocate VM.Audit VM.Clone VM.Config.CDROM VM.Config.CPU VM.Config.Cloudinit "
                     "VM.Config.Disk VM.Config.HWType VM.Config.Memory VM.Config.Network VM.Config.Options VM.Console "
                     "VM.Migrate VM.PowerMgmt VM.Snapshot").split()
STORAGE_PRIVS = ("Datastore.Allocate", "Datastore.AllocateSpace", "Datastore.Audit")


def provisioner_privs(major: int) -> list[str]:
    return PROVISIONER_PRIVS + (["VM.GuestAgent.Audit"] if major >= 9 else ["VM.Monitor"])


def _granted(perms) -> set[str]:
    """Privileges of GET /access/permissions?path=X ({path: {priv: 1}}) that are set."""
    return {k for v in (perms or {}).values() if isinstance(v, dict) for k, on in v.items() if on}


def _perm_path(acl_path: str) -> str:
    return "/access/permissions?" + urllib.parse.urlencode({"path": acl_path})   # `path` clashes with PVE.get's


def check_token_privileges(cfg, connect=None):
    """The provisioning token's effective rights on / against the documented role, and Datastore.Allocate on the
    image storage when homelab.yaml names one (deleting a base image's file). Read-only: GET /version and
    /access/permissions with the token itself. Missing rights are a warning: only the steps that use them fail."""
    from proxmox_inventory import PVE, PveError
    if not cfg or not hmlib.get(cfg, "components.proxmox", True):
        return []
    try:
        targets = hmlib.proxmox_sites(cfg)
    except hmlib.ConfigError:
        return []   # reported by the TLS check
    connect = connect or (lambda px, token: PVE(hmlib.pick_endpoint(px), token, hmlib.proxmox_ssl_context(cfg, px)))
    out = []
    for px in targets:
        check = "proxmox:privileges" + (f":{px['_site']}" if px["_site"] and px["_where"] != "proxmox" else "")
        try:
            token = hmlib.read_secret(cfg, hmlib.proxmox_token_name(px, "provisioning"))
        except hmlib.ConfigError:
            continue   # no provisioning token (read-only setup) or reported by its secret: row
        try:
            api = connect(px, token)
            version = str((api.get("/version") or {}).get("version") or "")
            major = int(version.split(".")[0]) if version[:1].isdigit() else 9
            missing = [p for p in provisioner_privs(major) if p not in _granted(api.get(_perm_path("/")))]
            stores = sorted({str(x) for x in [px.get("image_storage")] + [n.get("image_storage") for n in
                             (px.get("nodes") or {}).values() if isinstance(n, dict)] if x})
            no_alloc = [st for st in stores if not set(STORAGE_PRIVS) <= _granted(
                api.get(_perm_path(f"/storage/{st}")))]
        except PveError as e:
            msg = hmlib.clean(str(e), 200)
            out.append({"check": check, "ok": False if "(401)" in msg else None, "detail": f"rights not checked: {msg}"})
            continue
        except hmlib.ConfigError as e:
            out.append({"check": check, "ok": None, "detail": f"rights not checked: {e}"})
            continue
        parts = []
        if missing:
            parts.append(f"provisioning token lacks {' '.join(missing)} on / (Proxmox VE {version or '?'}) — add it to "
                         "HomelabProvisioner for the user and the token (docs/proxmox-tokens.md, run on a node)")
        if no_alloc:
            parts.append(f"no Datastore.Allocate on image storage {', '.join(no_alloc)}: removing a base image would "
                         "leave its file (docs/proxmox-tokens.md \"Storage-level rights\")")
        out.append({"check": check, "ok": None if parts else True,
                    "detail": "; ".join(parts) or f"provisioning token has the documented rights (Proxmox VE {version})"})
    return out


def check_tofu_sites(cfg):
    """Several sites: each site's OpenTofu environment refuses another site's token (site.tf), and the state
    settings keep the environments apart."""
    if not cfg or not hmlib.get(cfg, "components.proxmox", True):
        return []
    try:
        all_sites = hmlib.sites(cfg)
    except hmlib.ConfigError:
        return []    # check_proxmox_tls reports it
    if len(all_sites) < 2:
        return []
    root, out = Path(cfg["_root"]), []
    envs = root / "tofu" / "environments"
    for st in all_sites:
        env = hmlib.tofu_env(cfg, st["name"])
        check = f"tofu:{env}"
        d = envs / env
        if not d.is_dir():
            if not st["default"] and st["proxmox"]:
                out.append({"check": check, "ok": None, "detail": f"site {st['name']} has no OpenTofu environment yet "
                            f"(init_repo.py --add-site {st['name']} before provisioning there)"})
            continue
        f = d / "site.tf"
        want = f'var.proxmox_site == "{st["name"]}"'
        if not f.is_file() or want not in f.read_text(errors="replace"):
            out.append({"check": check, "ok": False,
                        "detail": f"tofu/environments/{env} doesn't check the token's site ({want} in site.tf): a "
                                  f"plan with another site's token would change that Proxmox — init_repo.py "
                                  f"--add-site {st['name'] if not st['default'] else all_sites[1]['name']} writes it"})
        else:
            out.append({"check": check, "ok": True, "detail": f"site {hmlib.site_title(st)}, token site checked"})
    kind = hmlib.get(cfg, "opentofu.state_backend", "local") or "local"
    key = {"local": "opentofu.local.path", "s3": "opentofu.s3.key"}.get(kind)
    fixed = str(hmlib.get(cfg, key) or "") if key else ""
    if fixed and "{env}" not in fixed and sum((envs / hmlib.tofu_env(cfg, s["name"])).is_dir() for s in all_sites) > 1:
        out.append({"check": "tofu:state", "ok": False,
                    "detail": f"{key} has no {{env}}: every site's environment would use one state. Put {{env}} in "
                              "it (moving the default environment's state is a -migrate-state, with a yes)"})
    return out


def check_tofu_defaults(cfg):
    """Each environment's tfvars `defaults` against homelab.yaml `defaults` (GitHub issue #183): a site scaffolded
    before admin_user / ssh_public_keys were set keeps them empty, and new VMs get no admin user or keys.
    Only reports; tfvars are user data."""
    if not cfg or not hmlib.get(cfg, "components.proxmox", True):
        return []
    try:
        all_sites = hmlib.sites(cfg)
    except hmlib.ConfigError:
        return []
    import tofu_import_plan as tip
    want_user = str(hmlib.get(cfg, "defaults.admin_user", "") or "")
    want_keys = hmlib.get(cfg, "defaults.ssh_public_keys", []) or []
    root, out = Path(cfg["_root"]), []
    for st in all_sites:
        env = hmlib.tofu_env(cfg, st["name"])
        f = root / "tofu" / "environments" / env / "homelab.auto.tfvars"
        if not f.is_file():
            continue
        tv = tip.read_tfvars(f.read_text(errors="replace"))
        if not tv["has_defaults"]:
            continue
        d, gaps = tv["defaults"], []
        if want_user and not d.get("admin_user"):
            gaps.append(f'admin_user = "{hmlib.clean(want_user, 40)}"')
        keys = d.get("ssh_public_keys")
        if want_keys and (keys in (None, [], "[]") or (isinstance(keys, str) and not keys.strip("[] \n\t"))):
            gaps.append(f"ssh_public_keys = homelab.yaml defaults.ssh_public_keys ({len(want_keys)} key(s))")
        if gaps:
            out.append({"check": f"tofu:defaults:{env}", "ok": None,
                        "detail": f"tofu/environments/{env}/homelab.auto.tfvars defaults leave empty what homelab.yaml "
                                  f"sets — new VMs get no admin user or keys; copy in (with the user's yes): "
                                  + "; ".join(gaps)})
    return out


GITLAB_MAINTAINER = 40   # GitLab access level that may write and lock a managed OpenTofu state


def _http_get(url: str, headers: dict, ctx: ssl.SSLContext, timeout: float = 10) -> tuple[int, bytes]:
    """(status, body) of a GET; an HTTP error status is returned, not raised. OSError when unreachable."""
    import urllib.error
    import urllib.request
    req = urllib.request.Request(url, headers={"Accept": "application/json", **headers})
    try:
        with urllib.request.urlopen(req, timeout=timeout, context=ctx) as r:
            return r.status, r.read()
    except urllib.error.HTTPError as e:
        e.close()
        return e.code, b""
    except urllib.error.URLError as e:
        raise OSError(str(e.reason)) from None


def _state_doc(data: bytes) -> dict | None:
    import tofu_state_copy
    return tofu_state_copy.state_meta(data)


def _pull_s3(cfg, env_dir: Path, secret: str):
    """`tofu state pull` in an environment initialised for s3, with the state secret's keys: (status, state)."""
    import with_secrets
    if not (env_dir / ".terraform" / "terraform.tfstate").is_file():
        return None
    env, _ = with_secrets.env_for(cfg, secret)
    try:
        r = subprocess.run(["tofu", "state", "pull"], cwd=env_dir, env={**os.environ, **env}, capture_output=True,
                           timeout=120)
    except (OSError, subprocess.TimeoutExpired) as e:
        raise OSError(str(e)) from None
    return r.returncode, r.stdout


def gitlab_access(cfg, token: str, get, ctx) -> list[dict]:
    """The token's scopes (api) and expiry, and its role on the project (Maintainer or higher): read-only GETs."""
    import tofu_init
    base = re.sub(r"/projects/[^/]+$", "", tofu_init.gitlab_project_url(cfg))
    out, hdr = [], {"PRIVATE-TOKEN": token}
    status, body = get(f"{base}/personal_access_tokens/self", hdr, ctx)
    if status == 401:
        return [{"check": "gitlab:token", "ok": False,
                 "detail": "GitLab rejected the state token (revoked, expired or wrong): create a new one with the api "
                           "scope and store it with check_env.py --store"}]
    if status == 200:
        info = json.loads(body or b"{}")
        scopes = info.get("scopes") or []
        if "api" not in scopes:
            out.append({"check": "gitlab:token", "ok": False,
                        "detail": f"the state token has scopes {', '.join(scopes) or 'none'}, not api: OpenTofu's "
                                  "state needs api"})
        else:
            exp, note, ok = info.get("expires_at"), "", True
            if exp:
                import datetime as dt
                days = (dt.date.fromisoformat(str(exp)[:10]) - dt.date.today()).days
                note = f", expires in {days} days" if days >= 0 else ", expired"
                ok = None if days < TOKEN_EXPIRY_WARN_DAYS else True
            out.append({"check": "gitlab:token", "ok": ok, "detail": "api scope" + note})
    else:
        out.append({"check": "gitlab:token", "ok": None,
                    "detail": f"scopes not readable (HTTP {status}; not a personal or project access token?)"})
    status, body = get(tofu_init.gitlab_project_url(cfg), hdr, ctx)
    if status in (401, 403, 404):
        out.append({"check": "gitlab:project", "ok": False,
                    "detail": f"opentofu.gitlab.project not found or not visible to the state token (HTTP {status})"})
        return out
    if status != 200:
        out.append({"check": "gitlab:project", "ok": None, "detail": f"project not readable (HTTP {status})"})
        return out
    proj = json.loads(body or b"{}")
    perms = proj.get("permissions") or {}
    levels = [((perms.get(k) or {}).get("access_level") or 0) for k in ("project_access", "group_access")]
    name = hmlib.clean(str(proj.get("path_with_namespace") or "project"), 80)
    if not any(levels):
        out.append({"check": "gitlab:project", "ok": None, "detail": f"{name}: the token's role is not shown "
                    "(an administrator?) — Maintainer or higher is needed to write and lock the state"})
    elif max(levels) < GITLAB_MAINTAINER:
        out.append({"check": "gitlab:project", "ok": False,
                    "detail": f"{name}: the state token's role is below Maintainer (access level {max(levels)}): it "
                              "can't write or lock the state"})
    else:
        out.append({"check": "gitlab:project", "ok": True, "detail": f"{name}: Maintainer or higher"})
    return out


def _copy_status(cfg, env: str, remote: dict, now) -> dict:
    """The newest local copy (tofu_state_copy.py) against the remote state's serial."""
    import tofu_state_copy as tsc
    check, found = f"tofu:state:{env}", tsc.copies(cfg, env)
    run_it = "run tofu_state_copy.py (under with_secrets.py <state secret>) after every apply"
    if not found:
        return {"check": check, "ok": None, "detail": f"remote serial {remote['serial']}, no local copy yet: {run_it}"}
    new = found[-1]
    when = f"{tsc.age(new['time'], now)} old"
    if new["serial"] < remote["serial"]:
        return {"check": check, "ok": None, "detail": f"the newest local copy (serial {new['serial']}, {when}) is "
                f"older than the remote state (serial {remote['serial']}): {run_it}"}
    return {"check": check, "ok": True, "detail": f"remote serial {remote['serial']}; newest local copy serial "
            f"{new['serial']}, {when} ({len(found)} kept)"}


def _fallback_status(cfg, env: str, remote: dict | None) -> dict | None:
    """A local state file next to a remote backend: left over from a migration, or a fallback (references/opentofu.md
    "Local fallback") to bring back. Says whether -migrate-state would lose an apply."""
    import tofu_init
    try:
        path = tofu_init.local_path(cfg, env)
        data = path.read_bytes() if path.is_file() else None
    except (hmlib.ConfigError, OSError):
        return None
    local = _state_doc(data) if data else None
    if local is None:
        return None
    check, rs = f"tofu:fallback:{env}", (remote or {}).get("serial")
    if remote and remote["lineage"] != local["lineage"]:
        return {"check": check, "ok": None, "detail": f"local state file {path} is another state than the remote "
                "one (different lineage): don't migrate it — find out where it comes from"}
    if rs is not None and rs > local["serial"]:
        return {"check": check, "ok": None, "detail": f"local state file {path} (serial {local['serial']}) is older "
                f"than the remote state (serial {rs}): never migrate it back; move it aside"}
    if rs is not None and rs == local["serial"]:
        return {"check": check, "ok": None, "detail": f"local state file {path} equals the remote state (serial {rs}): "
                "left over from a migration or a fallback — move it aside"}
    return {"check": check, "ok": None, "detail": f"local state file {path} (serial {local['serial']}) is newer than "
            f"the remote state ({'none' if rs is None else f'serial {rs}'}): after a fallback, bring it back with "
            "tofu_init.py -- -migrate-state -force-copy (with a yes; references/opentofu.md \"Local fallback\")"}


def check_tofu_state(cfg, get=None, pull=None, now=None):
    """A remote state backend (GitHub issue #326): the state secret's kind, for GitLab the token (api scope,
    Maintainer) and each environment's state; the newest local copy against the remote serial; a local state file
    left from a fallback. Read-only: GETs and `tofu state pull` (never printed)."""
    if not cfg or not hmlib.get(cfg, "components.proxmox", True):
        return []
    import datetime as dt
    import tofu_init
    kind = tofu_init.backend_kind(cfg)
    if kind not in tofu_init.SECRET_KINDS:
        return []
    secret, want = tofu_init.state_secret(cfg), tofu_init.SECRET_KINDS[kind]
    entry = hmlib.get(cfg, f"secrets.{secret}")
    if not isinstance(entry, dict) or entry.get("kind") != want:
        return [{"check": "tofu:state", "ok": False,
                 "detail": f"opentofu.state_secret is {secret!r}: secrets.{secret} must exist with kind {want} "
                           f"({'user:token' if kind == 'http' else 'ACCESS_KEY_ID:SECRET_ACCESS_KEY'})"}]
    try:
        all_sites = hmlib.sites(cfg)
    except hmlib.ConfigError:
        return []
    root = Path(cfg["_root"]) / "tofu" / "environments"
    envs = [e for e in dict.fromkeys(hmlib.tofu_env(cfg, s["name"]) for s in all_sites) if (root / e).is_dir()]
    try:
        value = hmlib.read_secret(cfg, secret)
    except hmlib.ConfigError:
        return []   # check_config_and_secrets reports it
    now, out, remote = now or dt.datetime.now(dt.timezone.utc), [], {}
    if kind == "http":
        get = get or _http_get
        try:
            ca = hmlib.get(cfg, "opentofu.gitlab.ca_cert")
            ca = os.path.expanduser(str(ca)) if ca else None
            ctx = ssl.create_default_context(cafile=ca)
            tofu_init.gitlab_project_url(cfg)
        except (hmlib.ConfigError, OSError, ssl.SSLError) as e:
            return [{"check": "gitlab", "ok": False, "detail": str(e)}]
        user, _, token = value.partition(":")
        try:
            out += gitlab_access(cfg, token, get, ctx)
            import base64
            auth = {"Authorization": "Basic " + base64.b64encode(f"{user}:{token}".encode()).decode()}
            for env in envs:
                status, body = get(tofu_init.gitlab_state_address(cfg, env), auth, ctx)
                if status == 200:
                    doc = _state_doc(body)
                    if doc is None:
                        out.append({"check": f"tofu:state:{env}", "ok": None,
                                    "detail": "GitLab state is no state document: not compared"})
                    else:
                        remote[env] = doc
                elif status in (204, 404):
                    remote[env] = None
                    out.append({"check": f"tofu:state:{env}", "ok": None,
                                "detail": f"no GitLab state {env!r} yet (tofu_init.py, then -migrate-state or a first apply)"})
                else:
                    out.append({"check": f"tofu:state:{env}", "ok": False,
                                "detail": f"GitLab state {env!r} not readable (HTTP {status})"})
        except ssl.SSLCertVerificationError as e:
            return out + [{"check": "gitlab", "ok": None,
                           "detail": f"TLS: {e.verify_message or e} — Python does not read the macOS keychain: set "
                                     "opentofu.gitlab.ca_cert to the CA's PEM file to check from here"}]
        except (OSError, ValueError) as e:
            return out + [{"check": "gitlab", "ok": None,
                           "detail": f"not reachable or not readable from here ({e}): the state and its local copies "
                                     "not compared"}]
    else:
        pull = pull or (lambda env_dir: _pull_s3(cfg, env_dir, secret))
        for env in envs:
            try:
                r = pull(root / env)
            except (OSError, hmlib.ConfigError) as e:
                out.append({"check": f"tofu:state:{env}", "ok": None, "detail": f"remote state not read ({e})"})
                continue
            if r is None:
                out.append({"check": f"tofu:state:{env}", "ok": None,
                            "detail": "not initialised (tofu_init.py): remote state and local copies not compared"})
            elif r[0] != 0:
                out.append({"check": f"tofu:state:{env}", "ok": None,
                            "detail": f"`tofu state pull` failed (exit {r[0]}): the bucket not reachable from here?"})
            else:
                remote[env] = _state_doc(r[1]) if r[1].strip() else None
    for env in envs:
        if env not in remote:
            continue
        if remote[env]:
            out.append(_copy_status(cfg, env, remote[env], now))
        fb = _fallback_status(cfg, env, remote[env])
        if fb:
            out.append(fb)
    return out


# Targets need a Python that the controller's ansible-core still supports. EL8 ships Python 3.6, which
# ansible-core 2.17 dropped: such hosts need e.g. python3.12 from AppStream and ansible_python_interpreter.
EL8_GROUP = re.compile(r"^(el|rhel|rocky|alma|almalinux|centos|centos_?stream|ol|oracle|oraclelinux)_?8$", re.I)


def ansible_core_version(text: str) -> tuple[int, ...]:
    m = re.search(r"core (\d+)\.(\d+)", text or "")
    return (int(m.group(1)), int(m.group(2))) if m else ()


def el8_without_interpreter(inventory: dict) -> list[str]:
    """Hosts in an EL8-named group (el8, rocky8, centos_stream8 …) with no ansible_python_interpreter."""
    hv = (inventory.get("_meta") or {}).get("hostvars") or {}
    out = set()

    def walk(group: str, el8: bool, seen: set):
        if group in seen:
            return
        seen.add(group)
        g = inventory.get(group) or {}
        el8 = el8 or bool(EL8_GROUP.match(group))
        if el8:
            out.update(h for h in g.get("hosts", []) if not (hv.get(h) or {}).get("ansible_python_interpreter"))
        for child in g.get("children", []):
            walk(child, el8, seen)

    walk("all", False, set())
    return sorted(out)


def site_group_problems(inventory: dict, cfg: dict) -> list[str]:
    """Hosts in several site_<name> groups, and site_<name> groups homelab.yaml has no site for."""
    def members(group: str, seen: set) -> set:
        g = inventory.get(group) or {}
        out = set(g.get("hosts") or [])
        for child in g.get("children") or []:
            if child not in seen:
                out |= members(child, seen | {child})
        return out
    try:
        known = {s["name"] for s in hmlib.sites(cfg) if s["name"]}
    except hmlib.ConfigError as e:
        return [str(e)]
    per_host: dict[str, list[str]] = {}
    problems = []
    for group in sorted(inventory):
        if not group.startswith(hmlib.SITE_GROUP_PREFIX):
            continue
        name = group[len(hmlib.SITE_GROUP_PREFIX):]
        if name not in known:
            problems.append(f"group {group}: homelab.yaml has no site {name!r} (sites:)")
        for h in members(group, {group}):
            per_host.setdefault(h, []).append(group)
    problems += [f"{h} is in several site groups ({', '.join(gs)})" for h, gs in sorted(per_host.items()) if len(gs) > 1]
    return problems



def hosts_named_like_groups(inventory: dict) -> list[str]:
    """Hosts with a group's name (e.g. host `synology` in group `synology`): Ansible warns on every run and `-l NAME`
    means both (GitHub issue #275)."""
    hosts = set(((inventory.get("_meta") or {}).get("hostvars") or {}))
    for g, v in inventory.items():
        if g != "_meta" and isinstance(v, dict):
            hosts.update(v.get("hosts") or [])
    return sorted(h for h in hosts if h in inventory and h != "_meta")


def managed_inventory(cfg) -> dict | None:
    """`ansible-inventory --list` of the managed inventory (once per run); None without Ansible or inventory."""
    root = Path(cfg["_root"]) if cfg else None
    if not root or not shutil.which("ansible") or not (root / "ansible" / "inventory" / "managed").exists():
        return None
    return hmlib.ansible_inventory(root)[0]


def check_site_ambiguity(cfg, inventory: dict | None = None):
    """Two or more sites: what "no site" makes ambiguous (untagged VLANs, hosts in no site group, overlapping
    ranges, clusters across sites — GitHub issue #63)."""
    if not cfg:
        return []
    try:
        inventory = managed_inventory(cfg) if inventory is None else inventory
        found = hmlib.site_ambiguities(cfg, hmlib.inventory_groups(inventory) if inventory else None)
    except hmlib.ConfigError:
        return []   # reported by check_config_and_secrets / proxmox TLS
    return [{"check": "sites:ambiguous", "ok": False, "detail": f} for f in found]


CERT_VARS = (("bmc_validate_certs", "BMC", "group_vars/bmc.yml"),
             ("unifi_validate_certs", "UniFi controller", "group_vars/unifi.yml"))


def unverified_cert_hosts(inventory: dict) -> dict[str, list[str]]:
    """{variable: hosts} for the Ansible variables that turn certificate checks off (BMCs, UniFi controllers)."""
    hv = (inventory.get("_meta") or {}).get("hostvars") or {}
    out = {}
    for var, _, _ in CERT_VARS:
        hosts = sorted(h for h, v in hv.items() if str((v or {}).get(var, "")).strip().lower() in ("false", "no", "0"))
        if hosts:
            out[var] = hosts
    return out


def check_ansible_targets(cfg):
    inventory = managed_inventory(cfg)
    if not inventory:
        return []
    out = []
    sites = site_group_problems(inventory, cfg)
    if sites:
        out.append({"check": "ansible:sites", "ok": False,
                    "detail": "; ".join(sites[:5]) + ("; …" if len(sites) > 5 else "")
                              + " — every host belongs to at most one site (references/proxmox.md, Several sites)"})
    clash = hosts_named_like_groups(inventory)
    if clash:
        out.append({"check": "ansible:host-names", "ok": None,
                    "detail": f"host(s) named like a group: {', '.join(clash[:5])}{', …' if len(clash) > 5 else ''}"
                              " — Ansible warns on every run and `--limit` means both; rename the host (e.g. nas1 "
                              "or synology-nas) in hosts.yml and its host_vars file"})
    _, so, _ = run(["ansible", "--version"])
    hosts = el8_without_interpreter(inventory) if ansible_core_version(so) >= (2, 17) else []
    if hosts:
        out.append({"check": "ansible:python", "ok": False,
                    "detail": f"{len(hosts)} EL8 host(s) without ansible_python_interpreter ({', '.join(hosts[:5])}"
                              f"{', …' if len(hosts) > 5 else ''}): ansible-core 2.17+ can't use EL8's Python 3.6. "
                              "Install python3.12 there (and `dnf mark install python3.12`) and set ansible_python_interpreter: /usr/bin/python3.12 in the "
                              "group's group_vars (references/ansible.md, Onboarding existing hosts)"})
    off = unverified_cert_hosts(inventory)
    for var, what, where in CERT_VARS:
        if var in off:
            hosts = off[var]
            out.append({"check": f"ansible:{var}", "ok": None,
                        "detail": f"{var}: false for {len(hosts)} host(s) ({', '.join(hosts[:5])}"
                                  f"{', …' if len(hosts) > 5 else ''}) — the {what} certificate is not checked, so "
                                  "a device posing as it on the network would receive its credentials. Set it true "
                                  f"in {where} once the CA is trusted"})
    return out


def git_sync_status(ahead: int | None, behind: int | None, upstream: str | None, auto_push: bool):
    """Result for the repo's branch vs its upstream (counts as of the last fetch). None = nothing to say."""
    if not upstream:
        if not auto_push:
            return None
        return {"check": "git:upstream", "ok": False,
                "detail": "git.auto_push is true but the branch has no upstream: add a remote and push once with "
                          "`git push -u origin <branch>` (or set git.auto_push: false)"}
    if behind:
        return {"check": "git:upstream", "ok": False,
                "detail": f"{behind} commit(s) on {upstream} not in this clone: `git pull --ff-only` before changing "
                          "anything, or the next push is rejected"}
    if ahead:
        return {"check": "git:upstream", "ok": False if auto_push else None,
                "detail": f"{ahead} commit(s) not pushed to {upstream}: not backed up off this Mac — `git push`"
                          + ("" if auto_push else " (git.auto_push: true pushes after each verified commit)")}
    return {"check": "git:upstream", "ok": True, "detail": f"in sync with {upstream} (as of the last fetch)"}


def check_git_upstream(cfg):
    root = Path(cfg["_root"]) if cfg else None
    if not root or not shutil.which("git") or not (root / ".git").exists():
        return []
    auto_push = hmlib.get(cfg, "git.auto_push", False) is True
    rc, so, _ = run(["git", "rev-parse", "--abbrev-ref", "--symbolic-full-name", "@{u}"], cwd=root)
    upstream = so.strip() if rc == 0 else None
    ahead = behind = None
    if upstream:
        rc, so, _ = run(["git", "rev-list", "--left-right", "--count", "HEAD...@{u}"], cwd=root)
        if rc == 0 and len(so.split()) == 2:
            ahead, behind = (int(x) for x in so.split())
    r = git_sync_status(ahead, behind, upstream, auto_push)
    return [r] if r else []


def main(argv):
    if "--store" in argv:
        i = argv.index("--store")
        if i + 1 >= len(argv) or argv[i + 1].startswith("-"):
            print("check_env.py --store NAME: NAME is an entry under secrets: in homelab.yaml.", file=sys.stderr)
            return 2
        return store_secret(argv[i + 1])
    cfg_results, cfg = check_config_and_secrets()
    results = check_tools(cfg) + check_ssh_agent(cfg) + check_gh() + check_keychain_unlocked() + check_local_network(cfg)
    if "--keychain" in argv:
        results += check_keychain_selftest()
    results += (cfg_results + check_proxmox_tls(cfg) + check_token_expiry(cfg) + check_token_privileges(cfg)
                + check_tofu_sites(cfg) + check_tofu_defaults(cfg) + check_tofu_state(cfg)
                + check_ansible_targets(cfg)
                + check_site_ambiguity(cfg)
                + check_zabbix(cfg)
                + check_opnsense(cfg)
                + check_git_upstream(cfg))
    if "--json" in argv:
        print(json.dumps(results, indent=2))
    else:
        for r in results:
            mark = {True: "OK  ", False: "FAIL", None: "--  "}[r["ok"]]
            print(f"[{mark}] {r['check']:<22} {r['detail']}")
    return 1 if any(r["ok"] is False for r in results) else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
